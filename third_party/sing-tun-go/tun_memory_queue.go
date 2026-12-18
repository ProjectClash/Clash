package tun

import (
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
)

type OutboundQueue struct {
	tun              *MemoryTun
	handler          func(packets []*buf.Buffer)
	access           sync.Mutex
	control          goPacketRing[goPacketEntry]
	datagram         goPacketRing[goPacketEntry]
	data             goPacketRing[goPacketEntry]
	dataTurn         bool
	dataQueued       atomic.Int32
	transmitInterest bool
	writableQueued   bool
	closed           atomic.Bool
	readerWake       goSignal
	closeSignal      chan struct{}
}

func (t *MemoryTun) NewOutboundQueue(handler func(packets []*buf.Buffer)) *OutboundQueue {
	queue := &OutboundQueue{
		tun:         t,
		handler:     handler,
		control:     newGoPacketRing[goPacketEntry](2 * t.batchSize),
		datagram:    newGoPacketRing[goPacketEntry](2 * t.batchSize),
		data:        newGoPacketRing[goPacketEntry](2 * t.batchSize),
		readerWake:  make(goSignal, 1),
		closeSignal: make(chan struct{}),
	}
	go queue.loopHandle()
	return queue
}

func (q *OutboundQueue) WriteBuffers(buffers []*buf.Buffer) {
	q.access.Lock()
	if q.closed.Load() {
		q.access.Unlock()
		buf.ReleaseMulti(buffers)
		return
	}
	wasEmpty := q.emptyLocked()
	var unresolved *buf.Buffer
	for _, buffer := range buffers {
		if buffer.IsEmpty() || q.datagram.full() || q.tun.ethernet && !goIPHeaderComplete(buffer.Bytes()) {
			buffer.Release()
			continue
		}
		if q.tun.ethernet {
			_, resolved := q.tun.linkDestination(buffer.Bytes())
			if !resolved {
				if unresolved != nil {
					unresolved.Release()
				}
				unresolved = buffer
				continue
			}
		}
		if q.tun.linkHeaderLength > 0 {
			buffer = q.tun.prependLinkHeader(buffer)
		}
		q.pushLocked(&q.datagram, buffer, nil, 0)
	}
	notify := wasEmpty && !q.emptyLocked()
	q.access.Unlock()
	if notify {
		q.readerWake.notify()
	}
	if unresolved != nil {
		platformIO := q.tun.platformIO.Load()
		if platformIO != nil {
			platformIO.solicitPeer(unresolved.Bytes())
		}
		unresolved.Release()
	}
}

func (q *OutboundQueue) Close() error {
	q.access.Lock()
	if q.closed.Swap(true) {
		q.access.Unlock()
		return nil
	}
	q.control.releaseAll()
	q.datagram.releaseAll()
	q.data.releaseAll()
	q.dataQueued.Store(0)
	q.transmitInterest = false
	q.access.Unlock()
	close(q.closeSignal)
	q.tun.queueWritable(q)
	return nil
}

func (q *OutboundQueue) loopHandle() {
	packets := make([]*buf.Buffer, q.tun.batchSize)
	for {
		count := q.drain(packets)
		if count > 0 {
			q.handler(packets[:count])
			clear(packets[:count])
			continue
		}
		select {
		case <-q.readerWake:
		case <-q.closeSignal:
			return
		}
	}
}

func (q *OutboundQueue) drain(buffers []*buf.Buffer) int {
	q.access.Lock()
	count := 0
	for count < len(buffers) {
		entry := q.popLocked()
		if entry.packet == nil {
			break
		}
		if entry.owner != nil {
			entry.owner.frameDequeued(entry.packet.Len(), entry.segmentEnd)
		}
		buffers[count] = entry.packet
		count++
	}
	writable := q.transmitInterest && !q.data.full()
	if writable {
		q.transmitInterest = false
	}
	q.access.Unlock()
	if writable {
		q.tun.queueWritable(q)
	}
	return count
}

func (q *OutboundQueue) emptyLocked() bool {
	return q.control.empty() && q.datagram.empty() && q.data.empty()
}

func (q *OutboundQueue) popLocked() goPacketEntry {
	if !q.control.empty() {
		return q.control.pop()
	}
	if !q.datagram.empty() && (q.data.empty() || !q.dataTurn) {
		q.dataTurn = true
		return q.datagram.pop()
	}
	if !q.data.empty() {
		q.dataTurn = false
		q.dataQueued.Add(-1)
		return q.data.pop()
	}
	return goPacketEntry{}
}

func (q *OutboundQueue) enqueue(packet *buf.Buffer, fragments [][]byte, class goOutboundClass, owner *GoConn, segmentEnd uint64) error {
	q.access.Lock()
	ring := &q.control
	switch class {
	case goOutboundDatagram:
		ring = &q.datagram
	case goOutboundData:
		ring = &q.data
	}
	var err error
	switch {
	case q.closed.Load():
		err = errGoFrameDropped
	case ring.full() && class == goOutboundData:
		err = errGoTransmitBlocked
	case ring.full():
		err = errGoFrameDropped
	}
	if err != nil {
		q.access.Unlock()
		packet.Release()
		return err
	}
	wasEmpty := q.emptyLocked()
	if fragments == nil {
		q.pushLocked(ring, packet, owner, segmentEnd)
	} else {
		for index, fragment := range fragments {
			fragmentFrame := q.tun.newOutboundFrame(len(fragment))
			common.Must1(fragmentFrame.Write(fragment))
			q.tun.encodeLinkHeader(fragmentFrame.Bytes(), ForwardFrameMeta{})
			end := uint64(0)
			if index == len(fragments)-1 {
				end = segmentEnd
			}
			q.pushLocked(ring, fragmentFrame, owner, end)
		}
		packet.Release()
	}
	q.access.Unlock()
	if wasEmpty {
		q.readerWake.notify()
	}
	return nil
}

func (q *OutboundQueue) pushLocked(ring *goPacketRing[goPacketEntry], packet *buf.Buffer, owner *GoConn, segmentEnd uint64) {
	if owner != nil {
		owner.frameEnqueued(packet.Len())
	}
	if ring == &q.data {
		q.dataQueued.Add(1)
	}
	ring.push(goPacketEntry{packet: packet, owner: owner, segmentEnd: segmentEnd})
}

const goPacketRingInitialSize = 16

type goPacketRing[T interface{ release() }] struct {
	entries  []T
	capacity int
	head     int
	count    int
}

type goPacketEntry struct {
	packet     *buf.Buffer
	owner      *GoConn
	segmentEnd uint64
}

func (p goPacketEntry) release() {
	if p.owner != nil {
		p.owner.frameDequeued(p.packet.Len(), p.segmentEnd)
	}
	p.packet.Release()
}

func newGoPacketRing[T interface{ release() }](capacity int) goPacketRing[T] {
	return goPacketRing[T]{capacity: capacity}
}

func (r *goPacketRing[T]) empty() bool {
	return r.count == 0
}

func (r *goPacketRing[T]) full() bool {
	return r.count >= r.capacity
}

func (r *goPacketRing[T]) push(entry T) {
	if r.count == len(r.entries) {
		size := max(2*len(r.entries), goPacketRingInitialSize)
		if r.count < r.capacity {
			size = min(size, r.capacity)
		}
		entries := make([]T, size)
		copied := copy(entries, r.entries[r.head:])
		copy(entries[copied:], r.entries[:r.head])
		r.entries = entries
		r.head = 0
	}
	r.entries[(r.head+r.count)%len(r.entries)] = entry
	r.count++
}

func (r *goPacketRing[T]) pop() T {
	entry := r.entries[r.head]
	var zero T
	r.entries[r.head] = zero
	r.head = (r.head + 1) % len(r.entries)
	r.count--
	return entry
}

func (r *goPacketRing[T]) releaseAll() {
	for !r.empty() {
		r.pop().release()
	}
}
