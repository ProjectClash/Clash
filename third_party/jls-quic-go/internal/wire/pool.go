package wire

import (
	"sync"

	"github.com/metacubex/jls-quic-go/internal/protocol"
)

var pool sync.Pool

const smallStreamFrameBufferSize = 1280

var smallPool sync.Pool

func init() {
	pool.New = func() any {
		return &StreamFrame{
			Data:     make([]byte, 0, protocol.MaxPacketBufferSize),
			fromPool: true,
		}
	}
	smallPool.New = func() any {
		return &StreamFrame{
			Data:     make([]byte, 0, smallStreamFrameBufferSize),
			fromPool: true,
		}
	}
}

func GetStreamFrame() *StreamFrame {
	f := pool.Get().(*StreamFrame)
	return f
}

func getReceivedStreamFrame(dataLen uint64) *StreamFrame {
	if dataLen <= smallStreamFrameBufferSize {
		return smallPool.Get().(*StreamFrame)
	}
	return GetStreamFrame()
}

func putStreamFrame(f *StreamFrame) {
	if !f.fromPool {
		return
	}
	switch protocol.ByteCount(cap(f.Data)) {
	case protocol.MaxPacketBufferSize:
		pool.Put(f)
	case smallStreamFrameBufferSize:
		smallPool.Put(f)
	default:
		panic("wire.PutStreamFrame called with packet of wrong size!")
	}
}
