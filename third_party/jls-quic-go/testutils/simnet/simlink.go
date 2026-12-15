package simnet

import (
	"net"
	"sync"
	"time"
)

type packetWithDeliveryTime struct {
	Packet
	DeliveryTime time.Time
}

type LinkSettings struct {
	MTU int
}

type SimulatedLink struct {
	wg sync.WaitGroup

	downstreamQueue *queue
	upstreamQueue   *queue

	UplinkSettings   LinkSettings
	DownlinkSettings LinkSettings

	Latency time.Duration

	LatencyFunc func(Packet) time.Duration

	UploadPacket   Router
	downloadPacket PacketReceiver
}

func (l *SimulatedLink) AddNode(addr net.Addr, receiver PacketReceiver) {
	l.downloadPacket = receiver
}

func (l *SimulatedLink) Start() {
	if l.downloadPacket == nil {
		panic("SimulatedLink.Start() called without having added a packet receiver")
	}

	if l.DownlinkSettings.MTU == 0 {
		l.DownlinkSettings.MTU = 1400
	}
	if l.UplinkSettings.MTU == 0 {
		l.UplinkSettings.MTU = 1400
	}

	l.downstreamQueue = newQueue()
	l.upstreamQueue = newQueue()

	l.wg.Add(2)
	go l.backgroundDownlink()
	go l.backgroundUplink()
}

func (l *SimulatedLink) Close() error {
	l.downstreamQueue.Close()
	l.upstreamQueue.Close()
	l.wg.Wait()
	return nil
}

func (l *SimulatedLink) backgroundDownlink() {
	defer l.wg.Done()

	for {
		p, ok := l.downstreamQueue.Dequeue()
		if !ok {
			return
		}

		l.downloadPacket.RecvPacket(p.Packet)
	}
}

func (l *SimulatedLink) backgroundUplink() {
	defer l.wg.Done()

	for {
		p, ok := l.upstreamQueue.Dequeue()
		if !ok {
			return
		}

		_ = l.UploadPacket.SendPacket(p.Packet)
	}
}

func (l *SimulatedLink) SendPacket(p Packet) error {
	if len(p.Data) > l.UplinkSettings.MTU {
		return nil
	}

	deliveryTime := time.Now()

	l.upstreamQueue.Enqueue(&packetWithDeliveryTime{
		Packet:       p,
		DeliveryTime: deliveryTime,
	})

	return nil
}

func (l *SimulatedLink) RecvPacket(p Packet) {
	if len(p.Data) > l.DownlinkSettings.MTU {
		return
	}

	var latency time.Duration
	if l.LatencyFunc != nil {
		latency = l.LatencyFunc(p)
	} else {
		latency = l.Latency
	}
	deliveryTime := time.Now().Add(latency)

	l.downstreamQueue.Enqueue(&packetWithDeliveryTime{
		Packet:       p,
		DeliveryTime: deliveryTime,
	})
}
