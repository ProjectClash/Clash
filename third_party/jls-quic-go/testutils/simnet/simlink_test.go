package simnet

import (
	"fmt"
	"math"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/jls-quic-go/testutils/synctest"

	"github.com/stretchr/testify/require"
)

type testRouter struct {
	onSend func(p Packet)
	onRecv func(p Packet)
}

func (r *testRouter) SendPacket(p Packet) error {
	r.onSend(p)
	return nil
}

func (r *testRouter) RecvPacket(p Packet) {
	r.onRecv(p)
}

func (r *testRouter) AddNode(addr net.Addr, receiver PacketReceiver) {
	r.onRecv = receiver.RecvPacket
}

func TestLatency(t *testing.T) {
	for _, testUpload := range []bool{true, false} {
		t.Run(fmt.Sprintf("testing upload=%t", testUpload), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const downlinkLatency = 10 * time.Millisecond
				const MTU = 1400
				linkSettings := LinkSettings{
					MTU: MTU,
				}

				recvStartTimeChan := make(chan time.Time, 1)
				recvStarted := false
				packetHandler := func(p Packet) {
					if !recvStarted {
						recvStarted = true
						recvStartTimeChan <- time.Now()
					}
				}

				router := &testRouter{}
				if testUpload {
					router.onSend = packetHandler
				} else {
					router.onRecv = packetHandler
				}
				link := SimulatedLink{
					UplinkSettings:   linkSettings,
					DownlinkSettings: linkSettings,
					LatencyFunc:      func(p Packet) time.Duration { return downlinkLatency },
					UploadPacket:     router,
					downloadPacket:   router,
				}

				link.Start()

				chunk := make([]byte, MTU)
				sendStartTime := time.Now()
				if testUpload {
					_ = link.SendPacket(Packet{Data: chunk})
				} else {
					link.RecvPacket(Packet{Data: chunk})
				}

				time.Sleep(40 * time.Millisecond)

				link.Close()
				recvStartTime := <-recvStartTimeChan

				observedLatency := recvStartTime.Sub(sendStartTime)
				var expectedLatency time.Duration
				if testUpload {
					expectedLatency = 0
					t.Logf("observed latency: %s (uplink is instant)", observedLatency)
					if observedLatency > 5*time.Millisecond {
						t.Fatalf("observed latency %s is too high for instant uplink", observedLatency)
					}
				} else {
					expectedLatency = downlinkLatency
					percentErrorLatency := math.Abs(observedLatency.Seconds()-expectedLatency.Seconds()) / expectedLatency.Seconds()
					t.Logf("observed latency: %s, expected latency: %s, percent error: %f", observedLatency, expectedLatency, percentErrorLatency)
					if percentErrorLatency > 0.20 {
						t.Fatalf("observed latency %s is wrong", observedLatency)
					}
				}
			})
		})
	}
}

func TestMTUEnforcement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const MTU = 1400
		linkSettings := LinkSettings{
			MTU: MTU,
		}

		var packetsReceived atomic.Uint32
		router := &testRouter{
			onSend: func(p Packet) { packetsReceived.Add(1) },
			onRecv: func(p Packet) { packetsReceived.Add(1) },
		}
		link := SimulatedLink{
			UplinkSettings:   linkSettings,
			DownlinkSettings: linkSettings,
			UploadPacket:     router,
			downloadPacket:   router,
		}

		link.Start()

		smallPacket := make([]byte, MTU)
		err := link.SendPacket(Packet{Data: smallPacket})
		require.NoError(t, err)

		largePacket := make([]byte, MTU+1)
		err = link.SendPacket(Packet{Data: largePacket})
		require.NoError(t, err)

		link.RecvPacket(Packet{Data: smallPacket})

		link.RecvPacket(Packet{Data: largePacket})

		time.Sleep(10 * time.Millisecond)

		link.Close()

		if packetsReceived.Load() != 2 {
			t.Fatalf("expected 2 packets to be received, got %d", packetsReceived.Load())
		}
	})
}
