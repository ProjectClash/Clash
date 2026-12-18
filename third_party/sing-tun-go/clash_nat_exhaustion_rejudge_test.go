package tun

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)


type exhaustionPort struct {
	access  sync.Mutex
	written [][]byte
}

func (p *exhaustionPort) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.MustParseAddr("192.0.2.100"), netip.Addr{}
}

func (p *exhaustionPort) PortMTU() uint32 { return 0 }

func (p *exhaustionPort) AttachReturn(Return) error { return nil }

func (p *exhaustionPort) DetachReturn(Return) error { return nil }

func (p *exhaustionPort) WritePackets(packets [][]byte) error {
	p.access.Lock()
	defer p.access.Unlock()
	for _, packet := range packets {
		p.written = append(p.written, bytes.Clone(packet))
	}
	return nil
}

func (p *exhaustionPort) PortSelectorRanges(uint8) []SelectorRange {
	return []SelectorRange{{Start: 40000, Count: 1}}
}

func (p *exhaustionPort) ExpandSelectorRanges(uint8) bool { return false }

func (p *exhaustionPort) forwarded() int {
	p.access.Lock()
	defer p.access.Unlock()
	return len(p.written)
}

type exhaustionWriteback struct {
	access   sync.Mutex
	returned int
}

func (w *exhaustionWriteback) ReturnHeadroom() int { return 0 }

func (w *exhaustionWriteback) WriteReturnPackets(packets [][]byte) error {
	w.access.Lock()
	w.returned += len(packets)
	w.access.Unlock()
	return nil
}

func (w *exhaustionWriteback) rejected() int {
	w.access.Lock()
	defer w.access.Unlock()
	return w.returned
}

type exhaustionHandler struct{ port Port }

func (h exhaustionHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	return FlowVerdict{Action: ActionFlow, Port: h.port}
}

func (exhaustionHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (exhaustionHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func (exhaustionHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func exhaustionDatagram(source netip.AddrPort, destination netip.AddrPort) []byte {
	payload := []byte("hello")
	packet := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+len(payload))
	ip := header.IPv4(packet)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     source.Addr(),
		DstAddr:     destination.Addr(),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	udp := header.UDP(packet[header.IPv4MinimumSize:])
	udp.Encode(&header.UDPFields{
		SrcPort: source.Port(),
		DstPort: destination.Port(),
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(udp.Payload(), payload)
	return packet
}

func TestAFlowRejectedForWantOfSelectorsIsJudgedAgainOnItsNextPacket(t *testing.T) {
	port := &exhaustionPort{}
	writeback := &exhaustionWriteback{}
	dispatcher := NewForwardDispatcher(exhaustionHandler{port: port}, writeback, logger.NOP(), 1500, UDPNatOptions{Timeout: time.Minute}, 0)
	t.Cleanup(dispatcher.Close)
	resumed := make(chan struct{}, 8)
	stage := dispatcher.NewStage(writeback, func() { resumed <- struct{}{} })
	deliver := func(packet []byte) {
		t.Helper()
		if !stage.Dispatch(packet) {
			t.Fatal("the dispatcher did not take the packet")
		}
		stage.access.Lock()
		judging := len(stage.judging) > 0
		stage.access.Unlock()
		if judging {
			select {
			case <-resumed:
			case <-time.After(5 * time.Second):
				t.Fatal("the flow was never judged")
			}
			stage.ResumeJudged(func([]byte, ForwardFrameMeta) { t.Fatal("a routed flow's packet came back unhandled") })
		}
		stage.Flush()
	}

	first := flowKey{
		protocol:    uint8(header.UDPProtocolNumber),
		source:      netip.MustParseAddrPort("10.0.0.2:40000"),
		destination: netip.MustParseAddrPort("198.51.100.1:9999"),
	}
	second := netip.MustParseAddrPort("10.0.0.3:5555")
	secondDestination := netip.MustParseAddrPort("198.51.100.2:9999")

	deliver(exhaustionDatagram(first.source, first.destination))
	if port.forwarded() != 1 {
		t.Fatalf("the first flow took the only selector: %d forwarded, want 1", port.forwarded())
	}
	deliver(exhaustionDatagram(second, secondDestination))
	if port.forwarded() != 1 || writeback.rejected() != 1 {
		t.Fatalf("with the selector taken the second flow is refused: %d forwarded, %d rejected; want 1, 1",
			port.forwarded(), writeback.rejected())
	}

	stage.teardownFlow(first, FlowCloseReset)

	deliver(exhaustionDatagram(second, secondDestination))
	if port.forwarded() != 2 || writeback.rejected() != 1 {
		t.Fatalf("with the selector free again the second flow's next packet is still refused: %d forwarded, %d rejected; want 2, 1",
			port.forwarded(), writeback.rejected())
	}
}
