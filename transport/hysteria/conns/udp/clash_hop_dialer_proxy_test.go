package udp_test

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProjectClash/Clash/adapter"
	"github.com/ProjectClash/Clash/adapter/outbound"
	"github.com/ProjectClash/Clash/component/proxydialer"
	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/transport/hysteria/conns/udp"
)

func TestAHysteriaNodeThatHopsPortsThroughADialerProxyKeepsHopping(t *testing.T) {
	var opened atomic.Int32
	hop := adapter.NewProxy(socketHop{Reject: outbound.NewRejectWithOption(outbound.RejectOption{Name: "HOP"}), opened: &opened})
	firstDial, end := context.WithCancel(context.Background())
	end()
	constructed := make(chan struct{})
	dialer := hopDialer{ctx: firstDial, via: proxydialer.NewByName("HOP", proxyTable{"HOP": hop}), calls: new(atomic.Int32), constructed: constructed}

	conn, err := udp.NewObfsUDPHopClientPacketConn("127.0.0.1", "20000-20010", 20*time.Millisecond, nil, dialer)
	if err != nil {
		t.Fatalf("the first socket: %v", err)
	}
	close(constructed)
	defer conn.Close()
	deadline := time.Now().Add(10 * time.Second)
	for opened.Load() < 4 {
		if time.Now().After(deadline) {
			t.Fatalf("%d sockets opened through the dialer-proxy in 10 s at a 20 ms hop interval: the node stopped hopping", opened.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type hopDialer struct {
	ctx         context.Context
	via         C.Dialer
	calls       *atomic.Int32
	constructed <-chan struct{}
}

func (d hopDialer) ListenPacket(rAddr net.Addr) (net.PacketConn, error) {
	if d.calls.Add(1) > 1 {
		<-d.constructed
	}
	rAddrPort, _ := netip.ParseAddrPort(rAddr.String())
	return d.via.ListenPacket(d.ctx, "udp", "", rAddrPort)
}

func (d hopDialer) Context() context.Context { return d.ctx }

func (hopDialer) RemoteAddr(string) (net.Addr, error) {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20000}, nil
}

type socketHop struct {
	*outbound.Reject
	opened *atomic.Int32
}

func (h socketHop) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	h.opened.Add(1)
	return outbound.NewPacketConn(pc, h.Reject), nil
}

type proxyTable map[string]C.Proxy

func (t proxyTable) Proxies() map[string]C.Proxy            { return t }
func (proxyTable) HandleTCPConn(net.Conn, *C.Metadata)      {}
func (proxyTable) HandleUDPPacket(C.UDPPacket, *C.Metadata) {}
func (proxyTable) NatTable() C.NatTable                     { return nil }
