package proxydialer_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/ProjectClash/Clash/adapter"
	"github.com/ProjectClash/Clash/adapter/outbound"
	"github.com/ProjectClash/Clash/component/proxydialer"
	C "github.com/ProjectClash/Clash/constant"
)

func TestADialWhoseContextEndedDoesNotGoThroughTheProxyItNames(t *testing.T) {
	var reached atomic.Int32
	hop := adapter.NewProxy(countingHop{Reject: outbound.NewRejectWithOption(outbound.RejectOption{Name: "HOP"}), reached: &reached})
	dialer := proxydialer.NewByName("HOP", proxyTable{"HOP": hop})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dialer.DialContext(ctx, "tcp", "node.example:1080"); !errors.Is(err, context.Canceled) {
		t.Errorf("a connection whose context ended: %v, want it refused as cancelled", err)
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the proxy named was asked %d times for a connection whose context had ended", n)
	}
	if _, err := dialer.ListenPacket(ctx, "udp", "node.example:1080", netip.AddrPort{}); !errors.Is(err, errReached) {
		t.Errorf("a packet listener whose context ended: %v, want it handed to the proxy named, as upstream", err)
	}

	if _, err := dialer.DialContext(context.Background(), "tcp", "node.example:1080"); !errors.Is(err, errReached) {
		t.Fatalf("a connection whose context runs: %v, want it handed to the proxy named", err)
	}
}

var errReached = errors.New("reached the proxy named")

type countingHop struct {
	*outbound.Reject
	reached *atomic.Int32
}

func (h countingHop) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	h.reached.Add(1)
	return nil, errReached
}

func (h countingHop) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	h.reached.Add(1)
	return nil, errReached
}

type proxyTable map[string]C.Proxy

func (t proxyTable) Proxies() map[string]C.Proxy            { return t }
func (proxyTable) HandleTCPConn(net.Conn, *C.Metadata)      {}
func (proxyTable) HandleUDPPacket(C.UDPPacket, *C.Metadata) {}
func (proxyTable) NatTable() C.NatTable                     { return nil }
