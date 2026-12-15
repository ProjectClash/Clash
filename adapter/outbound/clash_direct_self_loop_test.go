package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"

	"github.com/ProjectClash/Clash/component/dialer"
	C "github.com/ProjectClash/Clash/constant"
)

func TestADirectUDPSessionsSocketNeverHasTheSessionsOwnSourcePort(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "ios" {
		t.Skip("upstream listens again on darwin and ios only")
	}
	original := dialer.DefaultAddressTransform
	dialer.DefaultAddressTransform = func(_ string, destination netip.Addr) (netip.Addr, error) {
		if destination == netip.MustParseAddr("192.0.2.1") {
			return netip.MustParseAddr("127.0.0.1"), nil
		}
		return destination, nil
	}
	t.Cleanup(func() { dialer.DefaultAddressTransform = original })

	colliding, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer colliding.Close()
	sourcePort := colliding.LocalAddr().(*net.UDPAddr).AddrPort().Port()

	listen := directListenPacket
	t.Cleanup(func() { directListenPacket = listen })
	var asked []netip.AddrPort
	directListenPacket = func(ctx context.Context, packetDialer dialer.Dialer, remote netip.AddrPort) (net.PacketConn, error) {
		asked = append(asked, remote)
		if len(asked) == 1 {
			return colliding, nil
		}
		return listen(ctx, packetDialer, remote)
	}

	metadata := &C.Metadata{
		NetWork: C.UDP,
		SrcIP:   netip.MustParseAddr("198.18.0.1"),
		SrcPort: sourcePort,
		DstIP:   netip.MustParseAddr("192.0.2.1"),
		DstPort: 53,
	}
	pc, err := NewDirect().ListenPacketContext(context.Background(), metadata)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	addr := pc.LocalAddr()
	if wrapped, ok := addr.(interface{ RawAddr() net.Addr }); ok {
		addr = wrapped.RawAddr()
	}
	if got := addr.(*net.UDPAddr).AddrPort().Port(); got == sourcePort {
		t.Fatalf("the session's socket has the session's own source port %d: what is written back "+
			"to the app once it closes is relayed out again, for ever", got)
	}
	if len(asked) != 2 {
		t.Fatalf("listened %d times, want twice: once, and again past the colliding port", len(asked))
	}
	physical := netip.MustParseAddrPort("127.0.0.1:53")
	for i, remote := range asked {
		if remote != physical {
			t.Errorf("listen %d was toward %s, want the physical %s", i+1, remote, physical)
		}
	}
	if _, err := colliding.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(physical)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the colliding socket is still open after the session listened (write: %v)", err)
	}
}
