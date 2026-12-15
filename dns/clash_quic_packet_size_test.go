package dns

import (
	"context"
	"testing"
	"time"

	"github.com/ProjectClash/Clash/common/quicpacket/quicpackettest"

	D "github.com/miekg/dns"
)

func TestDoQSendsAndAdvertises1200AndDoesNotProbe(t *testing.T) {
	server := quicpackettest.Start(t)
	doq := newDoQ(server.Addr.String(), nil, map[string]string{"skip-cert-verify": "true"}, nil, "")
	t.Cleanup(func() { _ = doq.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		m := new(D.Msg)
		m.SetQuestion("example.com.", D.TypeA)
		_, _ = doq.ExchangeContext(ctx, m)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	advertised := server.Advertised(t, 5*time.Second)
	time.Sleep(500 * time.Millisecond)
	if advertised != 1200 {
		t.Errorf("DoQ advertises a max_udp_payload_size of %d, want 1200", advertised)
	}
	if largest := server.LargestDatagram(); largest > 1200 {
		t.Errorf("DoQ sent a %d-byte datagram, want none over 1200", largest)
	}
}
