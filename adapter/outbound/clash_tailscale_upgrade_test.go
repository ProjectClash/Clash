//go:build with_gvisor && !no_tailscale

package outbound

import (
	"strings"
	"testing"

	ts "github.com/metacubex/tailscale"
	"github.com/metacubex/tailscale/hostinfo"
)

func TestClashTailscaleVersionAndHooks(t *testing.T) {
	if got := strings.TrimSpace(ts.VersionDotTxt); got != "1.106.4" {
		t.Fatalf("tailscale VersionDotTxt = %q, want %q", got, "1.106.4")
	}

	hi := hostinfo.New()
	if !strings.HasPrefix(hi.IPNVersion, "1.106.4-") {
		t.Fatalf("hostinfo.IPNVersion = %q, want prefix %q", hi.IPNVersion, "1.106.4-")
	}

	out, err := NewTailscale(TailscaleOption{
		Name:     "ts-test",
		Hostname: "clash-test",
		StateDir: "tailscale-test",
	})
	if err != nil {
		t.Fatalf("NewTailscale: %v", err)
	}
	defer out.Close()

	if out.server == nil {
		t.Fatal("tsnet.Server is nil")
	}
	if out.server.SystemDialer == nil {
		t.Fatal("tsnet.Server.SystemDialer is nil")
	}
	if out.server.SystemPacketListener == nil {
		t.Fatal("tsnet.Server.SystemPacketListener is nil")
	}
	if out.server.LookupHook == nil {
		t.Fatal("tsnet.Server.LookupHook is nil")
	}
}
