package clash

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ProjectClash/Clash/adapter/outbound"
	C "github.com/ProjectClash/Clash/constant"
)

type wakeOutbound struct {
	*outbound.Direct
	kind   C.AdapterType
	resets atomic.Int32
}

func (p *wakeOutbound) Type() C.AdapterType { return p.kind }
func (p *wakeOutbound) ResetNetwork()       { p.resets.Add(1) }

func (p *wakeOutbound) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	local, remote := net.Pipe()
	_ = remote.Close()
	return outbound.NewConn(local, p), nil
}

func TestWakeBeforeNextSessionSweep(t *testing.T) {
	for _, tc := range []struct {
		name     string
		profile  runtimeProfile
		kind     C.AdapterType
		idle     time.Duration
		keepOpen bool
		want     int32
	}{
		{"expired", runtimeProfileIOSPacketTunnel, C.Hysteria2, sessionIdlePeriod, false, 1},
		{"tvOS", runtimeProfileTVOSPacketTunnel, C.Hysteria2, time.Hour, false, 1},
		{"recent", runtimeProfileIOSPacketTunnel, C.Hysteria2, sessionIdlePeriod - time.Second, false, 0},
		{"streaming", runtimeProfileIOSPacketTunnel, C.Hysteria2, time.Hour, true, 0},
		{"other protocol", runtimeProfileIOSPacketTunnel, C.Tuic, time.Hour, false, 0},
		{"macOS", runtimeProfileMacOSPacketTunnel, C.Hysteria2, time.Hour, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withRuntimeProfile(t, tc.profile)
			synctest.Test(t, func(t *testing.T) {
				p := &wakeOutbound{Direct: outbound.NewDirect(), kind: tc.kind}
				node := outbound.NewAutoCloseProxyAdapter(p)
				dial := func() C.Conn {
					c, err := node.DialContext(context.Background(), &C.Metadata{})
					if err != nil {
						t.Fatal(err)
					}
					return c
				}
				first := dial()
				if tc.keepOpen {
					defer first.Close()
				} else {
					_ = first.Close()
				}
				// No sweep ran while the extension was suspended.
				time.Sleep(tc.idle)
				service := &BoxService{platform: &recordingPlatform{}}
				service.startSessionSweepLocked()
				defer service.stopSessionSweepLocked()
				service.Wake()
				if p.resets.Load() != 0 {
					t.Fatal("wake itself reset the session")
				}
				_ = dial().Close()
				_ = dial().Close()
				if got := p.resets.Load(); got != tc.want {
					t.Fatalf("session resets = %d, want %d", got, tc.want)
				}
			})
		})
	}
}
