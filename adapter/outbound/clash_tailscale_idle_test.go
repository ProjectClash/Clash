//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	C "github.com/ProjectClash/Clash/constant"

	"github.com/metacubex/tailscale/ipn"
	D "github.com/miekg/dns"
)

// No external control server, real credentials or state writes in these tests.
func idleTail(t *testing.T, seconds int) (*Tailscale, C.ProxyAdapter) {
	t.Helper()
	node, err := NewTailscale(TailscaleOption{Name: t.Name(), IdleSessionTimeout: seconds, StateDir: "idle-test"})
	if err != nil {
		t.Fatal(err)
	}
	wrapped := NewAutoCloseProxyAdapter(node)
	t.Cleanup(func() { _ = wrapped.Close() })
	if node.current != nil {
		t.Fatal("configuration started a session")
	}
	return node, wrapped
}

func TestTailscaleIdleOption(t *testing.T) {
	for _, o := range []TailscaleOption{{IdleSessionTimeout: -1}, {IdleSessionTimeout: 120, Ephemeral: true}} {
		if n, err := NewTailscale(o); err == nil {
			_ = n.Close()
			t.Fatalf("invalid idle option accepted: %+v", o)
		}
	}
	n, p := idleTail(t, 0)
	n.current = n.newSession()
	n.use.dial(context.Background())()
	if ReleaseUserSessionIfIdle(p, time.Now().Add(24*time.Hour), time.Second) || n.current == nil {
		t.Fatal("default must stay connected")
	}
}

func TestTailscaleIdleUsesLastCloseAndLocalTimeout(t *testing.T) {
	n, p := idleTail(t, 300)
	n.current = n.newSession()
	u := &n.use
	finish := u.dial(probeKind())
	if ReleaseUserSessionIfIdle(p, time.Now().Add(time.Hour), 0) {
		t.Fatal("released while dialing")
	}
	finish()
	if ReleaseProbedSession(p) {
		t.Fatal("probe bypassed the configured grace")
	}
	opened, _ := wrappedKeeping(nil)
	c := dialed(t, opened, context.Background())
	u.opened(c)
	if ReleaseUserSessionIfIdle(p, time.Now().Add(time.Hour), 0) {
		t.Fatal("released live connection")
	}
	_ = c.Close()
	if ReleaseUserSessionIfIdle(p, u.lastActive.Add(300*time.Second-time.Nanosecond), 30*time.Second) {
		t.Fatal("generic threshold won")
	}
	if !ReleaseUserSessionIfIdle(p, u.lastActive.Add(300*time.Second), 30*time.Second) {
		t.Fatal("did not release at local threshold")
	}
	if ReleaseUserSessionIfIdle(p, time.Now().Add(time.Hour), 0) {
		t.Fatal("duplicate release")
	}
}

func TestTailscaleIdleTracksDNSAndRecoversFromFailedStart(t *testing.T) {
	n, p := idleTail(t, 1)
	s := n.newSession()
	n.current = s
	// Simulate one slow failed start. No TCP or UDP call sets the usage bit.
	gate, started := make(chan struct{}), make(chan struct{})
	failure := errors.New("test start failure")
	go s.startOnce.Do(func() { close(started); <-gate; s.startErr = failure })
	<-started
	result := make(chan error, 1)
	go func() {
		msg := new(D.Msg)
		msg.SetQuestion("home.example.ts.net.", D.TypeA)
		_, err := (tailscaleDNSTransport{tailscale: n}).ExchangeContext(context.Background(), msg)
		result <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !sessionDialing(p) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	busy := sessionDialing(p)
	released := ReleaseUserSessionIfIdle(p, time.Now().Add(time.Hour), time.Second)
	close(gate)
	if err := <-result; !busy || released || !errors.Is(err, failure) {
		t.Fatalf("busy=%v released=%v err=%v", busy, released, err)
	}
	if ReleaseUserSessionIfIdle(p, n.use.lastActive, 0) {
		t.Fatal("DNS did not reset grace")
	}
	if !ReleaseUserSessionIfIdle(p, n.use.lastActive.Add(time.Second), time.Minute) {
		t.Fatal("failed DNS-only session stuck")
	}
	n.mu.Lock()
	if n.current != nil {
		t.Error("failed instance was retained")
	}
	n.mu.Unlock()
}

func TestTailscaleIdleKeepsPendingLogin(t *testing.T) {
	backend, watch, _ := startLoginWatch(t, "https://control.example.net")
	bus := backend.nextBus(t)
	n, p := idleTail(t, 1)
	n.current = n.newSession()
	n.use.dial(context.Background())()
	for _, state := range []ipn.State{ipn.NeedsLogin, ipn.NeedsMachineAuth, ipn.Running} {
		backend.set(state, "")
		bus.deliver(t, ipn.Notify{State: loginState(state)})
		n.current.login.pending.Store(watch.pending.Load())
		if got := ReleaseUserSessionIfIdle(p, time.Now().Add(time.Hour), 0); got != (state == ipn.Running) {
			t.Fatalf("state=%v released=%t", state, got)
		}
	}
}

func TestTailscaleIdleSlowShutdownRespectsContextAndFinalClose(t *testing.T) {
	n, p := idleTail(t, 2)
	s := n.newSession()
	n.current = s
	// Hold the old instance's shutdown to check that the sweep can return.
	started, gate := make(chan struct{}), make(chan struct{})
	go s.startOnce.Do(func() { close(started); <-gate })
	<-started
	var once sync.Once
	unblock := func() { once.Do(func() { close(gate) }) }
	defer unblock()
	n.use.dial(context.Background())()
	answer := make(chan bool, 1)
	go func() { answer <- ReleaseUserSessionIfIdle(p, time.Now().Add(time.Hour), time.Second) }()
	select {
	case ok := <-answer:
		if !ok {
			t.Fatal("release not scheduled")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a slow shutdown blocked the shared sweep")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := n.session(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait for state dir returned %v", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- p.Close() }()
	select {
	case <-closed:
		t.Fatal("Close returned before shutdown")
	case <-time.After(15 * time.Millisecond):
	}
	unblock()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("stuck on close")
	}
	if _, err := n.session(context.Background()); !errors.Is(err, errOutboundClosed) {
		t.Fatalf("session survived close: %v", err)
	}
}
