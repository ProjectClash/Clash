//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"

	"github.com/ProjectClash/Clash/log"
)

func (t *Tailscale) sessionUsage() *sessionUse { return &t.use }

func (t *Tailscale) session(ctx context.Context) (*tailscaleSession, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return nil, errOutboundClosed
		}
		if done := t.closing; done != nil {
			// The old server still owns the state directory.
			t.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-done:
				continue
			}
		}
		if t.current == nil {
			t.current = t.newSession()
		}
		s := t.current
		t.mu.Unlock()
		return s, s.ensureStarted(ctx)
	}
}

// On a cold start the initial notification can still be NeedsLogin or
// Starting. UDP needs a source IP and MagicDNS needs the first network map.
// Use the same running-state barrier as TCP for opt-in restarts.
func (t *Tailscale) readySession(ctx context.Context) (*tailscaleSession, error) {
	s, err := t.session(ctx)
	if err == nil && t.use.idlePeriod > 0 {
		_, err = s.server.Netstack(ctx)
	}
	return s, err
}

// ReleaseSessions is called with sessionUse.mu held after all dials,
// connections and DNS exchanges have finished. Never block the shared
// session sweep on a potentially slow tsnet shutdown.
func (t *Tailscale) ReleaseSessions() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.current
	if t.use.idlePeriod == 0 || t.closed || s == nil || s.login.pending.Load() {
		return false
	}
	done := make(chan struct{})
	t.current, t.closing = nil, done
	go func() {
		if err := s.close(); err != nil {
			log.Warnln("[Tailscale](%s) idle shutdown failed: %v", t.Name(), err)
		}
		t.mu.Lock()
		t.closing = nil
		close(done)
		t.mu.Unlock()
	}()
	return true
}

func (s *tailscaleSession) close() error {
	s.cancel()
	// tsnet forbids Close before or concurrently with Start.
	s.startOnce.Do(func() { s.startErr = errOutboundClosed })
	if s.serverStarted {
		return s.server.Close()
	}
	return nil
}

func (t *Tailscale) Close() error {
	t.mu.Lock()
	t.closed = true
	s, done := t.current, t.closing
	t.current = nil
	t.mu.Unlock()
	if t.unregisterDNSResolver != nil {
		t.unregisterDNSResolver()
	}
	if done != nil {
		<-done
	}
	if s != nil {
		return s.close()
	}
	return nil
}
