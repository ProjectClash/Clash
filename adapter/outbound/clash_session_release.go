package outbound

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/ProjectClash/Clash/common/net"
	"github.com/ProjectClash/Clash/component/dialer"
	C "github.com/ProjectClash/Clash/constant"
)

// The tunnel can resume before its next idle sweep. Check on the first
// dial so Wake does not have to walk the proxy list or close live streams.
type hysteria2ResumeCheck struct {
	idle   time.Duration
	cutoff atomic.Int64
}

var hysteria2Resume atomic.Pointer[hysteria2ResumeCheck]

// SetHysteria2ResumeIdle enables the check for the lifetime of a mobile
// tunnel. Passing zero also discards any wake from the previous tunnel.
func SetHysteria2ResumeIdle(idle time.Duration) {
	if idle <= 0 {
		hysteria2Resume.Store(nil)
		return
	}
	hysteria2Resume.Store(&hysteria2ResumeCheck{idle: idle})
}

// MarkHysteria2Wake records which sessions were already idle at wake.
func MarkHysteria2Wake() {
	if check := hysteria2Resume.Load(); check != nil {
		check.cutoff.Store(time.Now().Add(-check.idle).UnixNano())
	}
}

func (check *hysteria2ResumeCheck) expired(last, now int64, elapsed time.Duration) bool {
	wall := time.Duration(now - last)
	if wall < check.idle {
		return false
	}
	if cutoff := check.cutoff.Load(); cutoff != 0 && last <= cutoff && cutoff < now {
		return true
	}
	// The monotonic clock can stop during sleep. If Wake was missed,
	// look for a full idle period of missing time. A forward clock
	// adjustment can produce the same gap.
	return wall-elapsed >= check.idle
}

type sessionUse struct {
	mu         sync.Mutex
	dialing    int
	conns      int
	open       bool
	userOpened bool
	lastActive time.Time
	node       *catalogNode
}

func sessionUseFor(adapter ProxyAdapter) *sessionUse {
	if node, ok := adapter.(*catalogNode); ok {
		node.use.node = node
		return &node.use
	}
	return &sessionUse{}
}

func (u *sessionUse) mayBeIdle() {
	if u.node != nil {
		u.node.afterUse()
	}
}

func (u *sessionUse) dial(ctx context.Context) func() {
	return u.dialOn(ctx, nil)
}

func (u *sessionUse) dialOn(ctx context.Context, p *autoCloseProxyAdapter) func() {
	probe := dialer.DialKindOf(ctx) == dialer.DialKindProbe
	u.mu.Lock()
	// Check before this dial refreshes lastActive. The sweep and concurrent
	// TCP and UDP callers all use this same lock and the same release guards.
	now := time.Now()
	if check := hysteria2Resume.Load(); check != nil && u.open && p != nil && p.Type() == C.Hysteria2 &&
		check.expired(u.lastActive.UnixNano(), now.UnixNano(), now.Sub(u.lastActive)) {
		if _, resetter, ok := releasable(p); ok {
			u.releaseLocked(p.ProxyAdapter, resetter)
		}
	}
	u.dialing++
	u.open = true
	if !probe {
		u.userOpened = true
	}
	u.lastActive = now
	u.mu.Unlock()
	return func() {
		u.mu.Lock()
		u.dialing--
		u.lastActive = time.Now()
		u.mu.Unlock()
		u.mayBeIdle()
	}
}

func (p *autoCloseProxyAdapter) dialing(ctx context.Context) func() {
	if dials, ok := ctx.Value(probeDialsKey{}).(*probeDials); ok {
		dials.note(p)
	}
	return p.use.dialOn(ctx, p)
}

type probeDialsKey struct{}

type probeDials struct {
	mu    sync.Mutex
	nodes []C.ProxyAdapter
}

func (d *probeDials) note(node C.ProxyAdapter) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, seen := range d.nodes {
		if seen == node {
			return
		}
	}
	d.nodes = append(d.nodes, node)
}

func WithProbeDials(ctx context.Context) context.Context {
	return context.WithValue(ctx, probeDialsKey{}, &probeDials{})
}

func ProbeDialed(ctx context.Context) []C.ProxyAdapter {
	dials, ok := ctx.Value(probeDialsKey{}).(*probeDials)
	if !ok {
		return nil
	}
	dials.mu.Lock()
	defer dials.mu.Unlock()
	return append([]C.ProxyAdapter(nil), dials.nodes...)
}

type connClosing interface {
	onClose(closed func())
}

func (u *sessionUse) opened(c any) {
	u.mu.Lock()
	u.conns++
	u.mu.Unlock()
	hook, ok := c.(connClosing)
	if !ok {
		return
	}
	var once sync.Once
	hook.onClose(func() {
		once.Do(func() {
			u.mu.Lock()
			u.conns--
			u.lastActive = time.Now()
			u.mu.Unlock()
			u.mayBeIdle()
		})
	})
}

func (c *conn) onClose(closed func()) {
	c.ExtendedConn = &closingConn{ExtendedConn: c.ExtendedConn, closed: closed}
}

func (c *packetConn) onClose(closed func()) {
	c.EnhancePacketConn = &closingPacketConn{EnhancePacketConn: c.EnhancePacketConn, closed: closed}
}

type closingConn struct {
	N.ExtendedConn
	closed func()
}

func (c *closingConn) Close() error {
	defer c.closed()
	return c.ExtendedConn.Close()
}

func (c *closingConn) Upstream() any           { return c.ExtendedConn }
func (c *closingConn) ReaderReplaceable() bool { return true }
func (c *closingConn) WriterReplaceable() bool { return true }

type closingPacketConn struct {
	N.EnhancePacketConn
	closed func()
}

func (c *closingPacketConn) Close() error {
	defer c.closed()
	return c.EnhancePacketConn.Close()
}

func (c *closingPacketConn) Upstream() any           { return c.EnhancePacketConn }
func (c *closingPacketConn) ReaderReplaceable() bool { return true }
func (c *closingPacketConn) WriterReplaceable() bool { return true }

type SessionReleaser interface {
	ReleaseSessions() bool
}

func (u *sessionUse) inUse() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.dialing > 0 || u.conns > 0
}

func (u *sessionUse) release(node C.ProxyAdapter, resetter NetworkResetter, allowed func() bool) bool {
	defer u.mayBeIdle()
	u.mu.Lock()
	defer u.mu.Unlock()
	if !allowed() {
		return false
	}
	return u.releaseLocked(node, resetter)
}

func (u *sessionUse) releaseLocked(node C.ProxyAdapter, resetter NetworkResetter) bool {
	if !u.open || u.dialing > 0 || u.conns > 0 {
		return false
	}
	if releaser, ok := node.(SessionReleaser); ok {
		if !releaser.ReleaseSessions() {
			return false
		}
	} else {
		resetter.ResetNetwork()
	}
	u.open, u.userOpened = false, false
	return true
}

func releasable(a C.ProxyAdapter) (*autoCloseProxyAdapter, NetworkResetter, bool) {
	wrapped, ok := a.(*autoCloseProxyAdapter)
	if !ok {
		return nil, nil, false
	}
	if node, ok := wrapped.ProxyAdapter.(*catalogNode); ok {
		return wrapped, node, node.keepsSessions()
	}
	resetter, ok := wrapped.ProxyAdapter.(NetworkResetter)
	ok = ok && keepsOwnSessions(wrapped.ProxyAdapter) && !resetOnlyOnNetworkChange(wrapped.ProxyAdapter)
	if !ok {
		_, ok = wrapped.ProxyAdapter.(SessionReleaser)
	}
	return wrapped, resetter, ok
}

func ReleaseProbedSession(a C.ProxyAdapter) bool {
	wrapped, resetter, ok := releasable(a)
	if !ok {
		return false
	}
	return wrapped.use.release(wrapped.ProxyAdapter, resetter, func() bool {
		return !wrapped.use.userOpened
	})
}

func ReleaseUserSessionIfIdle(a C.ProxyAdapter, now time.Time, idle time.Duration) bool {
	wrapped, resetter, ok := releasable(a)
	if !ok {
		return false
	}
	return wrapped.use.release(wrapped.ProxyAdapter, resetter, func() bool {
		return now.Sub(wrapped.use.lastActive) >= idle
	})
}

func sessionDialing(a C.ProxyAdapter) bool {
	wrapped, ok := a.(*autoCloseProxyAdapter)
	if !ok {
		return false
	}
	wrapped.use.mu.Lock()
	defer wrapped.use.mu.Unlock()
	return wrapped.use.dialing > 0
}
