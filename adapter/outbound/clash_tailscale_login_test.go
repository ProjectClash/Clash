//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/tailscale/client/local"
	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/types/empty"
)

func TestALoginLinkIsTheBackendsOwnWhileItNeedsLogin(t *testing.T) {
	const control = "https://control.example.net"
	backend, watch, _ := startLoginWatch(t, control)
	bus := backend.nextBus(t)

	a := "https://control.example.net/register/aaaa"
	backend.set(ipn.NeedsLogin, a)
	bus.deliver(t, ipn.Notify{State: loginState(ipn.NeedsLogin), BrowseToURL: &a})
	if got := watch.URL(); got != a {
		t.Fatalf("a backend that needs a login and holds a link: listed %q", got)
	}

	backend.set(ipn.NeedsLogin, "")
	bus.deliver(t, ipn.Notify{LoginFinished: &empty.Message{}})
	if got := watch.URL(); got != "" {
		t.Fatalf("a finished login still lists %q", got)
	}

	backend.set(ipn.Running, "")
	bus.deliver(t, ipn.Notify{State: loginState(ipn.Running)})
	if got := watch.URL(); got != "" {
		t.Fatalf("a running backend lists %q", got)
	}

	popped := "https://control.example.net/admin/machines"
	bus.deliver(t, ipn.Notify{BrowseToURL: &popped})
	if got := watch.URL(); got != "" {
		t.Fatalf("a page the control popped on a running backend is listed as a login link: %q", got)
	}

	b := "https://control.example.net/register/bbbb"
	backend.set(ipn.NeedsLogin, b)
	bus.deliver(t, ipn.Notify{State: loginState(ipn.NeedsLogin)})
	bus.deliver(t, ipn.Notify{BrowseToURL: &b})
	if got := watch.URL(); got != b {
		t.Fatalf("a backend that needs a login again: listed %q, want its new link", got)
	}

	odd := "ftp://control.example.net/register/cccc"
	backend.set(ipn.NeedsLogin, odd)
	bus.deliver(t, ipn.Notify{State: loginState(ipn.NeedsLogin), BrowseToURL: &odd})
	if got := watch.URL(); got != "" {
		t.Fatalf("a link of a scheme tsnet refuses is listed: %q", got)
	}
}

func TestALoginWatchFollowsTheBusAgainWhenItEndsUnasked(t *testing.T) {
	const control = "https://control.example.net"
	backend, watch, stop := startLoginWatch(t, control)
	bus := backend.nextBus(t)

	a := "https://control.example.net/register/aaaa"
	backend.set(ipn.NeedsLogin, a)
	bus.deliver(t, ipn.Notify{State: loginState(ipn.NeedsLogin), BrowseToURL: &a})
	if got := watch.URL(); got != a {
		t.Fatalf("listed %q, want %q", got, a)
	}

	d := "https://control.example.net/register/dddd"
	backend.set(ipn.NeedsLogin, d)
	bus.end()
	again := backend.nextBus(t)
	again.deliver(t, ipn.Notify{State: loginState(ipn.NeedsLogin), BrowseToURL: &d})
	if got := watch.URL(); got != d {
		t.Fatalf("after the bus ended unasked: listed %q, want the replayed %q", got, d)
	}

	stop()
	if got := watch.URL(); got != "" {
		t.Fatalf("a node whose context ended lists %q", got)
	}
}

func TestALoginLinkFollowsTheBackendWithoutANotification(t *testing.T) {
	const control = "https://control.example.net"
	backend, watch, _ := startLoginWatch(t, control)
	bus := backend.nextBus(t)

	a := "https://control.example.net/register/aaaa"
	backend.set(ipn.NeedsLogin, a)
	bus.deliver(t, ipn.Notify{State: loginState(ipn.NeedsLogin), BrowseToURL: &a})
	if got := watch.URL(); got != a {
		t.Fatalf("listed %q, want %q", got, a)
	}

	backend.set(ipn.NeedsLogin, "ftp://control.example.net/register/bbbb")
	waitLoginURL(t, watch, "", "a link the backend replaced, unannounced, with one tsnet refuses")

	c := "https://control.example.net/register/cccc"
	backend.set(ipn.NeedsLogin, c)
	bus.deliver(t, ipn.Notify{State: loginState(ipn.NeedsLogin), BrowseToURL: &c})
	if got := watch.URL(); got != c {
		t.Fatalf("listed %q, want %q", got, c)
	}
	d := "https://control.example.net/register/dddd"
	backend.set(ipn.NeedsLogin, d)
	waitLoginURL(t, watch, d, "a link the backend replaced, unannounced, with another it would hand a client")
}

func TestALoginLinkIsSettledAgainAfterAFailedRead(t *testing.T) {
	const control = "https://control.example.net"
	backend, watch, _ := startLoginWatch(t, control)
	bus := backend.nextBus(t)

	a := "https://control.example.net/register/aaaa"
	backend.set(ipn.NeedsLogin, a)
	backend.failReads(1)
	bus.deliver(t, ipn.Notify{State: loginState(ipn.NeedsLogin), BrowseToURL: &a})
	if left := backend.failuresLeft(); left != 0 {
		t.Fatalf("the notification's read did not meet the failure (%d left)", left)
	}
	waitLoginURL(t, watch, a, "the link of a backend whose first read failed")
}

func TestAFinishedLoginWhoseReadFailedIsReadAgain(t *testing.T) {
	const control = "https://control.example.net"
	backend, watch, _ := startLoginWatchEvery(t, control, time.Second)
	bus := backend.nextBus(t)

	a := "https://control.example.net/register/aaaa"
	backend.set(ipn.NeedsLogin, a)
	bus.deliver(t, ipn.Notify{State: loginState(ipn.NeedsLogin), BrowseToURL: &a})
	if got := watch.URL(); got != a {
		t.Fatalf("listed %q, want %q", got, a)
	}

	backend.set(ipn.NeedsLogin, "")
	backend.failReads(1)
	bus.deliver(t, ipn.Notify{LoginFinished: &empty.Message{}})
	if left := backend.failuresLeft(); left != 0 {
		t.Fatalf("the finished login's read did not meet the failure (%d left)", left)
	}
	if got := watch.URL(); got != a {
		t.Fatalf("a read that failed changed the link to %q; it knows nothing new", got)
	}
	waitLoginURLWithin(t, watch, "", "a finished login whose read failed once", 4*time.Second)
}

func TestTheBackendIsNotReadAgainOnceTheLinkIsGone(t *testing.T) {
	const control = "https://control.example.net"
	backend, watch, _ := startLoginWatch(t, control)
	bus := backend.nextBus(t)

	a := "https://control.example.net/register/aaaa"
	backend.set(ipn.NeedsLogin, a)
	bus.deliver(t, ipn.Notify{State: loginState(ipn.NeedsLogin), BrowseToURL: &a})
	if got := watch.URL(); got != a {
		t.Fatalf("listed %q, want %q", got, a)
	}

	backend.set(ipn.NeedsLogin, "")
	bus.deliver(t, ipn.Notify{LoginFinished: &empty.Message{}})
	if got := watch.URL(); got != "" {
		t.Fatalf("a finished login still lists %q", got)
	}
	reads := backend.readCount()
	time.Sleep(10 * 20 * time.Millisecond)
	if more := backend.readCount() - reads; more != 0 {
		t.Fatalf("the backend was read %d more times after the link was settled gone", more)
	}
}

func TestTheLoginWatchReadsTheBackendWithoutAuthDiscovery(t *testing.T) {
	dialed := 0
	shared := &local.Client{Dial: func(context.Context, string, string) (net.Conn, error) {
		dialed++
		return nil, errors.New("the stand-in listener")
	}}
	lc := loginClient(shared)
	if lc == shared {
		t.Fatal("the watcher reads through the node's shared client")
	}
	if !lc.OmitAuth {
		t.Fatal("the watcher's client looks for an auth token before every request")
	}
	if shared.OmitAuth {
		t.Fatal("the node's shared client was changed")
	}
	if lc.Dial == nil {
		t.Fatal("the watcher's client has no dial of its own")
	}
	_, _ = lc.Dial(context.Background(), "tcp", "local-tailscaled.sock:80")
	if dialed != 1 {
		t.Fatalf("the watcher's client dialled tsnet's listener %d times, want through it once", dialed)
	}
}

func TestALoginLinkIsOneTsnetWouldHandAClient(t *testing.T) {
	t.Setenv("TS_CONTROL_URL", "")
	needs := ipn.NeedsLogin.String()
	for _, c := range []struct {
		control, state, link string
		listed               bool
	}{
		{"https://control.example.net", needs, "https://control.example.net/register/a", true},
		{"http://127.0.0.1:8080", needs, "http://127.0.0.1:8080/register/a", true},
		{"https://control.example.net", needs, "http://control.example.net/register/a", false},
		{"https://control.example.net", needs, "javascript:alert(1)", false},
		{"https://control.example.net", needs, "", false},
		{"https://control.example.net", ipn.Running.String(), "https://control.example.net/register/a", false},
		{"https://control.example.net", ipn.Starting.String(), "https://control.example.net/register/a", false},
		{"", needs, "https://login.tailscale.com/a/abcdef", true},
		{"", needs, "https://control.example.net/register/a", false},
		{"https://controlplane.tailscale.com", needs, "https://tailscale.com.example.net/a/abcdef", false},
	} {
		link, listed := loginLink(c.control, c.state, c.link)
		if listed != c.listed || (listed && link != c.link) {
			t.Errorf("control %q, state %s, link %q: listed %v %q, want %v", c.control, c.state, c.link, listed, link, c.listed)
		}
	}
}

func loginState(s ipn.State) *ipn.State { return &s }

type loginBackendForTest struct {
	mu       sync.Mutex
	state    ipn.State
	authURL  string
	failures int
	reads    int
	buses    chan *loginBusForTest
}

func (b *loginBackendForTest) failuresLeft() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.failures
}

func (b *loginBackendForTest) readCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.reads
}

func (b *loginBackendForTest) failReads(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures = n
}

func (b *loginBackendForTest) set(state ipn.State, authURL string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.state, b.authURL = state, authURL
}

func (b *loginBackendForTest) status(context.Context) (string, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reads++
	if b.failures > 0 {
		b.failures--
		return "", "", errors.New("the backend did not answer")
	}
	return b.state.String(), b.authURL, nil
}

func (b *loginBackendForTest) subscribe(ctx context.Context) (loginBus, error) {
	bus := &loginBusForTest{ctx: ctx, notes: make(chan ipn.Notify), ended: make(chan struct{})}
	b.buses <- bus
	return bus, nil
}

func (b *loginBackendForTest) nextBus(t *testing.T) *loginBusForTest {
	t.Helper()
	select {
	case bus := <-b.buses:
		return bus
	case <-time.After(5 * time.Second):
		t.Fatal("the watcher did not follow the bus within 5 s")
		return nil
	}
}

type loginBusForTest struct {
	ctx   context.Context
	notes chan ipn.Notify
	once  sync.Once
	ended chan struct{}
}

func (b *loginBusForTest) Next() (ipn.Notify, error) {
	select {
	case n := <-b.notes:
		return n, nil
	case <-b.ended:
		return ipn.Notify{}, io.EOF
	case <-b.ctx.Done():
		return ipn.Notify{}, b.ctx.Err()
	}
}

func (b *loginBusForTest) Close() error {
	b.end()
	return nil
}

func (b *loginBusForTest) end() { b.once.Do(func() { close(b.ended) }) }

func (b *loginBusForTest) deliver(t *testing.T, n ipn.Notify) {
	t.Helper()
	for _, note := range []ipn.Notify{n, {Version: "settled"}, {Version: "settled"}} {
		select {
		case b.notes <- note:
		case <-time.After(5 * time.Second):
			t.Fatal("the watcher did not read the bus within 5 s")
		}
	}
}

func waitLoginURL(t *testing.T, watch *loginWatch, want, what string) {
	t.Helper()
	waitLoginURLWithin(t, watch, want, what, 2*time.Second)
}

func waitLoginURLWithin(t *testing.T, watch *loginWatch, want, what string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		got := watch.URL()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: listed %q %s on, want %q", what, got, within, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func startLoginWatch(t *testing.T, control string) (*loginBackendForTest, *loginWatch, func()) {
	t.Helper()
	return startLoginWatchEvery(t, control, 20*time.Millisecond)
}

func startLoginWatchEvery(t *testing.T, control string, recheck time.Duration) (*loginBackendForTest, *loginWatch, func()) {
	t.Helper()
	backend := &loginBackendForTest{state: ipn.NoState, buses: make(chan *loginBusForTest, 8)}
	watch := &loginWatch{retry: 10 * time.Millisecond, recheck: recheck}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		watch.watch(ctx, control, backend.subscribe, backend.status)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("the watcher did not return within 5 s of its context ending")
			}
		})
	}
	t.Cleanup(stop)
	return backend, watch, stop
}
