//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/metacubex/tailscale/client/local"
	"github.com/metacubex/tailscale/ipn"
)

type loginWatch struct {
	link    atomic.Pointer[string]
	pending atomic.Bool
	retry   time.Duration
	recheck time.Duration
}

const (
	loginRetryFirst = time.Second
	loginRetryCap   = 30 * time.Second
	loginRecheck    = 2 * time.Second
)

type loginBus interface {
	Next() (ipn.Notify, error)
	Close() error
}

type loginStatus func(ctx context.Context) (state string, authURL string, err error)

func (t *tailscaleSession) watchLogin() {
	shared, err := t.server.LocalClient()
	if err != nil {
		return
	}
	lc := loginClient(shared)
	subscribe := func(ctx context.Context) (loginBus, error) {
		return lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	}
	status := func(ctx context.Context) (string, string, error) {
		st, err := lc.StatusWithoutPeers(ctx)
		if err != nil {
			return "", "", err
		}
		return st.BackendState, st.AuthURL, nil
	}
	t.login.watch(t.ctx, t.option.ControlURL, subscribe, status)
}

func loginClient(shared *local.Client) *local.Client {
	return &local.Client{Dial: shared.Dial, OmitAuth: true}
}

func (w *loginWatch) URL() string {
	if link := w.link.Load(); link != nil {
		return *link
	}
	return ""
}

func (w *loginWatch) watch(ctx context.Context, control string, subscribe func(context.Context) (loginBus, error), status loginStatus) {
	defer w.link.Store(nil)
	first := w.retry
	if first <= 0 {
		first = loginRetryFirst
	}
	wait := first
	for ctx.Err() == nil {
		if bus, err := subscribe(ctx); err == nil {
			if w.follow(ctx, control, bus, status) {
				wait = first
			}
			_ = bus.Close()
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if wait *= 2; wait > loginRetryCap {
			wait = loginRetryCap
		}
	}
}

func (w *loginWatch) follow(ctx context.Context, control string, bus loginBus, status loginStatus) (delivered bool) {
	notes := make(chan ipn.Notify)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for {
			n, err := bus.Next()
			if err != nil {
				return
			}
			select {
			case notes <- n:
			case <-ctx.Done():
				return
			}
		}
	}()
	recheck := w.recheck
	if recheck <= 0 {
		recheck = loginRecheck
	}
	unsettled := false
	settle := func() {
		state, authURL, err := status(ctx)
		if unsettled = err != nil; unsettled {
			return
		}
		w.pending.Store(state == ipn.NeedsLogin.String() || state == ipn.NeedsMachineAuth.String())
		if link, ok := loginLink(control, state, authURL); ok {
			w.link.Store(&link)
		} else {
			w.link.Store(nil)
		}
	}
	var again *time.Timer
	var againC <-chan time.Time
	disarm := func() {
		if again != nil {
			again.Stop()
			again, againC = nil, nil
		}
	}
	defer disarm()
	read := func() {
		disarm()
		settle()
		if unsettled || w.link.Load() != nil {
			again = time.NewTimer(recheck)
			againC = again.C
		}
	}
	for {
		select {
		case n := <-notes:
			delivered = true
			if n.State != nil || n.BrowseToURL != nil || n.LoginFinished != nil {
				read()
			}
		case <-againC:
			again, againC = nil, nil
			read()
		case <-ended:
			return delivered
		case <-ctx.Done():
			return delivered
		}
	}
}

func loginLink(control, state, authURL string) (string, bool) {
	if state != ipn.NeedsLogin.String() || authURL == "" {
		return "", false
	}
	u, err := url.Parse(authURL)
	if err != nil {
		return "", false
	}
	server := control
	if server == "" {
		server = os.Getenv("TS_CONTROL_URL")
	}
	if server == "" {
		server = ipn.DefaultControlURL
	}
	if ipn.IsLoginServerSynonym(server) {
		if host := u.Hostname(); host != "tailscale.com" && !strings.HasSuffix(host, ".tailscale.com") {
			return "", false
		}
	}
	switch u.Scheme {
	case "https":
		return authURL, true
	case "http":
		return authURL, strings.HasPrefix(server, "http://")
	}
	return "", false
}

func (t *Tailscale) ClashLoginURL() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.current == nil {
		return ""
	}
	return t.current.login.URL()
}

func (t *Tailscale) MarshalJSON() ([]byte, error) {
	link := t.ClashLoginURL()
	if link == "" {
		return t.Base.MarshalJSON()
	}
	return json.Marshal(map[string]string{
		"id":       t.Id(),
		"loginURL": link,
		"type":     t.Type().String(),
	})
}
