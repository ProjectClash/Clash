package clash

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProjectClash/Clash/adapter"
	"github.com/ProjectClash/Clash/component/profile/cachefile"
	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/tunnel"
)

func TestAPickForAConfigurationThatNoLongerRunsIsRefused(t *testing.T) {
	inOwnProcess(t, func(t *testing.T) {
		svc, err := NewService(newRecordingPlatform())
		if err != nil {
			t.Fatal(err)
		}
		startSelectionProfile(t, svc, "profile-a", selectionProfileYAMLA)

		svc.SetSelectionProfile("profile-b")
		if err := svc.Reload("proxy-groups: [{name: PROXY, type: select, proxies: [NOWHERE]}]\n"); err == nil {
			t.Fatal("a configuration naming a member it lacks was reloaded")
		}
		assertProfileChanged(t, "a pick for B, named but not published", SelectProxyInProfile("profile-b", "PROXY", "DIRECT"))
		if err := SelectProxyInProfile("profile-a", "PROXY", "DIRECT"); err != nil {
			t.Fatalf("a pick for A while A runs: %v", err)
		}
		if got := groupNow(t, "PROXY"); got != "DIRECT" {
			t.Fatalf("A runs PROXY on %q after DIRECT was picked for it", got)
		}

		if err := svc.Reload(selectionProfileYAMLB); err != nil {
			t.Fatalf("Reload to configuration B: %v", err)
		}
		assertProfileChanged(t, "a pick for A once B runs", SelectProxyInProfile("profile-a", "PROXY", "DIRECT"))
		assertProfileChanged(t, "an unfix for A once B runs", UnfixProxyInProfile("profile-a", "PROXY"))
		if got := groupNow(t, "PROXY"); got != "AUTO" {
			t.Fatalf("B runs PROXY on %q after a pick for A; want its own AUTO", got)
		}
		if got := cachefile.Cache().SelectedMap()["PROXY"]; got != "" {
			t.Fatalf("B keeps %q for PROXY after a pick for A", got)
		}

		err = SelectProxyInProfile("profile-b", "PROXY", "NOWHERE")
		if err == nil || !strings.HasPrefix(err.Error(), `clash: select "NOWHERE" in "PROXY": `) {
			t.Fatalf("a pick of a member B's group lacks answered %v; want the select error", err)
		}
		if err := SelectProxyInProfile("profile-b", "PROXY", "DIRECT"); err != nil {
			t.Fatalf("a pick for B while B runs: %v", err)
		}

		closeSelectionProfile(t, svc)
		assertProfileChanged(t, "a pick for B once the tunnel stopped", SelectProxyInProfile("profile-b", "PROXY", "AUTO"))
		assertProfileChanged(t, "an unfix for B once the tunnel stopped", UnfixProxyInProfile("profile-b", "PROXY"))
	})
}

func TestAPickAfterAReloadOfUnknownOutcomeIsRefused(t *testing.T) {
	inOwnProcess(t, func(t *testing.T) {
		svc, err := NewService(newRecordingPlatform())
		if err != nil {
			t.Fatal(err)
		}
		startSelectionProfile(t, svc, "profile-a", selectionProfileYAMLA)
		defer closeSelectionProfile(t, svc)

		svc.SetSelectionProfile("profile-b")
		reloadTestPanicAfterApplyBegins.Store(true)
		defer reloadTestPanicAfterApplyBegins.Store(false)
		if outcome := svc.ReloadClassified(selectionProfileYAMLB); outcome.ErrorClass != CoreOutcomeUnknown {
			t.Fatalf("a reload that panicked once it began applying: %q %q; want unknown", outcome.ErrorClass, outcome.Message)
		}
		assertProfileChanged(t, "a pick for A after a reload of unknown outcome", SelectProxyInProfile("profile-a", "PROXY", "DIRECT"))
		assertProfileChanged(t, "a pick for B after a reload of unknown outcome", SelectProxyInProfile("profile-b", "PROXY", "DIRECT"))
		assertProfileChanged(t, "an unfix for A after a reload of unknown outcome", UnfixProxyInProfile("profile-a", "PROXY"))

		reloadTestPanicAfterApplyBegins.Store(false)
		if err := svc.Reload(selectionProfileYAMLB); err != nil {
			t.Fatalf("Reload to configuration B: %v", err)
		}
		if err := SelectProxyInProfile("profile-b", "PROXY", "DIRECT"); err != nil {
			t.Fatalf("a pick for B once B was published whole: %v", err)
		}
		assertProfileChanged(t, "a pick for A once B runs", SelectProxyInProfile("profile-a", "PROXY", "DIRECT"))
	})
}

func TestAPickNamingNoConfigurationIsTheUnnamedOnes(t *testing.T) {
	inOwnProcess(t, func(t *testing.T) {
		svc, err := NewService(newRecordingPlatform())
		if err != nil {
			t.Fatal(err)
		}
		startSelectionProfile(t, svc, "", selectionProfileYAMLA)
		defer closeSelectionProfile(t, svc)
		if err := SelectProxyInProfile("", "PROXY", "DIRECT"); err != nil {
			t.Fatalf("a pick naming no configuration while the unnamed one runs: %v", err)
		}
		if err := SelectProxyInProfile(unnamedSelectionProfile, "PROXY", "AUTO"); err != nil {
			t.Fatalf("a pick for the unnamed partition while it runs: %v", err)
		}
		assertProfileChanged(t, "a pick for profile-a while the unnamed one runs", SelectProxyInProfile("profile-a", "PROXY", "DIRECT"))

		svc.SetSelectionProfile("profile-a")
		if err := svc.Reload(selectionProfileYAMLA); err != nil {
			t.Fatalf("Reload under profile-a: %v", err)
		}
		assertProfileChanged(t, "a pick naming no configuration once profile-a runs", SelectProxyInProfile("", "PROXY", "DIRECT"))
	})
}

func TestAFallbackPicksMeasurementHoldsUpNoOtherPickNorAReload(t *testing.T) {
	inOwnProcess(t, func(t *testing.T) {
		member := startHoldingSocks(t)
		defer member.close()
		yaml := fmt.Sprintf(selectionFallbackYAML, "{name: f1, type: socks5, server: 127.0.0.1, port: "+fmt.Sprint(member.port())+"}")
		svc, err := NewService(newRecordingPlatform())
		if err != nil {
			t.Fatal(err)
		}
		startSelectionProfile(t, svc, "profile-f", yaml)
		defer closeSelectionProfile(t, svc)
		node := downForTheGroupsURL(t, "f1")

		member.hold.Store(true)
		picked := make(chan error, 1)
		go func() { picked <- SelectProxyInProfile("profile-f", "FB", "f1") }()
		member.awaitHeld(t)

		other := make(chan error, 1)
		go func() { other <- SelectProxy("PROXY", "DIRECT") }()
		select {
		case err := <-other:
			if err != nil {
				t.Fatalf("another pick during the measurement: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("another pick did not answer")
		}
		select {
		case err := <-picked:
			t.Fatalf("the fallback pick answered (%v) before another pick made meanwhile: that pick waited on its measurement", err)
		default:
		}

		reloaded := make(chan error, 1)
		go func() { reloaded <- svc.Reload(yaml) }()
		select {
		case err := <-reloaded:
			if err != nil {
				t.Fatalf("a reload during the measurement: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("a reload during the measurement did not answer")
		}
		awaitPick(t, picked)
		assertMeasurementEndedWithItsConfiguration(t, node, "the reload")
		if got := cachefile.Cache().SelectedMap()["FB"]; got != "f1" {
			t.Fatalf("FB is kept on %q, want the f1 picked", got)
		}
	})
}

func TestStoppingEndsAFallbackPicksMeasurement(t *testing.T) {
	inOwnProcess(t, func(t *testing.T) {
		member := startHoldingSocks(t)
		defer member.close()
		yaml := fmt.Sprintf(selectionFallbackYAML, "{name: f1, type: ssh, server: 127.0.0.1, port: "+fmt.Sprint(member.port())+", username: clash, password: clash}")
		svc, err := NewService(newRecordingPlatform())
		if err != nil {
			t.Fatal(err)
		}
		startSelectionProfile(t, svc, "profile-f", yaml)
		node := downForTheGroupsURL(t, "f1")

		member.hold.Store(true)
		picked := make(chan error, 1)
		go func() { picked <- SelectProxyInProfile("profile-f", "FB", "f1") }()
		member.awaitHeld(t)

		closed := make(chan error, 1)
		go func() { closed <- svc.Close() }()
		select {
		case err := <-closed:
			if err != nil {
				t.Fatalf("Close during the measurement: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("Close during the measurement did not answer")
		}
		awaitPick(t, picked)
		assertMeasurementEndedWithItsConfiguration(t, node, "the stop")
	})
}

func downForTheGroupsURL(t *testing.T, name string) C.Proxy {
	t.Helper()
	node, ok := tunnel.Proxies()[name]
	if !ok {
		t.Fatalf("no %s", name)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, measured := node.ExtraDelayHistories()[selectionFallbackURL]; measured && !node.AliveForTestUrl(selectionFallbackURL) {
			return node
		}
		if time.Now().After(deadline) {
			t.Fatalf("FB's first health check never found %s down for its URL", name)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func awaitPick(t *testing.T, picked <-chan error) {
	t.Helper()
	select {
	case err := <-picked:
		if err != nil {
			t.Fatalf("the fallback pick: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the fallback pick did not answer")
	}
}

func assertMeasurementEndedWithItsConfiguration(t *testing.T, node C.Proxy, what string) {
	t.Helper()
	records, ok := node.(interface {
		LastRecord() (C.DelayHistory, *adapter.URLTestFailure, bool)
	})
	if !ok {
		t.Fatalf("f1 is a %T, with no records to read", node)
	}
	_, failure, ok := records.LastRecord()
	if !ok || failure == nil {
		t.Fatalf("f1 has no failed record after its measurement was ended (%v, %v)", ok, failure)
	}
	if failure.Kind != adapter.URLTestFailureCanceled {
		t.Fatalf("the pick's measurement of f1 ended as %q (%s), not ended by %s", failure.Kind, failure.Message, what)
	}
}

func assertProfileChanged(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s was made", what)
	}
	if !strings.HasPrefix(err.Error(), ProfileChangedPrefix) {
		t.Fatalf("%s answered %q, not beginning with ProfileChangedPrefix %q", what, err.Error(), ProfileChangedPrefix)
	}
}

const selectionFallbackURL = "http://connectivity.example/generate_204"

const selectionFallbackYAML = `
mode: rule
log-level: info
profile:
  store-selected: true
  store-fake-ip: true
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - 8.8.8.8
proxies:
  - %s
proxy-groups:
  - name: FB
    type: fallback
    proxies: [f1, DIRECT]
    url: ` + selectionFallbackURL + `
  - name: PROXY
    type: select
    proxies: [FB, DIRECT]
rules:
  - MATCH,PROXY
`

type holdingSocks struct {
	ln       net.Listener
	hold     atomic.Bool
	accepted chan struct{}
	mu       sync.Mutex
	held     []net.Conn
}

func startHoldingSocks(t *testing.T) *holdingSocks {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &holdingSocks{ln: ln, accepted: make(chan struct{}, 1)}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if !s.hold.Load() {
				_ = conn.Close()
				continue
			}
			s.mu.Lock()
			s.held = append(s.held, conn)
			s.mu.Unlock()
			select {
			case s.accepted <- struct{}{}:
			default:
			}
		}
	}()
	return s
}

func (s *holdingSocks) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *holdingSocks) awaitHeld(t *testing.T) {
	t.Helper()
	select {
	case <-s.accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("the pick of a down member did not measure it")
	}
}

func (s *holdingSocks) release() {
	s.hold.Store(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, conn := range s.held {
		_ = conn.Close()
	}
	s.held = nil
}

func (s *holdingSocks) close() {
	_ = s.ln.Close()
	s.release()
}
