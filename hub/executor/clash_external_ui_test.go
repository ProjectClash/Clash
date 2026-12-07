package executor

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ProjectClash/Clash/component/updater"
	"github.com/ProjectClash/Clash/config"
	C "github.com/ProjectClash/Clash/constant"
)


type stalledServer struct {
	listener net.Listener
	mu       sync.Mutex
	accepted []net.Conn
}

func newStalledServer(t *testing.T) *stalledServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &stalledServer{listener: listener}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.mu.Lock()
			server.accepted = append(server.accepted, conn)
			server.mu.Unlock()
		}
	}()
	t.Cleanup(server.close)
	return server
}

func (s *stalledServer) url() string { return "http://" + s.listener.Addr().String() + "/ui.zip" }

func (s *stalledServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.accepted)
}

func (s *stalledServer) close() {
	_ = s.listener.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, conn := range s.accepted {
		_ = conn.Close()
	}
}

func externalUIConfig(url string) *config.Config {
	return &config.Config{
		General:    &config.General{},
		Controller: &config.Controller{ExternalUI: "ui", ExternalUIURL: url},
	}
}

func withHomeDir(t *testing.T) {
	t.Helper()
	noDownloadUnderWay(t)
	before := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	previous := updater.DefaultUiUpdater
	t.Cleanup(func() {
		noDownloadUnderWay(t)
		C.SetHomeDir(before)
		updater.DefaultUiUpdater = previous
	})
}

func noDownloadUnderWay(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && externalUIDownloading.Load() {
		time.Sleep(10 * time.Millisecond)
	}
}

func returnsWithin(d time.Duration, f func()) bool {
	done := make(chan struct{})
	go func() {
		f()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

func TestApplyingAConfigurationDoesNotWaitForTheExternalUIDownload(t *testing.T) {
	withHomeDir(t)
	server := newStalledServer(t)
	cfg := externalUIConfig(server.url())

	if !returnsWithin(5*time.Second, func() { updateUpdater(cfg) }) {
		t.Fatal("applying the configuration waited for the external UI's download")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && server.count() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if server.count() != 1 {
		t.Fatalf("the external UI is still downloaded, once: %d connections", server.count())
	}
}

func TestASwitchDuringTheExternalUIDownloadStartsNoSecondOne(t *testing.T) {
	withHomeDir(t)
	server := newStalledServer(t)
	cfg := externalUIConfig(server.url())

	if !returnsWithin(5*time.Second, func() { updateUpdater(cfg) }) {
		t.Fatal("applying the configuration waited for the external UI's download")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && server.count() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if !returnsWithin(5*time.Second, func() { updateUpdater(cfg) }) {
		t.Fatal("the switch waited for the external UI's download")
	}
	time.Sleep(500 * time.Millisecond)
	if server.count() != 1 {
		t.Fatalf("a second download began while the first was under way: %d connections", server.count())
	}
}
