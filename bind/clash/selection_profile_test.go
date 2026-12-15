package clash

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProjectClash/Clash/component/profile/cachefile"
	"github.com/ProjectClash/Clash/component/resolver"
	"github.com/ProjectClash/Clash/tunnel"
)

const selectionProfileYAMLA = `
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
  - {name: a1, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - name: AUTO
    type: select
    proxies: [a1]
  - name: PROXY
    type: select
    proxies: [AUTO, DIRECT]
rules:
  - MATCH,PROXY
`

const selectionProfileYAMLB = `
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
  - {name: b1, type: socks5, server: 127.0.0.1, port: 1081}
proxy-groups:
  - name: AUTO
    type: select
    proxies: [b1]
  - name: PROXY
    type: select
    proxies: [AUTO, DIRECT]
rules:
  - MATCH,PROXY
`

const selectionProfileYAMLA2 = `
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
  - {name: a1, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: a2, type: socks5, server: 127.0.0.1, port: 1082}
proxy-groups:
  - name: AUTO
    type: select
    proxies: [a1, a2]
  - name: PROXY
    type: select
    proxies: [AUTO, DIRECT]
rules:
  - MATCH,PROXY
`

const selectionProfileHelperRan = "selection-profile helper ran to its end"

func inOwnProcess(t *testing.T, phases func(t *testing.T)) {
	t.Helper()
	if os.Getenv("CLASH_SELECTION_PROFILE_HELPER") == t.Name() {
		base := os.Getenv("CLASH_SELECTION_PROFILE_BASE")
		opts := &SetupOptions{
			BasePath:                 base,
			WorkingPath:              filepath.Join(base, "working"),
			TempPath:                 filepath.Join(base, "temp"),
			PersistentCacheDirectory: os.Getenv("CLASH_SELECTION_PROFILE_PRIVATE"),
		}
		if err := Setup(opts); err != nil {
			t.Fatal(err)
		}
		phases(t)
		if !t.Failed() {
			fmt.Println(selectionProfileHelperRan)
		}
		return
	}
	command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	command.Env = append(os.Environ(),
		"CLASH_SELECTION_PROFILE_HELPER="+t.Name(),
		"CLASH_SELECTION_PROFILE_BASE="+t.TempDir(),
		"CLASH_SELECTION_PROFILE_PRIVATE="+t.TempDir(),
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("helper failed: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), selectionProfileHelperRan) {
		t.Fatalf("helper did not run its phases:\n%s", output)
	}
}

func startSelectionProfile(t *testing.T, svc *BoxService, profileID, yaml string) {
	t.Helper()
	svc.SetSelectionProfile(profileID)
	if err := svc.Start(yaml); err != nil {
		t.Fatalf("Start under %q: %v", profileID, err)
	}
}

func closeSelectionProfile(t *testing.T, svc *BoxService) {
	t.Helper()
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func groupNow(t *testing.T, group string) string {
	t.Helper()
	proxy, ok := tunnel.Proxies()[group]
	if !ok {
		t.Fatalf("no %s group", group)
	}
	selector, ok := proxy.Adapter().(interface{ Now() string })
	if !ok {
		t.Fatalf("%s is a %T", group, proxy.Adapter())
	}
	return selector.Now()
}

func TestAPickUnderOneConfigurationDoesNotStartAnotherOnIt(t *testing.T) {
	inOwnProcess(t, func(t *testing.T) {
		svc, err := NewService(newRecordingPlatform())
		if err != nil {
			t.Fatal(err)
		}
		startSelectionProfile(t, svc, "profile-a", selectionProfileYAMLA)
		if err := SelectProxy("PROXY", "DIRECT"); err != nil {
			t.Fatal(err)
		}
		closeSelectionProfile(t, svc)

		startSelectionProfile(t, svc, "profile-b", selectionProfileYAMLB)
		defer closeSelectionProfile(t, svc)
		if got := groupNow(t, "PROXY"); got != "AUTO" {
			t.Fatalf("configuration B starts PROXY on %q, the choice made under configuration A; want its own first member AUTO", got)
		}
	})
}

func TestAConfigurationKeepsItsPickAcrossItsRevisions(t *testing.T) {
	inOwnProcess(t, func(t *testing.T) {
		svc, err := NewService(newRecordingPlatform())
		if err != nil {
			t.Fatal(err)
		}
		startSelectionProfile(t, svc, "profile-a", selectionProfileYAMLA)
		if err := SelectProxy("PROXY", "DIRECT"); err != nil {
			t.Fatal(err)
		}
		closeSelectionProfile(t, svc)
		startSelectionProfile(t, svc, "profile-b", selectionProfileYAMLB)
		closeSelectionProfile(t, svc)

		startSelectionProfile(t, svc, "profile-a", selectionProfileYAMLA2)
		defer closeSelectionProfile(t, svc)
		if got := groupNow(t, "PROXY"); got != "DIRECT" {
			t.Fatalf("configuration A's next revision starts PROXY on %q, want the DIRECT chosen under A", got)
		}
	})
}

func TestFakeIPRecordsStaySharedAcrossConfigurations(t *testing.T) {
	inOwnProcess(t, func(t *testing.T) {
		svc, err := NewService(newRecordingPlatform())
		if err != nil {
			t.Fatal(err)
		}
		host, ip := "selection-profile.example", netip.MustParseAddr("198.18.0.43")
		startSelectionProfile(t, svc, "profile-a", selectionProfileYAMLA)
		store := cachefile.Cache().FakeIpStore()
		store.PutByHost(host, ip)
		store.PutByIP(ip, host)
		closeSelectionProfile(t, svc)

		startSelectionProfile(t, svc, "profile-b", selectionProfileYAMLB)
		defer closeSelectionProfile(t, svc)
		if got, found := resolver.FindHostByIP(ip); !found || got != host {
			t.Fatalf("fake-ip %s maps to %q (found %v) under configuration B, want %s written under A", ip, got, found, host)
		}
	})
}

func TestPicksKeptByGroupNameAloneAreNotRestored(t *testing.T) {
	inOwnProcess(t, func(t *testing.T) {
		cachefile.Cache().SetSelected("PROXY", "DIRECT")

		svc, err := NewService(newRecordingPlatform())
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(selectionProfileYAMLA); err != nil {
			t.Fatalf("Start naming no configuration: %v", err)
		}
		if got := groupNow(t, "PROXY"); got != "AUTO" {
			t.Fatalf("a start naming no configuration puts PROXY on %q, kept by group name alone; want AUTO", got)
		}
		closeSelectionProfile(t, svc)

		startSelectionProfile(t, svc, "profile-b", selectionProfileYAMLB)
		defer closeSelectionProfile(t, svc)
		if got := groupNow(t, "PROXY"); got != "AUTO" {
			t.Fatalf("configuration B starts PROXY on %q, kept by group name alone; want AUTO", got)
		}
	})
}
