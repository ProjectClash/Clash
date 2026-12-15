package clash

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProjectClash/Clash/adapter"
	"github.com/ProjectClash/Clash/adapter/outbound"
)

func TestASnellV6NodesUserKeyIsReadUnderEitherName(t *testing.T) {
	original := outbound.NewSnellV6Client
	t.Cleanup(func() { outbound.NewSnellV6Client = original })
	var mu sync.Mutex
	var carried []string
	outbound.NewSnellV6Client = func(options outbound.SnellV6ClientOptions) (outbound.SnellV6Client, error) {
		mu.Lock()
		carried = append(carried, string(options.UserKey))
		mu.Unlock()
		return original(options)
	}
	warnings := captureWarnings(t)

	for _, tc := range []struct {
		name string
		keys map[string]any
		want string
	}{
		{"userkey", map[string]any{"userkey": "u1"}, "u1"},
		{"user-key", map[string]any{"user-key": "u2"}, "u2"},
		{"both", map[string]any{"userkey": "u1", "user-key": "u2"}, "u1"},
	} {
		mu.Lock()
		carried = nil
		mu.Unlock()
		mapping := map[string]any{"name": "v6-" + tc.name, "type": "snell", "server": "127.0.0.1", "port": 1, "psk": snellV6TestPSK, "version": 6}
		for key, value := range tc.keys {
			mapping[key] = value
		}
		proxy, err := adapter.ParseProxy(mapping)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_ = proxy.Close()
		mu.Lock()
		got := strings.Join(carried, ",")
		mu.Unlock()
		if got != tc.want {
			t.Errorf("a node writing %v carries the key %q to its client, want %q", tc.keys, got, tc.want)
		}
	}

	saidOfKey := func(name string) []string {
		var lines []string
		for _, line := range warnings.matching(name) {
			if strings.Contains(strings.ReplaceAll(line, name, ""), "key") {
				lines = append(lines, line)
			}
		}
		return lines
	}
	deadline := time.Now().Add(time.Second)
	for len(saidOfKey("v6-both")) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	said := saidOfKey("v6-both")
	if len(said) != 1 || !strings.Contains(said[0], "userkey") || !strings.Contains(said[0], "user-key") {
		t.Errorf("a node writing both names said %q, want one line naming both", said)
	}
	for _, name := range []string{"v6-userkey", "v6-user-key"} {
		if said := saidOfKey(name); len(said) != 0 {
			t.Errorf("%s said %q", name, said)
		}
	}
}

func TestASnellLinksUserKeyImportsAsUserkey(t *testing.T) {
	for name, link := range map[string]string{
		"userkey":  "snell://" + snellV6TestPSK + "@v6.example.com:443?version=6&userkey=u1#v6-link",
		"user-key": "snell://" + snellV6TestPSK + "@v6.example.com:443?version=6&user-key=u1#v6-link",
	} {
		report := inspectProxyPayloadReport(t, link, "singleNode")
		if len(report.Proxies) != 1 || len(report.NotHonoured) != 0 {
			t.Fatalf("%s: proxies %d, skipped %v, notHonoured %v", name, len(report.Proxies), report.Skipped, report.NotHonoured)
		}
		proxy := report.Proxies[0]
		if got := shadowrocketField(proxy, "userkey"); got != "u1" {
			t.Errorf("%s: userkey = %q, want u1", name, got)
		}
		if got := shadowrocketField(proxy, "user-key"); got != "" {
			t.Errorf("%s: the imported node still writes user-key = %q", name, got)
		}
	}
	if report := inspectProxyPayloadReport(t, "snell://"+snellV6TestPSK+"@v4.example.com:443?version=4&userkey=u1#v4", "singleNode"); len(report.Proxies) != 0 {
		t.Errorf("a userkey on a version-4 link: imported %v", report.Proxies)
	}
}
