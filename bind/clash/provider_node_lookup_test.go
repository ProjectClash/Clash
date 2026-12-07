package clash

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

const providerNodeName = "[Sub] 🇺🇸 示例 LB | x1.5-2.3"

func startProviderNodeCore(t *testing.T, node string) *APIClient {
	t.Helper()
	options := testOptions(t)
	if err := Setup(options); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	providers := filepath.Join(options.WorkingPath, "providers")
	if err := os.MkdirAll(providers, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(providers, "sub.yaml")
	if err := os.WriteFile(path, []byte("proxies:\n  - "+node+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(newRecordingPlatform())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(func() { _ = service.Close() })
	if err := service.Start(`
mode: rule
log-level: info
proxy-providers:
  sub:
    type: file
    path: ` + path + `
    override:
      additional-prefix: "[Sub] "
    health-check:
      enable: false
      url: https://www.gstatic.com/generate_204
      interval: 0
proxy-groups:
  - {name: 节点选择, type: select, use: [sub]}
rules:
  - MATCH,REJECT
`); err != nil {
		t.Fatalf("Start: %v", err)
	}
	return directFetchClientOnControlPlane(t)
}

func TestFetchThroughReachesANodeOnlyAProviderHas(t *testing.T) {
	proxy := newConnectProxy(t)
	client := startProviderNodeCore(t, `{name: "🇺🇸 示例 LB | x1.5-2.3", type: http, server: 127.0.0.1, port: `+strconv.Itoa(proxy.port)+`}`)
	origin := fetchThroughOrigin(t, func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(writer, "ip=203.0.113.9\n")
	})
	got := fetchThrough(t, client, fetchThroughJSON(t, providerNodeName, origin.URL+"/cdn-cgi/trace", 5000, ""))
	wantFetched(t, got, http.StatusOK, "ip=203.0.113.9\n", providerNodeName)
	if asked := proxy.asked(); len(asked) != 1 {
		t.Fatalf("the provider's node was asked %v, want the origin once", asked)
	}
}

func TestSTUNTestsANodeOnlyAProviderHas(t *testing.T) {
	client := startProviderNodeCore(t, `{name: "🇺🇸 示例 LB | x1.5-2.3", type: direct, udp: true}`)
	server, endpoint := startLocalSTUNServer(t, true)
	defer server.Close()
	handler := newRecordingSTUNHandler()
	session, err := client.StartSTUNTest(endpoint, providerNodeName, handler)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	select {
	case result := <-handler.result:
		if result.ExternalAddr != "198.51.100.20:4567" {
			t.Fatalf("result = %+v", result)
		}
	case message := <-handler.errors:
		t.Fatalf("STUN through %s: %s", providerNodeName, message)
	case <-time.After(2 * time.Second):
		t.Fatal("STUN result missing")
	}
}
