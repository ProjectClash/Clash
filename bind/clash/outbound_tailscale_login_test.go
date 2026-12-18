//go:build with_gvisor && !no_tailscale

package clash

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ProjectClash/Clash/adapter"
	C "github.com/ProjectClash/Clash/constant"
)

func TestATailscaleNodeWaitingForLoginListsItsLoginLinkUntilItIsIn(t *testing.T) {
	reference := tailscaleLoginReference(t)
	controlURL, configPath := startHeadscaleReference(t, reference)
	userID := createHeadscaleUser(t, reference, configPath)
	targetKey := createHeadscalePreauthKey(t, reference, configPath, userID)
	target, targetName, tcpPort, _, tcpRequests, _ := startTailnetTarget(t, controlURL, targetKey)
	t.Cleanup(func() { _ = target.Close() })
	tcpURL := "http://" + net.JoinHostPort(targetName, strconv.Itoa(tcpPort)) + "/generate_204"

	proxy, err := adapter.ParseProxy(map[string]any{
		"name":        "login-tailnet-client",
		"type":        "tailscale",
		"hostname":    "clash-lab-login",
		"control-url": controlURL,
		"state-dir":   shortTestDirectory(t, "clash-ts-login-"),
	})
	if err != nil {
		t.Fatalf("tailscale construct failed: %s", externalInteropErrorCategory(err))
	}
	t.Cleanup(func() { _ = proxy.Close() })

	if link := tailscaleLoginLink(t, proxy); link != "" {
		t.Fatal("a node nothing has dialled lists a login link")
	}

	before := tcpRequests.Load()
	linkDeadline := time.Now().Add(35 * time.Second)
	testContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_, testErr := proxy.URLTest(testContext, tcpURL, nil)
	cancel()
	if testErr == nil {
		t.Fatal("a node waiting for login reached the target")
	}
	if tcpRequests.Load() != before {
		t.Fatal("a node waiting for login changed the target's request count")
	}

	link, inTime := waitTailscaleLoginLink(t, proxy, linkDeadline, func(link string) bool { return link != "" && link != mixedLoginLinks })
	if !inTime {
		t.Fatal("by 35 s after a latency test started it, a node waiting for login lists no login link in its entry and the paged node list alike")
	}
	prefix := controlURL + "/register/"
	if !strings.HasPrefix(link, prefix) || len(link) == len(prefix) {
		t.Fatal("the node's login link is not its control's registration link")
	}

	runHeadscaleJSON(t, reference, configPath,
		"nodes", "register", "--user", "clash-lab", "--key", strings.TrimPrefix(link, prefix), "-o", "json")

	registered := time.Now()
	if _, inTime := waitTailscaleLoginLink(t, proxy, registered.Add(30*time.Second), func(link string) bool { return link == "" }); !inTime {
		t.Fatal("a node its owner logged in still lists a login link, in its entry or the paged node list, 30 s after the registration")
	}
	assertTailscaleTCP(t, proxy, tcpURL)
	assertNoTailscaleLoginLink(t, proxy, "a node its owner logged in")
}

func TestATailscaleNodeWithAnAuthKeyListsNoLoginLink(t *testing.T) {
	reference := tailscaleLoginReference(t)
	controlURL, configPath := startHeadscaleReference(t, reference)
	userID := createHeadscaleUser(t, reference, configPath)
	targetKey := createHeadscalePreauthKey(t, reference, configPath, userID)
	clientKey := createHeadscalePreauthKey(t, reference, configPath, userID)
	target, targetName, tcpPort, _, _, _ := startTailnetTarget(t, controlURL, targetKey)
	t.Cleanup(func() { _ = target.Close() })

	proxy, err := adapter.ParseProxy(map[string]any{
		"name":        "keyed-tailnet-client",
		"type":        "tailscale",
		"hostname":    "clash-lab-keyed",
		"auth-key":    clientKey,
		"control-url": controlURL,
		"state-dir":   shortTestDirectory(t, "clash-ts-keyed-"),
		"ephemeral":   true,
	})
	if err != nil {
		t.Fatalf("tailscale construct failed: %s", externalInteropErrorCategory(err))
	}
	t.Cleanup(func() { _ = proxy.Close() })
	assertTailscaleTCP(t, proxy, "http://"+net.JoinHostPort(targetName, strconv.Itoa(tcpPort))+"/generate_204")
	assertNoTailscaleLoginLink(t, proxy, "a node its auth-key let in")
}

func tailscaleLoginReference(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CONTROL_URL", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE"} {
		t.Setenv(name, "")
	}
	reference := os.Getenv(headscaleReferenceEnvironment)
	if reference == "" {
		t.Skip(headscaleReferenceEnvironment + " is not set")
	}
	verifyHeadscaleReference(t, reference)
	return reference
}

func tailscaleLoginLink(t *testing.T, proxy C.Proxy) string {
	t.Helper()
	encoded, err := proxy.MarshalJSON()
	if err != nil {
		t.Fatal("the node's entry could not be written")
	}
	var entry map[string]any
	if err := json.Unmarshal(encoded, &entry); err != nil {
		t.Fatal("the node's entry is not a JSON object")
	}
	value, present := entry["loginURL"]
	if !present {
		return ""
	}
	link, ok := value.(string)
	if !ok || link == "" {
		t.Fatal("the node's loginURL is present but not a non-empty string")
	}
	return link
}

func assertNoTailscaleLoginLink(t *testing.T, proxy C.Proxy, what string) {
	t.Helper()
	for round := 0; round < 2; round++ {
		if round > 0 {
			time.Sleep(2 * time.Second)
		}
		if link := tailscaleLoginLinkEverywhere(t, proxy); link != "" {
			t.Fatal(what + " carries a login link in its entry or the paged node list")
		}
	}
}

const mixedLoginLinks = "\x00 the readers disagree"

func tailscaleLoginLinkEverywhere(t *testing.T, proxy C.Proxy) string {
	t.Helper()
	links := []string{tailscaleLoginLink(t, proxy)}
	member, now, found := pagedLoginEntries(t, proxy)
	for _, entry := range []map[string]any{member, now, found} {
		value, present := entry["loginURL"]
		link, ok := value.(string)
		if present && (!ok || link == "") {
			t.Fatal("a paged entry's loginURL is present but not a non-empty string")
		}
		links = append(links, link)
	}
	for _, link := range links[1:] {
		if link != links[0] {
			return mixedLoginLinks
		}
	}
	return links[0]
}

func waitTailscaleLoginLink(t *testing.T, proxy C.Proxy, deadline time.Time, done func(string) bool) (string, bool) {
	t.Helper()
	for {
		link := tailscaleLoginLinkEverywhere(t, proxy)
		if time.Now().After(deadline) {
			return link, false
		}
		if done(link) {
			return link, true
		}
		time.Sleep(200 * time.Millisecond)
	}
}
