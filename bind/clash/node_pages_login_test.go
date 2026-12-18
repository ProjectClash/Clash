package clash

import (
	"encoding/json"
	"testing"

	"github.com/ProjectClash/Clash/adapter"
	"github.com/ProjectClash/Clash/adapter/outbound"
	"github.com/ProjectClash/Clash/adapter/outboundgroup"
	"github.com/ProjectClash/Clash/adapter/provider"
	C "github.com/ProjectClash/Clash/constant"
	P "github.com/ProjectClash/Clash/constant/provider"
)

func TestAMembersPageCarriesTheLoginLinkOfANodeWaitingForLogin(t *testing.T) {
	const link = "https://control.example.net/register/clash-lab"
	member, now, found := pagedLoginEntries(t, adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(loginWaitingForTest{Reject: outbound.NewRejectWithOption(outbound.RejectOption{Name: "home-tailnet"}), link: link})))
	if member["loginURL"] != link {
		t.Fatalf("the members page entry of a node waiting for login: %v", member)
	}
	if now["loginURL"] != link {
		t.Fatalf("the summary's nowMember of a node waiting for login: %v", now)
	}
	if found["loginURL"] != link {
		t.Fatalf("the search page entry of a node waiting for login: %v", found)
	}

	member, now, found = pagedLoginEntries(t, adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(loginWaitingForTest{Reject: outbound.NewRejectWithOption(outbound.RejectOption{Name: "home-tailnet"})})))
	for page, entry := range map[string]map[string]any{"members": member, "nowMember": now, "search": found} {
		if _, listed := entry["loginURL"]; listed {
			t.Fatalf("the %s entry of a node with no link lists one: %v", page, entry)
		}
	}
}

type loginWaitingForTest struct {
	*outbound.Reject
	link string
}

func (n loginWaitingForTest) ClashLoginURL() string { return n.link }

func pagedLoginEntries(t *testing.T, node C.Proxy) (member, now, found map[string]any) {
	t.Helper()
	members, err := provider.NewCompatibleProvider("tailnet-members", []C.Proxy{node},
		provider.NewHealthCheck([]C.Proxy{node}, "", 0, 0, false, nil))
	if err != nil {
		t.Fatal(err)
	}
	selector, err := outboundgroup.NewSelector(outboundgroup.GroupCommonOption{Name: "tailnet"},
		outboundgroup.SelectorOption{}, node, []P.ProxyProvider{members})
	if err != nil {
		t.Fatal(err)
	}
	view := nodeView{
		proxies:   map[string]C.Proxy{"tailnet": adapter.NewProxy(selector), node.Name(): node},
		providers: map[string]P.ProxyProvider{"tailnet-members": members},
	}

	var page struct {
		Members []map[string]any `json:"members"`
	}
	text, _ := view.membersPage("tailnet", 0, 0)
	if json.Unmarshal([]byte(text), &page) != nil || len(page.Members) != 1 {
		t.Fatalf("members page: %s", text)
	}
	member = page.Members[0]

	var summary struct {
		Groups map[string]struct {
			NowMember map[string]any `json:"nowMember"`
		} `json:"groups"`
	}
	text = view.summaryJSON()
	if json.Unmarshal([]byte(text), &summary) != nil || summary.Groups["tailnet"].NowMember == nil {
		t.Fatalf("summary: %s", text)
	}
	now = summary.Groups["tailnet"].NowMember

	page.Members = nil
	text, _ = view.memberSearchPage("tailnet", node.Name(), 0, 0)
	if json.Unmarshal([]byte(text), &page) != nil || len(page.Members) != 1 {
		t.Fatalf("search page: %s", text)
	}
	found = page.Members[0]
	return member, now, found
}
