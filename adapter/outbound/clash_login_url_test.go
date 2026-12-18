package outbound

import "testing"

func TestTheParsersWrappersAnswerTheLoginLinkOfTheOutboundTheyWrap(t *testing.T) {
	inner := loginLinkForTest{Reject: NewReject(), link: "https://control.example.net/register/aaaa"}
	for name, wrapped := range map[string]ProxyAdapter{
		"auto-close":           NewAutoCloseProxyAdapter(inner),
		"smux":                 &SingMux{ProxyAdapter: inner},
		"auto-close over smux": NewAutoCloseProxyAdapter(&SingMux{ProxyAdapter: inner}),
	} {
		answer, ok := any(wrapped).(interface{ ClashLoginURL() string })
		if !ok {
			t.Errorf("%s: the wrapper does not answer a login link", name)
			continue
		}
		if got := answer.ClashLoginURL(); got != inner.link {
			t.Errorf("%s: answered %q, want the wrapped outbound's %q", name, got, inner.link)
		}
	}
	plain := NewAutoCloseProxyAdapter(NewReject())
	if answer, ok := any(plain).(interface{ ClashLoginURL() string }); ok && answer.ClashLoginURL() != "" {
		t.Errorf("a wrapper over an outbound with no login link answered %q", answer.ClashLoginURL())
	}
}

type loginLinkForTest struct {
	*Reject
	link string
}

func (l loginLinkForTest) ClashLoginURL() string { return l.link }
