//go:build no_easytier

package outbound

import (
	"testing"

	C "github.com/ProjectClash/Clash/constant"
)

func TestTheDeclaredTypeOfAPlaceholderIsReadThroughTheParsersWrappers(t *testing.T) {
	placeholder, err := NewEasyTier(EasyTierOption{Name: "mesh"})
	if err != nil {
		t.Fatal(err)
	}
	for name, wrapped := range map[string]ProxyAdapter{
		"as built":             placeholder,
		"auto-close":           NewAutoCloseProxyAdapter(placeholder),
		"smux":                 &SingMux{ProxyAdapter: placeholder},
		"auto-close over smux": NewAutoCloseProxyAdapter(&SingMux{ProxyAdapter: placeholder}),
	} {
		declared, ok := DeclaredType(wrapped)
		if !ok || declared != C.EasyTier {
			t.Errorf("%s: declared %v (%v), want EasyTier", name, declared, ok)
		}
	}
	for name, plain := range map[string]ProxyAdapter{
		"reject":            NewReject(),
		"auto-close reject": NewAutoCloseProxyAdapter(NewReject()),
		"smux reject":       NewAutoCloseProxyAdapter(&SingMux{ProxyAdapter: NewReject()}),
	} {
		if declared, ok := DeclaredType(plain); ok {
			t.Errorf("%s: an outbound that declares no type answered %v", name, declared)
		}
	}
}
