package clash

import "testing"

func TestAPortRangeIsReadAfterTheIPv6LiteralsClosingBracket(t *testing.T) {
	for _, tc := range []struct {
		link, wantLink, wantSpec string
		wantOK                   bool
	}{
		{
			link:     "hysteria2://letmein@[fe80::1%25br-lan]/?sni=example.com#zone",
			wantLink: "hysteria2://letmein@[fe80::1%25br-lan]/?sni=example.com#zone",
		},
		{
			link:     "hysteria2://letmein@[fe80::1%25br-lan]:443,5000-6000/?sni=example.com#zone",
			wantLink: "hysteria2://letmein@[fe80::1%25br-lan]:443/?ports=443%2C5000-6000&sni=example.com#zone",
			wantSpec: "443,5000-6000",
			wantOK:   true,
		},
	} {
		link, spec, ok := normalizeShareLinkPortRange(tc.link, true)
		if link != tc.wantLink || spec != tc.wantSpec || ok != tc.wantOK {
			t.Errorf("%s\n got  %q %q %v\n want %q %q %v", tc.link, link, spec, ok, tc.wantLink, tc.wantSpec, tc.wantOK)
		}
	}
}
