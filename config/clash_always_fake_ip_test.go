package config

import (
	"testing"

	"github.com/ProjectClash/Clash/component/fakeip"
	T "github.com/ProjectClash/Clash/tunnel"
)


const alwaysFakeIPProviders = `rule-providers:
  module-engine-test:
    type: inline
    behavior: domain
    payload: [mappsv5.caixin.com]
`

func alwaysFakeIPSkipper(t *testing.T, dns string) *fakeip.Skipper {
	t.Helper()
	raw, err := UnmarshalRawConfig([]byte(dns + alwaysFakeIPProviders))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseRawConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	previousRules, previousRuleProviders := T.Rules(), T.RuleProviders()
	T.UpdateRules(cfg.Rules, cfg.SubRules, cfg.RuleProviders)
	t.Cleanup(func() { T.UpdateRules(previousRules, nil, previousRuleProviders) })
	if cfg.DNS.FakeIPSkipper == nil {
		t.Fatal("no fake-ip skipper")
	}
	return cfg.DNS.FakeIPSkipper
}

func TestTheModuleEnginesNamesGetAFakeAddressWhateverFakeIPFilterSays(t *testing.T) {
	const head = "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [1.1.1.1]\n  x-clash-always-fake-ip: [module-engine-test]\n"
	for _, mode := range []struct{ name, filter string }{
		{"blacklist", "  fake-ip-filter: ['+.caixin.com']\n"},
		{"whitelist", "  fake-ip-filter-mode: whitelist\n  fake-ip-filter: ['+.example.com']\n"},
		{"rule", "  fake-ip-filter-mode: rule\n  fake-ip-filter: ['DOMAIN-SUFFIX,caixin.com,real-ip', 'MATCH,fake-ip']\n"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			skipper := alwaysFakeIPSkipper(t, head+mode.filter)
			if skipper.ShouldSkipped("mappsv5.caixin.com") {
				t.Error("mappsv5.caixin.com, which the module engine decrypts, gets its real address: " +
					"a browser sends it on a DIRECT connection a neighbour opened to the same address")
			}
			if !skipper.ShouldSkipped("img.caixin.com") {
				t.Error("img.caixin.com, which no module decrypts, gets a fake address: fake-ip-filter no longer decides it")
			}
		})
	}
}

func TestASetTheRuleProvidersDoNotHoldIsPassedOver(t *testing.T) {
	skipper := alwaysFakeIPSkipper(t, "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [1.1.1.1]\n"+
		"  fake-ip-filter: ['+.caixin.com']\n  x-clash-always-fake-ip: [module-engine-gone, module-engine-test]\n")
	if skipper.ShouldSkipped("mappsv5.caixin.com") {
		t.Error("the set after the missing one is not read")
	}
	if !skipper.ShouldSkipped("img.caixin.com") {
		t.Error("img.caixin.com, which no set names, gets a fake address")
	}
}
