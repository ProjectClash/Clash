package clash

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProjectClash/Clash/component/geodata"
	georouter "github.com/ProjectClash/Clash/component/geodata/router"
	C "github.com/ProjectClash/Clash/constant"
	"google.golang.org/protobuf/proto"
)

const (
	missingProbePresent = "kernel-missing-probe-present"
	missingProbeAbsent  = "kernel-missing-probe-absent"
)

func writeProbeGeoSite(t *testing.T, dir string, lists ...string) {
	t.Helper()
	var list georouter.GeoSiteList
	for _, name := range lists {
		list.Entry = append(list.Entry, &georouter.GeoSite{
			CountryCode: strings.ToUpper(name),
			Domain: []*georouter.Domain{{
				Type:  georouter.Domain_Domain,
				Value: name + ".example",
			}},
		})
	}
	payload, err := proto.Marshal(&list)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "GeoSite.dat"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
}

const missingProbeConfig = `
mode: rule
proxies:
  - {name: A, type: socks5, server: 127.0.0.1, port: 1080}
rules:
  - GEOSITE,` + missingProbePresent + `,DIRECT
  - GEOSITE,` + missingProbeAbsent + `,A
  - MATCH,DIRECT
`

func setupMissingProbe(t *testing.T, profile runtimeProfile) *SetupOptions {
	t.Helper()
	options := testOptions(t)
	if err := Setup(options); err != nil {
		t.Fatal(err)
	}
	setMacOSDNSProfileForTest(t, profile)
	geodata.ClearGeoSiteCache()
	t.Cleanup(geodata.ClearGeoSiteCache)
	writeProbeGeoSite(t, options.WorkingPath, missingProbePresent)
	return options
}

func geositeRuleFor(rules []C.Rule, list string) C.Rule {
	for _, rule := range rules {
		if rule.RuleType() == C.GEOSITE && strings.EqualFold(rule.Payload(), list) {
			return rule
		}
	}
	return nil
}

func ruleMatchesHost(rule C.Rule, host string) bool {
	matched, _ := rule.Match(&C.Metadata{Host: host}, C.RuleMatchHelper{})
	return matched
}

func TestIOSPacketTunnelStartsWithACategoryTheDatLacks(t *testing.T) {
	setupMissingProbe(t, runtimeProfileIOSPacketTunnel)
	cfg, err := parseConfigForIOS(missingProbeConfig, true)
	if err != nil {
		t.Fatalf("iOS refused the configuration over a missing category: %v", err)
	}
	rule := geositeRuleFor(cfg.Rules, missingProbeAbsent)
	if rule == nil {
		t.Fatal("the rule naming the missing category was dropped")
	}
	if ruleMatchesHost(rule, missingProbeAbsent+".example") {
		t.Fatal("a category the dat lacks matched")
	}
}

func TestMacOSPacketTunnelRefusesAConfigurationNamingACategoryTheDatLacks(t *testing.T) {
	setupMissingProbe(t, runtimeProfileMacOSPacketTunnel)
	_, err := parseConfigForIOS(missingProbeConfig, true)
	if err == nil {
		t.Fatal("macOS started a configuration naming a category its GeoSite.dat lacks")
	}
	if !strings.Contains(err.Error(), missingProbeAbsent) {
		t.Fatalf("the refusal does not name the missing category: %v", err)
	}
	t.Logf("macOS refusal: %v", err)
}

func TestMacOSPacketTunnelReadsAFullDatOnTheNextParse(t *testing.T) {
	options := setupMissingProbe(t, runtimeProfileMacOSPacketTunnel)
	if _, err := parseConfigForIOS(missingProbeConfig, true); err == nil {
		t.Fatal("precondition: the first parse should refuse")
	}
	writeProbeGeoSite(t, options.WorkingPath, missingProbePresent, missingProbeAbsent)
	cfg, err := parseConfigForIOS(missingProbeConfig, true)
	if err != nil {
		t.Fatalf("the next parse should read the full dat: %v", err)
	}
	if rule := geositeRuleFor(cfg.Rules, missingProbeAbsent); rule == nil || !ruleMatchesHost(rule, missingProbeAbsent+".example") {
		t.Fatal("with the full dat the category should match")
	}
}

func TestMacOSPacketTunnelRuleKeepsItsMatcherWhenTheDatIsReplaced(t *testing.T) {
	options := setupMissingProbe(t, runtimeProfileMacOSPacketTunnel)
	writeProbeGeoSite(t, options.WorkingPath, missingProbePresent, missingProbeAbsent)
	cfg, err := parseConfigForIOS(missingProbeConfig, true)
	if err != nil {
		t.Fatalf("the full dat should start: %v", err)
	}
	rule := geositeRuleFor(cfg.Rules, missingProbeAbsent)
	if rule == nil {
		t.Fatal("rule missing")
	}
	writeProbeGeoSite(t, options.WorkingPath, missingProbePresent)
	if !ruleMatchesHost(rule, missingProbeAbsent+".example") {
		t.Fatal("the running rule stopped matching when the file under it was replaced")
	}
	if _, err := parseConfigForIOS(missingProbeConfig, true); err != nil {
		t.Fatalf("the same process should still start from the matcher it holds: %v", err)
	}
	geodata.ClearGeoSiteCache()
	if _, err := parseConfigForIOS(missingProbeConfig, true); err == nil {
		t.Fatal("a new process should refuse the smaller dat")
	}
}
