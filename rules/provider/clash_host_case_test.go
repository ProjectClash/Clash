package provider_test

import (
	"os"
	"path/filepath"
	"testing"

	C "github.com/ProjectClash/Clash/constant"
	P "github.com/ProjectClash/Clash/constant/provider"
	RP "github.com/ProjectClash/Clash/rules/provider"
)

func TestAHostInCapitalsIsInTheSetsOfLowerCaseNames(t *testing.T) {
	hosts := []string{"WWW.Example.COM", "Cdn.EXAMPLE.com", "Www.Example.Org"}
	matchesAll := func(t *testing.T, set setMatcher) {
		t.Helper()
		for _, host := range hosts {
			if !set.Match(&C.Metadata{Host: host}, C.RuleMatchHelper{}) {
				t.Errorf("%s is not in the set", host)
			}
		}
	}

	t.Run("upstream's rules", func(t *testing.T) {
		matchesAll(t, loadUpstreamClassical([]string{"DOMAIN,www.example.org", "DOMAIN-SUFFIX,example.com"}))
	})

	names := []string{"+.example.com", "www.example.org"}
	t.Run("domain set", func(t *testing.T) {
		set := RP.NewDomainStrategy()
		for _, name := range names {
			set.Insert(name)
		}
		set.FinishInsert()
		matchesAll(t, set)
	})
	t.Run("mapped domain set", func(t *testing.T) {
		compiled, err := RP.ClashCompileMappedDomainSet(names)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "set.cds"), compiled.Bytes, 0o644); err != nil {
			t.Fatal(err)
		}
		set := loadSetStub(RP.NewDomainStrategyInStubDirectory(dir), RP.ClashMappedSetStub(RP.ClashDomainSetStubType, "set.cds", compiled.SHA256, compiled.Count))
		if !set.(interface{ MappedForTest() bool }).MappedForTest() {
			t.Fatal("the set is not mapped")
		}
		matchesAll(t, set)
	})

	lines := []string{"DOMAIN,www.example.org", "DOMAIN-SUFFIX,example.com", "IP-CIDR,10.0.0.0/8,no-resolve"}
	t.Run("classical set", func(t *testing.T) {
		matchesAll(t, loadClassical(lines, true))
	})
	t.Run("classical set before its index is built", func(t *testing.T) {
		matchesAll(t, loadUnbuilt(lines))
	})
	t.Run("compiled classical index", func(t *testing.T) {
		indexPath, sourcePath := stageCompiled(t, t.TempDir(), lines, P.TextRule)
		_ = os.Remove(sourcePath)
		matchesAll(t, loadStaged(indexPath, sourcePath, P.TextRule))
	})
}
