package clashindex_test

import (
	"strings"
	"testing"

	C "github.com/ProjectClash/Clash/constant"
)

func TestAHostInCapitalsMatchesTheDomainRulesOfTheIndex(t *testing.T) {
	c := &corpus{lines: []string{
		"DOMAIN,www.example.com,A",
		"DOMAIN-SUFFIX,example.org,B",
		"DOMAIN-KEYWORD,keyword,C",
		"MATCH,DIRECT",
	}, subRules: map[string][]C.Rule{}}
	table, _ := c.compile(t, false)
	loop := C.RuleList(c.parse(t, false))
	first := func(index int, adapter string) bool { return true }
	noOther := func(int) bool { return false }
	for host, want := range map[string]string{
		"WWW.Example.COM": "0:Domain:www.example.com:A",
		"Cdn.EXAMPLE.org": "1:DomainSuffix:example.org:B",
		"a.KEYWORD.net":   "2:DomainKeyword:keyword:C",
	} {
		inLoop := walk(loop, C.Metadata{Host: host}, nil, first, noOther)
		if len(inLoop.matches) == 0 || inLoop.matches[0] != want {
			t.Fatalf("%s: the loop matches %v, want %s first (upstream lowers the host)", host, inLoop.matches, want)
		}
		inIndex := walk(table, C.Metadata{Host: host}, nil, first, noOther)
		if !equal(inIndex, inLoop) {
			t.Errorf("%s: the index walks %v, the loop %v", host, inIndex, inLoop)
		}
		if strings.ToLower(host) == host {
			t.Fatalf("%s is not written in capitals", host)
		}
	}
}
