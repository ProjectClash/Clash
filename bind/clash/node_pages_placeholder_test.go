//go:build no_easytier

package clash

import (
	"testing"

	"github.com/ProjectClash/Clash/adapter"
)

func TestAPagedEntryOfAParsedEasyTierNodeNamesWhatItStandsFor(t *testing.T) {
	parsed, err := adapter.ParseProxy(map[string]any{"name": "mesh", "type": "easytier", "network-name": "lab"})
	if err != nil {
		t.Fatal(err)
	}
	member, now, found := pagedLoginEntries(t, parsed)
	for where, entry := range map[string]map[string]any{"the members page": member, "the summary's nowMember": now, "the search page": found} {
		if entry["placeholderType"] != "easytier" {
			t.Errorf("%s entry of a parsed EasyTier placeholder: %v, want placeholderType easytier", where, entry)
		}
	}
}
