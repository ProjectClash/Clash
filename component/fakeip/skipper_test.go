package fakeip

import (
	"testing"

	"github.com/ProjectClash/Clash/component/trie"
	C "github.com/ProjectClash/Clash/constant"

	"github.com/stretchr/testify/assert"
)

func TestSkipper_BlackList(t *testing.T) {
	var builder trie.DomainSetBuilder
	assert.NoError(t, builder.Insert("example.com"))
	assert.False(t, builder.IsEmpty())
	skipper := &Skipper{
		Host: []C.DomainMatcher{builder.Build()},
	}
	assert.True(t, skipper.ShouldSkipped("example.com"))
	assert.False(t, skipper.ShouldSkipped("foo.com"))
	assert.False(t, skipper.shouldSkipped("baz.com"))
}

func TestSkipper_WhiteList(t *testing.T) {
	var builder trie.DomainSetBuilder
	assert.NoError(t, builder.Insert("example.com"))
	assert.False(t, builder.IsEmpty())
	skipper := &Skipper{
		Host: []C.DomainMatcher{builder.Build()},
		Mode: C.FilterWhiteList,
	}
	assert.False(t, skipper.ShouldSkipped("example.com"))
	assert.True(t, skipper.ShouldSkipped("foo.com"))
	assert.True(t, skipper.ShouldSkipped("baz.com"))
}

func TestSkipper_AlwaysComesBeforeEveryMode(t *testing.T) {
	var always trie.DomainSetBuilder
	assert.NoError(t, always.Insert("decrypted.example.com"))
	decrypted := always.Build()
	var host trie.DomainSetBuilder
	assert.NoError(t, host.Insert("+.example.com"))
	rule := &decideAll{action: UseRealIP}
	for _, skipper := range []*Skipper{
		{Host: []C.DomainMatcher{host.Build()}},
		{Mode: C.FilterWhiteList},
		{Rules: []C.Rule{rule}, Mode: C.FilterRule},
	} {
		assert.True(t, skipper.ShouldSkipped("decrypted.example.com"), "mode %s before Always", skipper.Mode)
		skipper.Always = []C.DomainMatcher{decrypted}
		assert.False(t, skipper.ShouldSkipped("decrypted.example.com"), "mode %s", skipper.Mode)
		assert.True(t, skipper.ShouldSkipped("img.example.com"), "mode %s", skipper.Mode)
	}
}

type decideAll struct {
	C.Rule
	action string
}

func (r *decideAll) Match(*C.Metadata, C.RuleMatchHelper) (bool, string) { return true, r.action }
