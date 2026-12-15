package cachefile

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/ProjectClash/Clash/component/profile"

	"github.com/metacubex/bbolt"
)

func openScopeTestCache(t *testing.T) *CacheFile {
	t.Helper()
	profile.StoreSelected.Store(true)
	db, err := bbolt.Open(filepath.Join(t.TempDir(), "cache.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		SetSelectedScope("")
		_ = db.Close()
	})
	return &CacheFile{DB: db}
}

func TestASelectionIsKeptUnderTheScopeItWasMadeIn(t *testing.T) {
	c := openScopeTestCache(t)

	SetSelectedScope("profile-a")
	c.SetSelected("PROXY", "DIRECT")
	if got := c.SelectedMap()["PROXY"]; got != "DIRECT" {
		t.Fatalf("profile-a reads PROXY=%q right after choosing DIRECT", got)
	}

	SetSelectedScope("profile-b")
	if got, found := c.SelectedMap()["PROXY"]; found {
		t.Fatalf("profile-b reads PROXY=%q, a choice made under profile-a", got)
	}

	SetSelectedScope("profile-a")
	if got := c.SelectedMap()["PROXY"]; got != "DIRECT" {
		t.Fatalf("profile-a reads PROXY=%q after profile-b ran, want its own DIRECT", got)
	}
}

func TestWithoutAScopeSelectionsAreUpstreams(t *testing.T) {
	c := openScopeTestCache(t)

	SetSelectedScope("")
	c.SetSelected("PROXY", "DIRECT")
	var flat string
	if err := c.DB.View(func(tx *bbolt.Tx) error {
		if bucket := tx.Bucket(bucketSelected); bucket != nil {
			flat = string(bucket.Get([]byte("PROXY")))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if flat != "DIRECT" {
		t.Fatalf("an unscoped choice left %q in upstream's selected bucket, want DIRECT", flat)
	}

	SetSelectedScope("profile-b")
	if got, found := c.SelectedMap()["PROXY"]; found {
		t.Fatalf("profile-b reads PROXY=%q from upstream's flat bucket", got)
	}
}

func TestAPickIsKeptOnlyWhileItsGroupStillRuns(t *testing.T) {
	c := openScopeTestCache(t)
	running := "a"
	PublishSelections("profile-a", func() {})
	groupOfA := func() bool { return running == "a" }

	PublishSelections("profile-b", func() { running = "b" })
	changed := false
	if err := c.Select("PROXY", "DIRECT", groupOfA, func() error { changed = true; return nil }); !errors.Is(err, ErrGroupReplaced) || changed {
		t.Fatalf("a pick on configuration A's group after B replaced it: err=%v, changed=%v; want ErrGroupReplaced and no change", err, changed)
	}
	if got, found := c.SelectedMap()["PROXY"]; found {
		t.Fatalf("profile-b reads PROXY=%q, picked on configuration A's group after B replaced it", got)
	}
	SetSelectedScope("profile-a")
	if got, found := c.SelectedMap()["PROXY"]; found {
		t.Fatalf("profile-a reads PROXY=%q, picked on its group after it stopped running", got)
	}

	PublishSelections("profile-b", func() {})
	if err := c.Select("PROXY", "DIRECT", func() bool { return running == "b" }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got := c.SelectedMap()["PROXY"]; got != "DIRECT" {
		t.Fatalf("profile-b reads PROXY=%q right after DIRECT was picked on its running group", got)
	}
	failed := errors.New("no such member")
	if err := c.Select("PROXY", "nowhere", func() bool { return true }, func() error { return failed }); err != failed {
		t.Fatalf("a refused change answers %v, want its own error", err)
	}
	if got := c.SelectedMap()["PROXY"]; got != "DIRECT" {
		t.Fatalf("profile-b reads PROXY=%q after a refused change; the refused pick must not be kept", got)
	}
}
