package cachefile

import (
	"context"
	"errors"
	"testing"
	"time"
)

func resetSelectionRuns(t *testing.T) {
	t.Helper()
	reset := func() {
		selectionPublication.Lock()
		defer selectionPublication.Unlock()
		if running != nil {
			running.cancel()
		}
		running, ended = nil, nil
		selectionsRun.Store(false)
	}
	reset()
	t.Cleanup(reset)
}

func keepAsTheCache(t *testing.T, c *CacheFile) {
	t.Helper()
	previous := defaultCache.Swap(c)
	t.Cleanup(func() { defaultCache.Store(previous) })
}

func pickChecked() error { return nil }

func noWork() (func(context.Context), error) { return nil, nil }

func TestAPicksWorkHoldsUpNoPickNorPublicationAndEndsWithItsConfiguration(t *testing.T) {
	c := openScopeTestCache(t)
	keepAsTheCache(t, c)
	resetSelectionRuns(t)
	PublishSelections("profile-a", func() {})
	scope := "profile-a"

	working := make(chan context.Context, 1)
	release := make(chan struct{})
	defer close(release)
	picked := make(chan error, 1)
	go func() {
		picked <- SelectIn(&scope, "FB", "f1", pickChecked, func() (func(context.Context), error) {
			return func(ctx context.Context) {
				working <- ctx
				select {
				case <-ctx.Done():
				case <-release:
				}
			}, nil
		})
	}()
	var work context.Context
	select {
	case work = <-working:
	case <-time.After(10 * time.Second):
		t.Fatal("the work a pick handed back never ran")
	}

	other := make(chan error, 1)
	go func() { other <- SelectIn(&scope, "PROXY", "DIRECT", pickChecked, noWork) }()
	select {
	case err := <-other:
		if err != nil {
			t.Fatalf("another pick while the first one's work runs: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("another pick waited on the work a pick handed back")
	}

	published := make(chan struct{})
	go func() {
		PublishSelections("profile-b", func() {})
		close(published)
	}()
	select {
	case <-published:
	case <-time.After(10 * time.Second):
		t.Fatal("the next configuration's publication waited on the work a pick handed back")
	}
	if work.Err() == nil {
		t.Fatal("the work of a pick in profile-a goes on after profile-b was published")
	}
	select {
	case err := <-picked:
		if err != nil {
			t.Fatalf("the pick whose work was ended: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the pick whose work was ended did not answer")
	}
}

func TestEndingSelectionsEndsTheRunningConfigurationsWorkAndPicks(t *testing.T) {
	c := openScopeTestCache(t)
	keepAsTheCache(t, c)
	resetSelectionRuns(t)
	PublishSelections("profile-a", func() {})
	scope := "profile-a"
	var work context.Context
	if err := SelectIn(&scope, "FB", "f1", pickChecked, func() (func(context.Context), error) {
		return func(ctx context.Context) { work = ctx }, nil
	}); err != nil {
		t.Fatalf("a pick for the configuration running: %v", err)
	}
	if work == nil || work.Err() != nil {
		t.Fatalf("the pick's work ran without the running configuration's context (%v)", work)
	}

	EndSelections()
	if work.Err() == nil {
		t.Fatal("the work of a pick goes on after its configuration stopped")
	}
	if err := SelectIn(&scope, "PROXY", "DIRECT", pickChecked, noWork); !errors.Is(err, ErrScopeChanged) {
		t.Fatalf("a pick for a configuration stopped answered %v, want ErrScopeChanged", err)
	}
	ran := false
	if err := SelectIn(nil, "FB", "f1", pickChecked, func() (func(context.Context), error) {
		return func(context.Context) { ran = true }, nil
	}); err != nil {
		t.Fatalf("a pick naming no configuration once it stopped: %v", err)
	}
	if ran {
		t.Fatal("the work of a pick made after its configuration stopped was run")
	}
}

func TestAPublicationThatDoesNotFinishLeavesNoConfigurationToPickFor(t *testing.T) {
	c := openScopeTestCache(t)
	keepAsTheCache(t, c)
	resetSelectionRuns(t)
	PublishSelections("profile-a", func() {})
	func() {
		defer func() { _ = recover() }()
		PublishSelections("profile-b", func() { panic("applied part way") })
	}()
	for _, name := range []string{"profile-a", "profile-b"} {
		scope := name
		if err := SelectIn(&scope, "PROXY", "DIRECT", pickChecked, noWork); !errors.Is(err, ErrScopeChanged) {
			t.Fatalf("a pick for %s after a publication panicked answered %v, want ErrScopeChanged", name, err)
		}
		if ScopeRuns(name) {
			t.Fatalf("%s reads running after a publication panicked", name)
		}
	}

	PublishSelections("profile-b", func() {})
	scope := "profile-b"
	if err := SelectIn(&scope, "PROXY", "DIRECT", pickChecked, noWork); err != nil {
		t.Fatalf("a pick for profile-b once it was published whole: %v", err)
	}
}

func TestAPickIsKeptInTheCacheCurrentUnderTheLock(t *testing.T) {
	asked := openScopeTestCache(t)
	keepAsTheCache(t, asked)
	resetSelectionRuns(t)
	PublishSelections("profile-a", func() {})
	scope := "profile-a"

	current := openScopeTestCache(t)
	if err := SelectIn(&scope, "PROXY", "DIRECT", func() error {
		defaultCache.Store(current)
		return nil
	}, noWork); err != nil {
		t.Fatal(err)
	}
	if got := current.SelectedMap()["PROXY"]; got != "DIRECT" {
		t.Fatalf("the cache current under the lock keeps PROXY=%q, want DIRECT", got)
	}
	if got, found := asked.SelectedMap()["PROXY"]; found {
		t.Fatalf("the cache current when the pick was asked for keeps PROXY=%q", got)
	}
}

func TestARefusedPickOpensNoCache(t *testing.T) {
	resetSelectionRuns(t)
	initMu.Lock()
	wasInitialized, wasDisabled, wasOpenedPath, wasCache := initialized, disabled, openedPath, defaultCache.Load()
	initialized, disabled = false, true
	defaultCache.Store(nil)
	initMu.Unlock()
	t.Cleanup(func() {
		initMu.Lock()
		defer initMu.Unlock()
		initialized, disabled, openedPath = wasInitialized, wasDisabled, wasOpenedPath
		defaultCache.Store(wasCache)
	})

	scope := "profile-a"
	err := SelectIn(&scope, "PROXY", "DIRECT", pickChecked, noWork)
	initMu.Lock()
	opened := initialized
	initMu.Unlock()
	if opened {
		t.Fatal("a pick for a configuration that does not run opened the cache")
	}
	if !errors.Is(err, ErrScopeChanged) {
		t.Fatalf("a pick for a configuration that does not run: %v", err)
	}
}
