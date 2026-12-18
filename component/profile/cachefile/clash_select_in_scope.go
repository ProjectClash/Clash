package cachefile

import (
	"context"
	"errors"
	syncatomic "sync/atomic"
)


var running *publication

var ended context.Context

var selectionsRun syncatomic.Bool

type publication struct {
	ctx    context.Context
	cancel context.CancelFunc
}

var ErrScopeChanged = errors.New("the configuration named is not the one running")

func EndSelections() {
	selectionPublication.Lock()
	defer selectionPublication.Unlock()
	endPublicationLocked()
}

func endPublicationLocked() {
	if running != nil {
		running.cancel()
		ended = running.ctx
		running = nil
	}
	selectionsRun.Store(false)
}

func workContextLocked() context.Context {
	switch {
	case running != nil:
		return running.ctx
	case ended != nil:
		return ended
	default:
		return context.Background()
	}
}

func startPublicationLocked() {
	ctx, cancel := context.WithCancel(context.Background())
	running = &publication{ctx: ctx, cancel: cancel}
	selectionsRun.Store(true)
}

func ScopeRuns(scope string) bool {
	current := selectedScope.Load()
	return selectionsRun.Load() && current != nil && *current == scope
}

func GroupLive(live func() bool) func() error {
	return func() error {
		if !live() {
			return ErrGroupReplaced
		}
		return nil
	}
}

func SelectIn(scope *string, group, selected string, check func() error, change func() (after func(context.Context), err error)) error {
	return selectIn(nil, scope, group, selected, check, change)
}

func selectIn(keep *CacheFile, scope *string, group, selected string, check func() error, change func() (after func(context.Context), err error)) error {
	var after func(context.Context)
	ctx := context.Background()
	err := func() error {
		selectionPublication.Lock()
		defer selectionPublication.Unlock()
		if scope != nil && !ScopeRuns(*scope) {
			return ErrScopeChanged
		}
		if err := check(); err != nil {
			return err
		}
		then, err := change()
		if err != nil {
			return err
		}
		if keep == nil {
			keep = Cache()
		}
		keep.SetSelected(group, selected)
		after = then
		ctx = workContextLocked()
		return nil
	}()
	if after != nil && ctx.Err() == nil {
		after(ctx)
	}
	return err
}
