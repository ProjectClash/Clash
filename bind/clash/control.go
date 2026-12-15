package clash

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ProjectClash/Clash/adapter"
	"github.com/ProjectClash/Clash/adapter/outboundgroup"
	"github.com/ProjectClash/Clash/common/utils"
	"github.com/ProjectClash/Clash/component/profile/cachefile"
	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/tunnel"
	"github.com/ProjectClash/Clash/tunnel/statistic"
)

const defaultURLTestURL = "https://www.gstatic.com/generate_204"

func SelectProxy(group, name string) error {
	proxy, ok := tunnel.Proxies()[group]
	if !ok {
		return bridgeSafeError(fmt.Errorf("clash: proxy group %q not found", group))
	}
	selector, ok := proxy.Adapter().(outboundgroup.SelectAble)
	if !ok {
		return bridgeSafeError(fmt.Errorf("clash: %q is not a selectable group", group))
	}
	if hook := selectionTestHookBeforePick; hook != nil {
		hook()
	}
	err := cachefile.Cache().Select(group, name, groupStillRuns(group, proxy), func() error { return selector.Set(name) })
	if errors.Is(err, cachefile.ErrGroupReplaced) {
		return bridgeSafeError(fmt.Errorf("clash: %q changed with the configuration before %q was picked; pick again", group, name))
	}
	if err != nil {
		return bridgeSafeError(fmt.Errorf("clash: select %q in %q: %w", name, group, err))
	}
	return nil
}

func groupStillRuns(group string, proxy C.Proxy) func() bool {
	return func() bool {
		live, ok := tunnel.Proxies()[group]
		return ok && live == proxy
	}
}

var selectionTestHookBeforePick func()

func UnfixProxy(group string) error {
	proxy, ok := tunnel.Proxies()[group]
	if !ok {
		return bridgeSafeError(fmt.Errorf("clash: proxy group %q not found", group))
	}
	selector, ok := proxy.Adapter().(outboundgroup.SelectAble)
	if !ok {
		return bridgeSafeError(fmt.Errorf("clash: %q is not a selectable group", group))
	}
	if _, manual := proxy.Adapter().(*outboundgroup.Selector); manual {
		return bridgeSafeError(fmt.Errorf("clash: %q is a selector; only automatic groups unfix", group))
	}
	err := cachefile.Cache().Select(group, "", groupStillRuns(group, proxy), func() error { selector.ForceSet(""); return nil })
	if errors.Is(err, cachefile.ErrGroupReplaced) {
		return bridgeSafeError(fmt.Errorf("clash: %q changed with the configuration before it was unfixed; try again", group))
	}
	return nil
}

var urlTestExpectedStatus = mustStatusRanges("200-299")

func mustStatusRanges(spec string) utils.IntRanges[uint16] {
	ranges, err := utils.NewUnsignedRanges[uint16](spec)
	if err != nil {
		panic("clash: invalid URL test status range " + spec + ": " + err.Error())
	}
	return ranges
}

func URLTest(name, url string) int32 {
	proxy, ok := lookupNode(name)
	if !ok {
		return -1
	}
	return urlTestDelay(proxy, url)
}

func proxyFromProviders(name string) (C.Proxy, bool) {
	var found C.Proxy
	for _, proxy := range providerNodesNamed(name) {
		if found != nil {
			return nil, false
		}
		found = proxy
	}
	return found, found != nil
}

func lookupNode(name string) (C.Proxy, bool) {
	if proxy, ok := lookupRunningProxy(name); ok {
		return proxy, true
	}
	return proxyFromProviders(name)
}

func urlTestDelay(proxy C.Proxy, url string) int32 {
	if url == "" {
		url = defaultURLTestURL
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if outcomes, ok := proxy.(adapter.URLTestOutcomeProvider); ok {
		outcome, err := outcomes.URLTestOutcome(ctx, url, urlTestExpectedStatus)
		if err != nil || !outcome.Satisfied {
			return -1
		}
		return int32(outcome.Delay)
	}
	delay, err := proxy.URLTest(ctx, url, nil)
	if err != nil {
		return -1
	}
	return int32(delay)
}

func CloseConnection(id string) bool {
	if c := statistic.DefaultManager.Get(id); c != nil {
		_ = c.Close()
		return true
	}
	return false
}

func CloseAllConnections() {
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		_ = c.Close()
		return true
	})
}
