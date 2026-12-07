// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (!ts_omit_routecheck)

package ipnlocal

import (
	"github.com/metacubex/tailscale/net/routecheck"
	"github.com/metacubex/tailscale/tailcfg"
)

func isRouteCheckEnabled(self tailcfg.NodeView) bool {
	return routecheck.IsEnabled(self)
}
