// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (ts_enable_debug)

package controlclient

import "github.com/metacubex/tailscale/metrics"

var patchifyMissStats = metrics.NewLabelMap("counter_patchify_miss", "why")

func init() {
	patchifyMissOnFalse = func(field string) {
		patchifyMissStats.Add(field, 1)
	}
}
