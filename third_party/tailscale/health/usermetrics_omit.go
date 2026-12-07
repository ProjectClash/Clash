// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (ts_omit_health || !ts_enable_usermetrics)

package health

func (t *Tracker) SetMetricsRegistry(any) {}
