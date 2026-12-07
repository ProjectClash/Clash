// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (!ts_omit_netlog && ts_enable_logtail)

package netlog

import _ "github.com/metacubex/tailscale/feature/netlog"
