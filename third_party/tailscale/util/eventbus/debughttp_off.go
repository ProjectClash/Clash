// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (ios || android || !ts_enable_debugeventbus)

package eventbus

type tswebDebugHandler = any // actually *tsweb.DebugHandler; any to avoid import tsweb with ts_omit_debugeventbus

func (*Debugger) RegisterHTTP(td tswebDebugHandler) {}
