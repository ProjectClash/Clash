// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (!(js || ((linux || darwin) && ts_debug_websockets)))

package derphttp

const canWebsockets = false
