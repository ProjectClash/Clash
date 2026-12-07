// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (js && wasm)

package tsweb

func addProfilingHandlers(d *DebugHandler) {
	// No pprof in js builds, pprof doesn't work and bloats the build.
}
