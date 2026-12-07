// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (!windows)

package osdiag

func supportInfo(LogSupportInfoReason) map[string]any {
	return nil
}
