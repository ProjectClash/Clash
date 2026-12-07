// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (!linux)

package metrics

func currentFDs() int { return 0 }
