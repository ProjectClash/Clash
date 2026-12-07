// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (!ts_omit_aws)

package omit

// AWS is whether AWS support should be omitted from the build.
const AWS = false
