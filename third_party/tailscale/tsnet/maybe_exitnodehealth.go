// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (!ts_omit_exitnodehealth && !ts_omit_health && !ts_omit_useexitnode)

package tsnet

import _ "github.com/metacubex/tailscale/feature/exitnodehealth"
