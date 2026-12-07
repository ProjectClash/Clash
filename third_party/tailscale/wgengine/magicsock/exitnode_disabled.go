// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (ts_omit_exitnodehealth || ts_omit_health || ts_omit_useexitnode)

package magicsock

import (
	"github.com/metacubex/tailscale/tstime/mono"
	"github.com/metacubex/tailscale/types/key"
)

func (*endpoint) reportExitNodeHeartbeatStateLocked()      {}
func (*endpoint) checkExitNodeResponsiveness()             {}
func (*Conn) reportExitNodePong(key.NodePublic, mono.Time) {}
