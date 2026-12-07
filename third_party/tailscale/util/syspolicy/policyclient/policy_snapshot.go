// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (ts_enable_syspolicy)

package policyclient

import (
	"github.com/metacubex/tailscale/util/syspolicy/pkey"
	"github.com/metacubex/tailscale/util/syspolicy/setting"
)

// PolicySnapshot is an alias for [settings.Snapshot] unless syspolicy is omitted
// from the build.
type policySnapshot = setting.Snapshot

func GetStringArrayFromSnapshot(snapshot *PolicySnapshot, key pkey.Key) []string {
	if snapshot == nil {
		return nil
	}
	values, _ := snapshot.Get(key).([]string)
	return values
}
