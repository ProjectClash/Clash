// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (linux && ts_appliance)

package hostinfo

func init() {
	linuxBuildTagPackageType = "tsapp"
}
