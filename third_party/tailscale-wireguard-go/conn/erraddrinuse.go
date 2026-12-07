//go:build go1.26 && (!plan9)

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package conn

import "syscall"

func init() {
	errEADDRINUSE = syscall.EADDRINUSE
}
