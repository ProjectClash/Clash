// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && ((!linux && !darwin) || android || ios)

package magicsock

import "github.com/metacubex/tailscale/disco"

func (c *Conn) DontFragSetting() (bool, error) {
	return false, nil
}

func (c *Conn) ShouldPMTUD() bool {
	return false
}

func (c *Conn) PeerMTUEnabled() bool {
	return false
}

func (c *Conn) UpdatePMTUD() {
}

func pmtuShouldLogDiscoTxErr(m disco.Message, err error) bool {
	return true
}
