// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (plan9)

package safesocket

import (
	"context"
	"net"
)

func connect(_ context.Context, path string) (net.Conn, error) {
	return net.Dial("tcp", "localhost:5252")
}

func listen(path string) (net.Listener, error) {
	return net.Listen("tcp", "localhost:5252")
}
