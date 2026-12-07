// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (js || ts_omit_acme)

package tsnet

import (
	"crypto/tls"

	"github.com/metacubex/tailscale/feature"
)

func (s *Server) getCert(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return nil, feature.ErrUnavailable
}
