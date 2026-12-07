// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.26 && (ts_omit_appconnectors)

package appc

func (e *AppConnector) ObserveDNSResponse(res []byte) error { return nil }
