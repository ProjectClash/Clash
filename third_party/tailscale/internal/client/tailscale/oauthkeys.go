//go:build go1.26

// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailscale

import (
	"context"

	"net/http"
	"github.com/metacubex/tailscale/feature"
)

type ResolveAuthKeyArgs struct {
	// Authkey is a standard device auth key or an OAuth client secret to resolve into an auth key.
	AuthKey string
	// Tags is the list of tags being advertised by the client (required to be provided for the
	// OAuth secret case, and required to be the same as the list of tags for which the OAuth
	// secret is allowed to issue auth keys).
	Tags []string
	// AuthExchangeAttempts is the maximum number of token acquisition attempts on
	// transient errors, using exponential backoff. Values <= 1 make one attempt.
	AuthExchangeAttempts int
	// HTTPClient optionally specifies the client used for both the OAuth token
	// exchange and the subsequent auth key request.
	HTTPClient *http.Client
}

// HookResolveAuthKey resolves to [oauthkey.ResolveAuthKey] when the
// corresponding feature tag is enabled in the build process.
var HookResolveAuthKey feature.Hook[func(ctx context.Context, args ResolveAuthKeyArgs) (string, error)]
