//go:build go1.26 && (windows || wasm || plan9 || tamago)

// SPDX-License-Identifier: MIT

package rwcancel

type RWCancel struct{}

func (*RWCancel) Cancel() {}
