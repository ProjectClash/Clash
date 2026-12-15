package utils

import (
	"golang.org/x/exp/constraints"
)

func isNaN[T constraints.Ordered](x T) bool {
	return x != x
}

func Min[T constraints.Ordered](x, y T) T {
	if isNaN(x) {
		return x
	}
	if isNaN(y) {
		return y
	}
	if x < y {
		return x
	}
	return y
}

func Max[T constraints.Ordered](x, y T) T {
	if isNaN(x) {
		return x
	}
	if isNaN(y) {
		return y
	}
	if x < y {
		return y
	}
	return x
}
