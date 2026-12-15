//go:build !linux && !windows && !darwin

package quic

import (
	"syscall"
)

func setDF(syscall.RawConn) (bool, error) {
	return false, nil
}

func isSendMsgSizeErr(err error) bool {
	return false
}

func isRecvMsgSizeErr(err error) bool {
	return false
}
