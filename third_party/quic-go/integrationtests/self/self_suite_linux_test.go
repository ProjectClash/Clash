//go:build linux

package self_test

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func isPermissionError(err error) bool {
	var serr *os.SyscallError
	if errors.As(err, &serr) {
		return serr.Syscall == "sendmsg" && serr.Err == unix.EPERM
	}
	return false
}
