//go:build darwin

package quic

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	macOSVersion11 = 20
	macOSVersion15 = 24
)

func setDF(rawConn syscall.RawConn) (bool, error) {
	version, err := getMacOSVersion()
	if err != nil || version < macOSVersion11 {
		return false, err
	}

	var controlErr error
	var disableDF bool
	if err := rawConn.Control(func(fd uintptr) {
		addr, err := unix.Getsockname(int(fd))
		if err != nil {
			controlErr = fmt.Errorf("getsockname: %w", err)
			return
		}

		switch addr.(type) {
		case *unix.SockaddrInet4:
			controlErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_DONTFRAG, 1)
		case *unix.SockaddrInet6:
			controlErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)

			if version < macOSVersion15 {
				v6only, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY)
				if err != nil {
					controlErr = fmt.Errorf("getting IPV6_V6ONLY: %w", err)
					return
				}
				disableDF = v6only == 0
			}
		default:
			controlErr = fmt.Errorf("unknown address type: %T", addr)
		}
	}); err != nil {
		return false, err
	}
	if controlErr != nil {
		return false, controlErr
	}
	return !disableDF, nil
}

func isSendMsgSizeErr(err error) bool {
	return errors.Is(err, unix.EMSGSIZE)
}

func isRecvMsgSizeErr(error) bool { return false }

func getMacOSVersion() (int, error) {
	uname := &unix.Utsname{}
	if err := unix.Uname(uname); err != nil {
		return 0, err
	}
	before, _, ok := strings.Cut(string(uname.Release[:]), ".")
	if !ok {
		return 0, nil
	}
	version, err := strconv.Atoi(before)
	if err != nil {
		return 0, err
	}
	return version, nil
}
