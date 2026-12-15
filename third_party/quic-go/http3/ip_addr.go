package http3

import (
	"net"
	"strings"
)

type addrList []net.IPAddr

func isIPv4(addr net.IPAddr) bool {
	return addr.IP.To4() != nil
}

func isNotIPv4(addr net.IPAddr) bool { return !isIPv4(addr) }

func (addrs addrList) forResolve(network, addr string) net.IPAddr {
	var want6 bool
	switch network {
	case "ip":
		want6 = strings.ContainsRune(addr, ':')
	case "tcp", "udp":
		want6 = strings.ContainsRune(addr, '[')
	}
	if want6 {
		return addrs.first(isNotIPv4)
	}
	return addrs.first(isIPv4)
}

func (addrs addrList) first(strategy func(net.IPAddr) bool) net.IPAddr {
	for _, addr := range addrs {
		if strategy(addr) {
			return addr
		}
	}
	return addrs[0]
}
