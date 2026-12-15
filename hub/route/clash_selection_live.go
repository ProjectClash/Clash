package route

import (
	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/tunnel"
)

func groupStillRuns(proxy C.Proxy) func() bool {
	return func() bool {
		live, ok := tunnel.LookupProxy(proxy.Name())
		return ok && live == proxy
	}
}
