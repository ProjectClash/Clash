package outbound

import C "github.com/ProjectClash/Clash/constant"


func DeclaredType(a C.ProxyAdapter) (C.AdapterType, bool) {
	for {
		if placeholder, ok := a.(interface{ ClashDeclaredType() C.AdapterType }); ok {
			return placeholder.ClashDeclaredType(), true
		}
		switch wrapper := a.(type) {
		case *autoCloseProxyAdapter:
			a = wrapper.ProxyAdapter
		case *SingMux:
			a = wrapper.ProxyAdapter
		default:
			return 0, false
		}
	}
}
