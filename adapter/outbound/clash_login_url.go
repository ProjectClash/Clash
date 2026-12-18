package outbound


func (a *autoCloseProxyAdapter) ClashLoginURL() string { return wrappedLoginURL(a.ProxyAdapter) }

func (s *SingMux) ClashLoginURL() string { return wrappedLoginURL(s.ProxyAdapter) }

func wrappedLoginURL(inner ProxyAdapter) string {
	if waiting, ok := inner.(interface{ ClashLoginURL() string }); ok {
		return waiting.ClashLoginURL()
	}
	return ""
}
