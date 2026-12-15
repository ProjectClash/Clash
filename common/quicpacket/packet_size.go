package quicpacket

import (
	jlsquic "github.com/metacubex/jls-quic-go"
	"github.com/metacubex/quic-go"
)

const Size = 1200

func Apply(config *quic.Config, disableMTUDiscovery *bool) {
	if disableMTUDiscovery != nil && !*disableMTUDiscovery {
		config.DisablePathMTUDiscovery = false
		return
	}
	config.DisablePathMTUDiscovery = true
	if config.InitialPacketSize == 0 {
		config.InitialPacketSize = Size
	}
	config.MaxUDPPayloadSize = Size
}

func ApplyJLS(config *jlsquic.Config, disableMTUDiscovery *bool) {
	if disableMTUDiscovery != nil && !*disableMTUDiscovery {
		config.DisablePathMTUDiscovery = false
		return
	}
	config.DisablePathMTUDiscovery = true
	if config.InitialPacketSize == 0 {
		config.InitialPacketSize = Size
	}
	config.MaxUDPPayloadSize = Size
}
