package outbound

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/ProjectClash/Clash/common/quicpacket/quicpackettest"
	"github.com/ProjectClash/Clash/common/structure"
	C "github.com/ProjectClash/Clash/constant"
)


const (
	clashQUICPacketSize         = 1200
	clashQUICUpstreamAdvertised = 1452
)

func clashQUICPacketSizeNodes() map[string]map[string]any {
	return map[string]map[string]any{
		"tuic": {
			"type": "tuic", "uuid": "9f3fe162-0d26-475b-9f8c-7f121923206a", "password": "password",
			"sni": "example.com", "skip-cert-verify": true, "alpn": []any{"h3"}, "udp-relay-mode": "native",
		},
		"hysteria2": {
			"type": "hysteria2", "password": "password", "sni": "example.com", "skip-cert-verify": true,
		},
		"hysteria": {
			"type": "hysteria", "auth-str": "password", "up": "10", "down": "10",
			"sni": "example.com", "skip-cert-verify": true,
		},
		"shadowquic": {
			"type": "shadowquic", "username": "user", "password": "password", "sni": "example.com",
		},
	}
}

func clashQUICPacketSizeNode(t *testing.T, mapping map[string]any, server *quicpackettest.Server) C.ProxyAdapter {
	t.Helper()
	mapping["name"] = mapping["type"]
	mapping["server"] = server.Addr.Addr().String()
	mapping["port"] = int(server.Addr.Port())
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	var node C.ProxyAdapter
	var err error
	switch mapping["type"] {
	case "tuic":
		var option TuicOption
		if err = decoder.Decode(mapping, &option); err == nil {
			node, err = NewTuic(option)
		}
	case "hysteria2":
		var option Hysteria2Option
		if err = decoder.Decode(mapping, &option); err == nil {
			node, err = NewHysteria2(option)
		}
	case "hysteria":
		var option HysteriaOption
		if err = decoder.Decode(mapping, &option); err == nil {
			node, err = NewHysteria(option)
		}
	case "shadowquic":
		var option ShadowQuicOption
		if err = decoder.Decode(mapping, &option); err == nil {
			node, err = NewShadowQuic(option)
		}
	default:
		t.Fatalf("no constructor for %v", mapping["type"])
	}
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := node.(io.Closer); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	return node
}

func clashQUICPacketSizeDial(t *testing.T, node C.ProxyAdapter, server *quicpackettest.Server) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := node.DialContext(ctx, clashTCPMetadata())
		if err == nil {
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		cancel()
		server.Close()
		<-done
	})
}

func TestQUICNodesSendAndAdvertise1200AndDoNotProbe(t *testing.T) {
	for name, mapping := range clashQUICPacketSizeNodes() {
		t.Run(name, func(t *testing.T) {
			server := quicpackettest.Start(t)
			node := clashQUICPacketSizeNode(t, mapping, server)
			clashQUICPacketSizeDial(t, node, server)
			advertised := server.Advertised(t, 5*time.Second)
			time.Sleep(500 * time.Millisecond)
			if advertised != clashQUICPacketSize {
				t.Errorf("%s advertises a max_udp_payload_size of %d, want %d", name, advertised, clashQUICPacketSize)
			}
			if largest := server.LargestDatagram(); largest > clashQUICPacketSize {
				t.Errorf("%s sent a %d-byte datagram, want none over %d", name, largest, clashQUICPacketSize)
			}
		})
	}
}

func TestAQUICNodeThatTurnsMTUDiscoveryOffSendsAndAdvertises1200(t *testing.T) {
	for _, name := range []string{"tuic", "hysteria", "shadowquic"} {
		t.Run(name, func(t *testing.T) {
			mapping := clashQUICPacketSizeNodes()[name]
			mapping["disable-mtu-discovery"] = true
			server := quicpackettest.Start(t)
			node := clashQUICPacketSizeNode(t, mapping, server)
			clashQUICPacketSizeDial(t, node, server)
			if advertised := server.Advertised(t, 5*time.Second); advertised != clashQUICPacketSize {
				t.Errorf("%s with disable-mtu-discovery: true advertises %d, want %d", name, advertised, clashQUICPacketSize)
			}
			if largest := server.LargestDatagram(); largest > clashQUICPacketSize {
				t.Errorf("%s with disable-mtu-discovery: true sent a %d-byte datagram, want none over %d", name, largest, clashQUICPacketSize)
			}
		})
	}
}

func TestAQUICNodeThatTurnsMTUDiscoveryOnRunsAsUpstream(t *testing.T) {
	for _, name := range []string{"tuic", "hysteria", "shadowquic"} {
		t.Run(name, func(t *testing.T) {
			mapping := clashQUICPacketSizeNodes()[name]
			mapping["disable-mtu-discovery"] = false
			server := quicpackettest.Start(t)
			node := clashQUICPacketSizeNode(t, mapping, server)
			clashQUICPacketSizeDial(t, node, server)
			if advertised := server.Advertised(t, 5*time.Second); advertised != clashQUICUpstreamAdvertised {
				t.Errorf("%s with disable-mtu-discovery: false advertises %d, want upstream's %d", name, advertised, clashQUICUpstreamAdvertised)
			}
		})
	}
}
