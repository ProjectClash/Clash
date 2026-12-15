package quicpackettest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/qlog"
	"github.com/metacubex/quic-go/qlogwriter"
	"github.com/metacubex/tls"
)

var ALPNs = []string{"h3", "hysteria", "doq", "doq-i02", "doq-i00", "dq", "tuic"}

type Server struct {
	Addr netip.AddrPort

	advertised chan int64
	closeOnce  sync.Once
	close      func()

	mu      sync.Mutex
	largest int
}

func Start(t testing.TB) *Server {
	t.Helper()
	s := &Server{advertised: make(chan int64, 16)}

	serverConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.Listen(serverConn, serverTLSConfig(t), &quic.Config{
		EnableDatagrams: true,
		Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
			return trace{s}
		},
	})
	if err != nil {
		_ = serverConn.Close()
		t.Fatal(err)
	}
	var conns []*quic.Conn
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			conns = append(conns, conn)
		}
	}()

	relayConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s.Addr = relayConn.LocalAddr().(*net.UDPAddr).AddrPort()
	go s.relay(relayConn, serverConn.LocalAddr().(*net.UDPAddr))

	s.close = func() {
		_ = listener.Close()
		<-accepted
		for _, conn := range conns {
			_ = conn.CloseWithError(0, "")
		}
		time.Sleep(100 * time.Millisecond)
		_ = serverConn.Close()
		_ = relayConn.Close()
	}
	t.Cleanup(s.Close)
	return s
}

func (s *Server) Close() { s.closeOnce.Do(s.close) }

func (s *Server) relay(relayConn *net.UDPConn, server *net.UDPAddr) {
	upstreams := map[netip.AddrPort]*net.UDPConn{}
	defer func() {
		for _, upstream := range upstreams {
			_ = upstream.Close()
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, client, err := relayConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		if n > s.largest {
			s.largest = n
		}
		s.mu.Unlock()
		upstream := upstreams[client]
		if upstream == nil {
			upstream, err = net.DialUDP("udp", nil, server)
			if err != nil {
				continue
			}
			upstreams[client] = upstream
			go func() {
				back := make([]byte, 65535)
				for {
					n, err := upstream.Read(back)
					if err != nil {
						return
					}
					_, _ = relayConn.WriteToUDPAddrPort(back[:n], client)
				}
			}()
		}
		_, _ = upstream.Write(buf[:n])
	}
}

func (s *Server) Advertised(t testing.TB, timeout time.Duration) int64 {
	t.Helper()
	select {
	case size := <-s.advertised:
		return size
	case <-time.After(timeout):
		t.Fatalf("no client transport parameters reached the server within %v", timeout)
		return 0
	}
}

func (s *Server) LargestDatagram() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.largest
}

type trace struct{ s *Server }

func (tr trace) AddProducer() qlogwriter.Recorder { return recorder(tr) }
func (trace) SupportsSchemas(string) bool         { return true }

type recorder struct{ s *Server }

func (r recorder) RecordEvent(event qlogwriter.Event) {
	params, ok := event.(qlog.ParametersSet)
	if !ok || params.Restore || params.Initiator != qlog.InitiatorRemote {
		return
	}
	select {
	case r.s.advertised <- int64(params.MaxUDPPayloadSize):
	default:
	}
}

func (recorder) Close() error { return nil }

func serverTLSConfig(t testing.TB) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   ALPNs,
	}
}
