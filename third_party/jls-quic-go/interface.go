package quic

import (
	"context"
	"errors"
	"github.com/metacubex/jls-tls"
	"golang.org/x/exp/slices"
	"net"
	"time"

	"github.com/metacubex/jls-quic-go/internal/handshake"
	"github.com/metacubex/jls-quic-go/internal/protocol"
	"github.com/metacubex/jls-quic-go/qlogwriter"
)

type StreamID = protocol.StreamID

type Version = protocol.Version

const (
	Version1 = protocol.Version1
	Version2 = protocol.Version2
)

func SupportedVersions() []Version {
	return slices.Clone(protocol.SupportedVersions)
}

type ClientToken struct {
	data []byte
	rtt  time.Duration
}

type TokenStore interface {
	Pop(key string) (token *ClientToken)

	Put(key string, token *ClientToken)
}

type JLSPacketDialer func(ctx context.Context, network, address string) (net.PacketConn, net.Addr, error)

type JLSConfig struct {
	UpstreamAddr string
	RateLimit    uint64
	PacketDialer JLSPacketDialer
}


var Err0RTTRejected = errors.New("0-RTT rejected")

var ErrWouldBlock = errors.New("operation would block")

var ErrWriteLimitReached = errors.New("write limit reached")

var QUICVersionContextKey = handshake.QUICVersionContextKey

type StatelessResetKey [32]byte

type TokenGeneratorKey = handshake.TokenProtectorKey

type ConnectionID = protocol.ConnectionID

func ConnectionIDFromBytes(b []byte) ConnectionID {
	return protocol.ParseConnectionID(b)
}

type ConnectionIDGenerator interface {
	GenerateConnectionID() (ConnectionID, error)

	ConnectionIDLen() int
}

type Config struct {
	GetConfigForClient func(info *ClientInfo) (*Config, error)
	Versions []Version
	JLSConfig *JLSConfig
	HandshakeIdleTimeout time.Duration
	MaxIdleTimeout time.Duration
	TokenStore TokenStore
	InitialStreamReceiveWindow uint64
	MaxStreamReceiveWindow uint64
	InitialConnectionReceiveWindow uint64
	MaxConnectionReceiveWindow uint64
	AllowConnectionWindowIncrease func(conn *Conn, delta uint64) bool
	MaxIncomingStreams int64
	MaxIncomingUniStreams int64
	KeepAlivePeriod time.Duration
	InitialPacketSize uint16
	DisablePathMTUDiscovery bool
	MaxUDPPayloadSize uint16
	Allow0RTT bool
	EnableDatagrams bool
	EnableStreamResetPartialDelivery bool

	Tracer func(ctx context.Context, isClient bool, connID ConnectionID) qlogwriter.Trace

	MaxDatagramFrameSize int64

	DisablePathManager bool
}

type ClientInfo struct {
	RemoteAddr net.Addr
	AddrVerified bool
}

type ConnectionState struct {
	TLS tls.ConnectionState
	SupportsDatagrams struct {
		Remote, Local bool
	}
	SupportsStreamResetPartialDelivery struct {
		Remote, Local bool
	}
	Used0RTT bool
	Version Version
	GSO bool
}
