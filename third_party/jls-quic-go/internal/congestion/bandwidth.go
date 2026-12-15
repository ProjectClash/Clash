package congestion

import (
	"time"

	"github.com/metacubex/jls-quic-go/internal/protocol"
)

type Bandwidth uint64

const (
	BitsPerSecond Bandwidth = 1
	BytesPerSecond = 8 * BitsPerSecond
)

func BandwidthFromDelta(bytes protocol.ByteCount, delta time.Duration) Bandwidth {
	return Bandwidth(bytes) * Bandwidth(time.Second) / Bandwidth(delta) * BytesPerSecond
}
