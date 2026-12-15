package wire

import (
	"github.com/metacubex/quic-go/internal/protocol"
)

type PingFrame struct{}

func (f *PingFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	return append(b, byte(FrameTypePing)), nil
}

func (f *PingFrame) Length(_ protocol.Version) protocol.ByteCount {
	return 1
}
