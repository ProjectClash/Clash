package wire

import "github.com/metacubex/quic-go/internal/protocol"

type AckRange struct {
	Smallest protocol.PacketNumber
	Largest  protocol.PacketNumber
}

func (r AckRange) Len() protocol.PacketNumber {
	return r.Largest - r.Smallest + 1
}
