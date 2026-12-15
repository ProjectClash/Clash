package wire

import (
	"testing"

	"github.com/metacubex/jls-quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)


func clashParsedStreamFrame(t *testing.T, dataLen int) *StreamFrame {
	t.Helper()
	data := encodeVarInt(4)
	data = append(data, encodeVarInt(uint64(dataLen))...)
	data = append(data, make([]byte, dataLen)...)
	frame, l, err := ParseStreamFrame(data, 0x8^0x2, protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, len(data), l)
	require.Len(t, frame.Data, dataLen)
	return frame
}

func TestAReceivedStreamFrameThatFits1280BytesIsHeldIn1280(t *testing.T) {
	for _, dataLen := range []int{protocol.MinStreamFrameBufferSize, 1170, 1280} {
		frame := clashParsedStreamFrame(t, dataLen)
		require.Equal(t, 1280, cap(frame.Data), "a %d-byte frame", dataLen)
		frame.PutBack()
	}
}

func TestAReceivedStreamFrameOver1280BytesIsHeldIn1452(t *testing.T) {
	for _, dataLen := range []int{1281, 1410, protocol.MaxPacketBufferSize} {
		frame := clashParsedStreamFrame(t, dataLen)
		require.Equal(t, protocol.MaxPacketBufferSize, cap(frame.Data), "a %d-byte frame", dataLen)
		frame.PutBack()
	}
}

func TestAFrameToSendStillGetsTheFullBuffer(t *testing.T) {
	frame := GetStreamFrame()
	require.Equal(t, protocol.MaxPacketBufferSize, cap(frame.Data))
	frame.PutBack()
}

func TestAStreamFrameOfAnotherCapacityIsNotPutBack(t *testing.T) {
	frame := clashParsedStreamFrame(t, 1170)
	frame.Data = make([]byte, 0, 1300)
	require.Panics(t, func() { frame.PutBack() })
}
