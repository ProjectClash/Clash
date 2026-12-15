package quic

import (
	"testing"
	"time"

	"github.com/metacubex/jls-quic-go/internal/monotime"
	"github.com/metacubex/jls-quic-go/internal/protocol"
	"github.com/metacubex/jls-quic-go/internal/qerr"
	"github.com/metacubex/jls-quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

func TestStreamFlowControlReceiving(t *testing.T) {
	fc := newStreamFlowController(
		42,
		newConnectionFlowController(
			protocol.MaxByteCount,
			protocol.MaxByteCount,
			nil,
			utils.NewRTTStats(),
			utils.DefaultLogger,
		),
		100,
		protocol.MaxByteCount,
		protocol.MaxByteCount,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)

	require.NoError(t, fc.UpdateHighestReceived(50, false, monotime.Now()))
	require.NoError(t, fc.UpdateHighestReceived(50, false, monotime.Now()))
	require.NoError(t, fc.UpdateHighestReceived(40, false, monotime.Now()))
	require.NoError(t, fc.UpdateHighestReceived(60, false, monotime.Now()))

	err := fc.UpdateHighestReceived(101, false, monotime.Now())
	var terr *qerr.TransportError
	require.ErrorAs(t, err, &terr)
	require.Equal(t, qerr.FlowControlError, terr.ErrorCode)
	require.Equal(t, "received 101 bytes on stream 42, allowed 100 bytes", terr.ErrorMessage)
}

func TestStreamFlowControllerFinalOffset(t *testing.T) {
	newFC := func() *streamFlowController {
		return newStreamFlowController(
			42,
			newConnectionFlowController(
				protocol.MaxByteCount,
				protocol.MaxByteCount,
				nil,
				utils.NewRTTStats(),
				utils.DefaultLogger,
			),
			protocol.MaxByteCount,
			protocol.MaxByteCount,
			protocol.MaxByteCount,
			utils.NewRTTStats(),
			utils.DefaultLogger,
		)
	}

	t.Run("duplicate final offset", func(t *testing.T) {
		fc := newFC()
		require.NoError(t, fc.UpdateHighestReceived(50, true, monotime.Now()))
		require.NoError(t, fc.UpdateHighestReceived(50, true, monotime.Now()))
	})

	t.Run("inconsistent final offset", func(t *testing.T) {
		fc := newFC()
		require.NoError(t, fc.UpdateHighestReceived(50, true, monotime.Now()))
		err := fc.UpdateHighestReceived(51, true, monotime.Now())
		require.Error(t, err)
		var terr *qerr.TransportError
		require.ErrorAs(t, err, &terr)
		require.Equal(t, qerr.FinalSizeError, terr.ErrorCode)
		require.Equal(t, "received inconsistent final offset for stream 42 (old: 50, new: 51 bytes)", terr.ErrorMessage)
	})

	t.Run("non-final offset past final offset", func(t *testing.T) {
		fc := newFC()
		require.NoError(t, fc.UpdateHighestReceived(50, true, monotime.Now()))
		err := fc.UpdateHighestReceived(60, false, monotime.Now())
		var terr *qerr.TransportError
		require.ErrorAs(t, err, &terr)
		require.Equal(t, qerr.FinalSizeError, terr.ErrorCode)
		require.Equal(t, "received offset 60 for stream 42, but final offset was already received at 50", terr.ErrorMessage)
	})

	t.Run("final offset smaller than previous offset", func(t *testing.T) {
		fc := newFC()
		require.NoError(t, fc.UpdateHighestReceived(50, false, monotime.Now()))
		err := fc.UpdateHighestReceived(40, true, monotime.Now())
		var terr *qerr.TransportError
		require.ErrorAs(t, err, &terr)
		require.Equal(t, qerr.FinalSizeError, terr.ErrorCode)
		require.Equal(t, "received final offset 40 for stream 42, but already received offset 50 before", terr.ErrorMessage)
	})
}

func TestStreamAbandoning(t *testing.T) {
	connFC := newConnectionFlowController(
		100,
		protocol.MaxByteCount,
		nil,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)
	require.True(t, connFC.UpdateSendWindow(300))
	fc := newStreamFlowController(
		42,
		connFC,
		60,
		protocol.MaxByteCount,
		100,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)

	require.NoError(t, fc.UpdateHighestReceived(50, true, monotime.Now()))
	require.Zero(t, fc.GetWindowUpdate(monotime.Now()))
	require.Zero(t, connFC.GetWindowUpdate(monotime.Now()))

	fc.Abandon()
	require.Equal(t, protocol.ByteCount(150), connFC.GetWindowUpdate(monotime.Now()))
}

func TestStreamSendWindow(t *testing.T) {
	connFC := newConnectionFlowController(
		protocol.MaxByteCount,
		protocol.MaxByteCount,
		nil,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)
	require.True(t, connFC.UpdateSendWindow(300))
	fc := newStreamFlowController(
		42,
		connFC,
		protocol.MaxByteCount,
		protocol.MaxByteCount,
		100,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)
	require.Equal(t, protocol.ByteCount(100), fc.SendWindowSize())
	require.True(t, fc.TryAddBytesSent(50))
	require.False(t, fc.IsNewlyBlocked())
	require.Equal(t, protocol.ByteCount(50), fc.SendWindowSize())
	require.True(t, fc.TryAddBytesSent(50))
	require.True(t, fc.IsNewlyBlocked())
	require.Zero(t, fc.SendWindowSize())
	require.False(t, fc.IsNewlyBlocked())

	require.True(t, fc.UpdateSendWindow(1000))
	require.False(t, fc.UpdateSendWindow(999))

	require.False(t, fc.IsNewlyBlocked())
	require.Equal(t, protocol.ByteCount(200), fc.SendWindowSize())
	require.True(t, fc.TryAddBytesSent(200))
	require.Zero(t, fc.SendWindowSize())
	require.False(t, fc.IsNewlyBlocked())
}

func TestStreamFlowControllerTryAddBytesSent(t *testing.T) {
	connFC := newConnectionFlowController(
		protocol.MaxByteCount,
		protocol.MaxByteCount,
		nil,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)
	require.True(t, connFC.UpdateSendWindow(10))
	fc := newStreamFlowController(
		42,
		connFC,
		protocol.MaxByteCount,
		protocol.MaxByteCount,
		100,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)

	require.True(t, fc.TryAddBytesSent(6))
	require.False(t, fc.TryAddBytesSent(5))
	require.Equal(t, protocol.ByteCount(4), connFC.SendWindowSize())
}

func TestStreamWindowUpdate(t *testing.T) {
	fc := newStreamFlowController(
		42,
		newConnectionFlowController(
			protocol.MaxByteCount,
			protocol.MaxByteCount,
			nil,
			utils.NewRTTStats(),
			utils.DefaultLogger,
		),
		100,
		100,
		protocol.MaxByteCount,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)
	require.Zero(t, fc.GetWindowUpdate(monotime.Now()))
	hasStreamWindowUpdate, _ := fc.AddBytesRead(24)
	require.False(t, hasStreamWindowUpdate)
	require.Zero(t, fc.GetWindowUpdate(monotime.Now()))
	hasStreamWindowUpdate, _ = fc.AddBytesRead(1)
	require.True(t, hasStreamWindowUpdate)
	require.Equal(t, protocol.ByteCount(125), fc.GetWindowUpdate(monotime.Now()))

	hasStreamWindowUpdate, _ = fc.AddBytesRead(24)
	require.False(t, hasStreamWindowUpdate)
	require.Zero(t, fc.GetWindowUpdate(monotime.Now()))
	hasStreamWindowUpdate, _ = fc.AddBytesRead(1)
	require.True(t, hasStreamWindowUpdate)
	require.Equal(t, protocol.ByteCount(150), fc.GetWindowUpdate(monotime.Now()))

	require.NoError(t, fc.UpdateHighestReceived(100, true, monotime.Now()))
	fc.AddBytesRead(50)
	require.Zero(t, fc.GetWindowUpdate(monotime.Now()))
}

func TestStreamConnectionWindowUpdate(t *testing.T) {
	connFC := newConnectionFlowController(
		100,
		protocol.MaxByteCount,
		nil,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)
	fc := newStreamFlowController(
		42,
		connFC,
		1000,
		protocol.MaxByteCount,
		protocol.MaxByteCount,
		utils.NewRTTStats(),
		utils.DefaultLogger,
	)

	hasStreamWindowUpdate, hasConnWindowUpdate := fc.AddBytesRead(50)
	require.False(t, hasStreamWindowUpdate)
	require.Zero(t, fc.GetWindowUpdate(monotime.Now()))
	require.True(t, hasConnWindowUpdate)
	require.NotZero(t, connFC.GetWindowUpdate(monotime.Now()))
}

func TestStreamWindowAutoTuning(t *testing.T) {
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(time.Second, 0)
	require.Equal(t, time.Second, rttStats.SmoothedRTT())

	connFC := newConnectionFlowController(
		150,
		350,
		func(size protocol.ByteCount) bool { return true },
		rttStats,
		utils.DefaultLogger,
	)
	fc := newStreamFlowController(
		42,
		connFC,
		100,
		399,
		protocol.MaxByteCount,
		rttStats,
		utils.DefaultLogger,
	)

	now := monotime.Now()
	require.NoError(t, fc.UpdateHighestReceived(100, false, now))

	now = now.Add(2500 * time.Millisecond)
	fc.AddBytesRead(51)
	require.Equal(t, protocol.ByteCount(51+100), fc.GetWindowUpdate(now))
	require.Equal(t, protocol.ByteCount(51+150), connFC.getWindowUpdate(now))

	now = now.Add(2 * time.Second)
	fc.AddBytesRead(51)
	require.Equal(t, protocol.ByteCount(102+2*100), fc.GetWindowUpdate(now))
	require.Equal(t, protocol.ByteCount(102+300), connFC.GetWindowUpdate(now))

	now = now.Add(2 * time.Second)
	fc.AddBytesRead(101)
	require.Equal(t, protocol.ByteCount(203+399), fc.GetWindowUpdate(now))
	require.Equal(t, protocol.ByteCount(203+350), connFC.GetWindowUpdate(now))
}
