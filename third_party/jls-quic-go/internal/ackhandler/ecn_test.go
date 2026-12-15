package ackhandler

import (
	"testing"

	"github.com/metacubex/jls-quic-go/internal/protocol"
	"github.com/metacubex/jls-quic-go/internal/utils"
	"github.com/metacubex/jls-quic-go/qlog"
	"github.com/metacubex/jls-quic-go/qlogwriter"
	"github.com/metacubex/jls-quic-go/testutils/events"

	"github.com/stretchr/testify/require"
)

func getAckedPackets(pns ...protocol.PacketNumber) []packetWithPacketNumber {
	var packets []packetWithPacketNumber
	for _, p := range pns {
		packets = append(packets, packetWithPacketNumber{PacketNumber: p})
	}
	return packets
}

func sendECNTestingPackets(t *testing.T, ecnTracker *ecnTracker, recorder *events.Recorder) {
	t.Helper()

	for i := protocol.PacketNumber(0); i < 9; i++ {
		require.Equal(t, protocol.ECT0, ecnTracker.Mode())
		require.Equal(t, protocol.ECT0, ecnTracker.Mode())
		ecnTracker.SentPacket(i, protocol.ECT0)
	}
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateTesting}},
		recorder.Events(),
	)
	require.Equal(t, protocol.ECT0, ecnTracker.Mode())
	recorder.Clear()
	ecnTracker.SentPacket(9, protocol.ECT0)
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateUnknown}},
		recorder.Events(),
	)
	recorder.Clear()
	require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
}

func TestECNTestingPacketsLoss(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)

	for i := protocol.PacketNumber(0); i < 10; i++ {
		require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
		ecnTracker.SentPacket(10+i, protocol.ECNNon)
	}

	for pn := protocol.PacketNumber(0); pn < 10; pn++ {
		if pn == 4 {
			continue
		}
		ecnTracker.LostPacket(pn)
	}
	ecnTracker.LostPacket(13)
	ecnTracker.LostPacket(14)

	require.Empty(t, eventRecorder.Events())
	eventRecorder.Clear()
	ecnTracker.LostPacket(4)
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.ECNStateUpdated{State: qlog.ECNStateFailed, Trigger: ecnFailedLostAllTestingPackets},
		},
		eventRecorder.Events(),
	)
}

func TestECNValidationInTestingState(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(utils.DefaultLogger, &eventRecorder)

	for i := 0; i < 5; i++ {
		require.Equal(t, protocol.ECT0, ecnTracker.Mode())
		ecnTracker.SentPacket(protocol.PacketNumber(i), protocol.ECT0)
	}
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateTesting}},
		eventRecorder.Events(),
	)
	eventRecorder.Clear()
	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(3), 1, 0, 0))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateCapable}},
		eventRecorder.Events(),
	)

	for i := 5; i < 100; i++ {
		require.Equal(t, protocol.ECT0, ecnTracker.Mode())
		ecnTracker.SentPacket(protocol.PacketNumber(i), protocol.ECT0)
	}
}

func TestECNValidationInUnknownState(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)

	for i := protocol.PacketNumber(0); i < 10; i++ {
		require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
		pn := 10 + i
		ecnTracker.SentPacket(pn, protocol.ECNNon)
		if i%2 == 0 {
			ecnTracker.LostPacket(pn)
		}
	}
	require.Empty(t, eventRecorder.Events())
	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(7), 1, 0, 0))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateCapable}},
		eventRecorder.Events(),
	)
}

func TestECNValidationFailures(t *testing.T) {
	t.Run("ECN bleaching", func(t *testing.T) {
		testECNValidationFailure(t, getAckedPackets(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12), 0, 0, 0, ecnFailedNoECNCounts)
	})

	t.Run("wrong ECN code point", func(t *testing.T) {
		testECNValidationFailure(t, getAckedPackets(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12), 0, 1, 0, ecnFailedMoreECNCountsThanSent)
	})

	t.Run("more ECN counts than sent packets", func(t *testing.T) {
		testECNValidationFailure(t, getAckedPackets(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12), 12, 0, 0, ecnFailedMoreECNCountsThanSent)
	})
}

func testECNValidationFailure(
	t *testing.T,
	ackedPackets []packetWithPacketNumber,
	ect0, ect1, ecnce int64,
	expectedTrigger string,
) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)
	for i := 10; i < 20; i++ {
		require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
		ecnTracker.SentPacket(protocol.PacketNumber(i), protocol.ECNNon)
	}

	require.False(t, ecnTracker.HandleNewlyAcked(ackedPackets, ect0, ect1, ecnce))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateFailed, Trigger: expectedTrigger}},
		eventRecorder.Events(),
	)
}

func TestECNValidationNotEnoughECNCounts(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)
	for i := 10; i < 20; i++ {
		require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
		ecnTracker.SentPacket(protocol.PacketNumber(i), protocol.ECNNon)
	}
	require.Empty(t, eventRecorder.Events())
	require.True(t, ecnTracker.HandleNewlyAcked(getAckedPackets(1, 2, 3, 12), 2, 0, 1))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateCapable}},
		eventRecorder.Events(),
	)
	eventRecorder.Clear()

	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(4, 5, 6, 15), 3, 0, 2))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateFailed, Trigger: ecnFailedTooFewECNCounts}},
		eventRecorder.Events(),
	)
}

func TestECNNonsensicalECNCountDecrease(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)
	for i := 10; i < 20; i++ {
		require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
		ecnTracker.SentPacket(protocol.PacketNumber(i), protocol.ECNNon)
	}
	require.Empty(t, eventRecorder.Events())
	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(1, 2, 3, 12), 3, 0, 0))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateCapable}},
		eventRecorder.Events(),
	)
	eventRecorder.Clear()

	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(4, 5, 6, 13), 2, 0, 0))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateFailed, Trigger: ecnFailedDecreasedECNCounts}},
		eventRecorder.Events(),
	)
	eventRecorder.Clear()

	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(7, 8, 9, 14), 5, 0, 0))
	require.Empty(t, eventRecorder.Events())
}

func TestECNACKReordering(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)
	for i := 10; i < 20; i++ {
		require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
		ecnTracker.SentPacket(protocol.PacketNumber(i), protocol.ECNNon)
	}
	require.Empty(t, eventRecorder.Events())

	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(1, 2, 3, 12), 8, 0, 0))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateCapable}},
		eventRecorder.Events(),
	)
}

func TestECNManglingAllPacketsMarkedCE(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)
	for i := 10; i < 20; i++ {
		require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
		ecnTracker.SentPacket(protocol.PacketNumber(i), protocol.ECNNon)
	}

	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(0, 1, 2, 3), 0, 0, 4))
	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(4, 5, 6, 10, 11, 12), 0, 0, 7))
	require.Empty(t, eventRecorder.Events())

	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(7, 8, 9, 13), 0, 0, 10))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateFailed, Trigger: ecnFailedManglingDetected}},
		eventRecorder.Events(),
	)
}

func TestECNManglingSomePacketsLostSomeMarkedCE(t *testing.T) {
	t.Run("packet loss first", func(t *testing.T) {
		testECNManglingSomePacketsLostSomeMarkedCE(t, true)
	})
	t.Run("CE marking first", func(t *testing.T) {
		testECNManglingSomePacketsLostSomeMarkedCE(t, false)
	})
}

func testECNManglingSomePacketsLostSomeMarkedCE(t *testing.T, packetLossFirst bool) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)
	for i := 10; i < 20; i++ {
		require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
		ecnTracker.SentPacket(protocol.PacketNumber(i), protocol.ECNNon)
	}
	if packetLossFirst {
		ecnTracker.LostPacket(0)
		ecnTracker.LostPacket(1)
		ecnTracker.LostPacket(2)
	}
	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(3, 4, 5, 6, 7, 8), 0, 0, 6))
	require.Empty(t, eventRecorder.Events())
	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(9), 0, 0, 7))
	if packetLossFirst {
		require.Equal(t,
			[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateFailed, Trigger: ecnFailedManglingDetected}},
			eventRecorder.Events(),
		)
	} else {
		require.Empty(t, eventRecorder.Events())
	}

	if !packetLossFirst {
		ecnTracker.LostPacket(0)
		ecnTracker.LostPacket(1)
		ecnTracker.LostPacket(2)

		require.Equal(t,
			[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateFailed, Trigger: ecnFailedManglingDetected}},
			eventRecorder.Events(),
		)
	}
}

func TestECNCongestionDetection(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)
	for i := 10; i < 20; i++ {
		require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
		ecnTracker.SentPacket(protocol.PacketNumber(i), protocol.ECNNon)
	}
	require.True(t, ecnTracker.HandleNewlyAcked(getAckedPackets(1, 2, 3, 12), 2, 0, 1))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateCapable}},
		eventRecorder.Events(),
	)

	require.False(t, ecnTracker.HandleNewlyAcked(getAckedPackets(4, 5, 6, 13), 5, 0, 1))
	eventRecorder.Clear()

	require.True(t, ecnTracker.HandleNewlyAcked(getAckedPackets(7, 8, 9, 14), 7, 0, 2))
	require.Empty(t, eventRecorder.Events())
}
