package protocol

import "time"

const DesiredReceiveBufferSize = (1 << 20) * 8

const DesiredSendBufferSize = (1 << 20) * 8

const InitialPacketSize = 1280

const MaxCongestionWindowPackets = 20000

const MaxUndecryptablePackets = 32

const ConnectionFlowControlMultiplier = 1.5

const DefaultInitialMaxStreamData = (1 << 20) * 2

const DefaultInitialMaxData = ConnectionFlowControlMultiplier * DefaultInitialMaxStreamData

const DefaultMaxReceiveStreamFlowControlWindow = 6 * (1 << 20)

const DefaultMaxReceiveConnectionFlowControlWindow = 15 * (1 << 20)

const WindowUpdateThreshold = 0.25

const DefaultMaxIncomingStreams = 100

const DefaultMaxIncomingUniStreams = 100

const MaxServerUnprocessedPackets = 1024

const MaxConnUnprocessedPackets = 256

const SkipPacketInitialPeriod PacketNumber = 256

const SkipPacketMaxPeriod PacketNumber = 128 * 1024

const MaxAcceptQueueSize = 32

const TokenValidity = 24 * time.Hour

const MaxOutstandingSentPackets = 2 * MaxCongestionWindowPackets

const MaxTrackedSentPackets = MaxOutstandingSentPackets * 5 / 4

const MaxNonAckElicitingAcks = 19

const MaxStreamFrameSorterGaps = 20000

const MinStreamFrameBufferSize = 128

const MinCoalescedPacketSize = 128

const MaxCryptoStreamOffset = 16 * (1 << 10)

const MinRemoteIdleTimeout = 5 * time.Second

const DefaultIdleTimeout = 30 * time.Second

const DefaultHandshakeIdleTimeout = 5 * time.Second

const MinStreamFrameSize ByteCount = 128

const MaxPostHandshakeCryptoFrameSize = 1000

const MaxNumAckRanges = 64

const MinPacingDelay = time.Millisecond

const DefaultConnectionIDLength = 4

const MaxActiveConnectionIDs = 4

const MaxIssuedConnectionIDs = 6

const PacketsPerConnectionID = 10000

const AckDelayExponent = 3

const TimerGranularity = time.Millisecond

const MaxAckDelay = 25 * time.Millisecond

const MaxAckDelayInclGranularity = MaxAckDelay + TimerGranularity

const KeyUpdateInterval = 100 * 1000

const Max0RTTQueueingDuration = 100 * time.Millisecond

const Max0RTTQueues = 32

const Max0RTTQueueLen = 31
