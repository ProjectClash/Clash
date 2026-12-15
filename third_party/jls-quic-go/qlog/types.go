package qlog

import (
	"fmt"
	"hash/crc32"

	"github.com/metacubex/jls-quic-go/internal/protocol"
	"github.com/metacubex/jls-quic-go/internal/qerr"
)

type (
	ConnectionID             = protocol.ConnectionID
	ArbitraryLenConnectionID = protocol.ArbitraryLenConnectionID
	Version                  = protocol.Version
	PacketNumber             = protocol.PacketNumber
	EncryptionLevel          = protocol.EncryptionLevel
	KeyPhaseBit              = protocol.KeyPhaseBit
	KeyPhase                 = protocol.KeyPhase
	StreamID                 = protocol.StreamID
	TransportErrorCode       = qerr.TransportErrorCode
	ApplicationErrorCode     = qerr.ApplicationErrorCode
)

const (
	KeyPhaseZero = protocol.KeyPhaseZero
	KeyPhaseOne = protocol.KeyPhaseOne
)

type ECN string

const (
	ECNUnsupported ECN = ""
	ECTNot ECN = "Not-ECT"
	ECT0 ECN = "ECT(0)"
	ECT1 ECN = "ECT(1)"
	ECNCE ECN = "CE"
)

type Initiator string

const (
	InitiatorLocal  Initiator = "local"
	InitiatorRemote Initiator = "remote"
)

type streamType protocol.StreamType

func (s streamType) String() string {
	switch protocol.StreamType(s) {
	case protocol.StreamTypeUni:
		return "unidirectional"
	case protocol.StreamTypeBidi:
		return "bidirectional"
	default:
		return "unknown stream type"
	}
}

type version protocol.Version

func (v version) String() string {
	return fmt.Sprintf("%x", uint32(v))
}

func encLevelToPacketNumberSpace(encLevel protocol.EncryptionLevel) string {
	switch encLevel {
	case protocol.EncryptionInitial:
		return "initial"
	case protocol.EncryptionHandshake:
		return "handshake"
	case protocol.Encryption0RTT, protocol.Encryption1RTT:
		return "application_data"
	default:
		return "unknown encryption level"
	}
}

type KeyType string

const (
	KeyTypeServerInitial KeyType = "server_initial_secret"
	KeyTypeClientInitial KeyType = "client_initial_secret"
	KeyTypeServerHandshake KeyType = "server_handshake_secret"
	KeyTypeClientHandshake KeyType = "client_handshake_secret"
	KeyTypeServer0RTT KeyType = "server_0rtt_secret"
	KeyTypeClient0RTT KeyType = "client_0rtt_secret"
	KeyTypeServer1RTT KeyType = "server_1rtt_secret"
	KeyTypeClient1RTT KeyType = "client_1rtt_secret"
)

type KeyUpdateTrigger string

const (
	KeyUpdateTLS KeyUpdateTrigger = "tls"
	KeyUpdateRemote KeyUpdateTrigger = "remote_update"
	KeyUpdateLocal KeyUpdateTrigger = "local_update"
)

type transportError uint64

func (e transportError) String() string {
	switch qerr.TransportErrorCode(e) {
	case qerr.NoError:
		return "no_error"
	case qerr.InternalError:
		return "internal_error"
	case qerr.ConnectionRefused:
		return "connection_refused"
	case qerr.FlowControlError:
		return "flow_control_error"
	case qerr.StreamLimitError:
		return "stream_limit_error"
	case qerr.StreamStateError:
		return "stream_state_error"
	case qerr.FinalSizeError:
		return "final_size_error"
	case qerr.FrameEncodingError:
		return "frame_encoding_error"
	case qerr.TransportParameterError:
		return "transport_parameter_error"
	case qerr.ConnectionIDLimitError:
		return "connection_id_limit_error"
	case qerr.ProtocolViolation:
		return "protocol_violation"
	case qerr.InvalidToken:
		return "invalid_token"
	case qerr.ApplicationErrorErrorCode:
		return "application_error"
	case qerr.CryptoBufferExceeded:
		return "crypto_buffer_exceeded"
	case qerr.KeyUpdateError:
		return "key_update_error"
	case qerr.AEADLimitReached:
		return "aead_limit_reached"
	case qerr.NoViablePathError:
		return "no_viable_path"
	default:
		return ""
	}
}

type PacketType string

const (
	PacketTypeInitial PacketType = "initial"
	PacketTypeHandshake PacketType = "handshake"
	PacketTypeRetry PacketType = "retry"
	PacketType0RTT PacketType = "0RTT"
	PacketTypeVersionNegotiation PacketType = "version_negotiation"
	PacketTypeStatelessReset PacketType = "stateless_reset"
	PacketType1RTT PacketType = "1RTT"
)

func EncryptionLevelToPacketType(l EncryptionLevel) PacketType {
	switch l {
	case protocol.EncryptionInitial:
		return PacketTypeInitial
	case protocol.EncryptionHandshake:
		return PacketTypeHandshake
	case protocol.Encryption0RTT:
		return PacketType0RTT
	case protocol.Encryption1RTT:
		return PacketType1RTT
	default:
		panic(fmt.Sprintf("unknown encryption level: %d", l))
	}
}

type PacketLossReason string

const (
	PacketLossReorderingThreshold PacketLossReason = "reordering_threshold"
	PacketLossTimeThreshold PacketLossReason = "time_threshold"
)

type PacketDropReason string

const (
	PacketDropKeyUnavailable PacketDropReason = "key_unavailable"
	PacketDropUnknownConnectionID PacketDropReason = "unknown_connection_id"
	PacketDropHeaderParseError PacketDropReason = "header_parse_error"
	PacketDropPayloadDecryptError PacketDropReason = "payload_decrypt_error"
	PacketDropProtocolViolation PacketDropReason = "protocol_violation"
	PacketDropDOSPrevention PacketDropReason = "dos_prevention"
	PacketDropUnsupportedVersion PacketDropReason = "unsupported_version"
	PacketDropUnexpectedPacket PacketDropReason = "unexpected_packet"
	PacketDropUnexpectedSourceConnectionID PacketDropReason = "unexpected_source_connection_id"
	PacketDropUnexpectedVersion PacketDropReason = "unexpected_version"
	PacketDropDuplicate PacketDropReason = "duplicate"
)

type LossTimerUpdateType string

const (
	LossTimerUpdateTypeSet       LossTimerUpdateType = "set"
	LossTimerUpdateTypeExpired   LossTimerUpdateType = "expired"
	LossTimerUpdateTypeCancelled LossTimerUpdateType = "cancelled"
)

type TimerType string

const (
	TimerTypeACK TimerType = "ack"
	TimerTypePTO TimerType = "pto"
	TimerTypePathProbe TimerType = "path_probe"
)

type CongestionState string

const (
	CongestionStateSlowStart CongestionState = "slow_start"
	CongestionStateCongestionAvoidance CongestionState = "congestion_avoidance"
	CongestionStateRecovery CongestionState = "recovery"
	CongestionStateApplicationLimited CongestionState = "application_limited"
)

func (s CongestionState) String() string {
	return string(s)
}

type ECNState string

const (
	ECNStateTesting ECNState = "testing"
	ECNStateUnknown ECNState = "unknown"
	ECNStateFailed ECNState = "failed"
	ECNStateCapable ECNState = "capable"
)

type ConnectionCloseTrigger string

const (
	ConnectionCloseTriggerIdleTimeout ConnectionCloseTrigger = "idle_timeout"
	ConnectionCloseTriggerApplication ConnectionCloseTrigger = "application"
	ConnectionCloseTriggerVersionMismatch ConnectionCloseTrigger = "version_mismatch"
	ConnectionCloseTriggerStatelessReset ConnectionCloseTrigger = "stateless_reset"
)

type DatagramPayloadChecksum uint32

func CalculateDatagramPayloadChecksum(payload []byte) DatagramPayloadChecksum {
	return DatagramPayloadChecksum(crc32.Checksum(payload, crc32.MakeTable(crc32.Castagnoli)))
}
