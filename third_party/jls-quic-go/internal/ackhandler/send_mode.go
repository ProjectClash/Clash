package ackhandler

import "fmt"

type SendMode uint8

const (
	SendNone SendMode = iota
	SendAck
	SendPTOInitial
	SendPTOHandshake
	SendPTOAppData
	SendPacingLimited
	SendAny
)

func (s SendMode) String() string {
	switch s {
	case SendNone:
		return "none"
	case SendAck:
		return "ack"
	case SendPTOInitial:
		return "pto (Initial)"
	case SendPTOHandshake:
		return "pto (Handshake)"
	case SendPTOAppData:
		return "pto (Application Data)"
	case SendAny:
		return "any"
	case SendPacingLimited:
		return "pacing limited"
	default:
		return fmt.Sprintf("invalid send mode: %d", s)
	}
}
