package protocol

import "github.com/metacubex/jls-quic-go/quicvarint"

type StreamType uint8

const (
	StreamTypeUni StreamType = iota
	StreamTypeBidi
)

const InvalidStreamID StreamID = -1

type StreamNum int64

const (
	InvalidStreamNum = -1
	MaxStreamCount StreamNum = 1 << 60
	MaxStreamID StreamID = quicvarint.Max
)

const (
	FirstOutgoingBidiStreamClient StreamID = 0
	FirstOutgoingUniStreamClient StreamID = 2
	FirstOutgoingBidiStreamServer StreamID = 1
	FirstOutgoingUniStreamServer StreamID = 3
)

const (
	FirstIncomingBidiStreamServer = FirstOutgoingBidiStreamClient
	FirstIncomingUniStreamServer = FirstOutgoingUniStreamClient
	FirstIncomingBidiStreamClient = FirstOutgoingBidiStreamServer
	FirstIncomingUniStreamClient = FirstOutgoingUniStreamServer
)

func (s StreamNum) StreamID(stype StreamType, pers Perspective) StreamID {
	if s == 0 {
		return InvalidStreamID
	}
	var first StreamID
	switch stype {
	case StreamTypeBidi:
		switch pers {
		case PerspectiveClient:
			first = 0
		case PerspectiveServer:
			first = 1
		}
	case StreamTypeUni:
		switch pers {
		case PerspectiveClient:
			first = 2
		case PerspectiveServer:
			first = 3
		}
	}
	return first + 4*StreamID(s-1)
}

type StreamID int64

func StreamInitiator(id StreamID) Perspective {
	if id%2 == 0 {
		return PerspectiveClient
	}
	return PerspectiveServer
}

func StreamTypeOf(id StreamID) StreamType {
	if id%4 >= 2 {
		return StreamTypeUni
	}
	return StreamTypeBidi
}

func (s StreamID) StreamNum() StreamNum {
	return StreamNum(s/4) + 1
}
