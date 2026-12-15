package congestion

import (
	"github.com/metacubex/jls-quic-go/internal/monotime"
)

type Clock interface {
	Now() monotime.Time
}

type DefaultClock struct{}

var _ Clock = DefaultClock{}

func (DefaultClock) Now() monotime.Time {
	return monotime.Now()
}
