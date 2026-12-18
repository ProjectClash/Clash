package outboundgroup

import (
	"context"
	"errors"
	"time"

	"github.com/ProjectClash/Clash/common/utils"
)


func SetDeferringMeasurement(group SelectAble, name string) (measure func(context.Context), err error) {
	if fallback, ok := group.(*Fallback); ok {
		return fallback.setDeferringMeasurement(name)
	}
	return nil, group.Set(name)
}

func (f *Fallback) setDeferringMeasurement(name string) (func(context.Context), error) {
	p, _, _ := f.memberNamed(false, name)
	if p == nil {
		return nil, errors.New("proxy not exist")
	}
	f.selected.Store(name)
	if p.AliveForTestUrl(f.testUrl) {
		return nil, nil
	}
	testURL, expected := f.testUrl, f.expectedStatus
	return func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, deferredMeasurementBudget)
		defer cancel()
		expectedStatus, _ := utils.NewUnsignedRanges[uint16](expected)
		_, _ = p.URLTest(ctx, testURL, expectedStatus)
	}, nil
}

var deferredMeasurementBudget = 5 * time.Second
