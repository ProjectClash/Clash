package tun

import (
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)


type enobufsIO struct {
	*goMemoryIO
	readOff  atomic.Bool
	failures atomic.Int32
}

func (o *enobufsIO) wait(timeout time.Duration, events []goSocketEvent) (bool, int, error) {
	if !o.readOff.Load() {
		return true, 0, nil
	}
	return o.goMemoryIO.wait(timeout, events)
}

func (o *enobufsIO) readBurst([]goFrame, N.ReadWaitOptions) (int, bool, error) {
	o.failures.Add(1)
	return 0, false, syscall.ENOBUFS
}

func (o *enobufsIO) setDeviceReadEnabled(enabled bool) error {
	o.readOff.Store(!enabled)
	return nil
}

func TestAStackBackingOffFromAFailingReadClosesAtOnce(t *testing.T) {
	memoryTun := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	stack, err := NewGo(StackOptions{Tun: memoryTun, Logger: logger.NOP()})
	if err != nil {
		t.Fatal(err)
	}
	io := &enobufsIO{}
	stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		io.goMemoryIO = &goMemoryIO{stack: current, tun: memoryTun, blocked: make(map[*OutboundQueue]*goBlockedWriters)}
		return []goPlatformIO{io}, nil
	}
	if err := stack.Start(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); io.failures.Load() < 9; {
		if time.Now().After(deadline) {
			_ = stack.Close()
			t.Fatalf("the engine read %d times in 5 s", io.failures.Load())
		}
		time.Sleep(time.Millisecond)
	}

	time.Sleep(300 * time.Millisecond)
	if failures := io.failures.Load(); failures > 10 {
		_ = stack.Close()
		t.Fatalf("the engine read %d times by 300 ms after its ninth failure: it is not backing off", failures)
	}

	start := time.Now()
	if err := stack.Close(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Fatalf("closing the stack took %v: its engine was asleep, backing off from the read", took)
	}
}
