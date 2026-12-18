package outboundgroup

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ProjectClash/Clash/adapter"
	"github.com/ProjectClash/Clash/adapter/outbound"
	"github.com/ProjectClash/Clash/adapter/provider"
	C "github.com/ProjectClash/Clash/constant"
	P "github.com/ProjectClash/Clash/constant/provider"
)

type waiting struct {
	*outbound.Direct
	dialing chan struct{}
	ended   chan error
}

func (w waiting) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	select {
	case w.dialing <- struct{}{}:
	default:
	}
	<-ctx.Done()
	select {
	case w.ended <- ctx.Err():
	default:
	}
	return nil, ctx.Err()
}

func TestAFallbackPicksMeasurementEndsWithTheContextItIsGiven(t *testing.T) {
	budget := deferredMeasurementBudget
	deferredMeasurementBudget = time.Minute
	t.Cleanup(func() { deferredMeasurementBudget = budget })
	const url = "http://connectivity.example/generate_204"
	slow := waiting{outbound.NewDirectWithOption(outbound.DirectOption{Name: "slow"}), make(chan struct{}, 4), make(chan error, 4)}
	members := []C.Proxy{adapter.NewProxy(slow)}
	compatible, err := provider.NewCompatibleProvider("members", members, provider.NewHealthCheck(members, "", 0, 0, true, nil))
	if err != nil {
		t.Fatal(err)
	}
	group, err := NewFallback(GroupCommonOption{Name: "g", URL: url}, FallbackOption{}, adapter.NewProxy(outbound.NewCompatible()), []P.ProxyProvider{compatible})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	_, _ = members[0].URLTest(ctx, url, nil)
	cancel()
	if members[0].AliveForTestUrl(url) {
		t.Fatal("the member is not down for the group's URL after a test that ran out of time")
	}
	for len(slow.dialing) > 0 {
		<-slow.dialing
	}
	for len(slow.ended) > 0 {
		<-slow.ended
	}

	measure, err := SetDeferringMeasurement(group, "slow")
	if err != nil {
		t.Fatalf("the pick: %v", err)
	}
	if measure == nil {
		t.Fatal("the pick of a member down for the group's URL handed back no measurement")
	}
	if got := group.selected.Load(); got != "slow" {
		t.Fatalf("the group is on %q before the measurement, want the slow member picked", got)
	}

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	measured := make(chan struct{})
	go func() {
		measure(ctx)
		close(measured)
	}()
	select {
	case <-slow.dialing:
	case <-time.After(10 * time.Second):
		t.Fatal("the measurement handed back did not dial the member")
	}
	cancel()
	select {
	case <-measured:
	case <-time.After(10 * time.Second):
		t.Fatal("the measurement did not end")
	}
	if why := <-slow.ended; !errors.Is(why, context.Canceled) {
		t.Fatalf("the measurement's dial ended on %v, not when the context it was given did", why)
	}
}

func TestAReaderClearsOnlyTheSelectionItFoundDown(t *testing.T) {
	var selection groupSelection
	selection.Store("X")
	name, stored := selection.read()
	if name != "X" {
		t.Fatalf("read %q, want X", name)
	}
	selection.Store("Y")
	selection.clearIf(stored)
	if got := selection.Load(); got != "Y" {
		t.Fatalf("a reader that found X down cleared the newer pick: the group is on %q, want Y", got)
	}

	_, stored = selection.read()
	selection.clearIf(stored)
	if got := selection.Load(); got != "" {
		t.Fatalf("a reader that found Y down left the group on %q", got)
	}
	selection.Store("Y")
	if got := selection.Load(); got != "Y" {
		t.Fatalf("a pick after a clear: %q", got)
	}
}
