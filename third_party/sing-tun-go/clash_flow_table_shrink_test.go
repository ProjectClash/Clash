package tun

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
)

func TestAStageTableGivesBackItsPeakOnceItsFlowsExpire(t *testing.T) {
	const udp = uint8(header.UDPProtocolNumber)
	newStage := func(t *testing.T) *ForwardStage {
		t.Helper()
		writeback := &exhaustionWriteback{}
		dispatcher := NewForwardDispatcher(exhaustionHandler{port: &exhaustionPort{}}, writeback, logger.NOP(), 1500, UDPNatOptions{Timeout: time.Minute}, 0)
		t.Cleanup(dispatcher.Close)
		return dispatcher.NewStage(writeback, func() {})
	}
	key := func(i int) flowKey {
		return flowKey{
			protocol:    udp,
			source:      netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 40000),
			destination: netip.MustParseAddrPort("203.0.113.1:443"),
		}
	}
	const later = int64(time.Hour)
	fill := func(stage *ForwardStage, expiring, held int) []*flowEntry {
		stage.access.Lock()
		defer stage.access.Unlock()
		for i := 0; i < expiring; i++ {
			stage.installSimple(key(i), ActionAccept, udp, 0)
		}
		kept := make([]*flowEntry, 0, held)
		for i := expiring; i < expiring+held; i++ {
			entry := stage.installSimple(key(i), ActionAccept, udp, 0)
			entry.deadline = 2 * later
			kept = append(kept, entry)
		}
		return kept
	}
	identity := func(stage *ForwardStage) uintptr {
		return uintptr(reflect.ValueOf(stage.table).UnsafePointer())
	}
	sweepLater := func(stage *ForwardStage) {
		stage.access.Lock()
		stage.sweep(later)
		stage.access.Unlock()
	}

	t.Run("every flow of a peak expired", func(t *testing.T) {
		stage := newStage(t)
		fill(stage, 1024, 0)
		before := identity(stage)
		sweepLater(stage)
		if len(stage.table) != 0 {
			t.Fatalf("%d entries left after every flow expired", len(stage.table))
		}
		if identity(stage) == before {
			t.Fatal("the table of a 1024-flow peak is kept after its flows expired: the stage still holds the peak's buckets")
		}
	})
	t.Run("exactly a quarter of a peak still held", func(t *testing.T) {
		stage := newStage(t)
		kept := fill(stage, 960, 320)
		before := identity(stage)
		sweepLater(stage)
		copied := identity(stage)
		if copied == before {
			t.Fatal("the table of a 1280-flow peak is kept with 320 flows held, a quarter of it: the stage still holds the peak's buckets")
		}
		if len(stage.table) != len(kept) {
			t.Fatalf("%d entries after the sweep, want the %d held", len(stage.table), len(kept))
		}
		for i, entry := range kept {
			if stage.table[key(960+i)] != entry {
				t.Fatalf("held flow %d is not the same entry after the table was copied", i)
			}
		}
		stage.access.Lock()
		stage.sweep(later + int64(time.Minute))
		stage.access.Unlock()
		if identity(stage) != copied {
			t.Fatal("a second sweep with nothing expired copied the table again: the peak was not reset to the copy")
		}
	})
	t.Run("one more than a quarter of a peak still held", func(t *testing.T) {
		stage := newStage(t)
		fill(stage, 959, 321)
		before := identity(stage)
		sweepLater(stage)
		if identity(stage) != before {
			t.Fatal("a table still holding 321 of its 1280-flow peak was copied; it is copied only at a quarter of the peak or less")
		}
	})
	t.Run("a peak of no more than 256", func(t *testing.T) {
		stage := newStage(t)
		fill(stage, 256, 0)
		before := identity(stage)
		sweepLater(stage)
		if identity(stage) != before {
			t.Fatal("a table whose peak was 256 entries was copied; small tables are left as they are")
		}
	})
}
