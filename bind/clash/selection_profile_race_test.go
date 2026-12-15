package clash

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ProjectClash/Clash/hub/executor"
)

func TestAPickOnAConfigurationAReloadReplacesIsNotKeptForTheNextOne(t *testing.T) {
	inOwnProcess(t, func(t *testing.T) {
		svc, err := NewService(newRecordingPlatform())
		if err != nil {
			t.Fatal(err)
		}
		startSelectionProfile(t, svc, "profile-a", selectionProfileYAMLA)
		selectionTestHookBeforePick = func() {
			selectionTestHookBeforePick = nil
			svc.SetSelectionProfile("profile-b")
			if err := svc.Reload(selectionProfileYAMLB); err != nil {
				t.Errorf("Reload to configuration B: %v", err)
			}
		}
		defer func() { selectionTestHookBeforePick = nil }()
		if err := SelectProxy("PROXY", "DIRECT"); err == nil {
			t.Fatal("a pick on configuration A's group, replaced before the pick, is reported as made")
		}
		if got := groupNow(t, "PROXY"); got != "AUTO" {
			t.Fatalf("configuration B runs PROXY on %q right after the reload; want its own AUTO", got)
		}
		closeSelectionProfile(t, svc)

		startSelectionProfile(t, svc, "profile-b", selectionProfileYAMLB)
		defer closeSelectionProfile(t, svc)
		if got := groupNow(t, "PROXY"); got != "AUTO" {
			t.Fatalf("configuration B starts PROXY on %q, picked on configuration A as a reload replaced it; want its own first member AUTO", got)
		}
	})
}

func TestEverySelectionWriteAsksWhetherItsGroupStillRuns(t *testing.T) {
	bare := regexp.MustCompile(`\.SetSelected\(`)
	if !bare.MatchString(`cachefile.Cache().SetSelected(group, name)`) || bare.MatchString(`cachefile.Cache().SetSelectedIfLive(group, name, live)`) {
		t.Fatal("the scan pattern no longer tells a bare write from an asked one")
	}
	var offenders []string
	for _, dir := range []string{".", "../../hub/route", "../../hub/executor"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			source, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			for index, line := range strings.Split(string(source), "\n") {
				if bare.MatchString(line) {
					offenders = append(offenders, filepath.Join(dir, name)+":"+itoa(index+1)+" "+strings.TrimSpace(line))
				}
			}
		}
	}
	if len(offenders) > 0 {
		t.Fatalf("these write a selection without asking whether its group still runs:\n  %s", strings.Join(offenders, "\n  "))
	}
}

func TestAPickDuringAReloadIsWhatRunsAndWhatIsKept(t *testing.T) {
	inOwnProcess(t, func(t *testing.T) {
		svc, err := NewService(newRecordingPlatform())
		if err != nil {
			t.Fatal(err)
		}
		startSelectionProfile(t, svc, "profile-b", selectionProfileYAMLB)
		if err := SelectProxy("PROXY", "DIRECT"); err != nil {
			t.Fatal(err)
		}
		closeSelectionProfile(t, svc)

		startSelectionProfile(t, svc, "profile-a", selectionProfileYAMLA)
		picked := make(chan error, 1)
		executor.StartupProbe = func(step string) {
			if step != "proxy-providers-loaded" {
				return
			}
			executor.StartupProbe = nil
			lookedUp := make(chan struct{})
			selectionTestHookBeforePick = func() {
				selectionTestHookBeforePick = nil
				close(lookedUp)
			}
			go func() { picked <- SelectProxy("PROXY", "AUTO") }()
			<-lookedUp
			time.Sleep(200 * time.Millisecond)
		}
		defer func() { executor.StartupProbe = nil; selectionTestHookBeforePick = nil }()
		svc.SetSelectionProfile("profile-b")
		if err := svc.Reload(selectionProfileYAMLB); err != nil {
			t.Fatalf("Reload to configuration B: %v", err)
		}
		if err := <-picked; err != nil {
			t.Fatalf("the pick made during the reload: %v", err)
		}
		if got := groupNow(t, "PROXY"); got != "AUTO" {
			t.Fatalf("B runs PROXY on %q after AUTO was picked and reported done; want AUTO", got)
		}
		closeSelectionProfile(t, svc)

		startSelectionProfile(t, svc, "profile-b", selectionProfileYAMLB)
		defer closeSelectionProfile(t, svc)
		if got := groupNow(t, "PROXY"); got != "AUTO" {
			t.Fatalf("B starts PROXY on %q, want the AUTO picked during the reload", got)
		}
	})
}
