package main

import (
	"errors"
	"os"
	"testing"
)

func setRunRootForTest(t *testing.T) {
	t.Helper()
	runMu.Lock()
	old := runRoot
	runRoot = t.TempDir()
	runMu.Unlock()
	t.Cleanup(func() {
		runMu.Lock()
		runRoot = old
		runMu.Unlock()
	})
}

func TestIllegalTransitionRejected(t *testing.T) {
	setRunRootForTest(t)
	r, err := NewRun("transition-test", "scope-hash", Budget{})
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	if err := r.Transition(PhaseProbe); err == nil {
		t.Fatal("expected ingest -> probe to be rejected")
	}
	if r.Phase != PhaseIngest {
		t.Fatalf("illegal transition changed phase to %s", r.Phase)
	}
	if err := r.Transition(PhaseScope); err != nil {
		t.Fatalf("ingest -> scope: %v", err)
	}
	persisted, err := LoadRun("transition-test")
	if err != nil {
		t.Fatalf("LoadRun: %v", err)
	}
	if persisted.Phase != PhaseScope {
		t.Fatalf("persisted phase = %s, want scope", persisted.Phase)
	}
	if err := r.Transition(PhaseIngest); err == nil {
		t.Fatal("expected backwards transition to be rejected")
	}
	if err := r.Transition(PhaseReport); err != nil {
		t.Fatalf("scope -> report after stop: %v", err)
	}
}

func TestResumeAfterSimulatedKillLosesOneInFlightRequest(t *testing.T) {
	setRunRootForTest(t)
	const id = "kill-test"
	r, err := NewRun(id, "scope-hash", Budget{})
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	if err := r.RecordRequest(); err != nil {
		t.Fatalf("RecordRequest: %v", err)
	}
	if err := r.AdvanceCursor("probe"); err != nil {
		t.Fatalf("AdvanceCursor: %v", err)
	}

	// Simulate kill -9 after one more request was sent but before its
	// checkpoint was written. Only the in-flight request can be lost.
	r.RequestsUsed++
	r.Cursor["probe"]++

	reloaded, err := Resume(id)
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if reloaded.RequestsUsed != 1 {
		t.Fatalf("requests after resume = %d, want 1", reloaded.RequestsUsed)
	}
	if got := reloaded.Cursor["probe"]; got != 1 {
		t.Fatalf("cursor after resume = %d, want 1", got)
	}
	lost := 2 - reloaded.RequestsUsed
	if lost != 1 {
		t.Fatalf("lost %d requests, want at most 1", lost)
	}
}

func TestStopDrainsAndCheckpoints(t *testing.T) {
	setRunRootForTest(t)
	const id = "stop-test"
	if _, err := NewRun(id, "scope-hash", Budget{}); err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	if err := Stop(id); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	r, err := LoadRun(id)
	if err != nil {
		t.Fatalf("LoadRun: %v", err)
	}
	if !r.StopRequested() {
		t.Fatal("stop flag not visible to worker loop")
	}
	if err := r.DrainAndCheckpoint(); err != nil {
		t.Fatalf("DrainAndCheckpoint: %v", err)
	}
	persisted, err := LoadRun(id)
	if err != nil {
		t.Fatalf("LoadRun after checkpoint: %v", err)
	}
	if !persisted.Stopped {
		t.Fatal("stopped state was not checkpointed")
	}
	resumed, err := Resume(id)
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if resumed.Stopped || resumed.StopRequested() {
		t.Fatal("Resume did not clear stop state")
	}
}

func TestBudgetExhaustionStopsCleanly(t *testing.T) {
	setRunRootForTest(t)
	r, err := NewRun("budget-test", "scope-hash", Budget{MaxRequests: 2})
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := r.RecordRequest(); err != nil {
			t.Fatalf("RecordRequest %d: %v", i+1, err)
		}
	}
	if err := r.RecordRequest(); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("third request error = %v, want ErrBudgetExhausted", err)
	}
	if !r.ShouldStop() {
		t.Fatal("exhausted budget did not request stop")
	}
	if err := r.Finish(); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if r.Phase != PhaseReport {
		t.Fatalf("final phase = %s, want report", r.Phase)
	}
}

func TestRunCheckpointMode(t *testing.T) {
	setRunRootForTest(t)
	r, err := NewRun("mode-test", "scope-hash", Budget{})
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	if err := r.SetCursor("probe", 1); err != nil {
		t.Fatalf("SetCursor: %v", err)
	}
	info, err := os.Stat(runPath(r.ID))
	if err != nil {
		t.Fatalf("stat run.json: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("run.json mode = %o, want 600", got)
	}
}
