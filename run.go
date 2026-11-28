package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// Phase is one step of the M1 engine state machine. The ordered list mirrors
// §3 of prompts/apex-engineer.md.
type Phase string

const (
	PhaseIngest      Phase = "ingest"
	PhaseScope       Phase = "scope"
	PhaseRecon       Phase = "recon"
	PhaseSurface     Phase = "surface"
	PhaseMap         Phase = "map"
	PhaseHypothesize Phase = "hypothesize"
	PhaseProbe       Phase = "probe"
	PhaseOracle      Phase = "oracle"
	PhaseVerify      Phase = "verify"
	PhaseChain       Phase = "chain"
	PhaseTriage      Phase = "triage"
	PhaseReport      Phase = "report"
)

var phaseOrder = []Phase{
	PhaseIngest,
	PhaseScope,
	PhaseRecon,
	PhaseSurface,
	PhaseMap,
	PhaseHypothesize,
	PhaseProbe,
	PhaseOracle,
	PhaseVerify,
	PhaseChain,
	PhaseTriage,
	PhaseReport,
}

var phaseIndex = func() map[Phase]int {
	m := make(map[Phase]int, len(phaseOrder))
	for i, p := range phaseOrder {
		m[p] = i
	}
	return m
}()

func (p Phase) Valid() bool {
	_, ok := phaseIndex[p]
	return ok
}

// Budget caps a run. Zero means unlimited for that dimension.
type Budget struct {
	MaxRequests int           `json:"maxRequests"`
	MaxTime     time.Duration `json:"maxTime"`
	MaxDepth    int           `json:"maxDepth"`
}

// Run is the persisted checkpoint for one engine execution.
type Run struct {
	ID           string            `json:"id"`
	Phase        Phase             `json:"phase"`
	CreatedAt    time.Time         `json:"createdAt"`
	UpdatedAt    time.Time         `json:"updatedAt,omitempty"`
	StartedAt    time.Time         `json:"startedAt,omitempty"`
	ScopeHash    string            `json:"scopeHash"`
	Budget       Budget            `json:"budget"`
	Cursor       map[string]int    `json:"cursor"`
	RequestsUsed int               `json:"requestsUsed"`
	Stopped      bool              `json:"stopped,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
}

var (
	runRoot = "data/runs"
	runMu   sync.RWMutex
)

var runIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

func validateRunID(id string) error {
	if !runIDRe.MatchString(id) {
		return fmt.Errorf("invalid run id %q", id)
	}
	return nil
}

func runDir(id string) string { return filepath.Join(runRoot, id) }

func runPath(id string) string { return filepath.Join(runDir(id), "run.json") }

func stopFlagPath(id string) string { return filepath.Join(runDir(id), "STOP") }

// NewRun creates a run in PhaseIngest and writes its first checkpoint.
func NewRun(id, scopeHash string, budget Budget) (*Run, error) {
	if err := validateRunID(id); err != nil {
		return nil, err
	}
	if budget.MaxRequests < 0 || budget.MaxTime < 0 || budget.MaxDepth < 0 {
		return nil, errors.New("budget values cannot be negative")
	}
	now := time.Now().UTC()
	r := &Run{
		ID:        id,
		Phase:     PhaseIngest,
		CreatedAt: now,
		UpdatedAt: now,
		StartedAt: now,
		ScopeHash: scopeHash,
		Budget:    budget,
		Cursor:    map[string]int{},
	}
	if err := SaveRun(r); err != nil {
		return nil, err
	}
	return r, nil
}

// SaveRun atomically writes run.json with mode 0600. A temp file in the same
// directory plus os.Rename means a kill -9 never leaves a half-written state.
func SaveRun(r *Run) error {
	if r == nil {
		return errors.New("nil run")
	}
	if err := validateRunID(r.ID); err != nil {
		return err
	}
	if !r.Phase.Valid() {
		return fmt.Errorf("invalid phase %q", r.Phase)
	}
	if r.Cursor == nil {
		r.Cursor = map[string]int{}
	}
	now := time.Now().UTC()
	r.UpdatedAt = now
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}

	runMu.Lock()
	defer runMu.Unlock()
	dir := runDir(r.ID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".run-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, runPath(r.ID))
}

// Save persists the current checkpoint.
func (r *Run) Save() error { return SaveRun(r) }

// LoadRun reads a checkpoint from disk.
func LoadRun(id string) (*Run, error) {
	if err := validateRunID(id); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(runPath(id))
	if err != nil {
		return nil, err
	}
	var r Run
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("decode run %s: %w", id, err)
	}
	if r.ID != id {
		return nil, fmt.Errorf("run id mismatch: wanted %s, got %s", id, r.ID)
	}
	if !r.Phase.Valid() {
		return nil, fmt.Errorf("run %s has invalid phase %q", id, r.Phase)
	}
	if r.Cursor == nil {
		r.Cursor = map[string]int{}
	}
	return &r, nil
}

// Transition advances exactly one phase. Jumping phases is an error rather
// than a silent skip. Moving to PhaseReport is allowed from any live phase so
// an exhausted or stopped run can report what was already proven.
func (r *Run) Transition(to Phase) error {
	if !to.Valid() {
		return fmt.Errorf("invalid target phase %q", to)
	}
	if !r.Phase.Valid() {
		return fmt.Errorf("invalid current phase %q", r.Phase)
	}
	if r.Phase == to {
		return nil
	}
	if r.Phase == PhaseReport {
		return fmt.Errorf("illegal transition %s -> %s: run is already in report", r.Phase, to)
	}
	if to == PhaseReport {
		r.Phase = to
		return r.Save()
	}
	if phaseIndex[to] != phaseIndex[r.Phase]+1 {
		return fmt.Errorf("illegal transition %s -> %s", r.Phase, to)
	}
	r.Phase = to
	return r.Save()
}

// Resume reloads a checkpoint, clears the stop flag, and continues from the
// persisted Cursor. It performs no network I/O itself.
func Resume(id string) (*Run, error) {
	r, err := LoadRun(id)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(stopFlagPath(id))
	r.Stopped = false
	if err := r.Save(); err != nil {
		return nil, err
	}
	return r, nil
}

// Stop writes the flag file polled by the worker loop between requests.
func Stop(id string) error {
	if _, err := LoadRun(id); err != nil {
		return err
	}
	runMu.Lock()
	defer runMu.Unlock()
	if err := os.MkdirAll(runDir(id), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(stopFlagPath(id), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(time.Now().UTC().Format(time.RFC3339Nano) + "\n")
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// StopRequested reports whether a stop flag is present. It reads disk on every
// call so the worker loop can poll it between requests.
func (r *Run) StopRequested() bool {
	if r == nil {
		return false
	}
	_, err := os.Stat(stopFlagPath(r.ID))
	return err == nil
}

// BudgetExhausted reports whether any configured budget limit was reached.
func (r *Run) BudgetExhausted() bool {
	if r == nil {
		return true
	}
	if r.Budget.MaxRequests > 0 && r.RequestsUsed >= r.Budget.MaxRequests {
		return true
	}
	if r.Budget.MaxTime > 0 {
		start := r.StartedAt
		if start.IsZero() {
			start = r.CreatedAt
		}
		if !start.IsZero() && time.Since(start) >= r.Budget.MaxTime {
			return true
		}
	}
	if depth, ok := r.Cursor["depth"]; ok && r.Budget.MaxDepth > 0 && depth >= r.Budget.MaxDepth {
		return true
	}
	return false
}

// ShouldStop combines the flag file and budget state.
func (r *Run) ShouldStop() bool {
	return r.StopRequested() || r.BudgetExhausted()
}

// RecordRequest increments the request counter and checkpoints it. Calling
// this immediately after each completed request bounds kill -9 loss to the
// single in-flight request.
func (r *Run) RecordRequest() error {
	if r == nil {
		return errors.New("nil run")
	}
	if r.Budget.MaxRequests > 0 && r.RequestsUsed >= r.Budget.MaxRequests {
		return ErrBudgetExhausted
	}
	r.RequestsUsed++
	return r.Save()
}

// ErrBudgetExhausted is returned when RecordRequest would exceed MaxRequests.
var ErrBudgetExhausted = errors.New("run budget exhausted")

// SetCursor updates one cursor key and checkpoints it.
func (r *Run) SetCursor(key string, value int) error {
	if r == nil {
		return errors.New("nil run")
	}
	if key == "" {
		return errors.New("empty cursor key")
	}
	if r.Cursor == nil {
		r.Cursor = map[string]int{}
	}
	r.Cursor[key] = value
	return r.Save()
}

// AdvanceCursor increments one cursor key and checkpoints it.
func (r *Run) AdvanceCursor(key string) error {
	if r == nil {
		return errors.New("nil run")
	}
	if r.Cursor == nil {
		r.Cursor = map[string]int{}
	}
	return r.SetCursor(key, r.Cursor[key]+1)
}

// DrainAndCheckpoint marks a stopped run and flushes its final state. The M1
// worker has no in-flight pool yet; this is the flush step the loop calls
// after seeing ShouldStop().
func (r *Run) DrainAndCheckpoint() error {
	if r == nil {
		return errors.New("nil run")
	}
	r.Stopped = true
	return r.Save()
}

// Finish marks the run complete in PhaseReport, preserving the phase actually
// reached so the report can say what was proven.
func (r *Run) Finish() error {
	if r == nil {
		return errors.New("nil run")
	}
	if r.Phase != PhaseReport {
		r.Phase = PhaseReport
	}
	r.Stopped = true
	return r.Save()
}
