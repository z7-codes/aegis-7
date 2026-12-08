package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Brand is loaded from brand.json. Everything visible carries this branding.
type Brand struct {
	Name    string `json:"name"`
	Tagline string `json:"tagline"`
	Footer  string `json:"footer"`
	Version string `json:"version"`
	Author  string `json:"author"`
}

type Meta struct {
	Brand     Brand  `json:"brand"`
	StartedAt string `json:"startedAt"`
	Schema    int    `json:"schema"`
}

const (
	EngagementModeManual    = "manual"
	EngagementModeAutopilot = "autopilot"
)

func validEngagementMode(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case EngagementModeManual, EngagementModeAutopilot:
		return true
	default:
		return false
	}
}

type Constraints struct {
	MaxRPS           int  `json:"maxRps"`
	NoCrawl          bool `json:"noCrawl"`
	NoNuclei         bool `json:"noNuclei"`
	NoDirBrute       bool `json:"noDirBrute"`
	RequestBudget    int  `json:"requestBudget"`
	AllowStateChange bool `json:"allowStateChange"`
}

// Engagement holds the rules of engagement for the active program. The
// console refuses to build identified HTTP commands until Username is set.
type Engagement struct {
	Program        string            `json:"program"`
	Username       string            `json:"username"`
	Mode           string            `json:"mode,omitempty"`
	MaxRPS         int               `json:"maxRps"`
	MaxRequests    int               `json:"maxRequests,omitempty"`
	RequestsUsed   int               `json:"requestsUsed,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Scope          []string          `json:"scope,omitempty"`
	Exclusions     []string          `json:"exclusions,omitempty"`
	Notes          string            `json:"notes,omitempty"`
	HardMode       bool              `json:"hardMode,omitempty"`
	MinRationale   int               `json:"minRationale,omitempty"`
	DedupeTTLHours int               `json:"dedupeTtlHours,omitempty"`
	Constraints    Constraints       `json:"constraints,omitempty"`
}

type Session struct {
	ID        string `json:"id"`
	StartedAt string `json:"startedAt"`
	EndedAt   string `json:"endedAt,omitempty"`
	Summary   string `json:"summary"`
	Active    bool   `json:"active"`
}

type Note struct {
	ID     string `json:"id"`
	Author string `json:"author"`
	Kind   string `json:"kind"` // research | hypothesis | observation | limitation
	Body   string `json:"body"`
	At     string `json:"at"`
}

type ToolCall struct {
	ID         string            `json:"id"`
	ApprovalID string            `json:"approvalId,omitempty"`
	Tool       string            `json:"tool"`
	Command    string            `json:"command"`
	Args       []string          `json:"args,omitempty"`
	Params     map[string]string `json:"params,omitempty"`
	Rationale  string            `json:"rationale"`
	Risk       string            `json:"risk"`
	Status     string            `json:"status"` // proposed | approved | running | done | failed | logged
	Result     string            `json:"result,omitempty"`
	ExitCode   int               `json:"exitCode,omitempty"`
	ApprovedBy string            `json:"approvedBy,omitempty"`
	DurationMS int64             `json:"durationMs,omitempty"`
	Truncated  bool              `json:"truncated,omitempty"`
	OutputFile string            `json:"outputFile,omitempty"`
	At         string            `json:"at"`
}

type Approval struct {
	ID           string `json:"id"`
	TaskID       string `json:"taskId"`
	Title        string `json:"title"`
	Action       string `json:"action"`
	Risk         string `json:"risk"`
	Rationale    string `json:"rationale"`
	Status       string `json:"status"` // pending | approved | rejected
	RequestedBy  string `json:"requestedBy"`
	DecidedBy    string `json:"decidedBy,omitempty"`
	DecisionNote string `json:"decisionNote,omitempty"`
	RequestedAt  string `json:"requestedAt"`
	DecidedAt    string `json:"decidedAt,omitempty"`
}

type Task struct {
	ID        string      `json:"id"`
	Title     string      `json:"title"`
	Target    string      `json:"target"`
	Kind      string      `json:"kind,omitempty"` // url | domain | wildcard | ip | cidr | android | ios | device | source | ai | model | other
	Scope     []string    `json:"scope"`
	AgentID   string      `json:"agentId,omitempty"`
	Status    string      `json:"status"`
	Phase     string      `json:"phase"` // discover | enumerate | validate | report
	TokensIn  int         `json:"tokensIn"`
	TokensOut int         `json:"tokensOut"`
	CreatedAt string      `json:"createdAt"`
	UpdatedAt string      `json:"updatedAt"`
	Sessions  []Session   `json:"sessions"`
	ToolCalls []ToolCall  `json:"toolCalls"`
	Notes     []Note      `json:"notes"`
	Approvals []*Approval `json:"approvals"`
	Findings  []string    `json:"findingIds"`
}

type Finding struct {
	ID              string `json:"id"`
	TaskID          string `json:"taskId,omitempty"`
	Title           string `json:"title"`
	Asset           string `json:"asset"`
	Severity        string `json:"severity"`
	CVSS            string `json:"cvss,omitempty"`
	Status          string `json:"status"`      // draft | validated | ready | closed
	ValidatedBy     string `json:"validatedBy"` // pending | human
	ScopeCompliance string `json:"scopeCompliance"`
	Originality     string `json:"originality"`
	Summary         string `json:"summary"`
	Steps           string `json:"steps"`
	PoC             string `json:"poc"`
	Impact          string `json:"impact"`
	Remediation     string `json:"remediation"`
	Fingerprint     string `json:"fingerprint,omitempty"`
	DuplicateLocal  bool   `json:"duplicateLocal"`
	CreatedAt       string `json:"createdAt"`
	UpdatedAt       string `json:"updatedAt"`
}

type Asset struct {
	ID        string   `json:"id"`
	Type      string   `json:"type"` // domain | ip | port | site | endpoint
	Value     string   `json:"value"`
	Label     string   `json:"label,omitempty"`
	Source    string   `json:"source,omitempty"`
	TaskID    string   `json:"taskId,omitempty"`
	Links     []string `json:"links,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	FirstSeen string   `json:"firstSeen"`
}

type TrafficEntry struct {
	ID              string            `json:"id"`
	URL             string            `json:"url"`
	Method          string            `json:"method"`
	Status          int               `json:"status"`
	Host            string            `json:"host"`
	RequestHeaders  map[string]string `json:"requestHeaders,omitempty"`
	ResponseHeaders map[string]string `json:"responseHeaders,omitempty"`
	RequestBody     string            `json:"requestBody,omitempty"`
	ResponseBody    string            `json:"responseBody,omitempty"`
	Source          string            `json:"source,omitempty"`
	TaskID          string            `json:"taskId,omitempty"`
	FindingID       string            `json:"findingId,omitempty"`
	At              string            `json:"at"`
}

type Agent struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	Mode        string `json:"mode"`
	Description string `json:"description"`
	Model       string `json:"model"`
	Enabled     bool   `json:"enabled"`
}

type LLMConfig struct {
	Provider        string   `json:"provider"`
	BaseURL         string   `json:"baseUrl"`
	Model           string   `json:"model"`
	Binary          string   `json:"binary"`
	Args            []string `json:"args"`
	EnvKey          string   `json:"envKey"`
	RequireApproval bool     `json:"requireApproval"`
	UpdatedAt       string   `json:"updatedAt"`
}

type LogEntry struct {
	ID        string `json:"id"`
	Level     string `json:"level"`
	Component string `json:"component"`
	Message   string `json:"message"`
	At        string `json:"at"`
}

type ToolDef struct {
	Name          string   `json:"name"`
	Binary        string   `json:"binary"`
	Category      string   `json:"category"`
	Risk          string   `json:"risk"`
	Description   string   `json:"description"`
	NeedsApproval bool     `json:"needsApproval"`
	TimeoutSec    int      `json:"timeoutSec"`
	ArgsTemplate  []string `json:"argsTemplate"`
	Enabled       bool     `json:"enabled"`
	Detected      bool     `json:"detected"`
	Pack          string   `json:"pack,omitempty"`
	Path          string   `json:"path,omitempty"`
}

type Fingerprint struct {
	Hash      string `json:"hash"`
	FindingID string `json:"findingId"`
	Title     string `json:"title"`
	CreatedAt string `json:"createdAt"`
}

// Target is a normalized, operator-ingested asset of any supported class.
// It records the suggested playbook but never grants execution by itself.
type Target struct {
	ID        string       `json:"id"`
	Input     string       `json:"input"`
	Kind      string       `json:"kind"`
	Value     string       `json:"value"`
	Scope     []string     `json:"scope"`
	Playbook  []TargetPlan `json:"playbook"`
	Notes     string       `json:"notes,omitempty"`
	TaskID    string       `json:"taskId,omitempty"`
	CreatedAt string       `json:"createdAt"`
}

type State struct {
	Meta         Meta            `json:"meta"`
	Engagement   Engagement      `json:"engagement"`
	Targets      []*Target       `json:"targets"`
	Tasks        []*Task         `json:"tasks"`
	Findings     []*Finding      `json:"findings"`
	Assets       []*Asset        `json:"assets"`
	Traffic      []*TrafficEntry `json:"traffic"`
	Agents       []*Agent        `json:"agents"`
	LLM          LLMConfig       `json:"llm"`
	Logs         []*LogEntry     `json:"logs"`
	Tools        []*ToolDef      `json:"tools"`
	Fingerprints []*Fingerprint  `json:"fingerprints"`
	Identities   *IdentityRef    `json:"identities,omitempty"`
}

// Store is the single source of truth. All handlers go through it.
type Store struct {
	mu   sync.RWMutex
	path string
	data *State
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func newID(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s_%d_%s", prefix, time.Now().UnixNano(), hex.EncodeToString(b))
}

func NewStore(path string, brand Brand, tools []*ToolDef) (*Store, error) {
	s := &Store{path: path}
	b, err := os.ReadFile(path)
	if err == nil {
		var data State
		if err := json.Unmarshal(b, &data); err != nil {
			return nil, fmt.Errorf("invalid state file %s: %w", path, err)
		}
		if data.Meta.Brand.Name == "" {
			data.Meta.Brand = brand
		}
		s.data = &data
		s.ensureDefaults(tools)
		return s, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	s.data = &State{
		Meta:       Meta{Brand: brand, StartedAt: now(), Schema: 1},
		Engagement: Engagement{MaxRPS: 10, Headers: map[string]string{}},
		LLM: LLMConfig{
			Provider: "opencode", BaseURL: "", Model: "opencode/free", Binary: "opencode",
			Args: []string{"run"}, EnvKey: "", RequireApproval: true, UpdatedAt: now(),
		},
	}
	s.ensureDefaults(tools)
	logLocked(s.data, "INFO", "core", "AEGIS-7 state initialized")
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// artifactPath returns a sanitized, state-local path for full tool output.
// Approval and task IDs are generated by AEGIS, but sanitizing them keeps the
// artifact directory safe if a state file is ever hand-edited.
func (s *Store) artifactPath(taskID, approvalID string) string {
	dir := filepath.Join(filepath.Dir(s.path), "artifacts")
	return filepath.Join(dir, safeArtifactID(taskID)+"_"+safeArtifactID(approvalID)+".txt")
}

func safeArtifactID(v string) string {
	var b strings.Builder
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// saveOutputArtifact persists the complete redacted output. The API response
// keeps only a short preview, so this file is the audit-grade evidence record.
func (s *Store) saveOutputArtifact(taskID, approvalID, output string) (string, error) {
	path := s.artifactPath(taskID, approvalID)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(output), 0600); err != nil {
		return "", err
	}
	return path, nil
}

// mergeBundledTools keeps operator-added tools and per-tool enabled/path state,
// while refreshing bundled tool definitions from the current binary. Without
// this, old state files would keep stale argsTemplate values after an upgrade.
func mergeBundledTools(existing, bundled []*ToolDef) []*ToolDef {
	byName := make(map[string]*ToolDef, len(existing))
	for _, t := range existing {
		if t != nil && t.Name != "" {
			byName[t.Name] = t
		}
	}
	for _, b := range bundled {
		if b == nil || b.Name == "" {
			continue
		}
		if e, ok := byName[b.Name]; ok {
			enabled, path, detected := e.Enabled, e.Path, e.Detected
			args := append([]string(nil), b.ArgsTemplate...)
			*e = *b
			e.ArgsTemplate = args
			e.Enabled, e.Path, e.Detected = enabled, path, detected
			continue
		}
		cp := *b
		cp.ArgsTemplate = append([]string(nil), b.ArgsTemplate...)
		existing = append(existing, &cp)
		byName[cp.Name] = &cp
	}
	return existing
}

func (s *Store) ensureDefaults(tools []*ToolDef) {
	if s.data.Engagement.Mode == "" {
		s.data.Engagement.Mode = EngagementModeManual
	}
	if s.data.Engagement.MaxRPS <= 0 {
		s.data.Engagement.MaxRPS = 10
	}
	if s.data.Engagement.Headers == nil {
		s.data.Engagement.Headers = map[string]string{}
	}
	if s.data.Engagement.Scope == nil {
		s.data.Engagement.Scope = []string{}
	}
	if s.data.Engagement.Exclusions == nil {
		s.data.Engagement.Exclusions = []string{}
	}
	if s.data.Targets == nil {
		s.data.Targets = []*Target{}
	}
	if s.data.Tasks == nil {
		s.data.Tasks = []*Task{}
	}
	if s.data.Findings == nil {
		s.data.Findings = []*Finding{}
	}
	if s.data.Assets == nil {
		s.data.Assets = []*Asset{}
	}
	if s.data.Traffic == nil {
		s.data.Traffic = []*TrafficEntry{}
	}
	if s.data.Logs == nil {
		s.data.Logs = []*LogEntry{}
	}
	if s.data.Fingerprints == nil {
		s.data.Fingerprints = []*Fingerprint{}
	}
	s.data.Tools = mergeBundledTools(s.data.Tools, tools)
	s.migrateCustomTools(tools)
	if len(s.data.Agents) == 0 {
		s.data.Agents = []*Agent{
			{ID: "agent_coordinator", Name: "Coordinator", Role: "orchestrator", Mode: "XBOW-style swarm", Description: "Plans work, merges notes, files findings. Never executes by itself.", Model: "opencode/free", Enabled: true},
			{ID: "agent_recon", Name: "Recon", Role: "recon", Mode: "Hadrian/Escape surface", Description: "Passive asset discovery and external surface mapping.", Model: "opencode/free", Enabled: true},
			{ID: "agent_param", Name: "Parameter", Role: "param", Mode: "Shannon/Strix web+API", Description: "Maps parameters and API endpoints from captured traffic.", Model: "opencode/free", Enabled: true},
			{ID: "agent_auth", Name: "Access Control", Role: "auth", Mode: "PentestGPT loop", Description: "Hypothesis-driven access control checks, human supplies results.", Model: "opencode/free", Enabled: true},
			{ID: "agent_verify", Name: "Verifier", Role: "verify", Mode: "Aikido/Intruder reproduce", Description: "Reproduce-to-verify and whitebox file:line evidence.", Model: "opencode/free", Enabled: true},
			{ID: "agent_report", Name: "Reporter", Role: "report", Mode: "Cobalt/H1 human gate", Description: "Drafts scope-compliant reports; validatedBy stays pending until human signs.", Model: "opencode/free", Enabled: true},
		}
	}
}

func (s *Store) migrateCustomTools(bundled []*ToolDef) {
	bundledNames := make(map[string]bool, len(bundled))
	for _, tool := range bundled {
		if tool != nil {
			bundledNames[strings.ToLower(tool.Name)] = true
		}
	}
	for _, tool := range s.data.Tools {
		if tool == nil || bundledNames[strings.ToLower(tool.Name)] {
			continue
		}
		if internalAutopilotToolNames[tool.Name] {
			for _, def := range autopilotToolDefinitions() {
				if def.Name == tool.Name {
					*tool = def
					break
				}
			}
			continue
		}
		tool.Pack = "custom"
		tool.NeedsApproval = true
		if err := validateToolDefinition(tool); err != nil {
			tool.Enabled = false
			tool.Detected = false
			logLocked(s.data, "WARN", "tools", fmt.Sprintf("disabled legacy custom tool %s: %v", tool.Name, err))
		}
	}
}

func (s *Store) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// View gives read-only access to state without persisting or mutating it.
// Analysts use this for evidence inspection so that review actions do not
// create spurious log entries or state writes.
func (s *Store) View(fn func(*State)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(s.data)
}

// Update serializes all state mutations and persists them atomically.
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(s.data); err != nil {
		return err
	}
	return s.saveLocked()
}

func (s *Store) Log(level, component, message string) {
	_ = s.Update(func(st *State) error {
		logLocked(st, level, component, message)
		return nil
	})
}

func logLocked(st *State, level, component, message string) {
	st.Logs = append(st.Logs, &LogEntry{
		ID: newID("log"), Level: level, Component: component,
		Message: truncate(redactSecrets(message), 2000), At: now(),
	})
	if len(st.Logs) > 1000 {
		st.Logs = st.Logs[len(st.Logs)-1000:]
	}
}

func truncate(v string, n int) string {
	if len(v) <= n {
		return v
	}
	return v[:n] + "… [truncated]"
}

func findTask(st *State, id string) *Task {
	for _, t := range st.Tasks {
		if t.ID == id {
			return t
		}
	}
	return nil
}

func findFinding(st *State, id string) *Finding {
	for _, f := range st.Findings {
		if f.ID == id {
			return f
		}
	}
	return nil
}

func findApproval(st *State, id string) *Approval {
	for _, t := range st.Tasks {
		for _, a := range t.Approvals {
			if a.ID == id {
				return a
			}
		}
	}
	return nil
}

func fingerprintOf(f *Finding) string {
	norm := strings.ToLower(strings.Join([]string{
		strings.TrimSpace(f.Title), strings.TrimSpace(f.Asset), strings.TrimSpace(f.Steps), strings.TrimSpace(f.PoC),
	}, "|"))
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}
