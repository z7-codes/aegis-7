package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// errWireBudget marks a replay request that was refused because the remaining
// run budget cannot pay for it. Oracles treat it as a normal replay failure.
var errWireBudget = errors.New("request budget exhausted for this step")

// wireBudget counts actual oracle HTTP requests and enforces a hard per-step
// ceiling. A nil pointer means unlimited (manual mode).
type wireBudget struct {
	sent  atomic.Int64
	limit int64 // negative means unlimited
}

func (w *wireBudget) trySend() bool {
	if w == nil {
		return true
	}
	for {
		cur := w.sent.Load()
		if w.limit >= 0 && cur >= w.limit {
			return false
		}
		if w.sent.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (w *wireBudget) count() int {
	if w == nil {
		return 0
	}
	return int(w.sent.Load())
}

// RequestCost estimates how many HTTP requests a tool invocation will make.
// Budget accounting uses this estimate before execution and reconciles with
// the actual count after when the tool reports one.
func RequestCost(tool string, params map[string]string) int {
	switch strings.TrimSpace(tool) {
	case "nuclei", "autopilot-nuclei":
		return 40
	case "katana", "autopilot-katana":
		return 25
	case "ffuf", "autopilot-ffuf":
		wl := ""
		maxreq := 300
		if params != nil {
			wl = params["wordlist"]
			if v := strings.TrimSpace(params["maxreq"]); v != "" {
				if m, err := strconv.Atoi(v); err == nil && m > 0 {
					maxreq = m
				}
			}
		}
		if wl == "" {
			return 1
		}
		b, err := os.ReadFile(wl)
		if err != nil {
			return 1
		}
		n := 0
		for _, line := range strings.Split(string(b), "\n") {
			if strings.TrimSpace(line) != "" {
				n++
			}
		}
		if n <= 0 {
			return 1
		}
		if n > maxreq {
			return maxreq
		}
		return n
	case "browser-dom":
		return 3
	default:
		if strings.HasPrefix(strings.TrimSpace(tool), "http-") {
			return 1
		}
		return 1
	}
}

// StepCandidate is the single input to step(). Manual mode fills ApprovalID;
// autopilot mode fills the discovery/ranking fields and leaves ApprovalID empty.
type StepCandidate struct {
	ID               string            `json:"id"`
	TaskID           string            `json:"taskId,omitempty"`
	CallID           string            `json:"callId,omitempty"`
	ApprovalID       string            `json:"approvalId,omitempty"`
	Tool             string            `json:"tool"`
	Params           map[string]string `json:"params,omitempty"`
	Rationale        string            `json:"rationale,omitempty"`
	Signature        string            `json:"signature,omitempty"`
	Reason           string            `json:"reason,omitempty"`
	Source           string            `json:"source,omitempty"`
	Surface          string            `json:"surface,omitempty"`
	OracleID         string            `json:"oracleId,omitempty"`
	Payload          string            `json:"payload,omitempty"`
	Baseline         string            `json:"baseline,omitempty"`
	Mode             string            `json:"mode"`
	AllowStateChange bool              `json:"allowStateChange,omitempty"`
	NoMetadata       bool              `json:"noMetadata,omitempty"`
	NoLocalFileRead  bool              `json:"noLocalFileRead,omitempty"`
	StandingToken    string            `json:"standingToken,omitempty"`
	RequestCost      int               `json:"requestCost,omitempty"`
	// Estimate is the reserved wire cost before the step runs: tool cost plus
	// the oracle's declared ProbeCost. Actual requests are reconciled after.
	Estimate int `json:"estimate,omitempty"`

	// wire is the per-step oracle request counter/cap; runtime-only.
	wire *wireBudget
}

// StepRecord is one append-only line in autopilot/steps.jsonl. A line is never
// rewritten: a stop or a later verdict cannot change what the loop did.
type StepRecord struct {
	At        string     `json:"at"`
	RunID     string     `json:"runId,omitempty"`
	TaskID    string     `json:"taskId"`
	Candidate string     `json:"candidateId"`
	Signature string     `json:"signature,omitempty"`
	Tool      string     `json:"tool"`
	Argv      []string   `json:"argv,omitempty"`
	Status    string     `json:"status"`
	Verdict   Verdict    `json:"verdict"`
	Evidence  []Evidence `json:"evidence,omitempty"`
	ElapsedMS int64      `json:"elapsedMs"`
	Reason    string     `json:"reason,omitempty"`
	Estimate  int        `json:"estRequests,omitempty"`
	Requests  int        `json:"requests,omitempty"`
}

const (
	stepStateOK      = "ok"
	stepStateBlocked = "blocked"
	stepStateFailed  = "failed"
)

// step is the only execution path. It rebuilds argv from the live registry,
// re-checks scope and safety at execution time, applies the shared rate gate,
// runs the tool, persists the result and returns the oracle verdict.
//
// The return tuple is (argv, result, oracleRes, evidence, state). State is
// "ok", "blocked" or "failed"; on failure result.Result carries the error.
func (s *Server) step(task *Task, cand StepCandidate) (argv []string, result ToolCall, oracleRes OracleResult, evidence []Evidence, state string) {
	oracleRes = OracleResult{Status: VerdictInconclusive}
	evidence = []Evidence{}

	var toolCopy ToolDef
	var taskID, callID, artifactID, standingToken string
	var maxRPS int
	var preparedParams map[string]string
	var preparedArgs []string

	err := s.store.Update(func(st *State) error {
		if task == nil {
			if cand.TaskID == "" && cand.ApprovalID == "" {
				return errors.New("task not found")
			}
			if cand.ApprovalID != "" {
				a := findApproval(st, cand.ApprovalID)
				if a == nil {
					return errors.New("approval not found")
				}
				task = findTask(st, a.TaskID)
			} else {
				task = findTask(st, cand.TaskID)
			}
			if task == nil {
				return errors.New("task not found")
			}
		}
		t := findTask(st, task.ID)
		if t == nil {
			return errors.New("task not found")
		}
		task = t
		taskID = t.ID

		var call *ToolCall
		toolName := strings.TrimSpace(cand.Tool)
		if cand.ApprovalID != "" {
			a := findApproval(st, cand.ApprovalID)
			if a == nil {
				return errors.New("approval not found")
			}
			if a.Status != "approved" {
				return fmt.Errorf("approval not granted (status: %s)", a.Status)
			}
			for i := range t.ToolCalls {
				if t.ToolCalls[i].ApprovalID == a.ID {
					call = &t.ToolCalls[i]
					break
				}
			}
			if call == nil {
				return errors.New("tool call not found")
			}
			if call.Status == "running" || call.Status == "done" {
				return errors.New("tool call already executed")
			}
			if toolName == "" {
				toolName = call.Tool
			}
			artifactID = a.ID
			preparedParams = call.Params
		}

		var def *ToolDef
		for _, d := range st.Tools {
			if d != nil && d.Name == toolName {
				def = d
				break
			}
		}
		if def == nil {
			return fmt.Errorf("tool not registered: %s", toolName)
		}
		if !def.Enabled {
			return fmt.Errorf("tool disabled since proposal: %s", toolName)
		}

		if cand.ApprovalID == "" {
			id := strings.TrimSpace(cand.CallID)
			if id == "" {
				id = newID("step")
			}
			for i := range t.ToolCalls {
				if t.ToolCalls[i].ID == id {
					call = &t.ToolCalls[i]
					break
				}
			}
			if call == nil {
				t.ToolCalls = append(t.ToolCalls, ToolCall{
					ID: id, Tool: toolName, Params: redactSecretsMap(cand.Params),
					Rationale: cand.Rationale, Status: "approved", At: now(),
				})
				call = &t.ToolCalls[len(t.ToolCalls)-1]
			}
			artifactID = id
			preparedParams = cand.Params
			if cand.Mode == EngagementModeAutopilot {
				if st.Engagement.Mode != EngagementModeAutopilot {
					return errors.New("autopilot step requires autopilot engagement mode")
				}
				if err := autopilotStepSafety(st, t, cand, def); err != nil {
					return err
				}
				standingToken = stepStandingToken(st, t.ID)
				if standingToken == "" {
					return errors.New("autopilot requires an active standing batch approval")
				}
			}
		}
		if preparedParams == nil {
			preparedParams = map[string]string{}
		}

		eng := st.Engagement
		maxRPS = eng.MaxRPS
		toolCopy = *def
		if cand.Mode == EngagementModeAutopilot && toolCopy.TimeoutSec > 30 {
			toolCopy.TimeoutSec = 30
		}
		// Rebuild from the current registry and re-check scope at execution time.
		fresh, err := buildArgs(def, preparedParams, t, eng)
		if err != nil {
			return fmt.Errorf("proposal no longer valid: %w", err)
		}
		if err := safetyForTool(def.Name, t.Kind, fresh, preparedParams, t.Scope, eng.Exclusions); err != nil {
			return fmt.Errorf("safety re-check failed: %w", err)
		}
		if err := checkForbiddenArgs(fresh); err != nil {
			return fmt.Errorf("safety re-check failed: %w", err)
		}
		if cand.Mode == EngagementModeAutopilot {
			if err := autopilotArgvSafety(fresh, preparedParams, cand); err != nil {
				return err
			}
		}
		argv, err = expandAuth(fresh, s.vault)
		if err != nil {
			return err
		}
		// Keep the vault-placeholder form in state; never persist expanded secrets.
		call.Args = append([]string{}, redactSecretsAll(fresh)...)
		call.Command = strings.Join(call.Args, " ")
		call.Params = redactSecretsMap(preparedParams)
		callID = call.ID
		taskID = t.ID
		call.Status = "running"
		t.Status = "running"
		t.UpdatedAt = now()
		logLocked(st, "INFO", "tools", fmt.Sprintf("executing approved tool: %s", call.Tool))
		preparedArgs = append([]string{}, call.Args...)
		return nil
	})
	if err != nil {
		result = ToolCall{ID: cand.CallID, Tool: cand.Tool, Status: "failed", Result: err.Error(), At: now()}
		state = stepStateBlocked
		oracleRes = OracleResult{Status: VerdictRejected}
		s.appendStepRecord(StepRecord{
			TaskID: taskID, Candidate: cand.ID, Signature: cand.Signature, Tool: cand.Tool,
			Status: "blocked", Verdict: VerdictRejected, Reason: err.Error(), Estimate: cand.Estimate,
		})
		return
	}

	s.rate.wait(maxRPS)
	stdout, stderr, code, truncated, elapsed, runErr := runCommand(&toolCopy, argv)
	// Raw output can contain Set-Cookie, tokens or the submitted password.
	// Redact before any of it reaches state, notes, evidence or the API response.
	stdout = redactSecrets(stdout)
	stderr = redactSecrets(stderr)
	output := strings.TrimSpace(stdout)
	if output == "" {
		output = strings.TrimSpace(stderr)
	}
	fullOutput := output
	artifactPath, artifactErr := s.store.saveOutputArtifact(taskID, artifactID, fullOutput)

	err = s.store.Update(func(st *State) error {
		t := findTask(st, taskID)
		if t == nil {
			return fmt.Errorf("task not found")
		}
		var call *ToolCall
		for i := range t.ToolCalls {
			if t.ToolCalls[i].ID == callID {
				call = &t.ToolCalls[i]
				break
			}
		}
		if call == nil {
			return fmt.Errorf("tool call not found")
		}
		call.Status = "done"
		if runErr != nil {
			call.Status = "failed"
		}
		call.ExitCode = code
		call.Truncated = truncated || len(fullOutput) > 10000
		call.DurationMS = elapsed.Milliseconds()
		call.Result = truncate(fullOutput, 10000)
		call.OutputFile = artifactPath
		if artifactErr != nil {
			t.Notes = append(t.Notes, Note{ID: newID("note"), Author: "tool:artifact", Kind: "observation", Body: "Full output artifact could not be saved: " + artifactErr.Error(), At: now()})
		}
		if strings.TrimSpace(stderr) != "" {
			t.Notes = append(t.Notes, Note{ID: newID("note"), Author: "tool:stderr", Kind: "observation", Body: truncate(stderr, 4000), At: now()})
		}
		if code == 0 && strings.TrimSpace(stdout) != "" && call.Status == "done" {
			scope := t.Scope
			if len(scope) == 0 {
				scope = st.Engagement.Scope
			}
			count := ingestOutput(st, t, call.Tool, stdout, call.Params, st.Engagement.Exclusions, scope)
			logLocked(st, "INFO", "tools", fmt.Sprintf("tool %s completed in %s; %d new assets", call.Tool, elapsed.Round(1e6), count))
		} else {
			logLocked(st, "ERROR", "tools", fmt.Sprintf("tool %s exited %d: %v", call.Tool, code, runErr))
		}
		t.UpdatedAt = now()
		if t.Status != "awaiting_approval" {
			t.Status = "planned"
		}
		result = *call
		return nil
	})
	if err != nil {
		result.Result = err.Error()
		state = stepStateFailed
		return
	}

	request := stepRequest(preparedArgs, preparedParams)
	oracleRes, evidence = s.stepVerdict(cand, request, fullOutput, artifactPath, runErr, maxRPS)
	state = stepStateOK
	if runErr != nil {
		state = stepStateFailed
	}
	actualReqs := RequestCost(cand.Tool, preparedParams)
	if actualReqs <= 0 {
		actualReqs = 1
	}
	// Oracle probes run through the counted, rate-gated client. Use the number
	// of requests actually sent, not the declared ProbeCost estimate.
	oracleReqs := cand.wire.count()
	s.appendStepRecord(StepRecord{
		At: now(), RunID: cand.ID, TaskID: taskID, Candidate: cand.ID, Signature: cand.Signature,
		Tool: cand.Tool, Argv: preparedArgs, Status: result.Status, Verdict: oracleRes.Status,
		Evidence: evidence, ElapsedMS: elapsed.Milliseconds(), Reason: cand.Reason,
		Estimate: cand.Estimate, Requests: actualReqs + oracleReqs,
	})
	return
}

func (s *Server) appendStepRecord(rec StepRecord) {
	if s == nil || s.store == nil {
		return
	}
	if rec.At == "" {
		rec.At = now()
	}
	path := filepath.Join(filepath.Dir(s.store.path), "autopilot", "steps.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return
	}
	_ = appendJSONLine(path, rec)
}

type rateGateRoundTripper struct {
	base  http.RoundTripper
	rate  *rateGate
	rps   int
	wire  *wireBudget
	scope *Scope
}

func (rt *rateGateRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// The scope gate owns every replay decision, including redirects. Check it
	// before counting a request so an out-of-scope hop never spends budget.
	if rt.scope != nil {
		if err := rt.scope.Check(req.URL); err != nil {
			return nil, err
		}
	}
	if rt.wire != nil && !rt.wire.trySend() {
		return nil, errWireBudget
	}
	if rt.rate != nil {
		rt.rate.wait(rt.rps)
	}
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

func (s *Server) oracleHTTPClient(maxRPS int, wire *wireBudget, scope *Scope) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &rateGateRoundTripper{base: http.DefaultTransport, rate: s.rate, rps: maxRPS, wire: wire, scope: scope}}
}

// scopeForCandidate resolves the narrowest allow-list that covers the
// candidate: task scope when present, otherwise engagement scope.
func (s *Server) scopeForCandidate(cand StepCandidate) *Scope {
	rules := []string{}
	s.store.View(func(st *State) {
		if t := findTask(st, cand.TaskID); t != nil && len(t.Scope) > 0 {
			rules = append(rules, t.Scope...)
			return
		}
		rules = append(rules, st.Engagement.Scope...)
	})
	if len(rules) == 0 && strings.TrimSpace(cand.Surface) != "" {
		if host := hostFromValue(cand.Surface); host != "" {
			rules = []string{host}
		}
	}
	if len(rules) == 0 {
		return nil
	}
	return &Scope{AllowHosts: rules}
}

func surfaceFromTarget(raw string) *Surface {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.String() == "" {
		return &Surface{URL: strings.TrimSpace(raw), Method: "GET"}
	}
	surf := &Surface{URL: u.String(), Method: "GET"}
	params := []Param{}
	for k, vals := range u.Query() {
		v := ""
		if len(vals) > 0 {
			v = vals[0]
		}
		params = append(params, Param{Name: k, Value: v, In: "query", Source: "url"})
	}
	sort.Slice(params, func(i, j int) bool { return params[i].Name < params[j].Name })
	surf.Params = params
	return surf
}

func (s *Server) stepVerdict(cand StepCandidate, request, response, artifact string, runErr error, maxRPS int) (OracleResult, []Evidence) {
	out := []Evidence{{Type: "tool-output", Artifact: artifact, Request: request, Response: response}}
	if runErr != nil || cand.OracleID == "" {
		return OracleResult{Status: VerdictInconclusive}, out
	}
	o, ok := Get(cand.OracleID)
	if !ok {
		return OracleResult{Status: VerdictInconclusive}, out
	}
	scope := s.scopeForCandidate(cand)
	res := o.Verify(context.Background(), &Case{
		Surface:          cand.Surface,
		Request:          request,
		Response:         response,
		Payload:          cand.Payload,
		Baseline:         cand.Baseline,
		SurfaceMap:       surfaceFromTarget(cand.Surface),
		Scope:            scope,
		Client:           s.oracleHTTPClient(maxRPS, cand.wire, scope),
		AllowStateChange: cand.AllowStateChange,
	})
	return res, append(res.Evidence, out...)
}

// stepRequest turns the redacted argv back into a raw HTTP request so the
// replay script has a request/response pair instead of an observation.
func stepRequest(argv []string, params map[string]string) string {
	method := "GET"
	target := strings.TrimSpace(params["url"])
	for i, a := range argv {
		if (a == "-X" || a == "--request") && i+1 < len(argv) {
			method = strings.ToUpper(argv[i+1])
		}
	}
	host := hostFromValue(target)
	var b strings.Builder
	b.WriteString(method + " " + target + " HTTP/1.1\n")
	if host != "" {
		b.WriteString("Host: " + host + "\n")
	}
	body := ""
	for i, a := range argv {
		if a == "-H" && i+1 < len(argv) {
			b.WriteString(argv[i+1] + "\n")
		}
		if (a == "--data-binary" || a == "--data" || a == "-d") && i+1 < len(argv) {
			body = argv[i+1]
		}
	}
	b.WriteString("\n")
	if body != "" {
		b.WriteString(body)
	}
	return redactSecrets(b.String())
}

// stepStandingToken returns the one batch token created when autopilot starts.
// Hard mode never creates per-step approval rows.
func stepStandingToken(st *State, taskID string) string {
	for _, t := range st.Tasks {
		if t.ID != taskID {
			continue
		}
		for _, a := range t.Approvals {
			if a != nil && strings.HasPrefix(a.ID, "apr_apilot_") && a.Status == "approved" {
				return a.ID
			}
		}
	}
	return ""
}

var stateChangingFlags = []string{"-X POST", "-X PUT", "-X PATCH", "-X DELETE", "--data-binary", "--data", "-d ", "--form", "-F ", "--upload-file", "-T "}

func isStateChangingTool(tool string, argv []string) bool {
	lowerTool := strings.ToLower(tool)
	for _, key := range []string{"post", "put", "patch", "delete", "race", "chain", "massassign", "upload", "submit", "xss-stored"} {
		if strings.Contains(lowerTool, key) {
			return true
		}
	}
	joined := strings.Join(argv, " ")
	for _, f := range stateChangingFlags {
		if strings.Contains(joined, f) {
			return true
		}
	}
	return false
}

// autopilotStepSafety is applied in addition to (never instead of) the shared
// safetyForTask/checkForbiddenArgs checks. It enforces the autopilot-only
// no-state-change default and the hard-mode L2 standing-token gate.
func autopilotStepSafety(st *State, task *Task, cand StepCandidate, def *ToolDef) error {
	if def != nil && !def.Detected {
		return fmt.Errorf("tool not available: %s", def.Binary)
	}
	if isStateChangingTool(def.Name, nil) || (cand.Mode == EngagementModeAutopilot && cand.Tool == "http-post-json-identified") {
		if !cand.AllowStateChange {
			return errors.New("state-changing tool refused; --allow-state-change required")
		}
		if st.Engagement.HardMode && stepStandingToken(st, task.ID) == "" {
			return errors.New("hard mode autopilot requires a standing batch approval for state changes")
		}
	}
	return nil
}

var blockedArgvTokens = []string{"--script dos", "--max-rate 100000"}

var metadataArgvTokens = []string{"169.254.169.254", "metadata.google.internal", "metadata.azure.com", "100.100.100.200"}

var localFileArgvTokens = []string{"/etc/shadow", "/etc/passwd", ".aws/credentials", "id_rsa"}

func autopilotArgvSafety(argv []string, params map[string]string, cand StepCandidate) error {
	joined := strings.ToLower(strings.Join(argv, " ") + " " + strings.Join(mapValues(params), " "))
	for _, bad := range blockedArgvTokens {
		if strings.Contains(joined, bad) {
			return fmt.Errorf("policy: blocked by autopilot safety policy: %q", bad)
		}
	}
	if cand.NoMetadata {
		for _, bad := range metadataArgvTokens {
			if strings.Contains(joined, bad) {
				return fmt.Errorf("policy: blocked by autopilot safety policy: %q", bad)
			}
		}
	}
	if cand.NoLocalFileRead {
		for _, bad := range localFileArgvTokens {
			if strings.Contains(joined, bad) {
				return fmt.Errorf("policy: blocked by autopilot safety policy: %q", bad)
			}
		}
	}
	if isStateChangingTool(cand.Tool, argv) && !cand.AllowStateChange {
		return errors.New("policy: state-changing tool refused; --allow-state-change required")
	}
	return nil
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}
