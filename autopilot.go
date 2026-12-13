package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type AutopilotConfig struct {
	Target           string   `json:"target"`
	Scope            []string `json:"scope,omitempty"`
	Budget           int      `json:"budget"`
	MaxMinutes       int      `json:"maxMinutes"`
	AllowStateChange bool     `json:"allowStateChange,omitempty"`
	DecidedBy        string   `json:"decidedBy,omitempty"`

	Stop      StopPolicy `json:"stop,omitempty"`
	HardStops bool       `json:"hardStops,omitempty"`

	NoMetadata      bool `json:"noMetadata,omitempty"`
	NoLocalFileRead bool `json:"noLocalFileRead,omitempty"`
}

type StopPolicy struct {
	MaxConsecInconclusive int `json:"maxConsecInconclusive"`
	MaxConsecRejectedSig  int `json:"maxConsecRejectedSig"`
	DemoteAfterRejects    int `json:"demoteAfterRejects"`
}

func defaultStopPolicy() StopPolicy { return StopPolicy{12, 6, 2} }

type AutopilotRun struct {
	ID               string `json:"id"`
	TaskID           string `json:"taskId"`
	Status           string `json:"status"`
	StartedAt        string `json:"startedAt"`
	FinishedAt       string `json:"finishedAt,omitempty"`
	StopReason       string `json:"stopReason,omitempty"`
	MaxRequests      int    `json:"maxRequests"`
	MaxMinutes       int    `json:"maxMinutes"`
	RequestsUsed     int    `json:"requestsUsed"`
	Steps            int    `json:"steps"`
	Verified         int    `json:"verified"`
	VerifiedMaterial int    `json:"verifiedMaterial"`
	VerifiedLowMat   int    `json:"verifiedLowMateriality"`
	Rejected         int    `json:"rejected"`
	Inconclusive     int    `json:"inconclusive"`
	StandingToken    string `json:"standingToken,omitempty"`
}

type autopilotRuntime struct {
	mu   sync.Mutex
	cfg  AutopilotConfig
	run  AutopilotRun
	stop bool
	done chan struct{}

	demotedSigs    map[string]bool
	demotedSources map[string]bool
}

func (s *Server) autopilotRuntime() *autopilotRuntime {
	s.autopilotMu.Lock()
	defer s.autopilotMu.Unlock()
	return s.autopilot
}

func (s *Server) setAutopilotRuntime(r *autopilotRuntime) {
	s.autopilotMu.Lock()
	s.autopilot = r
	s.autopilotMu.Unlock()
}

func (s *Server) autopilotStatusSnapshot() *AutopilotRun {
	s.autopilotMu.Lock()
	rt := s.autopilot
	s.autopilotMu.Unlock()
	if rt == nil {
		return nil
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	run := rt.run
	return &run
}

func defaultAutopilotMaxMinutes() int { return 20 }

func (s *Server) autopilotStart(w http.ResponseWriter, r *http.Request) {
	var in AutopilotConfig
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	run, err := s.startAutopilot(in)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, run)
}

func (s *Server) autopilotStop(w http.ResponseWriter, r *http.Request) {
	s.autopilotMu.Lock()
	rt := s.autopilot
	s.autopilotMu.Unlock()
	if rt == nil {
		apiError(w, 400, "autopilot is not running")
		return
	}
	rt.mu.Lock()
	if rt.run.Status == "running" {
		rt.stop = true
		rt.run.Status = "stopping"
		rt.run.StopReason = "operator-stop"
	}
	run := rt.run
	rt.mu.Unlock()
	writeJSON(w, 200, run)
}

func (s *Server) autopilotStatus(w http.ResponseWriter, r *http.Request) {
	run := s.autopilotStatusSnapshot()
	if run == nil {
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	writeJSON(w, 200, run)
}

func (s *Server) startAutopilot(in AutopilotConfig) (*AutopilotRun, error) {
	in.Target = strings.TrimSpace(in.Target)
	if in.Target == "" {
		return nil, errors.New("target required")
	}
	if in.MaxMinutes <= 0 {
		in.MaxMinutes = defaultAutopilotMaxMinutes()
	}
	// Apply engagement constraints (if set) before validation.
	var constraints Constraints
	s.store.View(func(st *State) { constraints = st.Engagement.Constraints })
	if constraints.RequestBudget > 0 {
		in.Budget = constraints.RequestBudget
	}
	if in.Budget <= 0 {
		in.Budget = 500
	}
	if in.Stop.MaxConsecInconclusive <= 0 {
		in.Stop = defaultStopPolicy()
	}
	if in.DecidedBy == "" {
		in.DecidedBy = "operator"
	}
	if len(in.Scope) == 0 {
		h := hostFromValue(in.Target)
		if h == "" {
			return nil, errors.New("could not derive scope from target")
		}
		in.Scope = []string{h}
	}
	cleanScope := []string{}
	for _, sc := range in.Scope {
		sc = strings.TrimSpace(sc)
		if sc == "" {
			continue
		}
		cleanScope = append(cleanScope, sc)
	}
	if len(cleanScope) == 0 {
		return nil, errors.New("scope required")
	}
	in.Scope = cleanScope
	if hostFromValue(in.Target) != "" && !hostInScope(hostFromValue(in.Target), in.Scope, nil) {
		return nil, fmt.Errorf("target %s outside scope", in.Target)
	}

	s.autopilotMu.Lock()
	if s.autopilot != nil {
		s.autopilot.mu.Lock()
		running := s.autopilot.run.Status == "running" || s.autopilot.run.Status == "stopping"
		s.autopilot.mu.Unlock()
		if running {
			s.autopilotMu.Unlock()
			return nil, errors.New("autopilot already running")
		}
	}
	rt := &autopilotRuntime{cfg: in, done: make(chan struct{}), demotedSigs: map[string]bool{}, demotedSources: map[string]bool{}}
	rt.run = AutopilotRun{
		ID:          newID("auto"),
		Status:      "running",
		StartedAt:   now(),
		MaxRequests: in.Budget,
		MaxMinutes:  in.MaxMinutes,
	}
	s.autopilot = rt
	s.autopilotMu.Unlock()

	err := s.store.Update(func(st *State) error {
		st.Engagement.Mode = EngagementModeAutopilot
		st.Engagement.MaxRequests = in.Budget
		// Constraints override engagement values.
		if st.Engagement.Constraints.MaxRPS > 0 {
			st.Engagement.MaxRPS = st.Engagement.Constraints.MaxRPS
		} else if st.Engagement.MaxRPS <= 0 {
			st.Engagement.MaxRPS = 5
		}
		if st.Engagement.Constraints.RequestBudget > 0 {
			st.Engagement.MaxRequests = st.Engagement.Constraints.RequestBudget
			in.Budget = st.Engagement.Constraints.RequestBudget
			rt.run.MaxRequests = in.Budget
		}
		if strings.TrimSpace(st.Engagement.Username) == "" {
			st.Engagement.Username = "aegis-autopilot"
		}
		task := autopilotTaskFor(st, in.Target)
		if task == nil {
			task = &Task{
				ID: newID("task"), Title: "Autopilot — " + truncate(in.Target, 80),
				Target: in.Target, Kind: taskKindFromTarget(in.Target), Scope: append([]string{}, in.Scope...),
				Status: "running", Phase: "discover", CreatedAt: now(), UpdatedAt: now(),
				Sessions: []Session{}, ToolCalls: []ToolCall{}, Notes: []Note{}, Approvals: []*Approval{}, Findings: []string{},
			}
			st.Tasks = append(st.Tasks, task)
		} else {
			task.Status = "running"
			task.Target = in.Target
			task.Kind = taskKindFromTarget(in.Target)
			task.Scope = append([]string{}, in.Scope...)
			task.UpdatedAt = now()
		}
		rt.run.TaskID = task.ID
		ensureAutopilotTools(st)
		// Always create a standing batch approval token. Hard mode requires it
		// for state-changing L2 work; in all modes it proves the loop is running
		// under an explicit batch grant, never per-step approval rows.
		token := "apr_apilot_" + strings.TrimPrefix(rt.run.ID, "auto_")
		a := &Approval{ID: token, TaskID: task.ID, Title: "Autopilot standing batch", Action: "autopilot batch", Risk: "L2", Rationale: "Standing batch approval for autopilot; per-step safety rechecks still apply.", Status: "approved", RequestedBy: "autopilot", DecidedBy: in.DecidedBy, DecisionNote: "standing batch", RequestedAt: now(), DecidedAt: now()}
		task.Approvals = append(task.Approvals, a)
		rt.run.StandingToken = token
		logLocked(st, "INFO", "autopilot", fmt.Sprintf("autopilot started: %s budget=%d maxMinutes=%d", in.Target, in.Budget, in.MaxMinutes))
		return nil
	})
	if err != nil {
		s.autopilotMu.Lock()
		s.autopilot = nil
		s.autopilotMu.Unlock()
		return nil, err
	}
	// Refuse to start if budget cannot pay for the first candidate.
	firstCands, _ := s.autopilotCandidates(rt, map[string]int{})
	if len(firstCands) == 0 {
		rt.mu.Lock()
		rt.run.Status = "failed"
		rt.run.StopReason = "no-candidates"
		rt.run.FinishedAt = now()
		rt.mu.Unlock()
		_ = s.store.Update(func(st *State) error { st.Engagement.Mode = EngagementModeManual; return nil })
		close(rt.done)
		s.autopilotMu.Lock()
		s.autopilot = nil
		s.autopilotMu.Unlock()
		return nil, fmt.Errorf("refused to start: no candidates available under current constraints")
	}
	first := firstCands[0]
	firstCost := RequestCost(first.Tool, first.Params)
	if firstCost <= 0 {
		firstCost = 1
	}
	if first.OracleID != "" {
		firstCost += OracleProbeCost(first.OracleID)
	}
	if in.Budget < firstCost {
		rt.mu.Lock()
		rt.run.Status = "failed"
		rt.run.StopReason = "budget"
		rt.run.FinishedAt = now()
		rt.mu.Unlock()
		_ = s.store.Update(func(st *State) error { st.Engagement.Mode = EngagementModeManual; return nil })
		close(rt.done)
		s.autopilotMu.Lock()
		s.autopilot = nil
		s.autopilotMu.Unlock()
		return nil, fmt.Errorf("refused to start: requestBudget %d < first candidate cost %d (%s)", in.Budget, firstCost, first.Tool)
	}
	go s.autopilotLoop(rt)
	rt.mu.Lock()
	run := rt.run
	rt.mu.Unlock()
	return &run, nil
}

func autopilotTaskFor(st *State, target string) *Task {
	for _, t := range st.Tasks {
		if strings.HasPrefix(strings.ToLower(t.Title), "autopilot —") && sameTargetish(t.Target, target) {
			return t
		}
	}
	return nil
}

func sameTargetish(a, b string) bool {
	return strings.TrimRight(strings.TrimSpace(a), "/") == strings.TrimRight(strings.TrimSpace(b), "/")
}

func ensureAutopilotTools(st *State) {
	detectTools(st.Tools)
	for _, def := range autopilotToolDefinitions() {
		p, err := exec.LookPath(def.Binary)
		def.Detected, def.Path, def.Enabled = err == nil, p, true
		found := false
		for _, t := range st.Tools {
			if t != nil && t.Name == def.Name {
				*t = def
				found = true
				break
			}
		}
		if !found {
			st.Tools = append(st.Tools, &def)
		}
	}
}

func autopilotToolDefinitions() []ToolDef {
	return []ToolDef{
		{Name: "autopilot-katana", Binary: "katana", Category: "discovery", Risk: "low", Description: "Autopilot discovery crawler (katana)", NeedsApproval: false, TimeoutSec: 90, ArgsTemplate: []string{"-u", "{url}", "-d", "2", "-silent", "-rl", "5"}, Pack: "autopilot", Enabled: true},
		{Name: "autopilot-ffuf", Binary: "ffuf", Category: "fuzz", Risk: "medium", Description: "Autopilot parameter mining (ffuf)", NeedsApproval: false, TimeoutSec: 120, ArgsTemplate: []string{"-u", "{url}?FUZZ=1", "-w", "{wordlist}", "-mr", "FUZZ", "-rate", "10", "-ac", "-maxtime", "60"}, Pack: "autopilot", Enabled: true},
		{Name: "autopilot-nuclei", Binary: "nuclei", Category: "scan", Risk: "medium", Description: "Autopilot exposure/misconfig scan (nuclei)", NeedsApproval: false, TimeoutSec: 180, ArgsTemplate: []string{"-u", "{url}", "-tags", "exposure,misconfig", "-rate-limit", "5"}, Pack: "autopilot", Enabled: true},
	}
}

func (s *Server) autopilotLoop(rt *autopilotRuntime) {
	defer close(rt.done)
	start := time.Now()
	consecInconclusive := 0
	consecRejected := 0
	lastRejectedSig := ""
	attempts := map[string]int{}
	verifiedSigs := map[string]bool{}

	for {
		rt.mu.Lock()
		stop := rt.stop
		cfg := rt.cfg
		run := rt.run
		rt.mu.Unlock()
		if stop {
			s.finishAutopilot(rt, "stopped")
			return
		}
		if time.Since(start) >= time.Duration(cfg.MaxMinutes)*time.Minute {
			s.finishAutopilot(rt, "wall-clock")
			return
		}
		if run.RequestsUsed >= cfg.Budget {
			s.finishAutopilot(rt, "budget")
			return
		}
		if cfg.HardStops && consecInconclusive >= cfg.Stop.MaxConsecInconclusive {
			s.finishAutopilot(rt, "consecutive-inconclusive")
			return
		}
		if cfg.HardStops && consecRejected >= cfg.Stop.MaxConsecRejectedSig {
			s.finishAutopilot(rt, "consecutive-rejected-signature")
			return
		}

		cands, err := s.autopilotCandidates(rt, attempts)
		if err != nil || len(cands) == 0 {
			s.finishAutopilot(rt, "no-candidates")
			return
		}
		cand := cands[0]
		attempts[cand.Signature]++
		if attempts[cand.Signature] > 2 {
			continue
		}

		estCost := RequestCost(cand.Tool, cand.Params)
		if estCost <= 0 {
			estCost = 1
		}
		oracleCost := 0
		if cand.OracleID != "" {
			oracleCost = OracleProbeCost(cand.OracleID)
		}
		estTotal := estCost + oracleCost
		rt.mu.Lock()
		usedBefore := rt.run.RequestsUsed
		remaining := cfg.Budget - usedBefore
		if estTotal > remaining {
			rt.mu.Unlock()
			s.finishAutopilot(rt, "budget")
			return
		}
		// Reserve the estimate before the step; reconcile with measured requests
		// after the step so the reported count tracks the wire, not the estimate.
		rt.run.RequestsUsed += estTotal
		rt.run.Steps++
		stepNo := rt.run.Steps
		rt.mu.Unlock()
		cand.CallID = fmt.Sprintf("step_%s_%d", rt.run.ID, stepNo)
		cand.ID = cand.CallID
		cand.RequestCost = estCost
		cand.Estimate = estTotal
		// Hard-cap oracle replay to what the remaining budget can pay for after
		// the tool request. This prevents a declared ProbeCost under-estimate
		// from pushing the run past its budget.
		oracleCap := cfg.Budget - usedBefore - estCost
		if oracleCap < 0 {
			oracleCap = 0
		}
		cand.wire = &wireBudget{limit: int64(oracleCap)}

		argv, result, oracleRes, evidence, stepState := s.step(nil, cand)
		_ = argv
		policyReject := stepState == stepStateBlocked && strings.HasPrefix(strings.TrimSpace(result.Result), "policy:")
		actualCost := RequestCost(cand.Tool, cand.Params)
		if actualCost <= 0 {
			actualCost = 1
		}
		// Reconcile using the oracle requests actually sent.
		actualTotal := actualCost + cand.wire.count()
		if actualTotal != estTotal {
			rt.mu.Lock()
			rt.run.RequestsUsed += (actualTotal - estTotal)
			rt.mu.Unlock()
		}
		if (cand.Source == "autopilot-html-extract" || cand.Source == "autopilot-katana") && strings.TrimSpace(result.Result) != "" {
			s.autopilotIngestDiscovered(rt.run.TaskID, cfg.Target, result.Result, cfg.Scope)
		}
		s.autopilotMaybeRecordFinding(rt, cand, result, oracleRes, evidence, verifiedSigs)

		rt.mu.Lock()
		switch oracleRes.Status {
		case VerdictVerified:
			rt.run.Verified++
			if strings.Contains(strings.ToLower(cand.Reason), "low-materiality") || isLowMaterialitySurface(cand.Surface) {
				rt.run.VerifiedLowMat++
			} else {
				rt.run.VerifiedMaterial++
			}
			consecInconclusive = 0
			consecRejected = 0
			lastRejectedSig = ""
		case VerdictRejected:
			rt.run.Rejected++
			consecInconclusive = 0
			if policyReject {
				consecRejected = 0
				lastRejectedSig = ""
			} else {
				if lastRejectedSig == cand.Signature {
					consecRejected++
				} else {
					lastRejectedSig = cand.Signature
					consecRejected = 1
				}
				if !cfg.HardStops && consecRejected >= cfg.Stop.DemoteAfterRejects {
					rt.demotedSigs[cand.Signature] = true
					rt.demotedSources[cand.Source] = true
					consecRejected = 0
					lastRejectedSig = ""
				}
			}
		default:
			rt.run.Inconclusive++
			consecInconclusive++
			consecRejected = 0
			lastRejectedSig = ""
			if !cfg.HardStops && consecInconclusive >= cfg.Stop.MaxConsecInconclusive {
				rt.demotedSources[cand.Source] = true
				consecInconclusive = 0
			}
		}
		rt.mu.Unlock()
	}
}

func (s *Server) finishAutopilot(rt *autopilotRuntime, reason string) {
	rt.mu.Lock()
	if rt.run.Status == "done" || rt.run.Status == "stopped" || rt.run.Status == "failed" {
		rt.mu.Unlock()
		return
	}
	rt.run.Status = "done"
	if reason == "stopped" || reason == "operator-stop" {
		rt.run.Status = "stopped"
	}
	rt.run.StopReason = reason
	rt.run.FinishedAt = now()
	run := rt.run
	rt.mu.Unlock()
	_ = s.store.Update(func(st *State) error {
		t := findTask(st, run.TaskID)
		if t != nil {
			t.Status = "planned"
			t.UpdatedAt = now()
		}
		st.Engagement.Mode = EngagementModeManual
		logLocked(st, "INFO", "autopilot", fmt.Sprintf("autopilot finished: %s requests=%d verified=%d", reason, run.RequestsUsed, run.Verified))
		return nil
	})
}

func (s *Server) autopilotCandidates(rt *autopilotRuntime, attempts map[string]int) ([]StepCandidate, error) {
	rt.mu.Lock()
	cfg := rt.cfg
	run := rt.run
	rt.mu.Unlock()

	demotedSigs := map[string]bool{}
	demotedSources := map[string]bool{}
	rt.mu.Lock()
	for k := range rt.demotedSigs {
		demotedSigs[k] = true
	}
	for k := range rt.demotedSources {
		demotedSources[k] = true
	}
	rt.mu.Unlock()

	var stSnap State
	s.store.View(func(st *State) { stSnap = *st })
	// huntAdvice reads from state; pass original state via View is awkward. Use store directly.
	var resp HuntAdviceResponse
	s.store.View(func(st *State) {
		r, _ := huntAdvice(st, run.TaskID, 8)
		resp = r
	})
	cands := []StepCandidate{}
	seen := map[string]bool{}
	for _, c := range resp.Candidates {
		params := map[string]string{}
		for k, v := range c.Params {
			params[k] = v
		}
		sig := c.ID
		if sig == "" {
			sig = huntSignature(run.TaskID, c.Tool, params)
		}
		if attempts[sig] >= 2 || seen[sig] {
			continue
		}
		if demotedSigs[sig] || demotedSources["advice"] {
			continue
		}
		seen[sig] = true
		cands = append(cands, StepCandidate{ID: sig, TaskID: run.TaskID, Tool: c.Tool, Params: params, Rationale: c.Rationale, Signature: sig, Reason: "ranked:" + c.PatternName, Source: "advice", Surface: c.Surface, OracleID: c.OracleID, Mode: EngagementModeAutopilot, AllowStateChange: cfg.AllowStateChange})
	}

	// Capability tools wired into loop.
	capCands := s.autopilotCapabilityCandidates(run.TaskID, cfg, attempts)
	for _, c := range capCands {
		if seen[c.Signature] || attempts[c.Signature] >= 2 {
			continue
		}
		if demotedSigs[c.Signature] || demotedSources[c.Source] {
			continue
		}
		seen[c.Signature] = true
		cands = append(cands, c)
	}
	// Reflection probes on discovered surfaces give deterministic VERIFIED evidence.
	refCands := s.autopilotReflectionCandidates(run.TaskID, cfg, attempts)
	for _, c := range refCands {
		if seen[c.Signature] || attempts[c.Signature] >= 2 {
			continue
		}
		if demotedSigs[c.Signature] || demotedSources[c.Source] {
			continue
		}
		seen[c.Signature] = true
		cands = append(cands, c)
	}
	// Enumerate all registered oracles per surface, ranked by hints.
	oracleCands := s.autopilotOracleCandidates(run.TaskID, cfg, attempts)
	for _, c := range oracleCands {
		if seen[c.Signature] || attempts[c.Signature] >= 2 {
			continue
		}
		if demotedSigs[c.Signature] || demotedSources[c.Source] {
			continue
		}
		seen[c.Signature] = true
		cands = append(cands, c)
	}
	type rankedCand struct {
		c   StepCandidate
		idx int
	}
	rc := make([]rankedCand, len(cands))
	for i, c := range cands {
		rc[i] = rankedCand{c: c, idx: i}
	}
	sort.SliceStable(rc, func(i, j int) bool {
		ai, aj := attempts[rc[i].c.Signature], attempts[rc[j].c.Signature]
		if ai != aj {
			return ai < aj
		}
		pi, pj := autopilotSourcePriority(rc[i].c.Source), autopilotSourcePriority(rc[j].c.Source)
		if pi != pj {
			return pi > pj
		}
		return rc[i].idx < rc[j].idx
	})
	var constraints Constraints
	s.store.View(func(st *State) { constraints = st.Engagement.Constraints })
	cands = cands[:0]
	for _, r := range rc {
		c := r.c
		if constraints.NoNuclei && (c.Tool == "autopilot-nuclei" || c.Tool == "nuclei") {
			continue
		}
		if (constraints.NoCrawl || constraints.NoDirBrute) && (c.Tool == "autopilot-ffuf" || c.Tool == "ffuf") {
			continue
		}
		if constraints.NoCrawl && (c.Tool == "autopilot-katana" || c.Tool == "katana") {
			continue
		}
		c.RequestCost = RequestCost(c.Tool, c.Params)
		c.NoMetadata = cfg.NoMetadata
		c.NoLocalFileRead = cfg.NoLocalFileRead
		cands = append(cands, c)
	}
	_ = stSnap
	return cands, nil
}

func (s *Server) autopilotOracleCandidates(taskID string, cfg AutopilotConfig, attempts map[string]int) []StepCandidate {
	surfaces := []string{cfg.Target}
	s.store.View(func(st *State) {
		for _, a := range st.Assets {
			if a == nil || a.TaskID != taskID {
				continue
			}
			v := strings.TrimSpace(a.Value)
			if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
				surfaces = append(surfaces, v)
			}
		}
	})
	seenSurface := map[string]bool{}
	uniq := []string{}
	for _, u := range surfaces {
		u = strings.TrimSpace(u)
		if u == "" || seenSurface[u] {
			continue
		}
		seenSurface[u] = true
		uniq = append(uniq, u)
	}
	// Add common same-origin probe surfaces for oracle enumeration.
	// NoCrawl constraint: discovery only from already-captured traffic and links in fetched bodies.
	var constraints Constraints
	s.store.View(func(st *State) { constraints = st.Engagement.Constraints })
	if !constraints.NoCrawl {
		commonPaths := []string{"/", "/search", "/api/search", "/rest/products/search", "/api/Products", "/graphql", "/api/users", "/login", "/api/login", "/rest/user/login"}
		for _, baseU := range []string{strings.TrimRight(cfg.Target, "/")} {
			pu, err := url.Parse(baseU)
			if err != nil {
				continue
			}
			base := pu.Scheme + "://" + pu.Host
			for _, cp := range commonPaths {
				cu := base + cp
				if !seenSurface[cu] {
					seenSurface[cu] = true
					uniq = append(uniq, cu)
				}
			}
		}
	}
	exclusions := []string{}
	s.store.View(func(st *State) { exclusions = append([]string{}, st.Engagement.Exclusions...) })
	oracleIDs := OracleIDs()
	type scored struct {
		c     StepCandidate
		score int
	}
	scoredCands := []scored{}
	seenSig := map[string]bool{}
	exposurePaths := []string{"/health", "/healthz", "/health_check", "/identity/health_check", "/api/health", "/status", "/actuator/health", "/actuator", "/openapi.json", "/v3/api-docs", "/swagger.json", "/swagger/v1/swagger.json"}
	paramNames := []string{"q", "search", "id", "name", "email", "user", "token", "redirect", "next", "url"}
	for _, u := range uniq {
		host := hostFromValue(u)
		if host == "" || !hostInScope(host, cfg.Scope, exclusions) {
			continue
		}
		hs := &huntSurface{Value: u, URL: u, Text: u}
		hintBonus, hints := huntSurfaceHints(hs)
		for _, oid := range oracleIDs {
			baseScore := 50 + hintBonus
			probes := []struct {
				url     string
				payload string
			}{}
			switch oid {
			case "oracle-exposure":
				b := strings.TrimRight(u, "/")
				// probe base and common exposure paths.
				// NoCrawl constraint: hardcoded common/exposure paths are speculative
				// discovery, not already-captured traffic or links in fetched bodies,
				// so they are gated off under NoCrawl.
				if !constraints.NoCrawl {
					if p, err := url.Parse(b); err == nil {
						base := p.Scheme + "://" + p.Host
						for _, ep := range exposurePaths {
							probes = append(probes, struct{ url, payload string }{base + ep, ""})
						}
					}
				}
				probes = append(probes, struct{ url, payload string }{u, ""})
			case "oracle-reflection", "oracle-reflected-xss", "oracle-xss-reflected":
				canary := "aegis_" + autopilotScopeHash([]string{u, taskID, oid})[:8]
				for _, pn := range paramNames {
					probe := u
					if strings.Contains(u, "?") {
						probe += "&" + pn + "=" + canary
					} else {
						probe += "?" + pn + "=" + canary
					}
					probes = append(probes, struct{ url, payload string }{probe, canary})
				}
				if strings.Contains(u, "?") || len(hints) > 0 {
					baseScore += 20
				}
			case "oracle-status-diff":
				probes = append(probes, struct{ url, payload string }{u, ""})
				baseScore += 5
			default:
				// Generic probe: try URL as-is; oracles that need replay/special probes
				// will reject safely without false positives.
				probes = append(probes, struct{ url, payload string }{u, ""})
				if strings.Contains(u, "?") {
					baseScore += 10
				}
				// boost injection-class oracles when query params exist
				if strings.Contains(u, "?") && (strings.Contains(oid, "sqli") || strings.Contains(oid, "xss") || strings.Contains(oid, "ssti") || strings.Contains(oid, "lfi") || strings.Contains(oid, "ssrf") || strings.Contains(oid, "redirect")) {
					baseScore += 15
				}
			}
			for _, pr := range probes {
				probeURL := strings.TrimSpace(pr.url)
				if probeURL == "" {
					continue
				}
				pHost := hostFromValue(probeURL)
				if pHost == "" || !hostInScope(pHost, cfg.Scope, exclusions) {
					continue
				}
				params := map[string]string{"url": probeURL}
				sig := huntSignature(taskID, "http-get-identified", map[string]string{"url": probeURL, "oracle": oid, "payload": pr.payload})
				if attempts[sig] >= 2 || seenSig[sig] {
					continue
				}
				seenSig[sig] = true
				reason := "capability:oracle:" + oid
				probeScore := baseScore
				lp := strings.ToLower(probeURL)
				lowMat := oid == "oracle-exposure" && isLowMaterialitySurface(probeURL)
				if lowMat {
					reason += ";hints=low-materiality"
					probeScore -= 5
				}
				if oid == "oracle-exposure" && (strings.Contains(lp, "swagger") || strings.Contains(lp, "openapi") || strings.Contains(lp, "actuator")) {
					probeScore += 20
				}
				scoredCands = append(scoredCands, scored{
					score: probeScore,
					c: StepCandidate{
						TaskID: taskID, Tool: "http-get-identified", Params: params,
						Rationale: fmt.Sprintf("Autopilot oracle probe (%s)", oid), Signature: sig,
						Reason: reason, Source: "autopilot-oracle",
						Surface: probeURL, OracleID: oid, Payload: pr.payload,
						Mode: EngagementModeAutopilot, AllowStateChange: cfg.AllowStateChange,
					},
				})
			}
		}
	}
	sort.SliceStable(scoredCands, func(i, j int) bool {
		if scoredCands[i].score != scoredCands[j].score {
			return scoredCands[i].score > scoredCands[j].score
		}
		return scoredCands[i].c.Signature < scoredCands[j].c.Signature
	})
	out := make([]StepCandidate, 0, len(scoredCands))
	seenOut := map[string]bool{}
	// Ensure known exposure paths are included despite low-materiality demotion.
	expCount := 0
	for _, sc := range scoredCands {
		if sc.c.OracleID != "oracle-exposure" {
			continue
		}
		lp := strings.ToLower(sc.c.Surface)
		isKnownPath := false
		for _, ep := range []string{"/health", "/healthz", "/health_check", "/identity/health_check", "/api/health", "/status", "/actuator/health", "/actuator", "/openapi.json", "/v3/api-docs", "/swagger.json", "/swagger/v1/swagger.json"} {
			if strings.HasSuffix(lp, ep) {
				isKnownPath = true
				break
			}
		}
		if isKnownPath && expCount < 20 {
			out = append(out, sc.c)
			seenOut[sc.c.Signature] = true
			expCount++
		}
	}
	for _, sc := range scoredCands {
		if seenOut[sc.c.Signature] {
			continue
		}
		out = append(out, sc.c)
		seenOut[sc.c.Signature] = true
		if len(out) >= 220 {
			break
		}
	}
	return out
}

func (s *Server) autopilotReflectionCandidates(taskID string, cfg AutopilotConfig, attempts map[string]int) []StepCandidate {
	out := []StepCandidate{}
	urls := []string{cfg.Target}
	s.store.View(func(st *State) {
		t := findTask(st, taskID)
		if t == nil {
			return
		}
		for _, a := range st.Assets {
			if a == nil || a.TaskID != taskID {
				continue
			}
			if strings.HasPrefix(a.Value, "http://") || strings.HasPrefix(a.Value, "https://") {
				urls = append(urls, a.Value)
			}
		}
	})
	seenURL := map[string]bool{}
	paramNames := []string{"aegis_probe", "q", "search"}
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" || seenURL[u] {
			continue
		}
		seenURL[u] = true
		exclusions := []string{}
		s.store.View(func(st *State) { exclusions = append([]string{}, st.Engagement.Exclusions...) })
		if host := hostFromValue(u); host == "" || !hostInScope(host, cfg.Scope, exclusions) {
			continue
		}
		canary := "aegis_" + autopilotScopeHash([]string{u, taskID})[:8]
		for _, pn := range paramNames {
			probe := u
			if strings.Contains(u, "?") {
				probe += "&" + pn + "=" + canary
			} else {
				probe += "?" + pn + "=" + canary
			}
			params := map[string]string{"url": probe}
			sig := huntSignature(taskID, "http-get-identified", map[string]string{"url": probe, "oracle": "reflection", "payload": canary})
			if attempts[sig] >= 2 {
				continue
			}
			out = append(out, StepCandidate{TaskID: taskID, Tool: "http-get-identified", Params: params, Rationale: "Autopilot reflection probe", Signature: sig, Reason: "capability:reflection-probe", Source: "autopilot-reflection", Surface: probe, OracleID: "oracle-reflection", Payload: canary, Mode: EngagementModeAutopilot, AllowStateChange: cfg.AllowStateChange})
			if len(out) >= 30 {
				break
			}
		}
		if len(out) >= 30 {
			break
		}
	}
	return out
}

func autopilotSourcePriority(src string) int {
	switch src {
	case "advice":
		return 100
	case "autopilot-oracle":
		return 105
	case "autopilot-reflection":
		return 90
	case "autopilot-katana", "autopilot-html-extract":
		return 80
	case "autopilot-ffuf":
		return 70
	case "autopilot-nuclei":
		return 60
	default:
		return 50
	}
}

func (s *Server) autopilotCapabilityCandidates(taskID string, cfg AutopilotConfig, attempts map[string]int) []StepCandidate {
	target := cfg.Target
	paramsURL := map[string]string{"url": target}
	out := []StepCandidate{}
	var constraints Constraints
	s.store.View(func(st *State) { constraints = st.Engagement.Constraints })
	toolFor := func(name string) bool {
		ok := false
		s.store.View(func(st *State) {
			for _, t := range st.Tools {
				if t != nil && t.Name == name && t.Enabled && t.Detected {
					ok = true
					return
				}
			}
		})
		return ok
	}
	// Discovery: katana if detected, else built-in same-origin extractor via http-get-identified.
	// NoCrawl disables katana; the html-extract fallback only reads fetched bodies (allowed).
	if !constraints.NoCrawl && toolFor("autopilot-katana") {
		sig := huntSignature(taskID, "autopilot-katana", paramsURL)
		out = append(out, StepCandidate{TaskID: taskID, Tool: "autopilot-katana", Params: paramsURL, Rationale: "Autopilot discovery crawl", Signature: sig, Reason: "capability:discovery", Source: "autopilot-katana", Surface: target, Mode: EngagementModeAutopilot, AllowStateChange: cfg.AllowStateChange})
	} else if !constraints.NoCrawl {
		sig := huntSignature(taskID, "http-get-identified", map[string]string{"url": target, "_autopilot": "extract"})
		out = append(out, StepCandidate{TaskID: taskID, Tool: "http-get-identified", Params: paramsURL, Rationale: "Autopilot built-in same-origin anchor/script extractor", Signature: sig, Reason: "capability:discovery-fallback", Source: "autopilot-html-extract", Surface: target, Mode: EngagementModeAutopilot, AllowStateChange: cfg.AllowStateChange})
	}
	// ffuf param mining / dir brute
	wordlist := autopilotWordlist()
	capReq := cfg.Budget / 4
	if capReq < 50 {
		capReq = 50
	}
	if capReq > 300 {
		capReq = 300
	}
	ffufParams := map[string]string{"url": target, "wordlist": wordlist, "maxreq": strconv.Itoa(capReq)}
	if cfg.Budget >= 4 && !constraints.NoCrawl && !constraints.NoDirBrute && toolFor("autopilot-ffuf") {
		sig := huntSignature(taskID, "autopilot-ffuf", ffufParams)
		out = append(out, StepCandidate{TaskID: taskID, Tool: "autopilot-ffuf", Params: ffufParams, Rationale: "Autopilot parameter mining", Signature: sig, Reason: "capability:param-mining", Source: "autopilot-ffuf", Surface: target, Mode: EngagementModeAutopilot, AllowStateChange: cfg.AllowStateChange})
	}
	// nuclei exposure/misconfig
	if cfg.Budget >= 4 && !constraints.NoNuclei && toolFor("autopilot-nuclei") {
		sig := huntSignature(taskID, "autopilot-nuclei", paramsURL)
		out = append(out, StepCandidate{TaskID: taskID, Tool: "autopilot-nuclei", Params: paramsURL, Rationale: "Autopilot nuclei exposure/misconfig scan", Signature: sig, Reason: "capability:nuclei", Source: "autopilot-nuclei", Surface: target, Mode: EngagementModeAutopilot, AllowStateChange: cfg.AllowStateChange})
	}
	_ = attempts
	return out
}

func autopilotWordlist() string {
	candidates := []string{"/usr/share/wordlists/dirb/common.txt", "/usr/share/seclists/Discovery/Web-Content/common.txt"}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return "/usr/share/wordlists/dirb/common.txt"
}

var autopilotHrefRe = regexp.MustCompile(`(?i)(?:href|src)\s*=\s*["']([^"'#>]+)["']`)

func (s *Server) autopilotIngestDiscovered(taskID, baseURL, body string, scope []string) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return
	}
	candidates := []string{}
	for _, m := range autopilotHrefRe.FindAllStringSubmatch(body, -1) {
		if len(m) >= 2 {
			candidates = append(candidates, m[1])
		}
	}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
			candidates = append(candidates, line)
		}
	}
	seen := map[string]bool{}
	_ = s.store.Update(func(st *State) error {
		t := findTask(st, taskID)
		if t == nil {
			return nil
		}
		for _, raw := range candidates {
			ref, err := url.Parse(strings.TrimSpace(raw))
			if err != nil {
				continue
			}
			abs := base.ResolveReference(ref)
			if abs.Scheme != "http" && abs.Scheme != "https" {
				continue
			}
			if abs.Hostname() != base.Hostname() {
				continue
			}
			if !hostInScope(abs.Hostname(), scope, st.Engagement.Exclusions) {
				continue
			}
			u := abs.Scheme + "://" + abs.Host + abs.Path
			if abs.RawQuery != "" {
				u += "?" + abs.RawQuery
			}
			if seen[u] {
				continue
			}
			seen[u] = true
			exists := false
			for _, a := range st.Assets {
				if a != nil && a.Value == u {
					exists = true
					break
				}
			}
			if !exists {
				st.Assets = append(st.Assets, &Asset{ID: newID("asset"), Type: "endpoint", Value: u, Label: u, Source: "autopilot-discovery", TaskID: taskID, FirstSeen: now()})
			}
			if len(seen) >= 80 {
				break
			}
		}
		return nil
	})
}

func (s *Server) autopilotMaybeRecordFinding(rt *autopilotRuntime, cand StepCandidate, result ToolCall, oracleRes OracleResult, evidence []Evidence, verifiedSigs map[string]bool) {
	if oracleRes.Status != VerdictVerified || cand.OracleID == "" {
		return
	}
	if !Reportable(oracleRes) {
		return
	}
	if verifiedSigs[cand.Signature] {
		return
	}
	req, resp := "", ""
	for _, e := range evidence {
		if e.Request != "" {
			req = e.Request
		}
		if e.Response != "" {
			resp = e.Response
		}
	}
	caseObj := &Case{Surface: cand.Surface, Request: req, Response: resp, Payload: cand.Payload, Baseline: cand.Baseline}
	res := oracleRes
	rt.mu.Lock()
	runID := rt.run.ID
	taskID := rt.run.TaskID
	rt.mu.Unlock()
	scopeHash := sha256.Sum256([]byte(strings.Join(rt.cfg.Scope, ",")))
	oldRunRoot := runRoot
	if s.store != nil && s.store.path != "" {
		runRoot = filepath.Join(filepath.Dir(s.store.path), "runs")
	}
	run, err := NewRun("auto-f-"+runID, hex.EncodeToString(scopeHash[:8]), Budget{MaxRequests: rt.cfg.Budget})
	if err != nil {
		// try to load existing
		run, err = LoadRun("auto-f-" + runID)
		if err != nil {
			runRoot = oldRunRoot
			return
		}
	}
	fs, err := NewFindingsStore(run)
	runRoot = oldRunRoot
	if err != nil {
		return
	}
	ev := Evidence{Type: "oracle", Artifact: cand.OracleID, Request: req, Response: resp}
	replay, _ := fs.ReplayScript(ev)
	draft := FindingRecord{
		Title:       fmt.Sprintf("%s on %s", cand.OracleID, truncate(cand.Surface, 120)),
		Class:       strings.TrimPrefix(cand.OracleID, "oracle-"),
		Asset:       cand.Surface,
		Surface:     cand.Surface,
		Severity:    "medium",
		Confidence:  res.Confidence,
		ScopeOK:     true,
		Verdict:     res.Status,
		Status:      "draft",
		ValidatedBy: "pending",
		Originality: "unknown",
		Evidence:    []Evidence{ev},
		Replay:      replay,
		Impact:      "Autopilot-verified finding; human validation pending.",
		Remediation: "Review evidence and apply least-privilege / input validation as appropriate.",
		FoundAt:     time.Now().UTC(),
		OracleID:    cand.OracleID,
	}
	o, _ := Get(cand.OracleID)
	_, _ = fs.Record(context.Background(), caseObj, o, draft)
	verifiedSigs[cand.Signature] = true
	_ = s.store.Update(func(st *State) error {
		t := findTask(st, taskID)
		if t == nil {
			return nil
		}
		f := &Finding{ID: newID("finding"), TaskID: taskID, Title: draft.Title, Asset: draft.Asset, Severity: draft.Severity, Status: "draft", ValidatedBy: "pending", ScopeCompliance: "in-scope", Originality: "unknown", Summary: "Autopilot verified finding", Steps: "See replay script and findings.jsonl", PoC: replay, Impact: draft.Impact, Remediation: draft.Remediation, CreatedAt: now(), UpdatedAt: now()}
		st.Findings = append(st.Findings, f)
		t.Findings = append(t.Findings, f.ID)
		return nil
	})
	_ = result
}

func autopilotScopeHash(scope []string) string {
	sum := sha256.Sum256([]byte(strings.Join(scope, ",")))
	return hex.EncodeToString(sum[:8])
}

func taskKindFromTarget(target string) string {
	t := strings.TrimSpace(target)
	if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
		return "url"
	}
	if strings.Contains(t, "/") || strings.Contains(t, "*") {
		return "domain"
	}
	if ip := net.ParseIP(t); ip != nil {
		return "ip"
	}
	if strings.Contains(t, ".") {
		return "domain"
	}
	return "other"
}

func runAutopilotCLI(args []string) int {
	fs := flag.NewFlagSet("autopilot", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	target := fs.String("target", "", "target URL or host")
	scopeFile := fs.String("scope", "", "file with scope rules, one per line")
	budget := fs.Int("budget", 500, "max requests")
	maxMinutes := fs.Int("max-minutes", 45, "wall clock cap in minutes")
	allowStateChange := fs.Bool("allow-state-change", false, "allow state-changing tools (default false)")
	hardStops := fs.Bool("hard-stops", false, "finish the run on repeated inconclusive/rejected instead of demoting")
	noMetadata := fs.Bool("no-metadata", false, "block cloud metadata endpoints in autopilot payloads")
	noLFI := fs.Bool("no-lfi", false, "block local-file read tokens in autopilot payloads")
	dataPath := fs.String("data", "data/state.json", "state file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*target) == "" {
		return cliError("--target required")
	}
	scope := []string{}
	if strings.TrimSpace(*scopeFile) != "" {
		b, err := os.ReadFile(*scopeFile)
		if err != nil {
			return cliError("read scope: %v", err)
		}
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			scope = append(scope, l)
		}
	}
	brand := loadBrand()
	store, err := NewStore(*dataPath, brand, defaultTools())
	if err != nil {
		return cliError("open state: %v", err)
	}
	authPath := strings.TrimSuffix(*dataPath, filepath.Ext(*dataPath)) + ".auth.json"
	vault, err := NewCredentialVault(authPath)
	if err != nil {
		return cliError("open vault: %v", err)
	}
	srv := newServer(store, http.NotFoundHandler(), vault)
	run, err := srv.startAutopilot(AutopilotConfig{Target: *target, Scope: scope, Budget: *budget, MaxMinutes: *maxMinutes, AllowStateChange: *allowStateChange, HardStops: *hardStops, NoMetadata: *noMetadata, NoLocalFileRead: *noLFI, DecidedBy: "cli"})
	if err != nil {
		return cliError("%v", err)
	}
	rt := srv.autopilotRuntime()
	if rt != nil {
		<-rt.done
		run = srv.autopilotStatusSnapshot()
	}
	b, _ := json.MarshalIndent(run, "", "  ")
	fmt.Println(string(b))
	return 0
}

var _ = sort.Strings
