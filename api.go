package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Server struct {
	store        *Store
	static       http.Handler
	rate         *rateGate
	vault        *CredentialVault
	sessionToken string
	handler      http.Handler
	autopilotMu  sync.Mutex
	autopilot    *autopilotRuntime
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// rateGate keeps outbound tool calls inside the program's request budget.
// AEGIS-7 tool templates issue one request per call, so throttling calls is
// equivalent to throttling requests for the identified HTTP tools.
type rateGate struct {
	mu   sync.Mutex
	last time.Time
}

func (g *rateGate) wait(maxRPS int) {
	if maxRPS <= 0 {
		return
	}
	gap := time.Second / time.Duration(maxRPS)
	g.mu.Lock()
	defer g.mu.Unlock()
	if wait := gap - time.Since(g.last); wait > 0 {
		time.Sleep(wait)
	}
	g.last = time.Now()
}

func newServer(s *Store, static http.Handler, vault *CredentialVault) *Server {
	srv := &Server{store: s, static: static, rate: &rateGate{}, vault: vault, sessionToken: newSessionToken()}
	mux := http.NewServeMux()
	_ = srv

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "app": "AEGIS-7", "version": versionValue(loadBrand()), "footer": "Built for Z7"})
	})
	mux.HandleFunc("GET /api/version", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"name": "AEGIS-7", "version": versionValue(loadBrand()), "go": runtime.Version(), "platform": runtime.GOOS + "/" + runtime.GOARCH})
	})
	mux.HandleFunc("GET /api/doctor", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, doctorReport(s.path))
	})
	mux.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]string{"token": srv.sessionToken})
	})
	mux.HandleFunc("GET /api/convergence", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, buildConvergenceReport(""))
	})
	mux.HandleFunc("GET /api/state", srv.getState)
	mux.HandleFunc("GET /api/brand", srv.getBrand)
	mux.HandleFunc("GET /api/engagement", srv.getEngagement)
	mux.HandleFunc("PUT /api/engagement", srv.putEngagement)
	mux.HandleFunc("POST /api/engagement/mode", srv.setEngagementMode)
	mux.HandleFunc("POST /api/engagement/preset/{name}", srv.applyPreset)

	mux.HandleFunc("GET /api/targets", srv.listTargets)
	mux.HandleFunc("POST /api/targets/classify", srv.classifyTargetEndpoint)
	mux.HandleFunc("POST /api/targets", srv.ingestTarget)
	mux.HandleFunc("POST /api/targets/batch", srv.ingestTargetsBatch)
	mux.HandleFunc("POST /api/targets/{id}/plan", srv.queueTargetPlan)

	mux.HandleFunc("GET /api/auth", srv.listAuth)
	mux.HandleFunc("PUT /api/auth", srv.putAuth)
	mux.HandleFunc("DELETE /api/auth/{key}", srv.deleteAuth)
	mux.HandleFunc("POST /api/auth/login", srv.authLogin)

	mux.HandleFunc("POST /api/identities", srv.setIdentities)
	mux.HandleFunc("GET /api/identities", srv.getIdentities)
	mux.HandleFunc("POST /api/bola/check", srv.bolaCheck)
	mux.HandleFunc("GET /api/bola/ids", srv.bolaHarvestIDs)

	mux.HandleFunc("POST /api/tasks", srv.createTask)
	mux.HandleFunc("GET /api/tasks/{id}", srv.getTask)
	mux.HandleFunc("PATCH /api/tasks/{id}", srv.patchTask)
	mux.HandleFunc("POST /api/tasks/{id}/notes", srv.addNote)
	mux.HandleFunc("POST /api/tasks/{id}/toolcalls", srv.addToolCall)
	mux.HandleFunc("POST /api/tasks/{id}/sessions", srv.manageSession)

	mux.HandleFunc("POST /api/tasks/{id}/approvals", srv.createApproval)
	mux.HandleFunc("POST /api/approvals/{id}/decide", srv.decideApproval)

	mux.HandleFunc("GET /api/tools", srv.listTools)
	mux.HandleFunc("POST /api/tools/refresh", srv.refreshTools)
	mux.HandleFunc("POST /api/tools", srv.addTool)
	mux.HandleFunc("POST /api/tools/propose", srv.proposeTool)
	mux.HandleFunc("POST /api/tools/run", srv.runTool)
	mux.HandleFunc("GET /api/tools/artifact/{approvalId}", srv.getToolArtifact)

	mux.HandleFunc("POST /api/assets/sync", srv.syncAssets)
	mux.HandleFunc("GET /api/assets", srv.listAssets)

	mux.HandleFunc("POST /api/traffic", srv.addTraffic)
	mux.HandleFunc("POST /api/traffic/{id}/link", srv.linkTraffic)
	mux.HandleFunc("GET /api/traffic/search", srv.searchTraffic)
	mux.HandleFunc("GET /api/traffic/analyze", srv.analyzeTraffic)
	mux.HandleFunc("POST /api/traffic/compare", srv.compareTraffic)
	mux.HandleFunc("POST /api/traffic/validate", srv.validateTraffic)

	mux.HandleFunc("POST /api/combo/plan", srv.comboPlanHandler)

	mux.HandleFunc("POST /api/autopilot/start", srv.autopilotStart)
	mux.HandleFunc("POST /api/autopilot/stop", srv.autopilotStop)
	mux.HandleFunc("GET /api/autopilot/status", srv.autopilotStatus)

	mux.HandleFunc("GET /api/hunt/playbooks", srv.listHuntPlaybooks)
	mux.HandleFunc("GET /api/hunt/advice", srv.huntAdviceHandler)
	mux.HandleFunc("POST /api/hunt/advice/queue", srv.queueHuntAdvice)
	mux.HandleFunc("POST /api/hunt/triage", srv.huntTriageHandler)

	mux.HandleFunc("POST /api/findings", srv.createFinding)
	mux.HandleFunc("PATCH /api/findings/{id}", srv.patchFinding)
	mux.HandleFunc("GET /api/findings/export/sarif", srv.exportFindingsSARIF)
	mux.HandleFunc("GET /api/findings/{id}/export", srv.exportFinding)
	mux.HandleFunc("POST /api/reports/generate", srv.generateFindingReport)
	mux.HandleFunc("GET /api/reports/{id}", srv.getReport)

	mux.HandleFunc("GET /api/agents", srv.listAgents)
	mux.HandleFunc("PUT /api/agents", srv.putAgent)
	mux.HandleFunc("DELETE /api/agents/{id}", srv.deleteAgent)

	mux.HandleFunc("GET /api/llm", srv.getLLM)
	mux.HandleFunc("PUT /api/llm", srv.putLLM)
	mux.HandleFunc("GET /api/logs", srv.getLogs)

	mux.Handle("/", srv.staticOr404())
	// Enforce local-origin and session-token policy at the outer handler.
	srv.handler = withLocalAPIProtection(mux, srv.sessionToken)
	return srv
}

// staticOr404 keeps unknown API paths from silently returning the SPA HTML.
func (s *Server) staticOr404() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiError(w, http.StatusNotFound, "endpoint not found")
			return
		}
		s.static.ServeHTTP(w, r)
	})
}

func withLocalAPIProtection(next http.Handler, sessionToken string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			allowed := sameOriginRequest(origin, r) || extensionTrafficOrigin(origin, r)
			if !allowed {
				apiError(w, http.StatusForbidden, "foreign Origin is not allowed")
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Add("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			if origin != "" {
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !validSessionAuthorization(r.Header.Get("Authorization"), sessionToken) {
				apiError(w, http.StatusUnauthorized, "valid session bearer token required")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	return dec.Decode(v)
}

func splitList(v string) []string {
	parts := strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' || r == ';' })
	out := []string{}
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (s *Server) getState(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	writeJSON(w, http.StatusOK, s.store.data)
}

func (s *Server) getBrand(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	writeJSON(w, http.StatusOK, s.store.data.Meta.Brand)
}

func (s *Server) getEngagement(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	writeJSON(w, http.StatusOK, s.store.data.Engagement)
}

func (s *Server) putEngagement(w http.ResponseWriter, r *http.Request) {
	var in Engagement
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON: "+err.Error())
		return
	}
	in.Program = strings.TrimSpace(in.Program)
	in.Username = strings.TrimSpace(in.Username)
	if in.Constraints.MaxRPS > 0 {
		in.MaxRPS = in.Constraints.MaxRPS
	}
	if in.MaxRPS <= 0 {
		in.MaxRPS = 10
	}
	if in.Headers == nil {
		in.Headers = map[string]string{}
	}
	if strings.TrimSpace(in.Mode) != "" && !validEngagementMode(in.Mode) {
		apiError(w, 400, "mode must be manual or autopilot")
		return
	}
	if in.Constraints.RequestBudget < 0 {
		apiError(w, 400, "requestBudget must be >= 0")
		return
	}
	err := s.store.Update(func(st *State) error {
		if strings.TrimSpace(in.Mode) == "" {
			in.Mode = st.Engagement.Mode
		}
		if in.MaxRPS > 10 && in.Constraints.MaxRPS <= 0 {
			logLocked(st, "WARN", "engagement", fmt.Sprintf("maxRps=%d exceeds the common VDP cap of 10", in.MaxRPS))
		}
		st.Engagement = in
		logLocked(st, "INFO", "engagement", fmt.Sprintf("engagement updated: %s (user %s, %d req/s, mode %s)", in.Program, in.Username, in.MaxRPS, in.Mode))
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, in)
}

func (s *Server) setEngagementMode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mode string `json:"mode"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON: "+err.Error())
		return
	}
	in.Mode = strings.ToLower(strings.TrimSpace(in.Mode))
	if !validEngagementMode(in.Mode) {
		apiError(w, 400, "mode must be manual or autopilot")
		return
	}
	var out Engagement
	err := s.store.Update(func(st *State) error {
		st.Engagement.Mode = in.Mode
		out = st.Engagement
		logLocked(st, "INFO", "engagement", fmt.Sprintf("execution mode set to %s", in.Mode))
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

// applyPreset loads a bundled rules-of-engagement preset and creates/updates
// its task. The operator username is preserved across reloads.
func (s *Server) applyPreset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" || strings.ContainsAny(name, "/\\.") {
		apiError(w, 404, "preset not found")
		return
	}
	b, err := programsFS.ReadFile("programs/" + name + ".json")
	if err != nil {
		apiError(w, 404, "preset not found")
		return
	}
	var eng Engagement
	if err := json.Unmarshal(b, &eng); err != nil {
		apiError(w, 500, "invalid preset: "+err.Error())
		return
	}
	var in struct {
		Username string `json:"username"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil && err != io.EOF {
		apiError(w, 400, "invalid JSON")
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	if eng.Constraints.MaxRPS > 0 {
		eng.MaxRPS = eng.Constraints.MaxRPS
	}
	if eng.MaxRPS <= 0 {
		eng.MaxRPS = 10
	}
	if eng.HardMode {
		if eng.Constraints.MaxRPS <= 0 && eng.MaxRPS > 5 {
			eng.MaxRPS = 5
		}
		if eng.MinRationale <= 0 {
			eng.MinRationale = 20
		}
	}
	if eng.Headers == nil {
		eng.Headers = map[string]string{}
	}
	var taskID string
	err = s.store.Update(func(st *State) error {
		if in.Username != "" {
			eng.Username = in.Username
		} else if st.Engagement.Username != "" {
			eng.Username = st.Engagement.Username
		}
		if !validEngagementMode(eng.Mode) {
			eng.Mode = st.Engagement.Mode
		}
		st.Engagement = eng
		var task *Task
		for _, t := range st.Tasks {
			if t.Title == eng.Program+" — authorized testing" {
				task = t
				break
			}
		}
		if task == nil {
			task = &Task{
				ID: newID("task"), Title: eng.Program + " — authorized testing",
				Target: eng.Program, Scope: append([]string{}, eng.Scope...),
				Status: "planned", Phase: "discover", CreatedAt: now(), UpdatedAt: now(),
				Sessions: []Session{}, ToolCalls: []ToolCall{}, Notes: []Note{}, Approvals: []*Approval{}, Findings: []string{},
			}
			st.Tasks = append(st.Tasks, task)
		} else {
			task.Scope = append([]string{}, eng.Scope...)
			task.UpdatedAt = now()
		}
		if eng.Notes != "" && (len(task.Notes) == 0 || task.Notes[len(task.Notes)-1].Body != eng.Notes) {
			task.Notes = append(task.Notes, Note{ID: newID("note"), Author: "aegis-7", Kind: "research", Body: eng.Notes, At: now()})
		}
		taskID = task.ID
		logLocked(st, "INFO", "engagement", fmt.Sprintf("preset applied: %s (%d scope rules, %d exclusions)", eng.Program, len(eng.Scope), len(eng.Exclusions)))
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"engagement": eng, "taskId": taskID})
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Title     string   `json:"title"`
		Target    string   `json:"target"`
		Kind      string   `json:"kind"`
		Scope     []string `json:"scope"`
		ScopeText string   `json:"scopeText"`
		AgentID   string   `json:"agentId"`
		Phase     string   `json:"phase"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON: "+err.Error())
		return
	}
	in.Title, in.Target = strings.TrimSpace(in.Title), strings.TrimSpace(in.Target)
	if in.Title == "" || in.Target == "" {
		apiError(w, 400, "title and target are required")
		return
	}
	scope := append([]string{}, in.Scope...)
	scope = append(scope, splitList(in.ScopeText)...)
	clean := []string{}
	for _, v := range scope {
		if v = strings.TrimSpace(v); v != "" {
			clean = append(clean, v)
		}
	}
	if len(clean) == 0 {
		apiError(w, 400, "scope is required (explicit in-scope assets)")
		return
	}
	if in.Phase == "" {
		in.Phase = "discover"
	}

	task := &Task{
		ID: newID("task"), Title: in.Title, Target: in.Target, Kind: in.Kind, Scope: clean,
		AgentID: in.AgentID, Status: "planned", Phase: in.Phase,
		CreatedAt: now(), UpdatedAt: now(),
		Sessions:  []Session{{ID: newID("sess"), StartedAt: now(), Active: true, Summary: "Task created"}},
		ToolCalls: []ToolCall{}, Notes: []Note{}, Approvals: []*Approval{}, Findings: []string{},
	}
	err := s.store.Update(func(st *State) error {
		st.Tasks = append(st.Tasks, task)
		logLocked(st, "INFO", "tasks", fmt.Sprintf("created task %s: %s (scope: %s)", task.ID, task.Title, strings.Join(clean, ", ")))
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, task)
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	t := findTask(s.store.data, id)
	if t == nil {
		apiError(w, 404, "task not found")
		return
	}
	writeJSON(w, 200, t)
}

func (s *Server) patchTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Title     *string   `json:"title"`
		Target    *string   `json:"target"`
		Kind      *string   `json:"kind"`
		Scope     *[]string `json:"scope"`
		AgentID   *string   `json:"agentId"`
		Status    *string   `json:"status"`
		Phase     *string   `json:"phase"`
		TokensIn  *int      `json:"tokensIn"`
		TokensOut *int      `json:"tokensOut"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	var out *Task
	err := s.store.Update(func(st *State) error {
		t := findTask(st, id)
		if t == nil {
			return fmt.Errorf("task not found")
		}
		if in.Title != nil {
			t.Title = *in.Title
		}
		if in.Target != nil {
			t.Target = *in.Target
		}
		if in.Kind != nil {
			t.Kind = *in.Kind
		}
		if in.Scope != nil {
			t.Scope = *in.Scope
		}
		if in.AgentID != nil {
			t.AgentID = *in.AgentID
		}
		if in.Status != nil {
			t.Status = *in.Status
		}
		if in.Phase != nil {
			t.Phase = *in.Phase
		}
		if in.TokensIn != nil {
			t.TokensIn = *in.TokensIn
		}
		if in.TokensOut != nil {
			t.TokensOut = *in.TokensOut
		}
		t.UpdatedAt = now()
		out = t
		logLocked(st, "INFO", "tasks", fmt.Sprintf("updated task %s", id))
		return nil
	})
	if err != nil {
		apiError(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) addNote(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct{ Author, Kind, Body string }
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	if strings.TrimSpace(in.Body) == "" {
		apiError(w, 400, "note body required")
		return
	}
	if in.Kind == "" {
		in.Kind = "research"
	}
	if in.Author == "" {
		in.Author = "operator"
	}
	note := Note{ID: newID("note"), Author: in.Author, Kind: in.Kind, Body: redactSecrets(in.Body), At: now()}
	err := s.store.Update(func(st *State) error {
		t := findTask(st, id)
		if t == nil {
			return fmt.Errorf("task not found")
		}
		t.Notes = append(t.Notes, note)
		t.UpdatedAt = now()
		return nil
	})
	if err != nil {
		apiError(w, 404, err.Error())
		return
	}
	writeJSON(w, 201, note)
}

func (s *Server) addToolCall(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Tool, Command, Rationale, Result, Risk string
		ExitCode                               int
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	if strings.TrimSpace(in.Tool) == "" {
		apiError(w, 400, "tool required")
		return
	}
	call := ToolCall{
		ID: newID("call"), Tool: in.Tool, Command: redactSecrets(in.Command), Rationale: redactSecrets(in.Rationale),
		Result: redactSecrets(in.Result), Risk: in.Risk, ExitCode: in.ExitCode, Status: "logged", At: now(),
	}
	err := s.store.Update(func(st *State) error {
		t := findTask(st, id)
		if t == nil {
			return fmt.Errorf("task not found")
		}
		t.ToolCalls = append(t.ToolCalls, call)
		t.UpdatedAt = now()
		logLocked(st, "INFO", "tools", fmt.Sprintf("manual toolcall logged: %s", in.Tool))
		return nil
	})
	if err != nil {
		apiError(w, 404, err.Error())
		return
	}
	writeJSON(w, 201, call)
}

// manageSession closes active sessions and optionally opens a new one.
func (s *Server) manageSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Action  string `json:"action"` // end (default) | start
		Summary string `json:"summary"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	if in.Action == "" {
		in.Action = "end"
	}
	if in.Action != "start" && in.Action != "end" {
		apiError(w, 400, "action must be start or end")
		return
	}
	var out []Session
	err := s.store.Update(func(st *State) error {
		t := findTask(st, id)
		if t == nil {
			return fmt.Errorf("task not found")
		}
		for i := range t.Sessions {
			if !t.Sessions[i].Active {
				continue
			}
			t.Sessions[i].Active = false
			t.Sessions[i].EndedAt = now()
			if strings.TrimSpace(in.Summary) != "" {
				t.Sessions[i].Summary = in.Summary
			}
		}
		if in.Action == "start" {
			summary := in.Summary
			if summary == "" {
				summary = "Session started by operator"
			}
			t.Sessions = append(t.Sessions, Session{ID: newID("sess"), StartedAt: now(), Summary: summary, Active: true})
		}
		t.UpdatedAt = now()
		out = t.Sessions
		logLocked(st, "INFO", "tasks", fmt.Sprintf("session %s on task %s", in.Action, id))
		return nil
	})
	if err != nil {
		apiError(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) createApproval(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct{ Title, Action, Risk, Rationale, RequestedBy string }
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	if strings.TrimSpace(in.Action) == "" {
		apiError(w, 400, "action required")
		return
	}
	if in.RequestedBy == "" {
		in.RequestedBy = "operator"
	}
	if in.Title == "" {
		in.Title = "Human approval required"
	}
	approval := &Approval{
		ID: newID("apr"), TaskID: id, Title: redactSecrets(in.Title), Action: redactSecrets(in.Action),
		Risk: in.Risk, Rationale: redactSecrets(in.Rationale), RequestedBy: in.RequestedBy,
		Status: "pending", RequestedAt: now(),
	}
	err := s.store.Update(func(st *State) error {
		t := findTask(st, id)
		if t == nil {
			return fmt.Errorf("task not found")
		}
		t.Approvals = append(t.Approvals, approval)
		t.Status = "awaiting_approval"
		t.UpdatedAt = now()
		logLocked(st, "WARN", "approvals", fmt.Sprintf("approval requested on %s: %s", id, in.Action))
		return nil
	})
	if err != nil {
		apiError(w, 404, err.Error())
		return
	}
	writeJSON(w, 201, approval)
}

func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct{ Decision, DecidedBy, Note string }
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	in.Decision = strings.ToLower(strings.TrimSpace(in.Decision))
	if in.Decision != "approve" && in.Decision != "reject" {
		apiError(w, 400, "decision must be approve or reject")
		return
	}
	if in.DecidedBy == "" {
		in.DecidedBy = "operator"
	}
	var out *Approval
	err := s.store.Update(func(st *State) error {
		a := findApproval(st, id)
		if a == nil {
			return fmt.Errorf("approval not found")
		}
		if a.Status != "pending" {
			return fmt.Errorf("approval already decided")
		}
		a.Status = "approved"
		if in.Decision == "reject" {
			a.Status = "rejected"
		}
		a.DecidedBy, a.DecisionNote, a.DecidedAt = in.DecidedBy, in.Note, now()
		t := findTask(st, a.TaskID)
		if t != nil {
			if in.Decision == "approve" {
				t.Status = "approved"
			} else {
				t.Status = "blocked"
			}
			t.UpdatedAt = now()
			for i := range t.ToolCalls {
				if t.ToolCalls[i].ApprovalID == a.ID && t.ToolCalls[i].Status == "proposed" {
					if in.Decision == "approve" {
						t.ToolCalls[i].Status = "approved"
						t.ToolCalls[i].ApprovedBy = in.DecidedBy
					} else {
						t.ToolCalls[i].Status = "rejected"
					}
				}
			}
		}
		out = a
		logLocked(st, "WARN", "approvals", fmt.Sprintf("approval %s %s by %s", id, a.Status, in.DecidedBy))
		return nil
	})
	if err != nil {
		apiError(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) listTools(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	writeJSON(w, 200, s.store.data.Tools)
}

func (s *Server) refreshTools(w http.ResponseWriter, r *http.Request) {
	var out []*ToolDef
	err := s.store.Update(func(st *State) error {
		detectTools(st.Tools)
		out = st.Tools
		logLocked(st, "INFO", "tools", "refreshed PATH tool detection")
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) addTool(w http.ResponseWriter, r *http.Request) {
	var t ToolDef
	if err := readJSON(r, &t); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	t.Name, t.Binary = strings.TrimSpace(t.Name), strings.TrimSpace(t.Binary)
	if t.Name == "" || t.Binary == "" {
		apiError(w, 400, "name and binary are required")
		return
	}
	if t.TimeoutSec <= 0 {
		t.TimeoutSec = 120
	}
	if t.Risk == "" {
		t.Risk = "medium"
	}
	if t.Category == "" {
		t.Category = "custom"
	}
	t.NeedsApproval = true
	t.Pack = "custom"
	t.Path = ""
	if err := validateToolDefinition(&t); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	t.Enabled = true
	if p, err := exec.LookPath(t.Binary); err == nil {
		t.Detected, t.Path = true, p
	}
	err := s.store.Update(func(st *State) error {
		for _, existing := range st.Tools {
			if existing.Name == t.Name {
				return fmt.Errorf("tool already exists: %s", t.Name)
			}
		}
		st.Tools = append(st.Tools, &t)
		logLocked(st, "INFO", "tools", fmt.Sprintf("registered custom tool %s (%s)", t.Name, t.Binary))
		return nil
	})
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, t)
}

// queueProposal validates and records a proposal without executing it. It is
// shared by the manual proposer and by universal target playbooks.
func (s *Server) queueProposal(taskID, tool string, params map[string]string, rationale string) (ToolCall, Approval, error) {
	var call ToolCall
	var approval Approval
	if params == nil {
		params = map[string]string{}
	}

	var argv []string
	var toolCopy ToolDef
	err := s.store.Update(func(st *State) error {
		task := findTask(st, taskID)
		if task == nil {
			return fmt.Errorf("task not found")
		}
		var def *ToolDef
		for _, t := range st.Tools {
			if t.Name == tool {
				def = t
				break
			}
		}
		if def == nil {
			return fmt.Errorf("tool not registered: %s", tool)
		}
		if !def.Enabled {
			return fmt.Errorf("tool disabled: %s", tool)
		}
		toolCopy = *def
		eng := st.Engagement
		if eng.HardMode {
			min := eng.MinRationale
			if min <= 0 {
				min = 20
			}
			if len(strings.TrimSpace(rationale)) < min {
				return fmt.Errorf("hard mode requires a rationale of at least %d characters", min)
			}
		}
		a, err := buildArgs(def, params, task, eng)
		if err != nil {
			return err
		}
		if err := safetyForTool(def.Name, task.Kind, a, params, task.Scope, eng.Exclusions); err != nil {
			return err
		}
		argv = a
		return nil
	})
	if err != nil {
		return call, approval, err
	}

	// Persist only the redacted/placeholder form. Vault placeholders are
	// expanded into a throwaway argv at execution time in runTool.
	argv = redactSecretsAll(argv)
	safeParams := redactSecretsMap(params)
	safeRationale := redactSecrets(rationale)
	call = ToolCall{
		ID: newID("call"), Tool: tool, Command: strings.Join(argv, " "), Args: argv,
		Params: safeParams, Rationale: safeRationale, Risk: toolCopy.Risk,
		Status: "proposed", At: now(),
	}
	approval = Approval{
		ID: newID("apr"), TaskID: taskID,
		Title:  "Execute " + tool,
		Action: strings.Join(argv, " "),
		Risk:   toolCopy.Risk, Rationale: safeRationale,
		RequestedBy: "aegis-7", Status: "pending", RequestedAt: now(),
	}
	call.ApprovalID = approval.ID

	err = s.store.Update(func(st *State) error {
		task := findTask(st, taskID)
		if task == nil {
			return fmt.Errorf("task not found")
		}
		task.ToolCalls = append(task.ToolCalls, call)
		task.Approvals = append(task.Approvals, &approval)
		task.Status = "awaiting_approval"
		task.UpdatedAt = now()
		logLocked(st, "WARN", "tools", fmt.Sprintf("proposal awaiting approval: %s", call.Command))
		return nil
	})
	return call, approval, err
}

func (s *Server) proposeTool(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TaskID    string            `json:"taskId"`
		Tool      string            `json:"tool"`
		Params    map[string]string `json:"params"`
		Rationale string            `json:"rationale"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	call, approval, err := s.queueProposal(in.TaskID, in.Tool, in.Params, in.Rationale)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"toolCall": call, "approval": approval})
}

func (s *Server) runTool(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ApprovalID string `json:"approvalId"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	if in.ApprovalID == "" {
		apiError(w, 400, "approvalId required")
		return
	}

	// Manual mode calls the same step() the autopilot loop calls, once per
	// human approval. All buildArgs/safety/execution logic lives in step().
	_, result, _, _, state := s.step(nil, StepCandidate{
		ApprovalID: in.ApprovalID,
		Mode:       EngagementModeManual,
	})
	if state == stepStateBlocked {
		apiError(w, 400, result.Result)
		return
	}
	if state == stepStateFailed {
		apiError(w, 500, result.Result)
		return
	}
	writeJSON(w, 200, result)
}

type assetInput struct {
	Host, Port, Protocol, URL, Method, Value, Type, Label, Source string
	Links                                                         []string
}

// getToolArtifact returns the complete redacted output for one approved call.
// The lookup goes through the stored approval/call record, so callers cannot
// choose arbitrary filesystem paths.
func (s *Server) getToolArtifact(w http.ResponseWriter, r *http.Request) {
	approvalID := r.PathValue("approvalId")
	var path string
	s.store.View(func(st *State) {
		a := findApproval(st, approvalID)
		if a == nil {
			return
		}
		t := findTask(st, a.TaskID)
		if t == nil {
			return
		}
		for i := range t.ToolCalls {
			if t.ToolCalls[i].ApprovalID == approvalID {
				path = t.ToolCalls[i].OutputFile
				return
			}
		}
	})
	if path == "" {
		apiError(w, 404, "tool output artifact not found")
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		apiError(w, 404, "tool output artifact unavailable")
		return
	}
	writeJSON(w, 200, map[string]string{"approvalId": approvalID, "output": string(b)})
}

func (s *Server) syncAssets(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Source    string       `json:"source"`
		TaskID    string       `json:"taskId"`
		Domains   []string     `json:"domains"`
		IPs       []string     `json:"ips"`
		Ports     []assetInput `json:"ports"`
		Sites     []string     `json:"sites"`
		Endpoints []assetInput `json:"endpoints"`
		Assets    []assetInput `json:"assets"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if in.Source == "" {
		in.Source = "external-sync"
	}
	counts := map[string]int{}

	err := s.store.Update(func(st *State) error {
		candidates := []*Asset{}
		for _, d := range in.Domains {
			candidates = append(candidates, &Asset{Type: "domain", Value: d})
		}
		for _, ip := range in.IPs {
			candidates = append(candidates, &Asset{Type: "ip", Value: ip})
		}
		for _, p := range in.Ports {
			host := p.Host
			if host == "" {
				host = p.Value
			}
			proto := p.Protocol
			if proto == "" {
				proto = "tcp"
			}
			candidates = append(candidates, &Asset{
				Type: "port", Value: fmt.Sprintf("%s:%s/%s", host, p.Port, proto),
				Label: fmt.Sprintf("%s:%s", host, p.Port), Links: []string{host},
			})
		}
		for _, site := range in.Sites {
			candidates = append(candidates, &Asset{Type: "site", Value: site})
		}
		for _, ep := range in.Endpoints {
			u := ep.URL
			if u == "" {
				u = ep.Value
			}
			candidates = append(candidates, &Asset{
				Type: "endpoint", Value: u, Label: ep.Method, Links: []string{hostFromValue(u)},
			})
		}
		for _, a := range in.Assets {
			kind := a.Type
			if kind == "" {
				kind = "domain"
			}
			candidates = append(candidates, &Asset{Type: kind, Value: a.Value, Label: a.Label, Links: a.Links, Source: a.Source})
		}
		for _, a := range candidates {
			a.Source = in.Source
			a.TaskID = in.TaskID
			if a.Links == nil {
				a.Links = inferLinks(a)
			}
			if addAssetLocked(st, a) {
				counts[a.Type]++
			}
		}
		logLocked(st, "INFO", "assets", fmt.Sprintf("asset sync from %s: %v", in.Source, counts))
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"added": counts, "total": len(s.storeAssets())})
}

func (s *Server) storeAssets() []*Asset {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	return s.store.data.Assets
}

func inferLinks(a *Asset) []string {
	links := []string{}
	switch a.Type {
	case "port":
		parts := strings.Split(a.Value, ":")
		if len(parts) > 0 {
			links = append(links, parts[0])
		}
	case "site", "endpoint":
		if h := hostFromValue(a.Value); h != "" {
			links = append(links, h)
		}
	}
	return links
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	writeJSON(w, 200, s.store.data.Assets)
}

func (s *Server) addTraffic(w http.ResponseWriter, r *http.Request) {
	var in TrafficEntry
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	in.URL = strings.TrimSpace(in.URL)
	if in.URL == "" {
		apiError(w, 400, "url required")
		return
	}
	if in.ID == "" {
		in.ID = newID("traf")
	}
	if in.At == "" {
		in.At = now()
	}
	if in.Method == "" {
		in.Method = "GET"
	}
	if in.Host == "" {
		in.Host = hostFromValue(in.URL)
	}
	if in.Source == "" {
		in.Source = "extension"
	}
	in.URL = redactSecrets(in.URL)
	in.RequestHeaders = redactSecretsMap(in.RequestHeaders)
	in.ResponseHeaders = redactSecretsMap(in.ResponseHeaders)
	in.RequestBody = truncate(redactSecrets(in.RequestBody), 256*1024)
	in.ResponseBody = truncate(redactSecrets(in.ResponseBody), 256*1024)

	err := s.store.Update(func(st *State) error {
		st.Traffic = append(st.Traffic, &in)
		if len(st.Traffic) > 5000 {
			st.Traffic = st.Traffic[len(st.Traffic)-5000:]
		}
		// Captured evidence also enriches the asset graph.
		host := in.Host
		if host != "" {
			kind := "domain"
			if ipLineRe.MatchString(host) {
				kind = "ip"
			}
			addAssetLocked(st, &Asset{Type: kind, Value: host, Source: "traffic", TaskID: in.TaskID})
			if u, err := url.Parse(in.URL); err == nil && u.Scheme != "" {
				root := u.Scheme + "://" + u.Host
				addAssetLocked(st, &Asset{Type: "site", Value: root, Source: "traffic", TaskID: in.TaskID, Links: []string{host}})
			}
			addAssetLocked(st, &Asset{Type: "endpoint", Value: in.URL, Label: in.Method, Source: "traffic", TaskID: in.TaskID, Links: []string{host}})
		}
		logLocked(st, "INFO", "traffic", fmt.Sprintf("captured %s %s -> %d", in.Method, in.URL, in.Status))
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]string{"id": in.ID})
}

// linkTraffic attaches a captured request to a finding and records the link in notes.
func (s *Server) linkTraffic(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		FindingID string `json:"findingId"`
		Note      string `json:"note"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	if in.FindingID == "" {
		apiError(w, 400, "findingId required")
		return
	}
	err := s.store.Update(func(st *State) error {
		var entry *TrafficEntry
		for _, e := range st.Traffic {
			if e.ID == id {
				entry = e
				break
			}
		}
		if entry == nil {
			return fmt.Errorf("traffic entry not found")
		}
		f := findFinding(st, in.FindingID)
		if f == nil {
			return fmt.Errorf("finding not found")
		}
		entry.FindingID = f.ID
		if t := findTask(st, f.TaskID); t != nil {
			body := in.Note
			if body == "" {
				body = fmt.Sprintf("Linked traffic evidence: %s %s -> %d\nRequest:\n%s\nResponse:\n%s",
					entry.Method, entry.URL, entry.Status, truncate(entry.RequestBody, 1200), truncate(entry.ResponseBody, 1200))
			}
			t.Notes = append(t.Notes, Note{ID: newID("note"), Author: "operator", Kind: "observation", Body: body, At: now()})
			t.UpdatedAt = now()
		}
		logLocked(st, "INFO", "traffic", fmt.Sprintf("linked traffic %s to finding %s", id, f.ID))
		return nil
	})
	if err != nil {
		apiError(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"linked": true})
}

func (s *Server) searchTraffic(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	taskID := r.URL.Query().Get("taskId")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := []*TrafficEntry{}
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	for i := len(s.store.data.Traffic) - 1; i >= 0 && len(out) < limit; i-- {
		e := s.store.data.Traffic[i]
		if taskID != "" && e.TaskID != taskID {
			continue
		}
		if q != "" {
			hay := strings.ToLower(strings.Join([]string{e.URL, e.Host, e.Method, e.RequestBody, e.ResponseBody, fmt.Sprint(e.Status)}, " "))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, e)
	}
	writeJSON(w, 200, out)
}

func headerCI(headers map[string]string, name string) string {
	want := strings.ToLower(name)
	for k, v := range headers {
		if strings.ToLower(k) == want {
			return v
		}
	}
	return ""
}

var debugBodyRe = regexp.MustCompile(`(?i)(traceback|stack\s*trace|sql\s+syntax|java\.lang\.|/var/www|debug\s*mode)`)
var tokenBodyRe = regexp.MustCompile(`(?i)(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}|(?:api[_-]?key|token|secret)["'\s:=]+[A-Za-z0-9_\-]{16,})`)

type trafficObservation struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Severity  string `json:"severity"`
	TrafficID string `json:"trafficId"`
	URL       string `json:"url"`
	Detail    string `json:"detail"`
}

// analyzeTraffic reviews already-captured evidence. It never sends requests,
// so it is safe to use on hard programs where every outbound call needs a
// human-reviewed rationale.
func (s *Server) analyzeTraffic(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("taskId")
	observations := []trafficObservation{}
	reviewed := 0

	s.store.View(func(st *State) {
		for _, e := range st.Traffic {
			if taskID != "" && e.TaskID != taskID {
				continue
			}
			reviewed++
			origin := headerCI(e.RequestHeaders, "Origin")
			acao := headerCI(e.ResponseHeaders, "Access-Control-Allow-Origin")
			credentials := headerCI(e.ResponseHeaders, "Access-Control-Allow-Credentials")

			if origin != "" && acao == origin {
				severity := "informational"
				detail := "Origin reflected in Access-Control-Allow-Origin. On many VDPs this is explicitly out of scope for non-sensitive endpoints; report only with demonstrated sensitive data or credentialed access."
				if strings.EqualFold(credentials, "true") {
					severity = "medium"
					detail = "Origin reflected together with Access-Control-Allow-Credentials: true. This may permit credentialed cross-origin reads and warrants manual validation."
				}
				observations = append(observations, trafficObservation{
					ID: newID("obs"), Kind: "cors-origin-reflection", Severity: severity,
					TrafficID: e.ID, URL: e.URL, Detail: detail,
				})
			} else if origin == "" && acao == "*" {
				observations = append(observations, trafficObservation{
					ID: newID("obs"), Kind: "cors-wildcard", Severity: "informational",
					TrafficID: e.ID, URL: e.URL,
					Detail: "Wildcard CORS header with no Origin in the request. Usually informational unless paired with credentials.",
				})
			}

			if debugBodyRe.MatchString(e.ResponseBody) {
				observations = append(observations, trafficObservation{
					ID: newID("obs"), Kind: "error-message-disclosure", Severity: "low",
					TrafficID: e.ID, URL: e.URL,
					Detail: "Response body contains debug, stack trace, SQL or path markers. Confirm whether sensitive implementation details are exposed.",
				})
			}

			if tokenBodyRe.MatchString(e.ResponseBody) {
				observations = append(observations, trafficObservation{
					ID: newID("obs"), Kind: "possible-token-exposure", Severity: "review",
					TrafficID: e.ID, URL: e.URL,
					Detail: "Response body matches a JWT or key/token pattern (value not stored in this observation). Validate manually before treating it as a finding.",
				})
			}

			contentType := strings.ToLower(headerCI(e.ResponseHeaders, "Content-Type"))
			if e.Status == 200 && strings.Contains(contentType, "json") && len(e.ResponseBody) > 200 &&
				headerCI(e.RequestHeaders, "Authorization") == "" && headerCI(e.RequestHeaders, "X-Api-Key") == "" {
				observations = append(observations, trafficObservation{
					ID: newID("obs"), Kind: "unauthenticated-json-response", Severity: "review",
					TrafficID: e.ID, URL: e.URL,
					Detail: "Unauthenticated request returned a substantial JSON body. Review manually for sensitive fields before deciding scope.",
				})
			}
		}
	})

	writeJSON(w, 200, map[string]any{
		"trafficReviewed": reviewed,
		"observations":    observations,
		"note":            "Passive evidence review only; no requests were sent by this endpoint.",
	})
}

// compareTraffic highlights header and body differences between two captured
// responses, which is useful for with/without-header tests on hard programs.
func (s *Server) compareTraffic(w http.ResponseWriter, r *http.Request) {
	var in struct {
		A string `json:"a"`
		B string `json:"b"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	var a, b *TrafficEntry
	s.store.View(func(st *State) {
		for _, e := range st.Traffic {
			if e.ID == in.A {
				a = e
			}
			if e.ID == in.B {
				b = e
			}
		}
	})
	if a == nil || b == nil {
		apiError(w, 404, "traffic entry not found")
		return
	}

	diff, err := diffCapturedTraffic(a, b)
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"a": a.ID, "b": b.ID,
		"statusA": a.Status, "statusB": b.Status,
		"headersAdded": diff.Headers.Added, "headersRemoved": diff.Headers.Removed,
		"headersChanged": diff.Headers.Changed,
		"bodyChanged":    diff.Body.Changed,
		"bodyA":          diff.Body.PreviewA,
		"bodyB":          diff.Body.PreviewB,
		"diff":           diff,
	})
}

// validateTraffic runs deterministic rules over evidence that is already in
// state. It intentionally has no write path: verdicts are leads for a human to
// review, never auto-created or auto-validated findings.
func (s *Server) validateTraffic(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TaskID string   `json:"taskId"`
		IDs    []string `json:"ids"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	want := map[string]bool{}
	for _, id := range in.IDs {
		if id != "" {
			want[id] = true
		}
	}
	entries := []*TrafficEntry{}
	s.store.View(func(st *State) {
		for _, e := range st.Traffic {
			if e == nil {
				continue
			}
			if len(want) > 0 {
				if want[e.ID] {
					entries = append(entries, e)
				}
				continue
			}
			if in.TaskID != "" && e.TaskID != in.TaskID {
				continue
			}
			entries = append(entries, e)
		}
	})
	if len(entries) > 200 {
		entries = entries[:200]
	}
	writeJSON(w, 200, validateCapturedTraffic(entries))
}

func (s *Server) createFinding(w http.ResponseWriter, r *http.Request) {
	var f Finding
	if err := readJSON(r, &f); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	f.Title, f.Asset = redactSecrets(strings.TrimSpace(f.Title)), redactSecrets(strings.TrimSpace(f.Asset))
	f.Summary, f.Steps, f.PoC = redactSecrets(f.Summary), redactSecrets(f.Steps), redactSecrets(f.PoC)
	f.Impact, f.Remediation = redactSecrets(f.Impact), redactSecrets(f.Remediation)
	f.ScopeCompliance, f.Originality = redactSecrets(f.ScopeCompliance), redactSecrets(f.Originality)
	if f.Title == "" || f.Asset == "" {
		apiError(w, 400, "title and asset are required")
		return
	}
	f.ID = newID("find")
	if f.Status == "" {
		f.Status = "draft"
	}
	if f.ValidatedBy == "" {
		f.ValidatedBy = "pending"
	}
	if f.Severity == "" {
		f.Severity = "unrated"
	}
	if f.ScopeCompliance == "" {
		f.ScopeCompliance = "Tested only against explicitly authorized scope; no data access, state change, DoS, or block evasion."
	}
	if f.Originality == "" {
		f.Originality = "Observed independently during this authorized assessment. I cannot access the program's private duplicate database and make no claim about duplicate status."
	}
	f.Fingerprint = fingerprintOf(&f)
	f.CreatedAt, f.UpdatedAt = now(), now()

	err := s.store.Update(func(st *State) error {
		st.Findings = append(st.Findings, &f)
		if t := findTask(st, f.TaskID); t != nil {
			t.Findings = append(t.Findings, f.ID)
		}
		logLocked(st, "INFO", "findings", fmt.Sprintf("created finding %s: %s", f.ID, f.Title))
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, f)
}

func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Title, Asset, Severity, CVSS, Status, ValidatedBy                      string
		ScopeCompliance, Originality, Summary, Steps, PoC, Impact, Remediation string
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	var out *Finding
	err := s.store.Update(func(st *State) error {
		f := findFinding(st, id)
		if f == nil {
			return fmt.Errorf("finding not found")
		}
		assign := func(dst *string, src string) {
			if strings.TrimSpace(src) != "" {
				*dst = redactSecrets(src)
			}
		}
		assign(&f.Title, in.Title)
		assign(&f.Asset, in.Asset)
		assign(&f.Severity, in.Severity)
		assign(&f.CVSS, in.CVSS)
		assign(&f.Status, in.Status)
		assign(&f.ValidatedBy, in.ValidatedBy)
		assign(&f.ScopeCompliance, in.ScopeCompliance)
		assign(&f.Originality, in.Originality)
		assign(&f.Summary, in.Summary)
		assign(&f.Steps, in.Steps)
		assign(&f.PoC, in.PoC)
		assign(&f.Impact, in.Impact)
		assign(&f.Remediation, in.Remediation)
		f.Fingerprint = fingerprintOf(f)
		f.UpdatedAt = now()
		out = f
		logLocked(st, "INFO", "findings", fmt.Sprintf("updated finding %s", id))
		return nil
	})
	if err != nil {
		apiError(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) generateFindingReport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		FindingID string `json:"findingId"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	var markdown string
	var duplicate bool
	var fingerprint string
	err := s.store.Update(func(st *State) error {
		f := findFinding(st, in.FindingID)
		if f == nil {
			return fmt.Errorf("finding not found")
		}
		fingerprint = fingerprintOf(f)
		f.Fingerprint = fingerprint
		for _, fp := range st.Fingerprints {
			if fp.Hash == fingerprint && fp.FindingID != f.ID {
				duplicate = true
				break
			}
		}
		f.DuplicateLocal = duplicate
		if !duplicate {
			st.Fingerprints = append(st.Fingerprints, &Fingerprint{
				Hash: fingerprint, FindingID: f.ID, Title: f.Title, CreatedAt: now(),
			})
		}
		markdown = generateReport(st.Meta.Brand, f, duplicate)
		logLocked(st, "INFO", "reports", fmt.Sprintf("generated report for %s (local duplicate: %v)", f.ID, duplicate))
		return nil
	})
	if err != nil {
		apiError(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"markdown": markdown, "duplicateLocal": duplicate, "fingerprint": fingerprint, "findingId": in.FindingID,
	})
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	f := findFinding(s.store.data, id)
	if f == nil {
		apiError(w, 404, "finding not found")
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = io.WriteString(w, generateReport(s.store.data.Meta.Brand, f, f.DuplicateLocal))
}

func (s *Server) exportFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.store.mu.RLock()
	st := s.store.data
	f := findFinding(st, id)
	if f == nil {
		s.store.mu.RUnlock()
		apiError(w, 404, "finding not found")
		return
	}
	// Collect linked evidence (traffic + task) without leaking secrets.
	var task *Task
	for _, t := range st.Tasks {
		if t != nil && t.ID == f.TaskID {
			task = t
			break
		}
	}
	traffic := []*TrafficEntry{}
	for _, e := range st.Traffic {
		if e == nil {
			continue
		}
		if f.TaskID != "" && e.TaskID == f.TaskID {
			traffic = append(traffic, e)
		}
	}
	// Keep export bounded.
	if len(traffic) > 50 {
		traffic = traffic[len(traffic)-50:]
	}
	brand := st.Meta.Brand
	report := generateReport(brand, f, f.DuplicateLocal)
	s.store.mu.RUnlock()

	writeJSON(w, 200, map[string]any{
		"exportedAt":     now(),
		"version":        versionValue(brand),
		"finding":        f,
		"task":           task,
		"traffic":        traffic,
		"reportMarkdown": report,
	})
}

func (s *Server) exportFindingsSARIF(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	st := s.store.data
	findings := make([]Finding, 0, len(st.Findings))
	for _, finding := range st.Findings {
		if finding != nil {
			findings = append(findings, *finding)
		}
	}
	brand := st.Meta.Brand
	s.store.mu.RUnlock()

	w.Header().Set("Content-Disposition", `attachment; filename="aegis7-findings.sarif.json"`)
	writeJSON(w, http.StatusOK, buildSARIF(findings, versionValue(brand)))
}

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	writeJSON(w, 200, s.store.data.Agents)
}

func (s *Server) putAgent(w http.ResponseWriter, r *http.Request) {
	var a Agent
	if err := readJSON(r, &a); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	if a.Name == "" {
		apiError(w, 400, "name required")
		return
	}
	if a.ID == "" {
		a.ID = newID("agent")
	}
	err := s.store.Update(func(st *State) error {
		found := false
		for i, existing := range st.Agents {
			if existing.ID == a.ID {
				st.Agents[i] = &a
				found = true
				break
			}
		}
		if !found {
			st.Agents = append(st.Agents, &a)
		}
		logLocked(st, "INFO", "agents", fmt.Sprintf("saved agent %s", a.Name))
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) deleteAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.store.Update(func(st *State) error {
		out := st.Agents[:0]
		for _, a := range st.Agents {
			if a.ID != id {
				out = append(out, a)
			}
		}
		st.Agents = out
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"deleted": true})
}

func (s *Server) getLLM(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	writeJSON(w, 200, s.store.data.LLM)
}

func (s *Server) putLLM(w http.ResponseWriter, r *http.Request) {
	var in LLMConfig
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	if in.Provider == "" {
		in.Provider = "opencode"
	}
	if in.Binary == "" {
		in.Binary = "opencode"
	}
	if in.Model == "" {
		in.Model = "opencode/free"
	}
	if in.Args == nil {
		in.Args = []string{"run"}
	}
	in.UpdatedAt = now()
	err := s.store.Update(func(st *State) error {
		st.LLM = in
		logLocked(st, "INFO", "llm", fmt.Sprintf("LLM config saved: provider=%s model=%s requireApproval=%v", in.Provider, in.Model, in.RequireApproval))
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, in)
}

func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	level := strings.ToUpper(r.URL.Query().Get("level"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	out := []*LogEntry{}
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	logs := s.store.data.Logs
	for i := len(logs) - 1; i >= 0 && len(out) < limit; i-- {
		if level != "" && logs[i].Level != level {
			continue
		}
		out = append(out, logs[i])
	}
	writeJSON(w, 200, out)
}

func (s *Server) setIdentities(w http.ResponseWriter, r *http.Request) {
	var in IdentityRef
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	in.Primary = strings.TrimSpace(in.Primary)
	in.Secondary = strings.TrimSpace(in.Secondary)
	if in.Primary == "" || in.Secondary == "" {
		apiError(w, 400, "primary and secondary are required (vault key names)")
		return
	}
	if in.Primary == in.Secondary {
		apiError(w, 400, "primary and secondary must be different identities")
		return
	}
	// Validate keys exist in vault.
	if _, ok := s.vault.Get(in.Primary); !ok {
		apiError(w, 400, fmt.Sprintf("primary vault key not found: %s", in.Primary))
		return
	}
	if _, ok := s.vault.Get(in.Secondary); !ok {
		apiError(w, 400, fmt.Sprintf("secondary vault key not found: %s", in.Secondary))
		return
	}
	err := s.store.Update(func(st *State) error {
		st.Identities = &IdentityRef{Primary: in.Primary, Secondary: in.Secondary}
		logLocked(st, "INFO", "identities", fmt.Sprintf("identities set: primary=%s secondary=%s", in.Primary, in.Secondary))
		return nil
	})
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "identities": in})
}

func (s *Server) getIdentities(w http.ResponseWriter, r *http.Request) {
	s.store.View(func(st *State) {
		if st.Identities == nil {
			writeJSON(w, 200, map[string]any{"identities": nil})
			return
		}
		writeJSON(w, 200, map[string]any{"identities": st.Identities})
	})
}

func (s *Server) bolaCheck(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Method    string            `json:"method"`
		URL       string            `json:"url"`
		Body      string            `json:"body"`
		Headers   map[string]string `json:"headers"`
		Primary   string            `json:"primary"`
		Secondary string            `json:"secondary"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = "GET"
	}
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		apiError(w, 400, "url required")
		return
	}
	primary, secondary := strings.TrimSpace(in.Primary), strings.TrimSpace(in.Secondary)
	if primary == "" || secondary == "" {
		s.store.View(func(st *State) {
			if st.Identities != nil {
				if primary == "" {
					primary = st.Identities.Primary
				}
				if secondary == "" {
					secondary = st.Identities.Secondary
				}
			}
		})
	}
	if primary == "" || secondary == "" {
		apiError(w, 400, "primary/secondary required (set via POST /api/identities or pass in request)")
		return
	}
	// Scope guard
	host := hostFromValue(rawURL)
	inScope := true
	s.store.View(func(st *State) {
		if host != "" && len(st.Engagement.Scope) > 0 && !hostInScope(host, st.Engagement.Scope, st.Engagement.Exclusions) {
			inScope = false
		}
	})
	if !inScope {
		apiError(w, 400, "target out of scope")
		return
	}
	// Budget gate: cost 2 requests, decrement engagement remaining.
	const bolaCost = 2
	if err := s.store.Update(func(st *State) error {
		remaining := st.Engagement.MaxRequests - st.Engagement.RequestsUsed
		if st.Engagement.MaxRequests > 0 && remaining < bolaCost {
			return fmt.Errorf("budget exceeded: need %d requests, %d remaining", bolaCost, remaining)
		}
		st.Engagement.RequestsUsed += bolaCost
		return nil
	}); err != nil {
		apiError(w, 400, err.Error())
		return
	}

	res, err := s.checkBOLA(r.Context(), method, rawURL, in.Body, in.Headers, primary, secondary)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	// Write step record with tool "bola-check".
	s.appendStepRecord(StepRecord{
		At: now(), Candidate: "bola-check", Tool: "bola-check",
		Status: "done", Verdict: res.Status, Evidence: res.Evidence,
		Reason: res.Reason, Requests: bolaCost,
	})
	writeJSON(w, 200, res)
}

func (s *Server) bolaHarvestIDs(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimSpace(r.URL.Query().Get("taskId"))
	var entries []*TrafficEntry
	s.store.View(func(st *State) {
		for _, e := range st.Traffic {
			if e == nil {
				continue
			}
			if taskID != "" && e.TaskID != taskID {
				continue
			}
			entries = append(entries, e)
		}
	})
	ids := harvestObjectIDsFromTraffic(entries)
	writeJSON(w, 200, map[string]any{"ids": ids, "count": len(ids)})
}
