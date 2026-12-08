package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func huntTestState(t *testing.T, host string, exclusions []string) (*State, *Task) {
	t.Helper()
	tools := defaultTools()
	for _, tool := range tools {
		tool.Enabled = true
		tool.Detected = true
		tool.Path = "/usr/bin/" + tool.Binary
	}
	task := &Task{
		ID: "task-hunt", Title: "Hunt task", Target: "https://" + host + "/api/v1",
		Kind: "url", Status: "planned", Phase: "enumerate",
		Scope: []string{host}, ToolCalls: []ToolCall{}, Notes: []Note{},
		Approvals: []*Approval{}, Findings: []string{},
	}
	st := &State{
		Engagement: Engagement{Username: "z7", MaxRPS: 5, HardMode: true, MinRationale: 20,
			Exclusions: exclusions},
		Tools: tools, Tasks: []*Task{task}, Traffic: []*TrafficEntry{}, Assets: []*Asset{},
		Findings: []*Finding{}, Fingerprints: []*Fingerprint{},
	}
	return st, task
}

func TestDefaultHuntPlaybooks(t *testing.T) {
	book := defaultPlaybooks()
	if book.Version < 1 || len(book.Patterns) < 7 {
		t.Fatalf("unexpected playbook file: %+v", book)
	}
	want := map[string]bool{
		"vaadin-ui": false, "graphql-api": false, "rest-json-api": false,
		"sso-oidc": false, "ai-llm-endpoint": false, "spa-bundles": false,
		"source-ci": false, "dns-posture": false,
	}
	toolNames := map[string]bool{}
	for _, tool := range defaultTools() {
		toolNames[tool.Name] = true
	}
	for _, pattern := range book.Patterns {
		if _, ok := want[pattern.ID]; ok {
			want[pattern.ID] = true
		}
		if pattern.ID == "" || pattern.Name == "" || len(pattern.Signals) == 0 || len(pattern.Checks) == 0 {
			t.Fatalf("incomplete pattern: %+v", pattern)
		}
		for _, signal := range pattern.Signals {
			if _, err := regexp.Compile(signal); err != nil {
				t.Fatalf("pattern %s has invalid signal %q: %v", pattern.ID, signal, err)
			}
		}
		for _, check := range pattern.Checks {
			if !toolNames[check.Tool] {
				t.Fatalf("pattern %s references unregistered tool %s", pattern.ID, check.Tool)
			}
			if len(strings.TrimSpace(check.Rationale)) < 20 {
				t.Fatalf("pattern %s check %s has a too-short rationale", pattern.ID, check.ID)
			}
		}
	}
	for id, found := range want {
		if !found {
			t.Fatalf("required pattern %s is missing", id)
		}
	}
}

func TestHuntAdviceIsScopeBoundAndDedupes(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", []string{"uat.example.test"})
	task.Notes = append(task.Notes, Note{
		ID: "note-csp", Author: "tool:csprecon", Kind: "observation",
		Body: "cdn.third-party.test api.trusted.test", At: now(),
	})
	st.Traffic = append(st.Traffic, &TrafficEntry{
		ID: "traf-1", URL: "https://lab.example.test/api/v1", Method: "GET", Status: 200,
		Host: "lab.example.test", TaskID: task.ID,
		ResponseHeaders: map[string]string{"Content-Type": "application/json"},
		ResponseBody:    `{"id":1}`, At: now(),
	})

	first, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Candidates) == 0 || first.Recommendation == nil {
		t.Fatalf("expected an evidence-backed recommendation: %+v", first)
	}
	if len(first.Recommendation.Rationale) < 20 {
		t.Fatalf("rationale too short: %q", first.Recommendation.Rationale)
	}
	for _, candidate := range first.Candidates {
		for _, v := range candidate.Params {
			if strings.Contains(v, "third-party.test") || strings.Contains(v, "trusted.test") {
				t.Fatalf("CSP trust domain leaked into a candidate: %+v", candidate.Params)
			}
			if strings.Contains(v, "uat.example.test") || strings.Contains(v, "169.254.169.254") {
				t.Fatalf("unsafe candidate parameter: %+v", candidate.Params)
			}
		}
	}

	chosen := first.Recommendation
	// Only an executed call consumes a candidate; a queued proposal stays visible.
	task.ToolCalls = append(task.ToolCalls, ToolCall{
		ID: "call-1", Tool: chosen.Tool, Params: chosen.Params, Status: "done", At: now(),
	})
	second, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if second.SkippedDuplicate < 1 {
		t.Fatalf("expected duplicate suppression: %+v", second)
	}
	for _, candidate := range second.Candidates {
		if candidate.ID == chosen.ID {
			t.Fatalf("already proposed step was recommended again: %+v", candidate)
		}
	}
}

func TestHuntAdviceSkipsExcludedTraffic(t *testing.T) {
	st, task := huntTestState(t, "prod.example.test", []string{"uat.example.test"})
	st.Traffic = append(st.Traffic, &TrafficEntry{
		ID: "traf-uat", URL: "https://uat.example.test/graphql", Method: "GET", Status: 200,
		Host: "uat.example.test", ResponseBody: `{"data":{"__schema":{}}}`, At: now(),
	})
	resp, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range resp.Candidates {
		for _, v := range candidate.Params {
			if strings.Contains(v, "uat.example.test") {
				t.Fatalf("excluded host suggested: %+v", candidate)
			}
		}
	}
}

func TestHuntTriageKeepsOriginalityUnknownAndRejectsOutOfScope(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", []string{"uat.example.test"})
	in := HuntTriageInput{
		TaskID:      task.ID,
		Observation: "Origin https://attacker.test was reflected with Access-Control-Allow-Origin and credentials true on an in-scope endpoint.",
		Evidence:    []string{"Access-Control-Allow-Origin: https://attacker.test"},
		URL:         "https://lab.example.test/api/v1",
	}
	res, err := triageObservation(st, in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "candidate" || !res.ScopeOK || res.ReadyToReport {
		t.Fatalf("unexpected triage result: %+v", res)
	}
	if res.Category != "CORS configuration" || res.Originality != "unknown" || len(res.NeedsProof) == 0 {
		t.Fatalf("triage did not stay impact-focused and honest: %+v", res)
	}
	if !strings.Contains(res.OriginalityNote, "make no claim about duplicate status") ||
		strings.Contains(strings.ToLower(res.OriginalityNote), "non-duplicate") {
		t.Fatalf("originality note must stay honest: %q", res.OriginalityNote)
	}
	if res.DraftCreated || res.Draft != nil {
		t.Fatal("draft must not be created unless explicitly requested")
	}

	in.URL = "https://uat.example.test/"
	res, err = triageObservation(st, in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "rejected" || res.ScopeOK || res.DraftCreated {
		t.Fatalf("excluded asset should be rejected: %+v", res)
	}

	in.URL = "https://lab.example.test/api/v1"
	in.CreateDraft = true
	res, err = triageObservation(st, in)
	if err != nil {
		t.Fatal(err)
	}
	if !res.DraftCreated || res.Draft == nil {
		t.Fatal("explicit draft request should create a draft")
	}
	if res.Draft.Status != "draft" || res.Draft.ValidatedBy != "pending" ||
		res.Draft.Originality != "unknown" || !strings.Contains(res.Draft.ScopeCompliance, "explicitly authorized scope") {
		t.Fatalf("unsafe draft state: %+v", res.Draft)
	}
	if !strings.Contains(res.OriginalityNote, "make no claim about duplicate status") ||
		strings.Contains(strings.ToLower(res.Draft.Originality), "non-duplicate") {
		t.Fatal("draft must not claim non-duplicate status")
	}
}

func TestHuntAdvicePrioritizesHighValueHints(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	st.Traffic = append(st.Traffic,
		&TrafficEntry{
			ID: "traf-auth", URL: "https://lab.example.test/api/v1/auth/status", Method: "GET", Status: 401,
			Host: "lab.example.test", TaskID: task.ID,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"error":"unauthorized"}`, At: now(),
		},
		&TrafficEntry{
			ID: "traf-ref", URL: "https://lab.example.test/api/app/countries", Method: "GET", Status: 200,
			Host: "lab.example.test", TaskID: task.ID,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"countries":[]}`, At: now(),
		},
		&TrafficEntry{
			ID: "traf-risk", URL: "https://lab.example.test/api/v1/auth/logout", Method: "GET", Status: 200,
			Host: "lab.example.test", TaskID: task.ID,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"ok":true}`, At: now(),
		},
	)

	resp, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Recommendation == nil || !strings.Contains(resp.Recommendation.Surface, "/auth/") {
		t.Fatalf("auth surface should outrank public reference data: %+v", resp.Recommendation)
	}
	foundAuthHint, foundRiskHint := false, false
	for _, c := range resp.Candidates {
		for _, h := range c.Hints {
			switch h {
			case "auth/session":
				foundAuthHint = true
			case "state-change/bulk-risk":
				foundRiskHint = true
			}
		}
		if strings.Contains(c.Surface, "/countries") {
			t.Fatalf("reference data should be demoted out of the shortlist: %+v", c)
		}
		if strings.Contains(c.Surface, "/logout") && c.Score >= resp.Recommendation.Score {
			t.Fatalf("state-change endpoint outranked the read-only auth surface: %+v", c)
		}
	}
	if !foundAuthHint || !foundRiskHint {
		t.Fatalf("expected hint labels: auth=%v risk=%v candidates=%+v",
			foundAuthHint, foundRiskHint, resp.Candidates)
	}
	_, refLabels := huntSurfaceHints(&huntSurface{
		Value: "https://lab.example.test/api/app/countries",
		URL:   "https://lab.example.test/api/app/countries",
		Text:  "public reference data",
	})
	hasRef := false
	for _, h := range refLabels {
		if h == "reference-data" {
			hasRef = true
		}
	}
	if !hasRef {
		t.Fatalf("reference-data hint missing: %v", refLabels)
	}
}

func TestQueueHuntAdviceRequiresHumanApproval(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	st.Traffic = append(st.Traffic, &TrafficEntry{
		ID: "traf-1", URL: "https://lab.example.test/api/v1", Method: "GET", Status: 200,
		Host: "lab.example.test", TaskID: task.ID,
		ResponseHeaders: map[string]string{"Content-Type": "application/json"},
		ResponseBody:    `{"id":1}`, At: now(),
	})
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(path, Brand{Name: "AEGIS-7"}, st.Tools)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(st *State) error {
		st.Engagement = Engagement{Username: "z7", MaxRPS: 5, HardMode: true, MinRationale: 20}
		st.Tasks = []*Task{task}
		st.Traffic = []*TrafficEntry{
			{ID: "traf-1", URL: "https://lab.example.test/api/v1", Method: "GET", Status: 200,
				Host: "lab.example.test", TaskID: task.ID,
				ResponseHeaders: map[string]string{"Content-Type": "application/json"},
				ResponseBody:    `{"id":1}`, At: now()},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	srv := newServer(store, http.NotFoundHandler(), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/hunt/advice/queue",
		strings.NewReader(`{"taskId":"task-hunt"}`))
	authorizeTestRequest(t, srv, req)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("queue status %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Approval  Approval   `json:"approval"`
		ToolCall  ToolCall   `json:"toolCall"`
		Candidate HuntAdvice `json:"candidate"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Approval.Status != "pending" || out.ToolCall.Status != "proposed" {
		t.Fatalf("hunt step must wait for approval: %+v", out)
	}
	if len(out.Candidate.Rationale) < 20 {
		t.Fatalf("hard-mode rationale too short: %q", out.Candidate.Rationale)
	}
}

func TestHuntAdviceEmitsGraphQLIntrospectionWithJSONBody(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	st.Traffic = append(st.Traffic, &TrafficEntry{
		ID: "traf-graphql", URL: "https://lab.example.test/graphql", Method: "GET", Status: 200,
		Host: "lab.example.test", TaskID: task.ID,
		ResponseHeaders: map[string]string{"Content-Type": "application/json"},
		ResponseBody:    `{"data":{"__schema":{}}}`, At: now(),
	})

	resp, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, candidate := range resp.Candidates {
		if candidate.CheckID != "graphql-introspection" {
			continue
		}
		found = true
		if !strings.Contains(candidate.Params["body"], "__schema") {
			t.Fatalf("introspection candidate lost its JSON body: %+v", candidate.Params)
		}
	}
	if !found {
		t.Fatalf("graphql-introspection candidate was not emitted: %+v", resp.Candidates)
	}
}

func TestHuntAdvicePreservesQueryStrings(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	for _, id := range []string{"1", "2"} {
		st.Traffic = append(st.Traffic, &TrafficEntry{
			ID: "traf-query-" + id, URL: "https://lab.example.test/api/v1?id=" + id,
			Method: "GET", Status: 200, Host: "lab.example.test", TaskID: task.ID,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"id":` + id + `}`, At: now(),
		})
	}

	resp, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, candidate := range resp.Candidates {
		switch candidate.Params["url"] {
		case "https://lab.example.test/api/v1?id=1":
			ids["1"] = candidate.ID
		case "https://lab.example.test/api/v1?id=2":
			ids["2"] = candidate.ID
		}
	}
	if ids["1"] == "" || ids["2"] == "" {
		t.Fatalf("query-bearing candidates were not emitted: %+v", resp.Candidates)
	}
	if ids["1"] == ids["2"] {
		t.Fatalf("query variants must have distinct signatures: %+v", ids)
	}
}

func TestHuntAdviceResuggestsRejectedAndExpiredCalls(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	st.Traffic = append(st.Traffic, &TrafficEntry{
		ID: "traf-1", URL: "https://lab.example.test/api/v1", Method: "GET", Status: 200,
		Host: "lab.example.test", TaskID: task.ID,
		ResponseHeaders: map[string]string{"Content-Type": "application/json"},
		ResponseBody:    `{"id":1}`, At: now(),
	})
	first, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if first.Recommendation == nil {
		t.Fatal("expected a recommendation")
	}
	chosen := first.Recommendation

	contains := func(resp HuntAdviceResponse) bool {
		for _, candidate := range resp.Candidates {
			if candidate.ID == chosen.ID {
				return true
			}
		}
		return false
	}

	task.ToolCalls = append(task.ToolCalls, ToolCall{
		ID: "call-rejected", Tool: chosen.Tool, Params: chosen.Params,
		Status: "rejected", At: now(),
	})
	afterReject, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(afterReject) {
		t.Fatalf("rejected call still poisoned dedupe: %+v", afterReject)
	}

	task.ToolCalls[0].Status = "done"
	task.ToolCalls[0].At = time.Now().UTC().Add(-25 * time.Hour).Format(time.RFC3339)
	afterExpiry, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(afterExpiry) {
		t.Fatalf("call outside dedupe TTL was not re-suggested: %+v", afterExpiry)
	}
}

func TestQueueHuntAdviceDoesNotConsumeUnrunCandidates(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	for _, tool := range st.Tools {
		tool.Path = "/bin/true"
		tool.Detected = true
	}
	traffic := []*TrafficEntry{
		{ID: "traf-graphql", URL: "https://lab.example.test/graphql", Method: "GET", Status: 200,
			Host: "lab.example.test", TaskID: task.ID,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"data":{"__schema":{}}}`, At: now()},
	}
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(path, Brand{Name: "AEGIS-7"}, st.Tools)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(st *State) error {
		st.Engagement = Engagement{Username: "z7", MaxRPS: 5, HardMode: true, MinRationale: 20}
		st.Tasks = []*Task{task}
		st.Traffic = traffic
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := newServer(store, http.NotFoundHandler(), nil)

	do := func(method, path, body string, code int) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if method != http.MethodGet && method != http.MethodHead {
			authorizeTestRequest(t, srv, req)
		}
		srv.ServeHTTP(rec, req)
		if rec.Code != code {
			t.Fatalf("%s %s status %d (want %d): %s", method, path, rec.Code, code, rec.Body.String())
		}
		return rec
	}

	rec := do(http.MethodGet, "/api/hunt/advice?taskId=task-hunt&limit=5", "", 200)
	var advice HuntAdviceResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &advice); err != nil {
		t.Fatal(err)
	}
	if len(advice.Candidates) < 3 {
		t.Fatalf("need three candidates, got %d", len(advice.Candidates))
	}
	ids := []string{advice.Candidates[0].ID, advice.Candidates[1].ID, advice.Candidates[2].ID}

	approvalIDs := []string{}
	for _, id := range ids {
		body, _ := json.Marshal(map[string]string{"taskId": task.ID, "candidateId": id})
		qrec := do(http.MethodPost, "/api/hunt/advice/queue", string(body), 201)
		var queued struct {
			Approval Approval `json:"approval"`
		}
		if err := json.Unmarshal(qrec.Body.Bytes(), &queued); err != nil {
			t.Fatal(err)
		}
		approvalIDs = append(approvalIDs, queued.Approval.ID)
	}

	do(http.MethodPost, "/api/approvals/"+approvalIDs[0]+"/decide",
		`{"decision":"approve","decidedBy":"operator"}`, 200)
	runBody, _ := json.Marshal(map[string]string{"approvalId": approvalIDs[0]})
	do(http.MethodPost, "/api/tools/run", string(runBody), 200)

	after := do(http.MethodGet, "/api/hunt/advice?taskId=task-hunt&limit=5", "", 200)
	var refreshed HuntAdviceResponse
	if err := json.Unmarshal(after.Body.Bytes(), &refreshed); err != nil {
		t.Fatal(err)
	}
	present := map[string]bool{}
	for _, candidate := range refreshed.Candidates {
		present[candidate.ID] = true
	}
	for _, id := range ids[1:] {
		if !present[id] {
			t.Fatalf("queued-but-unrun candidate %s disappeared from advice: %+v", id, refreshed.Candidates)
		}
	}
	if present[ids[0]] {
		t.Fatalf("executed candidate %s should be consumed", ids[0])
	}
}

func TestHuntAdviceSupportsHostOnlySurfaces(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	task.Kind = "domain"
	task.Target = "https://lab.example.test"
	task.Scope = []string{"lab.example.test"}
	task.Notes = append(task.Notes, Note{
		ID: "note-graphql", Author: "operator", Kind: "research",
		Body: "lab.example.test exposes /graphql for GraphQL queries", At: now(),
	})

	resp, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Candidates) == 0 {
		t.Fatalf("domain task produced no candidate: %+v", resp)
	}
	found := false
	for _, candidate := range resp.Candidates {
		if candidate.Params["url"] == "https://lab.example.test/" {
			found = true
		}
	}
	if !found {
		t.Fatalf("host-only surface had no scheme-aware fallback: %+v", resp.Candidates)
	}
}

func TestHuntAdviceCapsCandidatesPerSurface(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	task.Target = "https://lab.example.test/api/v1/graphql"

	resp, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Candidates) > 2 {
		t.Fatalf("one surface produced %d candidates: %+v", len(resp.Candidates), resp.Candidates)
	}
	if resp.SkippedSurfaceCap < 1 {
		t.Fatalf("surface cap was not counted: %+v", resp)
	}
}

func TestHuntAdviceExplainsMissingUsername(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	st.Engagement.Username = ""
	st.Traffic = append(st.Traffic, &TrafficEntry{
		ID: "traf-1", URL: "https://lab.example.test/api/v1", Method: "GET", Status: 200,
		Host: "lab.example.test", TaskID: task.ID,
		ResponseHeaders: map[string]string{"Content-Type": "application/json"},
		ResponseBody:    `{"id":1}`, At: now(),
	})

	resp, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if resp.SkippedNoUsername < 1 {
		t.Fatalf("missing username was counted as the wrong reason: %+v", resp)
	}
	if !strings.Contains(strings.ToLower(resp.Note), "username") {
		t.Fatalf("zero-candidate note must explain the username gap: %q", resp.Note)
	}
}

func TestHuntHostHeaderRequiresExplicitAllowFlag(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(path, Brand{Name: "AEGIS-7"}, st.Tools)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(st *State) error {
		st.Engagement = Engagement{Username: "z7", MaxRPS: 5, HardMode: true, MinRationale: 20}
		st.Tasks = []*Task{task}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := newServer(store, http.NotFoundHandler(), nil)

	propose := func(allowHost bool) *httptest.ResponseRecorder {
		t.Helper()
		params := map[string]string{
			"url":    "https://lab.example.test/api/v1",
			"header": "Host: lab.example.test",
		}
		if allowHost {
			params["allowHostHeader"] = "true"
		}
		body, _ := json.Marshal(map[string]any{
			"taskId": task.ID, "tool": "http-get-identified-custom",
			"params": params, "rationale": "Read-only host-header comparison on an explicitly in-scope endpoint.",
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/tools/propose", strings.NewReader(string(body)))
		authorizeTestRequest(t, srv, req)
		srv.ServeHTTP(rec, req)
		return rec
	}

	rejected := propose(false)
	if rejected.Code != 400 || !strings.Contains(strings.ToLower(rejected.Body.String()), "not allowed") {
		t.Fatalf("Host header should be rejected by default: %d %s", rejected.Code, rejected.Body.String())
	}

	allowed := propose(true)
	if allowed.Code != 201 {
		t.Fatalf("explicit allowHostHeader should permit the proposal: %d %s", allowed.Code, allowed.Body.String())
	}
	var out struct {
		Approval Approval `json:"approval"`
	}
	if err := json.Unmarshal(allowed.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Approval.Action, "Host: lab.example.test") {
		t.Fatalf("approval card must show the Host header: %q", out.Approval.Action)
	}
}

func TestHuntAdviceCarriesTrafficValidationEvidence(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	target := "https://lab.example.test/api/v1"
	st.Traffic = append(st.Traffic, &TrafficEntry{
		ID:              "traf-cors",
		URL:             target,
		Method:          http.MethodGet,
		Status:          200,
		Host:            "lab.example.test",
		TaskID:          task.ID,
		RequestHeaders:  map[string]string{"Origin": "https://evil.example"},
		ResponseHeaders: map[string]string{"Content-Type": "application/json", "Access-Control-Allow-Origin": "https://evil.example", "Access-Control-Allow-Credentials": "true"},
		ResponseBody:    `{"id":1}`,
		At:              now(),
	})
	resp, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, candidate := range resp.Candidates {
		if candidate.Surface != target {
			continue
		}
		for _, rule := range candidate.ValidationRules {
			if strings.Contains(rule, "cors-credentialed-origin-reflection") {
				found = true
			}
		}
		hasHint := false
		for _, hint := range candidate.Hints {
			if strings.HasPrefix(hint, "validated-evidence:") {
				hasHint = true
			}
		}
		if found && !hasHint {
			t.Fatalf("validation rule was attached without a ranking hint: %+v", candidate)
		}
	}
	if !found {
		t.Fatalf("validator evidence did not reach hunt advice: %+v", resp.Candidates)
	}
}
