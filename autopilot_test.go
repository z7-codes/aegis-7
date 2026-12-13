package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newAutopilotTestServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "state.json"), Brand{Name: "Aegis"}, defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(func(st *State) error { st.Engagement.Username = "test"; return nil })
	return newServer(store, http.NotFoundHandler(), nil)
}

func waitAutopilotDone(t *testing.T, srv *Server) *AutopilotRun {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		rt := srv.autopilotRuntime()
		if rt != nil {
			select {
			case <-rt.done:
				return srv.autopilotStatusSnapshot()
			default:
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("autopilot did not finish")
	return nil
}

func TestAutopilotStopsOnBudget(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>ok %s</body></html>", r.URL.RawQuery)
	}))
	defer ts.Close()

	srv := newAutopilotTestServer(t)
	_, err := srv.startAutopilot(AutopilotConfig{Target: ts.URL, Scope: []string{strings.TrimPrefix(ts.URL, "http://")}, Budget: 3, MaxMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	run := waitAutopilotDone(t, srv)
	if run.StopReason != "budget" && run.StopReason != "no-candidates" && run.StopReason != "consecutive-inconclusive" {
		t.Fatalf("unexpected stop reason: %+v", run)
	}
	if run.RequestsUsed > 3 {
		t.Fatalf("budget exceeded: %+v", run)
	}
	if hits.Load() > 3 {
		t.Fatalf("too many hits: %d", hits.Load())
	}
}

func TestAutopilotBudgetMatchesWire(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>search results for %s</body></html>", r.URL.RawQuery)
	}))
	defer ts.Close()

	srv := newAutopilotTestServer(t)
	_ = srv.store.Update(func(st *State) error {
		st.Engagement.Constraints = Constraints{NoCrawl: true, NoNuclei: true, NoDirBrute: true}
		return nil
	})
	_, err := srv.startAutopilot(AutopilotConfig{
		Target: ts.URL + "/search?q=test", Scope: []string{strings.TrimPrefix(ts.URL, "http://")},
		Budget: 20, MaxMinutes: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	run := waitAutopilotDone(t, srv)
	wire := int(hits.Load())
	if wire < 2 {
		t.Fatalf("expected replay requests to reach the target, got %d", wire)
	}
	diff := run.RequestsUsed - wire
	if diff < 0 {
		diff = -diff
	}
	tolerance := int(math.Ceil(float64(wire) * 0.10))
	if tolerance < 1 {
		tolerance = 1
	}
	if diff > tolerance {
		t.Fatalf("budget accuracy outside 10%%: reported=%d wire=%d diff=%d tolerance=%d", run.RequestsUsed, wire, diff, tolerance)
	}
	if run.RequestsUsed > 20 {
		t.Fatalf("reported requests exceeded budget: %+v", run)
	}
	if wire > 20 {
		t.Fatalf("wire requests exceeded budget: %d", wire)
	}
}

func TestAutopilotNoCrawlNoNucleiSteps(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>ok %s</body></html>", r.URL.RawQuery)
	}))
	defer ts.Close()
	srv := newAutopilotTestServer(t)
	_ = srv.store.Update(func(st *State) error {
		st.Engagement.Constraints = Constraints{NoCrawl: true, NoNuclei: true, NoDirBrute: true}
		return nil
	})
	_, err := srv.startAutopilot(AutopilotConfig{Target: ts.URL + "/search?q=test", Scope: []string{strings.TrimPrefix(ts.URL, "http://")}, Budget: 20, MaxMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = waitAutopilotDone(t, srv)

	path := filepath.Join(filepath.Dir(srv.store.path), "autopilot", "steps.jsonl")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing step log: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec StepRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"nuclei", "katana", "ffuf"} {
			if strings.Contains(strings.ToLower(rec.Tool), banned) {
				t.Fatalf("constraint emitted %s step: %+v", banned, rec)
			}
		}
	}
}

func TestOracleHTTPClientRateGatesOneRPS(t *testing.T) {
	var mu sync.Mutex
	var at []time.Time
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		fmt.Fprintln(w, "ok")
	}))
	defer ts.Close()

	srv := newAutopilotTestServer(t)
	client := srv.oracleHTTPClient(1, nil, nil)
	for i := 0; i < 3; i++ {
		resp, err := client.Get(ts.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(at) < 3 {
		t.Fatalf("expected 3 requests, got %d", len(at))
	}
	for i := 1; i < len(at); i++ {
		if gap := at[i].Sub(at[i-1]); gap < 900*time.Millisecond {
			t.Fatalf("request %d spacing %s < 900ms at 1 rps", i, gap)
		}
	}
}

func TestAutopilotStopMidRun(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		fmt.Fprintln(w, "ok")
	}))
	defer ts.Close()
	srv := newAutopilotTestServer(t)
	_, err := srv.startAutopilot(AutopilotConfig{Target: ts.URL, Scope: []string{strings.TrimPrefix(ts.URL, "http://")}, Budget: 10, MaxMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("no request started")
	}
	// Stop should be honoured between steps; current request is in-flight.
	req := httptest.NewRequest(http.MethodPost, "/api/autopilot/stop", nil)
	authorizeTestRequest(t, srv, req)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("stop code=%d body=%s", rec.Code, rec.Body.String())
	}
	close(release)
	run := waitAutopilotDone(t, srv)
	if run.Status != "stopped" && run.Status != "done" {
		t.Fatalf("bad status: %+v", run)
	}
}

func TestAutopilotExcludedHostGetsZeroRequests(t *testing.T) {
	var excludedHits atomic.Int32
	excluded := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		excludedHits.Add(1)
		fmt.Fprintln(w, "excluded")
	}))
	defer excluded.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><a href="%s/secret">x</a></html>`, excluded.URL)
	}))
	defer target.Close()

	srv := newAutopilotTestServer(t)
	// Set exclusions on engagement.
	_ = srv.store.Update(func(st *State) error {
		st.Engagement.Exclusions = []string{strings.TrimPrefix(excluded.URL, "http://")}
		return nil
	})
	_, err := srv.startAutopilot(AutopilotConfig{Target: target.URL, Scope: []string{strings.TrimPrefix(target.URL, "http://")}, Budget: 4, MaxMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = waitAutopilotDone(t, srv)
	if excludedHits.Load() != 0 {
		t.Fatalf("excluded host received %d requests", excludedHits.Load())
	}
}

func TestAutopilotUnreachableAnd500NoPanic(t *testing.T) {
	srv := newAutopilotTestServer(t)
	_, err := srv.startAutopilot(AutopilotConfig{Target: "http://127.0.0.1:1", Scope: []string{"127.0.0.1"}, Budget: 3, MaxMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	run := waitAutopilotDone(t, srv)
	if run == nil {
		t.Fatal("nil run")
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		fmt.Fprintln(w, "nope")
	}))
	defer ts.Close()
	srv2 := newAutopilotTestServer(t)
	_, err = srv2.startAutopilot(AutopilotConfig{Target: ts.URL, Scope: []string{strings.TrimPrefix(ts.URL, "http://")}, Budget: 3, MaxMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	run2 := waitAutopilotDone(t, srv2)
	if run2 == nil {
		t.Fatal("nil run2")
	}
}

func TestAutopilotRecordsStepLog(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "ok")
	}))
	defer ts.Close()
	srv := newAutopilotTestServer(t)
	_, err := srv.startAutopilot(AutopilotConfig{Target: ts.URL, Scope: []string{strings.TrimPrefix(ts.URL, "http://")}, Budget: 2, MaxMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = waitAutopilotDone(t, srv)
	path := filepath.Join(filepath.Dir(srv.store.path), "autopilot", "steps.jsonl")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing step log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 0 {
		t.Fatal("no step records")
	}
	var rec StepRecord
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Tool == "" || rec.Status == "" || rec.At == "" {
		t.Fatalf("bad step record: %+v", rec)
	}
}

func TestAutopilotSurvivesConsecutiveInconclusive(t *testing.T) {
	srv := newAutopilotTestServer(t)
	stop := defaultStopPolicy()
	stop.MaxConsecInconclusive = 1000
	_, err := srv.startAutopilot(AutopilotConfig{
		Target:     "http://127.0.0.1:1",
		Scope:      []string{"127.0.0.1"},
		Budget:     40,
		MaxMinutes: 1,
		Stop:       stop,
	})
	if err != nil {
		t.Fatal(err)
	}
	run := waitAutopilotDone(t, srv)
	if run.StopReason != "budget" {
		t.Fatalf("expected budget stop, got %q (%+v)", run.StopReason, run)
	}
	if run.Steps < 12 {
		t.Fatalf("expected at least 12 steps, got %d", run.Steps)
	}
}

func TestAutopilotDemotesRejectedSignature(t *testing.T) {
	srv := newAutopilotTestServer(t)
	target := "http://127.0.0.1:1"
	taskID := "task_demote"
	_ = srv.store.Update(func(st *State) error {
		st.Tasks = append(st.Tasks, &Task{ID: taskID, Title: "Autopilot — demote", Target: target, Kind: "url", Scope: []string{"127.0.0.1"}, Status: "running"})
		return nil
	})
	rt := &autopilotRuntime{
		cfg:            AutopilotConfig{Target: target, Scope: []string{"127.0.0.1"}, Budget: 100, MaxMinutes: 5},
		run:            AutopilotRun{ID: "auto_demote", TaskID: taskID, Status: "running"},
		demotedSigs:    map[string]bool{},
		demotedSources: map[string]bool{},
	}
	sig := huntSignature(taskID, "http-get-identified", map[string]string{"url": target, "oracle": "oracle-exposure", "payload": ""})
	rt.demotedSigs[sig] = true
	cands, err := srv.autopilotCandidates(rt, map[string]int{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cands {
		if c.Signature == sig {
			t.Fatalf("demoted signature still present: %+v", c)
		}
	}
	if len(cands) == 0 {
		t.Fatal("expected other candidates to remain")
	}
	if rt.run.Status != "running" {
		t.Fatalf("expected run to stay running, got %q", rt.run.Status)
	}
}

func TestAutopilotHardStopsFlagRestoresOldBehaviour(t *testing.T) {
	srv := newAutopilotTestServer(t)
	_, err := srv.startAutopilot(AutopilotConfig{
		Target:     "http://127.0.0.1:1",
		Scope:      []string{"127.0.0.1"},
		Budget:     40,
		MaxMinutes: 1,
		Stop:       StopPolicy{MaxConsecInconclusive: 3, MaxConsecRejectedSig: 2, DemoteAfterRejects: 2},
		HardStops:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	run := waitAutopilotDone(t, srv)
	if run.StopReason != "consecutive-inconclusive" {
		t.Fatalf("expected consecutive-inconclusive stop, got %q (%+v)", run.StopReason, run)
	}
	if run.Steps != 3 {
		t.Fatalf("expected exactly 3 steps, got %d", run.Steps)
	}
}

func TestRequestCostFfufRespectsMaxReq(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.txt")
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		b.WriteString("word\n")
	}
	if err := os.WriteFile(big, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := RequestCost("ffuf", map[string]string{"wordlist": big}); got != 300 {
		t.Fatalf("default cap: got %d want 300", got)
	}
	if got := RequestCost("ffuf", map[string]string{"wordlist": big, "maxreq": "120"}); got != 120 {
		t.Fatalf("explicit cap: got %d want 120", got)
	}
	small := filepath.Join(dir, "small.txt")
	if err := os.WriteFile(small, []byte("a\nb\n\nc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := RequestCost("ffuf", map[string]string{"wordlist": small, "maxreq": "300"}); got != 3 {
		t.Fatalf("small wordlist: got %d want 3", got)
	}
}

func TestAutopilotAcceptsFfufWithinBudget(t *testing.T) {
	srv := newAutopilotTestServer(t)
	target := "http://127.0.0.1:8080"
	taskID := "task_ffuf"
	_ = srv.store.Update(func(st *State) error {
		st.Tasks = append(st.Tasks, &Task{ID: taskID, Title: "Autopilot — ffuf", Target: target, Kind: "url", Scope: []string{"127.0.0.1"}, Status: "running"})
		st.Tools = append(st.Tools, &ToolDef{Name: "autopilot-ffuf", Binary: "ffuf", Enabled: true, Detected: true})
		return nil
	})
	cfg := AutopilotConfig{Target: target, Scope: []string{"127.0.0.1"}, Budget: 500, MaxMinutes: 5}
	rt := &autopilotRuntime{
		cfg:            cfg,
		run:            AutopilotRun{ID: "auto_ffuf", TaskID: taskID, Status: "running"},
		demotedSigs:    map[string]bool{},
		demotedSources: map[string]bool{},
	}
	cands, err := srv.autopilotCandidates(rt, map[string]int{})
	if err != nil {
		t.Fatal(err)
	}
	var ffuf *StepCandidate
	for i := range cands {
		if cands[i].Tool == "autopilot-ffuf" {
			ffuf = &cands[i]
			break
		}
	}
	if ffuf == nil {
		t.Fatal("expected ffuf candidate with detected tool")
	}
	if ffuf.Params["maxreq"] != "125" {
		t.Fatalf("maxreq = %q, want 125", ffuf.Params["maxreq"])
	}
	if ffuf.RequestCost > cfg.Budget {
		t.Fatalf("ffuf cost %d exceeds budget %d", ffuf.RequestCost, cfg.Budget)
	}
}

func TestAutopilotArgvSafetyMetadataAndLocalFile(t *testing.T) {
	cases := []struct {
		name    string
		argv    []string
		params  map[string]string
		cand    StepCandidate
		wantErr bool
	}{
		{"metadata allowed by default", []string{"curl", "http://169.254.169.254/latest/meta-data/"}, nil, StepCandidate{Mode: EngagementModeAutopilot}, false},
		{"metadata blocked when opted out", []string{"curl", "http://169.254.169.254/latest/meta-data/"}, nil, StepCandidate{Mode: EngagementModeAutopilot, NoMetadata: true}, true},
		{"local file allowed by default", []string{"curl", "http://127.0.0.1/?file=/etc/passwd"}, nil, StepCandidate{Mode: EngagementModeAutopilot}, false},
		{"local file blocked when opted out", []string{"curl", "http://127.0.0.1/?file=/etc/passwd"}, nil, StepCandidate{Mode: EngagementModeAutopilot, NoLocalFileRead: true}, true},
		{"params are scanned", []string{"curl", "http://127.0.0.1/"}, map[string]string{"payload": "root:x:0:0:/etc/passwd"}, StepCandidate{Mode: EngagementModeAutopilot, NoLocalFileRead: true}, true},
		{"always blocked token still blocked", []string{"nmap", "--script", "dos"}, nil, StepCandidate{Mode: EngagementModeAutopilot}, true},
		{"state change still blocked", []string{"curl", "-X", "POST", "http://127.0.0.1/"}, nil, StepCandidate{Mode: EngagementModeAutopilot}, true},
		{"state change allowed with flag", []string{"curl", "-X", "POST", "http://127.0.0.1/"}, nil, StepCandidate{Mode: EngagementModeAutopilot, AllowStateChange: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := autopilotArgvSafety(tc.argv, tc.params, tc.cand)
			if tc.wantErr && err == nil {
				t.Fatalf("expected policy error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected policy error: %v", err)
			}
			if tc.wantErr && !strings.HasPrefix(err.Error(), "policy:") {
				t.Fatalf("policy error lacks prefix: %v", err)
			}
		})
	}
}

func TestAutopilotCandidatesCarrySafetyFlags(t *testing.T) {
	srv := newAutopilotTestServer(t)
	target := "http://127.0.0.1:8080"
	taskID := "task_flags"
	_ = srv.store.Update(func(st *State) error {
		st.Tasks = append(st.Tasks, &Task{ID: taskID, Title: "Autopilot — flags", Target: target, Kind: "url", Scope: []string{"127.0.0.1"}, Status: "running"})
		return nil
	})
	cfg := AutopilotConfig{Target: target, Scope: []string{"127.0.0.1"}, Budget: 500, MaxMinutes: 5, NoMetadata: true, NoLocalFileRead: true}
	rt := &autopilotRuntime{
		cfg:            cfg,
		run:            AutopilotRun{ID: "auto_flags", TaskID: taskID, Status: "running"},
		demotedSigs:    map[string]bool{},
		demotedSources: map[string]bool{},
	}
	cands, err := srv.autopilotCandidates(rt, map[string]int{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) == 0 {
		t.Fatal("expected candidates")
	}
	for _, c := range cands {
		if !c.NoMetadata || !c.NoLocalFileRead {
			t.Fatalf("candidate missing safety flags: tool=%s meta=%v lfi=%v", c.Tool, c.NoMetadata, c.NoLocalFileRead)
		}
	}
}

func TestAutopilotPolicyRejectKeepsRunAlive(t *testing.T) {
	srv := newAutopilotTestServer(t)
	_ = srv.store.Update(func(st *State) error {
		st.Engagement.Constraints.NoCrawl = true
		return nil
	})
	_, err := srv.startAutopilot(AutopilotConfig{
		Target:     "http://127.0.0.1:1/?x=--data-binary",
		Scope:      []string{"127.0.0.1"},
		Budget:     500,
		MaxMinutes: 1,
		Stop:       StopPolicy{MaxConsecInconclusive: 1000, MaxConsecRejectedSig: 1, DemoteAfterRejects: 5},
		HardStops:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	run := waitAutopilotDone(t, srv)
	if run.StopReason == "consecutive-rejected-signature" {
		t.Fatalf("policy rejects must not trip the hard stop: %+v", run)
	}
	if run.Steps < 3 {
		t.Fatalf("expected the run to continue past policy rejects, got %d steps (%+v)", run.Steps, run)
	}
}
