package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const comboTestScope = "allow host example.test\nallow port 443\ndeny path /admin\n"

func comboTestEngagement() Engagement {
	return Engagement{Program: "test-program", Username: "operator", MaxRPS: 10}
}

func comboPlanJSON(t *testing.T, plan ComboPlan) string {
	t.Helper()
	b, err := json.Marshal(plan)
	if err != nil {
		t.Fatalf("marshal plan: %v", err)
	}
	return string(b)
}

func TestComboPlanDeterministic(t *testing.T) {
	scope := []byte(comboTestScope)
	a, err := buildComboPlan("https://example.test/app", scope, comboTestEngagement())
	if err != nil {
		t.Fatalf("build plan a: %v", err)
	}
	b, err := buildComboPlan("https://example.test/app", scope, comboTestEngagement())
	if err != nil {
		t.Fatalf("build plan b: %v", err)
	}
	if comboPlanJSON(t, a) != comboPlanJSON(t, b) {
		t.Fatal("combo plan is not deterministic")
	}
	if len(a.Steps) == 0 {
		t.Fatal("plan has no steps")
	}
	for i, step := range a.Steps {
		if step.Index != i {
			t.Fatalf("step index = %d, want %d", step.Index, i)
		}
		if !step.ApprovalRequired {
			t.Fatalf("step %s does not require approval", step.ID)
		}
		if step.ScopeCheck != "passed" {
			t.Fatalf("step %s scope check = %s", step.ID, step.ScopeCheck)
		}
		if strings.Contains(step.ID, " ") || !strings.HasPrefix(step.ID, "step_") {
			t.Fatalf("step ID is not a deterministic hash: %s", step.ID)
		}
	}
}

func TestComboPlanRejectsOutOfScopeAndDeniedPaths(t *testing.T) {
	scope := []byte(comboTestScope)
	if _, err := buildComboPlan("https://evil.test/app", scope, comboTestEngagement()); err == nil {
		t.Fatal("out-of-scope target was accepted")
	}
	if _, err := buildComboPlan("https://example.test/admin", scope, comboTestEngagement()); err == nil {
		t.Fatal("denied path was accepted")
	}
}

func TestComboPlanNoExecutionClaims(t *testing.T) {
	plan, err := buildComboPlan("https://example.test/app", []byte(comboTestScope), comboTestEngagement())
	if err != nil {
		t.Fatalf("build plan: %v", err)
	}
	if plan.Profile != "safe" || plan.Autonomy != "HITL" {
		t.Fatalf("profile/autonomy = %s/%s", plan.Profile, plan.Autonomy)
	}
	if plan.ExternalInference || plan.Telemetry != "none" {
		t.Fatal("plan claims hosted inference or telemetry")
	}
	if !strings.Contains(plan.Gate, "approv") {
		t.Fatalf("gate = %q", plan.Gate)
	}
	var buf bytes.Buffer
	if err := writeComboJSON(&buf, plan); err != nil {
		t.Fatalf("write JSON: %v", err)
	}
	if strings.Contains(buf.String(), "\"executed\": true") {
		t.Fatal("plan claims execution")
	}
}

func TestComboCLIWritesPlan(t *testing.T) {
	scopePath := filepath.Join(t.TempDir(), "scope.txt")
	if err := os.WriteFile(scopePath, []byte(comboTestScope), 0644); err != nil {
		t.Fatalf("write scope: %v", err)
	}
	out := filepath.Join(t.TempDir(), "plan", "combo.json")
	code := runComboCLI([]string{
		"--scope", scopePath, "--target", "https://example.test/app",
		"--username", "operator", "--format", "json", "--out", out,
	})
	if code != 0 {
		t.Fatalf("combo CLI exit = %d", code)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read plan: %v", err)
	}
	var plan ComboPlan
	if err := json.Unmarshal(b, &plan); err != nil {
		t.Fatalf("parse plan: %v", err)
	}
	if plan.SchemaVersion != comboSchemaVersion || len(plan.Steps) == 0 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatalf("stat plan: %v", err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatalf("plan permissions are too open: %s", info.Mode())
	}
	if code := runComboCLI([]string{"--scope", scopePath, "--target", "https://example.test/app"}); code == 0 {
		t.Fatal("missing --username should fail for identified HTTP tools")
	}
}

func TestComboPlanAPI(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(statePath, loadBrand(), defaultTools())
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	if err := store.Update(func(st *State) error {
		st.Engagement.Username = "operator"
		return nil
	}); err != nil {
		t.Fatalf("set engagement: %v", err)
	}
	srv := &Server{store: store}
	tgt, _, err := srv.ingestOne(targetIngestRequest{
		Input: "https://example.test/app", Scope: []string{"example.test"},
	})
	if err != nil {
		t.Fatalf("ingest target: %v", err)
	}
	body, err := json.Marshal(map[string]string{"targetId": tgt.ID})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	handler := newServer(store, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/combo/plan", bytes.NewReader(body))
	authorizeTestRequest(t, handler, req)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var plan ComboPlan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
		t.Fatalf("parse plan: %v", err)
	}
	if len(plan.Steps) == 0 || plan.Autonomy != "HITL" {
		t.Fatalf("unexpected plan: %+v", plan)
	}
}

func TestComboQueuesOnlyPendingApprovals(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	store, err := NewStore(statePath, loadBrand(), defaultTools())
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	if err := store.Update(func(st *State) error {
		st.Engagement.Username = "operator"
		st.Engagement.Program = "test-program"
		return nil
	}); err != nil {
		t.Fatalf("set engagement: %v", err)
	}
	plan, err := buildComboPlan("https://example.test/app", []byte(comboTestScope), comboTestEngagement())
	if err != nil {
		t.Fatalf("build plan: %v", err)
	}
	queued, errs, err := queueComboPlan(plan, statePath)
	if err != nil {
		t.Fatalf("queue plan: %v", err)
	}
	if len(errs) > 0 {
		t.Fatalf("queue errors: %v", errs)
	}
	if len(queued) != len(plan.Steps) {
		t.Fatalf("queued %d steps, want %d", len(queued), len(plan.Steps))
	}
	for _, call := range queued {
		if call.Status != "proposed" {
			t.Fatalf("call %s status = %s", call.ID, call.Status)
		}
		if call.ApprovalID == "" {
			t.Fatalf("call %s has no approval", call.ID)
		}
	}
}
