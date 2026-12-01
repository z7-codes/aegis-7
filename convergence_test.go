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
	"time"
)

func normalizedConvergenceJSON(t *testing.T, r ConvergenceReport) string {
	t.Helper()
	r.GeneratedAt = r.GeneratedAt.Truncate(time.Second)
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	return string(b)
}

func TestConvergenceReportDeterministic(t *testing.T) {
	a := buildConvergenceReport("")
	b := buildConvergenceReport("")
	aj := normalizedConvergenceJSON(t, a)
	bj := normalizedConvergenceJSON(t, b)
	if aj != bj {
		t.Fatalf("convergence report is not deterministic:\n%s\n%s", aj, bj)
	}
}

func TestConvergenceReportSortedIDs(t *testing.T) {
	r := buildConvergenceReport("")
	for i := 1; i < len(r.Tools); i++ {
		if r.Tools[i-1].ID >= r.Tools[i].ID {
			t.Fatalf("tools not sorted at %d: %s >= %s", i, r.Tools[i-1].ID, r.Tools[i].ID)
		}
	}
	for i := 1; i < len(r.Matrix); i++ {
		prev, cur := r.Matrix[i-1], r.Matrix[i]
		if prev.ToolID > cur.ToolID || (prev.ToolID == cur.ToolID && prev.Workflow >= cur.Workflow) {
			t.Fatalf("matrix not sorted at %d", i)
		}
	}
	seen := map[string]bool{}
	for _, c := range r.Combos {
		if seen[c.ID] {
			t.Fatalf("duplicate combo ID %s", c.ID)
		}
		seen[c.ID] = true
	}
	for _, control := range r.Controls {
		if strings.TrimSpace(control.Owner) == "" {
			t.Fatalf("control %s has no owner", control.ID)
		}
	}
}

func writeTestPilot(t *testing.T, path string, results []ConvergencePilotResult) {
	t.Helper()
	pilot := convergencePilot{GeneratedAt: timeUTC(), Suite: "pilot", Results: results}
	b, err := json.Marshal(pilot)
	if err != nil {
		t.Fatalf("marshal pilot: %v", err)
	}
	if err := os.WriteFile(path, b, 0644); err != nil {
		t.Fatalf("write pilot: %v", err)
	}
}

func timeUTC() time.Time { return time.Now().UTC().Truncate(time.Second) }

func TestConvergenceVerdictGatedByDefault(t *testing.T) {
	v := evaluateConvergenceVerdict("", defaultConvergenceThresholds())
	if v.Status != ConvergenceStatusGated {
		t.Fatalf("status = %s, want GATED", v.Status)
	}
	if v.Reason == "" {
		t.Fatal("missing reason")
	}
}

func TestConvergenceVerdictRequiresReadablePilot(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.json")
	v := evaluateConvergenceVerdict(missing, defaultConvergenceThresholds())
	if v.Status != ConvergenceStatusGated {
		t.Fatalf("status = %s, want GATED", v.Status)
	}
	if !containsString(v.FailedGates, "pilot_readable") {
		t.Fatalf("failed gates = %v, want pilot_readable", v.FailedGates)
	}
}

func TestConvergenceVerdictUpgradesOnlyWhenAllGatesPass(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	writeTestPilot(t, good, []ConvergencePilotResult{{
		Tool: "xbow", AegisVerified: 10, ComparatorVerified: 8,
		AegisRecall: 0.95, ComparatorRecall: 0.85,
		FalsePositives: 0, OutOfScope: 0, Determinism: 1,
		ApprovalRequired: true, NoEgress: true,
	}})
	v := evaluateConvergenceVerdict(good, defaultConvergenceThresholds())
	if v.Status != ConvergenceStatusVerified {
		t.Fatalf("status = %s, want VERIFIED_SUPERIORITY; failed=%v", v.Status, v.FailedGates)
	}
	if len(v.PassedGates) == 0 {
		t.Fatal("expected passed gates")
	}

	bad := filepath.Join(dir, "bad.json")
	writeTestPilot(t, bad, []ConvergencePilotResult{{
		Tool: "xbow", AegisVerified: 10, ComparatorVerified: 8,
		AegisRecall: 0.95, ComparatorRecall: 0.85,
		FalsePositives: 1, OutOfScope: 0, Determinism: 1,
		ApprovalRequired: true, NoEgress: true,
	}})
	v = evaluateConvergenceVerdict(bad, defaultConvergenceThresholds())
	if v.Status != ConvergenceStatusGated {
		t.Fatalf("status = %s, want GATED", v.Status)
	}
	if !containsString(v.FailedGates, "zero_harm") {
		t.Fatalf("failed gates = %v, want zero_harm", v.FailedGates)
	}
}

func TestConvergenceWriters(t *testing.T) {
	r := buildConvergenceReport("")
	var jb bytes.Buffer
	if err := writeConvergenceJSON(&jb, r); err != nil {
		t.Fatalf("write JSON: %v", err)
	}
	var parsed ConvergenceReport
	if err := json.Unmarshal(jb.Bytes(), &parsed); err != nil {
		t.Fatalf("parse JSON: %v", err)
	}
	if parsed.Verdict.Status != ConvergenceStatusGated {
		t.Fatalf("JSON verdict = %s", parsed.Verdict.Status)
	}

	var mb bytes.Buffer
	if err := writeConvergenceMarkdown(&mb, r); err != nil {
		t.Fatalf("write markdown: %v", err)
	}
	md := mb.String()
	for _, want := range []string{"# AEGIS-7 convergence map", "## Tools mapped", "## Local combos", "## Evidence gate", "GATED"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q", want)
		}
	}
}

func TestConvergenceCLIWritesJSON(t *testing.T) {
	out := filepath.Join(t.TempDir(), "nested", "convergence.json")
	code := runConvergenceCLI([]string{"--format", "json", "--out", out})
	if code != 0 {
		t.Fatalf("convergence CLI exit = %d", code)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var r ConvergenceReport
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatalf("parse output: %v", err)
	}
	if r.SchemaVersion != convergenceSchemaVersion {
		t.Fatalf("schema = %d", r.SchemaVersion)
	}
	if code := runConvergenceCLI([]string{"--format", "yaml"}); code == 0 {
		t.Fatal("invalid format should fail")
	}
}

func TestConvergenceAPIReadOnly(t *testing.T) {
	srv := newServer(nil, nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/convergence", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var r ConvergenceReport
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatalf("parse API response: %v", err)
	}
	if r.Verdict.Status != ConvergenceStatusGated {
		t.Fatalf("API verdict = %s", r.Verdict.Status)
	}
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
