package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func hasTrafficRule(report TrafficValidationReport, rule string) bool {
	for _, verdict := range report.Verdicts {
		if verdict.Rule == rule {
			return true
		}
	}
	return false
}

func TestValidateCapturedTrafficDetectsDeterministicLeads(t *testing.T) {
	xssValue := "<script>alert(1)</script>"
	entries := []*TrafficEntry{
		{
			ID:              "cors",
			TaskID:          "task-1",
			URL:             "https://app.example.test/api/me",
			Method:          http.MethodGet,
			Status:          200,
			RequestHeaders:  map[string]string{"Origin": "https://evil.example"},
			ResponseHeaders: map[string]string{"Access-Control-Allow-Origin": "https://evil.example", "Access-Control-Allow-Credentials": "true"},
		},
		{
			ID:              "redirect",
			TaskID:          "task-1",
			URL:             "https://app.example.test/next?to=https%3A%2F%2Fevil.example%2Flanding",
			Method:          http.MethodGet,
			Status:          302,
			ResponseHeaders: map[string]string{"Location": "https://evil.example/landing"},
		},
		{
			ID:              "xss",
			TaskID:          "task-1",
			URL:             "https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
			Method:          http.MethodGet,
			Status:          200,
			ResponseHeaders: map[string]string{"Content-Type": "text/html; charset=utf-8"},
			ResponseBody:    "<html><body>" + xssValue + "</body></html>",
		},
		{
			ID:              "sql",
			TaskID:          "task-1",
			URL:             "https://app.example.test/report?id=1",
			Method:          http.MethodGet,
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/html"},
			ResponseBody:    "Fatal error: You have an error in your SQL syntax near 'SELECT'",
		},
		{
			ID:              "listing",
			TaskID:          "task-1",
			URL:             "https://app.example.test/backup/",
			Method:          http.MethodGet,
			Status:          200,
			ResponseHeaders: map[string]string{"Content-Type": "text/html"},
			ResponseBody:    "<html><title>Index of /backup</title><a href=\"a.zip\">a.zip</a></html>",
		},
	}
	report := validateCapturedTraffic(entries)
	if report.Reviewed != len(entries) {
		t.Fatalf("reviewed = %d, want %d", report.Reviewed, len(entries))
	}
	for _, rule := range []string{
		"cors-credentialed-origin-reflection",
		"open-redirect-location-echo",
		"reflected-script-marker",
		"database-error-disclosure",
		"directory-listing-title",
	} {
		if !hasTrafficRule(report, rule) {
			t.Errorf("rule %q not reported in %+v", rule, report.Verdicts)
		}
	}
	for _, verdict := range report.Verdicts {
		if verdict.Confidence < 1 || verdict.Confidence > 100 {
			t.Errorf("rule %s has out-of-range confidence %d", verdict.Rule, verdict.Confidence)
		}
		if verdict.Status != trafficVerdictCandidate && verdict.Status != trafficVerdictNeedsReview {
			t.Errorf("rule %s has unexpected status %q", verdict.Rule, verdict.Status)
		}
	}
	notConfirmedByRule := map[string]string{
		"cors-credentialed-origin-reflection": "sensitive data",
		"open-redirect-location-echo":          "security impact",
		"reflected-script-marker":              "script execution",
		"database-error-disclosure":            "attacker-controlled input",
		"directory-listing-title":              "contents are sensitive",
	}
	for _, verdict := range report.Verdicts {
		want := notConfirmedByRule[verdict.Rule]
		if want == "" {
			continue
		}
		if len(verdict.NotConfirmed) == 0 || !strings.Contains(strings.Join(verdict.NotConfirmed, " "), want) {
			t.Errorf("rule %s does not state the relevant unconfirmed impact: %v", verdict.Rule, verdict.NotConfirmed)
		}
	}
}

func TestValidateCapturedTrafficIgnoresBenignEvidence(t *testing.T) {
	entries := []*TrafficEntry{
		nil,
		{
			ID:              "same-origin",
			URL:             "https://app.example.test/api",
			Status:          200,
			RequestHeaders:  map[string]string{"Origin": "https://app.example.test"},
			ResponseHeaders: map[string]string{"Access-Control-Allow-Origin": "https://app.example.test", "Access-Control-Allow-Credentials": "true"},
		},
		{
			ID:              "internal-redirect",
			URL:             "https://app.example.test/next?to=https%3A%2F%2Fapp.example.test%2Fhome",
			Status:          302,
			ResponseHeaders: map[string]string{"Location": "https://app.example.test/home"},
		},
		{
			ID:              "escaped-xss",
			URL:             "https://app.example.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
			Status:          200,
			ResponseHeaders: map[string]string{"Content-Type": "text/html"},
			ResponseBody:    "&lt;script&gt;alert(1)&lt;/script&gt;",
		},
		{
			ID:              "plain-error",
			URL:             "https://app.example.test/api",
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"error":"internal error"}`,
		},
	}
	report := validateCapturedTraffic(entries)
	if len(report.Verdicts) != 0 {
		t.Fatalf("benign evidence produced verdicts: %+v", report.Verdicts)
	}
}

func TestValidateCapturedTrafficRedactsEvidence(t *testing.T) {
	value := "<script>alert(1)?token=supersecret</script>"
	report := validateCapturedTraffic([]*TrafficEntry{{
		ID:              "xss-secret",
		URL:             "https://app.example.test/search?q=%3Cscript%3Ealert(1)%3Ftoken%3Dsupersecret%3C%2Fscript%3E",
		Status:          200,
		ResponseHeaders: map[string]string{"Content-Type": "text/html"},
		ResponseBody:    "<html>" + value + "</html>",
	}})
	if !hasTrafficRule(report, "reflected-script-marker") {
		t.Fatalf("expected reflected marker verdict, got %+v", report.Verdicts)
	}
	blob, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "supersecret") {
		t.Fatalf("secret leaked into validation report: %s", blob)
	}
	if !strings.Contains(string(blob), "[redacted]") {
		t.Fatalf("expected redaction marker in report: %s", blob)
	}
}

func TestValidateTrafficAPIIsEvidenceOnly(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(statePath, loadBrand(), defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	entries := []*TrafficEntry{
		{
			ID:              "cors-api",
			TaskID:          "task-validate",
			URL:             "https://app.example.test/api/me",
			Status:          200,
			RequestHeaders:  map[string]string{"Origin": "https://evil.example"},
			ResponseHeaders: map[string]string{"Access-Control-Allow-Origin": "https://evil.example", "Access-Control-Allow-Credentials": "true"},
		},
		{
			ID:              "benign-api",
			TaskID:          "task-validate",
			URL:             "https://app.example.test/health",
			Status:          200,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"ok":true}`,
		},
	}
	if err := store.Update(func(st *State) error {
		st.Traffic = append(st.Traffic, entries...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	handler := newServer(store, nil, nil)

	before := struct{ logs, findings int }{}
	store.View(func(st *State) {
		before.logs, before.findings = len(st.Logs), len(st.Findings)
	})

	do := func(body string) TrafficValidationReport {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/traffic/validate", strings.NewReader(body))
		authorizeTestRequest(t, handler, req)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var report TrafficValidationReport
		if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		return report
	}

	all := do(`{"taskId":"task-validate"}`)
	if all.Reviewed != 2 || !hasTrafficRule(all, "cors-credentialed-origin-reflection") {
		t.Fatalf("unexpected task report: %+v", all)
	}
	filtered := do(`{"ids":["benign-api"]}`)
	if filtered.Reviewed != 1 || len(filtered.Verdicts) != 0 {
		t.Fatalf("unexpected id-filtered report: %+v", filtered)
	}

	store.View(func(st *State) {
		if len(st.Logs) != before.logs || len(st.Findings) != before.findings {
			t.Fatalf("validation mutated state: logs %d->%d, findings %d->%d", before.logs, len(st.Logs), before.findings, len(st.Findings))
		}
	})
}
