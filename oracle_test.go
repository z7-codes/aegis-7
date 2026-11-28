package main

import (
	"context"
	"os"
	"strings"
	"testing"
)

type staticOracle struct {
	id     string
	result OracleResult
}

func (o staticOracle) ID() string { return o.id }

func (o staticOracle) Verify(context.Context, *Case) OracleResult { return o.result }

func TestReportableBoundary(t *testing.T) {
	tests := []struct {
		name   string
		result OracleResult
		want   bool
	}{
		{name: "verified at boundary", result: OracleResult{Status: VerdictVerified, Confidence: 0.85}, want: true},
		{name: "verified just below boundary", result: OracleResult{Status: VerdictVerified, Confidence: 0.849999}, want: false},
		{name: "verified high confidence", result: OracleResult{Status: VerdictVerified, Confidence: 0.96}, want: true},
		{name: "suspected high confidence", result: OracleResult{Status: VerdictSuspected, Confidence: 0.99}, want: false},
		{name: "rejected full confidence", result: OracleResult{Status: VerdictRejected, Confidence: 1}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Reportable(tc.result); got != tc.want {
				t.Fatalf("Reportable(%+v) = %t, want %t", tc.result, got, tc.want)
			}
		})
	}
}

func TestOracleRegistry(t *testing.T) {
	required := []string{
		"oracle-reflection", "oracle-status-diff",
		"oracle-ownership", "oracle-bola", "oracle-func-authz", "oracle-bfla",
		"oracle-massassign", "oracle-mass-assignment",
		"oracle-sqli", "oracle-xss-reflected", "oracle-reflected-xss",
		"oracle-xss-stored", "oracle-stored-xss", "oracle-ssrf", "oracle-lfi",
		"oracle-ssti", "oracle-chain",
	}
	ids := OracleIDs()
	registered := map[string]bool{}
	for _, id := range ids {
		registered[id] = true
		if _, ok := Get(id); !ok {
			t.Fatalf("Get(%q) missing", id)
		}
	}
	for _, id := range required {
		if !registered[id] {
			t.Fatalf("required oracle %q not registered; got %v", id, ids)
		}
	}
}

func TestRegisterDuplicatePanics(t *testing.T) {
	const id = "test-duplicate-oracle"
	Register(staticOracle{id: id})
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate registration did not panic")
		}
	}()
	Register(staticOracle{id: id})
}

func TestReferenceOracles(t *testing.T) {
	ctx := context.Background()
	reflection, _ := Get("oracle-reflection")
	r := reflection.Verify(ctx, &Case{
		Surface:  "https://example.com/search?q=MAGIC",
		Request:  "GET /search?q=MAGIC HTTP/1.1",
		Response: "results: MAGIC strings",
		Payload:  "MAGIC",
	})
	if !Reportable(r) || r.Status != VerdictVerified {
		t.Fatalf("reflection oracle did not verify: %+v", r)
	}

	negative := reflection.Verify(ctx, &Case{Response: "no signal", Payload: "MAGIC"})
	if negative.Status != VerdictRejected {
		t.Fatalf("reflection negative = %s, want REJECTED", negative.Status)
	}

	statusDiff, _ := Get("oracle-status-diff")
	r = statusDiff.Verify(ctx, &Case{
		Baseline: "HTTP/1.1 404 Not Found",
		Response: "HTTP/1.1 200 OK",
	})
	if !Reportable(r) || r.Status != VerdictVerified {
		t.Fatalf("status-diff oracle did not verify: %+v", r)
	}

	negative = statusDiff.Verify(ctx, &Case{Baseline: "HTTP/1.1 200 OK", Response: "HTTP/1.1 404 Not Found"})
	if negative.Status != VerdictRejected {
		t.Fatalf("status-diff negative = %s, want REJECTED", negative.Status)
	}
}

func TestFindingRouting(t *testing.T) {
	tests := []struct {
		name       string
		verdict    Verdict
		confidence float64
		wantFinds  int
		wantLeads  int
		wantReplay bool
	}{
		{name: "verified", verdict: VerdictVerified, confidence: 0.85, wantFinds: 1, wantLeads: 0, wantReplay: true},
		{name: "suspected", verdict: VerdictSuspected, confidence: 0.99, wantFinds: 0, wantLeads: 1},
		{name: "rejected", verdict: VerdictRejected, confidence: 1, wantFinds: 0, wantLeads: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setRunRootForTest(t)
			id := strings.ReplaceAll(tc.name, " ", "-")
			r, err := NewRun(id, "scope-hash", Budget{MaxRequests: 10})
			if err != nil {
				t.Fatalf("NewRun: %v", err)
			}
			store, err := NewFindingsStore(r)
			if err != nil {
				t.Fatalf("NewFindingsStore: %v", err)
			}
			o := staticOracle{
				id: "test-" + id,
				result: OracleResult{
					Status:     tc.verdict,
					Confidence: tc.confidence,
					Evidence:   []Evidence{{Type: "probe", Artifact: "ev/0001", Request: "GET / HTTP/1.1", Response: "body"}},
				},
			}
			c := &Case{Surface: "https://example.com/", Request: "GET / HTTP/1.1", Response: "body", Payload: "MAGIC"}
			draft := FindingRecord{
				Title:    "routing probe",
				Class:    "probe",
				Severity: "high",
				ScopeOK:  true,
			}
			replay, err := store.Record(context.Background(), c, o, draft)
			if err != nil {
				t.Fatalf("Record: %v", err)
			}
			if (replay != "") != tc.wantReplay {
				t.Fatalf("replay path %q, wantReplay %t", replay, tc.wantReplay)
			}
			finds, leads, err := store.Counts()
			if err != nil {
				t.Fatalf("Counts: %v", err)
			}
			if finds != tc.wantFinds || leads != tc.wantLeads {
				t.Fatalf("counts = (%d findings, %d leads), want (%d, %d)", finds, leads, tc.wantFinds, tc.wantLeads)
			}
		})
	}
}

func TestReplayScriptUsesPlaceholdersAndMode(t *testing.T) {
	setRunRootForTest(t)
	setActiveFindingsRun("replay-test")
	defer setActiveFindingsRun("")

	ev := Evidence{
		Type:     "reflection",
		Artifact: "ev/0001",
		Request: "POST /submit?token=SUPERSECRET&q=hello HTTP/1.1\n" +
			"Host: example.com\n" +
			"Authorization: Bearer ABC123\n" +
			"Content-Type: application/json\n\n" +
			"api_key=PLAINSECRET&q=hello",
		Response: "ok",
	}
	path, err := ReplayScript(ev)
	if err != nil {
		t.Fatalf("ReplayScript: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat replay: %v", err)
	}
	if got := info.Mode().Perm(); got != 0700 {
		t.Fatalf("replay mode = %o, want 700", got)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read replay: %v", err)
	}
	script := string(b)
	for _, want := range []string{"curl", "$AEGIS_SEC_TOKEN", "$AEGIS_SEC_AUTHORIZATION", "$AEGIS_SEC_API_KEY"} {
		if !strings.Contains(script, want) {
			t.Fatalf("replay script missing %q:\n%s", want, script)
		}
	}
	for _, secret := range []string{"SUPERSECRET", "ABC123", "PLAINSECRET"} {
		if strings.Contains(script, secret) {
			t.Fatalf("replay script inlined secret %q:\n%s", secret, script)
		}
	}
}
