package main

import (
	"strings"
	"testing"
)

func TestHostInScope(t *testing.T) {
	scope := []string{"example.test", "10.0.0.0/8"}
	cases := []struct {
		host string
		want bool
	}{
		{"example.test", true},
		{"api.example.test", true},
		{"notexample.test", false},
		{"10.1.2.3", true},  // allowed by the 10.0.0.0/8 CIDR entry
		{"11.1.2.3", false}, // outside the CIDR
		{"other.org", false},
	}
	for _, c := range cases {
		if got := hostInScope(c.host, scope); got != c.want {
			t.Errorf("hostInScope(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestCheckSafetyBlocksIMDSAndOutOfScope(t *testing.T) {
	params := map[string]string{"domain": "169.254.169.254"}
	err := checkSafety([]string{"subfinder", "-d", "169.254.169.254"}, params, []string{"example.test"})
	if err == nil || !strings.Contains(err.Error(), "safety policy") {
		t.Fatalf("IMDS should be blocked, got %v", err)
	}
	params = map[string]string{"domain": "evil.example.org"}
	err = checkSafety([]string{"subfinder", "-d", "evil.example.org"}, params, []string{"example.test"})
	if err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("out-of-scope host should be blocked, got %v", err)
	}
}

func TestCheckSafetyRequiresScope(t *testing.T) {
	if err := checkSafety([]string{"whoami"}, map[string]string{}, nil); err == nil {
		t.Fatal("empty scope must be rejected")
	}
}

func TestBuildArgs(t *testing.T) {
	tool := &ToolDef{Name: "subfinder", Binary: "subfinder", ArgsTemplate: []string{"-d", "{domain}", "-silent"}}
	args, err := buildArgs(tool, map[string]string{"domain": "example.test"}, &Task{})
	if err != nil {
		t.Fatal(err)
	}
	want := "subfinder -d example.test -silent"
	if strings.Join(args, " ") != want {
		t.Fatalf("got %q, want %q", strings.Join(args, " "), want)
	}
	if _, err := buildArgs(tool, map[string]string{}, &Task{}); err == nil {
		t.Fatal("missing placeholder must fail")
	}
}

func TestFingerprintDeterministic(t *testing.T) {
	a := &Finding{Title: "Open redirect", Asset: "https://x.test/?r=", Steps: "1. GET ?r=https://e.test"}
	b := &Finding{Title: "Open redirect", Asset: "https://x.test/?r=", Steps: "1. GET ?r=https://e.test"}
	if fingerprintOf(a) != fingerprintOf(b) {
		t.Fatal("identical findings must have identical fingerprints")
	}
	b.Steps = "2. different"
	if fingerprintOf(a) == fingerprintOf(b) {
		t.Fatal("different findings must have different fingerprints")
	}
}

func TestReportNeverClaimsNonDuplicate(t *testing.T) {
	brand := Brand{Name: "AEGIS-7", Tagline: "Operator Console", Footer: "Built for Z7"}
	f := &Finding{Title: "T", Asset: "https://x.test", Severity: "medium", ValidatedBy: "pending", Status: "draft"}
	report := generateReport(brand, f, false)
	if !strings.Contains(report, "make no claim about duplicate status") {
		t.Fatal("report must include duplicate honesty statement")
	}
	if !strings.Contains(report, "Built for Z7") {
		t.Fatal("report must carry branding")
	}
	if strings.Contains(strings.ToLower(report), "non-duplicate") {
		t.Fatal("report must not claim non-duplicate status")
	}
	flagged := generateReport(brand, f, true)
	if !strings.Contains(flagged, "MATCH") {
		t.Fatal("local duplicate flag must be visible")
	}
}

func hasAsset(st *State, kind, value string) bool {
	for _, a := range st.Assets {
		if a.Type == kind && a.Value == value {
			return true
		}
	}
	return false
}

func TestAddAssetDedupe(t *testing.T) {
	st := &State{}
	if !addAssetLocked(st, &Asset{Type: "domain", Value: "example.test"}) {
		t.Fatal("first insert should succeed")
	}
	if addAssetLocked(st, &Asset{Type: "domain", Value: "example.test"}) {
		t.Fatal("duplicate insert should be rejected")
	}
	if len(st.Assets) != 1 {
		t.Fatalf("expected 1 asset, got %d", len(st.Assets))
	}
}

func TestIngestOutputAssets(t *testing.T) {
	st := &State{}
	task := &Task{ID: "task_test"}
	nmap := "Nmap scan report for lab.example.test\n80/tcp open http\n" +
		"Nmap scan report for 10.0.0.5\n443/tcp open https\n"
	ingestOutput(st, task, "nmap-lab", nmap)
	for _, want := range []struct{ kind, value string }{
		{"domain", "lab.example.test"},
		{"ip", "10.0.0.5"},
		{"port", "lab.example.test:80/tcp"},
		{"port", "10.0.0.5:443/tcp"},
	} {
		if !hasAsset(st, want.kind, want.value) {
			t.Errorf("missing asset %s:%s", want.kind, want.value)
		}
	}

	crt := `[{"common_name":"api.example.test","name_value":"www.example.test\n*.cdn.example.test"}]`
	ingestOutput(st, task, "curl-crtsh", crt)
	for _, name := range []string{"api.example.test", "www.example.test", "cdn.example.test"} {
		if !hasAsset(st, "domain", name) {
			t.Errorf("missing crt.sh domain %s", name)
		}
	}
}
