package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostInScope(t *testing.T) {
	scope := []string{"*.example.test", "10.0.0.0/8"}
	exclusions := []string{"uat*.example.test", "*.uat*.example.test", "10.9.9.9"}
	cases := []struct {
		host string
		want bool
	}{
		{"example.test", false}, // *.example.test matches subdomains only, not the apex
		{"api.example.test", true},
		{"notexample.test", false},
		{"10.1.2.3", true},  // allowed by the 10.0.0.0/8 CIDR entry
		{"11.1.2.3", false}, // outside the CIDR
		{"other.org", false},
		{"uat.example.test", false},          // excluded despite matching *.example.test
		{"uat.api.example.test", false},      // wildcard exclusion matches multiple labels
		{"docs.api.uat.example.test", false}, // *.uat*. rule matches nested subdomains
		{"10.9.9.9", false},                  // excluded IP inside allowed CIDR
	}
	for _, c := range cases {
		if got := hostInScope(c.host, scope, exclusions); got != c.want {
			t.Errorf("hostInScope(%q) = %v, want %v", c.host, got, c.want)
		}
	}
	if hostInScope("api.strict.test", []string{"strict.test"}, nil) {
		t.Error("an exact host rule must not authorize its subdomains")
	}
	if hostInScope("github.com", []string{"source:https://github.com/ESA"}, nil) {
		t.Error("a source-code scope rule must not authorize generic web requests")
	}
	bracketed := map[string]string{"host": "[2001:db8::1]:8080"}
	argv := []string{"nmap", "[2001:db8::1]:8080"}
	if err := checkSafety(argv, bracketed, []string{"2001:db8::/32"}, nil); err != nil {
		t.Errorf("a bracketed IPv6 literal with a port must match its CIDR scope: %v", err)
	}
	if err := checkSafety(argv, bracketed, []string{"2001:db8::/32"}, []string{"[2001:db8::1]"}); err == nil ||
		!strings.Contains(err.Error(), "excluded by program rules") {
		t.Errorf("an excluded IPv6 address must stay excluded when written with brackets and a port: %v", err)
	}
}

func TestCheckSafetyBlocksIMDSAndOutOfScope(t *testing.T) {
	params := map[string]string{"domain": "169.254.169.254"}
	err := checkSafety([]string{"subfinder", "-d", "169.254.169.254"}, params, []string{"example.test"}, nil)
	if err == nil || !strings.Contains(err.Error(), "safety policy") {
		t.Fatalf("IMDS should be blocked, got %v", err)
	}
	params = map[string]string{"domain": "evil.example.org"}
	err = checkSafety([]string{"subfinder", "-d", "evil.example.org"}, params, []string{"example.test"}, nil)
	if err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("out-of-scope host should be blocked, got %v", err)
	}
}

func TestCheckSafetyRequiresScope(t *testing.T) {
	if err := checkSafety([]string{"whoami"}, map[string]string{}, nil, nil); err == nil {
		t.Fatal("empty scope must be rejected")
	}
}

func TestCheckSafetyBlocksExcludedHost(t *testing.T) {
	params := map[string]string{"url": "https://uat.reserveamerica.com/api"}
	err := checkSafety([]string{"curl", "https://uat.reserveamerica.com/api"}, params,
		[]string{"*.reserveamerica.com"}, []string{"uat*.reserveamerica.com"})
	if err == nil || !strings.Contains(err.Error(), "excluded by program rules") {
		t.Fatalf("excluded UAT host should be blocked, got %v", err)
	}
}

func TestWildcardHostRuleDoesNotIncludeApex(t *testing.T) {
	if hostMatchesRule("example.test", "*.example.test") {
		t.Fatal("wildcard scope must not include the apex host")
	}
	if !hostMatchesRule("api.example.test", "*.example.test") {
		t.Fatal("wildcard scope must include subdomains")
	}
}

func TestCheckSafetyRejectsUnsupportedSchemesAndRenderedOutOfScopeURL(t *testing.T) {
	for _, raw := range []string{"file:///etc/passwd", "gopher://example.test/", "ftp://example.test/"} {
		if err := checkSafety([]string{"curl", raw}, map[string]string{"url": raw}, []string{"example.test"}, nil); err == nil {
			t.Errorf("unsafe scheme accepted: %q", raw)
		}
	}

	err := checkSafety(
		[]string{"curl", "https://evil.example/"},
		map[string]string{"url": "https://api.example.test/"},
		[]string{"example.test"},
		nil,
	)
	if err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("out-of-scope rendered URL must be rejected, got %v", err)
	}
}

func TestCheckSafetyValidatesRenderedHostPorts(t *testing.T) {
	inScope := "https://api.example.test:8443/"
	if err := checkSafety(
		[]string{"curl", inScope},
		map[string]string{"url": inScope},
		[]string{"api.example.test:8443"},
		nil,
	); err != nil {
		t.Fatalf("explicitly scoped host:port rejected: %v", err)
	}

	outOfPort := "https://api.example.test/"
	if err := checkSafety(
		[]string{"curl", outOfPort},
		map[string]string{"url": outOfPort},
		[]string{"api.example.test:8443"},
		nil,
	); err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("unscoped default port should be rejected, got %v", err)
	}

	malformed := "https://api.example.test:bad/"
	if err := checkSafety(
		[]string{"curl", malformed},
		map[string]string{"url": malformed},
		[]string{"api.example.test"},
		nil,
	); err == nil {
		t.Fatal("malformed target port should be rejected")
	}
}

func TestCheckSafetyAllowsExplicitPassiveCTService(t *testing.T) {
	tool := toolByName(t, "curl-crtsh")
	params := map[string]string{"domain": "example.test"}
	argv, err := buildArgs(tool, params, &Task{}, Engagement{})
	if err != nil {
		t.Fatal(err)
	}
	if err := safetyForTool(tool.Name, "url", argv, params, []string{"example.test"}, nil); err != nil {
		t.Fatalf("explicit passive CT adapter should be allowed: %v", err)
	}
	if err := safetyForTool(tool.Name, "url", argv, params, []string{"example.test"}, []string{"crt.sh"}); err == nil {
		t.Fatal("program exclusion must still block the passive CT service")
	}
}

func TestCheckSafetyRejectsOutOfScopeHostHeader(t *testing.T) {
	err := checkSafety(
		[]string{"curl", "-H", "Host: evil.example", "https://api.example.test/"},
		map[string]string{"url": "https://api.example.test/"},
		[]string{"example.test"},
		nil,
	)
	if err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("out-of-scope Host header must be rejected, got %v", err)
	}
}

func TestCheckForbiddenArgClasses(t *testing.T) {
	for _, argv := range [][]string{
		{"curl", "http://169.254.169.254/latest/meta-data/"},
		{"curl", "http://metadata.google.internal/computeMetadata/v1/"},
		{"curl", "http://100.100.100.200/latest/meta-data/"},
		{"cat", "/etc/shadow"},
		{"cat", "/etc/passwd"},
		{"cat", "/home/z7/.ssh/id_rsa"},
		{"cat", "/home/z7/.aws/credentials"},
		{"nmap", "--max-rate", "100000", "host.test"},
		{"nmap", "-t5", "host.test"},
		{"nmap", "--risk=3", "host.test"},
		{"nuclei", "--batch", "-u", "https://host.test"},
		{"sqlmap", "-y", "-u", "https://host.test"},
		{"curl", "--csrf-token", "https://host.test"},
		{"curl", "--ignore-proxy", "https://host.test"},
		{"curl", "--resolve", "host.test:443:127.0.0.1"},
		{"curl", "--connect-to", "host.test:443:evil.test:443"},
		{"curl", "-x", "http://proxy.test:8080"},
		{"bash", "-c", "rm -rf /tmp/test"},
		{"bash", "-c", ":(){ :|:& };:"},
	} {
		if err := checkForbiddenArgs(argv); err == nil ||
			!strings.Contains(err.Error(), "safety policy") {
			t.Errorf("forbidden argv should be blocked: %v, got %v", argv, err)
		}
	}
	if err := checkForbiddenArgs([]string{"dig", "+short", "TXT", "example.test"}); err != nil {
		t.Fatalf("benign argv should be allowed: %v", err)
	}
}

func TestCappedWriterTruncation(t *testing.T) {
	w := &cappedWriter{max: 4}
	n, err := w.Write([]byte("abcdefgh"))
	if err != nil || n != 8 {
		t.Fatalf("Write must report full length: n=%d err=%v", n, err)
	}
	if w.String() != "abcd" || !w.truncated {
		t.Fatalf("expected truncated 4-byte buffer, got %q truncated=%t", w.String(), w.truncated)
	}
	exact := &cappedWriter{max: 4}
	if _, err := exact.Write([]byte("abcd")); err != nil {
		t.Fatal(err)
	}
	if exact.String() != "abcd" || exact.truncated {
		t.Fatalf("exact fill must not flag truncation: %q %t", exact.String(), exact.truncated)
	}
	empty := &cappedWriter{max: 0}
	if _, err := empty.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if empty.String() != "" || !empty.truncated {
		t.Fatalf("zero cap must drop all bytes: %q %t", empty.String(), empty.truncated)
	}
}

func TestHostFromValueNormalization(t *testing.T) {
	for _, c := range []struct{ input, want string }{
		{"https://www.ESA.int:8443/api", "www.esa.int"},
		{"https://user:pass@evil.test/path", "evil.test"},
		{"https://[2001:DB8::1]:8080/api", "2001:db8::1"},
		{"[2001:db8::1]:8080", "2001:db8::1"},
		{"[2001:db8::1]", "2001:db8::1"},
		{"10.0.0.5", "10.0.0.5"},
		{"", ""},
	} {
		if got := hostFromValue(c.input); got != c.want {
			t.Errorf("hostFromValue(%q) = %q, want %q", c.input, got, c.want)
		}
	}
}

func TestBuildArgs(t *testing.T) {
	tool := &ToolDef{Name: "subfinder", Binary: "subfinder", ArgsTemplate: []string{"-d", "{domain}", "-silent"}}
	eng := Engagement{}
	args, err := buildArgs(tool, map[string]string{"domain": "example.test"}, &Task{}, eng)
	if err != nil {
		t.Fatal(err)
	}
	want := "subfinder -d example.test -silent"
	if strings.Join(args, " ") != want {
		t.Fatalf("got %q, want %q", strings.Join(args, " "), want)
	}
	if _, err := buildArgs(tool, map[string]string{}, &Task{}, eng); err == nil {
		t.Fatal("missing placeholder must fail")
	}
}

func TestBuildArgsIdentifiedHTTPRequiresUsername(t *testing.T) {
	tool := &ToolDef{
		Name: "http-get-identified", Binary: "curl",
		ArgsTemplate: []string{"-A", "Intigriti-{username}", "-H", "X-Intigriti-Username: {username}", "{url}"},
	}
	params := map[string]string{"url": "https://www.reserveamerica.com/"}
	if _, err := buildArgs(tool, params, &Task{}, Engagement{}); err == nil ||
		!strings.Contains(err.Error(), "engagement username") {
		t.Fatalf("missing username should be blocked, got %v", err)
	}
	args, err := buildArgs(tool, params, &Task{}, Engagement{Username: "z7"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "Intigriti-z7") || !strings.Contains(joined, "X-Intigriti-Username: z7") {
		t.Fatalf("required headers missing from %q", joined)
	}
}

func TestBuildArgsIdentifiedHEADDoesNotFetchBody(t *testing.T) {
	tool := &ToolDef{
		Name: "http-head-identified", Binary: "curl",
		ArgsTemplate: []string{"-sS", "-I", "--max-time", "20", "-A", "Intigriti-{username}", "-H", "X-Intigriti-Username: {username}", "{url}"},
	}
	params := map[string]string{"url": "https://www.reserveamerica.com/"}
	if _, err := buildArgs(tool, params, &Task{}, Engagement{}); err == nil {
		t.Fatal("HEAD tool must also require an engagement username")
	}
	args, err := buildArgs(tool, params, &Task{}, Engagement{Username: "z7"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, " -I ") || strings.Contains(joined, " -i ") {
		t.Fatalf("HEAD tool must request headers only: %q", joined)
	}
}

func TestBuildArgsIdentifiedGETStatusDoesNotDisplayBody(t *testing.T) {
	tool := &ToolDef{
		Name: "http-get-status-identified", Binary: "curl",
		ArgsTemplate: []string{"-sS", "-I", "-X", "GET", "--max-time", "20", "-A", "Intigriti-{username}", "-H", "X-Intigriti-Username: {username}", "{url}"},
	}
	params := map[string]string{"url": "https://www.reserveamerica.com/"}
	if _, err := buildArgs(tool, params, &Task{}, Engagement{}); err == nil {
		t.Fatal("GET-status tool must also require an engagement username")
	}
	args, err := buildArgs(tool, params, &Task{}, Engagement{Username: "z7"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, " -I -X GET ") || strings.Contains(joined, " -i ") {
		t.Fatalf("GET-status tool must request headers only: %q", joined)
	}
}

func TestDNSTXTAdapterIsScopeBound(t *testing.T) {
	var tool *ToolDef
	for _, candidate := range defaultTools() {
		if candidate.Name == "dns-txt" {
			tool = candidate
			break
		}
	}
	if tool == nil {
		t.Fatal("dns-txt tool not registered")
	}
	if tool.Binary != "dig" || tool.NeedsApproval || !tool.Enabled {
		t.Fatalf("dns-txt adapter must be enabled, low risk and argv-only: %+v", tool)
	}
	params := map[string]string{"domain": "esa.int"}
	args, err := buildArgs(tool, params, &Task{}, Engagement{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(args, " "), "dig +short TXT esa.int"; got != want {
		t.Fatalf("unexpected dns-txt argv: %q, want %q", got, want)
	}
	if err := checkSafety(args, params, []string{"esa.int"}, nil); err != nil {
		t.Fatalf("in-scope TXT lookup rejected: %v", err)
	}
	for _, c := range []struct{ domain, wantErr string }{
		{"third.party.test", "out of scope"},
		{"169.254.169.254", "safety policy"},
	} {
		p := map[string]string{"domain": c.domain}
		argv := []string{"dig", "+short", "TXT", c.domain}
		err := checkSafety(argv, p, []string{"esa.int"}, nil)
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("dns-txt %q: expected error containing %q, got %v", c.domain, c.wantErr, err)
		}
	}
}

func TestIdentifiedJSONGETAdapter(t *testing.T) {
	var tool *ToolDef
	for _, candidate := range defaultTools() {
		if candidate.Name == "http-get-identified-json" {
			tool = candidate
			break
		}
	}
	if tool == nil {
		t.Fatal("http-get-identified-json tool not registered")
	}
	if tool.Binary != "curl" || tool.NeedsApproval || !tool.Enabled {
		t.Fatalf("JSON GET adapter must be enabled, low risk and argv-only: %+v", tool)
	}
	params := map[string]string{"url": "https://www.esa.int/api"}
	if _, err := buildArgs(tool, params, &Task{}, Engagement{}); err == nil ||
		!strings.Contains(err.Error(), "engagement username") {
		t.Fatalf("JSON GET must require an engagement username, got %v", err)
	}
	args, err := buildArgs(tool, params, &Task{}, Engagement{Username: "z7"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-A Intigriti-z7", "-H X-Intigriti-Username: z7", "-H Accept: application/json",
		"--max-time 20", "https://www.esa.int/api",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("JSON GET argv missing %q: %s", want, joined)
		}
	}
	if err := checkSafety(args, params, []string{"www.esa.int"}, nil); err != nil {
		t.Fatalf("in-scope JSON GET rejected: %v", err)
	}
	if err := checkSafety(args, map[string]string{"url": "https://third.party.test/api"},
		[]string{"www.esa.int"}, nil); err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("out-of-scope JSON GET should be blocked, got %v", err)
	}
}

func TestBundledCSPAndSpikeeTools(t *testing.T) {
	bundled := defaultTools()
	byName := make(map[string]*ToolDef, len(bundled))
	for _, tool := range bundled {
		byName[tool.Name] = tool
	}
	csprecon := byName["csprecon"]
	if csprecon == nil || csprecon.Binary != "csprecon" || !csprecon.NeedsApproval || !csprecon.Enabled {
		t.Fatalf("csprecon adapter missing or unsafe: %+v", csprecon)
	}
	joined := strings.Join(csprecon.ArgsTemplate, " ")
	if !strings.Contains(joined, "-rl 5") || !strings.Contains(joined, "-s") {
		t.Fatalf("csprecon must stay rate-limited and silent: %q", joined)
	}
	if strings.Contains(joined, "-b") || strings.Contains(joined, "-bf") {
		t.Fatalf("csprecon must not fetch the external CSP-bypass gadget dataset: %q", joined)
	}
	spikee := byName["spikee-generate"]
	if spikee == nil || spikee.Binary != "spikee" || !spikee.NeedsApproval || !spikee.Enabled {
		t.Fatalf("spikee-generate adapter missing or unsafe: %+v", spikee)
	}
	if spikee.ArgsTemplate[0] != "generate" || strings.Contains(strings.Join(spikee.ArgsTemplate, " "), " test ") {
		t.Fatalf("only local dataset generation may be exposed: %v", spikee.ArgsTemplate)
	}
}

func TestBuildArgsCSPReconRateLimitedAndScoped(t *testing.T) {
	var tool *ToolDef
	for _, candidate := range defaultTools() {
		if candidate.Name == "csprecon" {
			tool = candidate
			break
		}
	}
	if tool == nil {
		t.Fatal("csprecon tool not registered")
	}
	params := map[string]string{"url": "https://www.esa.int/"}
	args, err := buildArgs(tool, params, &Task{}, Engagement{Username: "z7"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-u https://www.esa.int/ -rl 5 -s") {
		t.Fatalf("unexpected csprecon argv: %q", joined)
	}
	if err := checkSafety(args, params, []string{"www.esa.int"}, nil); err != nil {
		t.Fatalf("in-scope URL should be allowed: %v", err)
	}
	if err := checkSafety(args, map[string]string{"url": "https://third.party.test/"},
		[]string{"www.esa.int"}, nil); err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("out-of-scope URL should be blocked, got %v", err)
	}
}

func TestBuildArgsSpikeeGenerateRestricted(t *testing.T) {
	var tool *ToolDef
	for _, candidate := range defaultTools() {
		if candidate.Name == "spikee-generate" {
			tool = candidate
			break
		}
	}
	if tool == nil {
		t.Fatal("spikee-generate tool not registered")
	}
	for _, format := range []string{"user-input", "full-prompt", "burp", "document"} {
		args, err := buildArgs(tool, map[string]string{
			"seedfolder": "datasets/seeds-cybersec-2026-01",
			"format":     format,
		}, &Task{Kind: "model"}, Engagement{})
		if err != nil {
			t.Fatalf("format %q should be allowed: %v", format, err)
		}
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "generate --seed-folder datasets/seeds-cybersec-2026-01 --format "+format) {
			t.Fatalf("unexpected spikee argv for %q: %q", format, joined)
		}
	}
	if _, err := buildArgs(tool, map[string]string{
		"seedfolder": "datasets/seeds-cybersec-2026-01", "format": "test",
	}, &Task{Kind: "model"}, Engagement{}); err == nil {
		t.Fatal("spikee test format must be rejected")
	}
	if _, err := buildArgs(tool, map[string]string{"format": "burp"},
		&Task{Kind: "model"}, Engagement{}); err == nil {
		t.Fatal("missing seedfolder must be rejected")
	}
	unsafe := map[string]string{"seedfolder": "/etc/passwd", "format": "burp"}
	argv := []string{"spikee", "generate", "--seed-folder", "/etc/passwd", "--format", "burp"}
	if err := checkLocalSafety(argv, unsafe, []string{"model:local-llm"}); err == nil ||
		!strings.Contains(err.Error(), "safety policy") {
		t.Fatalf("unsafe seed folder should be blocked, got %v", err)
	}
	if err := checkSafety(argv, unsafe, []string{"www.esa.int"}, nil); err == nil ||
		!strings.Contains(err.Error(), "safety policy") {
		t.Fatalf("unsafe seed folder must be blocked on web tasks too, got %v", err)
	}
}

func TestCSPReconOutputStaysOutOfAssetGraph(t *testing.T) {
	st := &State{}
	task := &Task{ID: "task-test", Target: "https://www.esa.int/", Kind: "url", Scope: []string{"www.esa.int"}}
	output := "cdn.third-party.test\napi.trusted.test\n"
	added := ingestOutput(st, task, "csprecon", output,
		map[string]string{"url": "https://www.esa.int/"}, nil, []string{"www.esa.int"})
	if added != 0 || len(st.Assets) != 0 {
		t.Fatalf("CSP trust domains must not become assets: added=%d assets=%d", added, len(st.Assets))
	}
	if len(task.Notes) != 1 || !strings.Contains(task.Notes[0].Body, "cdn.third-party.test") {
		t.Fatalf("CSP output should be recorded as a research note: %+v", task.Notes)
	}
}

func TestBuildArgsCustomHeaderSafety(t *testing.T) {
	tool := &ToolDef{
		Name: "http-get-identified-custom", Binary: "curl",
		ArgsTemplate: []string{"-H", "{header}", "{url}"},
	}
	eng := Engagement{Username: "z7"}
	args, err := buildArgs(tool, map[string]string{
		"header": "Origin: https://example.test",
		"url":    "https://www.reserveamerica.com/",
	}, &Task{}, eng)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(args, " ") != "curl -H Origin: https://example.test https://www.reserveamerica.com/" {
		t.Fatalf("unexpected args %q", args)
	}
	for _, bad := range []string{
		"Host: evil.test",
		"X-Test: @/etc/passwd",
		"X-Test: value\r\nX-Evil: 1",
		"not-a-header",
	} {
		if _, err := buildArgs(tool, map[string]string{"header": bad, "url": "https://www.reserveamerica.com/"},
			&Task{}, eng); err == nil {
			t.Errorf("unsafe header %q should be blocked", bad)
		}
	}
	tool.ArgsTemplate = []string{"-H", "{header1}", "-H", "{header2}", "{url}"}
	args, err = buildArgs(tool, map[string]string{
		"header1": "Origin: https://example.test",
		"header2": "X-Requested-With: XMLHttpRequest",
		"url":     "https://www.reserveamerica.com/",
	}, &Task{}, eng)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, " "), "X-Requested-With: XMLHttpRequest") {
		t.Fatalf("second header missing from %q", args)
	}
	tool.ArgsTemplate = []string{"-X", "OPTIONS", "-H", "{header1}", "-H", "{header2}", "-H", "{header3}", "{url}"}
	args, err = buildArgs(tool, map[string]string{
		"header1": "Origin: https://example.test",
		"header2": "Access-Control-Request-Method: GET",
		"header3": "Access-Control-Request-Headers: api-key",
		"url":     "https://www.reserveamerica.com/",
	}, &Task{}, eng)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, " "), "Access-Control-Request-Headers: api-key") {
		t.Fatalf("third header missing from %q", args)
	}
}

func TestMergeBundledToolsRefreshesStaleState(t *testing.T) {
	existing := []*ToolDef{
		{Name: "http-get-identified", Binary: "curl", ArgsTemplate: []string{"-sS", "{url}"}, Enabled: false},
		{Name: "operator-custom", Binary: "python3", ArgsTemplate: []string{"-c", "print(1)"}, Enabled: true},
	}
	bundled := []*ToolDef{
		{Name: "http-get-identified", Binary: "curl", ArgsTemplate: []string{"-A", "Intigriti-{username}", "{url}"}, Enabled: true},
		{Name: "http-get-identified-custom2", Binary: "curl", ArgsTemplate: []string{"-H", "{header1}", "{url}"}, Enabled: true},
	}
	got := mergeBundledTools(existing, bundled)
	if len(got) != 3 {
		t.Fatalf("got %d tools, want 3", len(got))
	}
	var updated *ToolDef
	for _, tool := range got {
		if tool.Name == "http-get-identified" {
			updated = tool
		}
	}
	if updated == nil || len(updated.ArgsTemplate) != 3 {
		t.Fatalf("bundled tool definition was not refreshed: %+v", updated)
	}
	if updated.Enabled {
		t.Fatal("operator disabled state should be preserved")
	}
	foundCustom := false
	for _, tool := range got {
		if tool.Name == "operator-custom" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatal("operator-added tool was dropped")
	}
}

func TestAspiraPresetLoads(t *testing.T) {
	b, err := programsFS.ReadFile("programs/aspira-vdp.json")
	if err != nil {
		t.Fatal(err)
	}
	var eng Engagement
	if err := json.Unmarshal(b, &eng); err != nil {
		t.Fatal(err)
	}
	if eng.MaxRPS != 10 {
		t.Fatalf("preset maxRps = %d, want 10", eng.MaxRPS)
	}
	if eng.Headers["User-Agent"] != "Intigriti-{username}" || eng.Headers["X-Intigriti-Username"] != "{username}" {
		t.Fatalf("preset is missing required identification headers: %v", eng.Headers)
	}
	has := func(list []string, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}
	apiScope := false
	for _, v := range eng.Scope {
		if hostFromValue(v) == "psapi-rest.reserveamerica.com" {
			apiScope = true
		}
	}
	if !has(eng.Scope, "*.reserveamerica.com") || !apiScope {
		t.Fatalf("preset scope is incomplete: %v", eng.Scope)
	}
	if !has(eng.Exclusions, "uat*.reserveamerica.com") || !has(eng.Exclusions, "*orms*.reserveamerica.com") ||
		!has(eng.Exclusions, "*nonprod*.reserveamerica.com") ||
		!has(eng.Exclusions, "*.dev*.reserveamerica.com") || !has(eng.Exclusions, "*.qa*.reserveamerica.com") {
		t.Fatalf("preset exclusions are incomplete: %v", eng.Exclusions)
	}
	for _, host := range []string{
		"chub.api.dev.reserveamerica.com",
		"data.api.qa.reserveamerica.com",
		"docs.api.uat.reserveamerica.com",
		"www.nonprod.dataloader.reserveamerica.com",
		"2a57j78lztda5joakq20jlljwrivtpe.green.ven.dev.reserveamerica.com",
	} {
		if !hostExcluded(host, eng.Exclusions) {
			t.Errorf("preset should exclude %s", host)
		}
	}
}

func TestFlexportPresetEnablesHardMode(t *testing.T) {
	b, err := programsFS.ReadFile("programs/flexport-vdp.json")
	if err != nil {
		t.Fatal(err)
	}
	var eng Engagement
	if err := json.Unmarshal(b, &eng); err != nil {
		t.Fatal(err)
	}
	if !eng.HardMode {
		t.Fatal("flexport preset must enable hard mode")
	}
	if eng.MinRationale < 20 {
		t.Fatalf("min rationale = %d, want >= 20", eng.MinRationale)
	}
	if eng.MaxRPS > 5 {
		t.Fatalf("maxRps = %d, want <= 5", eng.MaxRPS)
	}
	want := []string{"*.flexport.com", "*.transmissionapp.com", "*.deliverr.com", "*.convoy.com"}
	for _, scope := range want {
		found := false
		for _, v := range eng.Scope {
			if v == scope {
				found = true
			}
		}
		if !found {
			t.Errorf("preset scope is missing %s", scope)
		}
	}
	if !hostExcluded("developers.flexport.com", eng.Exclusions) {
		t.Fatal("preset must exclude the self-registration forum")
	}
}

func TestCredentialVaultRedactionAndPlaceholders(t *testing.T) {
	v := &CredentialVault{values: map[string]string{
		"bpost_user": "ETR_PRO_TEST", "bpost_pass": "Test1234@1",
		"bpost_session": "JSESSIONID=abc123; XSRF-TOKEN=xyz789",
	}}
	old := vaultForRedaction
	vaultForRedaction = v
	defer func() { vaultForRedaction = old }()

	raw := "POST password=Test1234@1\nSet-Cookie: JSESSIONID=abc123; XSRF-TOKEN=xyz789\nAuthorization: Bearer abc"
	red := redactSecrets(raw)
	for _, secret := range []string{"Test1234@1", "abc123", "xyz789"} {
		if strings.Contains(red, secret) {
			t.Errorf("secret %q leaked into redacted text: %s", secret, red)
		}
	}
	if !strings.Contains(red, "[redacted:bpost_pass]") || !strings.Contains(red, "Set-Cookie: [redacted]") {
		t.Fatalf("redaction markers missing: %s", red)
	}

	argv, err := expandAuth([]string{"curl", "-H", "Cookie: {auth:bpost_session}", "-d", "user={auth:bpost_user}&pass={auth:bpost_pass}"}, v)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "JSESSIONID=abc123") || !strings.Contains(joined, "Test1234@1") {
		t.Fatalf("vault placeholders were not expanded: %s", joined)
	}
	if _, err := expandAuth([]string{"curl", "-H", "Cookie: {auth:missing}"}, v); err == nil {
		t.Fatal("missing credential must fail at execution time")
	}
}

func TestBuildArgsRejectsUnsafeBody(t *testing.T) {
	tool := &ToolDef{Name: "http-post-form-session", Binary: "curl", ArgsTemplate: []string{"--data-binary", "{body}", "{url}"}}
	for _, bad := range []string{"@/etc/passwd", "a=b\r\nX-Evil: 1"} {
		if _, err := buildArgs(tool, map[string]string{"body": bad, "url": "https://etracker.bpost.cloud/pro/"}, &Task{}, Engagement{}); err == nil {
			t.Errorf("unsafe body %q should be blocked", bad)
		}
	}
	if _, err := buildArgs(tool, map[string]string{"body": "a=b&c=d", "url": "https://etracker.bpost.cloud/pro/"}, &Task{}, Engagement{}); err != nil {
		t.Fatalf("valid body rejected: %v", err)
	}
}

func TestBpostPresetLoads(t *testing.T) {
	b, err := programsFS.ReadFile("programs/bpost-etracker-vdp.json")
	if err != nil {
		t.Fatal(err)
	}
	var eng Engagement
	if err := json.Unmarshal(b, &eng); err != nil {
		t.Fatal(err)
	}
	if eng.Program != "bpost e-tracker VDP" {
		t.Fatalf("unexpected program name: %q", eng.Program)
	}
	if !eng.HardMode || eng.MinRationale < 20 || eng.MaxRPS > 5 {
		t.Fatalf("bpost preset must enable hard mode: %+v", eng)
	}
	if len(eng.Scope) != 1 || hostFromValue(eng.Scope[0]) != "etracker.bpost.cloud" {
		t.Fatalf("bpost scope must be the single production asset: %v", eng.Scope)
	}
	if hostInScope("uat.etracker.bpost.cloud", eng.Scope, eng.Exclusions) {
		t.Fatal("preset must not allow non-production hosts")
	}
	if strings.Contains(string(b), "Test1234@1") || strings.Contains(string(b), "ETR_PRO_TEST") {
		t.Fatal("credentials must not be stored in the preset")
	}
}

func TestUniversalTargetClassification(t *testing.T) {
	cases := []struct {
		input string
		kind  string
		scope string
	}{
		{"https://app.example.test/path", "url", "app.example.test"},
		{"*.example.test", "wildcard", "*.example.test"},
		{"api.example.test", "domain", "api.example.test"},
		{"10.0.0.1", "ip", "10.0.0.1"},
		{"10.0.0.0/8", "cidr", "10.0.0.0/8"},
		{"./app.apk", "android", "local:android"},
		{"./app.ipa", "ios", "local:ios"},
		{"adb:SERIAL123", "device", "local:device:android"},
		{"ios-device:UDID123", "device", "local:device:ios"},
		{"/home/z7/repo", "source", "local:source"},
		{"https://github.com/ESA", "source", "source:https://github.com/ESA"},
		{"source:https://github.com/ESA", "source", "source:https://github.com/ESA"},
		{"ai:https://host.example.test/v1/chat/completions", "ai", "host.example.test"},
		{"model:openai/gpt-4o", "model", "model:openai/gpt-4o"},
		{"other:lab-console", "other", "manual:lab-console"},
	}
	for _, c := range cases {
		info, err := classifyTarget(c.input)
		if err != nil {
			t.Fatalf("classifyTarget(%q): %v", c.input, err)
		}
		if info.Kind != c.kind {
			t.Errorf("classifyTarget(%q).Kind = %q, want %q", c.input, info.Kind, c.kind)
		}
		if len(info.Scope) == 0 || info.Scope[0] != c.scope {
			t.Errorf("classifyTarget(%q).Scope = %v, want first %q", c.input, info.Scope, c.scope)
		}
	}
	if _, err := classifyTarget("not a target"); err == nil {
		t.Fatal("unrecognized target should be rejected")
	}
}

func TestTargetPlaybooksUseRegisteredTools(t *testing.T) {
	registered := map[string]bool{}
	for _, tool := range defaultTools() {
		registered[tool.Name] = true
	}
	inputs := []string{
		"https://example.test/", "*.example.test", "10.0.0.0/8",
		"./app.apk", "./app.ipa", "adb:SERIAL123", "ios-device:UDID123",
		"/home/z7/repo", "https://github.com/ESA/ESA-Website", "ai:https://host.example.test/v1/chat/completions",
	}
	for _, input := range inputs {
		info, err := classifyTarget(input)
		if err != nil {
			t.Fatalf("classifyTarget(%q): %v", input, err)
		}
		if len(info.Playbook) == 0 {
			t.Errorf("classifyTarget(%q) returned no playbook", input)
		}
		for _, plan := range info.Playbook {
			if !registered[plan.Tool] {
				t.Errorf("playbook for %q references unregistered tool %q", input, plan.Tool)
			}
			if len(plan.Rationale) < 20 {
				t.Errorf("playbook rationale too short for hard mode: %q", plan.Rationale)
			}
		}
	}
}

func TestSourceURLPlaybookRequiresRepository(t *testing.T) {
	org, err := classifyTarget("https://github.com/ESA")
	if err != nil {
		t.Fatal(err)
	}
	if org.Kind != "source" || len(org.Playbook) != 0 {
		t.Fatalf("organization URL must classify as source with no automatic Git playbook: kind=%q playbook=%v", org.Kind, org.Playbook)
	}
	repo, err := classifyTarget("https://github.com/ESA/ESA-Website")
	if err != nil {
		t.Fatal(err)
	}
	if repo.Kind != "source" || len(repo.Playbook) != 1 || repo.Playbook[0].Tool != "repo-ls-remote" {
		t.Fatalf("repository URL must offer a read-only Git playbook: kind=%q playbook=%v", repo.Kind, repo.Playbook)
	}
}

func TestRepoRawFileIsScopeBound(t *testing.T) {
	tool := &ToolDef{
		Name: "repo-raw-file", Binary: "curl",
		ArgsTemplate: []string{"-sS", "{rawurl}"}, Enabled: true,
	}
	scope := []string{"source:https://github.com/ESA"}
	sourceTask := &Task{Kind: "source", Scope: scope}
	params := map[string]string{"url": "https://github.com/ESA/ESA-Website", "repoPath": ".github/workflows/ci.yml"}
	args, err := buildArgs(tool, params, sourceTask, Engagement{Username: "z7"})
	if err != nil {
		t.Fatal(err)
	}
	want := "https://raw.githubusercontent.com/ESA/ESA-Website/HEAD/.github/workflows/ci.yml"
	if args[len(args)-1] != want {
		t.Fatalf("unexpected raw file URL: %s", args[len(args)-1])
	}
	if err := checkLocalSafety(args, params, scope); err != nil {
		t.Fatalf("valid source file rejected: %v", err)
	}
	for _, bad := range []map[string]string{
		{"url": "https://github.com/ESA/ESA-Website", "repoPath": "../../etc/passwd"},
		{"url": "https://github.com/other/repo", "repoPath": "README.md"},
		{"url": "https://github.com/ESA", "repoPath": "README.md"},
	} {
		if _, err := buildArgs(tool, bad, sourceTask, Engagement{Username: "z7"}); err == nil {
			t.Errorf("unsafe source file params accepted: %v", bad)
		}
	}
	if err := checkSourceURL("https://github.com/other/repo", scope); err == nil {
		t.Fatal("out-of-scope repository accepted")
	}
}

func TestLocalTargetSafety(t *testing.T) {
	scope := []string{"local:android"}
	good := map[string]string{"path": "/home/z7/test.apk", "outdir": "/tmp/opencode/aegis-apk"}
	if err := checkLocalSafety([]string{"apktool", "d", "-o", "/tmp/opencode/aegis-apk", "/home/z7/test.apk"}, good, scope); err != nil {
		t.Fatalf("valid local target rejected: %v", err)
	}
	for _, bad := range []map[string]string{
		{"path": "/etc/passwd"},
		{"path": "/home/z7/../../etc/passwd"},
		{"path": "/home/z7/.ssh/id_rsa"},
		{"device": "serial;rm -rf /"},
		{"model": "name\ninjection"},
	} {
		if err := checkLocalSafety([]string{"file", bad["path"]}, bad, scope); err == nil {
			t.Errorf("unsafe local params accepted: %v", bad)
		}
	}
	if err := checkLocalSafety([]string{"file", "/tmp/a"}, map[string]string{"path": "/tmp/a"}, nil); err == nil {
		t.Fatal("local target without scope must be rejected")
	}
}

func TestSourceURLSafety(t *testing.T) {
	scope := []string{"source:https://github.com/ESA"}
	good := map[string]string{"url": "https://github.com/ESA/ESA-Website"}
	if err := checkLocalSafety([]string{"git", "ls-remote", good["url"]}, good, scope); err != nil {
		t.Fatalf("in-scope source repo rejected: %v", err)
	}
	for _, bad := range []map[string]string{
		{"url": "https://github.com/other-org/repo"},
		{"url": "http://github.com/ESA/repo"},
		{"url": "https://github.com/ESA/repo?x=1"},
		{"url": "https://evil.test/ESA/repo"},
	} {
		if err := checkLocalSafety([]string{"git", "ls-remote", bad["url"]}, bad, scope); err == nil {
			t.Errorf("unsafe source URL accepted: %v", bad)
		}
	}
}

func TestSafetyForTaskDispatch(t *testing.T) {
	if err := safetyForTask("android", []string{"file", "/home/z7/app.apk"},
		map[string]string{"path": "/home/z7/app.apk"}, []string{"local:android"}, nil); err != nil {
		t.Fatalf("local android safety failed: %v", err)
	}
	if err := safetyForTask("url", []string{"curl", "https://evil.test/"},
		map[string]string{"url": "https://evil.test/"}, []string{"example.test"}, nil); err == nil {
		t.Fatal("network target outside scope must be rejected")
	}
}

func TestBrowserDomToolRegistered(t *testing.T) {
	var found bool
	for _, tool := range defaultTools() {
		if tool.Name != "browser-dom" {
			continue
		}
		found = true
		if tool.Binary != "chromium" || !tool.Enabled {
			t.Fatalf("browser-dom must be an enabled chromium tool: %+v", tool)
		}
		joined := strings.Join(tool.ArgsTemplate, " ")
		if !strings.Contains(joined, "--headless") || !strings.Contains(joined, "{url}") {
			t.Fatalf("browser-dom template must render a URL headlessly: %s", joined)
		}
		if strings.Contains(joined, "{header") || strings.Contains(joined, "{body}") {
			t.Fatal("browser-dom must not accept arbitrary headers or bodies")
		}
	}
	if !found {
		t.Fatal("browser-dom tool missing from tools.json")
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

func hasLink(st *State, kind, value, link string) bool {
	for _, a := range st.Assets {
		if a.Type == kind && a.Value == value {
			for _, l := range a.Links {
				if l == link {
					return true
				}
			}
		}
	}
	return false
}

func TestIngestOutputAssets(t *testing.T) {
	st := &State{}
	task := &Task{ID: "task_test"}
	nmap := "Nmap scan report for lab.example.test\n80/tcp open http\n" +
		"Nmap scan report for 10.0.0.5\n443/tcp open https\n"
	ingestOutput(st, task, "nmap-lab", nmap, map[string]string{"host": "lab.example.test"}, nil, []string{"lab.example.test"})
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
	ingestOutput(st, task, "curl-crtsh", crt, map[string]string{"domain": "example.test"}, nil, []string{"example.test"})
	for _, name := range []string{"api.example.test", "www.example.test", "cdn.example.test"} {
		if !hasAsset(st, "domain", name) {
			t.Errorf("missing crt.sh domain %s", name)
		}
		if !hasLink(st, "domain", name, "example.test") {
			t.Errorf("crt.sh domain %s is not linked to example.test", name)
		}
	}
}

func TestIngestLocalToolDoesNotCreateAsset(t *testing.T) {
	st := &State{}
	task := &Task{ID: "task_test", Target: "lab.example.test"}
	ingestOutput(st, task, "whoami", "z7\n", nil, nil, nil)
	if len(st.Assets) != 0 {
		t.Fatalf("local tools must not create assets, got %v", st.Assets)
	}
}

func TestIngestWebOutputOnlyAddsInScopeBodyURLs(t *testing.T) {
	st := &State{}
	task := &Task{ID: "task_test"}
	out := "HTTP/2 400 \r\ndate: Fri, 27 Nov 2026 19:04:55 GMT\r\n" +
		"access-control-allow-origin: https://evil.example\r\n\r\n" +
		`{"message":"Please provide an API Key","docs":"https://www.reserveamerica.com/help"}`
	ingestOutput(st, task, "http-get-identified", out,
		map[string]string{"url": "https://data.api.reserveamerica.com/"}, nil,
		[]string{"*.reserveamerica.com"})
	if hasAsset(st, "site", "https://evil.example") {
		t.Fatal("reflected Origin header must not become an asset")
	}
	if !hasAsset(st, "site", "https://www.reserveamerica.com/help") {
		t.Fatal("in-scope URL from response body should be ingested")
	}
}

func TestIngestSkipsExcludedAssets(t *testing.T) {
	st := &State{}
	task := &Task{ID: "task_test"}
	crt := `[{"common_name":"www.nonprod.dataloader.reserveamerica.com","name_value":"api.reserveamerica.com"}]`
	ingestOutput(st, task, "curl-crtsh", crt, map[string]string{"domain": "reserveamerica.com"},
		[]string{"*nonprod*.reserveamerica.com"}, []string{"*.reserveamerica.com"})
	if hasAsset(st, "domain", "www.nonprod.dataloader.reserveamerica.com") {
		t.Fatal("excluded nonprod host must not become an asset")
	}
	if !hasAsset(st, "domain", "api.reserveamerica.com") {
		t.Fatal("in-scope CT name should still be ingested")
	}
	foundNote := false
	for _, n := range task.Notes {
		if strings.Contains(n.Body, "skipped because they match program exclusions") {
			foundNote = true
		}
	}
	if !foundNote {
		t.Fatal("skipped assets should be recorded as a limitation note")
	}
}

func TestToolOutputArtifactSanitizesIDs(t *testing.T) {
	dir := t.TempDir()
	s := &Store{path: filepath.Join(dir, "state.json")}
	path, err := s.saveOutputArtifact("../task/../../approval", "a:b*c", "full output")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(filepath.Dir(path)) != dir {
		t.Fatalf("artifact escaped state directory: %s", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "full output" {
		t.Fatalf("unexpected artifact content: %q", b)
	}
	if safeArtifactID("") != "unknown" {
		t.Fatal("empty ID must not produce an empty filename")
	}
}

func TestIngestDigLinksIPAndCNAME(t *testing.T) {
	st := &State{}
	task := &Task{ID: "task_test"}
	out := "a1us.aspiraconnect.com.\n75.2.13.209\n99.83.156.100\n"
	ingestOutput(st, task, "dig", out, map[string]string{"domain": "psapi-rest.reserveamerica.com"}, nil,
		[]string{"*.reserveamerica.com"})

	for _, name := range []string{"psapi-rest.reserveamerica.com", "a1us.aspiraconnect.com"} {
		if !hasAsset(st, "domain", name) {
			t.Errorf("missing domain %s", name)
		}
	}
	for _, ip := range []string{"75.2.13.209", "99.83.156.100"} {
		if !hasAsset(st, "ip", ip) {
			t.Errorf("missing IP %s", ip)
		}
		if hasAsset(st, "domain", ip) {
			t.Errorf("IP %s was incorrectly added as a domain", ip)
		}
		if !hasLink(st, "ip", ip, "psapi-rest.reserveamerica.com") {
			t.Errorf("IP %s is not linked to queried domain", ip)
		}
	}
}
