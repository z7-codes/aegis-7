package main

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

func TestScopeCheckGoldenTable(t *testing.T) {
	oldLog := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(oldLog)

	tests := []struct {
		name       string
		scope      string
		target     string
		wantDenied bool
		wantReason string
	}{
		{name: "empty scope is default deny", scope: "", target: "https://example.com/x", wantDenied: true, wantReason: "empty scope is default-deny"},
		{name: "exact host", scope: "allow host example.com", target: "https://example.com/x"},
		{name: "wildcard subdomain", scope: "*.example.com", target: "http://a.example.com/"},
		{name: "wildcard nested subdomain", scope: "*.example.com", target: "http://a.b.example.com/"},
		{name: "wildcard excludes apex", scope: "*.example.com", target: "https://example.com/", wantDenied: true, wantReason: "not allowlisted"},
		{name: "wildcard excludes suffix confusion", scope: "*.example.com", target: "https://notexample.com/", wantDenied: true, wantReason: "not allowlisted"},
		{name: "case and trailing dot normalisation", scope: "Allow Host EXAMPLE.COM.", target: "https://EXAMPLE.com./", wantReason: ""},
		{name: "IDN punycode normalisation", scope: "allow host bücher.example", target: "https://xn--bcher-kva.example/"},
		{name: "CIDR interior", scope: "allow 10.0.0.0/24", target: "http://10.0.0.5/"},
		{name: "CIDR lower boundary", scope: "allow 10.0.0.0/24", target: "http://10.0.0.0/"},
		{name: "CIDR upper boundary", scope: "allow 10.0.0.0/24", target: "http://10.0.0.255/"},
		{name: "CIDR just outside", scope: "allow 10.0.0.0/24", target: "http://10.0.1.1/", wantDenied: true, wantReason: "not allowlisted"},
		{name: "port allowlist permits", scope: "allow host example.com\nallow port 8443", target: "https://example.com:8443/"},
		{name: "port allowlist denies default port", scope: "allow host example.com\nallow port 8443", target: "https://example.com/", wantDenied: true, wantReason: "port 443 not allowed"},
		{name: "host rule with port denies other port", scope: "allow host example.com:8443", target: "https://example.com/", wantDenied: true, wantReason: "not allowlisted"},
		{name: "deny path", scope: "allow host example.com\ndeny path /admin", target: "https://example.com/admin/panel", wantDenied: true, wantReason: "denied path"},
		{name: "deny path respects segment boundary", scope: "allow host example.com\ndeny path /admin", target: "https://example.com/administrator"},
		{name: "deny regex", scope: "allow host example.com\ndeny regex (?i)(?:^|/)\\.git(?:/|$)", target: "https://example.com/.git/config", wantDenied: true, wantReason: "denied by regex"},
		{name: "deny regex does not match github", scope: "allow host example.com\ndeny regex (?i)(?:^|/)\\.git(?:/|$)", target: "https://example.com/public/.github"},
		{name: "unsupported scheme", scope: "allow host example.com", target: "file:///etc/passwd", wantDenied: true, wantReason: "unsupported scheme"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := ParseScope(strings.NewReader(tc.scope))
			if err != nil {
				t.Fatalf("ParseScope: %v", err)
			}
			err = s.Check(mustParseURL(t, tc.target))
			if tc.wantDenied {
				if err == nil {
					t.Fatal("expected out-of-scope rejection, got nil")
				}
				if !errors.Is(err, ErrOutOfScope) {
					t.Fatalf("expected ErrOutOfScope, got %v", err)
				}
				if tc.wantReason != "" && !strings.Contains(err.Error(), tc.wantReason) {
					t.Fatalf("error %q does not contain reason %q", err, tc.wantReason)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected in-scope URL, got %v", err)
			}
		})
	}
}

func TestParseScopeDirectives(t *testing.T) {
	src := `# comment
allow host example.com:8443
allow 10.0.0.0/24
allow port 443, 8443
deny path /admin
deny regex (?i)secret
`
	s, err := ParseScope(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	if len(s.AllowHosts) != 2 || len(s.AllowPorts) != 2 || len(s.DenyPaths) != 1 || len(s.DenyRegex) != 1 {
		t.Fatalf("unexpected scope: %+v", s)
	}
	if s.AllowPorts[0] != 443 || s.AllowPorts[1] != 8443 {
		t.Fatalf("unexpected ports: %v", s.AllowPorts)
	}
	if _, err := ParseScope(strings.NewReader("deny regex [")); err == nil {
		t.Fatal("expected invalid regex to fail parsing")
	}
}

func TestPunycodeKnownVector(t *testing.T) {
	if got := punycodeEncode("bücher"); got != "bcher-kva" {
		t.Fatalf("punycodeEncode(bücher) = %q, want bcher-kva", got)
	}
}

func TestScopeClientBlocksOutOfScopeRedirect(t *testing.T) {
	var outHits int32
	out := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&outHits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("out-of-scope target reached"))
	}))
	defer out.Close()

	in := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, out.URL+"/target", http.StatusFound)
	}))
	defer in.Close()

	inURL := mustParseURL(t, in.URL)
	port, err := strconv.Atoi(inURL.Port())
	if err != nil {
		t.Fatalf("parse in-scope port: %v", err)
	}

	scope := &Scope{
		AllowHosts: []string{inURL.Hostname()},
		AllowPorts: []int{port},
	}

	var logs bytes.Buffer
	oldLog := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(oldLog)

	resp, err := scope.Client().Get(in.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected redirect to out-of-scope port to fail")
	}
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("expected ErrOutOfScope, got %v", err)
	}
	if got := atomic.LoadInt32(&outHits); got != 0 {
		t.Fatalf("out-of-scope target received %d requests, want 0", got)
	}
	if !strings.Contains(logs.String(), "OUT_OF_SCOPE") {
		t.Fatalf("missing OUT_OF_SCOPE log line: %q", logs.String())
	}
}

func TestScopeCheckAppliesHostExclusionsBeforeAllowRules(t *testing.T) {
	scope := &Scope{
		AllowHosts: []string{"*.example.test"},
		DenyHosts:  []string{"api.example.test"},
	}
	if err := scope.Check(mustParseURL(t, "https://api.example.test/")); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("explicit host exclusion must override wildcard allow, got %v", err)
	}
	if err := scope.Check(mustParseURL(t, "https://www.example.test/")); err != nil {
		t.Fatalf("non-excluded wildcard subdomain should remain in scope, got %v", err)
	}
}
