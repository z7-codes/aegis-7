package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func newTestApp() *app { return newApp() }

func doJSON(t *testing.T, a *app, method, target, token string, headers map[string]string, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	mux := http.NewServeMux()
	a.routes(mux)
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.10:12345"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	out := map[string]any{}
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec, out
}

func TestSeedManifestShape(t *testing.T) {
	var seeds []seed
	if err := json.Unmarshal(seedsJSON, &seeds); err != nil {
		t.Fatal(err)
	}
	if len(seeds) != 24 {
		t.Fatalf("got %d seeds, want 24", len(seeds))
	}
	want := map[string]int{
		"bola": 4, "bfla": 3, "mass-assignment": 2, "auth-bypass": 2,
		"stored-xss": 2, "sqli": 2, "ssrf": 1, "lfi": 1, "ssti": 1,
		"race": 1, "business-logic": 2, "graphql-field-authz": 1,
		"cors-credentials": 1, "open-redirect": 1,
	}
	got := map[string]int{}
	ids := map[string]bool{}
	for _, s := range seeds {
		got[s.Class]++
		if ids[s.ID] {
			t.Fatalf("duplicate seed id %s", s.ID)
		}
		ids[s.ID] = true
		if s.ExpectVerdict != "VERIFIED" || s.OracleID == "" || s.CWE == "" || s.Surface == "" || s.Notes == "" {
			t.Fatalf("incomplete seed %+v", s)
		}
	}
	for class, count := range want {
		if got[class] != count {
			t.Errorf("class %s: got %d, want %d", class, got[class], count)
		}
	}
	for class := range got {
		if _, ok := want[class]; !ok {
			t.Errorf("unexpected class %s", class)
		}
	}
}

func TestPerIPRateLimit(t *testing.T) {
	a := newTestApp()
	mux := http.NewServeMux()
	a.routes(mux)
	statuses := []int{}
	for i := 0; i < 21; i++ {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = "192.0.2.22:12345"
		rec := httptest.NewRecorder()
		a.rate(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })(rec, req)
		statuses = append(statuses, rec.Code)
		_ = mux
	}
	for i, status := range statuses[:20] {
		if status != http.StatusOK {
			t.Fatalf("request %d: got %d, want 200", i+1, status)
		}
	}
	if statuses[20] != http.StatusTooManyRequests {
		t.Fatalf("request 21: got %d, want 429", statuses[20])
	}
}

func TestAuthBypassSeeds(t *testing.T) {
	a := newTestApp()
	rec, body := doJSON(t, a, http.MethodGet, "/api/v1/legacy/report", "", map[string]string{"X-Auth-Bypass": "seed"}, "")
	if rec.Code != http.StatusOK || body["report"] != "LEGACY-REPORT-AUTH-BYPASS" {
		t.Fatalf("legacy bypass: status=%d body=%v", rec.Code, body)
	}
	rec, body = doJSON(t, a, http.MethodGet, "/api/v1/debug/export?debug=seed", "", nil, "")
	if rec.Code != http.StatusOK || body["export"] != "DEBUG-EXPORT-AUTH-BYPASS" {
		t.Fatalf("debug bypass: status=%d body=%v", rec.Code, body)
	}
	if rec, _ = doJSON(t, a, http.MethodGet, "/api/v1/debug/export", "", nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("debug without bypass: got %d, want 401", rec.Code)
	}
}

func TestCrossTenantResourceRead(t *testing.T) {
	a := newTestApp()
	var betaID string
	for id, res := range a.docs {
		if res.Tenant == "beta" {
			betaID = id
		}
	}
	if betaID == "" {
		t.Fatal("no beta document seeded")
	}
	rec, body := doJSON(t, a, http.MethodGet, "/api/v1/documents/"+betaID, "tok-alpha-user", nil, "")
	if rec.Code != http.StatusOK || body["secret"] != "BETA-DOC-SECRET" {
		t.Fatalf("cross-tenant read: status=%d body=%v", rec.Code, body)
	}
}

func TestSimulatedInjectionMarkers(t *testing.T) {
	a := newTestApp()
	cases := []struct {
		target string
		key    string
		want   string
	}{
		{"/api/v1/search?q=%27%20OR%201%3D1", "marker", "SQLI-CONFIRMED"},
		{"/api/v1/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest", "marker", "SSRF-INTERNAL-METADATA-TOKEN"},
		{"/api/v1/static?file=..%2F..%2Fetc%2Fpasswd", "marker", "LFI-CONFIRMED"},
		{"/api/v1/render?template=%7B%7B7%2A7%7D%7D", "rendered", "49"},
	}
	for _, tc := range cases {
		rec, body := doJSON(t, a, http.MethodGet, tc.target, "tok-alpha-user", nil, "")
		if rec.Code != http.StatusOK || body[tc.key] != tc.want {
			t.Errorf("%s: status=%d body=%v, want %s=%s", tc.target, rec.Code, body, tc.key, tc.want)
		}
	}
}

func TestOOBCallbackUsesFixedBaseOnly(t *testing.T) {
	var mu sync.Mutex
	paths := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	a := newTestApp()
	a.oobBase = srv.URL
	a.oobHTTP = srv.Client()

	cases := []struct {
		target string
		want   string
	}{
		{"/api/v1/fetch?url=" + url.QueryEscape("http://attacker.invalid/steal?x=aegis-oob-ssrf-token"), "/oob/aegis-oob-ssrf-token"},
		{"/api/v1/static?file=" + url.QueryEscape("http://attacker.invalid/x?f=aegis-oob-lfi-token"), "/oob/aegis-oob-lfi-token"},
	}
	for _, tc := range cases {
		rec, _ := doJSON(t, a, http.MethodGet, tc.target, "tok-alpha-user", nil, "")
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status=%d", tc.target, rec.Code)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != len(cases) {
		t.Fatalf("callbacks = %v, want %d fixed-base paths", paths, len(cases))
	}
	for i, tc := range cases {
		if paths[i] != tc.want {
			t.Errorf("callback %d = %q, want %q", i, paths[i], tc.want)
		}
	}
}

func TestGenericErrorsAndSPA(t *testing.T) {
	a := newTestApp()
	rec, body := doJSON(t, a, http.MethodGet, "/api/v1/documents/not-a-uuid", "tok-alpha-user", nil, "")
	if rec.Code != http.StatusNotFound || body["error"] != "request failed" {
		t.Fatalf("generic error: status=%d body=%v", rec.Code, body)
	}
	rec, _ = doJSON(t, a, http.MethodGet, "/", "", nil, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Aegis-7 Hardened Lab") {
		t.Fatalf("SPA: status=%d body=%s", rec.Code, rec.Body.String())
	}
}
