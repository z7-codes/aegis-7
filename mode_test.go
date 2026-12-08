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

func modeTestServer(t *testing.T) (http.Handler, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(path, Brand{Name: "AEGIS-7"}, defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	return newServer(store, http.NotFoundHandler(), nil), path
}

func modeRequest(t *testing.T, srv http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead {
		authorizeTestRequest(t, srv, req)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestEngagementModeDefaultsManual(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(path, Brand{Name: "AEGIS-7"}, defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	if got := store.data.Engagement.Mode; got != EngagementModeManual {
		t.Fatalf("mode = %q, want manual", got)
	}
}

func TestEngagementModeEndpoint(t *testing.T) {
	srv, _ := modeTestServer(t)
	for _, tc := range []struct {
		name string
		body string
		code int
		want string
	}{
		{"autopilot", `{"mode":"autopilot"}`, 200, "autopilot"},
		{"manual", `{"mode":"manual"}`, 200, "manual"},
		{"invalid", `{"mode":"magic"}`, 400, ""},
		{"empty", `{}`, 400, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := modeRequest(t, srv, http.MethodPost, "/api/engagement/mode", tc.body)
			if rec.Code != tc.code {
				t.Fatalf("code = %d, want %d: %s", rec.Code, tc.code, rec.Body.String())
			}
			if tc.want != "" {
				var eng Engagement
				if err := json.Unmarshal(rec.Body.Bytes(), &eng); err != nil {
					t.Fatal(err)
				}
				if eng.Mode != tc.want {
					t.Fatalf("mode = %q, want %q", eng.Mode, tc.want)
				}
			}
		})
	}
}

func TestPutEngagementPreservesMode(t *testing.T) {
	srv, _ := modeTestServer(t)
	if rec := modeRequest(t, srv, http.MethodPost, "/api/engagement/mode", `{"mode":"autopilot"}`); rec.Code != 200 {
		t.Fatalf("mode set failed: %d %s", rec.Code, rec.Body.String())
	}
	rec := modeRequest(t, srv, http.MethodPut, "/api/engagement", `{"program":"Unit Test","username":"tester","maxRps":5,"scope":["lab.test"]}`)
	if rec.Code != 200 {
		t.Fatalf("put engagement failed: %d %s", rec.Code, rec.Body.String())
	}
	var eng Engagement
	if err := json.Unmarshal(rec.Body.Bytes(), &eng); err != nil {
		t.Fatal(err)
	}
	if eng.Mode != EngagementModeAutopilot {
		t.Fatalf("mode was lost on PUT: %q", eng.Mode)
	}
}

func TestManualAdviceMatches8828cbbFixture(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("testdata", "manual_advice_golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	st, task := huntTestState(t, "api.example.test", []string{"admin.example.test"})
	resp, err := huntAdvice(st, task.ID, 3)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(want)) {
		t.Fatalf("manual advice drifted from 8828cbb fixture\ngot:  %s\nwant: %s", got, want)
	}
}
