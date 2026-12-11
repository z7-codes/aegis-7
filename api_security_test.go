package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func authorizeTestRequest(t *testing.T, handler http.Handler, req *http.Request) {
	t.Helper()
	server, ok := handler.(*Server)
	if !ok {
		t.Fatal("test handler is not an Aegis server")
	}
	req.Header.Set("Authorization", "Bearer "+server.sessionToken)
}

func TestBrandMetadataUsesAegis(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "state.json"), loadBrand(), defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	server := newServer(store, http.NotFoundHandler(), nil)

	for _, test := range []struct {
		path  string
		field string
	}{
		{path: "/api/health", field: "app"},
		{path: "/api/version", field: "name"},
	} {
		t.Run(test.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, test.path, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if got := body[test.field]; got != "Aegis" {
				t.Fatalf("%s = %v, want Aegis", test.field, got)
			}
		})
	}
}

func TestMutatingAPIRequiresSessionTokenAndSameOrigin(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "state.json"), loadBrand(), defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	server := newServer(store, http.NotFoundHandler(), nil)

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		t.Run(method+" requires token", func(t *testing.T) {
			req := httptest.NewRequest(method, "/api/engagement", strings.NewReader(`{}`))
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
			}
		})
	}

	foreign := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/session", nil)
	foreign.Header.Set("Origin", "https://attacker.example")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, foreign)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("foreign Origin status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("foreign Origin unexpectedly received CORS access: %q", got)
	}

	session := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/session", nil)
	session.Header.Set("Origin", "http://127.0.0.1:8787")
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, session)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("session response status/cache = %d/%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	var tokenResponse struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenResponse); err != nil {
		t.Fatal(err)
	}
	if tokenResponse.Token != server.sessionToken || tokenResponse.Token == "" {
		t.Fatal("session endpoint did not return this server's token")
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "http://127.0.0.1:8787" {
		t.Fatalf("same-origin CORS header = %q", got)
	}

	mutation := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/engagement/mode", strings.NewReader(`{"mode":"manual"}`))
	mutation.Header.Set("Origin", "http://127.0.0.1:8787")
	mutation.Header.Set("Authorization", "Bearer "+tokenResponse.Token)
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, mutation)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorized same-origin mutation status = %d: %s", rec.Code, rec.Body.String())
	}

	forged := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/engagement/mode", strings.NewReader(`{"mode":"autopilot"}`))
	forged.Header.Set("Origin", "https://attacker.example")
	forged.Header.Set("Authorization", "Bearer "+tokenResponse.Token)
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, forged)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("foreign-origin mutation status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestExtensionOriginIsLimitedToAuthenticatedTrafficCapture(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "state.json"), loadBrand(), defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	server := newServer(store, http.NotFoundHandler(), nil)
	origin := "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	preflight := httptest.NewRequest(http.MethodOptions, "/api/traffic", nil)
	preflight.Header.Set("Origin", origin)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, preflight)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != origin {
		t.Fatalf("extension preflight status/header = %d/%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	unauthorized := httptest.NewRequest(http.MethodPost, "/api/traffic", strings.NewReader(`{}`))
	unauthorized.Header.Set("Origin", origin)
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, unauthorized)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("extension write without token status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	authorized := httptest.NewRequest(http.MethodPost, "/api/traffic", strings.NewReader("{"))
	authorized.Header.Set("Origin", origin)
	authorized.Header.Set("Authorization", "Bearer "+server.sessionToken)
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, authorized)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("authorized extension request did not reach JSON validation: %d", rec.Code)
	}

	for _, path := range []string{"/api/state", "/api/tools"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("extension read %s status = %d, want %d", path, rec.Code, http.StatusForbidden)
		}
	}
}
