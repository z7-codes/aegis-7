package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAuthLoginRejectsOutOfScopeRedirect(t *testing.T) {
	var externalReached atomic.Bool
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalReached.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer external.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, external.URL, http.StatusTemporaryRedirect)
	}))
	defer target.Close()

	store, err := NewStore(filepath.Join(t.TempDir(), "state.json"), loadBrand(), defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(st *State) error {
		st.Engagement.Scope = []string{strings.TrimPrefix(target.URL, "http://")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	vault, err := NewCredentialVault(filepath.Join(t.TempDir(), "vault.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("login_user", "operator"); err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("login_pass", "secret"); err != nil {
		t.Fatal(err)
	}
	server := newServer(store, http.NotFoundHandler(), vault)
	body, err := json.Marshal(map[string]any{
		"url": target.URL, "userKey": "login_user", "passKey": "login_pass",
		"sessionKey": "session", "prefetch": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(string(body)))
	authorizeTestRequest(t, server, req)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusBadGateway, rec.Body.String())
	}
	if externalReached.Load() {
		t.Fatal("login redirect reached an out-of-scope host")
	}
}
