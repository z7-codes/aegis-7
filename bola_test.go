package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func fakeJWT(claims map[string]any) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	b, _ := json.Marshal(claims)
	p := base64.RawURLEncoding.EncodeToString(b)
	return h + "." + p + ".sig"
}

func newBOLATestServer(t *testing.T, primaryTok, secondaryTok string, handler http.HandlerFunc) (*Server, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "state.json"), Brand{Name: "AEGIS-7"}, defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	vault, err := NewCredentialVault(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("primary", primaryTok); err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("secondary", secondaryTok); err != nil {
		t.Fatal(err)
	}
	srv := newServer(store, http.NotFoundHandler(), vault)
	_ = srv.store.Update(func(st *State) error { st.Engagement.MaxRPS = 1000; return nil })
	target := httptest.NewServer(handler)
	t.Cleanup(target.Close)
	return srv, target
}

func TestBOLAIdenticalBodyForeignOwnerVerified(t *testing.T) {
	primaryTok := fakeJWT(map[string]any{"sub": "userA", "tenantId": "tenantA"})
	secondaryTok := fakeJWT(map[string]any{"sub": "userB", "tenantId": "tenantB"})
	srv, target := newBOLATestServer(t, primaryTok, secondaryTok, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Identical body returned to both; owner is tenantA (foreign to secondary tenantB).
		_, _ = w.Write([]byte(`{"id":"123","tenantId":"tenantA","email":"a@example.com"}`))
	})
	res, err := srv.checkBOLA(context.Background(), "GET", target.URL+"/api/orders/123", "", nil, "primary", "secondary")
	if err != nil {
		t.Fatalf("checkBOLA: %v", err)
	}
	if res.Status != VerdictVerified {
		t.Fatalf("expected VERIFIED (foreign owner), got %s reason=%s", res.Status, res.Reason)
	}
}

func TestBOLAIdenticalBodyOwnOwnerRejected(t *testing.T) {
	primaryTok := fakeJWT(map[string]any{"sub": "userA", "tenantId": "tenantA"})
	secondaryTok := fakeJWT(map[string]any{"sub": "userB", "tenantId": "tenantB"})
	srv, target := newBOLATestServer(t, primaryTok, secondaryTok, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Identical body; owner is tenantB which is secondary's own id -> legitimately owns.
		_, _ = w.Write([]byte(`{"id":"123","tenantId":"tenantB","email":"b@example.com"}`))
	})
	res, err := srv.checkBOLA(context.Background(), "GET", target.URL+"/api/orders/123", "", nil, "primary", "secondary")
	if err != nil {
		t.Fatalf("checkBOLA: %v", err)
	}
	if res.Status != VerdictRejected {
		t.Fatalf("expected REJECTED (secondary legitimately owns), got %s reason=%s", res.Status, res.Reason)
	}
}

func TestBOLATwoDifferentOwnedObjectsRejected(t *testing.T) {
	primaryTok := fakeJWT(map[string]any{"sub": "userA", "tenantId": "tenantA"})
	secondaryTok := fakeJWT(map[string]any{"sub": "userB", "tenantId": "tenantB"})
	srv, target := newBOLATestServer(t, primaryTok, secondaryTok, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		auth := r.Header.Get("Authorization")
		switch auth {
		case "Bearer " + primaryTok:
			_, _ = w.Write([]byte(`{"id":"1","tenantId":"tenantA","email":"a@example.com"}`))
		case "Bearer " + secondaryTok:
			// Different owned object (secondary's own) -> REJECT.
			_, _ = w.Write([]byte(`{"id":"2","tenantId":"tenantB","email":"b@example.com"}`))
		default:
			w.WriteHeader(401)
		}
	})
	res, err := srv.checkBOLA(context.Background(), "GET", target.URL+"/api/orders/123", "", nil, "primary", "secondary")
	if err != nil {
		t.Fatalf("checkBOLA: %v", err)
	}
	if res.Status != VerdictRejected {
		t.Fatalf("expected REJECTED (two different owned objects), got %s reason=%s", res.Status, res.Reason)
	}
}

func TestBOLADeterminism50x(t *testing.T) {
	primaryTok := fakeJWT(map[string]any{"sub": "userA", "tenantId": "tenantA", "accountId": "acctA"})
	secondaryTok := fakeJWT(map[string]any{"sub": "userB", "tenantId": "tenantB", "accountId": "acctB"})
	srv, target := newBOLATestServer(t, primaryTok, secondaryTok, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Same foreign object returned to secondary - deterministic VERIFIED expected.
		_, _ = w.Write([]byte(`{"id":"123","tenantId":"tenantA","accountId":"acctA","email":"a@example.com"}`))
	})

	var first string
	for i := 0; i < 50; i++ {
		res, err := srv.checkBOLA(context.Background(), "GET", target.URL+"/api/orders/123", "", nil, "primary", "secondary")
		if err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		got := string(res.Status) + "|" + res.Reason
		if i == 0 {
			first = got
			if res.Status != VerdictVerified {
				t.Fatalf("expected VERIFIED on first run, got %s reason=%s", res.Status, res.Reason)
			}
		} else if got != first {
			t.Fatalf("non-deterministic verdict at run %d: %q vs %q", i, got, first)
		}
	}
}

func TestBOLAObjectByIDForeignOwnerVerified(t *testing.T) {
	// /users/5 shape: userId is 5 (requested id) and secondary is user 9 -> VERIFIED.
	primaryTok := fakeJWT(map[string]any{"sub": "1", "userId": "1"})
	secondaryTok := fakeJWT(map[string]any{"sub": "9", "userId": "9"})
	srv, target := newBOLATestServer(t, primaryTok, secondaryTok, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Response echoes the requested object owner (userId 5), which is foreign to secondary (9).
		_, _ = w.Write([]byte(`{"userId":"5","name":"Alice","role":"admin"}`))
	})
	res, err := srv.checkBOLA(context.Background(), "GET", target.URL+"/users/5", "", nil, "primary", "secondary")
	if err != nil {
		t.Fatalf("checkBOLA: %v", err)
	}
	if res.Status != VerdictVerified {
		t.Fatalf("expected VERIFIED for foreign object-by-id, got %s reason=%s", res.Status, res.Reason)
	}
}

func TestBOLASharedAccountIdForeignUserIdVerified(t *testing.T) {
	// accountId shared (same tenant) but userId foreign -> VERIFIED on userId, not rejected on accountId.
	primaryTok := fakeJWT(map[string]any{"sub": "1", "userId": "1", "accountId": "acct-shared"})
	secondaryTok := fakeJWT(map[string]any{"sub": "9", "userId": "9", "accountId": "acct-shared"})
	srv, target := newBOLATestServer(t, primaryTok, secondaryTok, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// accountId is secondary's own (shared tenant) - should NOT cause rejection.
		// userId is foreign (5, not 9) - should cause VERIFIED.
		_, _ = w.Write([]byte(`{"accountId":"acct-shared","userId":"5","email":"victim@example.com"}`))
	})
	res, err := srv.checkBOLA(context.Background(), "GET", target.URL+"/users/5", "", nil, "primary", "secondary")
	if err != nil {
		t.Fatalf("checkBOLA: %v", err)
	}
	if res.Status != VerdictVerified {
		t.Fatalf("expected VERIFIED on foreign userId despite shared accountId, got %s reason=%s", res.Status, res.Reason)
	}
	if res.Reason == "" || !strings.Contains(strings.ToLower(res.Reason), "userid") {
		t.Fatalf("expected reason to name userId as foreign field, got: %s", res.Reason)
	}
}

func TestBOLAZzeroIdentityClaimsInconclusive(t *testing.T) {
	// Secondary token is not a JWT / has no identity claims => inconclusive.
	primaryTok := fakeJWT(map[string]any{"sub": "userA", "tenantId": "tenantA"})
	secondaryTok := "opaque-not-a-jwt"
	srv, target := newBOLATestServer(t, primaryTok, secondaryTok, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"123","tenantId":"tenantA"}`))
	})
	res, err := srv.checkBOLA(context.Background(), "GET", target.URL+"/api/orders/123", "", nil, "primary", "secondary")
	if err != nil {
		t.Fatalf("checkBOLA: %v", err)
	}
	if res.Status != VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE when no identity claims, got %s reason=%s", res.Status, res.Reason)
	}
}
