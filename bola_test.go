package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func fakeJWT(claims map[string]any) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	b, _ := json.Marshal(claims)
	p := base64.RawURLEncoding.EncodeToString(b)
	return h + "." + p + ".sig"
}

func TestBOLAForeignOwnerFieldVerified(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "state.json"), Brand{Name: "AEGIS-7"}, defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	vault, err := NewCredentialVault(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatal(err)
	}
	// primary owns tenantA; secondary is tenantB but receives a foreign object owned by tenantC
	if err := vault.Set("primary", fakeJWT(map[string]any{"sub":"userA","tenantId":"tenantA"})); err != nil { t.Fatal(err) }
	if err := vault.Set("secondary", fakeJWT(map[string]any{"sub":"userB","tenantId":"tenantB"})); err != nil { t.Fatal(err) }
	srv := newServer(store, http.NotFoundHandler(), vault)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		auth := r.Header.Get("Authorization")
		switch {
		case auth == "Bearer "+fakeJWT(map[string]any{"sub":"userA","tenantId":"tenantA"}):
			_, _ = w.Write([]byte(`{"id":"123","tenantId":"tenantA","email":"a@example.com"}`))
		case auth == "Bearer "+fakeJWT(map[string]any{"sub":"userB","tenantId":"tenantB"}):
			// BOLA: secondary receives foreign owner's object (tenantC), not their own and not requested echo
			_, _ = w.Write([]byte(`{"id":"123","tenantId":"tenantC","email":"c@example.com"}`))
		default:
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		}
	}))
	defer target.Close()

	res, err := srv.checkBOLA(context.Background(), "GET", target.URL+"/api/orders/123", "", nil, "primary", "secondary")
	if err != nil {
		t.Fatalf("checkBOLA: %v", err)
	}
	if res.Status != VerdictVerified {
		t.Fatalf("expected VERIFIED, got %s reason=%s", res.Status, res.Reason)
	}
	if res.Materiality != "high" {
		t.Fatalf("expected materiality high, got %q", res.Materiality)
	}
	if len(res.Evidence) < 3 {
		t.Fatalf("expected primary/secondary/diff evidence, got %d", len(res.Evidence))
	}
	if res.Primary.Body == "" || res.Secondary.Body == "" {
		t.Fatalf("expected both bodies captured")
	}
}

func TestBOLATwoDifferentOwnedObjectsRejected(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "state.json"), Brand{Name: "AEGIS-7"}, defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	vault, err := NewCredentialVault(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("primary", fakeJWT(map[string]any{"sub":"userA","tenantId":"tenantA"})); err != nil { t.Fatal(err) }
	if err := vault.Set("secondary", fakeJWT(map[string]any{"sub":"userB","tenantId":"tenantB"})); err != nil { t.Fatal(err) }
	srv := newServer(store, http.NotFoundHandler(), vault)

	// Each identity gets its own object (proper isolation) -> must REJECT.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		auth := r.Header.Get("Authorization")
		switch {
		case auth == "Bearer "+fakeJWT(map[string]any{"sub":"userA","tenantId":"tenantA"}):
			_, _ = w.Write([]byte(`{"id":"1","tenantId":"tenantA","email":"a@example.com"}`))
		case auth == "Bearer "+fakeJWT(map[string]any{"sub":"userB","tenantId":"tenantB"}):
			_, _ = w.Write([]byte(`{"id":"2","tenantId":"tenantB","email":"b@example.com"}`))
		default:
			w.WriteHeader(401)
		}
	}))
	defer target.Close()

	res, err := srv.checkBOLA(context.Background(), "GET", target.URL+"/api/orders/123", "", nil, "primary", "secondary")
	if err != nil {
		t.Fatalf("checkBOLA: %v", err)
	}
	if res.Status != VerdictRejected {
		t.Fatalf("expected REJECTED (two different owned objects), got %s reason=%s", res.Status, res.Reason)
	}
}

func TestBOLAIdenticalOwnerFieldRejected(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "state.json"), Brand{Name: "AEGIS-7"}, defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	vault, err := NewCredentialVault(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("primary", fakeJWT(map[string]any{"sub":"userA","tenantId":"tenantA"})); err != nil { t.Fatal(err) }
	if err := vault.Set("secondary", fakeJWT(map[string]any{"sub":"userB","tenantId":"tenantB"})); err != nil { t.Fatal(err) }
	srv := newServer(store, http.NotFoundHandler(), vault)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Same owner regardless of identity -> not BOLA
		_, _ = w.Write([]byte(`{"id":"123","tenantId":"tenantA","email":"a@example.com"}`))
	}))
	defer target.Close()

	res, err := srv.checkBOLA(context.Background(), "GET", target.URL+"/api/orders/123", "", nil, "primary", "secondary")
	if err != nil {
		t.Fatalf("checkBOLA: %v", err)
	}
	if res.Status != VerdictRejected {
		t.Fatalf("expected REJECTED, got %s reason=%s", res.Status, res.Reason)
	}
}
