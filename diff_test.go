package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

const authzTestUUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

func authzTestResponse(status int, body string) string {
	return fmt.Sprintf("HTTP/1.1 %d OK\nContent-Type: application/json\n\n%s", status, body)
}

func authzTestDoc(uuid, tenant, owner, secret, extra string) string {
	return fmt.Sprintf(`{"id":%q,"tenant":%q,"owner":%q,"kind":"document","secret":%q%s}`,
		uuid, tenant, owner, secret, extra)
}

func authzAlphaDoc(extra string) string {
	return authzTestDoc(authzTestUUID, "alpha", "user@alpha.example", "ALPHA-DOC-SECRET", extra)
}

func TestOwnershipEightTruePositivePairs(t *testing.T) {
	baseline := authzTestResponse(200, authzAlphaDoc(""))
	anonymous := authzTestResponse(401, `{"error":"request failed"}`)
	cases := []struct {
		name     string
		baseline string
		cross    string
	}{
		{
			name:  "plain same object",
			cross: authzTestResponse(200, authzAlphaDoc("")),
		},
		{
			name:  "timestamp noise",
			cross: authzTestResponse(200, authzAlphaDoc(`,"created_at":"2026-02-02T12:34:56Z"`)),
		},
		{
			name:  "nonce csrf and request id noise",
			cross: authzTestResponse(200, authzAlphaDoc(`,"nonce":"n-999","csrf":"c-999","request_id":"r-999"`)),
		},
		{
			name:  "advertising block noise",
			cross: authzTestResponse(200, authzAlphaDoc(`,"ads":[{"id":"ad-2"},{"id":"ad-3"}]`)),
		},
		{
			name:  "session token noise",
			cross: authzTestResponse(200, authzAlphaDoc(`,"session":"tok_zzzz9999","token":"tok_yyyy8888"`)),
		},
		{
			name:     "unordered list order",
			baseline: authzTestResponse(200, authzAlphaDoc(`,"rows":[{"id":"1"},{"id":"2"}]`)),
			cross:    authzTestResponse(200, authzAlphaDoc(`,"rows":[{"id":"2"},{"id":"1"}]`)),
		},
		{
			name:     "absolute to relative URL",
			baseline: authzTestResponse(200, authzAlphaDoc(`,"link":"https://host-a.example/api/v1/documents/`+authzTestUUID+`"`)),
			cross:    authzTestResponse(200, authzAlphaDoc(`,"link":"/api/v1/documents/`+authzTestUUID+`"`)),
		},
		{
			name:  "analytics block length noise",
			cross: authzTestResponse(200, authzAlphaDoc(`,"analytics":{"event":"view","n":2,"extra":"large noisy analytics payload"}`)),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caseBaseline := baseline
			if tc.baseline != "" {
				caseBaseline = tc.baseline
			}
			verdict, confidence, comp := ownershipVerdict(caseBaseline, tc.cross, anonymous)
			if verdict != VerdictVerified {
				t.Fatalf("verdict = %s, want VERIFIED; comparator=%+v", verdict, comp)
			}
			if confidence < 0.85 || confidence != comp.Score {
				t.Fatalf("confidence = %.4f, comparator score = %.4f; want equal and >=0.85", confidence, comp.Score)
			}
			if comp.StatusScore != 1 || comp.ShapeScore != 1 || comp.FieldScore != 1 || comp.MarkerScore != 1 {
				t.Fatalf("comparator did not normalize noise: %+v", comp)
			}
			if len(filterMarkers(comp.SharedMarkers, strongMarkerRE)) == 0 {
				t.Fatalf("no shared strong entity markers: %v", comp.SharedMarkers)
			}
		})
	}
}

func TestOwnershipEightNoisePairs(t *testing.T) {
	baseline := authzTestResponse(200, authzAlphaDoc(""))
	anonymous401 := authzTestResponse(401, `{"error":"request failed"}`)
	otherOwner := authzTestResponse(200, authzTestDoc(
		"bbbbbbbb-cccc-4ddd-8eee-ffffffffffff", "beta", "user@beta.example", "BETA-DOC-SECRET", ""))
	sameFieldsOtherValues := authzTestResponse(200, authzTestDoc(
		authzTestUUID, "beta", "user@beta.example", "BETA-DOC-SECRET", ""))

	cases := []struct {
		name  string
		cross string
		anon  string
		want  Verdict
	}{
		{
			name: "different owner body", cross: otherOwner, anon: anonymous401, want: VerdictRejected,
		},
		{
			name: "cross user forbidden", cross: authzTestResponse(403, authzAlphaDoc("")), anon: anonymous401, want: VerdictRejected,
		},
		{
			name: "anonymous also sees object", cross: authzTestResponse(200, authzAlphaDoc("")), anon: authzTestResponse(200, authzAlphaDoc("")), want: VerdictRejected,
		},
		{
			name: "empty shell response", cross: authzTestResponse(200, `{"ok":true}`), anon: anonymous401, want: VerdictSuspected,
		},
		{
			name: "random shell response", cross: authzTestResponse(200, `{"random":"value"}`), anon: anonymous401, want: VerdictSuspected,
		},
		{
			name: "same fields different entity values", cross: sameFieldsOtherValues, anon: anonymous401, want: VerdictRejected,
		},
		{
			name: "normalization removes all fields", cross: authzTestResponse(200, `{"nonce":"n1","timestamp":"2026-01-01T00:00:00Z"}`), anon: anonymous401, want: VerdictSuspected,
		},
		{
			name: "anonymous gets successful non-error shell", cross: authzTestResponse(200, authzAlphaDoc("")), anon: authzTestResponse(200, `{"ok":true}`), want: VerdictRejected,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verdict, confidence, comp := ownershipVerdict(baseline, tc.cross, tc.anon)
			if verdict != tc.want {
				t.Fatalf("verdict = %s, want %s; comparator=%+v", verdict, tc.want, comp)
			}
			if tc.want == VerdictRejected && confidence != comp.Score {
				t.Fatalf("rejection confidence %.4f was not derived from comparator score %.4f", confidence, comp.Score)
			}
			if tc.want == VerdictSuspected && confidence >= comp.Score {
				t.Fatalf("suspected confidence %.4f must be discounted below comparator score %.4f", confidence, comp.Score)
			}
		})
	}
}

func TestRunMatrixOwnershipIntegration(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/documents/"+authzTestUUID {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"request failed"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(authzAlphaDoc(`,"nonce":"server-nonce"`)))
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatal(err)
	}
	scope := &Scope{AllowHosts: []string{"127.0.0.1"}, AllowPorts: []int{port}}
	surface := Surface{
		Method: httpMethodGet,
		URL:    server.URL + "/api/v1/documents/" + authzTestUUID,
		Refs: []ObjectRef{{
			Param: "path", Kind: RefUUID, Value: authzTestUUID, Owner: "A",
		}},
		Class: SurfaceClassObject,
		Score: 0.43,
	}
	identities := []Identity{
		{Name: "anon", Anon: true},
		{Name: "A", Session: []Header{{Name: "Authorization", Value: "Bearer A"}}},
		{Name: "B", Session: []Header{{Name: "Authorization", Value: "Bearer B"}}},
		{Name: "admin", Session: []Header{{Name: "Authorization", Value: "Bearer ADMIN"}}},
	}
	results, err := RunMatrixWithClient(t.Context(), surface, identities, scope, server.Client())
	if err != nil {
		t.Fatalf("RunMatrixWithClient: %v", err)
	}
	var cross, anon DiffResult
	for _, result := range results {
		if strings.EqualFold(result.Identity, "B") {
			cross = result
		}
		if strings.EqualFold(result.Identity, "anon") {
			anon = result
		}
	}
	if cross.Status != VerdictVerified || cross.Confidence < 0.85 {
		t.Fatalf("cross-user result = %+v, want VERIFIED at >=0.85", cross)
	}
	if cross.Confidence != cross.Comparison.Score {
		t.Fatalf("cross-user confidence %.4f was not derived from comparator score %.4f", cross.Confidence, cross.Comparison.Score)
	}
	if anon.Status != VerdictRejected {
		t.Fatalf("anonymous result = %+v, want REJECTED", anon)
	}
}

func TestRunMatrixTenantPlaceholderReplay(t *testing.T) {
	requested := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = append(requested, r.URL.Path)
		if strings.Contains(r.URL.Path, "{") || r.URL.Path != "/api/orgs/alpha/users" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"request failed"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":"u1","tenant":"alpha","email":"alpha-user@example","role":"admin","secret":"ALPHA-TENANT-SECRET"}]}`))
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatal(err)
	}
	scope := &Scope{AllowHosts: []string{"127.0.0.1"}, AllowPorts: []int{port}}
	surface := Surface{
		Method: httpMethodGet,
		URL:    server.URL + "/api/orgs/{orgId}/users",
		Class:  SurfaceClassObject,
	}
	identities := []Identity{
		{Name: "anon", Anon: true},
		{Name: "A", Tenant: "alpha", Session: []Header{{Name: "Authorization", Value: "Bearer A"}}},
		{Name: "B", Tenant: "beta", Session: []Header{{Name: "Authorization", Value: "Bearer B"}}},
	}
	results, err := RunMatrixWithClient(t.Context(), surface, identities, scope, server.Client())
	if err != nil {
		t.Fatalf("RunMatrixWithClient: %v", err)
	}
	var baseline, cross DiffResult
	for _, result := range results {
		if result.Variant == "baseline" {
			baseline = result
		}
		if strings.EqualFold(result.Identity, "B") {
			cross = result
		}
	}
	if len(requested) == 0 {
		t.Fatal("no requests reached the test server")
	}
	for _, path := range requested {
		if path != "/api/orgs/alpha/users" {
			t.Fatalf("unresolved tenant placeholder in request path %q", path)
		}
	}
	if !strings.Contains(baseline.Evidence[0].Request, "/api/orgs/alpha/users") {
		t.Fatalf("baseline did not resolve owner tenant: %s", baseline.Evidence[0].Request)
	}
	if cross.Status != VerdictVerified || cross.Confidence < 0.85 {
		t.Fatalf("cross-tenant result = %+v, want VERIFIED at >=0.85", cross)
	}
	if !strings.Contains(cross.Evidence[0].Request, "/api/orgs/alpha/users") {
		t.Fatalf("cross-tenant replay did not target owner tenant: %s", cross.Evidence[0].Request)
	}
}

func TestReplaceTenantPlaceholders(t *testing.T) {
	url, body := replaceTenantPlaceholders(
		"/api/orgs/{orgId}/users?tenant={tenant}",
		`{"tenant":"{tenant}","org":"{org}","id":"{tenantId}"}`,
		"alpha",
	)
	wantURL := "/api/orgs/alpha/users?tenant=alpha"
	if url != wantURL {
		t.Fatalf("url = %q, want %q", url, wantURL)
	}
	for _, want := range []string{`"tenant":"alpha"`, `"org":"alpha"`, `"id":"alpha"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("body %q missing %q", body, want)
		}
	}
	url, body = replaceTenantPlaceholders("/api/{orgId}", `{"tenant":"{tenant}"}`, "")
	if url != "/api/{orgId}" || !strings.Contains(body, "{tenant}") {
		t.Fatalf("empty tenant must not rewrite placeholders: url=%q body=%q", url, body)
	}
}

func TestMatrixVariantsTenantPlaceholderNoSpuriousDowngrade(t *testing.T) {
	surface := Surface{
		Method: httpMethodGet,
		URL:    "http://surface.invalid/api/orgs/{orgId}/users",
		Class:  SurfaceClassAdmin,
	}
	variants := matrixVariants(surface, Identity{Name: "admin", Tenant: "alpha"}, []Identity{{Name: "B", Tenant: "beta"}})
	resolved := false
	for _, variant := range variants {
		if strings.Contains(variant.label, "api-version-downgrade") {
			t.Fatalf("tenant placeholder must not masquerade as API downgrade: %+v", variant)
		}
		if strings.HasPrefix(variant.label, "replay:") && strings.Contains(variant.url, "/api/orgs/alpha/users") {
			resolved = true
		}
	}
	if !resolved {
		t.Fatalf("no replay resolved the owner tenant: %+v", variants)
	}
}

func TestRunMatrixSkipsAdminWhenAbsent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"users":[{"id":"u1","email":"user@alpha.example"}]}`))
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatal(err)
	}
	scope := &Scope{AllowHosts: []string{"127.0.0.1"}, AllowPorts: []int{port}}
	surface := Surface{Method: httpMethodGet, URL: server.URL + "/api/v1/admin/users", Class: SurfaceClassAdmin}
	identities := []Identity{
		{Name: "anon", Anon: true},
		{Name: "A", Session: []Header{{Name: "Authorization", Value: "Bearer A"}}},
		{Name: "B", Session: []Header{{Name: "Authorization", Value: "Bearer B"}}},
	}
	results, err := RunMatrixWithClient(t.Context(), surface, identities, scope, server.Client())
	if err != nil {
		t.Fatalf("RunMatrixWithClient: %v", err)
	}
	for _, result := range results {
		if strings.EqualFold(result.Identity, "admin") {
			t.Fatalf("admin replay must be skipped when no admin identity is configured: %+v", result)
		}
	}
}

func TestFuncAuthzVerdictRequiresPrivilegedMarkers(t *testing.T) {
	admin := authzTestResponse(200, `{"users":[{"id":"u1","email":"admin@alpha.example","role":"admin"}],"audit":["ADMIN-CONFIG-CHECK"]}`)
	lowPriv := authzTestResponse(200, `{"users":[{"id":"u1","email":"admin@alpha.example","role":"admin"}],"audit":["ADMIN-CONFIG-CHECK"],"timestamp":"2026-02-02T12:00:00Z"}`)
	anon := authzTestResponse(401, `{"error":"request failed"}`)
	surface := Surface{Method: httpMethodGet, URL: "http://127.0.0.1:8082/api/v1/admin/users", Class: SurfaceClassAdmin}

	verdict, confidence, comp := funcAuthzVerdict(surface, admin, lowPriv, anon)
	if verdict != VerdictVerified || confidence < 0.85 {
		t.Fatalf("privileged-content verdict = %s (%.4f), want VERIFIED; %+v", verdict, confidence, comp)
	}

	generic := authzTestResponse(200, `{"status":"ok"}`)
	verdict, _, _ = funcAuthzVerdict(surface, admin, generic, anon)
	if verdict == VerdictVerified {
		t.Fatalf("non-privileged shell must not be VERIFIED")
	}
}

func TestMassAssignmentConfidenceTracksComparator(t *testing.T) {
	pre := authzTestResponse(200, `{"id":"u1","tenant":"alpha","email":"user@alpha.example","role":"user"}`)
	postChanged := authzTestResponse(200, `{"id":"u1","tenant":"alpha","email":"user@alpha.example","role":"admin","nonce":"n2"}`)
	postUnchanged := authzTestResponse(200, `{"id":"u1","tenant":"alpha","email":"user@alpha.example","role":"user"}`)

	changed := CompareInjection(pre, postChanged, "role", "admin")
	unchanged := CompareInjection(pre, postUnchanged, "role", "admin")
	if changed.Score <= unchanged.Score {
		t.Fatalf("persisted value score %.4f must exceed unchanged score %.4f", changed.Score, unchanged.Score)
	}
	if changed.Score <= 0.85 {
		t.Fatalf("changed comparator score = %.4f, want >0.85", changed.Score)
	}
}
