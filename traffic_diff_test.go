package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDiffCapturedTrafficStructuredComparison(t *testing.T) {
	a := &TrafficEntry{
		ID: "traf-a", Status: 200,
		ResponseHeaders: map[string]string{
			"Content-Type": "application/json; charset=utf-8",
			"X-Case":       "same",
			"X-Old":        "remove-me",
			"X-Role":       "viewer",
		},
		ResponseBody: `{"id":1,"role":"viewer","nested":{"token":"abc"}}`,
	}
	b := &TrafficEntry{
		ID: "traf-b", Status: 403,
		ResponseHeaders: map[string]string{
			"content-type": "application/problem+json",
			"x-case":       "same",
			"X-New":        "add-me",
			"X-Role":       "admin",
		},
		ResponseBody: `{"error":"forbidden","role":"admin","items":[{"id":2}]}`,
	}
	diff, err := diffCapturedTraffic(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if diff.StatusA != 200 || diff.StatusB != 403 || !diff.Body.StatusChanged {
		t.Fatalf("status diff missing: %+v", diff)
	}
	if diff.Headers.Added["x-new"] != "add-me" || diff.Headers.Removed["x-old"] != "remove-me" {
		t.Fatalf("header add/remove diff wrong: %+v", diff.Headers)
	}
	if got := diff.Headers.Changed["x-role"]; got != "viewer => admin" {
		t.Fatalf("changed header = %q", got)
	}
	if got := diff.Headers.Changed["content-type"]; got != "application/json; charset=utf-8 => application/problem+json" {
		t.Fatalf("normalized content-type change = %q", got)
	}
	if _, ok := diff.Headers.Changed["Content-Type"]; ok {
		t.Fatal("header keys must be normalized to one lowercase name")
	}
	if _, ok := diff.Headers.Changed["x-case"]; ok {
		t.Fatal("identical header values with different casing must not be reported as changed")
	}
	if !diff.Body.Changed || !diff.Body.ShapeChanged {
		t.Fatalf("body/shape change flags missing: %+v", diff.Body)
	}
	if diff.Body.ContentTypeA != "application/json" || diff.Body.ContentTypeB != "application/problem+json" {
		t.Fatalf("content types not normalized: %+v", diff.Body)
	}
	wantAdded := []string{"error", "items", "items[]", "items[].id"}
	if !reflect.DeepEqual(diff.Body.FieldsAdded, wantAdded) {
		t.Fatalf("fieldsAdded = %v, want %v", diff.Body.FieldsAdded, wantAdded)
	}
	wantRemoved := []string{"id", "nested", "nested.token"}
	if !reflect.DeepEqual(diff.Body.FieldsRemoved, wantRemoved) {
		t.Fatalf("fieldsRemoved = %v, want %v", diff.Body.FieldsRemoved, wantRemoved)
	}
	if diff.Body.LengthA != len(a.ResponseBody) || diff.Body.LengthB != len(b.ResponseBody) {
		t.Fatalf("lengths wrong: %+v", diff.Body)
	}
	if !strings.Contains(diff.Note, "no request was sent") {
		t.Fatalf("read-only note missing: %q", diff.Note)
	}
}

func TestDiffCapturedTrafficHandlesNonJSONAndMissingEntries(t *testing.T) {
	a := &TrafficEntry{ID: "a", Status: 200, ResponseBody: "plain text response"}
	b := &TrafficEntry{ID: "b", Status: 200, ResponseBody: "plain text response"}
	diff, err := diffCapturedTraffic(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Body.Changed || diff.Body.ShapeChanged || len(diff.Body.FieldsAdded) != 0 {
		t.Fatalf("identical non-JSON bodies should not report shape change: %+v", diff.Body)
	}
	if diff.Body.ShapeA != "" || diff.Body.ShapeB != "" {
		t.Fatalf("non-JSON bodies should have no shape: %+v", diff.Body)
	}
	if _, err := diffCapturedTraffic(nil, b); err == nil {
		t.Fatal("nil baseline must be rejected")
	}
	if _, err := diffCapturedTraffic(a, nil); err == nil {
		t.Fatal("nil comparison entry must be rejected")
	}
}

func TestCompareTrafficAPIExposesStructuredDiff(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(statePath, loadBrand(), defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	err = store.Update(func(st *State) error {
		st.Traffic = []*TrafficEntry{
			{ID: "traf-a", URL: "https://lab.example.test/api/v1/users/1", Method: "GET", Status: 200,
				Host: "lab.example.test", ResponseHeaders: map[string]string{"Content-Type": "application/json"},
				ResponseBody: `{"id":1,"role":"viewer"}`, At: now()},
			{ID: "traf-b", URL: "https://lab.example.test/api/v1/users/2", Method: "GET", Status: 403,
				Host: "lab.example.test", ResponseHeaders: map[string]string{"Content-Type": "application/json"},
				ResponseBody: `{"error":"forbidden"}`, At: now()},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := newServer(store, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/traffic/compare",
		strings.NewReader(`{"a":"traf-a","b":"traf-b"}`))
	authorizeTestRequest(t, handler, req)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		StatusA int         `json:"statusA"`
		BodyA   string      `json:"bodyA"`
		Diff    TrafficDiff `json:"diff"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.StatusA != 200 || out.BodyA == "" {
		t.Fatalf("legacy fields must remain compatible: %+v", out)
	}
	if !out.Diff.Body.StatusChanged || !out.Diff.Body.ShapeChanged {
		t.Fatalf("structured diff missing from API response: %+v", out.Diff)
	}
	if !strings.Contains(out.Diff.Note, "no request was sent") {
		t.Fatalf("endpoint must disclose that it is evidence-only: %q", out.Diff.Note)
	}
}
