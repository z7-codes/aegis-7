package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestClassifyRefShapes(t *testing.T) {
	tests := []struct {
		value string
		want  RefKind
	}{
		{value: "8c1f4e2a-9b10-4c7e-a2f3-0d5e6f7a8b90", want: RefUUID},
		{value: "42", want: RefInt},
		{value: "order-123", want: RefSlug},
		{value: "UGVkcm9qZWN0LTEyMzQ1Ng==", want: RefBase64},
		{value: "aB3dE5gH7jK9mN2pQ4rS", want: RefHashID},
		{value: "VXNlcjoxMjM0NTY3ODkwMTIz:abcd", want: RefGraphQLNode},
		{value: "alpha:42", want: RefComposite},
		{value: "!!!", want: RefOpaque},
	}
	for _, tc := range tests {
		if got := ClassifyRef(tc.value); got != tc.want {
			t.Errorf("ClassifyRef(%q) = %q, want %q", tc.value, got, tc.want)
		}
	}
}

func TestSurfaceScoringMonotonicity(t *testing.T) {
	uuid := "8c1f4e2a-9b10-4c7e-a2f3-0d5e6f7a8b90"
	observations := []SurfaceObservation{
		{ID: "static", Source: "browser-dom", Method: "GET", URL: "https://app.example/assets/app.js"},
		{ID: "marketing", Source: "captured-traffic", Method: "GET", URL: "https://app.example/?utm_campaign=spring"},
		{ID: "list", Source: "captured-traffic", Method: "GET", URL: "https://app.example/api/v1/documents"},
		{
			ID: "object", Source: "captured-traffic", Identity: "A", Method: "GET",
			URL: "https://app.example/api/v1/documents/" + uuid, Status: 200,
			ResponseBody: `{"id":"` + uuid + `","tenant":"alpha","owner":"user@alpha.example","secret":"ALPHA-DOC-SECRET"}`,
		},
		{ID: "admin", Source: "captured-traffic", Identity: "admin", Method: "GET", URL: "https://app.example/api/v1/admin/users"},
		{ID: "gql", Source: "js-bundle", Method: "POST", URL: "https://app.example/graphql", Text: `mutation updateProfile { updateProfile(role: "user") { role } }`},
	}
	surfaces := BuildSurfaceMap(observations)

	static := findSurfaceByURL(t, surfaces, "https://app.example/assets/app.js")
	marketing := findSurfaceByURL(t, surfaces, "https://app.example/?utm_campaign=spring")
	list := findSurfaceByURL(t, surfaces, "https://app.example/api/v1/documents")
	object := findSurfaceByURL(t, surfaces, "https://app.example/api/v1/documents/"+uuid)
	admin := findSurfaceByURL(t, surfaces, "https://app.example/api/v1/admin/users")
	gql := findSurfaceByURL(t, surfaces, "https://app.example/graphql")

	if !(object.Score > admin.Score && admin.Score >= gql.Score && gql.Score > list.Score && list.Score > marketing.Score && marketing.Score >= static.Score) {
		t.Fatalf("scores are not monotonic: object=%.2f admin=%.2f graphql=%.2f list=%.2f marketing=%.2f static=%.2f",
			object.Score, admin.Score, gql.Score, list.Score, marketing.Score, static.Score)
	}
	if object.Class != SurfaceClassObject || admin.Class != SurfaceClassAdmin || gql.Class != SurfaceClassGraphQL || static.Class != SurfaceClassStatic {
		t.Fatalf("unexpected classes: object=%s admin=%s graphql=%s static=%s", object.Class, admin.Class, gql.Class, static.Class)
	}
	if len(object.Refs) != 1 || object.Refs[0].Kind != RefUUID || object.Refs[0].Owner != "A" {
		t.Fatalf("object refs = %+v, want one UUID owned by A", object.Refs)
	}
	if !strings.Contains(strings.Join(object.Reasons, " "), "total:") {
		t.Fatalf("score reasons must include deterministic total: %v", object.Reasons)
	}

	write := Surface{Method: httpMethodPatch, URL: "https://app.example/api/v1/profile", Body: `{"role":"user"}`}
	read := Surface{Method: httpMethodGet, URL: "https://app.example/api/v1/profile"}
	staticRead := Surface{Method: httpMethodGet, URL: "https://app.example/assets/app.js", Class: SurfaceClassStatic}
	if !write.CanStateChange() || read.CanStateChange() || staticRead.CanStateChange() {
		t.Fatalf("CanStateChange: write=%t read=%t static=%t", write.CanStateChange(), read.CanStateChange(), staticRead.CanStateChange())
	}
}

func TestBuildSurfaceMapDeterministic(t *testing.T) {
	uuid := "11111111-2222-4333-8444-555555555555"
	observations := []SurfaceObservation{
		{
			ID: "traffic-1", Source: "captured-traffic", Identity: "A", Method: "GET",
			URL: "https://app.example/api/v1/invoices/" + uuid, Status: 200,
			ResponseBody: `{"id":"` + uuid + `","tenant":"alpha","secret":"ALPHA-INVOICE-SECRET"}`,
		},
		{
			ID: "dom-1", Source: "browser-dom", Method: "GET",
			URL: "https://app.example/api/v1/invoices/" + uuid,
		},
		{
			ID: "bundle-1", Source: "js-bundle", Text: `fetch("/api/v1/invoices/` + uuid + `")`,
		},
	}
	forward := BuildSurfaceMap(observations)
	reversed := BuildSurfaceMap([]SurfaceObservation{observations[2], observations[1], observations[0]})

	forwardJSON, err := json.Marshal(forward)
	if err != nil {
		t.Fatal(err)
	}
	reversedJSON, err := json.Marshal(reversed)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(forwardJSON, reversedJSON) {
		t.Fatalf("BuildSurfaceMap is order-dependent:\nforward=%s\nreversed=%s", forwardJSON, reversedJSON)
	}
	object := findSurfaceByURL(t, forward, "https://app.example/api/v1/invoices/"+uuid)
	if len(object.Sources) != 2 {
		t.Fatalf("sources = %v, want captured traffic and DOM evidence", object.Sources)
	}
	ownerSeen := false
	for _, ref := range object.Refs {
		if ref.Value != uuid || ref.Kind != RefUUID {
			t.Fatalf("refs = %+v, want only UUID %s", object.Refs, uuid)
		}
		if ref.Owner == "A" {
			ownerSeen = true
		}
	}
	if !ownerSeen {
		t.Fatalf("refs = %+v, want at least one UUID owned by A", object.Refs)
	}
	findSurfaceByURL(t, forward, "http://surface.invalid/api/v1/invoices/"+uuid)
}

func findSurfaceByURL(t *testing.T, surfaces []Surface, rawURL string) Surface {
	t.Helper()
	for _, surface := range surfaces {
		if surface.URL == rawURL {
			return surface
		}
	}
	t.Fatalf("surface %q not found in %+v", rawURL, surfaces)
	return Surface{}
}
