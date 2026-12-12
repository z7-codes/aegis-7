package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestHuntRankingSignatures(t *testing.T) {
	pathCases := []struct{ input, want string }{
		{"https://lab.example.test/api/v1/users/42?role=viewer", "lab.example.test|/api/v1/users/{id}"},
		{"https://lab.example.test/api/v1/users/550e8400-e29b-41d4-a716-446655440000", "lab.example.test|/api/v1/users/{uuid}"},
		{"https://lab.example.test/api/v1/users/0123456789abcdef", "lab.example.test|/api/v1/users/{id}"},
		{"not a url", ""},
	}
	for _, c := range pathCases {
		if got := huntPathPattern(c.input); got != c.want {
			t.Errorf("huntPathPattern(%q) = %q, want %q", c.input, got, c.want)
		}
	}

	if got, want := huntParamSignature("https://lab.example.test/api?role=viewer&tenant=acme"),
		"lab.example.test|role,tenant"; got != want {
		t.Fatalf("huntParamSignature = %q, want %q", got, want)
	}
	if got := huntParamSignature("https://lab.example.test/api"); got != "" {
		t.Fatalf("query-less URL should have no param signature, got %q", got)
	}

	shapeCases := []struct{ input, want string }{
		{`{"id":1,"role":"viewer"}`, "id,role"},
		{`{"data":{"id":1},"items":[{"id":2}]}`, "data,data.id,items,items[],items[].id"},
		{`not json`, ""},
		{`[]`, ""},
	}
	for _, c := range shapeCases {
		if got := huntResponseShape(c.input); got != c.want {
			t.Errorf("huntResponseShape(%q) = %q, want %q", c.input, got, c.want)
		}
	}
}

func TestHuntGraphRankingRequiresDifferentFlaggedSurface(t *testing.T) {
	graph := newHuntGraphSignatures()
	source := "https://lab.example.test/api/v1/users/42?role=viewer"
	graph.add(graph.paths, huntPathPattern(source), source)
	graph.add(graph.params, huntParamSignature(source), source)
	graph.add(graph.shapes, huntResponseShape(`{"id":42,"role":"viewer"}`), source)

	shared := &huntSurface{
		Value: "https://lab.example.test/api/v1/users/99?role=viewer",
		URL:   "https://lab.example.test/api/v1/users/99?role=viewer",
		Shape: huntResponseShape(`{"id":99,"role":"viewer"}`),
	}
	bonus, hints := huntGraphRanking(shared, graph)
	if bonus != 19 {
		t.Fatalf("shared path+param+shape bonus = %d, want 19; hints=%v", bonus, hints)
	}
	for _, want := range []string{"graph:shared-path-pattern", "graph:shared-parameter", "graph:shared-response-shape"} {
		found := false
		for _, hint := range hints {
			if hint == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing graph hint %q: %v", want, hints)
		}
	}

	self := &huntSurface{Value: source, URL: source, Shape: huntResponseShape(`{"id":42,"role":"viewer"}`)}
	if bonus, _ := huntGraphRanking(self, graph); bonus != 0 {
		t.Fatalf("a flagged surface must not boost itself, got %d", bonus)
	}
}

func maxAdviceScore(candidates []HuntAdvice, surface string) (int, bool) {
	max, found := 0, false
	for _, candidate := range candidates {
		if candidate.Surface != surface {
			continue
		}
		if !found || candidate.Score > max {
			max, found = candidate.Score, true
		}
	}
	return max, found
}

func TestHuntAdviceGraphSignaturesChangeRanking(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	sharedURL := "https://lab.example.test/api/v1/users/99?role=viewer"
	controlURL := "https://lab.example.test/api/v1/invoices/88?role=viewer&admin=true"
	st.Traffic = append(st.Traffic,
		&TrafficEntry{
			ID: "traf-shared", URL: sharedURL, Method: "GET", Status: 200,
			Host: "lab.example.test", TaskID: task.ID,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"id":99,"role":"viewer"}`, At: now(),
		},
		&TrafficEntry{
			ID: "traf-control", URL: controlURL, Method: "GET", Status: 200,
			Host: "lab.example.test", TaskID: task.ID,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"message":"ok"}`, At: now(),
		},
	)

	before, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	sharedBefore, sharedOK := maxAdviceScore(before.Candidates, sharedURL)
	controlBefore, controlOK := maxAdviceScore(before.Candidates, controlURL)
	if !sharedOK || !controlOK {
		t.Fatalf("both fixtures must produce advice: shared=%v control=%v", sharedOK, controlOK)
	}
	if controlBefore <= sharedBefore {
		t.Fatalf("fixture should start with the control ahead: control=%d shared=%d", controlBefore, sharedBefore)
	}

	flagged := "https://lab.example.test/api/v1/users/42?role=viewer"
	st.Findings = append(st.Findings, &Finding{ID: "find-1", Asset: flagged, Title: "Prior finding"})
	st.Traffic = append(st.Traffic, &TrafficEntry{
		ID: "traf-flagged", URL: flagged, Method: "GET", Status: 200, FindingID: "find-1",
		Host: "lab.example.test", TaskID: "other-task",
		ResponseHeaders: map[string]string{"Content-Type": "application/json"},
		ResponseBody:    `{"id":42,"role":"viewer"}`, At: now(),
	})

	after, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	sharedAfter, sharedOK := maxAdviceScore(after.Candidates, sharedURL)
	controlAfter, controlOK := maxAdviceScore(after.Candidates, controlURL)
	if !sharedOK || !controlOK {
		t.Fatalf("both fixtures must remain in advice: shared=%v control=%v", sharedOK, controlOK)
	}
	if sharedAfter <= controlAfter {
		t.Fatalf("shared graph signals did not change the ranking: shared=%d control=%d", sharedAfter, controlAfter)
	}
	if after.Recommendation == nil || !strings.Contains(after.Recommendation.Surface, "/users/99") {
		t.Fatalf("recommendation should follow the graph-backed surface: %+v", after.Recommendation)
	}
	graphHint := false
	for _, candidate := range after.Candidates {
		if candidate.Surface != sharedURL {
			continue
		}
		for _, hint := range candidate.Hints {
			if strings.HasPrefix(hint, "graph:") {
				graphHint = true
			}
		}
	}
	if !graphHint {
		t.Fatalf("graph hint missing from promoted candidate: %+v", after.Candidates)
	}
}

func TestHuntAdviceRankingFactorsSumToScore(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	st.Traffic = append(st.Traffic, &TrafficEntry{
		ID: "traffic-api", URL: "https://lab.example.test/api/v1/graphql",
		Method: "GET", Status: 200, Host: "lab.example.test", TaskID: task.ID,
		ResponseHeaders: map[string]string{"Content-Type": "application/json"},
		ResponseBody:    `{"data":{"__schema":{}}}`, At: now(),
	})

	advice, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if advice.Recommendation == nil {
		t.Fatal("expected a recommendation for captured GraphQL evidence")
	}
	factorNames := map[string]bool{}
	total := 0
	for _, factor := range advice.Recommendation.RankingFactors {
		total += factor.Points
		factorNames[factor.Name] = true
		if strings.TrimSpace(factor.Reason) == "" {
			t.Errorf("ranking factor %q has no explanation", factor.Name)
		}
	}
	if total != advice.Recommendation.Score {
		t.Fatalf("ranking factors sum to %d, score = %d", total, advice.Recommendation.Score)
	}
	for _, name := range []string{"Observed evidence", "Concrete URL", "API surface", "Playbook match"} {
		if !factorNames[name] {
			t.Errorf("ranking factor %q is missing: %+v", name, advice.Recommendation.RankingFactors)
		}
	}
}

func TestHuntExhaustionPenaltyDemotesSurface(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	authURL := "https://lab.example.test/api/v1/auth/status"
	refURL := "https://lab.example.test/api/app/countries"
	st.Traffic = append(st.Traffic,
		&TrafficEntry{
			ID: "traf-auth", URL: authURL, Method: "GET", Status: 401,
			Host: "lab.example.test", TaskID: task.ID,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"error":"unauthorized"}`, At: now(),
		},
		&TrafficEntry{
			ID: "traf-ref", URL: refURL, Method: "GET", Status: 200,
			Host: "lab.example.test", TaskID: task.ID,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
			ResponseBody:    `{"countries":[]}`, At: now(),
		},
	)

	before, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	authBefore, authOK := maxAdviceScore(before.Candidates, authURL)
	refBefore, refOK := maxAdviceScore(before.Candidates, refURL)
	if !authOK || !refOK || authBefore <= refBefore {
		t.Fatalf("fixture should start with auth ahead: auth=%d ok=%v ref=%d ok=%v", authBefore, authOK, refBefore, refOK)
	}

	if penalty, hints := huntExhaustionRanking(st, task.ID, authURL); penalty != 0 || len(hints) != 0 {
		t.Fatalf("note absent should not penalize: penalty=%d hints=%v", penalty, hints)
	}
	task.Notes = append(task.Notes, Note{
		ID: "note-exhausted", Author: "operator", Kind: "limitation",
		Body: fmt.Sprintf("Surface %s: direct/differential/state-machine/trust-boundary/composition/encoding all reviewed, no further lead.", authURL),
		At:   now(),
	})

	if penalty, hints := huntExhaustionRanking(st, task.ID, authURL); penalty != -30 || len(hints) != 1 || hints[0] != "lenses-exhausted" {
		t.Fatalf("exhaustion signal not detected: penalty=%d hints=%v", penalty, hints)
	}
	if penalty, _ := huntExhaustionRanking(st, task.ID, refURL); penalty != 0 {
		t.Fatalf("a note about another surface must not penalize this one: %d", penalty)
	}

	after, err := huntAdvice(st, task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	authAfter, authOK := maxAdviceScore(after.Candidates, authURL)
	refAfter, refOK := maxAdviceScore(after.Candidates, refURL)
	if !authOK || !refOK {
		t.Fatalf("both fixtures must remain in advice: auth=%v ref=%v", authOK, refOK)
	}
	if authAfter >= refAfter {
		t.Fatalf("exhaustion decay did not demote the surface: auth=%d ref=%d", authAfter, refAfter)
	}
	if after.Recommendation == nil || strings.Contains(after.Recommendation.Surface, "/auth/") {
		t.Fatalf("exhausted surface should not be recommended: %+v", after.Recommendation)
	}
}

func TestHuntStatusDemotionStopsAtObjectRoutes(t *testing.T) {
	hasHint := func(hints []string, want string) bool {
		for _, h := range hints {
			if h == want {
				return true
			}
		}
		return false
	}
	status := &huntSurface{Value: "https://lab.example.test/status", URL: "https://lab.example.test/status", Text: "https://lab.example.test/status"}
	bonus, hints := huntSurfaceHints(status)
	if !hasHint(hints, "reference-data") || bonus >= 0 {
		t.Fatalf("/status must be demoted as reference data: bonus=%d hints=%v", bonus, hints)
	}

	orders := &huntSurface{Value: "https://lab.example.test/api/status/orders", URL: "https://lab.example.test/api/status/orders", Text: "https://lab.example.test/api/status/orders"}
	orderBonus, orderHints := huntSurfaceHints(orders)
	if hasHint(orderHints, "reference-data") {
		t.Fatalf("/api/status/orders is an object route and must not be demoted: bonus=%d hints=%v", orderBonus, orderHints)
	}
	if orderBonus < 0 {
		t.Fatalf("/api/status/orders must not receive a negative reference-data penalty: %d %v", orderBonus, orderHints)
	}

	cases := []struct {
		url  string
		want bool
	}{
		{"https://lab.example.test/status", true},
		{"https://lab.example.test/api/v1/health", true},
		{"https://lab.example.test/status?verbose=1", true},
		{"https://lab.example.test/api/status/orders", false},
		{"https://lab.example.test/api/v1/orders/status", true},
	}
	for _, c := range cases {
		if got := isLowMaterialitySurface(c.url); got != c.want {
			t.Errorf("isLowMaterialitySurface(%q) = %v, want %v", c.url, got, c.want)
		}
	}
}

func TestHuntExhaustionRequiresAllSixLenses(t *testing.T) {
	st, task := huntTestState(t, "lab.example.test", nil)
	target := "https://lab.example.test/api/v1/orders"
	task.Notes = append(task.Notes, Note{
		ID: "note-partial", Author: "operator", Kind: "limitation",
		Body: target + ": direct/differential/state-machine reviewed, no further lead.",
		At:   now(),
	})
	if penalty, _ := huntExhaustionRanking(st, task.ID, target); penalty != 0 {
		t.Fatalf("partial lens review must not trigger decay, got %d", penalty)
	}
}

func TestHuntValidationRankingBoostsValidatedSurfaces(t *testing.T) {
	if bonus, hints := huntValidationRanking(nil); bonus != 0 || len(hints) != 0 {
		t.Fatalf("nil surface must not be boosted: bonus=%d hints=%v", bonus, hints)
	}
	surface := &huntSurface{ValidatorRules: []string{
		"cors-credentialed-origin-reflection: CORS misconfiguration",
		"open-redirect-location-echo: Open redirect",
		"database-error-disclosure: SQL error disclosure",
		"directory-listing-title: Directory listing",
	}}
	bonus, hints := huntValidationRanking(surface)
	if bonus != 20 {
		t.Fatalf("bonus = %d, want 20", bonus)
	}
	if len(hints) != 3 || !strings.HasPrefix(hints[0], "validated-evidence:") {
		t.Fatalf("unexpected validation hints: %v", hints)
	}
}
