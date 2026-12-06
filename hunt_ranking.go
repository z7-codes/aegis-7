package main

// Evidence-derived ranking signals for the hunt advisor. Every helper here is
// read-only: it annotates and orders existing advice, never authorizes a
// request or suppresses the approval gate.

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	huntUUIDSegmentRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	huntHexSegmentRe  = regexp.MustCompile(`(?i)^[0-9a-f]{12,}$`)
	huntNumericRe     = regexp.MustCompile(`^[0-9]+$`)
)

// huntPathPattern collapses opaque identifiers so sibling endpoints with the
// same shape (for example /users/42 and /users/99) share one signature.
func huntPathPattern(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	parts := make([]string, 0, len(segments))
	for _, segment := range segments {
		s := strings.ToLower(segment)
		switch {
		case s == "":
			continue
		case huntNumericRe.MatchString(s) || huntHexSegmentRe.MatchString(s):
			parts = append(parts, "{id}")
		case huntUUIDSegmentRe.MatchString(s):
			parts = append(parts, "{uuid}")
		default:
			parts = append(parts, s)
		}
	}
	return host + "|/" + strings.Join(parts, "/")
}

// huntParamSignature records the names (not values) of query parameters on an
// observed endpoint. Two endpoints that accept the same parameter vocabulary
// are more likely to share an authorization or validation gap.
func huntParamSignature(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	query := u.Query()
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, strings.ToLower(name))
	}
	sort.Strings(names)
	if len(names) == 0 {
		return ""
	}
	return host + "|" + strings.Join(names, ",")
}

// huntResponseShape extracts field paths from a captured JSON body. Values are
// discarded so two responses with the same structure and different data share
// a signature.
func huntResponseShape(body string) string {
	body = strings.TrimSpace(body)
	if body == "" {
		return ""
	}
	var parsed any
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return ""
	}
	fields := map[string]bool{}
	huntCollectShapeFields(parsed, "", fields)
	if len(fields) == 0 {
		return ""
	}
	out := make([]string, 0, len(fields))
	for field := range fields {
		out = append(out, field)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func huntCollectShapeFields(value any, prefix string, out map[string]bool) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			field := strings.ToLower(key)
			if prefix != "" {
				field = prefix + "." + field
			}
			out[field] = true
			huntCollectShapeFields(child, field, out)
		}
	case []any:
		if len(typed) == 0 {
			return
		}
		field := prefix + "[]"
		out[field] = true
		huntCollectShapeFields(typed[0], field, out)
	}
}

type huntGraphSignatures struct {
	paths  map[string]map[string]bool
	params map[string]map[string]bool
	shapes map[string]map[string]bool
}

func newHuntGraphSignatures() *huntGraphSignatures {
	return &huntGraphSignatures{
		paths:  map[string]map[string]bool{},
		params: map[string]map[string]bool{},
		shapes: map[string]map[string]bool{},
	}
}

func (g *huntGraphSignatures) add(bucket map[string]map[string]bool, signature, source string) {
	if g == nil || signature == "" || strings.TrimSpace(source) == "" {
		return
	}
	sources := bucket[signature]
	if sources == nil {
		sources = map[string]bool{}
		bucket[signature] = sources
	}
	sources[strings.ToLower(strings.TrimSpace(source))] = true
}

// huntBuildGraphSignatures reads engagement-wide evidence that an operator has
// already flagged: findings and traffic linked to a finding. It never derives
// new hosts or expands scope.
func huntBuildGraphSignatures(st *State) *huntGraphSignatures {
	g := newHuntGraphSignatures()
	if st == nil {
		return g
	}
	for _, finding := range st.Findings {
		if finding == nil {
			continue
		}
		source := strings.TrimSpace(finding.Asset)
		if source == "" {
			continue
		}
		g.add(g.paths, huntPathPattern(source), source)
		g.add(g.params, huntParamSignature(source), source)
	}
	for _, entry := range st.Traffic {
		if entry == nil || strings.TrimSpace(entry.FindingID) == "" {
			continue
		}
		source := strings.TrimSpace(entry.URL)
		g.add(g.paths, huntPathPattern(source), source)
		g.add(g.params, huntParamSignature(source), source)
		g.add(g.shapes, huntResponseShape(entry.ResponseBody), source)
	}
	return g
}

// huntGraphRanking boosts a surface that shares a path pattern, parameter
// vocabulary or response shape with a different flagged surface. Self-matches
// do not count, so a finding on the exact same URL does not inflate its own
// advice.
func huntGraphRanking(surface *huntSurface, graph *huntGraphSignatures) (int, []string) {
	if surface == nil || graph == nil {
		return 0, nil
	}
	value := strings.ToLower(strings.TrimSpace(surface.Value))
	checks := []struct {
		hint   string
		weight int
		key    string
		bucket map[string]map[string]bool
	}{
		{"graph:shared-path-pattern", 8, huntPathPattern(surface.URL), graph.paths},
		{"graph:shared-parameter", 6, huntParamSignature(surface.URL), graph.params},
		{"graph:shared-response-shape", 5, surface.Shape, graph.shapes},
	}
	bonus, hints := 0, []string{}
	for _, check := range checks {
		if check.key == "" {
			continue
		}
		for source := range check.bucket[check.key] {
			if source == value {
				continue
			}
			bonus += check.weight
			hints = append(hints, check.hint)
			break
		}
	}
	return bonus, hints
}

// huntLensNames mirrors the six lenses in prompts/deep-reasoning.md. A note
// that explicitly records all six as reviewed is a decay signal, not a hard
// suppression: the advisor may still surface the step, but ranks it lower.
var huntLensNames = []string{
	"direct", "differential", "state-machine", "trust-boundary", "composition", "encoding",
}

func huntExhaustionRanking(st *State, taskID, surface string) (int, []string) {
	needle := strings.ToLower(strings.TrimSpace(surface))
	if st == nil || needle == "" {
		return 0, nil
	}
	for _, task := range st.Tasks {
		if task == nil || (taskID != "" && task.ID != taskID) {
			continue
		}
		for _, note := range task.Notes {
			body := strings.ToLower(note.Body)
			if !strings.Contains(body, needle) {
				continue
			}
			allLenses := true
			for _, lens := range huntLensNames {
				if !strings.Contains(body, lens) {
					allLenses = false
					break
				}
			}
			if !allLenses || (!strings.Contains(body, "no further lead") && !strings.Contains(body, "exhausted")) {
				continue
			}
			return -30, []string{"lenses-exhausted"}
		}
	}
	return 0, nil
}

// huntValidationRanking turns deterministic verdicts from captured traffic into
// a ranking signal only. A validator candidate never authorizes a request and
// never changes a finding's validatedBy state; it simply keeps evidence-backed
// surfaces ahead of unvalidated noise in the advisor's shortlist.
// isLowMaterialitySurface reports whether the final path segment is a
// reference endpoint such as /status or /health. A deeper object route like
// /api/status/orders is not reference data and keeps its ranking.
func isLowMaterialitySurface(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return false
	}
	path := strings.TrimRight(u.Path, "/")
	if path == "" {
		return false
	}
	last := path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		last = path[i+1:]
	}
	switch strings.ToLower(last) {
	case "health", "healthz", "health_check", "status", "version", "ping":
		return true
	}
	return false
}

func huntValidationRanking(surface *huntSurface) (int, []string) {
	if surface == nil || len(surface.ValidatorRules) == 0 {
		return 0, nil
	}
	bonus := 5 * len(surface.ValidatorRules)
	hints := []string{}
	for _, rule := range surface.ValidatorRules {
		hints = append(hints, "validated-evidence:"+rule)
		if len(hints) == 3 {
			break
		}
	}
	return bonus, hints
}
