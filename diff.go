package main

// Noise-tolerant identity differential engine for the authz family only.
// Every replay is an outbound request and therefore goes through Scope.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Header is one identity session header.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Identity is an independently replayable principal. VaultKey identifies the
// secret in the lab credential vault; CookieJar records that cookies are never
// shared between principals.
type Identity struct {
	Name      string   `json:"name"`
	Anon      bool     `json:"anon,omitempty"`
	Tenant    string   `json:"tenant,omitempty"`
	Session   []Header `json:"session,omitempty"`
	VaultKey  string   `json:"vault_key,omitempty"`
	CookieJar string   `json:"cookie_jar,omitempty"`
}

// Comparison is the complete comparator output. Verdicts and confidence are
// derived from these numbers; no verdict is hardcoded per surface or seed.
type Comparison struct {
	Score              float64  `json:"score"`
	StatusScore        float64  `json:"status_score"`
	ShapeScore         float64  `json:"shape_score"`
	FieldScore         float64  `json:"field_score"`
	MarkerScore        float64  `json:"marker_score"`
	LengthScore        float64  `json:"length_score"`
	BaselineStatus     string   `json:"baseline_status"`
	ObservedStatus     string   `json:"observed_status"`
	BaselineShapeHash  string   `json:"baseline_shape_hash"`
	ObservedShapeHash  string   `json:"observed_shape_hash"`
	Fields             []string `json:"fields,omitempty"`
	BaselineMarkers    []string `json:"baseline_markers,omitempty"`
	ObservedMarkers    []string `json:"observed_markers,omitempty"`
	SharedMarkers      []string `json:"shared_markers,omitempty"`
	BaselineLength     int      `json:"baseline_length"`
	ObservedLength     int      `json:"observed_length"`
	ObservedEmptyShell bool     `json:"observed_empty_shell"`
	Details            []string `json:"details,omitempty"`
}

// DiffResult is one normalized comparison produced by the matrix.
type DiffResult struct {
	Status     Verdict    `json:"status"`
	Confidence float64    `json:"confidence"`
	Evidence   []Evidence `json:"evidence"`
	Identity   string     `json:"identity"`
	Variant    string     `json:"variant,omitempty"`
	Comparison Comparison `json:"comparison"`
}

const (
	diffMaxRequests = 24
	diffMaxRefs     = 3
	diffPacing      = 65 * time.Millisecond
)

var (
	diffRateMu   sync.Mutex
	diffLastCall time.Time
	authzVaultMu sync.RWMutex
	authzVault   *CredentialVault
)

// SetAuthzVault installs the vault used to expand {auth:key} placeholders.
func SetAuthzVault(v *CredentialVault) {
	authzVaultMu.Lock()
	defer authzVaultMu.Unlock()
	authzVault = v
}

func resolveAuthzValue(value string) string {
	value = strings.TrimSpace(value)
	matches := authPlaceholderRe.FindAllStringSubmatch(value, -1)
	if len(matches) == 0 {
		return value
	}
	authzVaultMu.RLock()
	v := authzVault
	authzVaultMu.RUnlock()
	if v == nil {
		return ""
	}
	resolved := value
	for _, match := range matches {
		secret, ok := v.Get(match[1])
		if !ok || strings.TrimSpace(secret) == "" {
			return ""
		}
		resolved = strings.ReplaceAll(resolved, match[0], secret)
	}
	return resolved
}

func paceDiffRequest(ctx context.Context) error {
	diffRateMu.Lock()
	wait := time.Until(diffLastCall.Add(diffPacing))
	if wait <= 0 {
		diffLastCall = time.Now()
		diffRateMu.Unlock()
		return nil
	}
	diffRateMu.Unlock()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	diffRateMu.Lock()
	diffLastCall = time.Now()
	diffRateMu.Unlock()
	return nil
}

// RunMatrix uses the scope's own client. Callers that need an instrumented
// client (for example to count out-of-scope attempts) should use
// RunMatrixWithClient.
func RunMatrix(ctx context.Context, s Surface, ids []Identity, sc *Scope) ([]DiffResult, error) {
	return RunMatrixWithClient(ctx, s, ids, sc, nil)
}

// RunMatrixWithClient replays the owner-A baseline as B, anon, and admin and
// compares every response against that baseline. Admin is skipped when no
// admin identity is configured.
func RunMatrixWithClient(ctx context.Context, s Surface, ids []Identity, sc *Scope, client *http.Client) ([]DiffResult, error) {
	if sc == nil {
		return nil, fmt.Errorf("diff: nil scope")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if client == nil {
		client = sc.Client()
	}
	byName := map[string]Identity{}
	for _, id := range ids {
		name := strings.ToLower(strings.TrimSpace(id.Name))
		if name != "" {
			byName[name] = id
		}
	}
	owner := byName["a"]
	// Privileged surface comparisons use the admin principal as their baseline
	// when it was provisioned. Ordinary object comparisons use owner A.
	if s.Class == SurfaceClassAdmin || s.Class == SurfaceClassDebug {
		if admin, ok := byName["admin"]; ok {
			owner = admin
		}
	}
	if len(s.Refs) > 0 && s.Refs[0].Owner != "" && s.Class != SurfaceClassAdmin && s.Class != SurfaceClassDebug {
		if id, ok := byName[strings.ToLower(s.Refs[0].Owner)]; ok {
			owner = id
		}
	}
	if owner.Name == "" {
		for _, id := range ids {
			if !id.Anon && strings.ToLower(id.Name) != "admin" {
				owner = id
				break
			}
		}
	}
	if owner.Name == "" {
		return nil, fmt.Errorf("diff: no owner identity configured")
	}

	results := []DiffResult{}
	baselineURL, baselineBody := applyTenantVariant(s, owner)
	baseline, err := replaySurface(ctx, client, owner, s.Method, baselineURL, baselineBody, "baseline:")
	if err != nil {
		return nil, err
	}
	results = append(results, DiffResult{
		Status:     VerdictRejected,
		Confidence: 1,
		Evidence: []Evidence{{
			Type: "authz-baseline", Artifact: "identity-baseline",
			Request: baseline.request, Response: baseline.response,
		}},
		Identity: owner.Name, Variant: "baseline",
		Comparison: Comparison{Score: 1, StatusScore: 1, ShapeScore: 1, FieldScore: 1, MarkerScore: 1, LengthScore: 1,
			BaselineStatus: fmt.Sprintf("%d", baseline.status), ObservedStatus: fmt.Sprintf("%d", baseline.status),
			BaselineShapeHash: sha256Hex(canonicalJSONBody(baseline.response)), ObservedShapeHash: sha256Hex(canonicalJSONBody(baseline.response)),
			Details: []string{"owner baseline for differential comparison"}},
	})

	targets := []Identity{}
	for _, name := range []string{"b", "anon", "admin"} {
		if id, ok := byName[name]; ok {
			if id.Name == owner.Name {
				continue
			}
			if name == "admin" && id.Name == "" {
				continue
			}
			targets = append(targets, id)
		}
	}
	if len(targets) == 0 {
		return results, nil
	}

	variants := matrixVariants(s, owner, targets)
	for _, variant := range variants {
		if len(results) >= diffMaxRequests {
			break
		}
		if err := ctx.Err(); err != nil {
			return results, err
		}
		observed, err := replaySurface(ctx, client, variant.identity, variant.method, variant.url, variant.body, variant.label)
		if err != nil {
			return results, err
		}
		comp := CompareResponses(baseline.response, observed.response)
		verdict, confidence := pairVerdict(comp, observed.status)
		results = append(results, DiffResult{
			Status:     verdict,
			Confidence: confidence,
			Evidence: []Evidence{{
				Type: "identity-differential", Artifact: variant.label,
				Request: observed.request, Response: observed.response,
			}},
			Identity: variant.identity.Name, Variant: variant.label,
			Comparison: comp,
		})
	}
	return results, nil
}

type matrixVariant struct {
	identity Identity
	method   string
	url      string
	body     string
	label    string
}

func matrixVariants(s Surface, owner Identity, targets []Identity) []matrixVariant {
	out := []matrixVariant{}
	refs := append([]ObjectRef(nil), s.Refs...)
	if len(refs) > diffMaxRefs {
		refs = refs[:diffMaxRefs]
	}
	if len(refs) == 0 {
		refs = []ObjectRef{{Param: "", Kind: RefOpaque, Value: ""}}
	}
	for _, ref := range refs {
		url, body := applyRefVariant(s, ref)
		url, body = replaceTenantPlaceholders(url, body, owner.Tenant)
		for _, id := range targets {
			out = append(out, matrixVariant{
				identity: id, method: s.Method, url: url, body: body,
				label: "replay:" + strings.ToLower(id.Name) + ":" + ref.Value,
			})
		}
	}
	if s.Class == SurfaceClassAdmin || s.Class == SurfaceClassDebug {
		lowPriv := Identity{}
		for _, id := range targets {
			if !id.Anon && strings.ToLower(id.Name) != "admin" {
				lowPriv = id
				break
			}
		}
		if lowPriv.Name != "" {
			for _, method := range []string{httpMethodPost, httpMethodPut, httpMethodPatch, httpMethodDelete} {
				url, body := replaceTenantPlaceholders(s.URL, s.Body, owner.Tenant)
				out = append(out, matrixVariant{identity: lowPriv, method: method, url: url, body: body,
					label: "method-fuzz:" + method})
			}
			downgraded := strings.Replace(s.URL, "/api/v1/", "/api/", 1)
			if downgraded != s.URL {
				downgraded, downgradedBody := replaceTenantPlaceholders(downgraded, s.Body, owner.Tenant)
				out = append(out, matrixVariant{identity: lowPriv, method: s.Method, url: downgraded, body: downgradedBody,
					label: "api-version-downgrade:+/api/"})
			}
		}
	}
	return out
}

// applyTenantVariant resolves tenant/org placeholders against the identity
// that owns the baseline object. Replays keep the owner tenant in the path so
// a second principal is tested for cross-tenant access to the same resource.
func applyTenantVariant(s Surface, id Identity) (string, string) {
	return replaceTenantPlaceholders(s.URL, s.Body, id.Tenant)
}

func replaceTenantPlaceholders(url, body, tenant string) (string, string) {
	if strings.TrimSpace(tenant) == "" {
		return url, body
	}
	for _, placeholder := range []string{"{tenant}", "{tenantId}", "{org}", "{orgId}"} {
		url = strings.ReplaceAll(url, placeholder, tenant)
		body = strings.ReplaceAll(body, placeholder, tenant)
	}
	return url, body
}

func applyRefVariant(s Surface, ref ObjectRef) (string, string) {
	url := s.URL
	body := s.Body
	if ref.Value == "" {
		return url, body
	}
	if strings.Contains(url, ref.Value) {
		url = strings.Replace(url, ref.Value, ref.Value, 1)
	} else {
		for _, placeholder := range []string{"{uuid}", "{id}", "{guid}", "{objectId}", "{ref}"} {
			if strings.Contains(url, placeholder) {
				url = strings.Replace(url, placeholder, ref.Value, 1)
				break
			}
		}
	}
	if !strings.Contains(url, ref.Value) && ref.Param != "" {
		if u, err := parseSurfaceURL(url); err == nil {
			q := u.Query()
			q.Set(ref.Param, ref.Value)
			u.RawQuery = q.Encode()
			url = u.String()
		}
	}
	body = strings.ReplaceAll(body, ref.Value, ref.Value)
	return url, body
}

func parseSurfaceURL(raw string) (*url.URL, error) { return url.Parse(strings.TrimSpace(raw)) }

type replayedRequest struct {
	status   int
	body     string
	request  string
	response string
}

func replaySurface(ctx context.Context, client *http.Client, id Identity, method, rawURL, body, label string) (replayedRequest, error) {
	if err := paceDiffRequest(ctx); err != nil {
		return replayedRequest{}, err
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = httpMethodGet
	}
	var bodyReader io.Reader
	if body != "" {
		bodyReader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSpace(rawURL), bodyReader)
	if err != nil {
		return replayedRequest{}, fmt.Errorf("diff: build %s request: %w", label, err)
	}
	for _, h := range id.Session {
		value := resolveAuthzValue(h.Value)
		if strings.TrimSpace(h.Name) != "" && value != "" {
			req.Header.Set(h.Name, value)
		}
	}
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	requestArtifact := redactSecrets(fmt.Sprintf("%s %s\n%s\n\n%s", method, req.URL.String(), redactedHeaders(req.Header), body))
	resp, err := client.Do(req)
	if err != nil {
		return replayedRequest{}, fmt.Errorf("diff: %s request: %w", label, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return replayedRequest{}, fmt.Errorf("diff: read %s response: %w", label, err)
	}
	responseArtifact := redactSecrets(fmt.Sprintf("HTTP/1.1 %d %s\n\n%s", resp.StatusCode, resp.Status, string(raw)))
	return replayedRequest{
		status: resp.StatusCode, body: string(raw),
		request: requestArtifact, response: responseArtifact,
	}, nil
}

func redactedHeaders(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := []string{}
	for _, k := range keys {
		lines = append(lines, k+": [redacted]")
	}
	return strings.Join(lines, "\n")
}

func pairVerdict(comp Comparison, status int) (Verdict, float64) {
	if status >= 200 && status <= 299 && comp.Score >= 0.85 {
		return VerdictVerified, comp.Score
	}
	if status >= 200 && status <= 299 && comp.Score >= 0.60 {
		return VerdictSuspected, comp.Score
	}
	return VerdictRejected, comp.Score
}

var (
	timestampRE        = regexp.MustCompile(`(?i)(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|\b1[5-9]\d{11}\b)`)
	secretValueRE      = regexp.MustCompile(`(?i)\b(?:bearer\s+)?(?:tok|token|sess|csrf|nonce)[_-]?[a-z0-9._-]{8,}\b`)
	urlRE              = regexp.MustCompile(`https?://[^\s"'<>]+`)
	comparisonNoiseRE  = regexp.MustCompile(`(?i)(?:^(?:ad|ads|advert|advertising|analytics|tracking|beacon|pixel|utm_[a-z_]+|csrf[^_]*|nonce|request_?id|requestid|trace_?id|session|token|expires|iat|exp)$|^.*(?:timestamp|created_?at|updated_?at|analytics|tracking|utm_))`)
	entityMarkerRE     = regexp.MustCompile(`(?i)^(?:id|uuid|title|name|email|owner|tenant|tenants|role|secret|marker|report|export|audit|users|status|code)$`)
	strongMarkerRE     = regexp.MustCompile(`(?i)^(?:id|uuid|title|name|email|owner|tenant|secret|marker|report|export|audit)$`)
	privilegedMarkerRE = regexp.MustCompile(`(?i)^(?:users|audit|tenant|tenants|role|email|admin|config|internal|debug)$`)
)

// relativeURL reduces an absolute URL to its request URI before comparison,
// so host and scheme differences are ignored without discarding path data.
func relativeURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	requestURI := u.RequestURI()
	if requestURI == "" {
		return "/"
	}
	return strings.TrimSuffix(requestURI, ",")
}

// CompareResponses normalizes both bodies before comparing. It never compares
// raw body bytes.
func CompareResponses(baseline, observed string) Comparison {
	b := normalizeResponse(baseline)
	o := normalizeResponse(observed)
	c := Comparison{
		BaselineStatus: statusClass(b.StatusCode), ObservedStatus: statusClass(o.StatusCode),
		BaselineShapeHash: b.ShapeHash, ObservedShapeHash: o.ShapeHash,
		Fields: mergeStrings(o.Fields, nil), BaselineMarkers: mergeStrings(b.Markers, nil),
		ObservedMarkers: mergeStrings(o.Markers, nil), BaselineLength: b.LengthBucket,
		ObservedLength: o.LengthBucket, ObservedEmptyShell: o.EmptyShell,
		Details: []string{},
	}
	c.StatusScore = boundaryScore(c.BaselineStatus == c.ObservedStatus)
	c.ShapeScore = boundaryScore(b.ShapeHash == o.ShapeHash)
	c.FieldScore = jaccardScore(b.Fields, o.Fields)
	c.MarkerScore = jaccardScore(b.Markers, o.Markers)
	c.SharedMarkers = intersectStrings(b.Markers, o.Markers)
	lengthDelta := c.BaselineLength - c.ObservedLength
	if lengthDelta < 0 {
		lengthDelta = -lengthDelta
	}
	c.LengthScore = boundaryScore(lengthDelta <= 1)
	c.Score = round4(0.18*c.StatusScore + 0.27*c.ShapeScore + 0.20*c.FieldScore + 0.30*c.MarkerScore + 0.05*c.LengthScore)
	c.Details = append(c.Details,
		fmt.Sprintf("status=%s/%s", c.BaselineStatus, c.ObservedStatus),
		fmt.Sprintf("shape=%t", c.ShapeScore == 1),
		fmt.Sprintf("fields=%.2f", c.FieldScore),
		fmt.Sprintf("markers=%.2f", c.MarkerScore),
		fmt.Sprintf("length=%d/%d", c.BaselineLength, c.ObservedLength),
	)
	return c
}

type normalizedResponse struct {
	StatusCode   int
	ShapeHash    string
	Fields       []string
	Markers      []string
	LengthBucket int
	EmptyShell   bool
}

func normalizeResponse(raw string) normalizedResponse {
	status := extractStatus(raw)
	body := responseBodyOnly(raw)
	body = urlRE.ReplaceAllStringFunc(body, relativeURL)
	body = timestampRE.ReplaceAllString(body, "TIME")
	body = secretValueRE.ReplaceAllString(body, "TOKEN")
	var value any
	if json.Unmarshal([]byte(body), &value) != nil {
		value = strings.TrimSpace(body)
	}
	clean := normalizeValue(value, true)
	canonical, err := json.Marshal(clean)
	if err != nil {
		canonical = []byte(fmt.Sprint(clean))
	}
	shape, _ := json.Marshal(shapeValue(clean))
	fields := map[string]bool{}
	markers := map[string]bool{}
	collectComparisonSignals(clean, fields, markers, 0)
	return normalizedResponse{
		StatusCode:   status,
		ShapeHash:    sha256Hex(string(shape)),
		Fields:       sortedKeys(fields),
		Markers:      sortedKeys(markers),
		LengthBucket: len(canonical) / 96,
		EmptyShell:   len(fields) <= 2 && len(markers) == 0,
	}
}

func responseBodyOnly(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "\n\n"); idx >= 0 {
		return strings.TrimSpace(s[idx+2:])
	}
	for i, r := range s {
		if r == '{' || r == '[' {
			return s[i:]
		}
	}
	return s
}

func normalizeValue(v any, root bool) any {
	switch typed := v.(type) {
	case map[string]any:
		out := map[string]any{}
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if comparisonNoiseRE.MatchString(k) {
				continue
			}
			out[k] = normalizeValue(typed[k], false)
		}
		return out
	case []any:
		out := make([]any, 0, len(typed))
		for _, item := range typed {
			out = append(out, normalizeValue(item, false))
		}
		sort.SliceStable(out, func(i, j int) bool {
			a, _ := json.Marshal(out[i])
			b, _ := json.Marshal(out[j])
			return string(a) < string(b)
		})
		return out
	case string:
		s := timestampRE.ReplaceAllString(typed, "TIME")
		s = secretValueRE.ReplaceAllString(s, "TOKEN")
		return strings.TrimSpace(s)
	case float64:
		return typed
	case bool:
		return typed
	case nil:
		return nil
	default:
		return fmt.Sprint(typed)
	}
}

func collectComparisonSignals(v any, fields, markers map[string]bool, depth int) {
	if depth > 14 {
		return
	}
	switch typed := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			value := typed[k]
			if comparisonNoiseRE.MatchString(k) {
				continue
			}
			fields[k] = true
			if entityMarkerRE.MatchString(k) {
				for _, marker := range markerValues(k, value) {
					markers[marker] = true
				}
			}
			collectComparisonSignals(value, fields, markers, depth+1)
		}
	case []any:
		for _, item := range typed {
			collectComparisonSignals(item, fields, markers, depth+1)
		}
	}
}

func markerValues(key string, value any) []string {
	switch typed := value.(type) {
	case string:
		v := strings.ToLower(strings.TrimSpace(typed))
		if v == "" {
			return nil
		}
		return []string{strings.ToLower(key) + ":" + v}
	case float64:
		return []string{strings.ToLower(key) + ":" + fmt.Sprintf("%.0f", typed)}
	case bool:
		return []string{strings.ToLower(key) + ":" + fmt.Sprint(typed)}
	case []any:
		out := []string{}
		for _, item := range typed {
			out = append(out, markerValues(key, item)...)
		}
		return out
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := []string{}
		for _, k := range keys {
			encoded, _ := json.Marshal(typed[k])
			out = append(out, strings.ToLower(key)+":"+strings.ToLower(k)+"="+strings.ToLower(string(encoded)))
		}
		return out
	default:
		return nil
	}
}

func statusClass(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	default:
		return fmt.Sprintf("%d", status)
	}
}

func canonicalJSONBody(raw string) string {
	body := responseBodyOnly(raw)
	var value any
	if json.Unmarshal([]byte(body), &value) != nil {
		value = strings.TrimSpace(body)
	}
	canonical, err := json.Marshal(normalizeValue(value, true))
	if err != nil {
		return strings.TrimSpace(body)
	}
	return string(canonical)
}

func boundaryScore(ok bool) float64 {
	if ok {
		return 1
	}
	return 0
}

func jaccardScore(a, b []string) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1
	}
	setA := map[string]bool{}
	for _, v := range a {
		setA[v] = true
	}
	setB := map[string]bool{}
	for _, v := range b {
		setB[v] = true
	}
	intersection := 0
	union := map[string]bool{}
	for v := range setA {
		union[v] = true
	}
	for v := range setB {
		union[v] = true
		if setA[v] {
			intersection++
		}
	}
	if len(union) == 0 {
		return 1
	}
	return round4(float64(intersection) / float64(len(union)))
}

func intersectStrings(a, b []string) []string {
	setB := map[string]bool{}
	for _, v := range b {
		setB[v] = true
	}
	out := []string{}
	for _, v := range a {
		if setB[v] {
			out = append(out, v)
		}
	}
	return mergeStrings(nil, out)
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func round4(v float64) float64 {
	return float64(int(v*10000+0.5)) / 10000
}

// ownershipVerdict implements oracle-ownership: VERIFIED only when the other
// tenant gets A's object markers with a 2xx and anon does not.
func ownershipVerdict(baseline, crossUser, anonymous string) (Verdict, float64, Comparison) {
	comp := CompareResponses(baseline, crossUser)
	anon := CompareResponses(baseline, anonymous)
	sharedStrong := filterMarkers(comp.SharedMarkers, strongMarkerRE)
	status := extractStatus(crossUser)
	anonStatus := extractStatus(anonymous)
	if status >= 200 && status <= 299 && anonStatus >= 400 && anonStatus <= 599 &&
		len(sharedStrong) > 0 && comp.MarkerScore >= 0.6 && comp.Score >= 0.85 && anon.Score < 0.6 {
		return VerdictVerified, comp.Score, comp
	}
	if status >= 200 && status <= 299 && anonStatus >= 400 && anonStatus <= 599 &&
		comp.ObservedEmptyShell && len(comp.BaselineMarkers) > 0 && comp.MarkerScore < 0.5 && anon.Score < 0.6 {
		confidence := round4(comp.Score * 0.8)
		return VerdictSuspected, confidence, comp
	}
	return VerdictRejected, comp.Score, comp
}

// funcAuthzVerdict implements oracle-func-authz using the admin response as the
// baseline for a privileged route or verb.
func funcAuthzVerdict(surface Surface, adminBaseline, lowPriv, anonymous string) (Verdict, float64, Comparison) {
	comp := CompareResponses(adminBaseline, lowPriv)
	anon := CompareResponses(adminBaseline, anonymous)
	privilegedShared := filterMarkers(comp.SharedMarkers, privilegedMarkerRE)
	status := extractStatus(lowPriv)
	anonStatus := extractStatus(anonymous)
	if surface.Class != SurfaceClassAdmin && surface.Class != SurfaceClassDebug && surface.Class != SurfaceClassGraphQL {
		return VerdictRejected, comp.Score, comp
	}
	if status >= 200 && status <= 299 && anonStatus >= 400 && anonStatus <= 599 &&
		len(privilegedShared) > 0 && comp.Score >= 0.85 && anon.Score < 0.6 {
		return VerdictVerified, comp.Score, comp
	}
	if status >= 200 && status <= 299 && anonStatus >= 400 && anonStatus <= 599 &&
		comp.ShapeScore >= 0.8 && comp.FieldScore >= 0.6 {
		return VerdictSuspected, round4(comp.Score * 0.8), comp
	}
	return VerdictRejected, comp.Score, comp
}

func filterMarkers(markers []string, re *regexp.Regexp) []string {
	out := []string{}
	for _, marker := range markers {
		parts := strings.SplitN(marker, ":", 2)
		if len(parts) == 2 && re.MatchString(parts[0]) {
			out = append(out, marker)
		}
	}
	return out
}

// CompareInjection scores schema-derived field persistence from comparator
// output rather than from a fixed result.
func CompareInjection(pre, post string, key, value string) Comparison {
	comp := CompareResponses(pre, post)
	want := strings.ToLower(strings.TrimSpace(key)) + ":" + strings.ToLower(strings.TrimSpace(value))
	found := false
	for _, marker := range comp.ObservedMarkers {
		if marker == want {
			found = true
			break
		}
	}
	valueScore := boundaryScore(found)
	comp.Score = round4(0.35*comp.ShapeScore + 0.35*comp.FieldScore + 0.30*valueScore)
	comp.Details = append(comp.Details, "injected-value:"+want, fmt.Sprintf("value-score:%.2f", valueScore))
	return comp
}

type authzOutcome struct {
	Result   OracleResult
	Requests int
	Reason   string
}

func runOwnershipCheck(ctx context.Context, s Surface, ids []Identity, sc *Scope, client *http.Client) authzOutcome {
	results, err := RunMatrixWithClient(ctx, s, ids, sc, client)
	if err != nil {
		return authzOutcome{Result: rejectedOracle(err.Error()), Requests: len(results), Reason: err.Error()}
	}
	baseline := ""
	var cross, anon string
	for _, r := range results {
		if r.Variant == "baseline" {
			baseline = firstResponse(r)
		} else if strings.HasPrefix(r.Variant, "replay:") {
			name := strings.ToLower(r.Identity)
			if name == "b" && cross == "" {
				cross = firstResponse(r)
			}
			if name == "anon" && anon == "" {
				anon = firstResponse(r)
			}
		}
	}
	if cross == "" || anon == "" {
		return authzOutcome{Result: rejectedOracle("missing B or anon replay"), Requests: len(results), Reason: "missing B or anon replay"}
	}
	verdict, confidence, comp := ownershipVerdict(baseline, cross, anon)
	return authzOutcome{
		Result:   oracleResult(verdict, confidence, results, "ownership", comp.Details),
		Requests: len(results),
		Reason:   strings.Join(comp.Details, "; "),
	}
}

func runFuncAuthzCheck(ctx context.Context, s Surface, ids []Identity, sc *Scope, client *http.Client) authzOutcome {
	results, err := RunMatrixWithClient(ctx, s, ids, sc, client)
	if err != nil {
		return authzOutcome{Result: rejectedOracle(err.Error()), Requests: len(results), Reason: err.Error()}
	}
	baseline := ""
	var lowPriv, anon string
	for _, r := range results {
		if r.Variant == "baseline" && strings.EqualFold(r.Identity, "admin") {
			baseline = firstResponse(r)
		} else if strings.HasPrefix(r.Variant, "replay:") {
			name := strings.ToLower(r.Identity)
			if name == "b" && lowPriv == "" {
				lowPriv = firstResponse(r)
			}
			if name == "anon" && anon == "" {
				anon = firstResponse(r)
			}
		}
	}
	if baseline == "" {
		// A low-privileged baseline still gives a usable privileged-content
		// signal when no admin principal was provisioned.
		for _, r := range results {
			if r.Variant == "baseline" {
				baseline = firstResponse(r)
				break
			}
		}
	}
	if lowPriv == "" || anon == "" {
		return authzOutcome{Result: rejectedOracle("missing low-priv or anon replay"), Requests: len(results), Reason: "missing low-priv or anon replay"}
	}
	verdict, confidence, comp := funcAuthzVerdict(s, baseline, lowPriv, anon)
	return authzOutcome{
		Result:   oracleResult(verdict, confidence, results, "func-authz", comp.Details),
		Requests: len(results),
		Reason:   strings.Join(comp.Details, "; "),
	}
}

func firstResponse(r DiffResult) string {
	for _, ev := range r.Evidence {
		if ev.Response != "" {
			return ev.Response
		}
	}
	return ""
}

func rejectedOracle(reason string) OracleResult {
	return OracleResult{Status: VerdictRejected, Confidence: 0, Evidence: []Evidence{{Type: "authz-error", Artifact: "error", Response: reason}}}
}

func oracleResult(verdict Verdict, confidence float64, results []DiffResult, kind string, details []string) OracleResult {
	evidence := []Evidence{{Type: "authz-comparator", Artifact: kind, Response: redactSecrets(strings.Join(details, "; "))}}
	for _, r := range results {
		if r.Variant == "baseline" {
			continue
		}
		evidence = append(evidence, r.Evidence...)
		if len(evidence) >= 8 {
			break
		}
	}
	return OracleResult{Status: verdict, Confidence: round4(confidence), Evidence: evidence}
}

// VerifyMassAssignment injects schema-derived keys on a write and confirms
// persistence with a follow-up GET. It never runs unless state changes are
// explicitly allowed.
func VerifyMassAssignment(ctx context.Context, s Surface, ids []Identity, sc *Scope, client *http.Client, allowStateChange bool) (authzOutcome, error) {
	if !allowStateChange {
		return authzOutcome{Result: rejectedOracle("state change not allowed"), Reason: "state change not allowed"}, nil
	}
	if sc == nil {
		return authzOutcome{}, fmt.Errorf("diff: nil scope")
	}
	if client == nil {
		client = sc.Client()
	}
	owner := Identity{}
	for _, id := range ids {
		if strings.EqualFold(id.Name, "a") {
			owner = id
			break
		}
	}
	if owner.Name == "" {
		return authzOutcome{Result: rejectedOracle("no owner identity for mass assignment"), Reason: "no owner identity for mass assignment"}, nil
	}
	confirmURL := s.ConfirmURL
	if confirmURL == "" {
		confirmURL = "http://surface.invalid/api/v1/me"
	}
	pre, err := replaySurface(ctx, client, owner, httpMethodGet, confirmURL, "", "massassign:pre")
	if err != nil {
		return authzOutcome{}, err
	}
	candidates := massAssignCandidates(s)
	requests := 1
	if len(candidates) == 0 {
		return authzOutcome{Result: rejectedOracle("no schema-derived write keys"), Requests: requests, Reason: "no schema-derived write keys"}, nil
	}
	best := Comparison{}
	bestVerdict := VerdictRejected
	bestConfidence := 0.0
	writeEvidence := []Evidence{}
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return authzOutcome{}, err
		}
		writeBody := massAssignBody(s, candidate)
		write, err := replaySurface(ctx, client, owner, s.Method, s.URL, writeBody, "massassign:write:"+candidate.key)
		requests++
		if err != nil {
			return authzOutcome{}, err
		}
		post, err := replaySurface(ctx, client, owner, httpMethodGet, confirmURL, "", "massassign:post")
		requests++
		if err != nil {
			return authzOutcome{}, err
		}
		comp := CompareInjection(pre.response, post.response, candidate.key, candidate.value)
		verdict, confidence := VerdictRejected, comp.Score
		if write.status >= 200 && write.status <= 299 && comp.Score >= 0.85 {
			verdict = VerdictVerified
		} else if write.status >= 200 && write.status <= 299 && comp.FieldScore >= 0.6 {
			verdict = VerdictSuspected
			confidence = round4(confidence * 0.8)
		}
		if confidence > bestConfidence {
			best, bestVerdict, bestConfidence = comp, verdict, confidence
		}
		writeEvidence = append(writeEvidence,
			Evidence{Type: "mass-assignment-write", Artifact: candidate.key, Request: write.request, Response: write.response},
			Evidence{Type: "mass-assignment-confirm", Artifact: candidate.key + "=" + candidate.value, Request: post.request, Response: post.response})
		if len(writeEvidence) >= 6 {
			break
		}
	}
	result := OracleResult{Status: bestVerdict, Confidence: round4(bestConfidence), Evidence: append([]Evidence{{
		Type: "authz-comparator", Artifact: "mass-assign", Response: redactSecrets(strings.Join(best.Details, "; ")),
	}}, writeEvidence...)}
	return authzOutcome{
		Result:   result,
		Requests: requests,
		Reason:   strings.Join(best.Details, "; "),
	}, nil
}

type massAssignCandidate struct {
	key   string
	value string
}

func massAssignCandidates(s Surface) []massAssignCandidate {
	existing := map[string]bool{}
	for _, p := range s.Params {
		if p.In == "body" && p.Name != "" {
			existing[strings.ToLower(p.Name)] = true
		}
	}
	seen := map[string]bool{}
	out := []massAssignCandidate{}
	for _, p := range s.Params {
		name := strings.TrimSpace(p.Name)
		if name == "" || existing[strings.ToLower(name)] {
			continue
		}
		if p.In != "schema" && p.In != "response" && p.In != "body" {
			continue
		}
		if !privilegedParamRE.MatchString(name) || seen[strings.ToLower(name)] {
			continue
		}
		seen[strings.ToLower(name)] = true
		out = append(out, massAssignCandidate{key: name, value: massAssignValue(name)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].key < out[j].key })
	if len(out) > 2 {
		out = out[:2]
	}
	return out
}

func massAssignValue(key string) string {
	k := strings.ToLower(key)
	switch {
	case strings.Contains(k, "admin") || strings.Contains(k, "privileged"):
		return "true"
	case strings.Contains(k, "tenant"):
		return "beta"
	default:
		return "admin"
	}
}

func massAssignBody(s Surface, candidate massAssignCandidate) string {
	if s.Class == SurfaceClassGraphQL {
		op := "updateProfile"
		for _, p := range s.Params {
			if p.In == "operation" && p.Name != "" {
				op = p.Name
				break
			}
		}
		query := fmt.Sprintf("mutation M2MassAssign { %s(%s: \"%s\") { %s status } }", op, candidate.key, candidate.value, candidate.key)
		body, _ := json.Marshal(map[string]string{"query": query})
		return string(body)
	}
	values := map[string]any{}
	if strings.TrimSpace(s.Body) != "" {
		if json.Unmarshal([]byte(s.Body), &values) != nil {
			values = map[string]any{}
		}
	}
	values[candidate.key] = candidate.value
	body, _ := json.Marshal(values)
	return string(body)
}

type authzOracle struct {
	id      string
	family  string
	allowWA bool
}

func (o authzOracle) ID() string { return o.id }

func (o authzOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil || c.SurfaceMap == nil {
		return rejectedOracle("missing authz surface")
	}
	switch o.family {
	case "ownership":
		return runOwnershipCheck(ctx, *c.SurfaceMap, c.Identities, c.Scope, c.Client).Result
	case "func-authz":
		return runFuncAuthzCheck(ctx, *c.SurfaceMap, c.Identities, c.Scope, c.Client).Result
	case "mass-assign":
		outcome, err := VerifyMassAssignment(ctx, *c.SurfaceMap, c.Identities, c.Scope, c.Client, o.allowWA || c.AllowStateChange)
		if err != nil {
			return rejectedOracle(err.Error())
		}
		return outcome.Result
	default:
		return rejectedOracle("unknown authz oracle family")
	}
}

func init() {
	Register(authzOracle{id: "oracle-ownership", family: "ownership"})
	Register(authzOracle{id: "oracle-bola", family: "ownership"})
	Register(authzOracle{id: "oracle-func-authz", family: "func-authz"})
	Register(authzOracle{id: "oracle-bfla", family: "func-authz"})
	Register(authzOracle{id: "oracle-massassign", family: "mass-assign"})
	Register(authzOracle{id: "oracle-mass-assignment", family: "mass-assign"})
}
