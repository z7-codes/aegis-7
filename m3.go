package main

// Shared, scope-safe plumbing for the M3 injection/reflection family.
// Every outbound request uses Case.Client, which is the scope gate's client in
// production and the instrumented client in the benchmark.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// M3Probe is one replayed or fixture-supplied request/response pair. Fixtures
// use Response as a full HTTP artifact; replay fills the same shape so the
// oracle logic is identical in unit tests and in the benchmark.
type M3Probe struct {
	Label    string      `json:"label"`
	Payload  string      `json:"payload,omitempty"`
	Request  string      `json:"request,omitempty"`
	Response string      `json:"response"`
	Headers  http.Header `json:"headers,omitempty"`
	Duration float64     `json:"duration_ms,omitempty"`
	Status   int         `json:"status,omitempty"`
}

// M3Context carries per-run, non-secret state to M3 oracles. Probes are
// optional: a fixture supplies them, while replay mode fills them in place.
type M3Context struct {
	RunID        string        `json:"run_id,omitempty"`
	DataDir      string        `json:"data_dir,omitempty"`
	Identity     Identity      `json:"identity,omitempty"`
	Collab       *CollabConfig `json:"collab,omitempty"`
	CollabHost   string        `json:"collab_host,omitempty"`
	CollabBase   string        `json:"collab_base,omitempty"`
	PayloadToken string        `json:"payload_token,omitempty"`
	Probes       []M3Probe     `json:"probes,omitempty"`
	StateChanges bool          `json:"state_changes,omitempty"`
}

type m3Response struct {
	Status   int
	Body     string
	Request  string
	Response string
	Headers  http.Header
	Duration float64
}

var m3RateMu sync.Mutex
var m3LastCall time.Time

// M3 pacing stays below the hardened lab's 20-requests-per-second bucket
// without special-casing the lab: the same pacing applies to every target.
func m3Pace(ctx context.Context) error {
	const spacing = 60 * time.Millisecond
	m3RateMu.Lock()
	wait := time.Until(m3LastCall.Add(spacing))
	if wait <= 0 {
		m3LastCall = time.Now()
		m3RateMu.Unlock()
		return nil
	}
	m3LastCall = m3LastCall.Add(spacing)
	m3RateMu.Unlock()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func m3Surface(c *Case) (Surface, bool) {
	if c != nil && c.SurfaceMap != nil && strings.TrimSpace(c.SurfaceMap.URL) != "" {
		return *c.SurfaceMap, true
	}
	if c == nil {
		return Surface{}, false
	}
	raw := strings.TrimSpace(c.Surface)
	if raw == "" {
		return Surface{}, false
	}
	if !strings.Contains(raw, "://") {
		raw = "http://surface.invalid" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Surface{}, false
	}
	return Surface{Method: httpMethodGet, URL: u.String()}, true
}

func m3Identity(c *Case) Identity {
	if c != nil && c.M3 != nil && c.M3.Identity.Name != "" {
		return c.M3.Identity
	}
	if c != nil {
		for _, id := range c.Identities {
			if !id.Anon && strings.TrimSpace(id.Name) != "" {
				return id
			}
		}
	}
	return Identity{Name: "anon", Anon: true}
}

func m3Client(c *Case) (*http.Client, *Scope, bool) {
	if c == nil || c.Client == nil || c.Scope == nil {
		return nil, nil, false
	}
	return c.Client, c.Scope, true
}

// m3ReplayOptions changes how a request is sent without changing where it may
// go: every path keeps Case.Client, so the scope gate still owns the decision.
type m3ReplayOptions struct {
	Identity *Identity // nil uses the evidence-derived identity
	NoFollow bool      // stop at the first response; used for redirect headers
	NoPace   bool      // used only by the concurrent race oracle
}

// m3Replay is the only M3 request path. It applies the evidence-derived
// identity, records a redacted request artifact, and never follows a target
// outside the scope gate because client.Do owns that decision.
func m3Replay(ctx context.Context, c *Case, method, rawURL, body string, headers map[string]string, label string) (m3Response, error) {
	return m3ReplayWith(ctx, c, m3ReplayOptions{}, method, rawURL, body, headers, label)
}

// m3ReplayAs sends a request under an explicit identity. Auth-bypass oracles
// use the anonymous identity to prove that a protected route opens without a
// session.
func m3ReplayAs(ctx context.Context, c *Case, id Identity, method, rawURL, body string, headers map[string]string, label string) (m3Response, error) {
	return m3ReplayWith(ctx, c, m3ReplayOptions{Identity: &id}, method, rawURL, body, headers, label)
}

// m3ReplayNoFollow captures a 3xx response instead of following the Location
// header. The client clone retains the scope-checking transport.
func m3ReplayNoFollow(ctx context.Context, c *Case, method, rawURL, body string, headers map[string]string, label string) (m3Response, error) {
	return m3ReplayWith(ctx, c, m3ReplayOptions{NoFollow: true}, method, rawURL, body, headers, label)
}

// m3ReplayConcurrent sends a request without the global pacing mutex so a
// race probe can actually overlap. Only the race oracle uses it.
func m3ReplayConcurrent(ctx context.Context, c *Case, method, rawURL, body string, headers map[string]string, label string) (m3Response, error) {
	return m3ReplayWith(ctx, c, m3ReplayOptions{NoPace: true}, method, rawURL, body, headers, label)
}

func m3ReplayWith(ctx context.Context, c *Case, opts m3ReplayOptions, method, rawURL, body string, headers map[string]string, label string) (m3Response, error) {
	client, _, ok := m3Client(c)
	if !ok {
		return m3Response{}, fmt.Errorf("m3: no scoped client for %s", label)
	}
	if opts.NoFollow {
		clone := *client
		clone.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &clone
	}
	if !opts.NoPace {
		if err := m3Pace(ctx); err != nil {
			return m3Response{}, err
		}
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = httpMethodGet
	}
	var reader io.Reader
	if body != "" {
		reader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSpace(rawURL), reader)
	if err != nil {
		return m3Response{}, fmt.Errorf("m3: build %s: %w", label, err)
	}
	id := m3Identity(c)
	if opts.Identity != nil {
		id = *opts.Identity
	}
	for _, h := range id.Session {
		value := resolveAuthzValue(h.Value)
		if strings.TrimSpace(h.Name) != "" && value != "" {
			req.Header.Set(h.Name, value)
		}
	}
	for name, value := range headers {
		if strings.TrimSpace(name) != "" {
			req.Header.Set(name, resolveAuthzValue(value))
		}
	}
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	requestArtifact := redactSecrets(fmt.Sprintf("%s %s\n%s\n\n%s", method, req.URL.String(), redactedHeaders(req.Header), body))
	start := time.Now()
	resp, err := client.Do(req)
	duration := float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		return m3Response{Duration: duration, Request: requestArtifact}, fmt.Errorf("m3: %s: %w", label, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return m3Response{Duration: duration, Request: requestArtifact}, fmt.Errorf("m3: read %s: %w", label, err)
	}
	responseArtifact := redactSecrets(fmt.Sprintf("HTTP/1.1 %d %s\n%s\n\n%s", resp.StatusCode, resp.Status, redactedHeaders(resp.Header), string(raw)))
	probe := m3Response{
		Status: resp.StatusCode, Body: string(raw),
		Request: requestArtifact, Response: responseArtifact,
		Headers: resp.Header.Clone(), Duration: duration,
	}
	return probe, nil
}

func m3Record(c *Case, label, payload string, r m3Response) M3Probe {
	p := M3Probe{
		Label: label, Payload: payload, Request: r.Request, Response: r.Response,
		Headers: r.Headers, Duration: r.Duration, Status: r.Status,
	}
	if c != nil && c.M3 != nil {
		c.M3.Probes = append(c.M3.Probes, p)
	}
	return p
}

func m3Probes(c *Case) []M3Probe {
	if c != nil && c.M3 != nil && len(c.M3.Probes) > 0 {
		return c.M3.Probes
	}
	if c == nil {
		return nil
	}
	p := M3Probe{Label: "response", Payload: c.Payload, Request: c.Request, Response: c.Response}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.Response)), "http/") {
		p.Status = m3StatusText(c.Response)
	}
	return []M3Probe{p}
}

func m3Body(artifact string) string {
	if i := strings.Index(artifact, "\n\n"); i >= 0 {
		return artifact[i+2:]
	}
	return artifact
}

func m3StatusText(artifact string) int {
	line := strings.TrimSpace(strings.SplitN(artifact, "\n", 2)[0])
	parts := strings.Fields(line)
	if len(parts) >= 2 {
		n, err := strconv.Atoi(parts[1])
		if err == nil {
			return n
		}
	}
	return 0
}

func m3Evidence(kind, artifact, request, response string) Evidence {
	return Evidence{Type: kind, Artifact: artifact, Request: request, Response: response}
}

// m3OOBEvidence returns a container-sourced collaborator hit separately from
// any hit at all. OOB oracles may only promote to VERIFIED from the former;
// listener self-tests and marker-only responses stay SUSPECTED.
func m3OOBEvidence(c *Case, token string, wait time.Duration) (target CollabHit, targetOK bool, anyHit CollabHit, anyOK bool) {
	subdomain, logPath := "", ""
	if c != nil && c.M3 != nil {
		if c.M3.Collab != nil {
			subdomain = c.M3.Collab.Subdomain
			if strings.TrimSpace(c.M3.Collab.LogPath) != "" {
				logPath = c.M3.Collab.LogPath
			}
		}
		if logPath == "" && strings.TrimSpace(c.M3.DataDir) != "" {
			logPath = filepath.Join(c.M3.DataDir, "collab.jsonl")
		}
	}
	if subdomain == "" || logPath == "" {
		return CollabHit{}, false, CollabHit{}, false
	}
	target, targetOK = WaitForTargetHit(logPath, subdomain, token, wait)
	if targetOK {
		return target, true, target, true
	}
	anyHit, anyOK = WaitForHit(logPath, subdomain, token, "", 0)
	return CollabHit{}, false, anyHit, anyOK
}

// m3WriteCollabEvidence persists the exact target hit used for an OOB verdict.
// The path is published beside the run result so the hit can be audited later.
func m3WriteCollabEvidence(c *Case, name string, hit CollabHit) string {
	b, err := json.MarshalIndent(hit, "", "  ")
	if err != nil {
		return ""
	}
	return m3WriteArtifact(c, name+".json", string(append(b, '\n')))
}

func m3Best(candidates []OracleResult) OracleResult {
	best := OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	rank := func(v Verdict) int {
		switch v {
		case VerdictVerified:
			return 2
		case VerdictSuspected:
			return 1
		default:
			return 0
		}
	}
	for _, r := range candidates {
		if rank(r.Status) > rank(best.Status) || (r.Status == best.Status && r.Confidence > best.Confidence) {
			best = r
		}
	}
	if best.Evidence == nil {
		best.Evidence = []Evidence{}
	}
	return best
}

func m3RandomToken(prefix string) string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return prefix + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return prefix + hex.EncodeToString(buf)
}

func m3SetQuery(rawURL, name, value string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(name, value)
	u.RawQuery = q.Encode()
	return u.String()
}

func m3SetParam(s Surface, method, param, value string) (rawURL, body string) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "POST" || method == "PUT" || method == "PATCH" {
		// Send as JSON body
		obj := map[string]any{param: value}
		b, _ := json.Marshal(obj)
		return s.URL, string(b)
	}
	return m3SetQuery(s.URL, param, value), ""
}

// m3StripQuery removes one observed parameter so a baseline can be replayed
// against the same route without the suspect value.
func m3StripQuery(rawURL, name string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Del(name)
	u.RawQuery = q.Encode()
	return u.String()
}

func m3QueryNames(s Surface) []string {
	u, err := url.Parse(strings.TrimSpace(s.URL))
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for name := range u.Query() {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, p := range s.Params {
		if strings.EqualFold(p.In, "query") && p.Name != "" && !seen[p.Name] {
			seen[p.Name] = true
			out = append(out, p.Name)
		}
	}
	sort.Strings(out)
	return out
}

func m3BodyParamNames(s Surface) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	for _, p := range s.Params {
		in := strings.ToLower(strings.TrimSpace(p.In))
		if (in == "body" || in == "form" || in == "json") && p.Name != "" {
			add(p.Name)
		}
	}
	body := strings.TrimSpace(s.Body)
	if strings.HasPrefix(body, "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(body), &obj); err == nil {
			for k := range obj {
				add(k)
			}
		}
	}
	sort.Strings(out)
	return out
}

func m3PathSegmentParams(s Surface) []string {
	u, err := url.Parse(strings.TrimSpace(s.URL))
	if err != nil {
		return nil
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	seen := map[string]bool{}
	out := []string{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		// harvest segments that look like param names or identifiers
		lp := strings.ToLower(p)
		if lp == "email" || lp == "password" || lp == "user" || lp == "id" || lp == "search" || lp == "name" || lp == "token" || lp == "redirect" {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// m3QueryCandidates keeps observed parameter names first and only falls back
// to all query/body/path keys from the same captured surface. It never invents new routes.
func m3QueryCandidates(s Surface, preferred []string) []string {
	names := m3QueryNames(s)
	for _, n := range m3BodyParamNames(s) {
		names = append(names, n)
	}
	for _, n := range m3PathSegmentParams(s) {
		names = append(names, n)
	}
	defaults := []string{"email", "password", "user", "id", "search", "name", "token", "redirect"}
	for _, d := range defaults {
		names = append(names, d)
	}
	out := []string{}
	seen := map[string]bool{}
	for _, want := range preferred {
		for _, name := range names {
			if strings.EqualFold(name, want) && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	for _, name := range names {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func m3WriteArtifact(c *Case, name, data string) string {
	if c == nil || c.M3 == nil || strings.TrimSpace(c.M3.DataDir) == "" {
		return ""
	}
	dir := c.M3.DataDir
	if err := os.MkdirAll(dir, 0755); err != nil {
		return ""
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(data), 0644); err != nil {
		return ""
	}
	return path
}

// m3ReplaceJSONStrings replaces only values equal to the observed seed value.
// It accepts body, form, filename and header fields without knowing a vendor
// schema, so the same code handles every writable input in the surface map.
func m3ReplaceJSONStrings(body, seed, payload string) (string, bool) {
	if strings.TrimSpace(seed) == "" {
		return body, false
	}
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		if strings.Contains(body, seed) {
			return strings.ReplaceAll(body, seed, payload), true
		}
		return body, false
	}
	changed := false
	var walk func(any) any
	walk = func(cur any) any {
		switch typed := cur.(type) {
		case string:
			if typed == seed {
				changed = true
				return payload
			}
			return typed
		case []any:
			for i := range typed {
				typed[i] = walk(typed[i])
			}
			return typed
		case map[string]any:
			for k, value := range typed {
				typed[k] = walk(value)
			}
			return typed
		default:
			return cur
		}
	}
	v = walk(v)
	if !changed {
		return body, false
	}
	out, err := json.Marshal(v)
	if err != nil {
		return body, false
	}
	return string(out), true
}

type m3WriteTarget struct {
	Label   string
	Body    string
	Headers map[string]string
}

// m3WriteTargets enumerates evidence-backed writable locations for stored
// probes. It includes observed body/form/header params, an explicit filename
// when upload evidence exists, and X-Filename for header-carrying uploads.
func m3WriteTargets(s Surface, payload string) []m3WriteTarget {
	seed := ""
	for _, p := range s.Params {
		if strings.EqualFold(p.In, "query") || strings.EqualFold(p.In, "path") || strings.EqualFold(p.In, "operation") {
			continue
		}
		if strings.TrimSpace(p.Value) != "" {
			seed = p.Value
			break
		}
	}
	if seed == "" {
		seed = "aegis-seed"
	}
	out := []m3WriteTarget{}
	seen := map[string]bool{}
	add := func(label, body string, headers map[string]string) {
		if seen[label] {
			return
		}
		seen[label] = true
		out = append(out, m3WriteTarget{Label: label, Body: body, Headers: headers})
	}
	if replaced, ok := m3ReplaceJSONStrings(s.Body, seed, payload); ok {
		add("body:"+seed, replaced, nil)
	}
	for _, p := range s.Params {
		if strings.EqualFold(p.In, "header") && p.Name != "" {
			add("header:"+p.Name, s.Body, map[string]string{p.Name: payload})
		}
		if (strings.EqualFold(p.In, "body") || strings.EqualFold(p.In, "form")) && p.Name != "" {
			name := p.Name
			if replaced, ok := m3ReplaceJSONStrings(s.Body, strings.TrimSpace(p.Value), payload); ok && strings.TrimSpace(p.Value) != "" {
				add("body:"+name, replaced, nil)
			} else {
				add("body:"+name, strings.TrimSpace(s.Body)+"\n"+name+"="+payload, nil)
			}
		}
	}
	if s.Class == SurfaceClassUpload || m3HasFilenameParam(s) {
		if body, ok := m3ReplaceJSONStrings(s.Body, "filename", payload); ok {
			add("filename:body", body, nil)
		}
		add("filename:header", s.Body, map[string]string{"X-Filename": payload})
	}
	if len(out) == 0 {
		add("body:whole", payload, nil)
	}
	return out
}

func m3HasFilenameParam(s Surface) bool {
	for _, p := range s.Params {
		if strings.Contains(strings.ToLower(p.Name), "filename") || strings.Contains(strings.ToLower(p.Name), "file_name") {
			return true
		}
	}
	return false
}

type m3Timing struct {
	Baseline  []float64
	Payload   []float64
	Median    float64
	Sigma     float64
	Threshold float64
	Delta     float64
	Repeats   int
}

func m3Stats(values []float64) (float64, float64) {
	if len(values) == 0 {
		return 0, 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	median := sorted[len(sorted)/2]
	if len(sorted)%2 == 0 {
		median = (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
	}
	sum := 0.0
	for _, v := range values {
		sum += (v - median) * (v - median)
	}
	return median, math.Sqrt(sum / float64(len(values)))
}

// m3TimingVerdict implements the timing discipline: baseline first, median+σ
// over five clean requests, delta at least 3σ, and 3/3 reproducibility. A 2/3
// result is a lead only; it is never reportable as a finding.
func m3TimingVerdict(t m3Timing) (Verdict, float64, string) {
	if len(t.Baseline) != 5 || len(t.Payload) < 3 {
		return VerdictRejected, 0.92, "timing baseline requires 5 clean requests and 3 payload repeats"
	}
	median, sigma := m3Stats(t.Baseline)
	threshold := 3 * sigma
	if threshold < 5 {
		threshold = 5 // floor avoids reporting sub-millisecond scheduler noise
	}
	delta := 0.0
	for _, v := range t.Payload {
		delta += v
	}
	delta /= float64(len(t.Payload))
	delta -= median
	hits := 0
	for _, v := range t.Payload {
		if v-median >= threshold {
			hits++
		}
	}
	detail := fmt.Sprintf("baseline median %.3f ms sigma %.3f ms threshold %.3f ms payload median delta %.3f ms hits %d/%d",
		median, sigma, threshold, delta, hits, len(t.Payload))
	if delta < threshold {
		return VerdictRejected, 0.94, detail
	}
	if hits == len(t.Payload) {
		return VerdictVerified, 0.92, detail
	}
	if hits == 2 {
		return VerdictSuspected, 0.70, detail + "; flaky 2/3 -> lead only"
	}
	return VerdictRejected, 0.92, detail
}

func m3HasAny(body string, signatures []string) bool {
	lower := strings.ToLower(body)
	for _, sig := range signatures {
		if sig != "" && strings.Contains(lower, strings.ToLower(sig)) {
			return true
		}
	}
	return false
}

// m3ProbeHeader reads a response header from a replay probe or from a raw
// fixture artifact. Fixtures built before headers were captured still parse.
func m3ProbeHeader(p M3Probe, name string) string {
	if v := strings.TrimSpace(p.Headers.Get(name)); v != "" {
		return v
	}
	for _, line := range strings.Split(p.Response, "\n") {
		i := strings.Index(line, ":")
		if i > 0 && strings.EqualFold(strings.TrimSpace(line[:i]), name) {
			return strings.TrimSpace(line[i+1:])
		}
	}
	return ""
}

// m3ObservedValue returns the first evidence-backed value for a named param,
// optionally constrained to locations such as header, query or body.
func m3ObservedValue(s Surface, name string, ins ...string) string {
	for _, want := range ins {
		for _, p := range s.Params {
			if strings.EqualFold(p.Name, name) && strings.EqualFold(p.In, want) && strings.TrimSpace(p.Value) != "" {
				return strings.TrimSpace(p.Value)
			}
		}
	}
	for _, p := range s.Params {
		if strings.EqualFold(p.Name, name) && strings.TrimSpace(p.Value) != "" {
			return strings.TrimSpace(p.Value)
		}
	}
	return ""
}

// m3ObservedBody builds a JSON object from body/form params observed in the
// surface map. Values are parsed as JSON when possible so negative numbers and
// booleans keep their type; everything else stays a string.
func m3ObservedBody(s Surface) (map[string]any, bool) {
	out := map[string]any{}
	found := false
	for _, p := range s.Params {
		if !strings.EqualFold(p.In, "body") && !strings.EqualFold(p.In, "form") {
			continue
		}
		if strings.TrimSpace(p.Name) == "" {
			continue
		}
		found = true
		raw := strings.TrimSpace(p.Value)
		var typed any
		if json.Unmarshal([]byte(raw), &typed) == nil {
			out[p.Name] = typed
		} else {
			out[p.Name] = raw
		}
	}
	return out, found
}

func m3JSONBody(values map[string]any) string {
	b, err := json.Marshal(values)
	if err != nil {
		return ""
	}
	return string(b)
}

// m3NeedsReplay reports whether an oracle received only the synthetic fallback
// probe and therefore must build its own evidence-backed request sequence.
func m3NeedsReplay(c *Case) bool {
	return c != nil && c.Client != nil && c.SurfaceMap != nil && len(m3Probes(c)) == 1
}
