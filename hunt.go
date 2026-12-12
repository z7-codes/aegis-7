package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed playbooks/attack-patterns.json
var defaultPlaybooksJSON []byte

// HuntPatternCheck is a narrow, human-reviewed test idea. It never executes by
// itself: the operator must queue it through the regular approval gate.
type HuntPatternCheck struct {
	ID              string            `json:"id"`
	Tool            string            `json:"tool"`
	Params          map[string]string `json:"params"`
	Rationale       string            `json:"rationale"`
	Expected        string            `json:"expected"`
	Requires        string            `json:"requires,omitempty"`
	Score           int               `json:"score,omitempty"`
	AllowHostHeader bool              `json:"allowHostHeader,omitempty"`
}

type HuntPattern struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Tech        string             `json:"tech"`
	Description string             `json:"description"`
	Signals     []string           `json:"signals"`
	Checks      []HuntPatternCheck `json:"checks"`
}

type huntPlaybookFile struct {
	Version  int           `json:"version"`
	Note     string        `json:"note"`
	Patterns []HuntPattern `json:"patterns"`
}

func defaultPlaybooks() huntPlaybookFile {
	var file huntPlaybookFile
	if err := json.Unmarshal(defaultPlaybooksJSON, &file); err != nil {
		return huntPlaybookFile{Version: 1, Patterns: []HuntPattern{}}
	}
	return file
}

type huntEvidence struct {
	Source string `json:"source"`
	Detail string `json:"detail"`
}

type huntSurface struct {
	TaskID         string         `json:"taskId"`
	TaskTitle      string         `json:"taskTitle,omitempty"`
	Kind           string         `json:"kind"`
	Value          string         `json:"value"`
	URL            string         `json:"url,omitempty"`
	Query          string         `json:"query,omitempty"`
	BaseURL        string         `json:"baseUrl,omitempty"`
	Scheme         string         `json:"-"`
	Host           string         `json:"host,omitempty"`
	LocalPath      string         `json:"localPath,omitempty"`
	Evidence       []huntEvidence `json:"evidence"`
	Text           string         `json:"-"`
	Shape          string         `json:"-"`
	ValidatorRules []string       `json:"-"`
	Score          int            `json:"-"`
}

type HuntEvidenceCounts struct {
	Tasks     int `json:"tasks"`
	ToolCalls int `json:"toolCalls"`
	Notes     int `json:"notes"`
	Traffic   int `json:"traffic"`
	Assets    int `json:"assets"`
	Surfaces  int `json:"surfaces"`
}

type HuntPatternMatch struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	MatchedSignals []string `json:"matchedSignals"`
	Surfaces       []string `json:"surfaces"`
}

// HuntHypothesis is an evidence-derived authz lead. It never authorizes a
// request; it only annotates and ranks human-reviewed advice.
type HuntHypothesis struct {
	ID           string  `json:"id"`
	Surface      string  `json:"surface"`
	OracleID     string  `json:"oracle_id"`
	Identity     string  `json:"identity"`
	SurfaceScore float64 `json:"surface_score"`
	Reason       string  `json:"reason,omitempty"`
}

type HuntAdvice struct {
	ID              string            `json:"id"`
	TaskID          string            `json:"taskId"`
	TaskTitle       string            `json:"taskTitle,omitempty"`
	Surface         string            `json:"surface"`
	PatternID       string            `json:"patternId"`
	PatternName     string            `json:"patternName"`
	CheckID         string            `json:"checkId"`
	Tool            string            `json:"tool"`
	ToolDetected    bool              `json:"toolDetected"`
	Params          map[string]string `json:"params"`
	Rationale       string            `json:"rationale"`
	Expected        string            `json:"expected"`
	Requires        string            `json:"requires,omitempty"`
	Evidence        []huntEvidence    `json:"evidence"`
	Hints           []string          `json:"hints,omitempty"`
	ValidationRules []string          `json:"validationRules,omitempty"`
	OracleID        string            `json:"oracle_id,omitempty"`
	Identity        string            `json:"identity,omitempty"`
	SurfaceScore    float64           `json:"surface_score,omitempty"`
	Score           int               `json:"score"`
	RankingFactors  []HuntRankingFactor `json:"rankingFactors"`
}

type HuntRankingFactor struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	Reason string `json:"reason"`
}

type HuntAdviceResponse struct {
	TaskID             string             `json:"taskId,omitempty"`
	EvidenceReviewed   HuntEvidenceCounts `json:"evidenceReviewed"`
	Patterns           []HuntPatternMatch `json:"patterns"`
	Hypotheses         []HuntHypothesis   `json:"hypotheses"`
	Recommendation     *HuntAdvice        `json:"recommendation"`
	Candidates         []HuntAdvice       `json:"candidates"`
	SkippedDuplicate   int                `json:"skippedDuplicate"`
	SkippedUnsafe      int                `json:"skippedUnsafe"`
	SkippedMissingTool int                `json:"skippedMissingTool"`
	SkippedNoRationale int                `json:"skippedNoRationale"`
	SkippedNoUsername  int                `json:"skippedNoUsername"`
	SkippedNoAssertion int                `json:"skippedNoAssertion"`
	SkippedSurfaceCap  int                `json:"skippedSurfaceCap"`
	SkippedBudget      int                `json:"skippedBudget"`
	Note               string             `json:"note"`
}

// huntHintRule lifts evidence-backed endpoints that are more likely to matter
// to an attacker (identity, object IDs, privileged surfaces, schemas) above
// public reference data. Hints only change ranking — never scope or approval.
type huntHintRule struct {
	label  string
	weight int
	re     *regexp.Regexp
}

var huntHintRules = []huntHintRule{
	{"auth/session", 14, regexp.MustCompile(`(?i)(?:^|[^a-z])(auth|authentication|login|logout|session|token|oauth|oidc|saml|sso|credential|password|passcode|mfa|2fa|reset|api[_-]?key|secret)(?:[^a-z]|$)`)},
	{"object-id", 10, regexp.MustCompile(`(?i)(?:^|[^a-z])(user[_-]?id|account[_-]?id|tenant[_-]?id|userId|accountId|tenantId|uuid|profile|invoice|order|booking|ticket|document|resource|object)(?:[^a-z]|$)|/id/|[?&]id=|\{id\}`)},
	{"privileged-surface", 10, regexp.MustCompile(`(?i)(?:^|[^a-z])(admin|internal|manage|config|configuration|settings|debug|actuator|swagger|openapi|graphiql|staff)(?:[^a-z]|$)`)},
	{"schema/introspection", 8, regexp.MustCompile(`(?i)(?:^|[^a-z])(graphql|__schema|introspection)(?:[^a-z]|$)|swagger\.json|openapi\.json`)},
	{"reference-data", -6, regexp.MustCompile(`(?i)(?:^|[^a-z])(countries|country|health|version|changelog|favicon|robots|sitemap)(?:[^a-z]|$)|(?:^|/)status/?(?:$|[?#])|\.(css|png|jpg|jpeg|gif|svg|woff2?|ico)(?:$|[^a-z])`)},
	{"state-change/bulk-risk", -12, regexp.MustCompile(`(?i)(?:^|[^a-z])(expire|logout|delete|remove|reset|revoke|refresh|update|create|submit|action|execute|upload|backup|export|download)(?:[^a-z]|$)`)},
}

func huntSurfaceHints(surface *huntSurface) (int, []string) {
	text := strings.ToLower(strings.TrimSpace(surface.Value + "\n" + surface.URL + "\n" + surface.Text))
	if text == "" {
		return 0, nil
	}
	bonus, hints := 0, []string{}
	for _, rule := range huntHintRules {
		if !rule.re.MatchString(text) {
			continue
		}
		bonus += rule.weight
		hints = append(hints, rule.label)
	}
	return bonus, hints
}

// huntAuthzHypotheses builds M2 authz leads from the same evidence collector
// used by /api/hunt/advice. It performs no network I/O and never crawls.
func huntAuthzHypotheses(st *State, taskID string) ([]HuntHypothesis, map[string]HuntHypothesis) {
	observations := []SurfaceObservation{}
	for _, task := range st.Tasks {
		if taskID != "" && task.ID != taskID {
			continue
		}
		for _, call := range task.ToolCalls {
			if strings.TrimSpace(call.Result) == "" {
				continue
			}
			observations = append(observations, SurfaceObservation{
				ID: call.ID, Source: "tool:" + call.Tool, Text: call.Result,
			})
		}
		for _, note := range task.Notes {
			if strings.TrimSpace(note.Body) == "" {
				continue
			}
			observations = append(observations, SurfaceObservation{
				ID: note.ID, Source: "note:" + note.Author, Text: note.Body,
			})
		}
	}
	for _, entry := range st.Traffic {
		if taskID != "" && entry.TaskID != "" && entry.TaskID != taskID {
			continue
		}
		observations = append(observations, SurfaceObservation{
			ID: entry.ID, Source: "traffic", Method: entry.Method, URL: entry.URL,
			Status: entry.Status, RequestBody: entry.RequestBody,
			ResponseBody: entry.ResponseBody,
		})
	}

	hypotheses := []HuntHypothesis{}
	byKey := map[string]HuntHypothesis{}
	for _, surface := range BuildSurfaceMap(observations) {
		hypothesis := huntHypothesisForSurface(surface)
		if hypothesis.ID == "" {
			continue
		}
		hypotheses = append(hypotheses, hypothesis)
		for _, key := range huntHypothesisKeys(surface) {
			existing, ok := byKey[key]
			if !ok || hypothesis.SurfaceScore > existing.SurfaceScore {
				byKey[key] = hypothesis
			}
		}
	}
	return hypotheses, byKey
}

func huntHypothesisForSurface(surface Surface) HuntHypothesis {
	oracleID := ""
	identity := "A"
	switch surface.Class {
	case SurfaceClassObject:
		oracleID = "oracle-ownership"
		if len(surface.Refs) > 0 && strings.TrimSpace(surface.Refs[0].Owner) != "" {
			identity = surface.Refs[0].Owner
		}
	case SurfaceClassAdmin, SurfaceClassDebug:
		oracleID = "oracle-func-authz"
		identity = "admin"
	case SurfaceClassGraphQL:
		oracleID = "oracle-massassign"
	default:
		if surface.CanStateChange() {
			for _, param := range surface.Params {
				if privilegedParamRE.MatchString(param.Name) {
					oracleID = "oracle-massassign"
					break
				}
			}
		}
	}
	if oracleID == "" || surface.Score < 0.15 || surface.URL == "" {
		return HuntHypothesis{}
	}
	sum := sha256.Sum256([]byte(surface.Method + "|" + canonicalSurfaceURL(surface.URL) + "|" + oracleID))
	reasons := append([]string{}, surface.Reasons...)
	if len(reasons) > 3 {
		reasons = reasons[:3]
	}
	return HuntHypothesis{
		ID:           hex.EncodeToString(sum[:])[:12],
		Surface:      surface.URL,
		OracleID:     oracleID,
		Identity:     identity,
		SurfaceScore: surface.Score,
		Reason:       strings.Join(reasons, "; "),
	}
}

func huntHypothesisKeys(surface Surface) []string {
	keys := []string{surface.URL, canonicalSurfaceURL(surface.URL)}
	if u, err := url.Parse(surface.URL); err == nil {
		keys = append(keys, u.Path, u.Scheme+"://"+u.Host+u.Path)
	}
	out := []string{}
	seen := map[string]bool{}
	for _, key := range keys {
		key = strings.TrimSpace(key)
		if key == "" || key == "/" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out
}

func huntMatchHypothesis(surface *huntSurface, byKey map[string]HuntHypothesis) (HuntHypothesis, bool) {
	for _, key := range []string{surface.URL, surface.Value, surface.BaseURL} {
		if hypothesis, ok := byKey[strings.TrimSpace(key)]; ok {
			return hypothesis, true
		}
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		hypothesis := byKey[key]
		if strings.Contains(strings.ToLower(surface.Text), strings.ToLower(hypothesis.Surface)) ||
			strings.Contains(strings.ToLower(surface.URL), strings.ToLower(key)) {
			return hypothesis, true
		}
	}
	return HuntHypothesis{}, false
}

var huntURLRe = regexp.MustCompile(`https?://[^\s<>"'\\)]+`)

func huntExtractURLs(text string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, m := range huntURLRe.FindAllString(text, -1) {
		v := strings.TrimRight(m, ".,;:!?)]}¡»")
		if len(v) < 10 || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// huntURLParts normalizes a URL without inventing hosts. The query is kept
// separately so it can be rendered into {url} but never into {base}. Wildcards
// are never expanded here.
func huntURLParts(raw string) (full, base, query, host string) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\r\n\x00") {
		return "", "", "", ""
	}
	if !strings.Contains(raw, "://") {
		if hostLineRe.MatchString(raw) || ipLineRe.MatchString(raw) {
			return "", "", "", strings.ToLower(raw)
		}
		return "", "", "", ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return "", "", "", ""
	}
	host = strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || hostExcluded(host, nil) {
		return "", "", "", ""
	}
	query = u.RawQuery
	u.RawQuery = ""
	u.Fragment = ""
	full = u.String()
	if u.Path == "" || full == u.Scheme+"://"+u.Host {
		full += "/"
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	base = u.Scheme + "://" + u.Host + p
	return full, base, query, host
}

func huntTaskScheme(target string) string {
	lower := strings.ToLower(strings.TrimSpace(target))
	switch {
	case strings.HasPrefix(lower, "https://"):
		return "https"
	case strings.HasPrefix(lower, "http://"):
		return "http"
	default:
		return ""
	}
}

// huntSurfaceScheme only uses a scheme from the task target or from evidence
// tied to the same explicit host. It never invents a new host or trust domain.
func huntSurfaceScheme(surface *huntSurface) string {
	if surface == nil {
		return ""
	}
	if surface.Scheme != "" {
		return surface.Scheme
	}
	if surface.URL != "" {
		if u, err := url.Parse(surface.URL); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
			return u.Scheme
		}
	}
	for _, evidence := range surface.Evidence {
		for _, found := range huntURLRe.FindAllString(evidence.Detail, -1) {
			u, err := url.Parse(found)
			if err == nil && strings.EqualFold(u.Hostname(), surface.Host) &&
				(u.Scheme == "https" || u.Scheme == "http") {
				return u.Scheme
			}
		}
	}
	return ""
}

// huntRenderURL returns the query-bearing value used for {url}. A host-only
// surface has no path, so {url} checks stay host-incapable; huntRenderBase
// supplies the scheme-aware fallback and deliberately drops the query.
func huntRenderURL(surface *huntSurface) string {
	if surface == nil || surface.URL == "" {
		return ""
	}
	if surface.Query == "" {
		return surface.URL
	}
	return surface.URL + "?" + surface.Query
}

func huntRenderBase(surface *huntSurface) string {
	if surface == nil {
		return ""
	}
	if surface.BaseURL != "" {
		return surface.BaseURL
	}
	host := strings.ToLower(strings.TrimSpace(surface.Host))
	scheme := huntSurfaceScheme(surface)
	if host == "" || scheme == "" {
		return ""
	}
	return scheme + "://" + host + "/"
}

func huntHasSourceRule(scope []string) bool {
	for _, rule := range scope {
		if strings.HasPrefix(strings.TrimSpace(strings.ToLower(rule)), "source:") {
			return true
		}
	}
	return false
}

func huntSourceAllowed(task *Task, raw string) bool {
	v := strings.TrimSpace(raw)
	if v == "" {
		return false
	}
	lower := strings.ToLower(v)
	for _, rule := range task.Scope {
		r := strings.TrimSpace(strings.ToLower(rule))
		if strings.HasPrefix(r, "source:") {
			allowed := strings.TrimSuffix(strings.TrimPrefix(r, "source:"), "/")
			if lower == allowed || strings.HasPrefix(lower, allowed+"/") {
				return true
			}
		}
	}
	if task.Kind != "source" && !huntHasSourceRule(task.Scope) {
		return false
	}
	return checkSourceURL(v, task.Scope) == nil
}

func huntLocalValueAllowed(task *Task, raw string) bool {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > 2048 {
		return false
	}
	if huntSourceAllowed(task, v) {
		return true
	}
	for _, rule := range task.Scope {
		r := strings.TrimSpace(rule)
		if strings.EqualFold(r, v) || strings.EqualFold(strings.TrimPrefix(r, "source:"), v) {
			return true
		}
	}
	return false
}

type huntSurfaceIndex struct {
	byKey  map[string]*huntSurface
	counts HuntEvidenceCounts
}

func newHuntSurfaceIndex() *huntSurfaceIndex {
	return &huntSurfaceIndex{byKey: map[string]*huntSurface{}}
}

func (idx *huntSurfaceIndex) add(task *Task, st *State, kind, raw, source, detail string) *huntSurface {
	raw = strings.TrimSpace(raw)
	if task == nil || raw == "" || len(raw) > 2048 {
		return nil
	}
	full, base, query, host := huntURLParts(raw)
	lower := strings.ToLower(raw)
	isSource := huntSourceAllowed(task, raw)
	finalKind := strings.ToLower(strings.TrimSpace(kind))
	if finalKind == "" {
		finalKind = "other"
	}
	var surface *huntSurface

	switch {
	case full != "" && isSource:
		finalKind = "source"
	case full != "":
		if !hostInScope(host, task.Scope, st.Engagement.Exclusions) {
			return nil
		}
		if finalKind == "other" || finalKind == "domain" {
			finalKind = "url"
		}
	case host != "":
		if isSource {
			finalKind = "source"
		} else {
			if !hostInScope(host, task.Scope, st.Engagement.Exclusions) {
				return nil
			}
			finalKind = "host"
		}
	default:
		if !huntLocalValueAllowed(task, raw) {
			return nil
		}
		if isSource {
			finalKind = "source"
		}
	}

	key := task.ID + "|" + finalKind + "|" + strings.ToLower(raw)
	surface = idx.byKey[key]
	if surface == nil {
		surface = &huntSurface{
			TaskID: task.ID, TaskTitle: task.Title, Kind: finalKind,
			Value: raw, URL: full, Query: query, BaseURL: base, Host: host,
			Scheme: huntTaskScheme(task.Target), Evidence: []huntEvidence{},
		}
		// A source rule or HTTPS URL is not a local filesystem path. Only
		// literal local values may fill a {path} placeholder.
		if full == "" && host == "" && !strings.HasPrefix(lower, "source:") &&
			(isLocalTargetKind(task.Kind) || strings.HasPrefix(lower, "/") ||
				strings.HasPrefix(lower, "./") || strings.HasPrefix(lower, "../")) {
			surface.LocalPath = raw
		}
		idx.byKey[key] = surface
	}
	idx.appendEvidence(surface, source, detail)
	return surface
}

func (idx *huntSurfaceIndex) appendEvidence(surface *huntSurface, source, detail string) {
	detail = strings.TrimSpace(redactSecrets(detail))
	if detail == "" || len(surface.Evidence) >= 8 {
		return
	}
	detail = truncate(detail, 320)
	for _, e := range surface.Evidence {
		if e.Source == source && e.Detail == detail {
			return
		}
	}
	surface.Evidence = append(surface.Evidence, huntEvidence{Source: source, Detail: detail})
	surface.Score += 2
}

func (idx *huntSurfaceIndex) enrich(taskID, host, source, detail string) {
	if strings.TrimSpace(detail) == "" {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	for _, surface := range idx.byKey {
		if surface.TaskID != taskID {
			continue
		}
		// Evidence from one endpoint must not leak onto every other path on the
		// same host: that would corrupt both the hint labels and the ranking.
		matched := false
		if host != "" && surface.Host == host {
			matched = surface.URL == "" || strings.EqualFold(strings.TrimSpace(surface.Value), host) ||
				strings.Contains(strings.ToLower(detail), strings.ToLower(surface.Value))
		} else if host != "" && surface.URL != "" {
			matched = strings.Contains(strings.ToLower(surface.URL), host) &&
				strings.Contains(strings.ToLower(detail), strings.ToLower(surface.Value))
		} else if host == "" && surface.Value != "" {
			matched = strings.Contains(strings.ToLower(detail), strings.ToLower(surface.Value))
		}
		if matched {
			idx.appendEvidence(surface, source, detail)
		}
	}
}

func isObservationOnlyTool(tool string) bool {
	name := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tool), "tool:"))
	return name == "csprecon"
}

func collectHuntSurfaces(st *State, taskID string) *huntSurfaceIndex {
	idx := newHuntSurfaceIndex()
	exclusions := st.Engagement.Exclusions
	tasks := []*Task{}
	for _, task := range st.Tasks {
		if taskID != "" && task.ID != taskID {
			continue
		}
		tasks = append(tasks, task)
	}
	idx.counts.Tasks = len(tasks)

	taskByID := map[string]*Task{}
	for _, task := range tasks {
		taskByID[task.ID] = task
	}

	for _, task := range tasks {
		if len(task.Scope) == 0 {
			continue
		}
		idx.add(task, st, task.Kind, task.Target, "task", "Task target: "+task.Target)
		for _, rule := range task.Scope {
			if strings.Contains(rule, "*") && !strings.HasPrefix(strings.TrimSpace(strings.ToLower(rule)), "source:") {
				continue // A wildcard is permission, not an asset to probe.
			}
			idx.add(task, st, task.Kind, rule, "scope", "Explicit scope rule: "+rule)
		}
		for _, tc := range task.ToolCalls {
			idx.counts.ToolCalls++
			if isObservationOnlyTool(tc.Tool) {
				continue
			}
			for _, key := range []string{"url", "host", "domain", "target", "rawurl"} {
				if v := strings.TrimSpace(tc.Params[key]); v != "" {
					idx.add(task, st, task.Kind, v, "tool:"+tc.Tool, fmt.Sprintf("%s parameter %s=%s", tc.Tool, key, v))
				}
			}
			if tc.Result != "" {
				snippet := truncate(redactSecrets(tc.Result), 1800)
				for _, found := range huntExtractURLs(snippet) {
					idx.add(task, st, task.Kind, found, "tool:"+tc.Tool, "URL observed in output: "+found)
				}
				idx.enrich(task.ID, hostFromValue(tc.Params["url"]), "tool:"+tc.Tool, "Output: "+snippet)
			}
			for _, key := range []string{"body", "data", "header", "header1", "header2", "header3"} {
				if v := strings.TrimSpace(tc.Params[key]); v != "" {
					idx.enrich(task.ID, hostFromValue(tc.Params["url"]), "tool:"+tc.Tool, fmt.Sprintf("%s=%s", key, v))
				}
			}
		}
		for _, note := range task.Notes {
			idx.counts.Notes++
			if isObservationOnlyTool(note.Author) {
				continue // CSP trust domains are not authorized assets.
			}
			text := truncate(redactSecrets(note.Body), 4000)
			for _, found := range huntExtractURLs(text) {
				idx.add(task, st, task.Kind, found, "note:"+note.Author, "URL in note: "+found)
			}
			idx.enrich(task.ID, "", "note:"+note.Author, text)
		}
	}

	validationRulesByTraffic := map[string][]string{}
	for _, verdict := range validateCapturedTraffic(st.Traffic).Verdicts {
		for _, trafficID := range verdict.TrafficIDs {
			validationRulesByTraffic[trafficID] = append(validationRulesByTraffic[trafficID], verdict.Rule+": "+verdict.Class)
		}
	}
	for _, entry := range st.Traffic {
		if taskID != "" && entry.TaskID != "" && entry.TaskID != taskID {
			continue
		}
		idx.counts.Traffic++
		host := strings.ToLower(strings.TrimSpace(entry.Host))
		if host == "" {
			host = hostFromValue(entry.URL)
		}
		detail := fmt.Sprintf("traffic %s %s -> %d", entry.Method, entry.URL, entry.Status)
		targets := []*Task{}
		if t := taskByID[entry.TaskID]; t != nil {
			targets = append(targets, t)
		} else {
			for _, task := range tasks {
				if host != "" && hostInScope(host, task.Scope, exclusions) {
					targets = append(targets, task)
				}
			}
		}
		for _, task := range targets {
			if len(task.Scope) == 0 {
				continue
			}
			surface := idx.add(task, st, task.Kind, entry.URL, "traffic:"+entry.ID, detail)
			if surface != nil {
				surface.Shape = huntResponseShape(entry.ResponseBody)
				surface.ValidatorRules = append(surface.ValidatorRules, validationRulesByTraffic[entry.ID]...)
			}
			body := truncate(redactSecrets(entry.ResponseBody), 1200)
			headers := []string{}
			for k, v := range entry.ResponseHeaders {
				headers = append(headers, k+": "+redactSecrets(v))
			}
			sort.Strings(headers)
			idx.enrich(task.ID, host, "traffic:"+entry.ID, strings.Join(headers, "\n")+"\n"+body)
		}
	}

	for _, asset := range st.Assets {
		idx.counts.Assets++
		host := hostFromValue(asset.Value)
		targets := []*Task{}
		if t := taskByID[asset.TaskID]; t != nil {
			targets = append(targets, t)
		} else {
			for _, task := range tasks {
				if host != "" && hostInScope(host, task.Scope, exclusions) {
					targets = append(targets, task)
				}
			}
		}
		for _, task := range targets {
			if len(task.Scope) == 0 {
				continue
			}
			idx.add(task, st, task.Kind, asset.Value, "asset:"+asset.Type, "Asset: "+asset.Value)
		}
	}

	surfaces := []*huntSurface{}
	for _, surface := range idx.byKey {
		parts := []string{surface.Value, surface.URL, surface.BaseURL}
		for _, e := range surface.Evidence {
			parts = append(parts, e.Source+": "+e.Detail)
		}
		surface.Text = truncate(strings.Join(parts, "\n"), 8000)
		if surface.URL != "" {
			surface.Score += 3
		}
		if strings.Contains(strings.ToLower(surface.Value), "/api/") {
			surface.Score += 3
		}
		surfaces = append(surfaces, surface)
	}
	sort.SliceStable(surfaces, func(i, j int) bool {
		if surfaces[i].Score != surfaces[j].Score {
			return surfaces[i].Score > surfaces[j].Score
		}
		return surfaces[i].TaskID+surfaces[i].Value < surfaces[j].TaskID+surfaces[j].Value
	})
	idx.counts.Surfaces = len(surfaces)
	return idx
}

func matchHuntPattern(pattern HuntPattern, text string) []string {
	matched := []string{}
	for _, signal := range pattern.Signals {
		re, err := regexp.Compile(signal)
		if err != nil || !re.MatchString(text) {
			continue
		}
		matched = append(matched, signal)
		if len(matched) >= 4 {
			break
		}
	}
	return matched
}

func huntToolByName(st *State, name string) *ToolDef {
	for _, tool := range st.Tools {
		if tool != nil && tool.Name == name {
			return tool
		}
	}
	return nil
}

func isExplicitRepoURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if !sourceHosts[strings.ToLower(u.Hostname())] {
		return false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	return len(parts) == 2 && parts[0] != "" && parts[1] != ""
}

func renderHuntParams(check HuntPatternCheck, surface *huntSurface) (map[string]string, bool) {
	renderedURL := huntRenderURL(surface)
	renderedBase := huntRenderBase(surface)
	replacer := strings.NewReplacer(
		"{url}", renderedURL,
		"{base}", renderedBase,
		"{host}", surface.Host,
		"{domain}", surface.Host,
		"{target}", surface.Value,
		"{path}", surface.LocalPath,
	)
	params := map[string]string{}
	for key, value := range check.Params {
		if strings.Contains(value, "{path}") && surface.LocalPath == "" {
			return nil, false
		}
		if strings.Contains(value, "{url}") && renderedURL == "" {
			return nil, false
		}
		if strings.Contains(value, "{base}") && renderedBase == "" {
			return nil, false
		}
		if strings.Contains(value, "{host}") && surface.Host == "" {
			return nil, false
		}
		if strings.Contains(value, "{domain}") && surface.Host == "" {
			return nil, false
		}
		if strings.Contains(value, "{target}") && surface.Value == "" {
			return nil, false
		}
		if check.ID == "source-refs" && !isExplicitRepoURL(replacer.Replace(value)) {
			return nil, false
		}
		rendered := strings.TrimSpace(replacer.Replace(value))
		for _, ph := range []string{"{url}", "{base}", "{host}", "{domain}", "{target}", "{path}"} {
			if strings.Contains(rendered, ph) {
				return nil, false
			}
		}
		if rendered == "" || strings.ContainsAny(rendered, "\r\n\x00") {
			return nil, false
		}
		params[key] = rendered
	}
	if check.AllowHostHeader {
		params["allowHostHeader"] = "true"
	}
	return params, len(params) > 0
}

func huntSignature(taskID, tool string, params map[string]string) string {
	raw, _ := json.Marshal(struct {
		TaskID string            `json:"taskId"`
		Tool   string            `json:"tool"`
		Params map[string]string `json:"params"`
	}{taskID, tool, params})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func huntNoCandidatesNote(resp *HuntAdviceResponse) string {
	reasons := []string{}
	add := func(label string, n int) {
		if n > 0 {
			reasons = append(reasons, fmt.Sprintf("%d %s", n, label))
		}
	}
	add("skipped because the engagement username is not set; set Engagement.Username", resp.SkippedNoUsername)
	add("skipped because the rationale was too short", resp.SkippedNoRationale)
	add("skipped as unsafe or out of scope", resp.SkippedUnsafe)
	add("skipped because the tool was missing or disabled", resp.SkippedMissingTool)
	add("skipped as an already tested duplicate", resp.SkippedDuplicate)
	add("skipped by the two-per-surface cap", resp.SkippedSurfaceCap)
	add("skipped because a check has no assertion configured", resp.SkippedNoAssertion)
	add("skipped by the response budget", resp.SkippedBudget)
	if len(reasons) == 0 {
		return "No candidates: no evidence-backed pattern matched the reviewed surfaces."
	}
	return "No candidates: " + strings.Join(reasons, "; ") + "."
}

func huntAdvice(st *State, taskID string, limit int) (HuntAdviceResponse, error) {
	if limit < 1 {
		limit = 1
	}
	if limit > 5 {
		limit = 5
	}
	resp := HuntAdviceResponse{
		TaskID:     taskID,
		Patterns:   []HuntPatternMatch{},
		Hypotheses: []HuntHypothesis{},
		Candidates: []HuntAdvice{},
		Note:       "Evidence-driven suggestions only; no requests were sent. Queueing still requires a human approval before execution.",
	}
	idx := collectHuntSurfaces(st, taskID)
	resp.EvidenceReviewed = idx.counts
	var authzByKey map[string]HuntHypothesis
	resp.Hypotheses, authzByKey = huntAuthzHypotheses(st, taskID)
	graphSignatures := huntBuildGraphSignatures(st)
	if idx.counts.Surfaces == 0 {
		return resp, nil
	}

	testedAt := map[string]time.Time{}
	ttlHours := st.Engagement.DedupeTTLHours
	if ttlHours <= 0 {
		ttlHours = 24
	}
	cutoff := time.Now().UTC().Add(-time.Duration(ttlHours) * time.Hour)
	for _, task := range st.Tasks {
		if taskID != "" && task.ID != taskID {
			continue
		}
		for _, call := range task.ToolCalls {
			// Only an executed (or manually logged) call consumes a candidate.
			// A queued approval must stay recoverable in advice until it runs.
			status := strings.ToLower(strings.TrimSpace(call.Status))
			if status != "running" && status != "done" && status != "logged" {
				continue
			}
			at, err := time.Parse(time.RFC3339, strings.TrimSpace(call.At))
			if err != nil || at.Before(cutoff) {
				continue
			}
			signature := huntSignature(task.ID, call.Tool, call.Params)
			if prior, ok := testedAt[signature]; !ok || at.After(prior) {
				testedAt[signature] = at
			}
		}
	}

	book := defaultPlaybooks()
	patternMatches := map[string]*HuntPatternMatch{}
	candidates := []HuntAdvice{}
	seenCandidates := map[string]bool{}
	surfaceCounts := map[string]int{}

	surfaces := []*huntSurface{}
	for _, surface := range idx.byKey {
		surfaces = append(surfaces, surface)
	}
	sort.SliceStable(surfaces, func(i, j int) bool {
		if surfaces[i].Score != surfaces[j].Score {
			return surfaces[i].Score > surfaces[j].Score
		}
		return surfaces[i].TaskID+surfaces[i].Value < surfaces[j].TaskID+surfaces[j].Value
	})

	for _, surface := range surfaces {
		task := findTask(st, surface.TaskID)
		if task == nil {
			continue
		}
		surfaceKey := surface.TaskID + "|" + surface.Kind + "|" + strings.ToLower(surface.Value)
		hintBonus, surfaceHints := huntSurfaceHints(surface)
		hints := append([]string{}, surfaceHints...)
		hypothesis, hasHypothesis := huntMatchHypothesis(surface, authzByKey)
		authzBonus := 0
		if hasHypothesis {
			authzBonus = int(hypothesis.SurfaceScore*10 + 0.5)
		}
		graphBonus, graphHints := huntGraphRanking(surface, graphSignatures)
		exhaustionPenalty, exhaustionHints := huntExhaustionRanking(st, taskID, surface.Value)
		validationBonus, validationHints := huntValidationRanking(surface)
		hints = append(hints, graphHints...)
		hints = append(hints, exhaustionHints...)
		hints = append(hints, validationHints...)
		for _, pattern := range book.Patterns {
			signals := matchHuntPattern(pattern, surface.Text)
			if len(signals) == 0 {
				continue
			}
			match := patternMatches[pattern.ID]
			if match == nil {
				match = &HuntPatternMatch{ID: pattern.ID, Name: pattern.Name, MatchedSignals: signals}
				patternMatches[pattern.ID] = match
			}
			match.Surfaces = append(match.Surfaces, truncate(surface.Value, 160))
			patternScore := 8 + len(signals)*2
			for _, check := range pattern.Checks {
				def := huntToolByName(st, check.Tool)
				if def == nil || !def.Enabled {
					resp.SkippedMissingTool++
					continue
				}
				params, ok := renderHuntParams(check, surface)
				if !ok {
					continue
				}
				signature := huntSignature(task.ID, def.Name, params)
				if _, alreadyTested := testedAt[signature]; alreadyTested || seenCandidates[signature] {
					resp.SkippedDuplicate++
					continue
				}
				argv, err := buildArgs(def, params, task, st.Engagement)
				if err != nil {
					if strings.Contains(strings.ToLower(err.Error()), "username") {
						resp.SkippedNoUsername++
					} else {
						resp.SkippedUnsafe++
					}
					continue
				}
				if err := safetyForTool(def.Name, task.Kind, argv, params, task.Scope, st.Engagement.Exclusions); err != nil {
					resp.SkippedUnsafe++
					continue
				}
				rationale := strings.TrimSpace(fmt.Sprintf("%s Surface: %s.", check.Rationale, truncate(surface.Value, 160)))
				if len(rationale) < 20 {
					resp.SkippedNoRationale++
					continue
				}
				if surfaceCounts[surfaceKey] >= 2 {
					resp.SkippedSurfaceCap++
					continue
				}
				surfaceCounts[surfaceKey]++
				seenCandidates[signature] = true
				evidence := []huntEvidence{}
				for _, e := range surface.Evidence {
					evidence = append(evidence, e)
					if len(evidence) == 3 {
						break
					}
				}
				rankingFactors := []HuntRankingFactor{}
				if points := 2 * len(surface.Evidence); points > 0 {
					rankingFactors = append(rankingFactors, HuntRankingFactor{
						Name:   "Observed evidence",
						Points: points,
						Reason: fmt.Sprintf("%d distinct evidence items", len(surface.Evidence)),
					})
				}
				if surface.URL != "" {
					rankingFactors = append(rankingFactors, HuntRankingFactor{
						Name:   "Concrete URL",
						Points: 3,
						Reason: "Surface is a concrete HTTP(S) URL",
					})
				}
				if strings.Contains(strings.ToLower(surface.Value), "/api/") {
					rankingFactors = append(rankingFactors, HuntRankingFactor{
						Name:   "API surface",
						Points: 3,
						Reason: "Surface path contains /api/",
					})
				}
				rankingFactors = append(rankingFactors, HuntRankingFactor{
					Name:   "Playbook match",
					Points: patternScore,
					Reason: fmt.Sprintf("Base 8 plus %d matched signal(s): %s", len(signals), strings.Join(signals, ", ")),
				})
				if check.Score != 0 {
					rankingFactors = append(rankingFactors, HuntRankingFactor{
						Name:   "Check priority",
						Points: check.Score,
						Reason: "Configured priority for this playbook check",
					})
				}
				if hintBonus != 0 {
					rankingFactors = append(rankingFactors, HuntRankingFactor{
						Name:   "Surface hints",
						Points: hintBonus,
						Reason: strings.Join(surfaceHints, ", "),
					})
				}
				if authzBonus != 0 {
					rankingFactors = append(rankingFactors, HuntRankingFactor{
						Name:   "Authorization hypothesis",
						Points: authzBonus,
						Reason: hypothesis.Reason,
					})
				}
				if graphBonus != 0 {
					rankingFactors = append(rankingFactors, HuntRankingFactor{
						Name:   "Evidence graph overlap",
						Points: graphBonus,
						Reason: strings.Join(graphHints, ", "),
					})
				}
				if exhaustionPenalty != 0 {
					rankingFactors = append(rankingFactors, HuntRankingFactor{
						Name:   "Prior review decay",
						Points: exhaustionPenalty,
						Reason: strings.Join(exhaustionHints, ", "),
					})
				}
				if validationBonus != 0 {
					rankingFactors = append(rankingFactors, HuntRankingFactor{
						Name:   "Captured-traffic rule matches",
						Points: validationBonus,
						Reason: strings.Join(validationHints, ", "),
					})
				}
				candidates = append(candidates, HuntAdvice{
					ID:              signature[:16],
					TaskID:          task.ID,
					TaskTitle:       task.Title,
					Surface:         surface.Value,
					PatternID:       pattern.ID,
					PatternName:     pattern.Name,
					CheckID:         check.ID,
					Tool:            def.Name,
					ToolDetected:    def.Detected,
					Params:          redactSecretsMap(params),
					Rationale:       redactSecrets(rationale),
					Expected:        redactSecrets(check.Expected),
					Requires:        redactSecrets(check.Requires),
					Evidence:        evidence,
					Hints:           append([]string{}, hints...),
					ValidationRules: append([]string{}, surface.ValidatorRules...),
					OracleID:        hypothesis.OracleID,
					Identity:        hypothesis.Identity,
					SurfaceScore:    hypothesis.SurfaceScore,
					Score:           surface.Score + patternScore + check.Score + hintBonus + authzBonus + graphBonus + exhaustionPenalty + validationBonus,
					RankingFactors:  rankingFactors,
				})
			}
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		return candidates[i].ID < candidates[j].ID
	})
	if len(candidates) > limit {
		resp.SkippedBudget += len(candidates) - limit
		candidates = candidates[:limit]
	}
	resp.Candidates = candidates
	if len(candidates) == 0 {
		resp.Note = huntNoCandidatesNote(&resp)
	}
	if len(candidates) > 0 {
		top := candidates[0]
		resp.Recommendation = &top
	}
	for _, id := range sortedHuntPatternIDs(patternMatches) {
		resp.Patterns = append(resp.Patterns, *patternMatches[id])
	}
	return resp, nil
}

func sortedHuntPatternIDs(m map[string]*HuntPatternMatch) []string {
	ids := []string{}
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (s *Server) listHuntPlaybooks(w http.ResponseWriter, r *http.Request) {
	book := defaultPlaybooks()
	writeJSON(w, 200, map[string]any{
		"version":  book.Version,
		"patterns": book.Patterns,
		"note":     book.Note,
	})
}

func (s *Server) huntAdviceHandler(w http.ResponseWriter, r *http.Request) {
	limit := 1
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 5 {
			apiError(w, 400, "limit must be between 1 and 5")
			return
		}
		limit = n
	}
	taskID := strings.TrimSpace(r.URL.Query().Get("taskId"))
	var resp HuntAdviceResponse
	var err error
	s.store.View(func(st *State) { resp, err = huntAdvice(st, taskID, limit) })
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, resp)
}

func (s *Server) queueHuntAdvice(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TaskID      string `json:"taskId"`
		CandidateID string `json:"candidateId"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	taskID := strings.TrimSpace(in.TaskID)
	if taskID == "" {
		apiError(w, 400, "taskId is required to queue a hunt step")
		return
	}
	var resp HuntAdviceResponse
	var err error
	s.store.View(func(st *State) { resp, err = huntAdvice(st, taskID, 5) })
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	var chosen *HuntAdvice
	for i := range resp.Candidates {
		if in.CandidateID != "" && resp.Candidates[i].ID == in.CandidateID {
			chosen = &resp.Candidates[i]
			break
		}
		if in.CandidateID == "" && i == 0 {
			chosen = &resp.Candidates[i]
			break
		}
	}
	if chosen == nil {
		apiError(w, 404, "no matching hunt step available (it may already be queued or out of scope)")
		return
	}
	call, approval, err := s.queueProposal(chosen.TaskID, chosen.Tool, chosen.Params, chosen.Rationale)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"candidate": chosen, "toolCall": call, "approval": approval})
}

type HuntTriageInput struct {
	TaskID      string   `json:"taskId"`
	Observation string   `json:"observation"`
	Evidence    []string `json:"evidence"`
	URL         string   `json:"url"`
	Host        string   `json:"host"`
	TrafficID   string   `json:"trafficId"`
	CreateDraft bool     `json:"createDraft"`
}

type HuntTriageResult struct {
	Status          string   `json:"status"`
	RejectionReason string   `json:"rejectionReason,omitempty"`
	TaskID          string   `json:"taskId,omitempty"`
	Asset           string   `json:"asset"`
	Category        string   `json:"category"`
	Title           string   `json:"title"`
	Observation     string   `json:"observation"`
	Evidence        []string `json:"evidence"`
	Summary         string   `json:"summary"`
	Impact          string   `json:"impact"`
	NeedsProof      []string `json:"needsProof"`
	Originality     string   `json:"originality"`
	OriginalityNote string   `json:"originalityNote,omitempty"`
	ScopeCompliance string   `json:"scopeCompliance"`
	ScopeOK         bool     `json:"scopeOK"`
	ReadyToReport   bool     `json:"readyToReport"`
	DraftCreated    bool     `json:"draftCreated"`
	Draft           *Finding `json:"draft,omitempty"`
	Method          string   `json:"method"`
}

const huntUnknownOriginality = "unknown"

const huntOriginalityNote = "Observed independently during this authorized assessment. I cannot access the program's private duplicate database and make no claim about duplicate status."

const huntScopeCompliance = "Tested only against explicitly authorized scope; no data access, state change, DoS or block evasion."

func huntCategory(blob string) (category, title, impact, remediation string, proof []string) {
	switch {
	case strings.Contains(blob, "origin") || strings.Contains(blob, "access-control-allow-origin") || strings.Contains(blob, "acao") || strings.Contains(blob, "cors"):
		return "CORS configuration",
			"Possible cross-origin data exposure on an in-scope asset",
			"If a credentialed sensitive response can be read from an arbitrary origin, session data could be disclosed.",
			"Restrict Access-Control-Allow-Origin to an allow-list and never combine reflection with credentials.",
			[]string{"Show the exact Origin and Access-Control-Allow-Origin/Credentials response headers.", "Prove a credentialed cross-origin read of a sensitive response using an own/test account.", "Confirm the asset is explicitly in scope."}
	case strings.Contains(blob, "bola") || strings.Contains(blob, "idor") || strings.Contains(blob, "object id") || strings.Contains(blob, "user_id") || strings.Contains(blob, "resource id"):
		return "Object-level authorization",
			"Possible broken object-level authorization on an in-scope asset",
			"If one low-privilege account can read or modify another account's object, tenant data could be exposed or changed.",
			"Enforce object ownership/tenant checks on every server-side request.",
			[]string{"Demonstrate the difference between two own/test accounts or two own/test objects.", "Confirm the response belongs to a different authorized identity.", "Use one record only; do not retrieve bulk data."}
	case strings.Contains(blob, "oauth") || strings.Contains(blob, "oidc") || strings.Contains(blob, "saml") || strings.Contains(blob, "redirect_uri") || strings.Contains(blob, "state") || strings.Contains(blob, "authorization code"):
		return "SSO / OAuth / OIDC",
			"Possible authorization-flow validation weakness on an in-scope SSO endpoint",
			"Weak redirect, state or audience validation can leak codes or tokens and enable account takeover.",
			"Validate redirect_uri exactly, bind state/nonce to the session and verify issuer/audience.",
			[]string{"Show an exact redirect_uri or state value that is accepted when it should not be.", "Prove token or code leakage without real credentials.", "Confirm the endpoint is explicitly in scope."}
	case strings.Contains(blob, "prompt") || strings.Contains(blob, "llm") || strings.Contains(blob, "jailbreak") || strings.Contains(blob, "injection") || strings.Contains(blob, "model output"):
		return "AI / LLM behavior",
			"Possible prompt-injection or unsafe model-output handling on an in-scope AI feature",
			"If untrusted input changes model behavior or output is consumed unsafely, data exposure or unintended actions may follow.",
			"Separate instructions from data, constrain tools and encode/validate model output before use.",
			[]string{"Show the exact benign test input and the resulting model output.", "Prove a concrete impact such as unauthorized disclosure or tool action.", "Confirm no provider cost, real user data or paid usage was involved."}
	case strings.Contains(blob, "graphql") || strings.Contains(blob, "__schema") || strings.Contains(blob, "mutation"):
		return "GraphQL authorization",
			"Possible unauthorized GraphQL field or mutation exposure on an in-scope endpoint",
			"Unauthorized schema fields or mutations can expose data or change state beyond the caller's role.",
			"Apply authorization at field and mutation level and disable introspection where unnecessary.",
			[]string{"Show the exact query or mutation and the unauthorized response.", "Use a minimal read-only proof first; any mutation needs explicit authorization.", "Confirm the endpoint is explicitly in scope."}
	case strings.Contains(blob, "vaadin") || strings.Contains(blob, "flow") || strings.Contains(blob, "route"):
		return "Vaadin route authorization",
			"Possible unauthorized Vaadin route or service exposure on an in-scope UI",
			"Unauthorized route access can expose another role's data or internal service functionality.",
			"Enforce server-side route and service authorization for every role.",
			[]string{"Show the route/service and the role difference using own/test accounts only.", "Prove the server returned data it should have withheld.", "Confirm the route belongs to an explicitly listed asset."}
	case strings.Contains(blob, "token") || strings.Contains(blob, "jwt") || strings.Contains(blob, "secret") || strings.Contains(blob, "api key") || strings.Contains(blob, "password") || strings.Contains(blob, "stack trace") || strings.Contains(blob, "debug"):
		return "Sensitive data exposure",
			"Possible sensitive implementation detail or credential exposure on an in-scope asset",
			"Exposed tokens, keys or debug detail can enable further unauthorized access or reveal internal systems.",
			"Remove debug output, rotate exposed secrets and restrict diagnostic responses.",
			[]string{"Show that the exposed value is live or sensitive without reproducing a real credential in the report.", "Confirm no real user data was accessed.", "Confirm the asset is explicitly in scope."}
	default:
		return "Unclassified observation",
			"Unclassified suspicious observation on an in-scope asset",
			"Impact is not yet established; the observation needs a concrete security consequence before reporting.",
			"Review the observation manually and apply the relevant authorization, input-validation or configuration fix.",
			[]string{"Describe the exact request and response that produced the observation.", "Explain why the behavior violates the program's intended security model.", "Confirm the asset is explicitly in scope."}
	}
}

func triageObservation(st *State, in HuntTriageInput) (HuntTriageResult, error) {
	result := HuntTriageResult{
		Status: "candidate", Originality: huntUnknownOriginality,
		OriginalityNote: huntOriginalityNote,
		ScopeCompliance: huntScopeCompliance, ReadyToReport: false,
		Method:   "Manual observation review only; this endpoint sent no requests.",
		Evidence: []string{}, NeedsProof: []string{},
		Observation: truncate(redactSecrets(strings.TrimSpace(in.Observation)), 1200),
	}
	if result.Observation == "" {
		return result, fmt.Errorf("observation is required")
	}

	asset := strings.TrimSpace(in.URL)
	if asset == "" {
		asset = strings.TrimSpace(in.Host)
	}
	if asset == "" && strings.TrimSpace(in.TaskID) != "" {
		if task := findTask(st, in.TaskID); task != nil {
			asset = task.Target
		}
	}
	asset = redactSecrets(asset)
	result.Asset = asset

	host := hostFromValue(asset)
	if host == "" {
		host = hostFromValue(in.Host)
	}
	for _, raw := range in.Evidence {
		v := truncate(redactSecrets(strings.TrimSpace(raw)), 400)
		if v != "" {
			result.Evidence = append(result.Evidence, v)
		}
	}
	if strings.TrimSpace(in.TrafficID) != "" {
		for _, entry := range st.Traffic {
			if entry.ID != in.TrafficID {
				continue
			}
			if asset == "" {
				asset = entry.URL
				result.Asset = redactSecrets(asset)
				host = hostFromValue(asset)
			}
			detail := fmt.Sprintf("traffic %s %s -> %d; body: %s", entry.Method, entry.URL,
				entry.Status, truncate(redactSecrets(entry.ResponseBody), 300))
			result.Evidence = append(result.Evidence, truncate(redactSecrets(detail), 500))
			break
		}
	}
	if len(result.Evidence) == 0 {
		result.Evidence = append(result.Evidence, "Observation supplied by operator; no captured traffic was linked.")
	}

	task := findTask(st, in.TaskID)
	if task == nil {
		for _, candidate := range st.Tasks {
			if host != "" && hostInScope(host, candidate.Scope, st.Engagement.Exclusions) {
				task = candidate
				break
			}
			if asset != "" && (huntSourceAllowed(candidate, asset) || huntLocalValueAllowed(candidate, asset)) {
				task = candidate
				break
			}
		}
	}
	if task == nil {
		return result, fmt.Errorf("no task found for the supplied asset; provide a taskId that is in scope")
	}
	result.TaskID = task.ID

	scopeOK := false
	if host != "" {
		scopeOK = hostInScope(host, task.Scope, st.Engagement.Exclusions)
	} else {
		scopeOK = asset != "" && (huntSourceAllowed(task, asset) || huntLocalValueAllowed(task, asset))
	}
	result.ScopeOK = scopeOK
	if !scopeOK {
		result.Status = "rejected"
		result.RejectionReason = "Asset is excluded or not explicitly in scope for the selected task; no candidate finding was created."
		result.ReadyToReport = false
		return result, nil
	}

	blob := strings.ToLower(result.Observation + " " + strings.Join(result.Evidence, " "))
	category, title, impact, remediation, proof := huntCategory(blob)
	result.Category = category
	result.Title = title
	result.Impact = impact
	result.NeedsProof = append(proof, "Human validation is still required before submission.")
	result.Summary = fmt.Sprintf("%s on %s. This is a triage candidate, not a validated finding.", category, truncate(result.Asset, 160))

	if !in.CreateDraft {
		return result, nil
	}

	f := &Finding{
		TaskID:          task.ID,
		Title:           title,
		Asset:           result.Asset,
		Severity:        "unrated",
		Status:          "draft",
		ValidatedBy:     "pending",
		ScopeCompliance: huntScopeCompliance,
		Originality:     huntUnknownOriginality,
		Summary:         result.Summary,
		Steps: "Evidence reviewed:\n- " + strings.Join(result.Evidence, "\n- ") +
			"\n\nProof still required:\n- " + strings.Join(result.NeedsProof, "\n- "),
		PoC:         "(not established — proof still required)",
		Impact:      impact,
		Remediation: remediation,
	}
	f.Fingerprint = fingerprintOf(f)
	for _, existing := range st.Findings {
		if existing != nil && existing.Fingerprint == f.Fingerprint {
			f.DuplicateLocal = true
			break
		}
	}
	result.Draft = f
	result.DraftCreated = true
	return result, nil
}

func (s *Server) huntTriageHandler(w http.ResponseWriter, r *http.Request) {
	var in HuntTriageInput
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	var result HuntTriageResult
	var err error
	s.store.View(func(st *State) { result, err = triageObservation(st, in) })
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	if result.Draft != nil {
		f := *result.Draft
		err = s.store.Update(func(st *State) error {
			f.ID = newID("find")
			f.CreatedAt, f.UpdatedAt = now(), now()
			st.Findings = append(st.Findings, &f)
			if task := findTask(st, f.TaskID); task != nil {
				task.Findings = append(task.Findings, f.ID)
				task.Notes = append(task.Notes, Note{
					ID: newID("note"), Author: "hunt:triage", Kind: "hypothesis",
					Body: truncate(redactSecrets("Triage candidate: "+f.Title+"\nProof required:\n- "+strings.Join(result.NeedsProof, "\n- ")), 2000),
					At:   now(),
				})
			}
			logLocked(st, "INFO", "hunt", fmt.Sprintf("triage draft created for %s (status: %s)", f.Asset, f.Status))
			return nil
		})
		if err != nil {
			apiError(w, 500, err.Error())
			return
		}
		result.Draft = &f
	}
	code := 200
	if result.DraftCreated {
		code = 201
	}
	writeJSON(w, code, result)
}
