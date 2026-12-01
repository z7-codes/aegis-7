package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CVSS mirrors the §6 finding model.
type CVSS struct {
	Score  float64 `json:"score"`
	Vector string  `json:"vector"`
}

// FindingRecord is one line in findings.jsonl. It is deliberately a distinct
// type from the approval-gated Finding in store.go.
type FindingRecord struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Asset       string     `json:"asset,omitempty"`
	Class       string     `json:"class"`
	CWE         string     `json:"cwe,omitempty"`
	CVSS        CVSS       `json:"cvss"`
	Severity    string     `json:"severity"`
	Confidence  float64    `json:"confidence"`
	ScopeOK     bool       `json:"scope_ok"`
	Surface     string     `json:"surface"`
	Verdict     Verdict    `json:"verdict,omitempty"`
	Status      string     `json:"status,omitempty"`
	ValidatedBy string     `json:"validatedBy,omitempty"`
	Originality string     `json:"originality,omitempty"`
	Evidence    []Evidence `json:"evidence"`
	Replay      string     `json:"replay,omitempty"`
	Impact      string     `json:"impact"`
	Remediation string     `json:"remediation"`
	References  []string   `json:"references,omitempty"`
	FoundAt     time.Time  `json:"found_at"`
	OracleID    string     `json:"oracle_id,omitempty"`
}

// LeadRecord is one line in leads.jsonl. It carries the same §6 model plus the
// reason it did not cross the reportability threshold.
type LeadRecord struct {
	FindingRecord
	Verdict Verdict `json:"verdict"`
	Reason  string  `json:"reason,omitempty"`
}

// FindingsStore appends to the per-run JSONL files. It never rewrites an
// existing line.
type FindingsStore struct {
	run          *Run
	mu           sync.Mutex
	findingsPath string
	leadsPath    string
}

// NewFindingsStore binds a store to one run and creates its directory.
func NewFindingsStore(r *Run) (*FindingsStore, error) {
	if r == nil {
		return nil, errors.New("nil run")
	}
	if err := validateRunID(r.ID); err != nil {
		return nil, err
	}
	dir := runDir(r.ID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	setActiveFindingsRun(r.ID)
	return &FindingsStore{
		run:          r,
		findingsPath: filepath.Join(dir, "findings.jsonl"),
		leadsPath:    filepath.Join(dir, "leads.jsonl"),
	}, nil
}

// Record verifies a candidate twice. Two passing VERIFIED results are written
// to findings.jsonl; everything else is written only to leads.jsonl.
func (s *FindingsStore) Record(ctx context.Context, c *Case, o Oracle, draft FindingRecord) (string, error) {
	if s == nil {
		return "", errors.New("nil findings store")
	}
	if o == nil {
		return "", errors.New("nil oracle")
	}
	if c == nil {
		return "", errors.New("nil case")
	}

	first := o.Verify(ctx, c)
	if first.Status == VerdictRejected {
		return "", nil
	}
	if !Reportable(first) {
		return "", s.appendLead(draft, o.ID(), first, "verdict below reportability gate")
	}
	// Re-verification guards against flaky/timing-noise verdicts (§5).
	second := o.Verify(ctx, c)
	if second.Status == VerdictRejected {
		return "", nil
	}
	if !Reportable(second) {
		return "", s.appendLead(draft, o.ID(), second, "re-verification below reportability gate")
	}
	if !draft.ScopeOK {
		return "", s.appendLead(draft, o.ID(), second, "scope not verified")
	}

	record := draft
	record.OracleID = o.ID()
	record.Confidence = second.Confidence
	record.Verdict = second.Status
	record.Status = "draft"
	record.ValidatedBy = "pending"
	record.Originality = "unknown"
	if record.Asset == "" {
		record.Asset = record.Surface
	}
	if record.ID == "" {
		record.ID = makeFindingID(record.Class, record.Surface, c.Payload, s.run.ID)
	}
	if record.FoundAt.IsZero() {
		record.FoundAt = time.Now().UTC()
	}
	if len(record.Evidence) == 0 {
		record.Evidence = second.Evidence
	}
	if len(record.Evidence) == 0 {
		record.Evidence = []Evidence{{Type: "oracle", Artifact: o.ID(), Request: c.Request, Response: c.Response}}
	}

	ev := record.Evidence[0]
	if strings.TrimSpace(ev.Request) == "" {
		ev.Request = c.Request
	}
	replayPath, err := s.ReplayScript(ev)
	if err != nil {
		return "", err
	}
	record.Replay = replayPath

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := appendJSONLine(s.findingsPath, record); err != nil {
		return "", err
	}
	return replayPath, nil
}

func (s *FindingsStore) appendLead(draft FindingRecord, oracleID string, result OracleResult, reason string) error {
	record := draft
	record.OracleID = oracleID
	if record.ID == "" {
		record.ID = makeFindingID(record.Class, record.Surface, "", s.run.ID)
	}
	if record.FoundAt.IsZero() {
		record.FoundAt = time.Now().UTC()
	}
	if len(record.Evidence) == 0 {
		record.Evidence = result.Evidence
	}
	lead := LeadRecord{FindingRecord: record, Verdict: result.Status, Reason: reason}

	s.mu.Lock()
	defer s.mu.Unlock()
	return appendJSONLine(s.leadsPath, lead)
}

// Counts returns the number of findings and leads currently persisted.
func (s *FindingsStore) Counts() (findings int, leads int, err error) {
	if s == nil {
		return 0, 0, errors.New("nil findings store")
	}
	findings, err = countLines(s.findingsPath)
	if err != nil {
		return 0, 0, err
	}
	leads, err = countLines(s.leadsPath)
	if err != nil {
		return 0, 0, err
	}
	return findings, leads, nil
}

func appendJSONLine(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	b = append(b, '\n')
	_, err = f.Write(b)
	return err
}

func countLines(path string) (int, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) != "" {
			n++
		}
	}
	return n, scanner.Err()
}

func makeFindingID(class, surface, payload, runID string) string {
	h := sha256.Sum256([]byte(runID + "\n" + class + "\n" + surface + "\n" + payload))
	clean := strings.ToLower(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(class, ""))
	if clean == "" {
		clean = "generic"
	}
	if len(clean) > 16 {
		clean = clean[:16]
	}
	return fmt.Sprintf("AEGIS-%s-%s", clean, hex.EncodeToString(h[:])[:10])
}

// ReplayScript writes a standalone curl script with mode 0700. Secrets are
// represented as $AEGIS_SEC_<name> shell variables and are never inlined.
//
// The run ID comes from the active FindingsStore; when none is active it is
// parsed from Evidence.Artifact (data/runs/<id>/ev/<n>) or falls back to
// "default" so the function is safe to call in isolation.
func ReplayScript(ev Evidence) (path string, err error) {
	runID := activeFindingsRunID()
	if runID == "" {
		runID = runIDFromArtifact(ev.Artifact)
	}
	if runID == "" || validateRunID(runID) != nil {
		runID = "default"
	}
	n := indexFromArtifact(ev.Artifact)
	if n <= 0 {
		n = int(atomic.AddUint64(&replaySeq, 1))
	}
	dir := filepath.Join(runRoot, runID, "ev", fmt.Sprintf("%04d", n))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	path = filepath.Join(dir, "replay.sh")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0700)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := f.Chmod(0700); err != nil {
		return "", err
	}
	if _, err := f.WriteString(replayScriptBody(ev)); err != nil {
		return "", err
	}
	return path, nil
}

// ReplayScript binds the call to this store's run before delegating to the
// package-level function.
func (s *FindingsStore) ReplayScript(ev Evidence) (string, error) {
	if s == nil || s.run == nil {
		return "", errors.New("nil findings store")
	}
	setActiveFindingsRun(s.run.ID)
	return ReplayScript(ev)
}

var (
	activeFindingsMu sync.RWMutex
	activeFindingsID string
	replaySeq        uint64
)

func setActiveFindingsRun(id string) {
	activeFindingsMu.Lock()
	activeFindingsID = id
	activeFindingsMu.Unlock()
}

func activeFindingsRunID() string {
	activeFindingsMu.RLock()
	defer activeFindingsMu.RUnlock()
	return activeFindingsID
}

var (
	artifactRunRE   = regexp.MustCompile(`(?:data/)?runs/([A-Za-z0-9_-]+)/ev`)
	artifactIndexRE = regexp.MustCompile(`([0-9]+)$`)
	placeholderRE   = regexp.MustCompile(`\$AEGIS_SEC_[A-Za-z0-9_]+`)
)

func runIDFromArtifact(artifact string) string {
	if m := artifactRunRE.FindStringSubmatch(artifact); len(m) == 2 {
		return m[1]
	}
	return ""
}

func indexFromArtifact(artifact string) int {
	m := artifactIndexRE.FindStringSubmatch(strings.TrimSpace(artifact))
	if len(m) != 2 {
		return 0
	}
	n := 0
	if _, err := fmt.Sscanf(m[1], "%d", &n); err != nil || n <= 0 {
		return 0
	}
	return n
}

type replayRequest struct {
	method    string
	target    string
	host      string
	headers   []string
	body      string
	basicAuth bool
}

var replayMethods = map[string]bool{
	"GET": true, "HEAD": true, "OPTIONS": true, "POST": true,
	"PUT": true, "PATCH": true, "DELETE": true,
}

func parseEvidenceRequest(raw string) replayRequest {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	r := replayRequest{method: "GET"}
	if len(lines) == 0 {
		return r
	}
	first := strings.TrimSpace(lines[0])
	fields := strings.Fields(first)
	if len(fields) >= 2 && replayMethods[strings.ToUpper(fields[0])] {
		r.method = strings.ToUpper(fields[0])
		r.target = fields[1]
	} else {
		r.target = first
	}
	for i := 1; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], "\r")
		if strings.TrimSpace(line) == "" {
			r.body = strings.Join(lines[i+1:], "\n")
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if strings.EqualFold(name, "Host") {
			r.host = value
			continue
		}
		if strings.EqualFold(name, "Content-Length") {
			continue
		}
		r.headers = append(r.headers, name+": "+value)
	}
	return r
}

var secretKeyRE = regexp.MustCompile(`(?i)(authorization|cookie|token|secret|password|passwd|api[_-]?key|apikey|session|bearer)`)

var bodySecretRE = regexp.MustCompile(`(?i)(["']?(?:authorization|cookie|token|secret|password|passwd|api[_-]?key|apikey|session)["']?\s*[:=]\s*)(["']?)([^"'\s&]+)(["']?)`)

func isSecretKey(key string) bool { return secretKeyRE.MatchString(key) }

func placeholderFor(key string) string {
	clean := strings.ToUpper(regexp.MustCompile(`[^A-Za-z0-9]+`).ReplaceAllString(key, "_"))
	clean = strings.Trim(clean, "_")
	if clean == "" {
		clean = "SECRET"
	}
	return "$AEGIS_SEC_" + clean
}

func sanitizeReplayBody(body string) string {
	if body == "" {
		return ""
	}
	return bodySecretRE.ReplaceAllStringFunc(body, func(match string) string {
		parts := bodySecretRE.FindStringSubmatch(match)
		if len(parts) != 5 {
			return match
		}
		key := strings.Trim(strings.TrimSpace(strings.Trim(parts[1], "\"'")), ":=")
		return parts[1] + parts[2] + placeholderFor(key) + parts[4]
	})
}

func sanitizedQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	parts := []string{}
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		key, _, _ := strings.Cut(pair, "=")
		decoded, err := url.QueryUnescape(key)
		if err == nil && isSecretKey(decoded) {
			parts = append(parts, key+"="+placeholderFor(decoded))
			continue
		}
		parts = append(parts, pair)
	}
	return strings.Join(parts, "&")
}

func sanitizeReplayURL(target, host string) (urlOut string, basicAuth bool) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "$AEGIS_SEC_TARGET", false
	}
	u, err := url.Parse(target)
	if err != nil {
		return "$AEGIS_SEC_TARGET", false
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		basicAuth = u.User != nil
		u.User = nil
	} else {
		base := strings.TrimSpace(host)
		if base == "" {
			base = "$AEGIS_SEC_HOST"
		}
		u, err = url.Parse("https://" + base + target)
		if err != nil {
			return "$AEGIS_SEC_TARGET", false
		}
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	q := sanitizedQuery(u.RawQuery)
	if q != "" {
		p += "?" + q
	}
	return u.Scheme + "://" + u.Host + p, basicAuth
}

func sanitizeHeaderLine(line string) string {
	name, value, ok := strings.Cut(line, ":")
	if !ok {
		return ""
	}
	name = strings.TrimSpace(name)
	value = strings.TrimSpace(strings.ReplaceAll(value, "\n", " "))
	if isSecretKey(name) {
		value = placeholderFor(name)
	}
	return name + ": " + value
}

func replayScriptBody(ev Evidence) string {
	req := parseEvidenceRequest(ev.Request)
	target, basicAuth := sanitizeReplayURL(req.target, req.host)

	var b strings.Builder
	b.WriteString("#!/bin/sh\nset -eu\n")
	b.WriteString(": \"${AEGIS_SEC_HOST:?set AEGIS_SEC_HOST for relative evidence URLs}\"\n")
	b.WriteString("# evidence: " + sanitizeComment(ev.Artifact) + "\n")
	b.WriteString("# verdict artifact type: " + sanitizeComment(ev.Type) + "\n")

	args := []string{"-sS", "-i", "-X", req.method, target}
	if basicAuth {
		args = append(args, "-u", "$AEGIS_SEC_BASIC_AUTH")
	}
	for _, header := range req.headers {
		clean := sanitizeHeaderLine(header)
		if clean != "" {
			args = append(args, "-H", clean)
		}
	}
	if body := sanitizeReplayBody(req.body); strings.TrimSpace(body) != "" {
		args = append(args, "--data-binary", body)
	}

	b.WriteString("curl")
	for _, arg := range args {
		b.WriteString(" \\\n  ")
		b.WriteString(quoteReplayArg(arg))
	}
	b.WriteString("\n")
	return b.String()
}

func sanitizeComment(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// quoteReplayArg single-quotes static text and double-quotes only real
// $AEGIS_SEC_* placeholders so the shell expands them at replay time.
func quoteReplayArg(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	parts := placeholderRE.Split(s, -1)
	matches := placeholderRE.FindAllString(s, -1)
	var b strings.Builder
	writeStatic := func(v string) {
		b.WriteString("'")
		b.WriteString(strings.ReplaceAll(v, "'", `'\''`))
		b.WriteString("'")
	}
	writeStatic(parts[0])
	for i, m := range matches {
		b.WriteString(`"`)
		b.WriteString(m)
		b.WriteString(`"`)
		writeStatic(parts[i+1])
	}
	if b.Len() == 0 {
		return "''"
	}
	return b.String()
}
