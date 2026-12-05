package main

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Verdict is the only set of statuses an oracle may return.
type Verdict string

const (
	VerdictVerified     Verdict = "VERIFIED"
	VerdictSuspected    Verdict = "SUSPECTED"
	VerdictRejected     Verdict = "REJECTED"
	VerdictInconclusive Verdict = "inconclusive"
)

// Evidence is a machine-checkable artifact. Request and Response are stored
// redacted by the caller; ReplayScript converts the request into a curl script
// with $AEGIS_SEC_<name> placeholders for secrets.
type Evidence struct {
	Type     string `json:"type"`
	Artifact string `json:"artifact,omitempty"`
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
}

// OracleResult is the deterministic output of an oracle.
type OracleResult struct {
	Status     Verdict    `json:"status"`
	Confidence float64    `json:"confidence"`
	Evidence   []Evidence `json:"evidence"`
}

// Case is the shared input to every oracle. Payload is the exact string that
// reflection-style oracles look for; Baseline holds the unmodified response
// used for differential oracles.
type Case struct {
	ID               string       `json:"id,omitempty"`
	Surface          string       `json:"surface"`
	Request          string       `json:"request"`
	Response         string       `json:"response"`
	Payload          string       `json:"payload,omitempty"`
	Identity         string       `json:"identity,omitempty"`
	Baseline         string       `json:"baseline,omitempty"`
	SurfaceMap       *Surface     `json:"surface_map,omitempty"`
	Identities       []Identity   `json:"identities,omitempty"`
	Scope            *Scope       `json:"-"`
	Client           *http.Client `json:"-"`
	AllowStateChange bool         `json:"allow_state_change,omitempty"`
	M3               *M3Context   `json:"m3,omitempty"`
}

// Oracle verifies one narrow, deterministic property. Oracles never perform
// discovery or state changes themselves.
type Oracle interface {
	ID() string
	Verify(ctx context.Context, c *Case) OracleResult
}

// ProbeCostOracle declares how many HTTP requests Verify may spend.
type ProbeCostOracle interface {
	Oracle
	ProbeCost() int
}

// OracleProbeCost returns the declared probe cost for a registered oracle.
func OracleProbeCost(id string) int {
	o, ok := Get(strings.TrimSpace(id))
	if !ok {
		return 0
	}
	pc, ok := o.(interface{ ProbeCost() int })
	if !ok {
		return 0
	}
	n := pc.ProbeCost()
	if n < 0 {
		return 0
	}
	return n
}

// Reportable implements the §5 FP gate: only VERIFIED results at or above
// 0.85 confidence reach findings.jsonl.
func Reportable(r OracleResult) bool {
	return r.Status == VerdictVerified && r.Confidence >= 0.85
}

var (
	oracleMu       sync.RWMutex
	oracleRegistry = map[string]Oracle{}
)

// Register adds an oracle to the process-wide registry. Duplicate IDs and nil
// oracles panic: a silent overwrite would make verdicts non-reproducible.
func Register(o Oracle) {
	if o == nil {
		panic("oracle: nil registration")
	}
	id := strings.TrimSpace(o.ID())
	if id == "" {
		panic("oracle: empty ID")
	}
	oracleMu.Lock()
	defer oracleMu.Unlock()
	if _, exists := oracleRegistry[id]; exists {
		panic(fmt.Sprintf("oracle: duplicate ID %q", id))
	}
	oracleRegistry[id] = o
}

// Get returns a registered oracle by ID.
func Get(id string) (Oracle, bool) {
	oracleMu.RLock()
	defer oracleMu.RUnlock()
	o, ok := oracleRegistry[id]
	return o, ok
}

// OracleIDs returns a sorted snapshot of registered oracle IDs.
func OracleIDs() []string {
	oracleMu.RLock()
	defer oracleMu.RUnlock()
	ids := make([]string, 0, len(oracleRegistry))
	for id := range oracleRegistry {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

type reflectionOracle struct{}

func (reflectionOracle) ID() string { return "oracle-reflection" }

func (reflectionOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if err := ctx.Err(); err != nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0, Evidence: []Evidence{}}
	}
	if c == nil || c.Payload == "" {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	verified := strings.Contains(c.Response, c.Payload)
	status := VerdictRejected
	confidence := 0.9
	if verified {
		status = VerdictVerified
		confidence = 0.95
	}
	return OracleResult{
		Status:     status,
		Confidence: confidence,
		Evidence: []Evidence{{
			Type:     "reflection",
			Artifact: "reflection",
			Request:  c.Request,
			Response: c.Response,
		}},
	}
}

type statusDiffOracle struct{}

func (statusDiffOracle) ID() string { return "oracle-status-diff" }

var (
	statusLineRE = regexp.MustCompile(`(?m)^\s*HTTP/\d(?:\.\d)?\s+([1-5][0-9][0-9])\b`)
	statusBareRE = regexp.MustCompile(`\b([1-5][0-9][0-9])\b`)
)

func extractStatus(s string) int {
	if m := statusLineRE.FindStringSubmatch(s); len(m) == 2 {
		var code int
		if _, err := fmt.Sscanf(m[1], "%d", &code); err == nil {
			return code
		}
	}
	if m := statusBareRE.FindStringSubmatch(s); len(m) == 2 {
		var code int
		if _, err := fmt.Sscanf(m[1], "%d", &code); err == nil {
			return code
		}
	}
	return 0
}

func (statusDiffOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if err := ctx.Err(); err != nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0, Evidence: []Evidence{}}
	}
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	baseline := extractStatus(c.Baseline)
	observed := extractStatus(c.Response)
	verified := baseline >= 400 && baseline <= 499 && observed >= 200 && observed <= 299
	status := VerdictRejected
	confidence := 0.9
	if verified {
		status = VerdictVerified
		confidence = 0.95
	}
	return OracleResult{
		Status:     status,
		Confidence: confidence,
		Evidence: []Evidence{{
			Type:     "status-diff",
			Artifact: "status-diff",
			Request:  strings.TrimSpace(c.Request + "\nBASELINE: " + c.Baseline),
			Response: c.Response,
		}},
	}
}

type exposureOracle struct{}

func (exposureOracle) ID() string { return "oracle-exposure" }

func (exposureOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if err := ctx.Err(); err != nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0, Evidence: []Evidence{}}
	}
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	resp := strings.ToLower(c.Response)
	req := strings.ToLower(c.Request)
	// Conservative: only public health/actuator/openapi/swagger endpoints with 200.
	pathHit := strings.Contains(req, "health") || strings.Contains(req, "actuator") || strings.Contains(req, "swagger") || strings.Contains(req, "openapi")
	status200 := strings.Contains(resp, " 200 ") || strings.Contains(resp, " 200\r\n") || strings.Contains(resp, "\"status\":200")
	bodyHit := strings.Contains(resp, "openapi") || strings.Contains(resp, "swagger") || strings.Contains(resp, "\"message\":\"okay\"") || strings.Contains(resp, "\"status\":\"up\"") || strings.Contains(resp, "actuator")
	if pathHit && status200 && bodyHit {
		return OracleResult{Status: VerdictVerified, Confidence: 0.86, Evidence: []Evidence{{Type: "exposure", Artifact: "exposure", Request: c.Request, Response: c.Response}}}
	}
	return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
}

func init() {
	Register(reflectionOracle{})
	Register(statusDiffOracle{})
	Register(exposureOracle{})
}
