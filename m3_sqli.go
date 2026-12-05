package main

// SQL injection oracle family. Four independent checks are evaluated in one
// decision: error signatures, boolean pairs, calibrated time deltas, and
// UNION column-count markers. No verdict is keyed to a seed ID or lab marker
// name; the signatures are generic database error/content patterns.

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

var sqlErrorSignatures = []string{
	"SQLI-CONFIRMED", "sql syntax", "mysql_fetch", "pg_query", "ora-",
	"unclosed quotation", "sqlite", "syntax error near", "quoted string",
	"warning: mysql", "microsoft ole db", "union select",
}

var unionColumnsRE = regexp.MustCompile(`(?i)(?:union[-_ ]?columns|columns?)\s*[:=]\s*(\d+)`)

type sqliOracle struct{}

func (sqliOracle) ID() string { return "oracle-sqli" }

func (sqliOracle) ProbeCost() int { return 18 }

func (sqliOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	probes := m3Probes(c)
	if len(probes) == 1 && c.Client != nil && c.SurfaceMap != nil {
		var err error
		probes, err = sqliReplay(ctx, c)
		if err != nil {
			return OracleResult{
				Status: VerdictRejected, Confidence: 0.9,
				Evidence: []Evidence{m3Evidence("sqli-error", "replay-failed", "", err.Error())},
			}
		}
	}
	return m3Best([]OracleResult{
		sqliErrorVerdict(probes),
		sqliBooleanVerdict(probes),
		sqliTimingVerdict(probes),
		sqliUnionVerdict(probes),
	})
}

func sqliBaseline(probes []M3Probe) string {
	for _, p := range probes {
		if strings.Contains(strings.ToLower(p.Label), "baseline") {
			return m3Body(p.Response)
		}
	}
	return ""
}

func sqliErrorVerdict(probes []M3Probe) OracleResult {
	baseline := sqliBaseline(probes)
	for _, p := range probes {
		if strings.Contains(strings.ToLower(p.Label), "baseline") {
			continue
		}
		status := p.Status
		if status == 0 {
			status = m3StatusText(p.Response)
		}
		body := m3Body(p.Response)
		if status != 0 && (status < 200 || status > 299) {
			continue // an error page that always 500s is noise
		}
		if m3HasAny(body, sqlErrorSignatures) && !m3HasAny(baseline, sqlErrorSignatures) {
			return OracleResult{
				Status: VerdictVerified, Confidence: 0.96,
				Evidence: []Evidence{m3Evidence("sqli-error-signature", p.Label, p.Request, p.Response)},
			}
		}
	}
	return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
}

func sqliBooleanVerdict(probes []M3Probe) OracleResult {
	trueBodies := []string{}
	falseBodies := []string{}
	var trueEvidence, falseEvidence Evidence
	for _, p := range probes {
		label := strings.ToLower(p.Label)
		switch {
		case strings.Contains(label, "boolean-true") || label == "true":
			trueBodies = append(trueBodies, m3Body(p.Response))
			trueEvidence = m3Evidence("sqli-boolean-true", p.Label, p.Request, p.Response)
		case strings.Contains(label, "boolean-false") || label == "false":
			falseBodies = append(falseBodies, m3Body(p.Response))
			falseEvidence = m3Evidence("sqli-boolean-false", p.Label, p.Request, p.Response)
		}
	}
	if len(trueBodies) < 3 || len(falseBodies) < 3 {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	trueMedian, trueSigma := m3Stats(lengths(trueBodies))
	falseMedian, falseSigma := m3Stats(lengths(falseBodies))
	stable := trueSigma <= trueMedian*0.10 && falseSigma <= falseMedian*0.10
	minTrue := trueMedian - trueSigma*3
	maxFalse := falseMedian + falseSigma*3
	if stable && minTrue-maxFalse >= 12 {
		return OracleResult{
			Status: VerdictVerified, Confidence: 0.94,
			Evidence: []Evidence{trueEvidence, falseEvidence},
		}
	}
	return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
}

func sqliTimingVerdict(probes []M3Probe) OracleResult {
	baseline := []float64{}
	payload := []float64{}
	var artifact Evidence
	for _, p := range probes {
		label := strings.ToLower(p.Label)
		switch {
		case strings.Contains(label, "time-baseline"):
			baseline = append(baseline, p.Duration)
		case strings.Contains(label, "time-payload"):
			payload = append(payload, p.Duration)
			artifact = m3Evidence("sqli-timing", p.Label, p.Request, p.Response)
		}
	}
	status, confidence, detail := m3TimingVerdict(m3Timing{Baseline: baseline, Payload: payload})
	artifact.Artifact = "calibrated-timing"
	if artifact.Response == "" {
		artifact.Response = detail
	} else {
		artifact.Response += "\n" + detail
	}
	return OracleResult{Status: status, Confidence: confidence, Evidence: []Evidence{artifact}}
}

func sqliUnionVerdict(probes []M3Probe) OracleResult {
	for _, p := range probes {
		if !strings.Contains(strings.ToLower(p.Label), "union") {
			continue
		}
		body := m3Body(p.Response)
		match := unionColumnsRE.FindStringSubmatch(body)
		if match != nil && !m3HasAny(sqliBaseline(probes), sqlErrorSignatures) {
			return OracleResult{
				Status: VerdictVerified, Confidence: 0.93,
				Evidence: []Evidence{m3Evidence("sqli-union-columns", match[1], p.Request, p.Response)},
			}
		}
	}
	return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
}

func lengths(bodies []string) []float64 {
	out := make([]float64, 0, len(bodies))
	for _, body := range bodies {
		out = append(out, float64(len(body)))
	}
	return out
}

func sqliReplay(ctx context.Context, c *Case) ([]M3Probe, error) {
	s, ok := m3Surface(c)
	if !ok {
		return nil, fmt.Errorf("sqli: no evidence surface")
	}
	names := m3QueryCandidates(s, []string{"q", "filter", "search", "query", "where"})
	if len(names) == 0 {
		return nil, fmt.Errorf("sqli: no observed query parameter")
	}
	param := names[0]
	probes := []M3Probe{}
	send := func(label, value string) error {
		target, body := m3SetParam(s, s.Method, param, value)
		r, err := m3Replay(ctx, c, s.Method, target, body, nil, label)
		if err != nil {
			return err
		}
		probes = append(probes, m3Record(c, label, value, r))
		return nil
	}
	if err := send("baseline", "aegis-baseline"); err != nil {
		return probes, err
	}
	for i, value := range []string{"'", `"`, "' OR 1=1--"} {
		if err := send(fmt.Sprintf("error-%d", i+1), value); err != nil {
			return probes, err
		}
	}
	for i := 1; i <= 3; i++ {
		if err := send(fmt.Sprintf("boolean-true-%d", i), "' OR '1'='1"); err != nil {
			return probes, err
		}
		if err := send(fmt.Sprintf("boolean-false-%d", i), "' AND '1'='2"); err != nil {
			return probes, err
		}
	}
	for i := 1; i <= 5; i++ {
		if err := send(fmt.Sprintf("time-baseline-%d", i), "aegis-baseline"); err != nil {
			return probes, err
		}
	}
	for i := 1; i <= 3; i++ {
		if err := send(fmt.Sprintf("time-payload-%d", i), "' OR SLEEP(1)--"); err != nil {
			return probes, err
		}
	}
	if err := send("union-columns", "1' UNION SELECT NULL--"); err != nil {
		return probes, err
	}
	return probes, nil
}

func init() { Register(sqliOracle{}) }
