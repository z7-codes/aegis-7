package main

// Business-logic oracle. It compares a request built from observed values with
// a repaired baseline request over the same route. VERIFIED requires both
// requests to succeed and the invalid value to be visibly accepted: a negative
// amount echoed in the response, or a protected step completed while a
// sensitive flag was false.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

var businessLogicSensitiveFlags = []string{"paid", "verified", "authorized", "approved", "confirmed", "consented"}

var businessLogicCompletionMarkers = []string{"skipped", "bypassed", "completed", "complete", "success", "granted"}

type businessLogicOracle struct{}

func (businessLogicOracle) ID() string { return "oracle-business-logic" }

func init() { Register(businessLogicOracle{}) }

func (businessLogicOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	probes := m3Probes(c)
	if m3NeedsReplay(c) {
		var err error
		probes, err = businessLogicReplay(ctx, c)
		if err != nil {
			return OracleResult{
				Status: VerdictRejected, Confidence: 0.9,
				Evidence: []Evidence{m3Evidence("business-logic", "replay-failed", "", err.Error())},
			}
		}
	}
	return businessLogicVerdict(probes)
}

// businessLogicRepair turns an observed invalid value into its valid control:
// negative numbers become positive and false sensitive flags become true.
// No field name is hard-coded to a seed; only generic semantic names and types
// are used.
func businessLogicRepair(values map[string]any) map[string]any {
	out := map[string]any{}
	for name, value := range values {
		fixed := value
		switch typed := value.(type) {
		case float64:
			if typed < 0 {
				fixed = math.Abs(typed)
			}
		case int:
			if typed < 0 {
				fixed = -typed
			}
		case bool:
			for _, flag := range businessLogicSensitiveFlags {
				if strings.EqualFold(name, flag) && !typed {
					fixed = true
					break
				}
			}
		case string:
			if strings.HasPrefix(typed, "-") {
				if n, ok := parseNumber(strings.TrimPrefix(typed, "-")); ok {
					fixed = n
				}
			}
		}
		out[name] = fixed
	}
	return out
}

func parseNumber(raw string) (float64, bool) {
	var n float64
	if err := json.Unmarshal([]byte(raw), &n); err != nil {
		return 0, false
	}
	return n, true
}

func businessLogicReplay(ctx context.Context, c *Case) ([]M3Probe, error) {
	s, ok := m3Surface(c)
	if !ok {
		return nil, fmt.Errorf("business-logic: no evidence surface")
	}
	values, found := m3ObservedBody(s)
	if !found || len(values) == 0 {
		return nil, fmt.Errorf("business-logic: no observed body params")
	}
	baselineBody := m3JSONBody(businessLogicRepair(values))
	probeBody := m3JSONBody(values)
	if baselineBody == probeBody {
		return nil, fmt.Errorf("business-logic: observed values already match the valid control")
	}
	probes := []M3Probe{}
	baseline, err := m3Replay(ctx, c, s.Method, s.URL, baselineBody, nil, "business-logic-baseline")
	if err != nil {
		return probes, err
	}
	probes = append(probes, m3Record(c, "business-logic-baseline", baselineBody, baseline))
	probe, err := m3Replay(ctx, c, s.Method, s.URL, probeBody, nil, "business-logic-probe")
	if err != nil {
		return probes, err
	}
	probes = append(probes, m3Record(c, "business-logic-probe", probeBody, probe))
	return probes, nil
}

func m3JSONMap(body string) map[string]any {
	var v map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &v); err != nil {
		return nil
	}
	return v
}

func businessLogicVerdict(probes []M3Probe) OracleResult {
	var baseline, probe M3Probe
	for _, p := range probes {
		switch {
		case strings.Contains(strings.ToLower(p.Label), "baseline"):
			baseline = p
		case strings.Contains(strings.ToLower(p.Label), "probe"):
			probe = p
		}
	}
	if baseline.Response == "" || probe.Response == "" {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	baseStatus, probeStatus := m3StatusText(baseline.Response), m3StatusText(probe.Response)
	if (baseStatus != 0 && (baseStatus < 200 || baseStatus > 299)) || (probeStatus != 0 && (probeStatus < 200 || probeStatus > 299)) {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
			m3Evidence("business-logic-non-success", probe.Label, probe.Request, probe.Response),
		}}
	}
	baseBody, probeBody := m3JSONMap(m3Body(baseline.Response)), m3JSONMap(m3Body(probe.Response))
	if baseBody == nil || probeBody == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}

	// Rule 1: a negative amount is accepted and echoed while the control is
	// non-negative or absent.
	for name, value := range probeBody {
		n, ok := numeric(value)
		if !ok || n >= 0 {
			continue
		}
		baselineValue, exists := baseBody[name]
		if exists {
			bn, bok := numeric(baselineValue)
			if bok && bn < 0 {
				continue
			}
		}
		return OracleResult{
			Status: VerdictVerified, Confidence: 0.94,
			Evidence: []Evidence{
				m3Evidence("business-logic-negative-amount", name, baseline.Request, baseline.Response),
				m3Evidence("business-logic-accepted", fmt.Sprintf("%s=%v", name, value), probe.Request, probe.Response),
			},
		}
	}

	// Rule 2: a protected step completes while a sensitive request flag was
	// false, and the repaired control does not produce the same marker.
	var probeInput map[string]any
	if err := json.Unmarshal([]byte(probe.Payload), &probeInput); err != nil {
		probeInput = nil
	}
	falseFlag := ""
	for _, flag := range businessLogicSensitiveFlags {
		for name, value := range probeInput {
			if strings.EqualFold(name, flag) {
				if b, ok := value.(bool); ok && !b {
					falseFlag = name
				}
			}
		}
	}
	if falseFlag != "" {
		probeText := strings.ToLower(probeBodyString(probeBody))
		baseText := strings.ToLower(probeBodyString(baseBody))
		for _, marker := range businessLogicCompletionMarkers {
			if strings.Contains(probeText, marker) && !strings.Contains(baseText, marker) {
				return OracleResult{
					Status: VerdictVerified, Confidence: 0.93,
					Evidence: []Evidence{
						m3Evidence("business-logic-control", falseFlag+"=true", baseline.Request, baseline.Response),
						m3Evidence("business-logic-step-skip", falseFlag+"=false;marker="+marker, probe.Request, probe.Response),
					},
				}
			}
		}
	}
	return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
		m3Evidence("business-logic-no-invalid-acceptance", probe.Label, probe.Request, probe.Response),
	}}
}

func numeric(v any) (float64, bool) {
	switch typed := v.(type) {
	case float64:
		return typed, true
	case int:
		return float64(typed), true
	case json.Number:
		n, err := typed.Float64()
		return n, err == nil
	default:
		return 0, false
	}
}

func probeBodyString(v map[string]any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}
