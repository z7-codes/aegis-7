package main

// Authentication-bypass oracle. A route that rejects an anonymous request
// (401/403) but opens the same route with an observed header or query value is
// VERIFIED. The bypass value comes from the seed manifest's captured evidence;
// the oracle never invents a credential or special-cases a seed ID.

import (
	"context"
	"fmt"
	"strings"
)

var authBypassNameHints = []string{"bypass", "debug", "override", "auth", "admin", "impersonate", "test"}

var authBypassSessionHeaders = []string{"authorization", "cookie", "content-type", "origin", "accept", "user-agent"}

type authBypassOracle struct{}

func (authBypassOracle) ID() string { return "oracle-auth-bypass" }

func init() { Register(authBypassOracle{}) }

func (authBypassOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	probes := m3Probes(c)
	if m3NeedsReplay(c) {
		var err error
		probes, err = authBypassReplay(ctx, c)
		if err != nil {
			return OracleResult{
				Status: VerdictRejected, Confidence: 0.9,
				Evidence: []Evidence{m3Evidence("auth-bypass", "replay-failed", "", err.Error())},
			}
		}
	}
	return authBypassVerdict(probes)
}

type authBypassCandidate struct {
	Name  string
	Value string
	In    string
	Score int
}

// authBypassCandidates collects only params that were observed in captured
// traffic. Session headers are excluded so the probe cannot accidentally
// authenticate itself.
func authBypassCandidates(s Surface) []authBypassCandidate {
	out := []authBypassCandidate{}
	seen := map[string]bool{}
	for _, p := range s.Params {
		value := strings.TrimSpace(p.Value)
		if value == "" || seen[p.Name+"/"+p.In] {
			continue
		}
		in := strings.ToLower(strings.TrimSpace(p.In))
		if in == "header" {
			blocked := false
			for _, name := range authBypassSessionHeaders {
				if strings.EqualFold(p.Name, name) {
					blocked = true
					break
				}
			}
			if blocked {
				continue
			}
		} else if in != "query" {
			continue
		}
		score := 0
		for _, hint := range authBypassNameHints {
			if strings.Contains(strings.ToLower(p.Name), hint) {
				score++
			}
		}
		seen[p.Name+"/"+p.In] = true
		out = append(out, authBypassCandidate{Name: p.Name, Value: value, In: in, Score: score})
	}
	// Prefer names that describe a bypass, but keep every observed candidate so
	// an unfamiliar header name can still be tested.
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j].Score > out[i].Score {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func authBypassReplay(ctx context.Context, c *Case) ([]M3Probe, error) {
	s, ok := m3Surface(c)
	if !ok {
		return nil, fmt.Errorf("auth-bypass: no evidence surface")
	}
	candidates := authBypassCandidates(s)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("auth-bypass: no observed header or query override")
	}
	anon := Identity{Name: "anon", Anon: true}
	baseURL := s.URL
	for _, cand := range candidates {
		if cand.In == "query" {
			baseURL = m3StripQuery(baseURL, cand.Name)
		}
	}
	probes := []M3Probe{}
	baseline, err := m3ReplayAs(ctx, c, anon, s.Method, baseURL, s.Body, nil, "auth-bypass-baseline")
	if err != nil {
		return probes, err
	}
	probes = append(probes, m3Record(c, "auth-bypass-baseline", "", baseline))
	for i, cand := range candidates {
		rawURL := baseURL
		headers := map[string]string{}
		if cand.In == "query" {
			rawURL = m3SetQuery(baseURL, cand.Name, cand.Value)
		} else {
			headers[cand.Name] = cand.Value
		}
		probe, err := m3ReplayAs(ctx, c, anon, s.Method, rawURL, s.Body, headers, fmt.Sprintf("auth-bypass-%d-%s", i+1, cand.Name))
		if err != nil {
			return probes, err
		}
		probes = append(probes, m3Record(c, fmt.Sprintf("auth-bypass-%d-%s", i+1, cand.Name), cand.Value, probe))
	}
	return probes, nil
}

func authBypassVerdict(probes []M3Probe) OracleResult {
	var baseline M3Probe
	foundBaseline := false
	for _, p := range probes {
		if !strings.Contains(strings.ToLower(p.Label), "baseline") {
			continue
		}
		baseline = p
		foundBaseline = true
		break
	}
	if !foundBaseline {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	baseStatus := baseline.Status
	if baseStatus == 0 {
		baseStatus = m3StatusText(baseline.Response)
	}
	if baseStatus != 401 && baseStatus != 403 {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
			m3Evidence("auth-bypass-baseline-not-protected", baseline.Label, baseline.Request, baseline.Response),
		}}
	}
	for _, p := range probes {
		if strings.Contains(strings.ToLower(p.Label), "baseline") {
			continue
		}
		status := p.Status
		if status == 0 {
			status = m3StatusText(p.Response)
		}
		if status < 200 || status > 299 {
			continue
		}
		body := m3Body(p.Response)
		if strings.TrimSpace(body) == "" || body == m3Body(baseline.Response) {
			continue
		}
		if m3HasAny(body, []string{"error", "unauthorized", "forbidden", "request failed"}) {
			continue
		}
		return OracleResult{
			Status: VerdictVerified, Confidence: 0.95,
			Evidence: []Evidence{
				m3Evidence("auth-bypass-baseline", baseline.Label, baseline.Request, baseline.Response),
				m3Evidence("auth-bypass-verified", p.Label, p.Request, p.Response),
			},
		}
	}
	return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
		m3Evidence("auth-bypass-no-open-route", baseline.Label, baseline.Request, baseline.Response),
	}}
}
