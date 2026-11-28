package main

// CORS misconfiguration oracle with credentials. A protected endpoint that
// reflects an arbitrary Origin and allows credentialed reads is VERIFIED. The
// origin value is evidence-backed from the manifest; no request is ever sent
// to the supplied origin, it is only a header value.

import (
	"context"
	"fmt"
	"strings"
)

const corsFallbackOrigin = "https://aegis-attacker.example"

type corsCredentialsOracle struct{}

func (corsCredentialsOracle) ID() string { return "oracle-cors-credentials" }

func init() { Register(corsCredentialsOracle{}) }

func (corsCredentialsOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	probes := m3Probes(c)
	if m3NeedsReplay(c) {
		var err error
		probes, err = corsReplay(ctx, c)
		if err != nil {
			return OracleResult{
				Status: VerdictRejected, Confidence: 0.9,
				Evidence: []Evidence{m3Evidence("cors-credentials", "replay-failed", "", err.Error())},
			}
		}
	}
	return corsVerdict(probes)
}

func corsReplay(ctx context.Context, c *Case) ([]M3Probe, error) {
	s, ok := m3Surface(c)
	if !ok {
		return nil, fmt.Errorf("cors: no evidence surface")
	}
	origin := m3ObservedValue(s, "Origin", "header")
	if origin == "" {
		origin = corsFallbackOrigin
	}
	probes := []M3Probe{}
	baseline, err := m3Replay(ctx, c, s.Method, s.URL, s.Body, nil, "cors-baseline")
	if err != nil {
		return probes, err
	}
	probes = append(probes, m3Record(c, "cors-baseline", "", baseline))
	probe, err := m3Replay(ctx, c, s.Method, s.URL, s.Body, map[string]string{"Origin": origin}, "cors-origin")
	if err != nil {
		return probes, err
	}
	probes = append(probes, m3Record(c, "cors-origin", origin, probe))
	anon := Identity{Name: "anon", Anon: true}
	unauth, err := m3ReplayAs(ctx, c, anon, s.Method, s.URL, s.Body, map[string]string{"Origin": origin}, "cors-unauthenticated")
	if err != nil {
		return probes, err
	}
	probes = append(probes, m3Record(c, "cors-unauthenticated", origin, unauth))
	return probes, nil
}

func corsVerdict(probes []M3Probe) OracleResult {
	var baseline, probe, unauth M3Probe
	for _, p := range probes {
		switch {
		case strings.Contains(strings.ToLower(p.Label), "baseline"):
			baseline = p
		case strings.Contains(strings.ToLower(p.Label), "unauthenticated"):
			unauth = p
		case strings.Contains(strings.ToLower(p.Label), "origin"):
			probe = p
		}
	}
	if probe.Response == "" || unauth.Response == "" {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	origin := strings.TrimSpace(probe.Payload)
	if origin == "" {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	unauthStatus := unauth.Status
	if unauthStatus == 0 {
		unauthStatus = m3StatusText(unauth.Response)
	}
	if unauthStatus != 401 && unauthStatus != 403 {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
			m3Evidence("cors-endpoint-not-protected", unauth.Label, unauth.Request, unauth.Response),
		}}
	}
	probeStatus := probe.Status
	if probeStatus == 0 {
		probeStatus = m3StatusText(probe.Response)
	}
	if probeStatus < 200 || probeStatus > 299 {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
			m3Evidence("cors-probe-not-readable", probe.Label, probe.Request, probe.Response),
		}}
	}
	allowOrigin := m3ProbeHeader(probe, "Access-Control-Allow-Origin")
	credentials := m3ProbeHeader(probe, "Access-Control-Allow-Credentials")
	if !strings.EqualFold(allowOrigin, origin) || !strings.EqualFold(strings.TrimSpace(credentials), "true") {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
			m3Evidence("cors-no-reflected-credentials", probe.Label, probe.Request, probe.Response),
		}}
	}
	if strings.EqualFold(m3ProbeHeader(baseline, "Access-Control-Allow-Origin"), origin) {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
			m3Evidence("cors-origin-always-allowed", baseline.Label, baseline.Request, baseline.Response),
		}}
	}
	return OracleResult{
		Status: VerdictVerified, Confidence: 0.95,
		Evidence: []Evidence{
			m3Evidence("cors-protected-endpoint", unauth.Label, unauth.Request, unauth.Response),
			m3Evidence("cors-reflected-origin", allowOrigin, probe.Request, probe.Response),
			m3Evidence("cors-allow-credentials", credentials, probe.Request, probe.Response),
		},
	}
}
