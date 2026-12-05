package main

// Open-redirect oracle. A route that sends an external absolute Location to a
// value supplied in an observed parameter is VERIFIED. Redirects are never
// followed by the oracle: the scope gate still owns every request.

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

type openRedirectOracle struct{}

func (openRedirectOracle) ID() string { return "oracle-open-redirect" }

func init() { Register(openRedirectOracle{}) }

func (openRedirectOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	probes := m3Probes(c)
	if m3NeedsReplay(c) {
		var err error
		probes, err = openRedirectReplay(ctx, c)
		if err != nil {
			return OracleResult{
				Status: VerdictRejected, Confidence: 0.9,
				Evidence: []Evidence{m3Evidence("open-redirect", "replay-failed", "", err.Error())},
			}
		}
	}
	return openRedirectVerdict(probes)
}

func openRedirectReplay(ctx context.Context, c *Case) ([]M3Probe, error) {
	s, ok := m3Surface(c)
	if !ok {
		return nil, fmt.Errorf("open-redirect: no evidence surface")
	}
	names := m3QueryCandidates(s, []string{"next", "redirect", "redirect_uri", "url", "target", "to", "return"})
	if len(names) == 0 {
		return nil, fmt.Errorf("open-redirect: no observed redirect parameter")
	}
	param := names[0]
	external := m3ObservedValue(s, param, "query")
	if external == "" {
		external = "https://aegis-attacker.example/phish"
	}
	probes := []M3Probe{}
	target, body := m3SetParam(s, s.Method, param, "/aegis-safe-path")
	if body == "" {
		body = s.Body
	}
	baseline, err := m3ReplayNoFollow(ctx, c, s.Method, target, body, nil, "redirect-baseline")
	if err != nil {
		return probes, err
	}
	probes = append(probes, m3Record(c, "redirect-baseline", "/aegis-safe-path", baseline))
	target2, body2 := m3SetParam(s, s.Method, param, external)
	if body2 == "" {
		body2 = s.Body
	}
	probe, err := m3ReplayNoFollow(ctx, c, s.Method, target2, body2, nil, "redirect-probe")
	if err != nil {
		return probes, err
	}
	probes = append(probes, m3Record(c, "redirect-probe", external, probe))
	return probes, nil
}

func openRedirectVerdict(probes []M3Probe) OracleResult {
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
	baseLocation := m3ProbeHeader(baseline, "Location")
	if baseLocation != "" && openRedirectExternal(baseLocation) {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
			m3Evidence("redirect-baseline-already-external", baseLocation, baseline.Request, baseline.Response),
		}}
	}
	status := probe.Status
	if status == 0 {
		status = m3StatusText(probe.Response)
	}
	if status != 301 && status != 302 && status != 307 && status != 308 {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
			m3Evidence("redirect-no-3xx", probe.Label, probe.Request, probe.Response),
		}}
	}
	location := m3ProbeHeader(probe, "Location")
	if !openRedirectExternal(location) {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
			m3Evidence("redirect-not-absolute", location, probe.Request, probe.Response),
		}}
	}
	injected := strings.TrimSpace(probe.Payload)
	if injected != "" && location != injected && !strings.HasPrefix(location, injected) {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
			m3Evidence("redirect-location-not-injected", location, probe.Request, probe.Response),
		}}
	}
	return OracleResult{
		Status: VerdictVerified, Confidence: 0.96,
		Evidence: []Evidence{
			m3Evidence("redirect-safe-baseline", baseLocation, baseline.Request, baseline.Response),
			m3Evidence("redirect-external-location", location, probe.Request, probe.Response),
		},
	}
}

func openRedirectExternal(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}
