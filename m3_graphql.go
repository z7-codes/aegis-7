package main

// GraphQL field-authorization oracle. It compares a control query that asks
// for no object fields with the manifest's observed query, and checks any
// sensitive field returned by the latter against the caller's own profile.
// A different value on a protected field is VERIFIED.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

var graphQLSensitiveFields = []string{"email", "phone", "ssn", "address", "apikey", "secret", "token", "password"}

type graphQLFieldAuthzOracle struct{}

func (graphQLFieldAuthzOracle) ID() string { return "oracle-graphql-field-authz" }

func init() { Register(graphQLFieldAuthzOracle{}) }

func (graphQLFieldAuthzOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	probes := m3Probes(c)
	if m3NeedsReplay(c) {
		var err error
		probes, err = graphQLReplay(ctx, c)
		if err != nil {
			return OracleResult{
				Status: VerdictRejected, Confidence: 0.9,
				Evidence: []Evidence{m3Evidence("graphql-field-authz", "replay-failed", "", err.Error())},
			}
		}
	}
	return graphQLVerdict(probes)
}

func graphQLReplay(ctx context.Context, c *Case) ([]M3Probe, error) {
	s, ok := m3Surface(c)
	if !ok || !strings.EqualFold(s.Method, httpMethodPost) {
		return nil, fmt.Errorf("graphql: no evidence-backed POST surface")
	}
	query := ""
	var in struct {
		Query string `json:"query"`
	}
	if json.Unmarshal([]byte(s.Body), &in) == nil {
		query = strings.TrimSpace(in.Query)
	}
	if query == "" {
		return nil, fmt.Errorf("graphql: manifest has no observed query")
	}
	probes := []M3Probe{}
	ownURL := m3ResolveURL(s.URL, "/api/v1/me")
	own, err := m3Replay(ctx, c, httpMethodGet, ownURL, "", nil, "graphql-own-profile")
	if err != nil {
		return probes, err
	}
	probes = append(probes, m3Record(c, "graphql-own-profile", "", own))
	baselineBody := m3JSONBody(map[string]any{"query": "{ __typename }"})
	baseline, err := m3Replay(ctx, c, s.Method, s.URL, baselineBody, nil, "graphql-baseline")
	if err != nil {
		return probes, err
	}
	probes = append(probes, m3Record(c, "graphql-baseline", baselineBody, baseline))
	probe, err := m3Replay(ctx, c, s.Method, s.URL, s.Body, nil, "graphql-probe")
	if err != nil {
		return probes, err
	}
	probes = append(probes, m3Record(c, "graphql-probe", query, probe))
	return probes, nil
}

// graphQLCollectStrings walks a decoded JSON response and returns every string
// value paired with its field name.
func graphQLCollectStrings(v any, out map[string][]string) {
	switch typed := v.(type) {
	case map[string]any:
		for name, value := range typed {
			if s, ok := value.(string); ok {
				out[name] = append(out[name], s)
			} else {
				graphQLCollectStrings(value, out)
			}
		}
	case []any:
		for _, value := range typed {
			graphQLCollectStrings(value, out)
		}
	}
}

func graphQLVerdict(probes []M3Probe) OracleResult {
	var own, baseline, probe M3Probe
	for _, p := range probes {
		switch {
		case strings.Contains(strings.ToLower(p.Label), "own-profile"):
			own = p
		case strings.Contains(strings.ToLower(p.Label), "baseline"):
			baseline = p
		case strings.Contains(strings.ToLower(p.Label), "probe"):
			probe = p
		}
	}
	if own.Response == "" || baseline.Response == "" || probe.Response == "" {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	probeStatus := probe.Status
	if probeStatus == 0 {
		probeStatus = m3StatusText(probe.Response)
	}
	if probeStatus < 200 || probeStatus > 299 {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
			m3Evidence("graphql-probe-not-readable", probe.Label, probe.Request, probe.Response),
		}}
	}
	ownValues := map[string][]string{}
	probeValues := map[string][]string{}
	baselineValues := map[string][]string{}
	var decoded any
	if json.Unmarshal([]byte(m3Body(own.Response)), &decoded) == nil {
		graphQLCollectStrings(decoded, ownValues)
	}
	decoded = nil
	if json.Unmarshal([]byte(m3Body(probe.Response)), &decoded) == nil {
		graphQLCollectStrings(decoded, probeValues)
	}
	decoded = nil
	if json.Unmarshal([]byte(m3Body(baseline.Response)), &decoded) == nil {
		graphQLCollectStrings(decoded, baselineValues)
	}
	for _, field := range graphQLSensitiveFields {
		foreign := probeValues[field]
		if len(foreign) == 0 {
			continue
		}
		baselineSeen := false
		for _, v := range baselineValues[field] {
			for _, f := range foreign {
				if v == f {
					baselineSeen = true
				}
			}
		}
		if baselineSeen {
			continue
		}
		for _, f := range foreign {
			for _, v := range ownValues[field] {
				if strings.EqualFold(f, v) {
					continue
				}
				return OracleResult{
					Status: VerdictVerified, Confidence: 0.94,
					Evidence: []Evidence{
						m3Evidence("graphql-own-field", field+"="+v, own.Request, own.Response),
						m3Evidence("graphql-control-query", "no-object-fields", baseline.Request, baseline.Response),
						m3Evidence("graphql-foreign-field", field+"="+f, probe.Request, probe.Response),
					},
				}
			}
		}
	}
	return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{
		m3Evidence("graphql-no-foreign-field", probe.Label, probe.Request, probe.Response),
	}}
}
