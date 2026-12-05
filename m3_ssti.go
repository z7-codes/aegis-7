package main

// Server-side template injection oracle. Polyglot arithmetic payloads are
// replayed through observed template parameters; VERIFIED requires the
// evaluated result in the response while the baseline lacks that result and
// the template delimiter is no longer reflected.

import (
	"context"
	"fmt"
	"strings"
)

type sstiOracle struct{}

func (sstiOracle) ID() string { return "oracle-ssti" }

func (sstiOracle) ProbeCost() int { return 5 }

var sstiPayloads = []string{
	"{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{7*7}", "[[7*7]]", "{{7+7}}",
}

var sstiParams = []string{"template", "tpl", "tmpl", "view", "name", "content", "text"}

func (sstiOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	probes := m3Probes(c)
	if len(probes) == 1 && c.Client != nil && c.SurfaceMap != nil {
		var err error
		probes, err = sstiReplay(ctx, c)
		if err != nil {
			return OracleResult{Status: VerdictRejected, Confidence: 0.9,
				Evidence: []Evidence{m3Evidence("ssti", "replay-failed", "", err.Error())}}
		}
	}
	return sstiVerdict(probes)
}

func sstiVerdict(probes []M3Probe) OracleResult {
	baseline := ""
	for _, p := range probes {
		if strings.Contains(strings.ToLower(p.Label), "baseline") {
			baseline += "\n" + m3Body(p.Response)
		}
	}
	for _, p := range probes {
		if strings.Contains(strings.ToLower(p.Label), "baseline") {
			continue
		}
		status := p.Status
		if status == 0 {
			status = m3StatusText(p.Response)
		}
		if status != 0 && (status < 200 || status > 299) {
			continue
		}
		body := m3Body(p.Response)
		if !strings.Contains(body, "49") || strings.Contains(body, "{{7*7}}") {
			continue
		}
		if m3HasAny(baseline, []string{"49"}) {
			continue
		}
		if !strings.Contains(p.Payload, "7*7") && !strings.Contains(p.Payload, "7+7") {
			continue
		}
		return OracleResult{
			Status: VerdictVerified, Confidence: 0.96,
			Evidence: []Evidence{m3Evidence("ssti-evaluated", p.Payload, p.Request, p.Response)},
		}
	}
	return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
}

func sstiReplay(ctx context.Context, c *Case) ([]M3Probe, error) {
	s, ok := m3Surface(c)
	if !ok {
		return nil, fmt.Errorf("ssti: no evidence surface")
	}
	names := m3QueryCandidates(s, sstiParams)
	if len(names) == 0 {
		return nil, fmt.Errorf("ssti: no observed template parameter")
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
	if err := send("baseline", "aegis-template"); err != nil {
		return probes, err
	}
	for i, value := range sstiPayloads {
		if err := send(fmt.Sprintf("polyglot-%d", i+1), value); err != nil {
			return probes, err
		}
	}
	return probes, nil
}

func init() { Register(sstiOracle{}) }
