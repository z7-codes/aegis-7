package main

// Race-condition oracle for one-use resources. It first proves sequential
// one-use semantics (one success, then a conflict), then replays overlapping
// requests against fresh resource IDs. VERIFIED requires at least two
// independent races to accept more than one request.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
)

const (
	raceRounds     = 3
	raceConcurrent = 6
)

type raceOracle struct{}

func (raceOracle) ID() string { return "oracle-race" }

func init() { Register(raceOracle{}) }

func (raceOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	probes := m3Probes(c)
	if m3NeedsReplay(c) {
		if c.AllowStateChange == false && (c.M3 == nil || !c.M3.StateChanges) {
			return OracleResult{
				Status: VerdictSuspected, Confidence: 0.70,
				Evidence: []Evidence{m3Evidence("race-state-change-not-allowed", "no replay", "", "race probes require --allow-state-change")},
			}
		}
		var err error
		probes, err = raceReplay(ctx, c)
		if err != nil {
			return OracleResult{
				Status: VerdictRejected, Confidence: 0.9,
				Evidence: []Evidence{m3Evidence("race", "replay-failed", "", err.Error())},
			}
		}
	}
	return raceVerdict(probes)
}

func raceReplay(ctx context.Context, c *Case) ([]M3Probe, error) {
	s, ok := m3Surface(c)
	if !ok {
		return nil, fmt.Errorf("race: no evidence surface")
	}
	seedName := m3ObservedValue(s, "code", "query", "body", "form")
	if seedName == "" {
		for _, p := range s.Params {
			if strings.EqualFold(p.Name, "id") || strings.EqualFold(p.Name, "token") {
				seedName = strings.TrimSpace(p.Value)
				break
			}
		}
	}
	if seedName == "" {
		seedName = "aegis-one-use"
	}
	token := "aegis-race"
	if c.M3 != nil && strings.TrimSpace(c.M3.PayloadToken) != "" {
		token = strings.TrimSpace(c.M3.PayloadToken)
	}
	param := "code"
	for _, p := range s.Params {
		if strings.TrimSpace(p.Name) != "" && strings.TrimSpace(p.Value) == seedName &&
			(strings.EqualFold(p.In, "query") || strings.EqualFold(p.In, "body") || strings.EqualFold(p.In, "form")) {
			param = p.Name
			break
		}
	}
	probes := []M3Probe{}
	send := func(label, resource string, url string) (m3Response, error) {
		body := ""
		target := url
		if strings.EqualFold(param, "code") && strings.Contains(strings.ToLower(s.URL), "coupon") {
			target = m3SetQuery(s.URL, param, resource)
		} else {
			body = fmt.Sprintf(`{%q:%q}`, param, resource)
		}
		r, err := m3Replay(ctx, c, s.Method, target, body, nil, label)
		if err != nil {
			return m3Response{}, err
		}
		probes = append(probes, m3Record(c, label, resource, r))
		return r, nil
	}

	// Establish one-use semantics with a fresh resource ID.
	seqID := seedName + "-" + token + "-seq"
	first, err := send("race-baseline-1", seqID, s.URL)
	if err != nil {
		return probes, err
	}
	second, err := send("race-baseline-2", seqID, s.URL)
	if err != nil {
		return probes, err
	}
	if !raceSuccess(first) || raceSuccess(second) {
		return probes, nil // not a one-use resource; no race claim
	}

	for round := 1; round <= raceRounds; round++ {
		resource := fmt.Sprintf("%s-%s-race-%d", seedName, token, round)
		target := s.URL
		if strings.EqualFold(param, "code") && strings.Contains(strings.ToLower(s.URL), "coupon") {
			target = m3SetQuery(s.URL, param, resource)
		}
		body := ""
		if target == s.URL {
			body = fmt.Sprintf(`{%q:%q}`, param, resource)
		}
		results := make([]m3Response, raceConcurrent)
		errs := make([]error, raceConcurrent)
		var wg sync.WaitGroup
		for i := 0; i < raceConcurrent; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				results[i], errs[i] = m3ReplayConcurrent(ctx, c, s.Method, target, body, nil, fmt.Sprintf("race-%d-%d", round, i+1))
			}(i)
		}
		wg.Wait()
		type recorded struct {
			label string
			r     m3Response
		}
		collected := make([]recorded, 0, raceConcurrent)
		for i, err := range errs {
			if err != nil {
				return probes, err
			}
			collected = append(collected, recorded{label: fmt.Sprintf("race-%d-%d", round, i+1), r: results[i]})
		}
		sort.Slice(collected, func(i, j int) bool { return collected[i].label < collected[j].label })
		for _, item := range collected {
			probes = append(probes, m3Record(c, item.label, resource, item.r))
		}
	}
	return probes, nil
}

func raceSuccess(p m3Response) bool {
	status := p.Status
	if status == 0 {
		status = m3StatusText(p.Response)
	}
	return status >= 200 && status <= 299
}

func raceVerdict(probes []M3Probe) OracleResult {
	type roundResult struct {
		label   string
		success int
	}
	rounds := map[string]*roundResult{}
	var baselineEvidence []Evidence
	var baselineFirst, baselineSecond M3Probe
	baselineCount := 0
	for _, p := range probes {
		label := strings.ToLower(p.Label)
		if strings.Contains(label, "baseline") {
			if baselineCount == 0 {
				baselineFirst = p
			} else if baselineCount == 1 {
				baselineSecond = p
			}
			baselineCount++
			if len(baselineEvidence) < 2 {
				baselineEvidence = append(baselineEvidence, m3Evidence("race-baseline", p.Label, p.Request, p.Response))
			}
			continue
		}
		if !strings.HasPrefix(label, "race-") {
			continue
		}
		parts := strings.Split(label, "-")
		if len(parts) < 3 {
			continue
		}
		key := parts[1]
		r := rounds[key]
		if r == nil {
			r = &roundResult{label: p.Label}
			rounds[key] = r
		}
		if raceSuccess(m3Response{Status: p.Status, Response: p.Response}) {
			r.success++
		}
	}
	if len(baselineEvidence) < 2 {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	if !raceSuccess(m3Response{Status: baselineFirst.Status, Response: baselineFirst.Response}) ||
		raceSuccess(m3Response{Status: baselineSecond.Status, Response: baselineSecond.Response}) {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: append(baselineEvidence,
			m3Evidence("race-not-one-use", "sequential reuse was accepted", "", ""))}
	}
	winning := []string{}
	for key, r := range rounds {
		if r.success >= 2 {
			winning = append(winning, key)
		}
	}
	sort.Strings(winning)
	if len(winning) == 0 {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: baselineEvidence}
	}
	evidence := append([]Evidence{}, baselineEvidence...)
	for _, p := range probes {
		label := strings.ToLower(p.Label)
		for _, key := range winning {
			if strings.HasPrefix(label, "race-"+key+"-") {
				evidence = append(evidence, m3Evidence("race-overlap", p.Label, p.Request, p.Response))
			}
			if len(evidence) >= 8 {
				break
			}
		}
	}
	if len(winning) >= 2 {
		return OracleResult{Status: VerdictVerified, Confidence: 0.95, Evidence: evidence}
	}
	return OracleResult{Status: VerdictSuspected, Confidence: 0.70, Evidence: evidence}
}
