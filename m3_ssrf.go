package main

// SSRF oracle: URL-bearing parameters, webhook/import-by-URL and fetchers are
// probed through the scope gate. VERIFIED requires a container-sourced
// collaborator hit matching the injected per-run token. An internal-content
// signature with no target callback is only SUSPECTED.

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

var ssrfURLParams = []string{
	"url", "uri", "target", "webhook", "callback", "import", "import_url",
	"image_url", "image", "fetch", "source", "feed", "download", "link",
}

var ssrfInternalSignatures = []string{
	"SSRF-INTERNAL-METADATA-TOKEN", "169.254.169.254", "metadata.google.internal",
	"iam/security-credentials", "computeMetadata", "instance-id", "aws_access_key",
	"EC2-metadata", "internal-token", "root:x:0:0:",
}

type ssrfOracle struct{}

func (ssrfOracle) ID() string { return "oracle-ssrf" }

func (ssrfOracle) ProbeCost() int { return 3 }

func (ssrfOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	token := m3RandomToken("aegis-oob-")
	if c.M3 != nil && strings.TrimSpace(c.M3.PayloadToken) != "" {
		token = strings.TrimSpace(c.M3.PayloadToken)
	}
	probes := m3Probes(c)
	if len(probes) == 1 && c.Client != nil && c.SurfaceMap != nil {
		var err error
		probes, err = ssrfReplay(ctx, c, token)
		if err != nil {
			return OracleResult{Status: VerdictRejected, Confidence: 0.9,
				Evidence: []Evidence{m3Evidence("ssrf", "replay-failed", "", err.Error())}}
		}
	}
	internal := ssrfInternalVerdict(probes)
	candidates := []OracleResult{internal}
	if oob := ssrfOOBVerdict(c, token, internal.Status == VerdictSuspected); oob.Status != VerdictRejected {
		candidates = append(candidates, oob)
	}
	return m3Best(candidates)
}

func ssrfInternalVerdict(probes []M3Probe) OracleResult {
	baseline := ""
	for _, p := range probes {
		if strings.Contains(strings.ToLower(p.Label), "baseline") {
			baseline = m3Body(p.Response)
			break
		}
	}
	if baseline == "" && len(probes) > 0 {
		baseline = m3Body(probes[0].Response)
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
		if m3HasAny(body, ssrfInternalSignatures) && !m3HasAny(baseline, ssrfInternalSignatures) {
			return OracleResult{
				Status: VerdictSuspected, Confidence: 0.74,
				Evidence: []Evidence{m3Evidence("ssrf-internal-content-unconfirmed", p.Label, p.Request, p.Response)},
			}
		}
	}
	return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
}

func ssrfOOBVerdict(c *Case, token string, internalMarker bool) OracleResult {
	target, targetOK, anyHit, anyOK := m3OOBEvidence(c, token, 800*time.Millisecond)
	if targetOK {
		path := m3WriteCollabEvidence(c, "collab-target-ssrf", target)
		if path == "" {
			path = target.Path
		}
		return OracleResult{
			Status: VerdictVerified, Confidence: 0.98,
			Evidence: []Evidence{m3Evidence("ssrf-collab-target", path, target.Path, fmt.Sprintf("%+v", target))},
		}
	}
	if internalMarker || anyOK {
		artifact := "no target callback"
		if anyOK {
			artifact = "selftest-only callback: " + anyHit.Kind
		}
		return OracleResult{
			Status: VerdictSuspected, Confidence: 0.72,
			Evidence: []Evidence{m3Evidence("ssrf-oob-unconfirmed", artifact, "", artifact)},
		}
	}
	return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
}

func m3CollabLogPath(c *Case) string {
	if c != nil && c.M3 != nil {
		if c.M3.Collab != nil && strings.TrimSpace(c.M3.Collab.LogPath) != "" {
			return c.M3.Collab.LogPath
		}
		if strings.TrimSpace(c.M3.DataDir) != "" {
			return filepath.Join(c.M3.DataDir, "collab.jsonl")
		}
	}
	return ""
}

func m3CollabURL(c *Case, token string) (string, bool) {
	if c == nil || c.M3 == nil {
		return "", false
	}
	if c.M3.Collab != nil && strings.TrimSpace(c.M3.Collab.CallbackURL) != "" {
		return strings.TrimSuffix(c.M3.Collab.CallbackURL, "/") + "/oob/" + token, true
	}
	if strings.TrimSpace(c.M3.CollabBase) != "" {
		return strings.TrimSuffix(c.M3.CollabBase, "/") + "/oob/" + token, true
	}
	if c.M3.Collab != nil && strings.TrimSpace(c.M3.Collab.HTTPURL) != "" {
		return strings.TrimSuffix(c.M3.Collab.HTTPURL, "/") + "/oob/" + token, true
	}
	return "", false
}

func ssrfReplay(ctx context.Context, c *Case, token string) ([]M3Probe, error) {
	s, ok := m3Surface(c)
	if !ok {
		return nil, fmt.Errorf("ssrf: no evidence surface")
	}
	names := m3QueryCandidates(s, ssrfURLParams)
	if len(names) == 0 {
		return nil, fmt.Errorf("ssrf: no observed URL-bearing parameter")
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
	if err := send("baseline", "https://example.com/"); err != nil {
		return probes, err
	}
	for i, target := range []string{
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"http://metadata.google.internal/computeMetadata/v1/instance/",
		"http://metadata.internal/latest/meta-data/instance-id",
	} {
		if err := send(fmt.Sprintf("internal-%d", i+1), target); err != nil {
			return probes, err
		}
	}
	if u, ok := m3CollabURL(c, token); ok {
		if err := send("collab-oob", u); err != nil {
			return probes, err
		}
	}
	return probes, nil
}

func init() { Register(ssrfOracle{}) }
