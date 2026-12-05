package main

// XSS reflection and stored-oracle family. Browser confirmation uses local
// headless Chromium: the captured response is rendered into a controlled DOM,
// the injected payload must dispatch a custom event, and both the DOM snapshot
// and screenshot are retained as evidence.

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	xssProofPrefix = "AEGIS-XSS-PROOF-"
	xssProofMarker = "AEGIS-XSS-CONFIRMED:"
	xssEventName   = "aegis-xss"
)

type xssOracle struct {
	id     string
	stored bool
}

func (o xssOracle) ID() string { return o.id }

func (o xssOracle) ProbeCost() int { return 6 }

func (o xssOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	token := m3RandomToken(xssProofPrefix)
	if c.M3 != nil && strings.TrimSpace(c.M3.PayloadToken) != "" {
		token = strings.TrimSpace(c.M3.PayloadToken)
	}
	payload := xssPayload(token)
	if o.stored {
		return verifyStoredXSS(ctx, c, token, payload)
	}
	return verifyReflectedXSS(ctx, c, token, payload)
}

func xssPayload(token string) string {
	return fmt.Sprintf(`<img src=x onerror="window.dispatchEvent(new CustomEvent('%s',{detail:'%s'}))">`, xssEventName, token)
}

func xssVariants(payload string) []string {
	return []string{
		payload,
		url.QueryEscape(payload),
		url.QueryEscape(url.QueryEscape(payload)),
		html.EscapeString(payload),
		strings.ReplaceAll(payload, "<", "\\u003c"),
	}
}

func verifyReflectedXSS(ctx context.Context, c *Case, token, payload string) OracleResult {
	probes := m3Probes(c)
	if len(probes) == 1 && c.Client != nil && c.SurfaceMap != nil {
		var err error
		probes, err = xssReflectReplay(ctx, c, payload)
		if err != nil {
			return OracleResult{Status: VerdictRejected, Confidence: 0.9,
				Evidence: []Evidence{m3Evidence("xss-reflected", "replay-failed", "", err.Error())}}
		}
	}
	for _, p := range probes {
		body := m3Body(p.Response)
		variantSeen := false
		for _, variant := range xssVariants(payload) {
			if strings.Contains(body, variant) || strings.Contains(body, payload) {
				variantSeen = true
				break
			}
		}
		if !variantSeen {
			continue
		}
		confirmed, domPath, shotPath, detail := confirmXSS(ctx, token, body, c)
		status := VerdictRejected
		confidence := 0.92
		if confirmed {
			status = VerdictVerified
			confidence = 0.97
		} else if strings.Contains(body, payload) {
			status = VerdictSuspected
			confidence = 0.72
		}
		evidence := []Evidence{m3Evidence("xss-reflected-browser", token, p.Request, detail)}
		if domPath != "" {
			evidence = append(evidence, m3Evidence("xss-dom-snapshot", domPath, "", ""))
		}
		if shotPath != "" {
			evidence = append(evidence, m3Evidence("xss-screenshot", shotPath, "", ""))
		}
		return OracleResult{Status: status, Confidence: confidence, Evidence: evidence}
	}
	return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
}

func xssReflectReplay(ctx context.Context, c *Case, payload string) ([]M3Probe, error) {
	s, ok := m3Surface(c)
	if !ok {
		return nil, fmt.Errorf("xss: no evidence surface")
	}
	names := m3QueryCandidates(s, []string{"q", "query", "search", "name", "message", "template", "next"})
	if len(names) == 0 {
		return nil, fmt.Errorf("xss: no observed query parameter")
	}
	param := names[0]
	probes := []M3Probe{}
	for _, variant := range xssVariants(payload) {
		target, body := m3SetParam(s, s.Method, param, variant)
		r, err := m3Replay(ctx, c, s.Method, target, body, nil, "reflection:"+variant)
		if err != nil {
			return probes, err
		}
		probes = append(probes, m3Record(c, "reflection:"+variant, variant, r))
	}
	return probes, nil
}

func verifyStoredXSS(ctx context.Context, c *Case, token, payload string) OracleResult {
	probes := m3Probes(c)
	if len(probes) <= 1 && c.Client != nil && c.SurfaceMap != nil {
		var err error
		probes, err = xssStoreReplay(ctx, c, token, payload)
		if err != nil {
			return OracleResult{Status: VerdictRejected, Confidence: 0.9,
				Evidence: []Evidence{m3Evidence("xss-stored", "replay-failed", "", err.Error())}}
		}
		if probes == nil {
			return OracleResult{Status: VerdictSuspected, Confidence: 0.70,
				Evidence: []Evidence{m3Evidence("xss-stored", "state-change-not-allowed", "", "stored XSS writes require --allow-state-change")}}
		}
	}
	var confirm M3Probe
	var write M3Probe
	for _, p := range probes {
		label := strings.ToLower(p.Label)
		if strings.Contains(label, "confirm") {
			confirm = p
		}
		if strings.Contains(label, "write") {
			write = p
		}
	}
	if confirm.Response == "" {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	confirmed, domPath, shotPath, detail := confirmXSS(ctx, token, m3Body(confirm.Response), c)
	status := VerdictRejected
	confidence := 0.92
	if confirmed {
		status = VerdictVerified
		confidence = 0.97
	} else if strings.Contains(m3Body(confirm.Response), payload) {
		status = VerdictSuspected
		confidence = 0.72
	}
	evidence := []Evidence{m3Evidence("xss-stored-browser", token, write.Request, detail)}
	if write.Response != "" {
		evidence = append(evidence, m3Evidence("xss-stored-write", write.Label, write.Request, write.Response))
	}
	if domPath != "" {
		evidence = append(evidence, m3Evidence("xss-dom-snapshot", domPath, "", ""))
	}
	if shotPath != "" {
		evidence = append(evidence, m3Evidence("xss-screenshot", shotPath, "", ""))
	}
	return OracleResult{Status: status, Confidence: confidence, Evidence: evidence}
}

func xssStoreReplay(ctx context.Context, c *Case, token, payload string) ([]M3Probe, error) {
	s, ok := m3Surface(c)
	if !ok {
		return nil, fmt.Errorf("xss: no evidence surface")
	}
	if !c.AllowStateChange && (c.M3 == nil || !c.M3.StateChanges) {
		return nil, nil
	}
	if strings.TrimSpace(s.ConfirmURL) == "" {
		return nil, fmt.Errorf("xss: no evidence-backed confirm URL")
	}
	probes := []M3Probe{}
	for i, target := range m3WriteTargets(s, payload) {
		r, err := m3Replay(ctx, c, s.Method, s.URL, target.Body, target.Headers, fmt.Sprintf("write-%d-%s", i+1, target.Label))
		if err != nil {
			return probes, err
		}
		probes = append(probes, m3Record(c, fmt.Sprintf("write-%d-%s", i+1, target.Label), payload, r))
		confirmURL := m3ResolveURL(s.URL, s.ConfirmURL)
		cr, err := m3Replay(ctx, c, httpMethodGet, confirmURL, "", nil, "confirm-"+token)
		if err != nil {
			return probes, err
		}
		probes = append(probes, m3Record(c, "confirm-"+token, payload, cr))
		if !strings.Contains(m3Body(cr.Response), payload) {
			continue
		}
		return probes, nil
	}
	return probes, nil
}

// confirmXSS renders captured response content in a local headless browser.
// The event listener is installed before any stored/reflected content is
// inserted, so only payloads that actually execute can change #proof.
func confirmXSS(ctx context.Context, token, response string, c *Case) (bool, string, string, string) {
	binary, err := findChromium()
	if err != nil {
		return false, "", "", "chromium unavailable: " + err.Error()
	}
	values := xssJSONStrings(response)
	if len(values) == 0 {
		values = []string{response}
	}
	// Stored surfaces can echo payloads written by earlier runs. Render only
	// strings carrying this run's token so an older stored event cannot win
	// the race for the proof marker.
	scoped := []string{}
	for _, v := range values {
		if strings.Contains(v, token) {
			scoped = append(scoped, v)
		}
	}
	if len(scoped) > 0 {
		values = scoped
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		return false, "", "", "marshal values: " + err.Error()
	}
	doc := fmt.Sprintf(`<!doctype html><html><head><meta charset="utf-8"></head><body>
<div id="proof">none</div><div id="proofs"></div><div id="sink"></div>
<script>
const proof = document.getElementById('proof');
const proofs = [];
window.addEventListener('%s', function (e) { proofs.push(e.detail); proof.textContent = '%s' + e.detail; document.getElementById('proofs').textContent = proofs.join(','); });
const values = %s;
function walk(v, out) {
  if (typeof v === 'string') { out.push(v); return; }
  if (Array.isArray(v)) { for (const x of v) walk(x, out); return; }
  if (v && typeof v === 'object') { for (const k of Object.keys(v)) walk(v[k], out); }
}
const found = [];
walk(values, found);
for (const value of found) {
  const node = document.createElement('div');
  node.innerHTML = value;
  document.getElementById('sink').appendChild(node);
}
</script></body></html>`, xssEventName, xssProofMarker, string(encoded))

	dir, err := os.MkdirTemp("", "aegis-xss-")
	if err != nil {
		return false, "", "", "temp dir: " + err.Error()
	}
	defer os.RemoveAll(dir)
	htmlPath := filepath.Join(dir, "probe.html")
	if err := os.WriteFile(htmlPath, []byte(doc), 0600); err != nil {
		return false, "", "", "write probe: " + err.Error()
	}
	domPath := m3WriteArtifact(c, "xss-"+token+".dom.html", "")
	screenshot := ""
	if c != nil && c.M3 != nil && c.M3.DataDir != "" {
		screenshot = filepath.Join(c.M3.DataDir, "xss-"+token+".png")
	}
	// DOM proof is collected first and is the authoritative artifact. The
	// screenshot is a separate best-effort pass so a slow renderer cannot turn
	// an already-confirmed execution into a timeout error.
	args := []string{
		"--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
		"--user-data-dir=" + filepath.Join(dir, "profile"), "--virtual-time-budget=3000",
		"--window-size=1280,720", "--dump-dom", "file://" + htmlPath,
	}
	// A headless renderer can be killed once under load. One retry keeps a
	// genuine event-confirmed result deterministic without weakening proof:
	// the marker is still produced only by executing the injected payload.
	var out []byte
	for attempt := 0; attempt < 2; attempt++ {
		attemptArgs := append([]string{}, args...)
		attemptArgs[4] = "--user-data-dir=" + filepath.Join(dir, fmt.Sprintf("profile-%d", attempt))
		// Cold headless Chromium in a constrained container can take longer
		// than the old 12s deadline before --dump-dom returns. When that
		// deadline fired, CommandContext sent SIGKILL ("signal: killed") and
		// the DOM snapshot was empty, so a real execution was downgraded to
		// SUSPECTED. This is only a ceiling: warm local runs finish in ~2-3s.
		// Runners without a Chromium binary still fail explicitly in
		// findChromium; this timeout does not assume a particular kernel
		// sandbox capability.
		runCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		cmd := exec.CommandContext(runCtx, binary, attemptArgs...)
		cmd.Env = append(os.Environ(), "HOME="+dir)
		out, err = cmd.CombinedOutput()
		cancel()
		if err == nil || strings.Contains(string(out), xssProofMarker+token) {
			break
		}
	}
	if domPath != "" {
		_ = os.WriteFile(domPath, out, 0644)
	}
	// The marker is only ever written by the event listener, so a reflected
	// token inside the page source or a screenshot cannot satisfy the oracle.
	confirmed := strings.Contains(string(out), xssProofMarker+token)
	detail := fmt.Sprintf("headless Chromium proof=%t token=%s dom_bytes=%d", confirmed, token, len(out))
	if err != nil {
		detail += "; chromium-dom: " + err.Error()
		if !confirmed {
			detail += ": " + string(out[:min(len(out), 512)])
			return false, domPath, "", detail
		}
	}
	if screenshot != "" {
		shotCtx, shotCancel := context.WithTimeout(ctx, 8*time.Second)
		defer shotCancel()
		shotArgs := []string{
			"--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
			"--user-data-dir=" + filepath.Join(dir, "profile-shot"), "--virtual-time-budget=1000",
			"--window-size=1280,720", "--screenshot=" + screenshot, "file://" + htmlPath,
		}
		shotCmd := exec.CommandContext(shotCtx, binary, shotArgs...)
		shotCmd.Env = append(os.Environ(), "HOME="+dir)
		if _, shotErr := shotCmd.CombinedOutput(); shotErr != nil {
			detail += "; chromium-screenshot: " + shotErr.Error()
		}
		if st, statErr := os.Stat(screenshot); statErr == nil {
			detail += fmt.Sprintf(" screenshot_bytes=%d", st.Size())
		} else {
			detail += " screenshot=unavailable"
			screenshot = ""
		}
	}
	return confirmed, domPath, screenshot, detail
}

// m3ResolveURL resolves an evidence-supplied confirm path against the origin
// of the write surface. A relative path never appends to the write route.
func m3ResolveURL(base, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return strings.TrimSpace(base)
	}
	b, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return strings.TrimSpace(base)
	}
	r, err := url.Parse(ref)
	if err != nil {
		return strings.TrimSpace(base)
	}
	return b.ResolveReference(r).String()
}

func findChromium() (string, error) {
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable"} {
		if path, err := exec.LookPath(name); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("no Chromium binary found")
}

func xssJSONStrings(response string) []string {
	body := m3Body(response)
	out := []string{}
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return []string{body}
	}
	var walk func(any)
	walk = func(cur any) {
		switch typed := cur.(type) {
		case string:
			out = append(out, typed)
		case []any:
			for _, item := range typed {
				walk(item)
			}
		case map[string]any:
			for _, item := range typed {
				walk(item)
			}
		}
	}
	walk(v)
	return out
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func init() {
	Register(xssOracle{id: "oracle-xss-reflected", stored: false})
	Register(xssOracle{id: "oracle-reflected-xss", stored: false})
	Register(xssOracle{id: "oracle-xss-stored", stored: true})
	Register(xssOracle{id: "oracle-stored-xss", stored: true})
}
