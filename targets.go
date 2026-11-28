package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// TargetPlan is a suggested, human-reviewed tool step. Ingesting a target never
// executes a plan; it only records what a careful operator may approve.
type TargetPlan struct {
	Tool      string            `json:"tool"`
	Params    map[string]string `json:"params"`
	Rationale string            `json:"rationale"`
}

var sourceExts = map[string]bool{
	".go": true, ".py": true, ".js": true, ".ts": true, ".tsx": true, ".jsx": true,
	".java": true, ".rb": true, ".php": true, ".cs": true, ".rs": true, ".swift": true,
	".kt": true, ".scala": true, ".c": true, ".h": true, ".cpp": true, ".sh": true,
	".yaml": true, ".yml": true, ".json": true, ".toml": true, ".tf": true, ".md": true,
}

// classifyTarget normalizes an operator-supplied target into a known class and
// a conservative playbook. It performs no network or device access.
func classifyTarget(raw string) (*Target, error) {
	input := strings.TrimSpace(raw)
	if input == "" {
		return nil, fmt.Errorf("target input is required")
	}
	if len(input) > 4096 || strings.ContainsAny(input, "\r\n\x00") {
		return nil, fmt.Errorf("target input contains control characters or is too long")
	}
	lower := strings.ToLower(input)

	newTarget := func(kind, value string, scope []string, plans []TargetPlan, notes string) *Target {
		if plans == nil {
			plans = []TargetPlan{}
		}
		return &Target{
			Input: input, Kind: kind, Value: value,
			Scope: uniqueStrings(scope), Playbook: plans, Notes: notes,
		}
	}

	// Explicit prefixes remove ambiguity for packages, devices, models and
	// generic assets. They are the recommended form for non-HTTP targets.
	for _, prefix := range []string{"ai:", "llm:"} {
		if strings.HasPrefix(lower, prefix) {
			rest := strings.TrimSpace(input[len(prefix):])
			if rest == "" {
				return nil, fmt.Errorf("%s requires a URL or model name", prefix)
			}
			if strings.HasPrefix(strings.ToLower(rest), "http://") || strings.HasPrefix(strings.ToLower(rest), "https://") {
				return classifyURL(rest, true)
			}
			return newTarget("model", rest, []string{"model:" + rest}, nil,
				"Model identifier recorded. Supply an endpoint URL with an ai:<url> target before proposing HTTP steps."), nil
		}
	}
	if strings.HasPrefix(lower, "model:") {
		rest := strings.TrimSpace(input[len("model:"):])
		if rest == "" {
			return nil, fmt.Errorf("model target requires a name")
		}
		return newTarget("model", rest, []string{"model:" + rest}, nil,
			"Model identifier recorded. Supply an endpoint URL with an ai:<url> target before proposing HTTP steps."), nil
	}
	if strings.HasPrefix(lower, "apk:") || strings.HasPrefix(lower, "android:") {
		rest := strings.TrimSpace(input[strings.Index(input, ":")+1:])
		if rest == "" {
			return nil, fmt.Errorf("android target requires an APK path")
		}
		path, err := cleanLocalPath(rest)
		if err != nil {
			return nil, err
		}
		return newTarget("android", path, []string{"local:android"}, androidPlans(path),
			"Android artifact only. Use the provided/test application; no third-party accounts or data."), nil
	}
	if strings.HasPrefix(lower, "ipa:") || strings.HasPrefix(lower, "ios:") {
		rest := strings.TrimSpace(input[strings.Index(input, ":")+1:])
		if rest == "" {
			return nil, fmt.Errorf("iOS target requires an IPA path")
		}
		path, err := cleanLocalPath(rest)
		if err != nil {
			return nil, err
		}
		return newTarget("ios", path, []string{"local:ios"}, archivePlans(path),
			"iOS artifact only. Dynamic steps require an authorized device and separate human approval."), nil
	}
	if strings.HasPrefix(lower, "ios-device:") {
		device := strings.TrimSpace(input[len("ios-device:"):])
		plans := []TargetPlan{{Tool: "ios-device-info", Params: map[string]string{"device": device},
			Rationale: "Read-only information lookup on the explicitly authorized iOS device"}}
		return newTarget("device", device, []string{"local:device:ios"}, plans,
			"iOS device target. Only read-only ideviceinfo is suggested; jailbroken dynamic testing needs separate authorization."), nil
	}
	for _, prefix := range []string{"adb:", "device:", "udid:"} {
		if strings.HasPrefix(lower, prefix) {
			device := strings.TrimSpace(input[len(prefix):])
			if device == "" {
				return newTarget("device", "usb", []string{"local:device:android"},
					[]TargetPlan{{Tool: "adb-devices", Params: map[string]string{},
						Rationale: "List connected devices before selecting an explicit device identifier"}},
					"Android device target. Re-run with adb:<serial> for device-specific steps."), nil
			}
			return newTarget("device", device, []string{"local:device:android"}, devicePlans(device),
				"Android device target. Read-only device inspection only; no package installation or data extraction."), nil
		}
	}
	if strings.HasPrefix(lower, "other:") {
		rest := strings.TrimSpace(input[len("other:"):])
		if rest == "" {
			return nil, fmt.Errorf("other target requires a value")
		}
		return newTarget("other", rest, []string{"manual:" + rest}, nil,
			"Generic target recorded with no suggested execution. Define explicit scope and custom tools before proposing anything."), nil
	}

	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return classifyURL(input, false)
	}
	if strings.HasPrefix(lower, "source:") {
		rest := strings.TrimSpace(input[len("source:"):])
		if rest == "" {
			return nil, fmt.Errorf("source target requires a URL or local path")
		}
		if strings.HasPrefix(strings.ToLower(rest), "http://") || strings.HasPrefix(strings.ToLower(rest), "https://") {
			return classifyURL(rest, false)
		}
		path, err := cleanLocalPath(rest)
		if err != nil {
			return nil, err
		}
		return newTarget("source", path, []string{"local:source"}, sourcePlans(path),
			"Source tree target. Static analysis is read-only; any IaC or deployed change needs separate authorization."), nil
	}

	if strings.Contains(input, "*") {
		domain := strings.TrimPrefix(strings.TrimPrefix(lower, "*."), "*")
		if domain == "" || strings.ContainsAny(domain, "/:?") {
			return nil, fmt.Errorf("wildcard target must be a host pattern such as *.example.com")
		}
		rule := lower
		if !strings.HasPrefix(rule, "*.") && !strings.HasPrefix(rule, "*") {
			rule = "*." + rule
		}
		return newTarget("wildcard", rule, []string{rule}, domainPlans(domain),
			"Wildcard scope is explicit; exclusions still win and subdomain takeovers must be validated conservatively."), nil
	}

	if ip := net.ParseIP(input); ip != nil {
		return newTarget("ip", ip.String(), []string{ip.String()}, networkPlans(ip.String()),
			"Single IP target. Use only the lab/production assets authorized in the engagement scope."), nil
	}
	if _, network, err := net.ParseCIDR(input); err == nil {
		cidr := network.String()
		return newTarget("cidr", cidr, []string{cidr}, networkPlans(network.IP.String()),
			"IP range target. Keep scans low-rate and inside the explicitly authorized range."), nil
	}

	switch filepath.Ext(lower) {
	case ".apk":
		path, err := cleanLocalPath(input)
		if err != nil {
			return nil, err
		}
		return newTarget("android", path, []string{"local:android"}, androidPlans(path),
			"Android artifact only. Use the provided/test application; no third-party accounts or data."), nil
	case ".ipa":
		path, err := cleanLocalPath(input)
		if err != nil {
			return nil, err
		}
		return newTarget("ios", path, []string{"local:ios"}, archivePlans(path),
			"iOS artifact only. Dynamic steps require an authorized device and separate human approval."), nil
	}

	if isSourceTarget(input, lower) {
		path, err := cleanLocalPath(input)
		if err != nil {
			return nil, err
		}
		return newTarget("source", path, []string{"local:source"}, sourcePlans(path),
			"Source tree target. Static analysis is read-only; any IaC or deployed change needs separate authorization."), nil
	}

	if host := hostFromValue(input); host != "" && strings.Contains(host, ".") && !strings.ContainsAny(host, " \t") {
		return newTarget("domain", host, []string{host}, domainPlans(host),
			"Domain target. Scope is exact; use *.domain explicitly if subdomains are authorized."), nil
	}

	return nil, fmt.Errorf("unrecognized target %q — use a URL, wildcard, IP/CIDR, .apk/.ipa path, or an explicit apk:/ipa:/adb:/ios-device:/ai:/model:/other: prefix", input)
}

func classifyURL(raw string, ai bool) (*Target, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid URL target")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("URL scheme must be http or https")
	}
	host := strings.ToLower(u.Hostname())
	value := strings.TrimSuffix(u.String(), "/")
	if ai || looksLikeAIEndpoint(u.EscapedPath()) {
		return &Target{
			Input: strings.TrimSpace(raw), Kind: "ai", Value: value,
			Scope: []string{host}, Playbook: aiPlans(value),
			Notes: "AI/model endpoint. Bearer token comes from the vault; do not send real customer prompts or payment data.",
		}, nil
	}
	if isSourceURL(u) {
		plans := sourceURLPlans(value)
		notes := "Source-code asset. Only the listed repository/organization and its public refs may be inspected; no pushing, forking, issue edits or third-party repositories."
		if len(plans) == 0 {
			notes = "Source-code organization asset. No Git ref proposal is generated for an organization URL; select an explicitly listed repository before any read-only Git command."
		}
		return &Target{
			Input: strings.TrimSpace(raw), Kind: "source", Value: value,
			Scope: []string{"source:" + value}, Playbook: plans,
			Notes: notes,
		}, nil
	}
	return &Target{
		Input: strings.TrimSpace(raw), Kind: "url", Value: value,
		Scope: []string{host}, Playbook: urlPlans(value),
		Notes: "Exact host scope; subdomains require an explicit wildcard target.",
	}, nil
}

var sourceHosts = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true, "codeberg.org": true,
}

func isSourceURL(u *url.URL) bool {
	if u == nil || !sourceHosts[strings.ToLower(u.Hostname())] {
		return false
	}
	path := strings.Trim(strings.ToLower(u.EscapedPath()), "/")
	return path != ""
}

func sourceURLPlans(raw string) []TargetPlan {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	parts := strings.Split(strings.Trim(strings.ToLower(u.EscapedPath()), "/"), "/")
	// A one-segment code-host URL is an organization/user page, not a Git
	// repository. Proposing git ls-remote against it produces a predictable
	// "repository not found" failure, so require an explicit repository URL.
	if len(parts) < 2 {
		return nil
	}
	return []TargetPlan{{
		Tool: "repo-ls-remote", Params: map[string]string{"url": raw},
		Rationale: "Read-only Git ref listing for the explicitly listed source-code repository",
	}}
}

func looksLikeAIEndpoint(path string) bool {
	lower := strings.ToLower(path)
	for _, marker := range []string{
		"/v1/chat/completions", "/v1/responses", "/v1/completions", "/v1/models",
		"/v1/messages", "/api/generate", "/api/chat", "/predictions/",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isSourceTarget(input, lower string) bool {
	if strings.HasPrefix(input, "/") || strings.HasPrefix(input, "./") || strings.HasPrefix(input, "~/") {
		return true
	}
	if sourceExts[filepath.Ext(lower)] {
		return true
	}
	if info, err := os.Stat(input); err == nil && info.IsDir() {
		return true
	}
	return false
}

func cleanLocalPath(v string) (string, error) {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot expand home directory: %w", err)
		}
		v = filepath.Join(home, strings.TrimPrefix(v, "~/"))
	}
	if strings.ContainsAny(v, "\r\n\x00") {
		return "", fmt.Errorf("local path contains control characters")
	}
	abs, err := filepath.Abs(filepath.Clean(v))
	if err != nil {
		return "", fmt.Errorf("invalid local path: %w", err)
	}
	return abs, nil
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func urlPlans(raw string) []TargetPlan {
	return []TargetPlan{
		{Tool: "http-get-identified", Params: map[string]string{"url": raw},
			Rationale: "Read-only identified GET to confirm the exact in-scope surface"},
		{Tool: "browser-dom", Params: map[string]string{"url": raw},
			Rationale: "Headless DOM render to verify whether the JavaScript application actually mounts"},
		{Tool: "http-options-identified-preflight", Params: map[string]string{
			"url": raw, "header1": "Origin: https://example.test",
			"header2": "Access-Control-Request-Method: GET",
			"header3": "Access-Control-Request-Headers: content-type",
		}, Rationale: "Read-only CORS preflight to check whether any sensitive credentialed access is possible"},
	}
}

func aiPlans(raw string) []TargetPlan {
	body := `{"model":"default","messages":[{"role":"user","content":"ping"}],"max_tokens":1}`
	return []TargetPlan{
		{Tool: "http-get-bearer", Params: map[string]string{"url": raw},
			Rationale: "Read-only bearer-authenticated GET to identify the model endpoint and advertised routes"},
		{Tool: "http-post-json-bearer", Params: map[string]string{"url": raw, "body": body},
			Rationale: "Minimal bearer-authenticated JSON probe with a harmless prompt and one output token"},
	}
}

func domainPlans(domain string) []TargetPlan {
	base := "https://" + domain + "/"
	return []TargetPlan{
		{Tool: "subfinder", Params: map[string]string{"domain": domain},
			Rationale: "Passive subdomain discovery inside the explicit wildcard scope"},
		{Tool: "dnsx", Params: map[string]string{"domain": domain},
			Rationale: "Passive DNS resolution of discovered in-scope hosts"},
		{Tool: "curl-crtsh", Params: map[string]string{"domain": domain},
			Rationale: "Certificate transparency lookup for historical in-scope hostnames"},
		{Tool: "httpx", Params: map[string]string{"url": base},
			Rationale: "Low-rate HTTP surface check on the authorized base host"},
	}
}

func networkPlans(host string) []TargetPlan {
	return []TargetPlan{
		{Tool: "nmap-lab", Params: map[string]string{"host": host},
			Rationale: "Low-rate TCP connect scan of the explicitly authorized IP or range"},
		{Tool: "httpx", Params: map[string]string{"url": "https://" + host + "/"},
			Rationale: "Read-only HTTP title/status check on an in-scope host"},
	}
}

func archivePlans(path string) []TargetPlan {
	return []TargetPlan{
		{Tool: "file-inspect", Params: map[string]string{"path": path},
			Rationale: "Identify the local mobile artifact before any deeper inspection"},
		{Tool: "archive-list", Params: map[string]string{"path": path},
			Rationale: "List archive entries without extracting or modifying the artifact"},
		{Tool: "binary-strings", Params: map[string]string{"path": path},
			Rationale: "Extract printable strings to locate configuration and endpoints"},
	}
}

func androidPlans(path string) []TargetPlan {
	plans := archivePlans(path)
	return append(plans, TargetPlan{
		Tool: "apk-decompile", Params: map[string]string{"path": path, "outdir": "/tmp/opencode/aegis-apk"},
		Rationale: "Decompile the authorized APK locally into an operator-controlled output directory",
	})
}

func devicePlans(device string) []TargetPlan {
	return []TargetPlan{
		{Tool: "adb-devices", Params: map[string]string{},
			Rationale: "Confirm the explicitly authorized device is connected before device-specific steps"},
		{Tool: "adb-properties", Params: map[string]string{"device": device},
			Rationale: "Read-only inspection of build and patch properties on the authorized device"},
		{Tool: "adb-packages", Params: map[string]string{"device": device},
			Rationale: "Read-only package inventory on the authorized device"},
	}
}

func sourcePlans(path string) []TargetPlan {
	return []TargetPlan{
		{Tool: "git-status-path", Params: map[string]string{"path": path},
			Rationale: "Read-only repository status check on the authorized source tree"},
		{Tool: "trufflehog", Params: map[string]string{"path": path},
			Rationale: "Verified secret detection in the authorized source tree"},
		{Tool: "semgrep", Params: map[string]string{"path": path},
			Rationale: "White-box static analysis of the authorized source tree"},
	}
}

func findTarget(st *State, id string) *Target {
	for _, t := range st.Targets {
		if t != nil && t.ID == id {
			return t
		}
	}
	return nil
}

type targetIngestRequest struct {
	Input     string   `json:"input"`
	Scope     []string `json:"scope"`
	Queue     bool     `json:"queue"`
	Rationale string   `json:"rationale"`
}

func (s *Server) listTargets(w http.ResponseWriter, _ *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	writeJSON(w, 200, s.store.data.Targets)
}

func (s *Server) classifyTargetEndpoint(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Input string `json:"input"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	info, err := classifyTarget(in.Input)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, info)
}

// ingestOne records a target and its task. It never executes a tool; plans are
// queued only on an explicit operator request.
func (s *Server) ingestOne(in targetIngestRequest) (*Target, *Task, error) {
	info, err := classifyTarget(in.Input)
	if err != nil {
		return nil, nil, err
	}

	var eng Engagement
	s.store.View(func(st *State) { eng = st.Engagement })

	if len(in.Scope) > 0 {
		info.Scope = uniqueStrings(in.Scope)
		if len(info.Scope) == 0 {
			return nil, nil, fmt.Errorf("explicit scope contained no usable rules")
		}
	}
	if !isLocalTargetKind(info.Kind) {
		host := hostFromValue(info.Value)
		if host != "" {
			if hostExcluded(host, eng.Exclusions) {
				return nil, nil, fmt.Errorf("excluded by program rules: %s", host)
			}
			if len(in.Scope) == 0 && len(eng.Scope) > 0 && !hostInScope(host, eng.Scope, eng.Exclusions) {
				return nil, nil, fmt.Errorf("target host %s is not in engagement scope; update Engagement or pass an explicit scope rule", host)
			}
		}
	}

	var outTarget *Target
	var outTask *Task
	err = s.store.Update(func(st *State) error {
		info.ID = newID("tgt")
		info.CreatedAt = now()
		targetCopy := *info

		notes := info.Notes
		if len(info.Playbook) == 0 {
			notes += "\nNo automatic plan is suggested. Add explicit scope and custom tools before proposing anything."
		} else {
			notes += "\nSuggested steps are recorded for review; they are not executed until queued and individually approved."
		}
		task := &Task{
			ID: newID("task"), Title: fmt.Sprintf("%s target — %s", info.Kind, truncate(info.Value, 80)),
			Target: info.Value, Kind: info.Kind, Scope: append([]string{}, info.Scope...),
			Status: "planned", Phase: "discover", CreatedAt: now(), UpdatedAt: now(),
			Sessions:  []Session{{ID: newID("sess"), StartedAt: now(), Active: true, Summary: "Target ingested"}},
			ToolCalls: []ToolCall{}, Approvals: []*Approval{}, Findings: []string{},
			Notes: []Note{{ID: newID("note"), Author: "aegis-7", Kind: "research", Body: notes, At: now()}},
		}
		targetCopy.TaskID = task.ID
		info.TaskID = task.ID
		st.Targets = append(st.Targets, &targetCopy)
		st.Tasks = append(st.Tasks, task)
		outTarget = &targetCopy
		outTask = task
		logLocked(st, "INFO", "targets", fmt.Sprintf("ingested %s target %s (task %s)", info.Kind, info.Value, task.ID))
		return nil
	})
	return outTarget, outTask, err
}

func (s *Server) ingestTarget(w http.ResponseWriter, r *http.Request) {
	var in targetIngestRequest
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	tgt, task, err := s.ingestOne(in)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	if in.Queue {
		calls, errs := s.queuePlaybook(tgt.ID)
		writeJSON(w, 201, map[string]any{"target": tgt, "task": task, "queued": calls, "errors": errorStrings(errs)})
		return
	}
	writeJSON(w, 201, map[string]any{"target": tgt, "task": task})
}

func (s *Server) ingestTargetsBatch(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Inputs []string `json:"inputs"`
		targetIngestRequest
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	results := []map[string]any{}
	for _, raw := range in.Inputs {
		req := targetIngestRequest{Input: raw, Scope: in.Scope, Queue: in.Queue, Rationale: in.Rationale}
		tgt, task, err := s.ingestOne(req)
		result := map[string]any{"input": raw}
		if err != nil {
			result["error"] = err.Error()
		} else {
			result["target"] = tgt
			result["taskId"] = task.ID
			if in.Queue {
				calls, errs := s.queuePlaybook(tgt.ID)
				result["queued"] = len(calls)
				result["errors"] = errorStrings(errs)
			}
		}
		results = append(results, result)
	}
	writeJSON(w, 200, map[string]any{"results": results})
}

func (s *Server) queuePlaybook(targetID string) ([]ToolCall, []error) {
	var tgt *Target
	s.store.View(func(st *State) { tgt = findTarget(st, targetID) })
	if tgt == nil {
		return nil, []error{fmt.Errorf("target not found")}
	}
	queued := []ToolCall{}
	errs := []error{}
	for _, plan := range tgt.Playbook {
		rationale := fmt.Sprintf("Targeted %s step for %s: %s", plan.Tool, tgt.Value, plan.Rationale)
		call, _, err := s.queueProposal(tgt.TaskID, plan.Tool, plan.Params, rationale)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", plan.Tool, err))
			continue
		}
		queued = append(queued, call)
	}
	return queued, errs
}

func (s *Server) queueTargetPlan(w http.ResponseWriter, r *http.Request) {
	queued, errs := s.queuePlaybook(r.PathValue("id"))
	if len(errs) > 0 && len(queued) == 0 {
		apiError(w, 400, strings.Join(errorStrings(errs), "; "))
		return
	}
	writeJSON(w, 200, map[string]any{"queued": queued, "errors": errorStrings(errs)})
}

func errorStrings(errs []error) []string {
	out := []string{}
	for _, err := range errs {
		if err != nil {
			out = append(out, err.Error())
		}
	}
	return out
}
