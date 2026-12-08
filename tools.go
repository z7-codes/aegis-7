package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

//go:embed tools.json
var defaultToolsJSON []byte

func defaultTools() []*ToolDef {
	var tools []*ToolDef
	if err := json.Unmarshal(defaultToolsJSON, &tools); err != nil {
		return []*ToolDef{}
	}
	for _, pack := range defaultToolPacks() {
		tools = append(tools, pack.Tools...)
	}
	return tools
}

func detectTools(tools []*ToolDef) (found int) {
	for _, t := range tools {
		p, err := exec.LookPath(t.Binary)
		t.Detected = err == nil
		t.Path = ""
		if err == nil {
			t.Path = p
			found++
		}
	}
	return found
}

var placeholderRe = regexp.MustCompile(`\{([a-z_][a-z0-9_]*)\}`)
var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
var sourceRepoPathRe = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_./-]{0,255}$`)

// validateHeader keeps custom curl headers safe: no CRLF injection, no curl
// file-expansion, and no host/proxy override that could redirect the request.
func validateHeader(v string) error {
	return validateHeaderWithOptions(v, false)
}

// validateHeaderWithOptions allows a Host header only when the owning check
// explicitly opts in with allowHostHeader: true. Proxy-Authorization stays
// blocked unconditionally.
func validateHeaderWithOptions(v string, allowHost bool) error {
	if strings.ContainsAny(v, "\r\n\x00") {
		return errors.New("header contains control characters")
	}
	name, value, ok := strings.Cut(v, ":")
	if !ok {
		return errors.New("header must contain ':'")
	}
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if !headerNameRe.MatchString(name) {
		return fmt.Errorf("invalid header name %q", name)
	}
	if strings.EqualFold(name, "Host") {
		if !allowHost {
			return fmt.Errorf("header %s is not allowed", name)
		}
	} else if strings.EqualFold(name, "Proxy-Authorization") {
		return fmt.Errorf("header %s is not allowed", name)
	}
	if strings.HasPrefix(value, "@") {
		return errors.New("curl file expansion in header value is not allowed")
	}
	return nil
}

func buildArgs(t *ToolDef, params map[string]string, task *Task, eng Engagement) ([]string, error) {
	bin := t.Binary
	if t.Path != "" {
		bin = t.Path
	}
	args := []string{bin}
	for _, item := range t.ArgsTemplate {
		matches := placeholderRe.FindAllStringSubmatch(item, -1)
		rendered := item
		for _, m := range matches {
			key := m[1]
			var v string
			switch key {
			case "username":
				v = strings.TrimSpace(eng.Username)
			case "program":
				v = eng.Program
			case "header", "header1", "header2", "header3":
				v = params[key]
				allowHost := strings.EqualFold(strings.TrimSpace(params["allowHostHeader"]), "true")
				if err := validateHeaderWithOptions(v, allowHost); err != nil {
					return nil, fmt.Errorf("unsafe header for tool %s: %v", t.Name, err)
				}
			case "body", "data", "data1", "data2", "data3":
				v = params[key]
				if strings.ContainsAny(v, "\r\n\x00") || strings.HasPrefix(strings.TrimSpace(v), "@") {
					return nil, fmt.Errorf("unsafe %s parameter for tool %s: control characters or curl @file expansion", key, t.Name)
				}
			case "format":
				v = params[key]
				switch v {
				case "user-input", "full-prompt", "burp", "document":
				default:
					return nil, fmt.Errorf("unsafe format %q for tool %s: use user-input, full-prompt, burp or document", v, t.Name)
				}
			case "rawurl":
				src := strings.TrimSpace(params["url"])
				u, err := url.Parse(src)
				if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
					return nil, fmt.Errorf("unsafe source URL for tool %s", t.Name)
				}
				if !sourceHosts[strings.ToLower(u.Hostname())] {
					return nil, fmt.Errorf("source host %s is not an allowed code host", u.Hostname())
				}
				if task != nil && isLocalTargetKind(task.Kind) {
					if err := checkSourceURL(src, task.Scope); err != nil {
						return nil, err
					}
				}
				parts := strings.Split(strings.Trim(u.Path, "/"), "/")
				if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
					return nil, fmt.Errorf("tool %s requires an explicit owner/repository source URL", t.Name)
				}
				repoPath := strings.TrimSpace(params["repoPath"])
				if !sourceRepoPathRe.MatchString(repoPath) || strings.Contains(repoPath, "..") {
					return nil, fmt.Errorf("unsafe repoPath for tool %s: use a repo-relative file path without traversal", t.Name)
				}
				v = "https://raw.githubusercontent.com/" + parts[0] + "/" + parts[1] + "/HEAD/" + repoPath
			default:
				v = params[key]
			}
			if strings.TrimSpace(v) == "" {
				if key == "username" {
					return nil, fmt.Errorf("engagement username required for %s — set it in Engagement settings", t.Name)
				}
				return nil, fmt.Errorf("missing parameter {%s} for tool %s", key, t.Name)
			}
			rendered = strings.ReplaceAll(rendered, m[0], v)
		}
		args = append(args, rendered)
	}
	return args, nil
}

// forbiddenArgSubstrings are matched anywhere in the joined argv (case-insensitive).
var forbiddenArgSubstrings = []string{
	"169.254.169.254", "metadata.google.internal", "metadata.azure.com",
	"100.100.100.200", "/etc/shadow", "/etc/passwd", "id_rsa", ".aws/credentials",
	".ssh/", "rm -rf", ":(){", "--script dos", "--max-rate 100000", "-t5",
	"--risk=3", "--risk 3", "--batch", "-y", "--csrf-token", "--ignore-proxy",
}

// forbiddenArgFlags are matched only as exact, case-sensitive argv tokens (or
// before an inline "=value"). This keeps curl's -X/--request method flag from
// being mistaken for the -x/--proxy short flag.
var forbiddenArgFlags = map[string]bool{
	"-x": true, "--proxy": true, "--preproxy": true,
	"--resolve": true, "--connect-to": true,
}

func hostFromValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		if err == nil {
			return strings.ToLower(u.Hostname())
		}
	}
	// A bracketed IPv6 literal may carry a port after the closing bracket.
	// Strip the brackets before the generic colon splitter so the colons in
	// the address are not mistaken for a port separator.
	if strings.HasPrefix(v, "[") {
		if i := strings.Index(v, "]"); i > 0 {
			return strings.ToLower(v[1:i])
		}
	}
	if i := strings.IndexAny(v, "/:?"); i > 0 {
		v = v[:i]
	}
	return strings.ToLower(strings.Trim(v, "[]"))
}

// hostMatchesRule understands exact hosts, *.suffix, simple wildcards, URLs
// and CIDR ranges. It is used for both allow and deny (exclusion) rules.
func hostMatchesRule(host, rule string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	rule = strings.ToLower(strings.TrimSpace(rule))
	if rule == "" || rule == "*" {
		return true
	}
	// Source-code scope rules are validated by checkSourceURL, never by the
	// HTTP host allow-list.
	if strings.HasPrefix(rule, "source:") {
		return false
	}
	if _, network, err := net.ParseCIDR(rule); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return network.Contains(ip)
		}
		return false
	}
	// Keep the original rule for path.Match: "*.uat*.example.com" must be able
	// to match "docs.api.uat.example.com", not just "uat.example.com".
	if strings.HasPrefix(rule, "*.") {
		base := strings.TrimPrefix(rule, "*.")
		if host != base && strings.HasSuffix(host, "."+base) {
			return true
		}
	}
	normalized := hostFromValue(rule)
	if normalized == "" || normalized == "*" {
		return true
	}
	// Exact host rules must stay exact. A program that lists one production
	// hostname must not silently authorize its subdomains; wildcard rules
	// (for example *.example.test) are the explicit way to include those.
	if host == normalized {
		return true
	}
	for _, pattern := range []string{rule, normalized} {
		if strings.Contains(pattern, "*") {
			if ok, _ := path.Match(pattern, host); ok {
				return true
			}
		}
	}
	return false
}

func hostExcluded(host string, exclusions []string) bool {
	for _, rule := range exclusions {
		if hostMatchesRule(host, rule) {
			return true
		}
	}
	return false
}

func hostInScope(host string, scope, exclusions []string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return true
	}
	// Deny rules always win, even when a broad wildcard would allow the host.
	if hostExcluded(host, exclusions) {
		return false
	}
	for _, rule := range scope {
		if hostMatchesRule(host, rule) {
			return true
		}
	}
	return false
}

func checkForbiddenArgs(argv []string) error {
	joined := strings.ToLower(strings.Join(argv, " "))
	for _, pattern := range forbiddenArgSubstrings {
		if strings.Contains(joined, pattern) {
			return fmt.Errorf("blocked by safety policy: %q", pattern)
		}
	}
	for _, arg := range argv {
		token := arg
		if i := strings.IndexByte(token, '='); i >= 0 {
			token = token[:i]
		}
		if forbiddenArgFlags[token] || (len(token) > 2 && strings.HasPrefix(token, "-x")) {
			return fmt.Errorf("blocked by safety policy: %q", token)
		}
	}
	return nil
}

// leadingURLScheme returns the lowercase scheme if s begins with a URL scheme
// followed by "://" (e.g. "https://host"), or "" otherwise. Strings such as
// "Origin: https://x" are ignored because the scheme is not leading.
func leadingURLScheme(s string) string {
	i := strings.Index(s, "://")
	if i <= 0 {
		return ""
	}
	scheme := s[:i]
	for j, r := range scheme {
		letter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		ok := letter || (r >= '0' && r <= '9') || r == '+' || r == '-' || r == '.'
		if !ok || (j == 0 && !letter) {
			return ""
		}
	}
	return strings.ToLower(scheme)
}

// checkSafety enforces scope lock, program exclusions and the forbidden class list.
func checkSafety(argv []string, params map[string]string, scope, exclusions []string) error {
	return checkSafetyWithServices(argv, params, scope, exclusions, nil)
}

func checkSafetyWithServices(argv []string, params map[string]string, scope, exclusions []string, serviceHosts map[string]bool) error {
	if err := checkForbiddenArgs(argv); err != nil {
		return err
	}
	for _, key := range []string{"domain", "host", "url", "target"} {
		if raw, ok := params[key]; ok {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			if err := requireTargetInScope(raw, scope, exclusions); err != nil {
				return err
			}
		}
	}
	for i, arg := range argv {
		candidate := strings.TrimSpace(arg)
		if strings.HasPrefix(candidate, "-") {
			if _, value, ok := strings.Cut(candidate, "="); ok && value != "" {
				candidate = strings.TrimSpace(value)
			}
		}
		if scheme := leadingURLScheme(candidate); scheme != "" {
			if scheme != "http" && scheme != "https" {
				return fmt.Errorf("unsafe rendered URL scheme %q in argv[%d]", scheme, i)
			}
			h, port, _, err := scopedTargetDetails(candidate)
			if err != nil {
				return fmt.Errorf("unsafe rendered URL in argv[%d]: %w", i, err)
			}
			if err := requireTargetInScope(candidate, scope, exclusions); err != nil {
				if !serviceHosts[h] || port != 443 || hostExcluded(h, exclusions) {
					return fmt.Errorf("rendered argv[%d]: %w", i, err)
				}
			}
			continue
		}
		if strings.HasPrefix(strings.ToLower(candidate), "host:") {
			hostValue := strings.TrimSpace(candidate[len("host:"):])
			_, _, _, err := scopedTargetDetails(hostValue)
			if err != nil {
				return fmt.Errorf("unsafe rendered Host header: %w", err)
			}
			if err := requireTargetInScope(hostValue, scope, exclusions); err != nil {
				return fmt.Errorf("rendered Host header: %w", err)
			}
		}
	}
	if raw, ok := params["path"]; ok {
		p := strings.ToLower(raw)
		for _, bad := range []string{"/etc/shadow", "/etc/passwd", ".aws/", ".ssh/", "id_rsa", "credentials"} {
			if strings.Contains(p, bad) {
				return fmt.Errorf("blocked by safety policy: %q", bad)
			}
		}
	}
	// Local-only tools (for example spikee-generate) may be attached to a web
	// task, so their seed path still needs the shared filesystem check.
	if raw, ok := params["seedfolder"]; ok && strings.TrimSpace(raw) != "" {
		if err := validateSafeLocalPath("seedfolder", raw); err != nil {
			return err
		}
	}
	if len(scope) == 0 {
		return errors.New("no scope defined on task; refusing tool proposal")
	}
	return nil
}

func scopedTargetDetails(raw string) (host string, port int, hasPort bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, false, nil
	}
	if strings.Contains(raw, "://") {
		u, parseErr := url.Parse(raw)
		if parseErr != nil {
			return "", 0, false, fmt.Errorf("invalid URL")
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return "", 0, false, fmt.Errorf("URL scheme %q is not allowed", u.Scheme)
		}
		if u.User != nil {
			return "", 0, false, fmt.Errorf("URL user information is not allowed")
		}
		if u.Opaque != "" || u.Hostname() == "" {
			return "", 0, false, fmt.Errorf("expected an absolute HTTP(S) URL")
		}
		port, err := requestPort(u)
		if err != nil {
			return "", 0, false, err
		}
		return strings.ToLower(u.Hostname()), port, true, nil
	}
	if ip := net.ParseIP(strings.Trim(raw, "[]")); ip != nil {
		return strings.ToLower(ip.String()), 0, false, nil
	}
	if host, rawPort, splitErr := net.SplitHostPort(raw); splitErr == nil {
		port, err := parsePortValue(rawPort)
		if err != nil {
			return "", 0, false, err
		}
		if strings.TrimSpace(host) == "" {
			return "", 0, false, fmt.Errorf("host is empty")
		}
		return strings.ToLower(strings.Trim(host, "[]")), port, true, nil
	}
	if strings.Count(raw, ":") == 1 {
		return "", 0, false, fmt.Errorf("invalid host:port %q", raw)
	}
	u, parseErr := url.Parse(raw)
	if parseErr != nil {
		return "", 0, false, fmt.Errorf("invalid target")
	}
	if u.Scheme != "" {
		return "", 0, false, fmt.Errorf("URL must be absolute HTTP(S)")
	}
	return hostFromValue(raw), 0, false, nil
}

func requireTargetInScope(raw string, scope, exclusions []string) error {
	host, port, hasPort, err := scopedTargetDetails(raw)
	if err != nil {
		return fmt.Errorf("unsafe target: %w", err)
	}
	if host == "" {
		return nil
	}
	for _, rule := range exclusions {
		if hostMatchesRule(host, rule) {
			return fmt.Errorf("excluded by program rules: %s (matches %q)", host, rule)
		}
	}
	for _, rule := range scope {
		if !hostMatchesRule(host, rule) {
			continue
		}
		rulePort, hasRulePort, err := scopeRulePort(rule)
		if err != nil {
			continue
		}
		if hasRulePort && (!hasPort || rulePort != port) {
			continue
		}
		return nil
	}
	return fmt.Errorf("out of scope: %s (allowed: %s)", host, strings.Join(scope, ", "))
}

func scopeRulePort(rule string) (int, bool, error) {
	if strings.Contains(rule, "://") {
		u, err := url.Parse(rule)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return 0, false, fmt.Errorf("invalid URL scope rule")
		}
		port, err := requestPort(u)
		return port, true, err
	}
	parsed, err := parseHostRule(rule)
	if err == nil {
		return parsed.port, parsed.port != 0, nil
	}
	if strings.Contains(rule, ":") {
		return 0, false, err
	}
	return 0, false, nil
}

// localTargetKinds describe tasks whose target is a file, device, source tree
// or model identifier rather than an HTTP host. They still require an explicit
// task scope, but host/CIDR allow-lists do not apply to them.
var localTargetKinds = map[string]bool{
	"android": true, "ios": true, "device": true,
	"source": true, "model": true, "other": true,
}

func isLocalTargetKind(kind string) bool { return localTargetKinds[strings.ToLower(kind)] }

var deviceParamRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var identifierParamRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,200}$`)
var modelParamRe = regexp.MustCompile(`^[A-Za-z0-9_.:/\- ]{1,256}$`)

var forbiddenLocalPaths = []string{
	"/etc/", "/proc/", "/sys/", "/dev/", "/root/", "/boot/",
	".aws/", ".ssh/", ".kube/", "id_rsa", "credentials",
}

// validateSafeLocalPath is shared by network and local tasks so a local-only
// tool cannot escape its filesystem boundary just because it is attached to a
// web-scoped task.
func validateSafeLocalPath(key, raw string) error {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return fmt.Errorf("unsafe %s parameter: control characters", key)
	}
	p, err := filepath.Abs(filepath.Clean(raw))
	if err != nil {
		return fmt.Errorf("invalid %s parameter: %w", key, err)
	}
	lower := strings.ToLower(p)
	if lower == "/" {
		return fmt.Errorf("unsafe %s parameter: filesystem root", key)
	}
	for _, bad := range forbiddenLocalPaths {
		if strings.Contains(lower, bad) {
			return fmt.Errorf("blocked by safety policy: %q", bad)
		}
	}
	return nil
}

// checkLocalSafety applies the same forbidden-argument policy to non-network
// targets and validates local paths, device identifiers and model names.
func checkLocalSafety(argv []string, params map[string]string, scope []string) error {
	if err := checkForbiddenArgs(argv); err != nil {
		return err
	}
	if len(scope) == 0 {
		return errors.New("no scope defined on task; refusing tool proposal")
	}
	if raw, ok := params["url"]; ok && strings.TrimSpace(raw) != "" {
		if err := checkSourceURL(raw, scope); err != nil {
			return err
		}
	}
	if raw, ok := params["repoPath"]; ok && strings.TrimSpace(raw) != "" {
		if !sourceRepoPathRe.MatchString(raw) || strings.Contains(raw, "..") {
			return fmt.Errorf("unsafe repoPath: use a repo-relative file path without traversal")
		}
	}
	for _, key := range []string{"path", "outdir", "seedfolder"} {
		raw, ok := params[key]
		if !ok || strings.TrimSpace(raw) == "" {
			continue
		}
		if err := validateSafeLocalPath(key, raw); err != nil {
			return err
		}
	}
	if raw, ok := params["device"]; ok && strings.TrimSpace(raw) != "" {
		if !deviceParamRe.MatchString(raw) {
			return errors.New("unsafe device parameter: use letters, digits, '.', '_', ':' or '-'")
		}
	}
	for _, key := range []string{"package", "bundle"} {
		if raw, ok := params[key]; ok && strings.TrimSpace(raw) != "" && !identifierParamRe.MatchString(raw) {
			return fmt.Errorf("unsafe %s parameter: use reverse-DNS identifier characters", key)
		}
	}
	if raw, ok := params["model"]; ok && strings.TrimSpace(raw) != "" && !modelParamRe.MatchString(raw) {
		return errors.New("unsafe model parameter")
	}
	return nil
}

// checkSourceURL allows read-only Git operations only against an exact source
// asset recorded in scope. A source:github.com/org rule covers that org's
// public repositories, but never another host, org or arbitrary URL.
func checkSourceURL(raw string, scope []string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("unsafe source URL: expected a clean HTTPS URL without credentials, query or fragment")
	}
	host := strings.ToLower(u.Hostname())
	if !sourceHosts[host] {
		return fmt.Errorf("source host %s is not an allowed code host", host)
	}
	normalized := strings.ToLower(strings.TrimSuffix(u.String(), "/"))
	for _, rule := range scope {
		if !strings.HasPrefix(rule, "source:") {
			continue
		}
		allowed := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(rule, "source:"), "/"))
		if normalized == allowed || strings.HasPrefix(normalized, allowed+"/") {
			return nil
		}
	}
	return fmt.Errorf("source URL out of scope: %s (allowed: %s)", normalized, strings.Join(scope, ", "))
}

func safetyForTask(kind string, argv []string, params map[string]string, scope, exclusions []string) error {
	if isLocalTargetKind(kind) {
		return checkLocalSafety(argv, params, scope)
	}
	return checkSafety(argv, params, scope, exclusions)
}

func safetyForTool(toolName, kind string, argv []string, params map[string]string, scope, exclusions []string) error {
	if isLocalTargetKind(kind) {
		return checkLocalSafety(argv, params, scope)
	}
	services := map[string]bool{}
	if toolName == "curl-crtsh" {
		services["crt.sh"] = true
	}
	return checkSafetyWithServices(argv, params, scope, exclusions, services)
}

type cappedWriter struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedWriter) String() string { return c.buf.String() }

func (c *cappedWriter) Write(p []byte) (int, error) {
	if c.buf.Len() >= c.max {
		c.truncated = true
		return len(p), nil
	}
	room := c.max - c.buf.Len()
	if len(p) > room {
		_, _ = c.buf.Write(p[:room])
		c.truncated = true
		return len(p), nil
	}
	return c.buf.Write(p)
}

func runCommand(t *ToolDef, argv []string) (stdout, stderr string, code int, truncated bool, elapsed time.Duration, err error) {
	timeout := t.TimeoutSec
	if timeout <= 0 {
		timeout = 60
	}
	if timeout > 600 {
		timeout = 600
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	out := &cappedWriter{max: 512 * 1024}
	errb := &cappedWriter{max: 128 * 1024}
	cmd.Stdout = out
	cmd.Stderr = errb

	start := time.Now()
	err = cmd.Run()
	elapsed = time.Since(start)
	stdout, stderr = out.String(), errb.String()
	truncated = out.truncated || errb.truncated
	code = 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return stdout, stderr, code, truncated, elapsed, err
}

var (
	hostLineRe = regexp.MustCompile(`(?i)^(?:\*\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)$`)
	ipLineRe   = regexp.MustCompile(`^([0-9]{1,3}(?:\.[0-9]{1,3}){3})$`)
	urlLineRe  = regexp.MustCompile(`https?://[^\s"'<>]+`)
	nmapHostRe = regexp.MustCompile(`Nmap scan report for (?:\S+ )?\[?([\w.:-]+)\]?`)
	nmapPortRe = regexp.MustCompile(`(\d+)/(tcp|udp)\s+open`)
)

func addAssetLocked(st *State, a *Asset) bool {
	a.Value = strings.TrimSuffix(strings.TrimSpace(a.Value), ".")
	if a.Value == "" {
		return false
	}
	for _, existing := range st.Assets {
		if existing.Type != a.Type || existing.Value != a.Value {
			continue
		}
		changed := false
		for _, link := range a.Links {
			found := false
			for _, old := range existing.Links {
				if old == link {
					found = true
					break
				}
			}
			if !found {
				existing.Links = append(existing.Links, link)
				changed = true
			}
		}
		return changed
	}
	if a.ID == "" {
		a.ID = newID("asset")
	}
	if a.FirstSeen == "" {
		a.FirstSeen = now()
	}
	if a.Links == nil {
		a.Links = []string{}
	}
	if a.Tags == nil {
		a.Tags = []string{}
	}
	st.Assets = append(st.Assets, a)
	return true
}

// csprecon is deliberately absent: a CSP allow-list describes domains a site
// trusts, not assets the operator is authorized to test. Its output is kept as
// a research note and is never promoted into the asset graph or scope.
var assetDiscoveryNames = []string{
	"subfinder", "dnsx", "dig", "curl-crtsh", "nmap", "httpx", "ffuf", "feroxbuster",
	"nuclei", "http-get-identified", "http-get-identified-custom", "http-get-identified-custom2",
	"http-get-session", "http-get-session-header", "http-get-bearer",
	"http-post-form-session", "http-post-json-session", "browser-dom",
}

func isAssetDiscoveryTool(tool string) bool {
	low := strings.ToLower(tool)
	for _, name := range assetDiscoveryNames {
		if strings.Contains(low, name) {
			return true
		}
	}
	return false
}

// ingestOutput turns CLI output into linked graph assets plus research notes.
func ingestOutput(st *State, task *Task, tool, output string, params map[string]string, exclusions, scope []string) int {
	if !isAssetDiscoveryTool(tool) {
		summary := strings.TrimSpace(output)
		if summary == "" {
			summary = "(no output)"
		}
		task.Notes = append(task.Notes, Note{
			ID: newID("note"), Author: "tool:" + tool, Kind: "observation",
			Body: redactSecrets(fmt.Sprintf("Output from %s:\n%s", tool, truncate(summary, 6000))), At: now(),
		})
		return 0
	}

	added := 0
	skipped := 0
	lastHost := ""
	src := "tool:" + tool
	low := strings.ToLower(tool)
	httpTool := strings.HasPrefix(low, "http-get-identified") || low == "curl" || low == "httpx"

	// URL-looking values in HTTP response headers (for example a reflected
	// Origin) are data, not discovered assets. Only scan bodies for web tools.
	urlText := output
	if httpTool {
		if i := strings.Index(output, "\r\n\r\n"); i >= 0 {
			urlText = output[i+4:]
		} else if i := strings.Index(output, "\n\n"); i >= 0 {
			urlText = output[i+2:]
		} else {
			urlText = ""
		}
	}

	// Every discovered item is linked back to the queried root so the graph
	// shows "domain -> resolved IP / CNAME / CT name" instead of isolated dots.
	root := ""
	for _, key := range []string{"domain", "host", "url", "target"} {
		if v := strings.TrimSpace(params[key]); v != "" {
			root = hostFromValue(v)
			break
		}
	}
	if root == "" {
		root = hostFromValue(task.Target)
	}
	linkRoot := func(value string) []string {
		if root == "" || strings.EqualFold(root, value) {
			return nil
		}
		return []string{root}
	}
	// Never promote an excluded host into the graph, even if the CLI printed it.
	add := func(a *Asset) bool {
		v := strings.TrimSuffix(strings.TrimSpace(a.Value), ".")
		if v != "" && hostExcluded(hostFromValue(v), exclusions) {
			skipped++
			return false
		}
		return addAssetLocked(st, a)
	}
	// Site/endpoint assets must stay inside the authorized scope. otherwise a
	// third-party URL in a response body would silently enter the graph.
	addSite := func(a *Asset) bool {
		h := hostFromValue(a.Value)
		if h != "" && !hostInScope(h, scope, exclusions) {
			skipped++
			return false
		}
		return add(a)
	}
	if root != "" {
		kind := "domain"
		if ipLineRe.MatchString(root) {
			kind = "ip"
		}
		add(&Asset{Type: kind, Value: root, Source: src, TaskID: task.ID})
	}

	ctNonJSON := false
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSuffix(strings.TrimSpace(raw), ".")
		if line == "" {
			continue
		}
		if m := nmapHostRe.FindStringSubmatch(line); len(m) == 2 {
			lastHost = strings.TrimSuffix(m[1], ".")
			kind := "domain"
			if ipLineRe.MatchString(lastHost) {
				kind = "ip"
			}
			if add(&Asset{Type: kind, Value: lastHost, Source: src, TaskID: task.ID, Links: linkRoot(lastHost)}) {
				added++
			}
		}
		if m := nmapPortRe.FindStringSubmatch(line); len(m) == 3 && lastHost != "" {
			if add(&Asset{
				Type: "port", Value: fmt.Sprintf("%s:%s/%s", lastHost, m[1], m[2]),
				Label: fmt.Sprintf("%s:%s", lastHost, m[1]), Source: src, TaskID: task.ID,
				Links: []string{lastHost},
			}) {
				added++
			}
		}
		if low == "subfinder" || low == "dnsx" || strings.HasPrefix(low, "dig") || strings.HasPrefix(low, "curl-crtsh") {
			// An IPv4 answer is an IP asset, never a domain asset.
			if ipLineRe.MatchString(line) {
				if add(&Asset{Type: "ip", Value: line, Source: src, TaskID: task.ID, Links: linkRoot(line)}) {
					added++
				}
				continue
			}
			if m := hostLineRe.FindStringSubmatch(line); len(m) == 2 {
				name := strings.TrimSuffix(m[1], ".")
				if add(&Asset{Type: "domain", Value: name, Source: src, TaskID: task.ID, Links: linkRoot(name)}) {
					added++
				}
			}
		}
		if !httpTool && (strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://")) {
			if addSite(&Asset{Type: "site", Value: line, Source: src, TaskID: task.ID, Links: linkRoot(hostFromValue(line))}) {
				added++
			}
		}
	}

	// crt.sh returns a JSON array of certificate records. A 502/HTML body is
	// recorded as a limitation instead of being mistaken for empty results.
	if strings.HasPrefix(low, "curl-crtsh") {
		trimmed := strings.TrimSpace(output)
		if strings.HasPrefix(trimmed, "[") {
			var records []struct {
				CommonName string `json:"common_name"`
				NameValue  string `json:"name_value"`
			}
			if err := json.Unmarshal([]byte(output), &records); err == nil {
				for _, rec := range records {
					names := append([]string{rec.CommonName}, strings.Split(rec.NameValue, "\n")...)
					for _, name := range names {
						name = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(name), "."), "*.")
						if hostLineRe.MatchString(name) {
							if add(&Asset{Type: "domain", Value: name, Source: src, TaskID: task.ID, Links: linkRoot(name)}) {
								added++
							}
						}
					}
				}
			}
		} else {
			ctNonJSON = true
		}
	}

	// Generic URL extraction for any tool that prints URLs.
	if added == 0 {
		for _, u := range urlLineRe.FindAllString(urlText, 100) {
			u = strings.TrimRight(u, "),]")
			if addSite(&Asset{Type: "site", Value: u, Source: src, TaskID: task.ID, Links: linkRoot(hostFromValue(u))}) {
				added++
			}
		}
	}

	if ctNonJSON {
		task.Notes = append(task.Notes, Note{
			ID: newID("note"), Author: "tool:" + tool, Kind: "limitation",
			Body: "crt.sh returned a non-JSON response; no certificate transparency assets were ingested from this run.", At: now(),
		})
	}
	if skipped > 0 {
		task.Notes = append(task.Notes, Note{
			ID: newID("note"), Author: "tool:" + tool, Kind: "limitation",
			Body: fmt.Sprintf("%d discovered asset(s) were skipped because they match program exclusions.", skipped), At: now(),
		})
	}
	summary := strings.TrimSpace(output)
	if summary == "" {
		summary = "(no output)"
	}
	task.Notes = append(task.Notes, Note{
		ID: newID("note"), Author: "tool:" + tool, Kind: "observation",
		Body: fmt.Sprintf("Output from %s:\n%s", tool, truncate(summary, 6000)), At: now(),
	})
	return added
}
