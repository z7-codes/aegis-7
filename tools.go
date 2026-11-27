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

var placeholderRe = regexp.MustCompile(`\{([a-z_]+)\}`)

func buildArgs(t *ToolDef, params map[string]string, _ *Task, eng Engagement) ([]string, error) {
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

var forbiddenArgPatterns = []string{
	"169.254.169.254", "metadata.google.internal", "metadata.azure.com",
	"100.100.100.200", "/etc/shadow", "/etc/passwd", "id_rsa", ".aws/credentials",
	".ssh/", "rm -rf", ":(){", "--script dos", "--max-rate 100000", "-t5", "--risk=3",
	"--risk 3", "--batch", "-y", "--csrf-token", "--ignore-proxy",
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
	rule = strings.TrimPrefix(rule, "*.")
	if rule == "" || rule == "*" {
		return true
	}
	if _, network, err := net.ParseCIDR(rule); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return network.Contains(ip)
		}
		return false
	}
	rule = hostFromValue(rule)
	if rule == "" || rule == "*" {
		return true
	}
	if host == rule || strings.HasSuffix(host, "."+rule) {
		return true
	}
	if strings.Contains(rule, "*") {
		ok, _ := path.Match(rule, host)
		return ok
	}
	return false
}

func hostInScope(host string, scope, exclusions []string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return true
	}
	// Deny rules always win, even when a broad wildcard would allow the host.
	for _, rule := range exclusions {
		if hostMatchesRule(host, rule) {
			return false
		}
	}
	for _, rule := range scope {
		if hostMatchesRule(host, rule) {
			return true
		}
	}
	return false
}

// checkSafety enforces scope lock, program exclusions and the forbidden class list.
func checkSafety(argv []string, params map[string]string, scope, exclusions []string) error {
	joined := strings.ToLower(strings.Join(argv, " "))
	for _, pattern := range forbiddenArgPatterns {
		if strings.Contains(joined, pattern) {
			return fmt.Errorf("blocked by safety policy: %q", pattern)
		}
	}
	for _, key := range []string{"domain", "host", "url", "target"} {
		if raw, ok := params[key]; ok {
			h := hostFromValue(raw)
			if h == "" {
				continue
			}
			for _, rule := range exclusions {
				if hostMatchesRule(h, rule) {
					return fmt.Errorf("excluded by program rules: %s (matches %q)", h, rule)
				}
			}
			if !hostInScope(h, scope, exclusions) {
				return fmt.Errorf("out of scope: %s (allowed: %s)", h, strings.Join(scope, ", "))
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
	if len(scope) == 0 {
		return errors.New("no scope defined on task; refusing tool proposal")
	}
	return nil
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
	a.Value = strings.TrimSpace(a.Value)
	if a.Value == "" {
		return false
	}
	for _, existing := range st.Assets {
		if existing.Type == a.Type && existing.Value == a.Value {
			return false
		}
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

// ingestOutput turns CLI output into graph assets plus a research note.
func ingestOutput(st *State, task *Task, tool, output string) int {
	added := 0
	lastHost := ""
	src := "tool:" + tool

	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if m := nmapHostRe.FindStringSubmatch(line); len(m) == 2 {
			lastHost = m[1]
			kind := "domain"
			if ipLineRe.MatchString(lastHost) {
				kind = "ip"
			}
			if addAssetLocked(st, &Asset{Type: kind, Value: lastHost, Source: src, TaskID: task.ID}) {
				added++
			}
		}
		if m := nmapPortRe.FindStringSubmatch(line); len(m) == 3 && lastHost != "" {
			if addAssetLocked(st, &Asset{
				Type: "port", Value: fmt.Sprintf("%s:%s/%s", lastHost, m[1], m[2]),
				Label: fmt.Sprintf("%s:%s", lastHost, m[1]), Source: src, TaskID: task.ID,
				Links: []string{lastHost},
			}) {
				added++
			}
		}
		low := strings.ToLower(tool)
		if low == "subfinder" || low == "dnsx" || strings.HasPrefix(low, "dig") || strings.HasPrefix(low, "curl-crtsh") {
			if m := hostLineRe.FindStringSubmatch(line); len(m) == 2 {
				if addAssetLocked(st, &Asset{Type: "domain", Value: m[1], Source: src, TaskID: task.ID}) {
					added++
				}
			}
			if m := ipLineRe.FindStringSubmatch(line); len(m) == 2 {
				if addAssetLocked(st, &Asset{Type: "ip", Value: m[1], Source: src, TaskID: task.ID}) {
					added++
				}
			}
		}
		if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
			if addAssetLocked(st, &Asset{Type: "site", Value: line, Source: src, TaskID: task.ID}) {
				added++
			}
		}
	}

	// crt.sh returns a JSON array of certificate records.
	if strings.HasPrefix(strings.ToLower(tool), "curl-crtsh") && strings.HasPrefix(strings.TrimSpace(output), "[") {
		var records []struct {
			CommonName string `json:"common_name"`
			NameValue  string `json:"name_value"`
		}
		if err := json.Unmarshal([]byte(output), &records); err == nil {
			for _, rec := range records {
				names := append([]string{rec.CommonName}, strings.Split(rec.NameValue, "\n")...)
				for _, name := range names {
					name = strings.TrimPrefix(strings.TrimSpace(name), "*.")
					if hostLineRe.MatchString(name) {
						if addAssetLocked(st, &Asset{Type: "domain", Value: name, Source: src, TaskID: task.ID}) {
							added++
						}
					}
				}
			}
		}
	}

	// Generic URL extraction for any tool that prints URLs.
	if added == 0 {
		for _, u := range urlLineRe.FindAllString(output, 100) {
			u = strings.TrimRight(u, "),]")
			if addAssetLocked(st, &Asset{Type: "site", Value: u, Source: src, TaskID: task.ID}) {
				added++
			}
		}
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
