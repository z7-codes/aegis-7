package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ErrOutOfScope is returned by Scope.Check and by the transport behind
// Scope.Client. Callers can use errors.Is(err, ErrOutOfScope).
var ErrOutOfScope = errors.New("out of scope")

// OutOfScopeError carries the offending URL and the specific rule that
// rejected it. URL is redacted when userinfo was present.
type OutOfScopeError struct {
	URL    string
	Reason string
}

func (e *OutOfScopeError) Error() string {
	return fmt.Sprintf("%s: %s (%s)", ErrOutOfScope, e.URL, e.Reason)
}

func (e *OutOfScopeError) Unwrap() error { return ErrOutOfScope }

// Scope is the request-layer allowlist. A zero-value Scope denies everything.
//
// AllowHosts entries may be:
//   - exact DNS hosts or IP literals, optionally with ":port"
//   - wildcard DNS rules such as "*.example.com" (matching subdomains only)
//   - CIDR prefixes such as "10.0.0.0/24" (optionally ":port" for IPv4)
//
// AllowPorts is applied only when non-empty. DenyPaths are decoded-path
// prefixes; DenyRegex is matched against the URL and its path variants.
type Scope struct {
	AllowHosts []string
	DenyHosts  []string
	AllowPorts []int
	DenyPaths  []string
	DenyRegex  []*regexp.Regexp
}

type hostRule struct {
	host     string
	port     int
	wildcard bool
	prefix   netip.Prefix
	cidr     bool
}

// ParseScope reads a line-oriented scope file. Blank lines and lines starting
// with '#' are ignored. Supported directives:
//
//	allow host example.com:8443
//	allow 10.0.0.0/24
//	allow port 443,8443
//	deny path /admin
//	deny regex (?i)(?:^|/)\.git(?:/|$)
//
// Bare host entries are treated as allow rules. Parsing validates all rules so
// a bad scope file never becomes a partially applied gate.
func ParseScope(r io.Reader) (*Scope, error) {
	s := &Scope{}
	scanner := bufio.NewScanner(r)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		verb := strings.ToLower(fields[0])
		switch verb {
		case "allow":
			if len(fields) < 2 {
				return nil, fmt.Errorf("scope line %d: allow requires a value", lineNo)
			}
			switch strings.ToLower(fields[1]) {
			case "host":
				value := strings.TrimSpace(strings.Join(fields[2:], " "))
				if value == "" {
					return nil, fmt.Errorf("scope line %d: allow host requires a host", lineNo)
				}
				s.AllowHosts = append(s.AllowHosts, value)
			case "port", "ports":
				ports, err := parsePortList(strings.Join(fields[2:], " "))
				if err != nil {
					return nil, fmt.Errorf("scope line %d: %w", lineNo, err)
				}
				s.AllowPorts = append(s.AllowPorts, ports...)
			default:
				s.AllowHosts = append(s.AllowHosts, strings.Join(fields[1:], " "))
			}
		case "deny":
			if len(fields) < 3 {
				return nil, fmt.Errorf("scope line %d: deny requires a kind and value", lineNo)
			}
			value := strings.TrimSpace(strings.Join(fields[2:], " "))
			switch strings.ToLower(fields[1]) {
			case "path":
				s.DenyPaths = append(s.DenyPaths, value)
			case "regex":
				re, err := regexp.Compile(value)
				if err != nil {
					return nil, fmt.Errorf("scope line %d: invalid deny regex: %w", lineNo, err)
				}
				s.DenyRegex = append(s.DenyRegex, re)
			default:
				return nil, fmt.Errorf("scope line %d: unknown deny kind %q", lineNo, fields[1])
			}
		case "port", "ports":
			ports, err := parsePortList(strings.Join(fields[1:], " "))
			if err != nil {
				return nil, fmt.Errorf("scope line %d: %w", lineNo, err)
			}
			s.AllowPorts = append(s.AllowPorts, ports...)
		default:
			s.AllowHosts = append(s.AllowHosts, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	for i, rule := range s.AllowHosts {
		if _, err := parseHostRule(rule); err != nil {
			return nil, fmt.Errorf("scope allow rule %d (%q): %w", i+1, rule, err)
		}
	}
	return s, nil
}

// HashScopeBytes returns the SHA-256 of the raw scope file. It is stored on a
// Run so a resumed run can detect a changed scope.
func HashScopeBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func parsePortList(v string) ([]int, error) {
	parts := strings.Split(v, ",")
	ports := make([]int, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := parsePortValue(part)
		if err != nil {
			return nil, err
		}
		ports = append(ports, p)
	}
	if len(ports) == 0 {
		return nil, errors.New("no ports supplied")
	}
	return ports, nil
}

func parsePortValue(v string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", v)
	}
	return n, nil
}

func normalizeHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = raw[1 : len(raw)-1]
	}
	raw = strings.TrimRight(raw, ".")
	if raw == "" {
		return "", errors.New("empty host")
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String(), nil
	}
	// IDN handling is intentionally stdlib-only: simple case folding plus
	// RFC 3492 ToASCII per label. Full NFC would require golang.org/x/text.
	raw = strings.ToLower(raw)
	labels := strings.Split(raw, ".")
	for i, label := range labels {
		if label == "" && i == len(labels)-1 {
			continue
		}
		if label == "" {
			return "", fmt.Errorf("empty label in host %q", raw)
		}
		if strings.ContainsAny(label, "*/?#@ ") {
			return "", fmt.Errorf("invalid host label %q", label)
		}
		if isASCII(label) {
			continue
		}
		labels[i] = "xn--" + punycodeEncode(label)
	}
	return strings.Join(labels, "."), nil
}

func isASCII(s string) bool {
	for _, r := range s {
		if r > 0x7f {
			return false
		}
	}
	return true
}

func splitHostAndPort(raw string) (string, int, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "[") {
		end := strings.IndexByte(raw, ']')
		if end < 0 {
			return "", 0, fmt.Errorf("unterminated IPv6 literal %q", raw)
		}
		host := raw[1:end]
		rest := strings.TrimSpace(raw[end+1:])
		if rest == "" {
			return host, 0, nil
		}
		if !strings.HasPrefix(rest, ":") {
			return "", 0, fmt.Errorf("invalid host %q", raw)
		}
		p, err := parsePortValue(strings.TrimPrefix(rest, ":"))
		if err != nil {
			return "", 0, err
		}
		return host, p, nil
	}
	if strings.Count(raw, ":") == 1 {
		host, portPart, ok := strings.Cut(raw, ":")
		if ok && portPart != "" {
			if _, err := strconv.Atoi(portPart); err == nil {
				p, err := parsePortValue(portPart)
				if err != nil {
					return "", 0, err
				}
				return host, p, nil
			}
		}
	}
	return raw, 0, nil
}

func parseHostRule(raw string) (hostRule, error) {
	hostPart, port, err := splitHostAndPort(raw)
	if err != nil {
		return hostRule{}, err
	}
	hostPart = strings.TrimSpace(hostPart)
	if strings.Contains(hostPart, "/") {
		prefix, err := netip.ParsePrefix(hostPart)
		if err != nil {
			return hostRule{}, fmt.Errorf("invalid CIDR %q: %w", hostPart, err)
		}
		return hostRule{prefix: prefix.Masked(), port: port, cidr: true}, nil
	}
	wildcard := strings.HasPrefix(hostPart, "*.")
	if wildcard {
		hostPart = strings.TrimPrefix(hostPart, "*.")
		if hostPart == "" || strings.Contains(hostPart, "*") {
			return hostRule{}, fmt.Errorf("invalid wildcard rule %q", raw)
		}
	}
	host, err := normalizeHost(hostPart)
	if err != nil {
		return hostRule{}, err
	}
	return hostRule{host: host, port: port, wildcard: wildcard}, nil
}

func requestPort(u *url.URL) (int, error) {
	if p := u.Port(); p != "" {
		return parsePortValue(p)
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return 80, nil
	case "https":
		return 443, nil
	default:
		return 0, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

func pathVariants(u *url.URL) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(v string) {
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	add(u.Path)
	add(u.EscapedPath())
	add(path.Clean("/" + u.Path))
	add(path.Clean("/" + u.EscapedPath()))
	return out
}

func denyPathMatches(variant, denied string) bool {
	variant = strings.ToLower(path.Clean("/" + variant))
	denied = strings.ToLower(path.Clean("/" + strings.TrimSpace(denied)))
	return variant == denied || strings.HasPrefix(variant, denied+"/")
}

// Check enforces default-deny scope policy for a URL. It performs no network
// I/O and is safe to call from tests.
func (s *Scope) Check(u *url.URL) error {
	if u == nil {
		return rejectScope(nil, "nil URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return rejectScope(u, "unsupported scheme "+u.Scheme)
	}
	if u.Opaque != "" {
		return rejectScope(u, "opaque URL")
	}

	host, err := normalizeHost(u.Hostname())
	if err != nil {
		return rejectScope(u, "invalid host: "+err.Error())
	}
	if s != nil && hostExcluded(host, s.DenyHosts) {
		return rejectScope(u, "host excluded by scope policy")
	}
	port, err := requestPort(u)
	if err != nil {
		return rejectScope(u, err.Error())
	}

	if s != nil {
		if len(s.AllowPorts) > 0 {
			allowed := false
			for _, p := range s.AllowPorts {
				if p == port {
					allowed = true
					break
				}
			}
			if !allowed {
				return rejectScope(u, fmt.Sprintf("port %d not allowed", port))
			}
		}
		for _, denied := range s.DenyPaths {
			for _, variant := range pathVariants(u) {
				if denyPathMatches(variant, denied) {
					return rejectScope(u, "denied path "+denied)
				}
			}
		}
		for _, re := range s.DenyRegex {
			if re == nil {
				continue
			}
			if re.MatchString(u.String()) {
				return rejectScope(u, "denied by regex "+re.String())
			}
			for _, variant := range pathVariants(u) {
				if re.MatchString(variant) {
					return rejectScope(u, "denied by regex "+re.String())
				}
			}
		}
	}

	if s == nil || len(s.AllowHosts) == 0 {
		return rejectScope(u, "empty scope is default-deny")
	}
	addr, _ := netip.ParseAddr(host)
	matched := false
	for _, raw := range s.AllowHosts {
		rule, err := parseHostRule(raw)
		if err != nil {
			return rejectScope(u, "invalid scope rule: "+err.Error())
		}
		if rule.port != 0 && rule.port != port {
			continue
		}
		if rule.cidr {
			if addr.IsValid() && rule.prefix.Contains(addr) {
				matched = true
				break
			}
			continue
		}
		if rule.wildcard {
			suffix := "." + rule.host
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				matched = true
				break
			}
			continue
		}
		if host == rule.host {
			matched = true
			break
		}
	}
	if !matched {
		return rejectScope(u, fmt.Sprintf("host %s not allowlisted", host))
	}
	return nil
}

func rejectScope(u *url.URL, reason string) error {
	display := "<nil>"
	if u != nil {
		display = u.String()
		if u.User != nil {
			display = u.Redacted()
		}
	}
	log.Printf("OUT_OF_SCOPE %s %s", display, reason)
	return &OutOfScopeError{URL: display, Reason: reason}
}

type scopeTransport struct {
	scope *Scope
	base  http.RoundTripper
}

func (t *scopeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, &OutOfScopeError{URL: "<nil>", Reason: "nil request"}
	}
	if err := t.scope.Check(req.URL); err != nil {
		return nil, err
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

// Client returns an http.Client whose transport checks every request —
// including each redirect hop — through Check before any dial occurs.
func (s *Scope) Client() *http.Client {
	client := &http.Client{
		Transport: &scopeTransport{scope: s, base: http.DefaultTransport},
		Timeout:   30 * time.Second,
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := s.Check(req.URL); err != nil {
			return err
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return client
}

// RFC 3492 punycode encoder. This is the minimal ToASCII step needed for IDN
// host normalization without adding a third-party dependency.
const (
	punyBase        = 36
	punyTMin        = 1
	punyTMax        = 26
	punySkew        = 38
	punyDamp        = 700
	punyInitialN    = 128
	punyInitialBias = 72
)

func punyDigit(d int) rune {
	if d < 26 {
		return rune('a' + d)
	}
	return rune('0' + d - 26)
}

func punyAdapt(delta, numPoints int, first bool) int {
	if first {
		delta /= punyDamp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((punyBase-punyTMin)*punyTMax)/2 {
		delta /= punyBase - punyTMin
		k += punyBase
	}
	return k + ((punyBase-punyTMin+1)*delta)/(delta+punySkew)
}

func punycodeEncode(s string) string {
	input := []rune(s)
	output := make([]rune, 0, len(input)+4)
	for _, r := range input {
		if r < 0x80 {
			output = append(output, r)
		}
	}
	basic := len(output)
	if basic > 0 {
		output = append(output, '-')
	}
	n := punyInitialN
	delta := 0
	bias := punyInitialBias
	for basic < len(input) {
		m := -1
		for _, r := range input {
			if r >= rune(n) && (m < 0 || r < rune(m)) {
				m = int(r)
			}
		}
		if m < 0 {
			break
		}
		delta += (m - n) * (basic + 1)
		n = m
		for _, r := range input {
			if r < rune(n) {
				delta++
			}
			if r != rune(n) {
				continue
			}
			q := delta
			for k := punyBase; ; k += punyBase {
				t := punyTMin
				switch {
				case k <= bias:
					t = punyTMin
				case k >= bias+punyTMax:
					t = punyTMax
				default:
					t = k - bias
				}
				if q < t {
					break
				}
				output = append(output, punyDigit(t+(q-t)%(punyBase-t)))
				q = (q - t) / (punyBase - t)
			}
			output = append(output, punyDigit(q))
			bias = punyAdapt(delta, basic+1, basic == 0)
			delta = 0
			basic++
		}
		delta++
		n++
	}
	return string(output)
}
