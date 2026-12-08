package main

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// CredentialVault stores secrets outside the engagement state file. Values are
// injected into command arguments only at execution time and are never written
// to state, logs, traffic evidence or API responses.
type CredentialVault struct {
	mu     sync.RWMutex
	path   string
	values map[string]string
}

var authKeyRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var authPlaceholderRe = regexp.MustCompile(`\{auth:([a-zA-Z0-9_-]+)\}`)

func NewCredentialVault(path string) (*CredentialVault, error) {
	v := &CredentialVault{path: path, values: map[string]string{}}
	b, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(b, &v.values); err != nil {
			return nil, fmt.Errorf("invalid credential vault %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return v, nil
}

func (v *CredentialVault) validate(key, value string) error {
	if !authKeyRe.MatchString(key) {
		return fmt.Errorf("invalid credential key %q (use letters, digits, '-' or '_')", key)
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("credential value for %q contains control characters", key)
	}
	if len(value) > 8192 {
		return fmt.Errorf("credential value for %q is too long", key)
	}
	return nil
}

func (v *CredentialVault) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(v.path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v.values, "", "  ")
	if err != nil {
		return err
	}
	tmp := v.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, v.path)
}

func (v *CredentialVault) Set(key, value string) error {
	if err := v.validate(key, value); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.values[key] = value
	return v.saveLocked()
}

func (v *CredentialVault) Get(key string) (string, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	val, ok := v.values[key]
	return val, ok
}

func (v *CredentialVault) Delete(key string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.values[key]; !ok {
		return nil
	}
	delete(v.values, key)
	return v.saveLocked()
}

func (v *CredentialVault) Info() map[string]any {
	v.mu.RLock()
	defer v.mu.RUnlock()
	out := map[string]any{}
	for k, val := range v.values {
		out[k] = map[string]any{"set": true, "length": len(val)}
	}
	return out
}

// redact replaces exact vault values first (longest first), then applies
// structural patterns for headers, JSON secrets, JWTs and tokenised URLs.
func (v *CredentialVault) redact(s string) string {
	if s == "" {
		return s
	}
	type entry struct{ key, value string }
	v.mu.RLock()
	entries := make([]entry, 0, len(v.values))
	for k, val := range v.values {
		if len(val) >= 4 {
			entries = append(entries, entry{k, val})
		}
	}
	v.mu.RUnlock()
	sort.Slice(entries, func(i, j int) bool { return len(entries[i].value) > len(entries[j].value) })
	for _, e := range entries {
		s = strings.ReplaceAll(s, e.value, "[redacted:"+e.key+"]")
	}
	return s
}

var vaultForRedaction *CredentialVault

var sensitiveHeaderPrefixes = []string{
	"cookie:", "set-cookie:", "authorization:", "proxy-authorization:",
	"x-api-key:", "api-key:", "apikey:", "x-auth-token:", "x-csrf-token:",
	"a1data:", "privatekey:",
}
var sensitiveJSONRe = regexp.MustCompile(`(?i)("(?:password|passwd|secret|token|api[_-]?key|a1data|privatekey|__requestverificationtoken)"\s*:\s*)"[^"]*"`)
var jwtRe = regexp.MustCompile(`(?i)\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b`)
var urlTokenRe = regexp.MustCompile(`(?i)([?&](?:token|key|apikey|api_key|sig|signature)=)[^&\s]+`)

func redactSecrets(s string) string {
	if s == "" {
		return s
	}
	if vaultForRedaction != nil {
		s = vaultForRedaction.redact(s)
	}
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		for _, p := range sensitiveHeaderPrefixes {
			if strings.HasPrefix(lower, p) {
				if idx := strings.Index(line, ":"); idx >= 0 {
					lines[i] = strings.TrimSpace(line[:idx+1]) + " [redacted]"
				}
				break
			}
		}
	}
	s = strings.Join(lines, "\n")
	s = sensitiveJSONRe.ReplaceAllString(s, `${1}"[redacted]"`)
	s = jwtRe.ReplaceAllString(s, "[redacted-jwt]")
	s = urlTokenRe.ReplaceAllString(s, `${1}[redacted]`)
	return s
}

func redactSecretsAll(values []string) []string {
	if len(values) == 0 {
		return values
	}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = redactSecrets(v)
	}
	return out
}

func redactSecretsMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return values
	}
	out := make(map[string]string, len(values))
	for k, v := range values {
		out[k] = redactSecrets(v)
	}
	return out
}

// expandAuth resolves vault placeholders into a throwaway argv. The returned
// slice must never be persisted; callers store the placeholder form instead.
func expandAuth(argv []string, v *CredentialVault) ([]string, error) {
	if v == nil {
		return argv, nil
	}
	out := make([]string, len(argv))
	for i, arg := range argv {
		matches := authPlaceholderRe.FindAllStringSubmatch(arg, -1)
		for _, m := range matches {
			val, ok := v.Get(m[1])
			if !ok {
				return nil, fmt.Errorf("credential %q is not set in the local vault", m[1])
			}
			if strings.ContainsAny(val, "\r\n\x00") {
				return nil, fmt.Errorf("credential %q contains unsafe control characters", m[1])
			}
			arg = strings.ReplaceAll(arg, m[0], val)
		}
		out[i] = arg
	}
	return out, nil
}

// scrubState removes any secret values that were persisted before the vault
// existed. It runs once at startup and does not send requests.
func scrubState(st *State) {
	for _, t := range st.Tasks {
		for i := range t.Notes {
			t.Notes[i].Body = redactSecrets(t.Notes[i].Body)
		}
		for i := range t.ToolCalls {
			c := &t.ToolCalls[i]
			c.Command = redactSecrets(c.Command)
			c.Args = redactSecretsAll(c.Args)
			c.Params = redactSecretsMap(c.Params)
			c.Rationale = redactSecrets(c.Rationale)
			c.Result = redactSecrets(c.Result)
		}
		for _, a := range t.Approvals {
			a.Action = redactSecrets(a.Action)
			a.Rationale = redactSecrets(a.Rationale)
			a.DecisionNote = redactSecrets(a.DecisionNote)
		}
		for i := range t.Sessions {
			t.Sessions[i].Summary = redactSecrets(t.Sessions[i].Summary)
		}
	}
	for _, target := range st.Targets {
		target.Input = redactSecrets(target.Input)
		target.Value = redactSecrets(target.Value)
		target.Notes = redactSecrets(target.Notes)
		for i := range target.Scope {
			target.Scope[i] = redactSecrets(target.Scope[i])
		}
		for i := range target.Playbook {
			p := &target.Playbook[i]
			p.Tool = redactSecrets(p.Tool)
			p.Rationale = redactSecrets(p.Rationale)
			p.Params = redactSecretsMap(p.Params)
		}
	}
	for _, f := range st.Findings {
		f.Title = redactSecrets(f.Title)
		f.Asset = redactSecrets(f.Asset)
		f.Summary = redactSecrets(f.Summary)
		f.Steps = redactSecrets(f.Steps)
		f.PoC = redactSecrets(f.PoC)
		f.Impact = redactSecrets(f.Impact)
		f.Remediation = redactSecrets(f.Remediation)
		f.ScopeCompliance = redactSecrets(f.ScopeCompliance)
		f.Originality = redactSecrets(f.Originality)
	}
	for _, e := range st.Traffic {
		e.URL = redactSecrets(e.URL)
		e.RequestHeaders = redactSecretsMap(e.RequestHeaders)
		e.ResponseHeaders = redactSecretsMap(e.ResponseHeaders)
		e.RequestBody = redactSecrets(e.RequestBody)
		e.ResponseBody = redactSecrets(e.ResponseBody)
	}
	for _, a := range st.Assets {
		a.Value = redactSecrets(a.Value)
		a.Label = redactSecrets(a.Label)
		a.Source = redactSecrets(a.Source)
	}
	for _, l := range st.Logs {
		l.Message = redactSecrets(l.Message)
	}
}

func (s *Server) listAuth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"values": s.vault.Info(),
		"note":   "Secret values are never returned by the API. Use {auth:key} placeholders in tool parameters.",
	})
}

func (s *Server) putAuth(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Values map[string]string `json:"values"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	for k, v := range in.Values {
		if strings.TrimSpace(v) == "" {
			if err := s.vault.Delete(k); err != nil {
				apiError(w, 400, err.Error())
				return
			}
			continue
		}
		if err := s.vault.Set(k, v); err != nil {
			apiError(w, 400, err.Error())
			return
		}
	}
	s.store.Log("INFO", "auth", fmt.Sprintf("credential vault updated (%d keys); values not logged", len(s.vault.Info())))
	writeJSON(w, 200, s.vault.Info())
}

func (s *Server) deleteAuth(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if !authKeyRe.MatchString(key) {
		apiError(w, 400, "invalid credential key")
		return
	}
	if err := s.vault.Delete(key); err != nil {
		apiError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"deleted": true})
}

var hiddenInputRe = regexp.MustCompile(`(?is)<input[^>]+name=["']([^"']+)["'][^>]*>`)
var hiddenValueRe = regexp.MustCompile(`(?is)\bvalue=["']([^"']*)["']`)

func extractHiddenValue(body, name string) string {
	for _, tag := range hiddenInputRe.FindAllString(body, -1) {
		nm := hiddenInputRe.FindStringSubmatch(tag)
		if len(nm) < 2 || !strings.EqualFold(nm[1], name) {
			continue
		}
		vm := hiddenValueRe.FindStringSubmatch(tag)
		if len(vm) > 1 {
			return html.UnescapeString(vm[1])
		}
	}
	return ""
}

func sanitizeCookieKey(s string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, s)
}

// authLogin performs one manual, in-scope form login. Credentials and the
// resulting session cookies live only in the vault; only metadata and a
// redacted response preview are returned.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TaskID          string            `json:"taskId"`
		URL             string            `json:"url"`
		UserKey         string            `json:"userKey"`
		PassKey         string            `json:"passKey"`
		SessionKey      string            `json:"sessionKey"`
		UserField       string            `json:"userField"`
		PassField       string            `json:"passField"`
		CSRFField       string            `json:"csrfField"`
		ExtraFields     map[string]string `json:"extraFields"`
		Rationale       string            `json:"rationale"`
		Prefetch        *bool             `json:"prefetch"`
		FollowRedirects *bool             `json:"followRedirects"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	in.URL = strings.TrimSpace(in.URL)
	if in.URL == "" || in.UserKey == "" || in.PassKey == "" || in.SessionKey == "" {
		apiError(w, 400, "url, userKey, passKey and sessionKey are required")
		return
	}
	if in.UserField == "" {
		in.UserField = "username"
	}
	if in.PassField == "" {
		in.PassField = "password"
	}

	var scope, exclusions []string
	var maxRPS, minRationale int
	var hardMode bool
	s.store.View(func(st *State) {
		eng := st.Engagement
		scope = append([]string{}, eng.Scope...)
		if t := findTask(st, in.TaskID); t != nil && len(t.Scope) > 0 {
			scope = append([]string{}, t.Scope...)
		}
		exclusions = append([]string{}, eng.Exclusions...)
		maxRPS, hardMode, minRationale = eng.MaxRPS, eng.HardMode, eng.MinRationale
	})
	if hardMode {
		if minRationale <= 0 {
			minRationale = 20
		}
		if len(strings.TrimSpace(in.Rationale)) < minRationale {
			apiError(w, 400, fmt.Sprintf("hard mode requires a rationale of at least %d characters", minRationale))
			return
		}
	}
	if err := checkSafety([]string{"curl", in.URL}, map[string]string{"url": in.URL}, scope, exclusions); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	user, ok := s.vault.Get(in.UserKey)
	if !ok {
		apiError(w, 400, fmt.Sprintf("credential %q is not set in the local vault", in.UserKey))
		return
	}
	pass, ok := s.vault.Get(in.PassKey)
	if !ok {
		apiError(w, 400, fmt.Sprintf("credential %q is not set in the local vault", in.PassKey))
		return
	}
	target, err := url.Parse(in.URL)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") {
		apiError(w, 400, "url must be an absolute http(s) URL")
		return
	}

	prefetch := true
	if in.Prefetch != nil {
		prefetch = *in.Prefetch
	}
	follow := true
	if in.FollowRedirects != nil {
		follow = *in.FollowRedirects
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	scopeClient := (&Scope{AllowHosts: scope, DenyHosts: exclusions}).Client()
	scopeClient.Jar = jar
	scopeClient.Timeout = 20 * time.Second
	client := scopeClient
	if !follow {
		client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	}

	csrf := ""
	if prefetch {
		s.rate.wait(maxRPS)
		resp, err := client.Get(in.URL)
		if err != nil {
			apiError(w, 502, "prefetch failed: "+redactSecrets(err.Error()))
			return
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
		_ = resp.Body.Close()
		if in.CSRFField != "" {
			csrf = extractHiddenValue(string(body), in.CSRFField)
		}
	}

	form := url.Values{}
	form.Set(in.UserField, user)
	form.Set(in.PassField, pass)
	if csrf != "" && in.CSRFField != "" {
		form.Set(in.CSRFField, csrf)
	}
	for k, v := range in.ExtraFields {
		if k == in.UserField || k == in.PassField || (in.CSRFField != "" && k == in.CSRFField) {
			continue
		}
		form.Set(k, v)
	}

	s.rate.wait(maxRPS)
	req, err := http.NewRequest(http.MethodPost, in.URL, strings.NewReader(form.Encode()))
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("User-Agent", "AEGIS-7-authorized-VDP-assessment")
	resp, err := client.Do(req)
	if err != nil {
		apiError(w, 502, "login request failed: "+redactSecrets(err.Error()))
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	_ = resp.Body.Close()

	cookieNames := []string{}
	cookieParts := []string{}
	for _, c := range jar.Cookies(target) {
		cookieNames = append(cookieNames, c.Name)
		cookieParts = append(cookieParts, c.Name+"="+c.Value)
		if err := s.vault.Set(in.SessionKey+":"+sanitizeCookieKey(c.Name), c.Value); err != nil {
			s.store.Log("WARN", "auth", "could not store individual cookie: "+err.Error())
		}
	}
	if len(cookieParts) > 0 {
		if err := s.vault.Set(in.SessionKey, strings.Join(cookieParts, "; ")); err != nil {
			apiError(w, 500, "could not store session cookie: "+err.Error())
			return
		}
	}
	preview := redactSecrets(string(body))
	status := resp.StatusCode
	finalURL := resp.Request.URL.String()
	s.store.Log("INFO", "auth", fmt.Sprintf("form login completed: status=%d cookies=%d", status, len(cookieNames)))
	writeJSON(w, 200, map[string]any{
		"status":          status,
		"finalUrl":        finalURL,
		"cookieNames":     cookieNames,
		"csrfFound":       csrf != "",
		"responsePreview": truncate(preview, 1200),
		"note":            "Cookie values were stored only in the local credential vault and are never returned by the API.",
	})
}
