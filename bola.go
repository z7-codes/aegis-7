package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

type IdentityRef struct {
	Primary   string `json:"primary"`
	Secondary string `json:"secondary"`
}

var (
	uuidRe    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b`)
	numSegRe  = regexp.MustCompile(`/([0-9]{2,})(?:/|$)`)
	ownerKeys = map[string]bool{
		"tenantid": true, "tenant_id": true, "accountid": true, "account_id": true,
		"gccid": true, "gcc_id": true, "invoiceid": true, "invoice_id": true,
		"ownerid": true, "owner_id": true, "userid": true, "user_id": true,
		"orgid": true, "org_id": true, "organizationid": true, "organization_id": true,
		"customerid": true, "customer_id": true,
	}
)

func harvestObjectIDsFromBody(body string) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, m := range uuidRe.FindAllString(body, -1) {
		add(m)
	}
	// numeric path segments in URLs/paths found in body
	for _, m := range numSegRe.FindAllStringSubmatch(body, -1) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	// JSON key values for owner-ish IDs
	var v any
	if err := json.Unmarshal([]byte(body), &v); err == nil {
		harvestIDsFromJSON(v, add)
	}
	sort.Strings(out)
	return out
}

func harvestIDsFromJSON(v any, add func(string)) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			lk := strings.ToLower(strings.TrimSpace(k))
			switch vv := val.(type) {
			case string:
				if ownerKeys[lk] || uuidRe.MatchString(vv) {
					add(vv)
				}
			case float64:
				if ownerKeys[lk] {
					add(strings.TrimRight(strings.TrimRight(fmt.Sprintf("%f", vv), "0"), "."))
				}
			}
			harvestIDsFromJSON(val, add)
		}
	case []any:
		for _, it := range t {
			harvestIDsFromJSON(it, add)
		}
	}
}

func harvestObjectIDsFromTraffic(entries []*TrafficEntry) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, e := range entries {
		if e == nil {
			continue
		}
		// path segments from URL
		if u, err := url.Parse(e.URL); err == nil {
			for _, seg := range strings.Split(u.Path, "/") {
				seg = strings.TrimSpace(seg)
				if uuidRe.MatchString(seg) || (len(seg) >= 2 && isAllDigits(seg)) {
					if !seen[seg] { seen[seg] = true; out = append(out, seg) }
				}
			}
			for k, vals := range u.Query() {
				lk := strings.ToLower(k)
				for _, val := range vals {
					if ownerKeys[lk] || uuidRe.MatchString(val) || (isAllDigits(val) && len(val) >= 2) {
						if !seen[val] { seen[val] = true; out = append(out, val) }
					}
				}
			}
		}
		for _, id := range harvestObjectIDsFromBody(e.ResponseBody) {
			if !seen[id] { seen[id] = true; out = append(out, id) }
		}
	}
	sort.Strings(out)
	return out
}

func isAllDigits(s string) bool {
	if s == "" { return false }
	for _, r := range s { if r < '0' || r > '9' { return false } }
	return true
}

type BOLAReplayResult struct {
	Status     Verdict            `json:"status"`
	Confidence float64            `json:"confidence"`
	Materiality string            `json:"materiality,omitempty"`
	Reason     string             `json:"reason,omitempty"`
	Primary    CapturedResponse   `json:"primary"`
	Secondary  CapturedResponse   `json:"secondary"`
	Diff       TrafficDiff        `json:"diff"`
	Evidence   []Evidence         `json:"evidence,omitempty"`
}

type CapturedResponse struct {
	Request  string            `json:"request"`
	Status   int               `json:"status"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     string            `json:"body,omitempty"`
	Identity string            `json:"identity,omitempty"`
}

func (s *Server) replayAsIdentity(ctx context.Context, method, rawURL, body, identityKey string, headers map[string]string) (CapturedResponse, error) {
	secret, ok := s.vault.Get(identityKey)
	if !ok || strings.TrimSpace(secret) == "" {
		return CapturedResponse{}, fmt.Errorf("identity vault key not found: %s", identityKey)
	}
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return CapturedResponse{}, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	// Treat vault value as Bearer token if it looks like a JWT/token, else as raw Authorization value.
	sec := strings.TrimSpace(secret)
	if strings.HasPrefix(strings.ToLower(sec), "bearer ") || strings.HasPrefix(strings.ToLower(sec), "basic ") {
		req.Header.Set("Authorization", sec)
	} else {
		req.Header.Set("Authorization", "Bearer "+sec)
	}
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	// use rate-gated client
	client := s.oracleHTTPClient(s.storeSnapshotMaxRPS())
	resp, err := client.Do(req)
	if err != nil {
		return CapturedResponse{}, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	h := map[string]string{}
	for k, v := range resp.Header {
		if len(v) > 0 { h[k] = v[0] }
	}
	reqDump := fmt.Sprintf("%s %s\nAuthorization: <redacted:%s>", method, rawURL, identityKey)
	return CapturedResponse{Request: reqDump, Status: resp.StatusCode, Headers: h, Body: string(b), Identity: identityKey}, nil
}

func (s *Server) storeSnapshotMaxRPS() int {
	maxRPS := 1
	s.store.View(func(st *State) {
		if st.Engagement.Constraints.MaxRPS > 0 {
			maxRPS = st.Engagement.Constraints.MaxRPS
		} else if st.Engagement.MaxRPS > 0 {
			maxRPS = st.Engagement.MaxRPS
		}
	})
	return maxRPS
}

func jwtClaimIDs(token string) map[string]bool {
	ids := map[string]bool{}
	token = strings.TrimSpace(token)
	if strings.HasPrefix(strings.ToLower(token), "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return ids
	}
	// base64url decode payload
	payload := parts[1]
	switch len(payload) % 4 {
	case 2:
		payload += "=="
	case 3:
		payload += "="
	}
	payload = strings.ReplaceAll(payload, "-", "+")
	payload = strings.ReplaceAll(payload, "_", "/")
	b, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		b, err = base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return ids
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(b, &claims); err != nil {
		return ids
	}
	for k, v := range claims {
		lk := strings.ToLower(k)
		// collect identity-like claims
		if lk == "sub" || lk == "id" || lk == "uid" || lk == "user_id" || lk == "userid" || lk == "account_id" || lk == "accountid" || lk == "tenant_id" || lk == "tenantid" || lk == "org_id" || lk == "orgid" || lk == "owner_id" || lk == "ownerid" || lk == "email" || strings.Contains(lk, "account_id") || strings.Contains(lk, "user_id") {
			switch vv := v.(type) {
			case string:
				if strings.TrimSpace(vv) != "" {
					ids[strings.TrimSpace(vv)] = true
				}
			case float64:
				ids[strings.TrimRight(strings.TrimRight(fmt.Sprintf("%f", vv), "0"), ".")] = true
			}
		}
	}
	return ids
}

func requestedIDs(method, rawURL, body string) map[string]bool {
	ids := map[string]bool{}
	u, err := url.Parse(rawURL)
	if err == nil {
		for _, seg := range strings.Split(u.Path, "/") {
			seg = strings.TrimSpace(seg)
			if seg == "" { continue }
			if uuidRe.MatchString(seg) || (isAllDigits(seg) && len(seg) >= 2) {
				ids[seg] = true
			}
		}
		for _, vals := range u.Query() {
			for _, val := range vals {
				val = strings.TrimSpace(val)
				if uuidRe.MatchString(val) || (isAllDigits(val) && len(val) >= 2) {
					ids[val] = true
				}
			}
		}
	}
	for _, id := range harvestObjectIDsFromBody(body) {
		ids[id] = true
	}
	return ids
}

func pickOwnerDiff(primaryBody, secondaryBody string, secondaryOwnIDs map[string]bool, reqIDs map[string]bool) (field string, primaryVal string, secondaryVal string, ok bool, reason string) {
	pMap := flattenJSONMap(primaryBody)
	sMap := flattenJSONMap(secondaryBody)
	for k, pv := range pMap {
		lk := strings.ToLower(k)
		if !ownerKeys[lk] {
			continue
		}
		sv, exists := sMap[k]
		if !exists {
			for sk, sv2 := range sMap {
				if strings.EqualFold(sk, k) { sv = sv2; exists = true; break }
			}
		}
		if !exists { continue }
		pvs := strings.TrimSpace(fmt.Sprint(pv))
		svs := strings.TrimSpace(fmt.Sprint(sv))
		if pvs == "" || svs == "" || pvs == svs { continue }
		// differing field in owner set found.
		// Reject "two different owned objects": secondary got its own object.
		if len(secondaryOwnIDs) > 0 && secondaryOwnIDs[svs] {
			return k, pvs, svs, false, fmt.Sprintf("owner field %q differs but secondary value equals secondary identity's own id (two different owned objects)", k)
		}
		// Must not be an echo of the requested id.
		if reqIDs[svs] {
			return k, pvs, svs, false, fmt.Sprintf("owner field %q differs but value is an echo of requested id", k)
		}
		// Foreign owner: secondary received an object not owned by secondary.
		return k, pvs, svs, true, ""
	}
	return "", "", "", false, "no differing owner/tenant field found in JSON responses"
}

func flattenJSONMap(body string) map[string]any {
	out := map[string]any{}
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return out
	}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				key := k
				if prefix != "" { key = prefix + "." + k }
				out[key] = val
				out[k] = val // also store leaf name
				walk(key, val)
			}
		case []any:
			for _, it := range t { walk(prefix, it) }
		}
	}
	walk("", v)
	return out
}

func (s *Server) checkBOLA(ctx context.Context, method, rawURL, body string, headers map[string]string, primaryKey, secondaryKey string) (BOLAReplayResult, error) {
	primary, err := s.replayAsIdentity(ctx, method, rawURL, body, primaryKey, headers)
	if err != nil {
		return BOLAReplayResult{}, fmt.Errorf("primary replay: %w", err)
	}
	secondary, err := s.replayAsIdentity(ctx, method, rawURL, body, secondaryKey, headers)
	if err != nil {
		return BOLAReplayResult{}, fmt.Errorf("secondary replay: %w", err)
	}
	// use existing structured comparator
	aEntry := &TrafficEntry{ID: "primary", Method: method, URL: rawURL, Status: primary.Status, RequestBody: body, ResponseBody: primary.Body, ResponseHeaders: primary.Headers}
	bEntry := &TrafficEntry{ID: "secondary", Method: method, URL: rawURL, Status: secondary.Status, RequestBody: body, ResponseBody: secondary.Body, ResponseHeaders: secondary.Headers}
	diff, err := diffCapturedTraffic(aEntry, bEntry)
	if err != nil {
		return BOLAReplayResult{}, err
	}
	res := BOLAReplayResult{
		Status: VerdictInconclusive, Confidence: 0.5,
		Primary: primary, Secondary: secondary, Diff: diff,
		Evidence: []Evidence{
			{Type: "bola-primary", Request: primary.Request, Response: truncate(primary.Body, 4000)},
			{Type: "bola-secondary", Request: secondary.Request, Response: truncate(secondary.Body, 4000)},
		},
	}
	if primary.Status != 200 || secondary.Status != 200 {
		res.Status = VerdictRejected
		res.Confidence = 0.8
		res.Reason = fmt.Sprintf("both responses must be 200 (got %d and %d)", primary.Status, secondary.Status)
		return res, nil
	}
	// Determine secondary identity's own IDs (from JWT claims) and requested IDs.
	secondaryOwnIDs := map[string]bool{}
	if sec, ok := s.vault.Get(secondaryKey); ok {
		secondaryOwnIDs = jwtClaimIDs(sec)
	}
	reqIDs := requestedIDs(method, rawURL, body)
	field, pv, sv, ok, why := pickOwnerDiff(primary.Body, secondary.Body, secondaryOwnIDs, reqIDs)
	if !ok {
		res.Status = VerdictRejected
		res.Confidence = 0.75
		res.Reason = why
		return res, nil
	}
	// Differing owner-set field, not secondary's own id, not an echo of requested id.
	_ = pv
	res.Status = VerdictVerified
	res.Confidence = 0.95
	res.Materiality = "high" // foreign owner field proven
	res.Reason = fmt.Sprintf("owner/tenant field %q differs (%s vs %s) while both responses 200; value is foreign to secondary identity and not requested-id echo", field, truncate(pv, 80), truncate(sv, 80))
	res.Evidence = append(res.Evidence, Evidence{Type: "bola-diff", Artifact: fmt.Sprintf("field=%s primary=%s secondary=%s", field, pv, sv), Request: primary.Request, Response: secondary.Request})
	return res, nil
}
