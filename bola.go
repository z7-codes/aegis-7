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
	maxRPS := 10
	s.store.View(func(st *State) {
		if st.Engagement.Constraints.MaxRPS > 0 {
			maxRPS = st.Engagement.Constraints.MaxRPS
		} else if st.Engagement.MaxRPS > 0 {
			maxRPS = st.Engagement.MaxRPS
		}
	})
	return maxRPS
}

type jwtIDResult struct {
	IDs           map[string]bool
	MatchedClaims []string
}

func jwtClaimIDs(token string) jwtIDResult {
	res := jwtIDResult{IDs: map[string]bool{}}
	token = strings.TrimSpace(token)
	if strings.HasPrefix(strings.ToLower(token), "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return res
	}
	// base64url decode payload
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// try padded standard
		payload := parts[1]
		switch len(payload) % 4 {
		case 2:
			payload += "=="
		case 3:
			payload += "="
		}
		payload = strings.ReplaceAll(payload, "-", "+")
		payload = strings.ReplaceAll(payload, "_", "/")
		b, err = base64.StdEncoding.DecodeString(payload)
		if err != nil {
			return res
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(b, &claims); err != nil {
		return res
	}
	for k, v := range claims {
		lk := strings.ToLower(k)
		// collect identity-like claims
		if lk == "sub" || lk == "id" || lk == "uid" || lk == "user_id" || lk == "userid" || lk == "account_id" || lk == "accountid" || lk == "tenant_id" || lk == "tenantid" || lk == "org_id" || lk == "orgid" || lk == "owner_id" || lk == "ownerid" || lk == "email" || strings.Contains(lk, "account_id") || strings.Contains(lk, "user_id") || strings.Contains(lk, "org_id") {
			switch vv := v.(type) {
			case string:
				vv = strings.TrimSpace(vv)
				if vv != "" {
					res.IDs[vv] = true
					res.MatchedClaims = append(res.MatchedClaims, k)
				}
			case float64:
				val := strings.TrimRight(strings.TrimRight(fmt.Sprintf("%f", vv), "0"), ".")
				if val != "" {
					res.IDs[val] = true
					res.MatchedClaims = append(res.MatchedClaims, k)
				}
			}
		}
	}
	sort.Strings(res.MatchedClaims)
	return res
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
	// Body IDs intentionally NOT included for echo-rejection (path/query only).
	_ = method
	_ = body
	return ids
}

type bolaOwnerEval struct {
	Field        string
	PrimaryVal   string
	SecondaryVal string
	Identical    bool
	Verdict      Verdict
	Reason       string
}

func pickOwnerDiff(primaryBody, secondaryBody string, secondaryOwnIDs map[string]bool, reqIDs map[string]bool) (bolaOwnerEval, bool) {
	pFields := flattenJSONFields(primaryBody)
	sFields := flattenJSONFields(secondaryBody)
	// index secondary by path
	sByPath := map[string]jsonField{}
	for _, f := range sFields {
		// keep first? but sorted; use path as key
		if _, exists := sByPath[f.Path]; !exists {
			sByPath[f.Path] = f
		}
	}
	for _, pf := range pFields {
		if !ownerKeys[strings.ToLower(pf.Leaf)] {
			continue
		}
		sf, exists := sByPath[pf.Path]
		if !exists {
			continue
		}
		pv := strings.TrimSpace(pf.Value)
		sv := strings.TrimSpace(sf.Value)
		if pv == "" || sv == "" {
			continue
		}
		if sv == pv {
			// IDENTICAL owner field: do not skip.
			// Compare that value against secondary identity's own ids.
			if reqIDs[sv] {
				return bolaOwnerEval{Field: pf.Path, PrimaryVal: pv, SecondaryVal: sv, Identical: true, Verdict: VerdictRejected, Reason: fmt.Sprintf("owner field %q identical but value is an echo of requested id", pf.Path)}, true
			}
			if len(secondaryOwnIDs) > 0 && secondaryOwnIDs[sv] {
				return bolaOwnerEval{Field: pf.Path, PrimaryVal: pv, SecondaryVal: sv, Identical: true, Verdict: VerdictRejected, Reason: fmt.Sprintf("owner field %q identical and matches secondary identity's own id (secondary legitimately owns)", pf.Path)}, true
			}
			// Not in secondary own ids -> foreign owner (classic BOLA)
			if len(secondaryOwnIDs) > 0 {
				return bolaOwnerEval{Field: pf.Path, PrimaryVal: pv, SecondaryVal: sv, Identical: true, Verdict: VerdictVerified, Reason: fmt.Sprintf("owner field %q identical (%s) but not secondary identity's own id (foreign owner)", pf.Path, truncate(sv, 80))}, true
			}
			// No known secondary identity ids - cannot decide safely.
			return bolaOwnerEval{Field: pf.Path, PrimaryVal: pv, SecondaryVal: sv, Identical: true, Verdict: VerdictInconclusive, Reason: fmt.Sprintf("owner field %q identical but secondary identity id claims unavailable", pf.Path)}, true
		}
		// DIFFERING owner field.
		if len(secondaryOwnIDs) > 0 && secondaryOwnIDs[sv] {
			return bolaOwnerEval{Field: pf.Path, PrimaryVal: pv, SecondaryVal: sv, Identical: false, Verdict: VerdictRejected, Reason: fmt.Sprintf("owner field %q differs but secondary value equals secondary identity's own id (two different owned objects)", pf.Path)}, true
		}
		if reqIDs[sv] {
			return bolaOwnerEval{Field: pf.Path, PrimaryVal: pv, SecondaryVal: sv, Identical: false, Verdict: VerdictRejected, Reason: fmt.Sprintf("owner field %q differs but secondary value is an echo of requested id", pf.Path)}, true
		}
		// Differing and secondary value is foreign (or unknown identity) - treat as verified when we know identity; inconclusive if unknown.
		if len(secondaryOwnIDs) > 0 {
			return bolaOwnerEval{Field: pf.Path, PrimaryVal: pv, SecondaryVal: sv, Identical: false, Verdict: VerdictVerified, Reason: fmt.Sprintf("owner field %q differs (%s vs %s); secondary value is foreign to secondary identity", pf.Path, truncate(pv, 80), truncate(sv, 80))}, true
		}
		return bolaOwnerEval{Field: pf.Path, PrimaryVal: pv, SecondaryVal: sv, Identical: false, Verdict: VerdictInconclusive, Reason: fmt.Sprintf("owner field %q differs but secondary identity id claims unavailable", pf.Path)}, true
	}
	return bolaOwnerEval{Verdict: VerdictRejected, Reason: "no owner/tenant field found in JSON responses"}, false
}

type jsonField struct {
	Path  string
	Leaf  string
	Value string
}

func flattenJSONFields(body string) []jsonField {
	var out []jsonField
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return out
	}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch t := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t { keys = append(keys, k) }
			sort.Strings(keys)
			for _, k := range keys {
				val := t[k]
				key := k
				if prefix != "" { key = prefix + "." + k }
				switch vv := val.(type) {
				case string:
					out = append(out, jsonField{Path: key, Leaf: k, Value: vv})
				case float64:
					out = append(out, jsonField{Path: key, Leaf: k, Value: strings.TrimRight(strings.TrimRight(fmt.Sprintf("%f", vv), "0"), ".")})
				case bool:
					out = append(out, jsonField{Path: key, Leaf: k, Value: fmt.Sprintf("%v", vv)})
				}
				walk(key, val)
			}
		case []any:
			for i, it := range t {
				walk(fmt.Sprintf("%s[%d]", prefix, i), it)
			}
		}
	}
	walk("", v)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path { return out[i].Path < out[j].Path }
		return out[i].Value < out[j].Value
	})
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
	secID := jwtIDResult{IDs: map[string]bool{}}
	if sec, ok := s.vault.Get(secondaryKey); ok {
		secID = jwtClaimIDs(sec)
	}
	if len(secID.MatchedClaims) == 0 {
		res.Status = VerdictInconclusive
		res.Confidence = 0.2
		res.Reason = "secondary identity token has zero extractable identity claims; cannot prove ownership (inconclusive, never verified)"
		res.Evidence = append(res.Evidence, Evidence{Type: "bola-identity", Artifact: "no identity claims matched in secondary JWT"})
		return res, nil
	}
	reqIDs := requestedIDs(method, rawURL, body)
	ev, found := pickOwnerDiff(primary.Body, secondary.Body, secID.IDs, reqIDs)
	if !found {
		res.Status = VerdictRejected
		res.Confidence = 0.75
		res.Reason = ev.Reason
		return res, nil
	}
	res.Status = ev.Verdict
	switch ev.Verdict {
	case VerdictVerified:
		res.Confidence = 0.95
		res.Materiality = "high"
	case VerdictInconclusive:
		res.Confidence = 0.3
	default:
		res.Confidence = 0.85
	}
	res.Reason = ev.Reason
	res.Evidence = append(res.Evidence, Evidence{Type: "bola-diff", Artifact: fmt.Sprintf("field=%s primary=%s secondary=%s identical=%v claims=%s", ev.Field, ev.PrimaryVal, ev.SecondaryVal, ev.Identical, strings.Join(secID.MatchedClaims, ",")), Request: primary.Request, Response: secondary.Request})
	return res, nil
}
