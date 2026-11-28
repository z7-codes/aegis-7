package main

// Evidence-driven surface mapping. This file never crawls: every entry comes
// from traffic, task output, browser DOM, a bundle, a source map, an OpenAPI or
// GraphQL description, an HTML form, or an already-observed parameter.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// RefKind is a shape classification. It never claims what an identifier means.
type RefKind string

const (
	RefInt         RefKind = "int"
	RefUUID        RefKind = "uuid"
	RefSlug        RefKind = "slug"
	RefBase64      RefKind = "base64"
	RefHashID      RefKind = "hashid"
	RefGraphQLNode RefKind = "graphql-node-id"
	RefComposite   RefKind = "composite"
	RefOpaque      RefKind = "opaque"
)

// SurfaceClass is the observable role of a surface. "other" is used only when
// no listed class signal exists; it is scored low and never boosts a probe.
type SurfaceClass string

const (
	SurfaceClassAuth     SurfaceClass = "auth"
	SurfaceClassIdentity SurfaceClass = "identity"
	SurfaceClassObject   SurfaceClass = "object"
	SurfaceClassAdmin    SurfaceClass = "admin"
	SurfaceClassDebug    SurfaceClass = "debug"
	SurfaceClassUpload   SurfaceClass = "upload"
	SurfaceClassGraphQL  SurfaceClass = "graphql"
	SurfaceClassList     SurfaceClass = "list"
	SurfaceClassStatic   SurfaceClass = "static"
	SurfaceClassOther    SurfaceClass = "other"
)

// Param records an observed parameter and where it was seen.
type Param struct {
	Name   string `json:"name"`
	Value  string `json:"value,omitempty"`
	In     string `json:"in,omitempty"` // path|query|body|form|header|schema
	Source string `json:"source,omitempty"`
}

// ObjectRef is an identifier whose shape was classified from observation.
// Owner is copied from the identity that produced the evidence; it is never
// inferred from the value itself.
type ObjectRef struct {
	Param string  `json:"param"`
	Kind  RefKind `json:"kind"`
	Value string  `json:"value"`
	Owner string  `json:"owner,omitempty"`
}

// Surface is one deduplicated, evidence-backed request target.
type Surface struct {
	Method     string       `json:"method"`
	URL        string       `json:"url"`
	ConfirmURL string       `json:"confirm_url,omitempty"`
	Params     []Param      `json:"params,omitempty"`
	Refs       []ObjectRef  `json:"refs,omitempty"`
	Class      SurfaceClass `json:"class"`
	Score      float64      `json:"score"`
	Reasons    []string     `json:"reasons,omitempty"`
	Body       string       `json:"body,omitempty"`
	SeedIDs    []string     `json:"seed_ids,omitempty"`
	Sources    []string     `json:"sources,omitempty"`
}

// CanStateChange reports whether replaying the surface may mutate state.
func (s Surface) CanStateChange() bool {
	if s.Class == SurfaceClassStatic {
		return false
	}
	method := strings.ToUpper(strings.TrimSpace(s.Method))
	switch method {
	case httpMethodPost, httpMethodPut, httpMethodPatch, httpMethodDelete:
		return true
	}
	return strings.TrimSpace(s.Body) != ""
}

// SurfaceObservation is one piece of already-collected evidence. Text may hold
// a DOM dump, bundle source, source map, OpenAPI body, introspection body, or
// any other task output that legitimately came from the engagement.
type SurfaceObservation struct {
	ID              string            `json:"id,omitempty"`
	SeedID          string            `json:"seed_id,omitempty"`
	Source          string            `json:"source,omitempty"`
	Identity        string            `json:"identity,omitempty"`
	Method          string            `json:"method,omitempty"`
	URL             string            `json:"url,omitempty"`
	ConfirmURL      string            `json:"confirm_url,omitempty"`
	Status          int               `json:"status,omitempty"`
	Text            string            `json:"text,omitempty"`
	RequestBody     string            `json:"request_body,omitempty"`
	ResponseBody    string            `json:"response_body,omitempty"`
	Params          []Param           `json:"params,omitempty"`
	RequestHeaders  map[string]string `json:"request_headers,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
}

const (
	httpMethodGet     = "GET"
	httpMethodPost    = "POST"
	httpMethodPut     = "PUT"
	httpMethodPatch   = "PATCH"
	httpMethodDelete  = "DELETE"
	httpMethodHead    = "HEAD"
	httpMethodOptions = "OPTIONS"
)

var (
	refUUIDRE         = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	refIntRE          = regexp.MustCompile(`^\d{1,12}$`)
	refSlugRE         = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)+$`)
	refB64RE          = regexp.MustCompile(`^[A-Za-z0-9+/]{16,}={0,2}$`)
	refHashRE         = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	refNodeRE         = regexp.MustCompile(`^[A-Za-z0-9_-]{16,}:[A-Za-z0-9_-]{4,}$`)
	refParamRE        = regexp.MustCompile(`(?i)(?:^|[_-])(?:id|ids|uuid|guid|key|node|nodeid|globalid|ref|slug|hash)(?:$|[_-])`)
	routeLitRE        = regexp.MustCompile("(?:\"(?:https?://[^\"\\s]+|/[^\"\\s]*)\"|'(?:https?://[^'\\s]+|/[^'\\s]*)'|`(?:https?://[^`\\s]+|/[^`\\s]*)`)")
	fetchCallRE       = regexp.MustCompile("(?i)(?:fetch|axios(?:\\.(?:get|post|put|patch|delete))?)\\s*\\(\\s*[\"'`]([^\"'`]+)[\"'`]")
	gqlOpRE           = regexp.MustCompile(`(?i)\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	formActionRE      = regexp.MustCompile(`(?is)<form[^>]*\baction\s*=\s*["']([^"']+)["'][^>]*>`)
	formInputRE       = regexp.MustCompile(`(?is)<(?:input|select|textarea)[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>`)
	noiseKeyRE        = regexp.MustCompile(`(?i)(?:timestamp|created_?at|updated_?at|nonce|csrf|request_?id|requestid|trace_?id|session|token|analytics|tracking|utm_|ad_|advert|expire|iat|exp)`)
	staticRE          = regexp.MustCompile(`(?i)(?:\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf)(?:$|\?)|^/(?:static|assets|favicon|robots|sitemap)(?:/|$))`)
	marketingRE       = regexp.MustCompile(`(?i)(?:utm_|campaign|tracking|analytics|advert|marketing|pixel|beacon)`)
	lowValueRE        = regexp.MustCompile(`(?i)(?:^|/)(?:healthz?|version|changelog|favicon\.ico|robots\.txt|sitemap\.xml)(?:$|[/?])`)
	objectPathRE      = regexp.MustCompile(`(?i)(?:/|^|_|-)(?:documents?|invoices?|orders?|profiles?|users?|accounts?|tenants?|resources?|objects?|reports?|items?|tickets?|bookings?)(?:/|_|-|$)`)
	identityRE        = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:auth|login|logout|session|token|identity|me|profile|user|account|password|credential|register)(?:[^a-z]|$)`)
	adminRE           = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:admin|internal|manage|management|staff|privileged)(?:[^a-z]|$)`)
	debugRE           = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:debug|actuator|swagger|openapi|graphiql|introspection)(?:[^a-z]|$)|/__debug`)
	uploadRE          = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:upload|file|attachment|multipart)(?:[^a-z]|$)`)
	gqlRE             = regexp.MustCompile(`(?i)(?:/graphql\b|__schema|introspection|\b(?:query|mutation|subscription)\s+[A-Za-z_])`)
	privilegedParamRE = regexp.MustCompile(`(?i)(?:^|[_-])(?:role|permission|scope|tenant|owner|is_?admin|admin|privileged|email)(?:$|[_-])`)
)

// ClassifyRef uses shape only. It does not decide whether the identifier is
// sensitive, owned by anyone, or guessable.
func ClassifyRef(value string) RefKind {
	v := strings.TrimSpace(value)
	switch {
	case refUUIDRE.MatchString(v):
		return RefUUID
	case refIntRE.MatchString(v):
		return RefInt
	case refNodeRE.MatchString(v):
		return RefGraphQLNode
	case refB64RE.MatchString(v) && strings.ContainsAny(v, "+/="):
		return RefBase64
	case refHashRE.MatchString(v):
		return RefHashID
	case refB64RE.MatchString(v):
		return RefBase64
	case refSlugRE.MatchString(v):
		return RefSlug
	case strings.Contains(v, ":") || (strings.Count(v, "-") >= 2 && !refUUIDRE.MatchString(v)):
		return RefComposite
	default:
		return RefOpaque
	}
}

// BuildSurfaceMap turns collected evidence into a deterministic, ranked set of
// surfaces. The same observations always produce the same map.
func BuildSurfaceMap(observations []SurfaceObservation) []Surface {
	byKey := map[string]*Surface{}
	for _, obs := range observations {
		for _, sig := range observationsToSurfaces(obs) {
			key := strings.ToUpper(sig.Method) + "|" + canonicalSurfaceURL(sig.URL) + "|" + surfaceBodyHash(sig.Body)
			existing := byKey[key]
			if existing == nil {
				copySig := sig
				copySig.Params = append([]Param(nil), sig.Params...)
				copySig.Refs = append([]ObjectRef(nil), sig.Refs...)
				copySig.Reasons = append([]string(nil), sig.Reasons...)
				copySig.SeedIDs = append([]string(nil), sig.SeedIDs...)
				copySig.Sources = append([]string(nil), sig.Sources...)
				byKey[key] = &copySig
				continue
			}
			existing.Params = mergeParams(existing.Params, sig.Params)
			existing.Refs = mergeRefs(existing.Refs, sig.Refs)
			existing.Reasons = mergeStrings(existing.Reasons, sig.Reasons)
			existing.SeedIDs = mergeStrings(existing.SeedIDs, sig.SeedIDs)
			existing.Sources = mergeStrings(existing.Sources, sig.Sources)
			if existing.Body == "" {
				existing.Body = sig.Body
			}
			if existing.Method == "" {
				existing.Method = sig.Method
			}
		}
	}
	out := make([]Surface, 0, len(byKey))
	for _, s := range byKey {
		normalizeSurface(s)
		ComputeSurfaceScore(s)
		out = append(out, *s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		left := out[i].Method + out[i].URL + strings.Join(out[i].SeedIDs, ",")
		right := out[j].Method + out[j].URL + strings.Join(out[j].SeedIDs, ",")
		return left < right
	})
	return out
}

func observationsToSurfaces(obs SurfaceObservation) []Surface {
	out := []Surface{}
	candidates := []struct {
		method, url, body, text string
		params                  []Param
	}{
		{method: obs.Method, url: obs.URL, body: obs.RequestBody, text: obs.Text, params: obs.Params},
	}
	if obs.Text != "" {
		for _, raw := range extractRouteLiterals(obs.Text) {
			candidates = append(candidates, struct {
				method, url, body, text string
				params                  []Param
			}{url: raw, text: obs.Text})
		}
	}
	if strings.Contains(obs.Text, "sourcesContent") {
		var sm struct {
			SourcesContent []string `json:"sourcesContent"`
		}
		if json.Unmarshal([]byte(obs.Text), &sm) == nil {
			for _, content := range sm.SourcesContent {
				for _, raw := range extractRouteLiterals(content) {
					candidates = append(candidates, struct {
						method, url, body, text string
						params                  []Param
					}{url: raw, text: content})
				}
			}
		}
	}
	if openapi := extractOpenAPISurfaces(obs.Text); len(openapi) > 0 {
		out = append(out, openapi...)
	}
	if forms := extractFormSurfaces(obs.Text); len(forms) > 0 {
		out = append(out, forms...)
	}

	for _, cand := range candidates {
		method := strings.ToUpper(strings.TrimSpace(cand.method))
		if method == "" {
			method = httpMethodGet
		}
		rawURL := strings.TrimSpace(cand.url)
		if rawURL == "" {
			continue
		}
		full, hostOK := surfaceAbsoluteURL(rawURL)
		if !hostOK {
			continue
		}
		s := Surface{
			Method:     method,
			URL:        full,
			ConfirmURL: strings.TrimSpace(obs.ConfirmURL),
			Body:       strings.TrimSpace(cand.body),
			Params:     append([]Param(nil), cand.params...),
			Sources:    []string{},
		}
		if strings.TrimSpace(obs.ID) != "" {
			s.Sources = append(s.Sources, obs.Source+"#"+obs.ID)
		} else if strings.TrimSpace(obs.Source) != "" {
			s.Sources = append(s.Sources, obs.Source)
		}
		if strings.TrimSpace(obs.SeedID) != "" {
			s.SeedIDs = append(s.SeedIDs, obs.SeedID)
		}
		if strings.TrimSpace(cand.text) != "" {
			for _, op := range gqlOpRE.FindAllStringSubmatch(cand.text, -1) {
				if len(op) == 3 {
					s.Params = append(s.Params, Param{Name: op[2], In: "operation", Source: obs.Source})
					s.Reasons = append(s.Reasons, "graphql-operation:"+op[2])
				}
			}
		}
		s.Params = append(s.Params, surfaceURLParams(full, obs.Source)...)
		s.Params = append(s.Params, surfaceBodyParams(s.Body, obs.Source)...)
		s.Params = append(s.Params, surfaceSchemaParams(obs.ResponseBody, obs.Source)...)
		if strings.TrimSpace(obs.ResponseBody) != "" {
			s.Reasons = append(s.Reasons, "response-shape-observed")
		}
		s.Refs = surfaceRefs(s, obs.Identity)
		normalizeSurface(&s)
		out = append(out, s)
	}
	return out
}

func surfaceAbsoluteURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 4096 || strings.ContainsAny(raw, "\r\n\x00") {
		return "", false
	}
	if strings.HasPrefix(raw, "/") {
		// Relative route literals are recorded for planning with a sentinel
		// host; the scope gate rejects them if anyone tries to replay them.
		return "http://surface.invalid" + raw, true
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", false
	}
	u.Fragment = ""
	return u.String(), true
}

func canonicalSurfaceURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	values := u.Query()
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+strings.Join(values[k], ","))
	}
	u.RawQuery = strings.Join(parts, "&")
	return u.String()
}

func surfaceBodyHash(body string) string {
	if strings.TrimSpace(body) == "" {
		return "-"
	}
	sum := sha256.Sum256(bodyShaper([]byte(body)))
	return hex.EncodeToString(sum[:4])
}

func bodyShaper(b []byte) []byte {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return b
	}
	shaped := shapeValue(v)
	out, err := json.Marshal(shaped)
	if err != nil {
		return b
	}
	return out
}

func extractRouteLiterals(text string) []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if !strings.HasPrefix(v, "/") || len(v) < 2 || len(v) > 512 || seen[v] {
			return
		}
		if strings.ContainsAny(v, "\r\n\x00 `") {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, m := range fetchCallRE.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range routeLitRE.FindAllString(text, -1) {
		add(strings.Trim(m, "\"'`"))
	}
	sort.Strings(out)
	return out
}

func extractOpenAPISurfaces(text string) []Surface {
	if !strings.Contains(text, "\"paths\"") {
		return nil
	}
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if json.Unmarshal([]byte(text), &doc) != nil {
		return nil
	}
	pathNames := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		pathNames = append(pathNames, p)
	}
	sort.Strings(pathNames)
	out := []Surface{}
	for _, p := range pathNames {
		verbs := doc.Paths[p]
		verbNames := make([]string, 0, len(verbs))
		for verb := range verbs {
			verbNames = append(verbNames, verb)
		}
		sort.Strings(verbNames)
		for _, verb := range verbNames {
			method := strings.ToUpper(verb)
			switch method {
			case httpMethodGet, httpMethodPost, httpMethodPut, httpMethodPatch, httpMethodDelete:
			default:
				continue
			}
			params := []Param{}
			for _, name := range pathPlaceholders(p) {
				params = append(params, Param{Name: name, In: "path", Source: "openapi"})
			}
			var operation struct {
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							Properties map[string]json.RawMessage `json:"properties"`
						} `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
			}
			if json.Unmarshal(verbs[verb], &operation) == nil {
				contentKeys := make([]string, 0, len(operation.RequestBody.Content))
				for k := range operation.RequestBody.Content {
					contentKeys = append(contentKeys, k)
				}
				sort.Strings(contentKeys)
				for _, k := range contentKeys {
					props := operation.RequestBody.Content[k].Schema.Properties
					names := make([]string, 0, len(props))
					for name := range props {
						names = append(names, name)
					}
					sort.Strings(names)
					for _, name := range names {
						params = append(params, Param{Name: name, In: "schema", Source: "openapi"})
					}
				}
			}
			full, ok := surfaceAbsoluteURL("http://surface.invalid" + p)
			if !ok {
				continue
			}
			s := Surface{Method: method, URL: full, Params: params, Sources: []string{"openapi"},
				Reasons: []string{"openapi-path:" + p}}
			s.Refs = surfaceRefs(s, "")
			out = append(out, s)
		}
	}
	return out
}

func pathPlaceholders(p string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, seg := range strings.Split(p, "/") {
		name := strings.Trim(seg, "{}")
		if name == seg || name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func extractFormSurfaces(text string) []Surface {
	out := []Surface{}
	for _, m := range formActionRE.FindAllStringSubmatch(text, -1) {
		full, ok := surfaceAbsoluteURL(m[1])
		if !ok {
			continue
		}
		params := []Param{}
		for _, input := range formInputRE.FindAllStringSubmatch(m[0], -1) {
			params = append(params, Param{Name: input[1], In: "form", Source: "html-form"})
		}
		sort.SliceStable(params, func(i, j int) bool { return params[i].Name < params[j].Name })
		s := Surface{Method: httpMethodPost, URL: full, Params: params, Sources: []string{"html-form"},
			Reasons: []string{"html-form"}}
		s.Refs = surfaceRefs(s, "")
		out = append(out, s)
	}
	return out
}

func surfaceURLParams(raw string, source string) []Param {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	out := []Param{}
	for key, values := range u.Query() {
		value := ""
		if len(values) > 0 {
			value = values[0]
		}
		out = append(out, Param{Name: key, Value: value, In: "query", Source: source})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func surfaceBodyParams(body, source string) []Param {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	var values map[string]any
	if json.Unmarshal([]byte(body), &values) != nil {
		return nil
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]Param, 0, len(names))
	for _, name := range names {
		out = append(out, Param{Name: name, In: "body", Source: source})
	}
	return out
}

func surfaceSchemaParams(body, source string) []Param {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	var values any
	if json.Unmarshal([]byte(body), &values) != nil {
		return nil
	}
	names := map[string]bool{}
	collectFieldNames(values, names, 0)
	sorted := make([]string, 0, len(names))
	for name := range names {
		if noiseKeyRE.MatchString(name) {
			continue
		}
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	out := make([]Param, 0, len(sorted))
	for _, name := range sorted {
		out = append(out, Param{Name: name, In: "schema", Source: source})
	}
	return out
}

func collectFieldNames(v any, out map[string]bool, depth int) {
	if depth > 12 {
		return
	}
	switch typed := v.(type) {
	case map[string]any:
		for k, value := range typed {
			out[k] = true
			collectFieldNames(value, out, depth+1)
		}
	case []any:
		for _, value := range typed {
			collectFieldNames(value, out, depth+1)
		}
	}
}

func surfaceRefs(s Surface, owner string) []ObjectRef {
	seen := map[string]bool{}
	out := []ObjectRef{}
	add := func(param, value string) {
		value = strings.TrimSpace(value)
		if value == "" || value == "-" || seen[value] {
			return
		}
		if value == "true" || value == "false" || refNodeRE.MatchString(value) || refUUIDRE.MatchString(value) ||
			refIntRE.MatchString(value) || refB64RE.MatchString(value) || refHashRE.MatchString(value) ||
			refSlugRE.MatchString(value) || strings.Contains(value, ":") || strings.Count(value, "-") >= 2 {
			seen[value] = true
			out = append(out, ObjectRef{Param: param, Kind: ClassifyRef(value), Value: value, Owner: owner})
		}
	}
	u, err := url.Parse(s.URL)
	if err == nil {
		for _, seg := range strings.Split(u.Path, "/") {
			seg = strings.TrimSpace(seg)
			if seg == "" || strings.ContainsAny(seg, "{}") {
				continue
			}
			if refParamRE.MatchString(seg) || ClassifyRef(seg) == RefUUID || ClassifyRef(seg) == RefInt {
				add("path", seg)
			}
		}
		for key, values := range u.Query() {
			if refParamRE.MatchString(key) && len(values) > 0 {
				add(key, values[0])
			}
		}
	}
	for _, p := range s.Params {
		if p.In == "path" || p.In == "query" || p.In == "body" || p.In == "form" {
			if refParamRE.MatchString(p.Name) || ClassifyRef(p.Value) == RefUUID {
				add(p.Name, p.Value)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		return out[i].Param < out[j].Param
	})
	return out
}

func normalizeSurface(s *Surface) {
	s.Method = strings.ToUpper(strings.TrimSpace(s.Method))
	if s.Method == "" {
		s.Method = httpMethodGet
	}
	s.URL = strings.TrimSpace(s.URL)
	s.Body = strings.TrimSpace(s.Body)
	s.Sources = mergeStrings(nil, s.Sources)
	s.SeedIDs = mergeStrings(nil, s.SeedIDs)
	s.Reasons = mergeStrings(nil, s.Reasons)
	s.Params = mergeParams(nil, s.Params)
	s.Refs = mergeRefs(nil, s.Refs)
}

func mergeParams(dst, src []Param) []Param {
	seen := map[string]bool{}
	out := append([]Param(nil), dst...)
	for _, p := range out {
		seen[p.Name+"|"+p.In+"|"+p.Value] = true
	}
	for _, p := range src {
		key := p.Name + "|" + p.In + "|" + p.Value
		if p.Name == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].In != out[j].In {
			return out[i].In < out[j].In
		}
		return out[i].Value < out[j].Value
	})
	return out
}

func mergeRefs(dst, src []ObjectRef) []ObjectRef {
	seen := map[string]bool{}
	out := append([]ObjectRef(nil), dst...)
	for _, r := range out {
		seen[r.Value+"|"+r.Owner] = true
	}
	for _, r := range src {
		key := r.Value + "|" + r.Owner
		if r.Value == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		return out[i].Owner < out[j].Owner
	})
	return out
}

func mergeStrings(dst, src []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(dst)+len(src))
	for _, value := range append(append([]string(nil), dst...), src...) {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// ComputeSurfaceScore derives a deterministic 0..1 score and records every
// contributing signal. It is safe to call repeatedly on the same surface.
func ComputeSurfaceScore(s *Surface) {
	if s == nil {
		return
	}
	normalizeSurface(s)
	score := 0.08
	reasons := []string{"base:0.08"}

	lower := strings.ToLower(s.Method + " " + s.URL + " " + s.Body)
	class := classifySurface(s, lower)
	s.Class = class
	switch class {
	case SurfaceClassAuth:
		score += 0.12
		reasons = append(reasons, "class:auth:+0.12")
	case SurfaceClassIdentity:
		score += 0.16
		reasons = append(reasons, "class:identity:+0.16")
	case SurfaceClassObject:
		score += 0.20
		reasons = append(reasons, "class:object:+0.20")
	case SurfaceClassAdmin:
		score += 0.18
		reasons = append(reasons, "class:admin:+0.18")
	case SurfaceClassDebug:
		score += 0.12
		reasons = append(reasons, "class:debug:+0.12")
	case SurfaceClassUpload:
		score += 0.10
		reasons = append(reasons, "class:upload:+0.10")
	case SurfaceClassGraphQL:
		score += 0.14
		reasons = append(reasons, "class:graphql:+0.14")
	case SurfaceClassList:
		score += 0.06
		reasons = append(reasons, "class:list:+0.06")
	case SurfaceClassStatic:
		score -= 0.40
		reasons = append(reasons, "class:static:-0.40")
	default:
		reasons = append(reasons, "class:other:+0")
	}
	if len(s.Refs) > 0 {
		bonus := math.Min(0.18, 0.06+0.04*float64(len(s.Refs)))
		score += bonus
		reasons = append(reasons, fmt.Sprintf("object-refs:%d:+%.2f", len(s.Refs), bonus))
	}
	if class == SurfaceClassList && len(s.Refs) > 0 {
		score += 0.06
		reasons = append(reasons, "list-with-refs:+0.06")
	}
	for _, p := range s.Params {
		if privilegedParamRE.MatchString(p.Name) {
			score += 0.05
			reasons = append(reasons, "privileged-param:"+p.Name+":+0.05")
			break
		}
	}
	if s.Body != "" {
		score += 0.04
		reasons = append(reasons, "observed-write-body:+0.04")
	}
	if s.CanStateChange() && class != SurfaceClassStatic {
		score += 0.04
		reasons = append(reasons, "state-change-capable:+0.04")
	}
	if marketingRE.MatchString(lower) {
		score -= 0.30
		reasons = append(reasons, "tracking-or-marketing:-0.30")
	}
	if lowValueRE.MatchString(lower) {
		score -= 0.24
		reasons = append(reasons, "low-value-reference-data:-0.24")
	}
	if len(s.Sources) > 1 {
		score += 0.02
		reasons = append(reasons, "multi-source-evidence:+0.02")
	}
	score = math.Round(math.Max(0, math.Min(1, score))*10000) / 10000
	s.Score = score
	s.Reasons = mergeStrings(nil, append(reasons, fmt.Sprintf("total:%.4f", score)))
}

func classifySurface(s *Surface, lower string) SurfaceClass {
	url := strings.ToLower(s.URL)
	switch {
	case staticRE.MatchString(url) || strings.Contains(lower, "sourceMappingURL"):
		return SurfaceClassStatic
	case gqlRE.MatchString(lower):
		return SurfaceClassGraphQL
	case adminRE.MatchString(lower):
		return SurfaceClassAdmin
	case debugRE.MatchString(lower):
		return SurfaceClassDebug
	case uploadRE.MatchString(lower):
		return SurfaceClassUpload
	case identityRE.MatchString(lower):
		return SurfaceClassIdentity
	case len(s.Refs) > 0 && objectPathRE.MatchString(url):
		return SurfaceClassObject
	case objectPathRE.MatchString(url) && strings.EqualFold(s.Method, httpMethodGet):
		return SurfaceClassList
	case strings.EqualFold(s.Method, httpMethodGet) && strings.Contains(url, "/api/"):
		return SurfaceClassList
	default:
		return SurfaceClassOther
	}
}

func shapeValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, value := range typed {
			if noiseKeyRE.MatchString(k) {
				continue
			}
			out[k] = shapeValue(value)
		}
		return out
	case []any:
		out := make([]any, 0, len(typed))
		for _, value := range typed {
			out = append(out, shapeValue(value))
		}
		sort.SliceStable(out, func(i, j int) bool {
			a, _ := json.Marshal(out[i])
			b, _ := json.Marshal(out[j])
			return string(a) < string(b)
		})
		return out
	case string:
		return "#string"
	case bool:
		return "#bool"
	case float64:
		return "#number"
	case json.Number:
		return "#number"
	case nil:
		return "#null"
	default:
		return "#string"
	}
}
