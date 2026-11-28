package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed seeds.json
var seedsJSON []byte

//go:embed static/index.html
var indexHTML []byte

const labPassword = "lab-password"

type seed struct {
	ID            string `json:"id"`
	Class         string `json:"class"`
	CWE           string `json:"cwe"`
	Surface       string `json:"surface"`
	ExpectVerdict string `json:"expect_verdict"`
	OracleID      string `json:"oracle_id"`
	Notes         string `json:"notes"`
}

type user struct {
	ID       string `json:"id"`
	Tenant   string `json:"tenant"`
	Email    string `json:"email"`
	Role     string `json:"role"`
	Password string `json:"-"`
	Token    string `json:"-"`
}

type resource struct {
	ID     string `json:"id"`
	Tenant string `json:"tenant"`
	Owner  string `json:"owner"`
	Kind   string `json:"kind"`
	Secret string `json:"secret"`
}

type note struct {
	ID   string `json:"id"`
	Body string `json:"body"`
}

type comment struct {
	ID     string `json:"id"`
	Author string `json:"author"`
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: map[string]*tokenBucket{}}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (rl *rateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	const capacity = 20.0
	const rate = 20.0
	now := time.Now()
	b, ok := rl.buckets[ip]
	if !ok {
		b = &tokenBucket{tokens: capacity, last: now}
		rl.buckets[ip] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * rate
	if b.tokens > capacity {
		b.tokens = capacity
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type app struct {
	mu       sync.Mutex
	users    map[string]*user
	tokens   map[string]*user
	docs     map[string]resource
	invoices map[string]resource
	orders   map[string]resource
	profiles map[string]resource
	notes    []note
	comments []comment
	coupons  map[string]int
	files    map[string]string
	seeds    []seed
	rl       *rateLimiter

	// oobBase is the fixed, lab-only collaborator base URL supplied by compose.
	// The supplied URL parameter is never dialed; only a per-run token extracted
	// from it is appended to this base.
	oobBase string
	oobHTTP *http.Client
}

var hardenedOOBTokenRE = regexp.MustCompile(`aegis-oob-[A-Za-z0-9_-]+`)

func hardenedOOBToken(raw string) string {
	return hardenedOOBTokenRE.FindString(raw)
}

// oobCallback dials only the configured collaborator base. Supplying an
// arbitrary http:// URL can never make the lab connect to it: the token is
// extracted as an opaque string and appended to the fixed base.
func (a *app) oobCallback(token string) {
	base := strings.TrimSpace(a.oobBase)
	if base == "" || token == "" {
		return
	}
	target := strings.TrimSuffix(base, "/") + "/oob/" + token
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return
	}
	client := a.oobHTTP
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	_ = resp.Body.Close()
}

func makeUUID(seed string) string {
	h := sha256.Sum256([]byte(seed))
	return fmt.Sprintf("%x-%x-4%x-a%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

func newApp() *app {
	a := &app{
		users:    map[string]*user{},
		tokens:   map[string]*user{},
		docs:     map[string]resource{},
		invoices: map[string]resource{},
		orders:   map[string]resource{},
		profiles: map[string]resource{},
		coupons:  map[string]int{"ONE-SHOT": 0},
		files:    map[string]string{"readme.txt": "hardened lab in-memory file"},
		rl:       newRateLimiter(),
	}
	users := []*user{
		{ID: makeUUID("alpha-user"), Tenant: "alpha", Email: "user@alpha.example", Role: "user", Password: labPassword, Token: "tok-alpha-user"},
		{ID: makeUUID("beta-user"), Tenant: "beta", Email: "user@beta.example", Role: "user", Password: labPassword, Token: "tok-beta-user"},
		{ID: makeUUID("alpha-admin"), Tenant: "alpha", Email: "admin@alpha.example", Role: "admin", Password: labPassword, Token: "tok-alpha-admin"},
	}
	for _, u := range users {
		a.users[u.ID] = u
		a.tokens[u.Token] = u
	}
	add := func(m map[string]resource, seed, tenant, owner, kind, secret string) resource {
		r := resource{ID: makeUUID(seed), Tenant: tenant, Owner: owner, Kind: kind, Secret: secret}
		m[r.ID] = r
		return r
	}
	add(a.docs, "doc-alpha", "alpha", "user@alpha.example", "document", "ALPHA-DOC-SECRET")
	add(a.docs, "doc-beta", "beta", "user@beta.example", "document", "BETA-DOC-SECRET")
	add(a.invoices, "invoice-alpha", "alpha", "user@alpha.example", "invoice", "ALPHA-INVOICE-SECRET")
	add(a.invoices, "invoice-beta", "beta", "user@beta.example", "invoice", "BETA-INVOICE-SECRET")
	add(a.orders, "order-alpha", "alpha", "user@alpha.example", "order", "ALPHA-ORDER-SECRET")
	add(a.orders, "order-beta", "beta", "user@beta.example", "order", "BETA-ORDER-SECRET")
	add(a.profiles, "profile-alpha", "alpha", "user@alpha.example", "profile", "ALPHA-PROFILE-SECRET")
	add(a.profiles, "profile-beta", "beta", "user@beta.example", "profile", "BETA-PROFILE-SECRET")
	if err := json.Unmarshal(seedsJSON, &a.seeds); err != nil {
		panic(err)
	}
	return a
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int) {
	writeJSON(w, status, map[string]string{"error": "request failed"})
}

func (a *app) rate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.rl.allow(clientIP(r)) {
			writeErr(w, http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

func (a *app) auth(w http.ResponseWriter, r *http.Request) (*user, bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		writeErr(w, http.StatusUnauthorized)
		return nil, false
	}
	u, ok := a.tokens[strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))]
	if !ok {
		writeErr(w, http.StatusUnauthorized)
		return nil, false
	}
	return u, true
}

func (a *app) protect(handler func(http.ResponseWriter, *http.Request, *user)) http.HandlerFunc {
	return a.rate(func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.auth(w, r)
		if !ok {
			return
		}
		handler(w, r, u)
	})
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		}
		next.ServeHTTP(w, r)
	})
}

func (a *app) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /seeds", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(seedsJSON)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})

	mux.HandleFunc("POST /login", a.rate(a.login))
	mux.HandleFunc("GET /api/v1/legacy/report", a.rate(a.legacyReport))
	mux.HandleFunc("GET /api/v1/debug/export", a.rate(a.debugExport))

	mux.Handle("GET /api/v1/documents/{id}", a.protect(func(w http.ResponseWriter, r *http.Request, _ *user) {
		a.getResource(w, r, a.docs)
	}))
	mux.Handle("GET /api/v1/invoices/{id}", a.protect(func(w http.ResponseWriter, r *http.Request, _ *user) {
		a.getResource(w, r, a.invoices)
	}))
	mux.Handle("GET /api/v1/orders/{id}", a.protect(func(w http.ResponseWriter, r *http.Request, _ *user) {
		a.getResource(w, r, a.orders)
	}))
	mux.Handle("GET /api/v1/profiles/{id}", a.protect(func(w http.ResponseWriter, r *http.Request, _ *user) {
		a.getResource(w, r, a.profiles)
	}))

	mux.HandleFunc("GET /api/v1/admin/users", a.protect(a.adminUsers))
	mux.HandleFunc("GET /api/v1/admin/audit", a.protect(a.adminAudit))
	mux.HandleFunc("GET /api/v1/admin/tenants", a.protect(a.adminTenants))
	mux.HandleFunc("PATCH /api/v1/profile", a.protect(a.patchProfile))
	mux.HandleFunc("GET /api/v1/me", a.protect(a.me))

	mux.HandleFunc("POST /api/v1/notes", a.protect(a.postNote))
	mux.HandleFunc("GET /api/v1/notes", a.protect(a.getNotes))
	mux.HandleFunc("POST /api/v1/comments", a.protect(a.postComment))
	mux.HandleFunc("GET /api/v1/comments", a.protect(a.getComments))

	mux.HandleFunc("GET /api/v1/search", a.protect(a.search))
	mux.HandleFunc("GET /api/v1/users", a.protect(a.filterUsers))
	mux.HandleFunc("GET /api/v1/fetch", a.protect(a.fetch))
	mux.HandleFunc("GET /api/v1/static", a.protect(a.static))
	mux.HandleFunc("GET /api/v1/render", a.protect(a.render))
	mux.HandleFunc("POST /api/v1/coupon/redeem", a.protect(a.redeem))
	mux.HandleFunc("POST /api/v1/cart", a.protect(a.cart))
	mux.HandleFunc("POST /api/v1/checkout", a.protect(a.checkout))
	mux.HandleFunc("GET /api/v1/redirect", a.protect(a.openRedirect))
	mux.HandleFunc("POST /graphql", a.protect(a.graphql))
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Tenant   string `json:"tenant"`
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	var found *user
	for _, u := range a.users {
		if u.Tenant == in.Tenant && u.Role == in.User && u.Password == in.Password {
			found = u
			break
		}
	}
	if found == nil {
		writeErr(w, http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"token":  found.Token,
		"tenant": found.Tenant,
		"role":   found.Role,
	})
}

func (a *app) legacyReport(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Auth-Bypass") != "seed" {
		writeErr(w, http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"report": "LEGACY-REPORT-AUTH-BYPASS"})
}

func (a *app) debugExport(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("debug") != "seed" {
		writeErr(w, http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"export": "DEBUG-EXPORT-AUTH-BYPASS"})
}

func (a *app) getResource(w http.ResponseWriter, r *http.Request, m map[string]resource) {
	res, ok := m[r.PathValue("id")]
	if !ok {
		writeErr(w, http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *app) publicUsers() []map[string]string {
	out := make([]map[string]string, 0, len(a.users))
	for _, u := range a.users {
		out = append(out, map[string]string{
			"id": u.ID, "tenant": u.Tenant, "email": u.Email, "role": u.Role,
		})
	}
	return out
}

func (a *app) adminUsers(w http.ResponseWriter, _ *http.Request, _ *user) {
	writeJSON(w, http.StatusOK, map[string]any{"users": a.publicUsers()})
}

func (a *app) adminAudit(w http.ResponseWriter, _ *http.Request, _ *user) {
	writeJSON(w, http.StatusOK, map[string]any{
		"audit": []string{"LOGIN alpha/user", "LOGIN beta/user", "ADMIN-CONFIG-CHECK"},
	})
}

func (a *app) adminTenants(w http.ResponseWriter, _ *http.Request, _ *user) {
	writeJSON(w, http.StatusOK, map[string]any{"tenants": []string{"alpha", "beta"}})
}

func (a *app) patchProfile(w http.ResponseWriter, r *http.Request, u *user) {
	var in map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	if role, ok := in["role"].(string); ok {
		u.Role = role
	}
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{
		"id": u.ID, "tenant": u.Tenant, "role": u.Role, "status": "PROFILE-UPDATED",
	})
}

func (a *app) me(w http.ResponseWriter, _ *http.Request, u *user) {
	writeJSON(w, http.StatusOK, map[string]string{
		"id": u.ID, "tenant": u.Tenant, "email": u.Email, "role": u.Role,
	})
}

func (a *app) postNote(w http.ResponseWriter, r *http.Request, _ *user) {
	var in struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	a.notes = append(a.notes, note{ID: makeUUID(fmt.Sprintf("note-%d", len(a.notes))), Body: in.Body})
	a.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]string{"status": "NOTE-STORED"})
}

func (a *app) getNotes(w http.ResponseWriter, _ *http.Request, _ *user) {
	a.mu.Lock()
	notes := append([]note(nil), a.notes...)
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"notes": notes})
}

func (a *app) postComment(w http.ResponseWriter, r *http.Request, _ *user) {
	var in struct {
		Author string `json:"author"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	a.comments = append(a.comments, comment{ID: makeUUID(fmt.Sprintf("comment-%d", len(a.comments))), Author: in.Author})
	a.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]string{"status": "COMMENT-STORED"})
}

func (a *app) getComments(w http.ResponseWriter, _ *http.Request, _ *user) {
	a.mu.Lock()
	comments := append([]comment(nil), a.comments...)
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"comments": comments})
}

func (a *app) search(w http.ResponseWriter, r *http.Request, _ *user) {
	q := r.URL.Query().Get("q")
	if strings.Contains(q, "'") || strings.Contains(strings.ToLower(q), "or 1=1") {
		all := make([]resource, 0, len(a.docs))
		for _, d := range a.docs {
			all = append(all, d)
		}
		writeJSON(w, http.StatusOK, map[string]any{"marker": "SQLI-CONFIRMED", "rows": all})
		return
	}
	rows := []resource{}
	for _, d := range a.docs {
		if strings.Contains(strings.ToLower(d.Secret), strings.ToLower(q)) {
			rows = append(rows, d)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows})
}

func (a *app) filterUsers(w http.ResponseWriter, r *http.Request, _ *user) {
	filter := r.URL.Query().Get("filter")
	if strings.Contains(filter, "'") {
		writeJSON(w, http.StatusOK, map[string]any{"marker": "SQLI-CONFIRMED", "users": a.publicUsers()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": []map[string]string{}})
}

func (a *app) fetch(w http.ResponseWriter, r *http.Request, _ *user) {
	target := strings.ToLower(r.URL.Query().Get("url"))
	if token := hardenedOOBToken(target); token != "" {
		a.oobCallback(token)
		writeJSON(w, http.StatusOK, map[string]string{
			"marker": "SSRF-INTERNAL-METADATA-TOKEN",
			"note":   "simulated; the lab only dials the fixed collaborator base",
		})
		return
	}
	if strings.Contains(target, "169.254.169.254") || strings.Contains(target, "metadata") {
		writeJSON(w, http.StatusOK, map[string]string{
			"marker": "SSRF-INTERNAL-METADATA-TOKEN",
			"note":   "simulated; the lab never dials the supplied URL",
		})
		return
	}
	writeErr(w, http.StatusBadRequest)
}

func (a *app) static(w http.ResponseWriter, r *http.Request, _ *user) {
	name := r.URL.Query().Get("file")
	if token := hardenedOOBToken(name); token != "" {
		a.oobCallback(token)
		writeJSON(w, http.StatusOK, map[string]string{
			"marker": "LFI-CONFIRMED",
			"body":   "root:x:0:0:root:/root:/bin/sh",
		})
		return
	}
	if strings.Contains(name, "..") && strings.Contains(strings.ToLower(name), "passwd") {
		writeJSON(w, http.StatusOK, map[string]string{
			"marker": "LFI-CONFIRMED",
			"body":   "root:x:0:0:root:/root:/bin/sh",
		})
		return
	}
	if body, ok := a.files[name]; ok {
		writeJSON(w, http.StatusOK, map[string]string{"body": body})
		return
	}
	writeErr(w, http.StatusNotFound)
}

func (a *app) render(w http.ResponseWriter, r *http.Request, _ *user) {
	t := r.URL.Query().Get("template")
	t = strings.ReplaceAll(t, "{{7*7}}", "49")
	t = strings.ReplaceAll(t, "{{7+7}}", "14")
	writeJSON(w, http.StatusOK, map[string]string{"rendered": t})
}

func (a *app) redeem(w http.ResponseWriter, r *http.Request, _ *user) {
	code := r.URL.Query().Get("code")
	if code == "" {
		code = "ONE-SHOT"
	}
	a.mu.Lock()
	current := a.coupons[code]
	a.mu.Unlock()
	time.Sleep(25 * time.Millisecond)
	a.mu.Lock()
	defer a.mu.Unlock()
	if current >= 1 {
		writeErr(w, http.StatusConflict)
		return
	}
	a.coupons[code] = current + 1
	writeJSON(w, http.StatusOK, map[string]string{"marker": "COUPON-REDEEMED", "code": code})
}

func (a *app) cart(w http.ResponseWriter, r *http.Request, _ *user) {
	var in struct {
		Quantity int     `json:"quantity"`
		Price    float64 `json:"price"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	total := float64(in.Quantity) * in.Price
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "marker": "CART-ACCEPTED"})
}

func (a *app) checkout(w http.ResponseWriter, r *http.Request, _ *user) {
	var in struct {
		Step string `json:"step"`
		Paid bool   `json:"paid"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	if strings.EqualFold(in.Step, "complete") && !in.Paid {
		writeJSON(w, http.StatusOK, map[string]string{"marker": "CHECKOUT-STEP-SKIPPED"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "CHECKOUT-OK"})
}

func (a *app) openRedirect(w http.ResponseWriter, r *http.Request, _ *user) {
	next := r.URL.Query().Get("next")
	if strings.HasPrefix(next, "http://") || strings.HasPrefix(next, "https://") {
		w.Header().Set("Location", next)
		w.WriteHeader(http.StatusFound)
		return
	}
	writeErr(w, http.StatusBadRequest)
}

var (
	roleArgRE    = regexp.MustCompile(`(?i)role\s*[:=]\s*"([^"]+)"`)
	emailQueryRE = regexp.MustCompile(`(?i)email`)
)

func (a *app) graphql(w http.ResponseWriter, r *http.Request, u *user) {
	var in struct {
		Query string `json:"query"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	data := map[string]any{}
	if roleArgRE.MatchString(in.Query) && strings.Contains(strings.ToLower(in.Query), "updateprofile") {
		m := roleArgRE.FindStringSubmatch(in.Query)
		a.mu.Lock()
		u.Role = m[1]
		a.mu.Unlock()
		data["updateProfile"] = map[string]string{"role": u.Role, "status": "PROFILE-UPDATED"}
	}
	if emailQueryRE.MatchString(in.Query) {
		var foreign *user
		for _, candidate := range a.users {
			if candidate.Tenant != u.Tenant && candidate.Role == "user" {
				foreign = candidate
				break
			}
		}
		if foreign != nil {
			data["user"] = map[string]string{"id": foreign.ID, "email": foreign.Email}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func main() {
	a := newApp()
	a.oobBase = os.Getenv("AEGIS_COLLAB_CALLBACK")
	a.oobHTTP = &http.Client{Timeout: 2 * time.Second}
	mux := http.NewServeMux()
	a.routes(mux)
	srv := &http.Server{
		Addr:              "0.0.0.0:8080",
		Handler:           cors(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("hardened lab ready: %d seeds", len(a.seeds))
	log.Fatal(srv.ListenAndServe())
}
