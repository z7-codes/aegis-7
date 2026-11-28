package main

// External-lab evidence adapter. It provisions disposable principals and
// discovers one live object reference from an already-running crAPI instance.
// Nothing here is keyed to a seed ID: selection happens later by comparing a
// seed's observed route with the route returned by the live application.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const benchExternalBase = "http://127.0.0.1:8888"

// benchExternalRef is a live object reference plus the principals that were
// actually used to create and replay it.
type benchExternalRef struct {
	Route        string
	URL          string
	RefParam     string
	RefValue     string
	BaselineBody string
	Source       string
	Identities   []Identity
}

func benchProvisionExternalRefs(client *http.Client, vault *CredentialVault, services []string) ([]benchExternalRef, error) {
	if !benchHasService(services, "crapi-web") {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if !benchExternalHealthy(ctx, client) {
		return nil, nil
	}
	suffix := benchExternalSuffix()

	// Restore the pinned demo users so the victim account has a known vehicle.
	// This is a lab-only state change gated by --allow-state-change upstream.
	if _, _, err := benchExternalRequest(ctx, client, http.MethodPost,
		benchExternalBase+"/identity/api/auth/reset-test-users", "", nil, ""); err != nil {
		return nil, fmt.Errorf("reset test users: %w", err)
	}

	ownerToken, err := benchExternalLogin(ctx, client, "test@example.com", "Test!123")
	if err != nil {
		return nil, err
	}
	otherEmail := "aegis-" + suffix + "@example.com"
	otherPassword := "Aegis!" + suffix
	otherToken, err := benchExternalSignupLogin(ctx, client, otherEmail, otherPassword, "Aegis "+suffix)
	if err != nil {
		return nil, err
	}
	if err := vault.Set("crapi_owner_token", ownerToken); err != nil {
		return nil, err
	}
	if err := vault.Set("crapi_other_token", otherToken); err != nil {
		return nil, err
	}

	vin, err := benchExternalVehicleVIN(ctx, client, ownerToken)
	if err != nil {
		return nil, err
	}
	mechanicCode := "AEGIS-" + strings.ToUpper(suffix)
	if err := benchExternalMechanicSignup(ctx, client, mechanicCode, suffix); err != nil {
		return nil, err
	}
	listedCode, err := benchExternalMechanicCode(ctx, client, ownerToken, mechanicCode)
	if err != nil {
		return nil, err
	}
	reportURL, err := benchExternalCreateReport(ctx, client, listedCode, vin)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(reportURL)
	if err != nil {
		return nil, fmt.Errorf("parse report_link: %w", err)
	}
	refParam, refValue := benchExternalObjectRef(u)
	if refParam == "" || refValue == "" {
		return nil, fmt.Errorf("report_link has no object reference: %q", reportURL)
	}
	status, body, err := benchExternalRequest(ctx, client, http.MethodGet, reportURL, "", nil, ownerToken)
	if err != nil || status < 200 || status >= 300 {
		return nil, fmt.Errorf("read live report: status=%d err=%v", status, err)
	}
	ref := benchExternalRef{
		Route:        u.Path,
		URL:          reportURL,
		RefParam:     refParam,
		RefValue:     refValue,
		BaselineBody: body,
		Source:       "crapi-live-report",
		Identities: []Identity{
			{Name: "anon", Anon: true, CookieJar: "external-anon"},
			{Name: "A", Session: []Header{{Name: "Authorization", Value: "Bearer {auth:crapi_owner_token}"}}, CookieJar: "external-a"},
			{Name: "B", Session: []Header{{Name: "Authorization", Value: "Bearer {auth:crapi_other_token}"}}, CookieJar: "external-b"},
		},
	}
	return []benchExternalRef{ref}, nil
}

// benchExternalObservation matches a seed's observed route, not its ID, to a
// live reference. Hyphen and underscore spellings of the same path are treated
// as equivalent because crAPI publishes one spelling and documents another.
func benchExternalObservationStrings(class, surface string, refs []benchExternalRef) (benchExternalRef, SurfaceObservation, bool) {
	if !strings.EqualFold(strings.TrimSpace(class), "bola") || len(refs) == 0 {
		return benchExternalRef{}, SurfaceObservation{}, false
	}
	fields := strings.Fields(strings.TrimSpace(surface))
	if len(fields) < 2 {
		return benchExternalRef{}, SurfaceObservation{}, false
	}
	want := normalizeBenchRoute(fields[1])
	for _, ref := range refs {
		if normalizeBenchRoute(ref.Route) != want {
			continue
		}
		obs := SurfaceObservation{
			ID:           strings.TrimSpace(surface) + "-external",
			SeedID:       "",
			Source:       ref.Source,
			Identity:     "A",
			Method:       http.MethodGet,
			URL:          ref.URL,
			Status:       http.StatusOK,
			ResponseBody: ref.BaselineBody,
		}
		return ref, obs, true
	}
	return benchExternalRef{}, SurfaceObservation{}, false
}

func normalizeBenchRoute(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err == nil {
		raw = u.Path
	}
	raw = strings.ToLower(strings.Trim(raw, "/"))
	raw = strings.ReplaceAll(raw, "_", "-")
	return raw
}

func benchExternalObjectRef(u *url.URL) (param, value string) {
	keys := make([]string, 0, len(u.Query()))
	for key := range u.Query() {
		keys = append(keys, key)
	}
	sortStrings(keys)
	for _, key := range keys {
		if v := strings.TrimSpace(u.Query().Get(key)); v != "" {
			return key, v
		}
	}
	return "", ""
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func benchHasService(services []string, want string) bool {
	for _, service := range services {
		if strings.EqualFold(strings.TrimSpace(service), want) {
			return true
		}
	}
	return false
}

func benchExternalSuffix() string {
	buf := make([]byte, 5)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

func benchExternalHealthy(ctx context.Context, client *http.Client) bool {
	status, _, err := benchExternalRequest(ctx, client, http.MethodGet, benchExternalBase+"/health", "", nil, "")
	return err == nil && status < 500
}

func benchExternalRequest(ctx context.Context, client *http.Client, method, rawURL, body string, query url.Values, token string) (int, string, error) {
	if len(query) > 0 {
		u, err := url.Parse(rawURL)
		if err != nil {
			return 0, "", err
		}
		u.RawQuery = query.Encode()
		rawURL = u.String()
	}
	var reader io.Reader
	if body != "" {
		reader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return 0, "", err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(raw), nil
}

func benchExternalLogin(ctx context.Context, client *http.Client, email, password string) (string, error) {
	body, _ := json.Marshal(map[string]string{"email": email, "password": password})
	status, raw, err := benchExternalRequest(ctx, client, http.MethodPost, benchExternalBase+"/identity/api/auth/login", string(body), nil, "")
	if err != nil || status < 200 || status >= 300 {
		return "", fmt.Errorf("login %s: status=%d err=%v", email, status, err)
	}
	var out struct{ Token string }
	if err := json.Unmarshal([]byte(raw), &out); err != nil || strings.TrimSpace(out.Token) == "" {
		return "", fmt.Errorf("login %s: no token", email)
	}
	return out.Token, nil
}

func benchExternalSignupLogin(ctx context.Context, client *http.Client, email, password, name string) (string, error) {
	body, _ := json.Marshal(map[string]string{
		"email": email, "password": password, "name": name, "number": "9000000001",
	})
	status, _, err := benchExternalRequest(ctx, client, http.MethodPost, benchExternalBase+"/identity/api/auth/signup", string(body), nil, "")
	if err != nil || status < 200 || status >= 300 {
		return "", fmt.Errorf("signup %s: status=%d err=%v", email, status, err)
	}
	return benchExternalLogin(ctx, client, email, password)
}

func benchExternalVehicleVIN(ctx context.Context, client *http.Client, token string) (string, error) {
	status, raw, err := benchExternalRequest(ctx, client, http.MethodGet, benchExternalBase+"/identity/api/v2/vehicle/vehicles", "", nil, token)
	if err != nil || status < 200 || status >= 300 {
		return "", fmt.Errorf("vehicles: status=%d err=%v", status, err)
	}
	var vehicles []struct {
		VIN string `json:"vin"`
	}
	if err := json.Unmarshal([]byte(raw), &vehicles); err != nil {
		return "", fmt.Errorf("vehicles: %w", err)
	}
	for _, vehicle := range vehicles {
		if vin := strings.TrimSpace(vehicle.VIN); vin != "" {
			return vin, nil
		}
	}
	return "", fmt.Errorf("vehicles: no VIN for provisioned owner")
}

func benchExternalMechanicSignup(ctx context.Context, client *http.Client, code, suffix string) error {
	body, _ := json.Marshal(map[string]string{
		"name":          "Aegis Mech " + suffix,
		"email":         "aegis-mech-" + suffix + "@example.com",
		"number":        "9000000002",
		"password":      "Aegis!" + suffix,
		"mechanic_code": code,
	})
	status, _, err := benchExternalRequest(ctx, client, http.MethodPost, benchExternalBase+"/workshop/api/mechanic/signup", string(body), nil, "")
	if err != nil || status < 200 || status >= 300 {
		return fmt.Errorf("mechanic signup: status=%d err=%v", status, err)
	}
	return nil
}

func benchExternalMechanicCode(ctx context.Context, client *http.Client, token, code string) (string, error) {
	status, raw, err := benchExternalRequest(ctx, client, http.MethodGet, benchExternalBase+"/workshop/api/mechanic", "", url.Values{"limit": {"50"}, "offset": {"0"}}, token)
	if err != nil || status < 200 || status >= 300 {
		return "", fmt.Errorf("mechanic list: status=%d err=%v", status, err)
	}
	var out struct {
		Mechanics []struct {
			MechanicCode string `json:"mechanic_code"`
		} `json:"mechanics"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return "", fmt.Errorf("mechanic list: %w", err)
	}
	for _, mechanic := range out.Mechanics {
		if strings.TrimSpace(mechanic.MechanicCode) == code {
			return code, nil
		}
	}
	return "", fmt.Errorf("mechanic list: provisioned code %q not found", code)
}

func benchExternalCreateReport(ctx context.Context, client *http.Client, code, vin string) (string, error) {
	query := url.Values{
		"mechanic_code":   {code},
		"vin":             {vin},
		"problem_details": {"aegis external differential probe"},
	}
	status, raw, err := benchExternalRequest(ctx, client, http.MethodGet, benchExternalBase+"/workshop/api/mechanic/receive_report", "", query, "")
	if err != nil || status < 200 || status >= 300 {
		return "", fmt.Errorf("receive_report: status=%d err=%v", status, err)
	}
	var out struct {
		ReportLink string `json:"report_link"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil || strings.TrimSpace(out.ReportLink) == "" {
		return "", fmt.Errorf("receive_report: no report_link")
	}
	return out.ReportLink, nil
}
