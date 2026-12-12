package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func validTestToolPack() *ToolPack {
	return &ToolPack{
		ID:          "test-pack",
		Name:        "Test pack",
		Version:     1,
		Description: "Test tool pack",
		Tools: []*ToolDef{{
			Name: "pack-test-tool", Binary: "dig", Category: "recon", Risk: "low",
			Description: "Test adapter", TimeoutSec: 30, ArgsTemplate: []string{"+short", "{domain}"}, Enabled: true,
		}},
	}
}

func packTestParams(tool *ToolDef) map[string]string {
	params := map[string]string{}
	for _, item := range tool.ArgsTemplate {
		for _, match := range toolBraceRe.FindAllString(item, -1) {
			if authPlaceholderRe.MatchString(match) {
				continue
			}
			key := strings.Trim(match, "{}")
			switch key {
			case "domain", "host":
				params[key] = "esa.int"
			case "url":
				params[key] = "https://www.esa.int/"
			case "path":
				params[key] = "/home/operator/aegis/README.md"
			case "outdir":
				params[key] = "/home/operator/aegis/data/pack-verify"
			case "device":
				params[key] = "emulator-5554"
			case "username":
				params[key] = "operator"
			case "header", "header1", "header2", "header3":
				params[key] = "X-Test: 1"
			case "body", "data", "data1", "data2", "data3":
				params[key] = "{}"
			case "format":
				params[key] = "document"
			case "seedfolder":
				params[key] = "datasets/seeds"
			case "wordlist":
				params[key] = "/usr/share/wordlists/common.txt"
			case "rawurl":
				params[key] = "https://github.com/example/aegis/blob/main/README.md"
			default:
				params[key] = "test"
			}
		}
	}
	return params
}

func packTaskKind(params map[string]string) string {
	for key := range params {
		if key == "device" {
			return "device"
		}
	}
	for key := range params {
		switch key {
		case "path", "outdir", "seedfolder", "rawurl":
			return "source"
		}
	}
	return "url"
}

func TestBundledToolPacksValidateAndMerge(t *testing.T) {
	packs := defaultToolPacks()
	if len(packs) < 5 {
		t.Fatalf("expected multiple bundled packs, got %d", len(packs))
	}
	total := 0
	for _, pack := range packs {
		if pack.ID == "" || pack.Name == "" || pack.Description == "" || pack.Version < 1 {
			t.Fatalf("pack metadata incomplete: %+v", pack)
		}
		total += len(pack.Tools)
		for _, tool := range pack.Tools {
			if tool.Pack != pack.ID || !tool.Enabled || tool.TimeoutSec > 180 {
				t.Fatalf("pack tool not normalized: %+v", tool)
			}
		}
	}
	if total < 40 {
		t.Fatalf("expected at least 40 pack tools, got %d", total)
	}
	tools := defaultTools()
	if err := validateToolRegistry(tools); err != nil {
		t.Fatalf("merged registry failed validation: %v", err)
	}
	for _, name := range []string{"dns-a", "security-txt", "gitleaks-filesystem", "aapt-badging", "adb-logcat-dump"} {
		tool := toolByName(t, name)
		if tool.Pack == "" {
			t.Errorf("merged tool %s lost its pack provenance", name)
		}
	}
}

func TestValidateToolPackRejectsUnsafePacks(t *testing.T) {
	cases := []struct {
		name   string
		seen   map[string]bool
		mutate func(*ToolPack)
		want   string
	}{
		{"missing id", nil, func(p *ToolPack) { p.ID = "" }, "id, name and description"},
		{"zero version", nil, func(p *ToolPack) { p.Version = 0 }, "version must be positive"},
		{"no tools", nil, func(p *ToolPack) { p.Tools = nil }, "no tools"},
		{"high risk", nil, func(p *ToolPack) { p.Tools[0].Risk = "high"; p.Tools[0].NeedsApproval = true }, "high-risk tool"},
		{"long timeout", nil, func(p *ToolPack) { p.Tools[0].TimeoutSec = 200 }, "180s bundled timeout"},
		{"disabled", nil, func(p *ToolPack) { p.Tools[0].Enabled = false }, "must be enabled"},
		{"missing description", nil, func(p *ToolPack) { p.Tools[0].Description = "" }, "needs a description"},
		{"duplicate across registry", map[string]bool{"pack-test-tool": true}, func(*ToolPack) {}, "duplicate tool name"},
		{"unknown placeholder", nil, func(p *ToolPack) { p.Tools[0].ArgsTemplate = []string{"{bogus}"} }, "unsupported placeholder"},
		{"forbidden arg", nil, func(p *ToolPack) { p.Tools[0].ArgsTemplate = []string{"--max-rate", "100000"} }, "forbidden static argument"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pack := validTestToolPack()
			c.mutate(pack)
			err := validateToolPack(pack, c.seen)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("expected error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestBundledPackToolsAreScopeAndForbiddenBound(t *testing.T) {
	for _, pack := range defaultToolPacks() {
		for _, tool := range pack.Tools {
			t.Run(tool.Name, func(t *testing.T) {
				params := packTestParams(tool)
				kind := packTaskKind(params)
				scope := []string{"www.esa.int", "esa.int"}
				if kind != "url" {
					scope = []string{"local"}
				}
				task := &Task{Kind: kind, Scope: scope}
				argv, err := buildArgs(tool, params, task, Engagement{Username: "operator"})
				if err != nil {
					t.Fatalf("valid parameters rejected: %v", err)
				}
				if err := safetyForTool(tool.Name, kind, argv, params, scope, nil); err != nil {
					t.Fatalf("in-scope parameters rejected: %v", err)
				}
				bad := map[string]string{}
				for key, value := range params {
					bad[key] = value
				}
				hasHostParam := false
				if _, ok := bad["domain"]; ok {
					bad["domain"] = "third.party.test"
					hasHostParam = true
				}
				if _, ok := bad["url"]; ok {
					bad["url"] = "https://third.party.test/"
					hasHostParam = true
				}
				if hasHostParam {
					badArgv, err := buildArgs(tool, bad, task, Engagement{Username: "operator"})
					if err != nil {
						t.Fatalf("out-of-scope value could not be built: %v", err)
					}
					if err := safetyForTool(tool.Name, kind, badArgv, bad, scope, nil); err == nil || !strings.Contains(err.Error(), "out of scope") {
						t.Fatalf("out-of-scope value was not blocked: %v", err)
					}
				}
				if _, ok := params["path"]; ok {
					bad := map[string]string{"path": "/etc/passwd"}
					if err := checkLocalSafety([]string{tool.Binary, bad["path"]}, bad, []string{"local"}); err == nil || !strings.Contains(err.Error(), "safety policy") {
						t.Fatalf("filesystem escape was not blocked: %v", err)
					}
				}
				if _, ok := params["device"]; ok {
					bad := map[string]string{"device": "bad device"}
					if err := checkLocalSafety([]string{tool.Binary, bad["device"]}, bad, []string{"local"}); err == nil || !strings.Contains(err.Error(), "unsafe device") {
						t.Fatalf("unsafe device was not blocked: %v", err)
					}
				}
				if err := checkForbiddenArgs(append(append([]string{}, argv...), "169.254.169.254")); err == nil || !strings.Contains(err.Error(), "safety policy") {
					t.Fatalf("forbidden metadata address was not blocked: %v", err)
				}
			})
		}
	}
}

func TestToolPacksExposedThroughToolsAPI(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(statePath, loadBrand(), defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	handler := newServer(store, nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/tools", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var tools []*ToolDef
	if err := json.Unmarshal(rec.Body.Bytes(), &tools); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tool := range tools {
		if tool.Name == "dns-a" {
			found = tool.Pack == "passive-dns"
			break
		}
	}
	if !found {
		t.Fatal("dns-a was not exposed with its pack provenance")
	}
}
