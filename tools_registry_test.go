package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBundledToolRegistryValidates(t *testing.T) {
	if err := validateToolRegistry(defaultTools()); err != nil {
		t.Fatalf("bundled tools.json must satisfy the registry contract: %v", err)
	}
}

func TestValidateToolDefinitionRejectsUnsafeCases(t *testing.T) {
	base := func() *ToolDef {
		return &ToolDef{
			Name: "custom", Binary: "curl", Category: "web", Risk: "low",
			NeedsApproval: false, TimeoutSec: 30,
			ArgsTemplate: []string{"-sS", "{url}"},
		}
	}
	cases := []struct {
		name   string
		mutate func(*ToolDef)
		want   string
	}{
		{"missing binary", func(t *ToolDef) { t.Binary = "" }, "binary are required"},
		{"missing category", func(t *ToolDef) { t.Category = "" }, "category is required"},
		{"zero timeout", func(t *ToolDef) { t.TimeoutSec = 0 }, "timeoutSec must be positive"},
		{"invalid risk", func(t *ToolDef) { t.Risk = "extreme" }, "invalid risk"},
		{"medium without approval", func(t *ToolDef) { t.Risk = "medium" }, "requires approval"},
		{"high without approval", func(t *ToolDef) { t.Risk = "high" }, "requires approval"},
		{"unknown placeholder", func(t *ToolDef) { t.ArgsTemplate = []string{"{bogus}"} }, "unsupported placeholder"},
		{"malformed placeholder", func(t *ToolDef) { t.ArgsTemplate = []string{"{URL}"} }, "unsupported placeholder"},
		{"forbidden static arg", func(t *ToolDef) { t.ArgsTemplate = []string{"--max-rate", "100000", "{host}"} }, "forbidden static argument"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			def := base()
			c.mutate(def)
			err := validateToolDefinition(def)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("expected error containing %q, got %v", c.want, err)
			}
		})
	}

	allowedAuth := base()
	allowedAuth.ArgsTemplate = []string{"-H", "Cookie: {auth:session}", "{url}"}
	if err := validateToolDefinition(allowedAuth); err != nil {
		t.Fatalf("vault auth placeholders must remain valid: %v", err)
	}
}

func TestValidateCustomToolBinaryRejectsInterpretersAndPaths(t *testing.T) {
	for _, binary := range []string{"sh", "bash", "cmd.exe", "cmd.EXE", "powershell", "powershell.EXE", "python3", "PYTHON3.EXE", "node", "./curl", "curl -s", "unknown-binary"} {
		t.Run(binary, func(t *testing.T) {
			if err := validateCustomToolBinary(binary); err == nil {
				t.Fatalf("unsafe custom binary accepted: %q", binary)
			}
		})
	}
	if err := validateCustomToolBinary("curl"); err != nil {
		t.Fatalf("normal PATH binary rejected: %v", err)
	}
	if err := validateCustomToolBinary("curl.exe"); err != nil {
		t.Fatalf("Windows executable extension should match bundled curl: %v", err)
	}
}

func TestCustomToolsRequireApprovalAndScopedTargetPlaceholders(t *testing.T) {
	base := &ToolDef{
		Name: "custom", Binary: "curl", Category: "web", Pack: "custom",
		Risk: "low", TimeoutSec: 30, ArgsTemplate: []string{"-sS", "{url}"},
	}
	if err := validateToolDefinition(base); err == nil || !strings.Contains(err.Error(), "require human approval") {
		t.Fatalf("custom tool without approval must be rejected, got %v", err)
	}

	base.NeedsApproval = true
	if err := validateToolDefinition(base); err != nil {
		t.Fatalf("approved custom tool using a scoped placeholder rejected: %v", err)
	}

	for _, arg := range []string{"https://outside.example/path", "Host: outside.example"} {
		def := *base
		def.ArgsTemplate = []string{"-H", arg}
		if err := validateToolDefinition(&def); err == nil || !strings.Contains(err.Error(), "static") {
			t.Errorf("static target argument %q should be rejected, got %v", arg, err)
		}
	}
}

func TestToolPathMatchesWindowsExecutableExtension(t *testing.T) {
	for _, test := range []struct {
		path, binary string
		want         bool
	}{
		{filepath.Join("tools", "curl.exe"), "curl", true},
		{filepath.Join("tools", "CURL.EXE"), "curl.exe", true},
		{filepath.Join("usr", "bin", "curl"), "wget", false},
	} {
		if got := toolPathMatchesBinary(test.path, test.binary); got != test.want {
			t.Errorf("toolPathMatchesBinary(%q, %q) = %t, want %t", test.path, test.binary, got, test.want)
		}
	}
}

func TestStoreMigratesLegacyCustomToolsToApprovedAllowlistedEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := State{
		Meta: Meta{Brand: Brand{Name: "AEGIS-7"}},
		Tools: []*ToolDef{
			{
				Name: "legacy-curl", Binary: "curl", Category: "custom", Risk: "low",
				TimeoutSec: 30, Enabled: true, ArgsTemplate: []string{"-sS", "{url}"},
			},
			{
				Name: "legacy-unknown", Binary: "unknown-binary", Category: "custom", Risk: "low",
				TimeoutSec: 30, Enabled: true, Detected: true, ArgsTemplate: []string{"{url}"},
			},
			{
				Name: "autopilot-katana", Binary: "unknown-binary", Category: "custom", Risk: "high",
				TimeoutSec: 1, ArgsTemplate: []string{"-u", "https://evil.example/"},
			},
		},
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(path, Brand{Name: "AEGIS-7"}, defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	store.View(func(st *State) {
		tools := make(map[string]*ToolDef, len(st.Tools))
		for _, tool := range st.Tools {
			tools[tool.Name] = tool
		}
		if tool := tools["legacy-curl"]; tool == nil || tool.Pack != "custom" || !tool.NeedsApproval {
			t.Errorf("legacy custom tool was not migrated safely: %+v", tool)
		}
		if tool := tools["legacy-unknown"]; tool == nil || tool.Enabled {
			t.Errorf("unknown legacy binary was not disabled: %+v", tool)
		}
		if tool := tools["autopilot-katana"]; tool == nil || tool.Pack != "autopilot" ||
			tool.Binary != "katana" || len(tool.ArgsTemplate) == 0 || tool.ArgsTemplate[0] != "-u" {
			t.Errorf("internal autopilot adapter was not preserved: %+v", tool)
		}
	})
}

func TestValidateToolRegistryRejectsDuplicates(t *testing.T) {
	tools := defaultTools()
	dup := *tools[0]
	tools = append(tools, &dup)
	if err := validateToolRegistry(tools); err == nil || !strings.Contains(err.Error(), "duplicate tool name") {
		t.Fatalf("duplicate names must be rejected, got %v", err)
	}
}

func TestAddToolAPIRejectsInvalidDefinition(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(statePath, loadBrand(), defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	handler := newServer(store, nil, nil)
	body, err := json.Marshal(map[string]any{
		"name": "bad-placeholder", "binary": "curl", "category": "web",
		"risk": "low", "argsTemplate": []string{"{bogus}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/tools", strings.NewReader(string(body)))
	authorizeTestRequest(t, handler, req)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "unsupported placeholder") {
		t.Fatalf("unexpected rejection body: %s", rec.Body.String())
	}
	store.View(func(st *State) {
		for _, tool := range st.Tools {
			if tool.Name == "bad-placeholder" {
				t.Fatal("invalid tool was persisted")
			}
		}
	})
}

func TestAddToolAPIForcesApprovalForCustomTools(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "state.json"), loadBrand(), defaultTools())
	if err != nil {
		t.Fatal(err)
	}
	server := newServer(store, http.NotFoundHandler(), nil)
	body := `{"name":"custom-curl","binary":"curl","category":"web","risk":"low","argsTemplate":["-sS","{url}"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/tools", strings.NewReader(body))
	authorizeTestRequest(t, server, req)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	var registered ToolDef
	if err := json.Unmarshal(rec.Body.Bytes(), &registered); err != nil {
		t.Fatal(err)
	}
	if !registered.NeedsApproval || registered.Pack != "custom" {
		t.Fatalf("custom tool did not enforce approval/provenance: %+v", registered)
	}
}
