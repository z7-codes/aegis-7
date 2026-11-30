package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
