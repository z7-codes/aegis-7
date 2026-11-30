package main

// Tool packs are the scaling path for the registry. A pack is not trusted just
// because it ships with the binary: it must satisfy the same argv-only,
// approval-aware contract as custom tools, stay at low/medium risk, and avoid
// names already present in the base registry or another pack.

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
)

//go:embed tools_packs.json
var defaultToolPacksJSON []byte

type ToolPack struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Version     int        `json:"version"`
	Description string     `json:"description"`
	Tools       []*ToolDef `json:"tools"`
}

func defaultToolPacks() []ToolPack {
	var packs []ToolPack
	if err := json.Unmarshal(defaultToolPacksJSON, &packs); err != nil {
		return []ToolPack{}
	}
	seen := map[string]bool{}
	var base []*ToolDef
	if err := json.Unmarshal(defaultToolsJSON, &base); err == nil {
		for _, tool := range base {
			if tool != nil && tool.Name != "" {
				seen[strings.ToLower(strings.TrimSpace(tool.Name))] = true
			}
		}
	}
	for i := range packs {
		if err := validateToolPack(&packs[i], seen); err != nil {
			return []ToolPack{}
		}
		for _, tool := range packs[i].Tools {
			name := strings.ToLower(strings.TrimSpace(tool.Name))
			tool.Pack = packs[i].ID
			seen[name] = true
		}
	}
	return packs
}

func validateToolPack(pack *ToolPack, seen map[string]bool) error {
	if pack == nil {
		return fmt.Errorf("tool pack is nil")
	}
	if strings.TrimSpace(pack.ID) == "" || strings.TrimSpace(pack.Name) == "" || strings.TrimSpace(pack.Description) == "" {
		return fmt.Errorf("tool pack id, name and description are required")
	}
	if pack.Version < 1 {
		return fmt.Errorf("tool pack %s: version must be positive", pack.ID)
	}
	if len(pack.Tools) == 0 {
		return fmt.Errorf("tool pack %s: no tools", pack.ID)
	}
	if err := validateToolRegistry(pack.Tools); err != nil {
		return fmt.Errorf("tool pack %s: %w", pack.ID, err)
	}
	for _, tool := range pack.Tools {
		name := strings.ToLower(strings.TrimSpace(tool.Name))
		if seen[name] {
			return fmt.Errorf("tool pack %s: duplicate tool name %q", pack.ID, tool.Name)
		}
		if strings.EqualFold(strings.TrimSpace(tool.Risk), "high") {
			return fmt.Errorf("tool pack %s: high-risk tool %q is not allowed in a bundled pack", pack.ID, tool.Name)
		}
		if tool.TimeoutSec > 180 {
			return fmt.Errorf("tool pack %s: tool %q exceeds the 180s bundled timeout", pack.ID, tool.Name)
		}
		if !tool.Enabled {
			return fmt.Errorf("tool pack %s: tool %q must be enabled", pack.ID, tool.Name)
		}
		if strings.TrimSpace(tool.Description) == "" {
			return fmt.Errorf("tool pack %s: tool %q needs a description", pack.ID, tool.Name)
		}
	}
	return nil
}
