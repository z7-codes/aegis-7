package main

// Registry validation keeps custom and bundled tools inside the argv-only,
// approval-aware contract that checkSafety and buildArgs assume.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	toolBraceRe = regexp.MustCompile(`\{[^}]*\}`)
	customBinaryNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
)

var allowedToolPlaceholders = map[string]bool{
	"body": true, "data": true, "data1": true, "data2": true, "data3": true,
	"device": true, "domain": true, "format": true, "header": true,
	"header1": true, "header2": true, "header3": true, "host": true,
	"outdir": true, "path": true, "rawurl": true, "seedfolder": true,
	"target": true, "url": true, "username": true, "wordlist": true,
}

var validToolRisks = map[string]bool{"low": true, "medium": true, "high": true}
var internalAutopilotToolNames = map[string]bool{
	"autopilot-katana": true,
	"autopilot-ffuf":    true,
	"autopilot-nuclei":  true,
}

func validateToolDefinition(t *ToolDef) error {
	if t == nil {
		return fmt.Errorf("tool definition is nil")
	}
	if strings.TrimSpace(t.Name) == "" || strings.TrimSpace(t.Binary) == "" {
		return fmt.Errorf("tool name and binary are required")
	}
	if strings.EqualFold(t.Pack, "custom") {
		if !t.NeedsApproval {
			return fmt.Errorf("tool %s: custom tools require human approval", t.Name)
		}
		if err := validateCustomToolBinary(t.Binary); err != nil {
			return fmt.Errorf("tool %s: %w", t.Name, err)
		}
		if t.Path != "" && !toolPathMatchesBinary(t.Path, t.Binary) {
			return fmt.Errorf("tool %s: custom tool path does not match its binary", t.Name)
		}
		if err := validateCustomToolTargets(t.ArgsTemplate); err != nil {
			return fmt.Errorf("tool %s: %w", t.Name, err)
		}
	}
	if strings.TrimSpace(t.Category) == "" {
		return fmt.Errorf("tool %s: category is required", t.Name)
	}
	if t.TimeoutSec <= 0 {
		return fmt.Errorf("tool %s: timeoutSec must be positive", t.Name)
	}
	risk := strings.ToLower(strings.TrimSpace(t.Risk))
	if !validToolRisks[risk] {
		return fmt.Errorf("tool %s: invalid risk %q", t.Name, t.Risk)
	}
	if (risk == "medium" || risk == "high") && !t.NeedsApproval {
		return fmt.Errorf("tool %s: risk %q requires approval", t.Name, risk)
	}
	if err := checkForbiddenArgs(t.ArgsTemplate); err != nil {
		return fmt.Errorf("tool %s: forbidden static argument: %w", t.Name, err)
	}
	for _, item := range t.ArgsTemplate {
		for _, match := range toolBraceRe.FindAllString(item, -1) {
			if authPlaceholderRe.MatchString(match) {
				continue
			}
			parts := placeholderRe.FindStringSubmatch(match)
			if len(parts) != 2 || parts[0] != match || !allowedToolPlaceholders[parts[1]] {
				return fmt.Errorf("tool %s: unsupported placeholder %q", t.Name, match)
			}
		}
	}
	return nil
}

func toolPathMatchesBinary(path, binary string) bool {
	base := strings.ToLower(filepath.Base(path))
	name := strings.ToLower(binary)
	return strings.TrimSuffix(base, ".exe") == strings.TrimSuffix(name, ".exe")
}

func validateCustomToolBinary(binary string) error {
	if !customBinaryNameRe.MatchString(binary) || filepath.Base(binary) != binary {
		return fmt.Errorf("custom binary must be a command name without a path or arguments")
	}
	name := strings.TrimSuffix(strings.ToLower(binary), ".exe")
	for _, forbidden := range []string{
		"sh", "bash", "dash", "zsh", "fish", "csh", "tcsh", "cmd", "powershell", "pwsh",
		"wscript", "cscript", "busybox", "env", "python", "python2", "python3", "node",
		"nodejs", "deno", "bun", "ruby", "perl", "php", "lua",
	} {
		if name == forbidden {
			return fmt.Errorf("custom binary %q is an interpreter or command wrapper and is not allowed", binary)
		}
	}
	allowed := false
	for _, tool := range defaultTools() {
		if toolPathMatchesBinary(tool.Binary, binary) {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("custom binary %q is not in the bundled tool allowlist", binary)
	}
	return nil
}

func validateCustomToolTargets(args []string) error {
	for _, arg := range args {
		value := strings.TrimSpace(arg)
		lower := strings.ToLower(value)
		if strings.Contains(value, "://") && !strings.Contains(value, "{") {
			return fmt.Errorf("static URL targets are not allowed; use a scoped target placeholder")
		}
		if strings.HasPrefix(lower, "host:") && !strings.Contains(value, "{") {
			return fmt.Errorf("static Host headers are not allowed; use a scoped host placeholder")
		}
	}
	return nil
}

func validateToolRegistry(tools []*ToolDef) error {
	seen := map[string]bool{}
	for _, tool := range tools {
		if err := validateToolDefinition(tool); err != nil {
			return err
		}
		name := strings.ToLower(strings.TrimSpace(tool.Name))
		if seen[name] {
			return fmt.Errorf("duplicate tool name %q", tool.Name)
		}
		seen[name] = true
	}
	return nil
}
