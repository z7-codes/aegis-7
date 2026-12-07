package main

// Doctor tool classification distinguishes an upstream binary from a local
// wrapper script (shim) and from a binary that is simply absent. A shim is
// detected from its shebang/content, never from its name alone, so the report
// can state why a tool was classified that way.

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var execLineRe = regexp.MustCompile(`(?mi)^\s*exec\s+(.+)$`)

type toolClass struct {
	Name   string `json:"name"`
	Binary string `json:"binary"`
	Pack   string `json:"pack,omitempty"`
	Path   string `json:"path,omitempty"`
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

type toolClasses struct {
	Native  int         `json:"native"`
	Shim    int         `json:"shim"`
	Missing int         `json:"missing"`
	Tools   []toolClass `json:"tools"`

	BinariesNative  int `json:"binariesNative"`
	BinariesShim    int `json:"binariesShim"`
	BinariesMissing int `json:"binariesMissing"`
}

func classifyTools(tools []*ToolDef) toolClasses {
	var out toolClasses
	seenBin := map[string]string{}
	for _, tool := range tools {
		if tool == nil {
			continue
		}
		c := toolClass{Name: tool.Name, Binary: tool.Binary, Pack: tool.Pack}
		p, err := exec.LookPath(tool.Binary)
		if err != nil {
			c.Kind = "missing"
			c.Reason = "not found on PATH"
			out.Missing++
		} else {
			c.Path = p
			c.Kind, c.Reason = classifyBinaryPath(p)
			if c.Kind == "shim" {
				out.Shim++
			} else {
				out.Native++
			}
		}
		if _, ok := seenBin[tool.Binary]; !ok {
			seenBin[tool.Binary] = c.Kind
			switch c.Kind {
			case "missing":
				out.BinariesMissing++
			case "shim":
				out.BinariesShim++
			default:
				out.BinariesNative++
			}
		}
		out.Tools = append(out.Tools, c)
	}
	return out
}

func classifyBinaryPath(path string) (kind, reason string) {
	resolved := path
	if r, err := filepath.EvalSymlinks(path); err == nil {
		resolved = r
	}
	head, content := readBinaryPrefix(path)
	if !strings.HasPrefix(string(head), "#!") {
		switch {
		case len(head) >= 4 && string(head[:4]) == "\x7fELF":
			return "native", "native ELF binary"
		case len(head) >= 2 && string(head[:2]) == "MZ":
			return "native", "native PE binary"
		case len(head) >= 4 && (string(head[:4]) == "\xcf\xfa\xed\xfe" || string(head[:4]) == "\xfe\xed\xfa\xcf"):
			return "native", "native Mach-O binary"
		default:
			return "native", "native executable"
		}
	}
	// pipx installs a symlink in ~/.local/bin to the package's venv entrypoint.
	// That script is the upstream package entrypoint, not a hand-written shim.
	if strings.Contains(resolved, "/pipx/venvs/") || strings.Contains(resolved, "/venvs/") && strings.Contains(resolved, "pipx") {
		return "native", "pipx-managed upstream entrypoint"
	}
	lower := strings.ToLower(content)
	if strings.Contains(lower, "shim") || strings.Contains(lower, "wrapper") || execLineRe.MatchString(content) {
		return "shim", shimReason(content)
	}
	return "native", "script entrypoint (not a detected shim)"
}

func shimReason(content string) string {
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "#") {
			continue
		}
		t = strings.TrimSpace(strings.TrimLeft(t, "#"))
		low := strings.ToLower(t)
		if strings.Contains(low, "shim") || strings.Contains(low, "wrapper") {
			return t
		}
	}
	if m := execLineRe.FindStringSubmatch(content); len(m) == 2 {
		target := strings.TrimSpace(m[1])
		if len(target) > 160 {
			target = target[:160] + "…"
		}
		return "wrapper script execs " + target + " (not the upstream binary)"
	}
	return "wrapper script (not the upstream binary)"
}

func readBinaryPrefix(path string) ([]byte, string) {
	f, err := os.Open(path)
	if err != nil {
		return nil, ""
	}
	defer f.Close()
	head := make([]byte, 1024)
	n, _ := f.Read(head)
	head = head[:n]
	if !strings.HasPrefix(string(head), "#!") {
		return head, ""
	}
	data, _ := io.ReadAll(io.LimitReader(f, 64*1024))
	return append(head, data...), string(head) + string(data)
}
