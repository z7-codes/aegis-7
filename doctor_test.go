package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassifyToolsNativeShimMissing(t *testing.T) {
	dir := t.TempDir()

	native := filepath.Join(dir, "nativebin")
	if err := os.WriteFile(native, append([]byte("\x7fELF\x02\x01\x01\x00"), make([]byte, 32)...), 0o755); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(dir, "shimbin")
	if err := os.WriteFile(shim, []byte("#!/bin/sh\n# Linux shim for test adapter\nexec /bin/true \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	venvEntry := filepath.Join(dir, "pipx", "venvs", "pkg", "bin", "pipxtool")
	if err := os.MkdirAll(filepath.Dir(venvEntry), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(venvEntry, []byte("#!/usr/bin/env python3\nprint('x')\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(venvEntry, filepath.Join(dir, "pipxtool")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	tools := []*ToolDef{
		{Name: "native", Binary: "nativebin"},
		{Name: "shim", Binary: "shimbin"},
		{Name: "missing", Binary: "absentbin"},
		{Name: "pipx", Binary: "pipxtool"},
	}
	classes := classifyTools(tools)
	if classes.Native != 2 || classes.Shim != 1 || classes.Missing != 1 {
		t.Fatalf("adapter counts = native:%d shim:%d missing:%d", classes.Native, classes.Shim, classes.Missing)
	}
	if classes.BinariesNative != 2 || classes.BinariesShim != 1 || classes.BinariesMissing != 1 {
		t.Fatalf("binary counts = native:%d shim:%d missing:%d", classes.BinariesNative, classes.BinariesShim, classes.BinariesMissing)
	}

	got := map[string]toolClass{}
	for _, c := range classes.Tools {
		got[c.Name] = c
	}
	if got["native"].Kind != "native" {
		t.Fatalf("native kind = %q", got["native"].Kind)
	}
	if got["shim"].Kind != "shim" || !strings.Contains(strings.ToLower(got["shim"].Reason), "shim") {
		t.Fatalf("shim classification = %+v", got["shim"])
	}
	if got["missing"].Kind != "missing" {
		t.Fatalf("missing kind = %q", got["missing"].Kind)
	}
	if got["pipx"].Kind != "native" || !strings.Contains(got["pipx"].Reason, "pipx") {
		t.Fatalf("pipx classification = %+v", got["pipx"])
	}
}

func TestShimReasonUsesExecTargetWhenNoComment(t *testing.T) {
	if got := shimReason("#!/bin/sh\nexec /opt/tool/bin/real \"$@\"\n"); !strings.Contains(got, "wrapper script execs /opt/tool/bin/real") {
		t.Fatalf("reason = %q", got)
	}
}
