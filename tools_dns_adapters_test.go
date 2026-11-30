package main

import (
	"strings"
	"testing"
)

func toolByName(t *testing.T, name string) *ToolDef {
	t.Helper()
	for _, tool := range defaultTools() {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("tool %s not registered", name)
	return nil
}

func TestDNSRecordAdaptersBuildNarrowArgv(t *testing.T) {
	cases := []struct {
		name, record, want string
	}{
		{"dns-cname", "CNAME", "dig +short CNAME esa.int"},
		{"dns-ns", "NS", "dig +short NS esa.int"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tool := toolByName(t, c.name)
			if tool.Binary != "dig" || tool.NeedsApproval || !tool.Enabled {
				t.Fatalf("%s must be an enabled, low-risk argv-only adapter: %+v", c.name, tool)
			}
			if len(tool.ArgsTemplate) != 3 || tool.ArgsTemplate[1] != c.record {
				t.Fatalf("%s template must query only %s records: %v", c.name, c.record, tool.ArgsTemplate)
			}
			params := map[string]string{"domain": "esa.int"}
			args, err := buildArgs(tool, params, &Task{}, Engagement{})
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(args, " "); got != c.want {
				t.Fatalf("argv = %q, want %q", got, c.want)
			}
		})
	}
}

func TestDNSRecordAdaptersAreScopeAndForbiddenBound(t *testing.T) {
	for _, name := range []string{"dns-cname", "dns-ns"} {
		t.Run(name, func(t *testing.T) {
			tool := toolByName(t, name)
			inScope := map[string]string{"domain": "esa.int"}
			args, err := buildArgs(tool, inScope, &Task{}, Engagement{})
			if err != nil {
				t.Fatal(err)
			}
			if err := checkSafety(args, inScope, []string{"esa.int"}, nil); err != nil {
				t.Fatalf("in-scope DNS lookup rejected: %v", err)
			}
			cases := []struct {
				domain, scope string
				want          string
			}{
				{"third.party.test", "esa.int", "out of scope"},
				{"169.254.169.254", "esa.int", "safety policy"},
				{"metadata.google.internal", "esa.int", "safety policy"},
			}
			for _, c := range cases {
				params := map[string]string{"domain": c.domain}
				argv := []string{tool.Binary, "+short", tool.ArgsTemplate[1], c.domain}
				err := checkSafety(argv, params, []string{c.scope}, nil)
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("%s %q: want error containing %q, got %v", name, c.domain, c.want, err)
				}
			}
		})
	}
}
