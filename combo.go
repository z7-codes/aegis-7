package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// combo.go turns a scope + target into an ordered, deterministic set of
// approval-gated Aegis proposals. It is the local automation layer behind the
// convergence map: it plans the workflow, validates every argv against the
// existing safety/scope gates, and never executes a command. Execution remains
// exclusively approve -> runTool, so the HITL model is unchanged.

const comboSchemaVersion = 1

type ComboStep struct {
	ID               string            `json:"id"`
	Index            int               `json:"index"`
	Phase            string            `json:"phase"`
	Tool             string            `json:"tool"`
	Argv             []string          `json:"argv"`
	Params           map[string]string `json:"params,omitempty"`
	Rationale        string            `json:"rationale"`
	Risk             string            `json:"risk,omitempty"`
	ApprovalRequired bool              `json:"approval_required"`
	ScopeCheck       string            `json:"scope_check"`
}

type ComboPlan struct {
	SchemaVersion     int         `json:"schema_version"`
	Target            string      `json:"target"`
	TargetKind        string      `json:"target_kind"`
	ScopeSHA256       string      `json:"scope_sha256"`
	ScopeRules        []string    `json:"scope_rules"`
	Profile           string      `json:"profile"`
	Autonomy          string      `json:"autonomy"`
	ExternalInference bool        `json:"external_inference"`
	Telemetry         string      `json:"telemetry"`
	CapabilityCombos  []string    `json:"capability_combos"`
	PostRunOracles    []string    `json:"post_run_oracles"`
	Steps             []ComboStep `json:"steps"`
	Gate              string      `json:"gate"`
}

func comboStepID(scopeHash, target string, index int, argv []string) string {
	h := sha256.New()
	_, _ = io.WriteString(h, scopeHash)
	_, _ = io.WriteString(h, "\x00")
	_, _ = io.WriteString(h, target)
	_, _ = io.WriteString(h, "\x00")
	_, _ = io.WriteString(h, strconv.Itoa(index))
	for _, a := range argv {
		_, _ = io.WriteString(h, "\x00")
		_, _ = io.WriteString(h, a)
	}
	return "step_" + hex.EncodeToString(h.Sum(nil))[:12]
}

func comboPhaseForTool(tool string) Phase {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "subfinder", "dnsx", "curl-crtsh", "nmap-lab":
		return PhaseRecon
	case "http-get-identified", "http-get-bearer", "http-post-json-bearer",
		"browser-dom", "http-options-identified-preflight", "httpx",
		"file-inspect", "archive-list", "binary-strings", "apk-decompile",
		"adb-devices", "adb-properties", "adb-packages",
		"git-status-path", "trufflehog", "semgrep":
		return PhaseSurface
	default:
		return PhaseProbe
	}
}

func comboURLForHost(host string, port int) *url.URL {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	u := &url.URL{Scheme: "https", Path: "/"}
	if port > 0 {
		u.Host = net.JoinHostPort(host, strconv.Itoa(port))
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	return u
}

func comboAllowedPorts(scope *Scope) []int {
	seen := map[int]bool{}
	ports := append([]int{}, scope.AllowPorts...)
	for _, raw := range scope.AllowHosts {
		rule, err := parseHostRule(raw)
		if err == nil && rule.port > 0 {
			ports = append(ports, rule.port)
		}
	}
	if len(ports) == 0 {
		ports = []int{443, 80}
	}
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

func comboCheckHost(host string, scope *Scope) error {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return nil
	}
	for _, port := range comboAllowedPorts(scope) {
		if err := scope.Check(comboURLForHost(host, port)); err == nil {
			return nil
		}
	}
	return fmt.Errorf("combo host %s is out of scope", host)
}

func comboCheckURL(raw string, scope *Scope) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid step URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("step URL scheme %q is not allowed", u.Scheme)
	}
	return scope.Check(u)
}

func comboCheckStepScope(params map[string]string, scope *Scope) error {
	for _, key := range []string{"url", "target", "rawurl"} {
		v := strings.TrimSpace(params[key])
		if v == "" {
			continue
		}
		if strings.Contains(v, "://") {
			if err := comboCheckURL(v, scope); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			continue
		}
		if err := comboCheckHost(hostFromValue(v), scope); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	for _, key := range []string{"domain", "host"} {
		v := strings.TrimSpace(params[key])
		if v == "" {
			continue
		}
		if err := comboCheckHost(hostFromValue(v), scope); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return nil
}

func comboCheckTarget(t *Target, scope *Scope) error {
	switch t.Kind {
	case "url", "ai":
		return comboCheckURL(t.Value, scope)
	case "domain", "wildcard":
		return comboCheckHost(strings.TrimPrefix(t.Value, "*."), scope)
	case "ip":
		return comboCheckHost(t.Value, scope)
	case "cidr":
		p, err := netip.ParsePrefix(t.Value)
		if err != nil {
			return fmt.Errorf("invalid CIDR target: %w", err)
		}
		return comboCheckHost(p.Addr().String(), scope)
	default:
		// Local kinds are validated by checkLocalSafety against target.Scope;
		// they have no HTTP host for the scope-file gate.
		return nil
	}
}

func comboCapabilities(kind string) []string {
	switch kind {
	case "url", "ai":
		return []string{"combo-scope-surface-verify", "combo-evidence-report", "combo-pilot-gate"}
	case "source", "model", "android", "ios", "device", "other":
		return []string{"combo-evidence-report", "combo-pilot-gate"}
	default:
		return []string{"combo-scope-surface-verify", "combo-pilot-gate"}
	}
}

func buildComboPlan(targetRaw string, scopeBytes []byte, eng Engagement) (ComboPlan, error) {
	plan := ComboPlan{
		SchemaVersion:     comboSchemaVersion,
		Profile:           "safe",
		Autonomy:          "HITL",
		ExternalInference: false,
		Telemetry:         "none",
		Steps:             []ComboStep{},
		Gate:              "no proposal executes until a human approves it",
	}
	if len(bytes.TrimSpace(scopeBytes)) == 0 {
		return plan, fmt.Errorf("scope is required")
	}
	scope, err := ParseScope(bytes.NewReader(scopeBytes))
	if err != nil {
		return plan, err
	}
	if len(scope.AllowHosts) == 0 {
		return plan, fmt.Errorf("scope contains no allow rules")
	}
	t, err := classifyTarget(targetRaw)
	if err != nil {
		return plan, err
	}
	if err := comboCheckTarget(t, scope); err != nil {
		return plan, err
	}

	plan.Target = t.Value
	plan.TargetKind = t.Kind
	plan.ScopeSHA256 = HashScopeBytes(scopeBytes)
	plan.ScopeRules = append([]string{}, scope.AllowHosts...)
	plan.CapabilityCombos = comboCapabilities(t.Kind)
	plan.PostRunOracles = OracleIDs()

	taskScope := append([]string{}, scope.AllowHosts...)
	if isLocalTargetKind(t.Kind) {
		taskScope = append([]string{}, t.Scope...)
	}
	task := &Task{Kind: t.Kind, Target: t.Value, Scope: taskScope}
	tools := defaultTools()
	byName := map[string]*ToolDef{}
	for _, def := range tools {
		if def != nil {
			byName[def.Name] = def
		}
	}

	for i, item := range t.Playbook {
		def := byName[item.Tool]
		if def == nil {
			return plan, fmt.Errorf("tool not registered: %s", item.Tool)
		}
		if !def.Enabled {
			return plan, fmt.Errorf("tool disabled: %s", item.Tool)
		}
		argv, err := buildArgs(def, item.Params, task, eng)
		if err != nil {
			return plan, fmt.Errorf("%s: %w", item.Tool, err)
		}
		if err := safetyForTool(def.Name, t.Kind, argv, item.Params, taskScope, eng.Exclusions); err != nil {
			return plan, fmt.Errorf("%s: %w", item.Tool, err)
		}
		if err := comboCheckStepScope(item.Params, scope); err != nil {
			return plan, fmt.Errorf("%s: %w", item.Tool, err)
		}
		plan.Steps = append(plan.Steps, ComboStep{
			ID:               comboStepID(plan.ScopeSHA256, plan.Target, i, argv),
			Index:            i,
			Phase:            string(comboPhaseForTool(item.Tool)),
			Tool:             item.Tool,
			Argv:             redactSecretsAll(argv),
			Params:           redactSecretsMap(item.Params),
			Rationale:        redactSecrets(item.Rationale),
			Risk:             def.Risk,
			ApprovalRequired: true,
			ScopeCheck:       "passed",
		})
	}
	return plan, nil
}

func writeComboJSON(w io.Writer, plan ComboPlan) error {
	b, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

func writeComboMarkdown(w io.Writer, plan ComboPlan) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# AEGIS-7 combo plan\n\n")
	fmt.Fprintf(&b, "- Target: `%s` (%s)\n", plan.Target, plan.TargetKind)
	fmt.Fprintf(&b, "- Scope SHA-256: `%s`\n", plan.ScopeSHA256)
	fmt.Fprintf(&b, "- Profile: `%s`\n", plan.Profile)
	fmt.Fprintf(&b, "- Autonomy: `%s`\n", plan.Autonomy)
	fmt.Fprintf(&b, "- External inference: `%t`\n", plan.ExternalInference)
	fmt.Fprintf(&b, "- Telemetry: `%s`\n", plan.Telemetry)
	fmt.Fprintf(&b, "- Gate: %s\n\n", plan.Gate)
	fmt.Fprintf(&b, "## Capability combos\n\n%s\n\n", strings.Join(plan.CapabilityCombos, ", "))
	fmt.Fprintf(&b, "## Steps\n\n")
	for _, s := range plan.Steps {
		fmt.Fprintf(&b, "### %s — %s\n\n", s.ID, s.Tool)
		fmt.Fprintf(&b, "- Phase: `%s`\n", s.Phase)
		fmt.Fprintf(&b, "- Risk: %s\n", s.Risk)
		fmt.Fprintf(&b, "- Approval: required\n")
		fmt.Fprintf(&b, "- Rationale: %s\n", s.Rationale)
		fmt.Fprintf(&b, "- argv: `%s`\n\n", strings.Join(s.Argv, " "))
	}
	fmt.Fprintf(&b, "## Post-execution oracles\n\n%s\n\n", strings.Join(plan.PostRunOracles, ", "))
	fmt.Fprintf(&b, "This plan contains proposals only. No command is executed until it is approved in Aegis.\n")
	_, err := w.Write([]byte(b.String()))
	return err
}

func readComboEngagement(path string) (Engagement, error) {
	var eng Engagement
	p := strings.TrimSpace(path)
	if p == "" {
		return eng, nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return eng, fmt.Errorf("read engagement: %w", err)
	}
	var wrapper struct {
		Engagement Engagement `json:"engagement"`
	}
	if err := json.Unmarshal(b, &wrapper); err != nil {
		return eng, fmt.Errorf("decode engagement: %w", err)
	}
	return wrapper.Engagement, nil
}

// queueComboPlan records the planned steps as pending approval proposals in a
// local state file. It never runs a command and never edits engagement rules.
func queueComboPlan(plan ComboPlan, dataPath string) ([]ToolCall, []error, error) {
	if isLocalTargetKind(plan.TargetKind) {
		return nil, nil, fmt.Errorf("queuing local combos is not supported; use the target plan API")
	}
	if _, err := os.Stat(dataPath); err != nil {
		return nil, nil, fmt.Errorf("state file %s is unavailable: %w", dataPath, err)
	}
	store, err := NewStore(dataPath, loadBrand(), defaultTools())
	if err != nil {
		return nil, nil, err
	}
	srv := &Server{store: store}
	tgt, _, err := srv.ingestOne(targetIngestRequest{
		Input: plan.Target, Scope: append([]string{}, plan.ScopeRules...), Queue: false,
	})
	if err != nil {
		return nil, nil, err
	}
	queued := []ToolCall{}
	errs := []error{}
	for _, step := range plan.Steps {
		rationale := fmt.Sprintf("Combo step %s (%s): %s", step.ID, step.Phase, step.Rationale)
		call, _, err := srv.queueProposal(tgt.TaskID, step.Tool, step.Params, rationale)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", step.ID, err))
			continue
		}
		queued = append(queued, call)
	}
	return queued, errs, nil
}

// comboPlanHandler derives a plan from an already-ingested target. It reads
// state only; proposals are created through the normal /api/tools/propose path.
func (s *Server) comboPlanHandler(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TargetID string `json:"targetId"`
		Username string `json:"username,omitempty"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, "invalid JSON")
		return
	}
	var tgt *Target
	var eng Engagement
	s.store.View(func(st *State) {
		tgt = findTarget(st, strings.TrimSpace(in.TargetID))
		eng = st.Engagement
	})
	if tgt == nil {
		apiError(w, 404, "target not found")
		return
	}
	if isLocalTargetKind(tgt.Kind) {
		apiError(w, 400, "combo planning for local targets is CLI-only")
		return
	}
	if strings.TrimSpace(in.Username) != "" {
		eng.Username = strings.TrimSpace(in.Username)
	}
	var scope bytes.Buffer
	for _, rule := range tgt.Scope {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue
		}
		fmt.Fprintf(&scope, "allow host %s\n", rule)
	}
	plan, err := buildComboPlan(tgt.Value, scope.Bytes(), eng)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, plan)
}

func runComboCLI(args []string) int {
	fs := flag.NewFlagSet("combo", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	scopePath := fs.String("scope", "", "scope file (required)")
	targetValue := fs.String("target", "", "authorized target (required)")
	format := fs.String("format", "md", "output format: md or json")
	out := fs.String("out", "", "write plan to file instead of stdout")
	username := fs.String("username", "", "engagement username for identified HTTP tools")
	engagementPath := fs.String("engagement", "", "read Engagement from a local state file")
	queue := fs.Bool("queue", false, "record plan steps as pending approval proposals")
	dataPath := fs.String("data", "data/state.json", "state file used with --queue")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) != 0 {
		return cliError("combo takes no positional arguments")
	}
	if strings.TrimSpace(*scopePath) == "" {
		return cliError("combo requires --scope <file>")
	}
	if strings.TrimSpace(*targetValue) == "" {
		return cliError("combo requires --target <value>")
	}
	f := strings.ToLower(strings.TrimSpace(*format))
	if f != "md" && f != "json" {
		return cliError("combo --format must be md or json")
	}
	scopeBytes, err := os.ReadFile(*scopePath)
	if err != nil {
		return cliError("read scope: %v", err)
	}
	eng, err := readComboEngagement(*engagementPath)
	if err != nil {
		return cliError("%v", err)
	}
	if strings.TrimSpace(eng.Username) == "" {
		eng.Username = strings.TrimSpace(*username)
	}
	plan, err := buildComboPlan(*targetValue, scopeBytes, eng)
	if err != nil {
		return cliError("build combo plan: %v", err)
	}

	var w io.Writer = os.Stdout
	path := strings.TrimSpace(*out)
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return cliError("create output directory: %v", err)
		}
		fh, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if err != nil {
			return cliError("create output: %v", err)
		}
		defer fh.Close()
		w = fh
	}
	if f == "json" {
		err = writeComboJSON(w, plan)
	} else {
		err = writeComboMarkdown(w, plan)
	}
	if err != nil {
		return cliError("write combo plan: %v", err)
	}
	if path != "" {
		fmt.Fprintf(os.Stderr, "aegis-7: wrote combo plan to %s\n", path)
	}

	if *queue {
		queued, errs, err := queueComboPlan(plan, *dataPath)
		if err != nil {
			return cliError("queue combo: %v", err)
		}
		fmt.Fprintf(os.Stderr, "aegis-7: queued %d/%d proposals as pending approvals\n", len(queued), len(plan.Steps))
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "aegis-7: queue skipped: %v\n", e)
		}
	}
	return 0
}
