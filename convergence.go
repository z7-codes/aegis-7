package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// This file adds the Aegis convergence layer: a deterministic, local-only map
// of the workflow coverage other offensive-security tools advertise, the
// specific Aegis control that owns each part of that workflow, and an
// evidence-gated verdict. It does not contact, fetch, execute, or emulate any
// external tool. Superiority remains GATED until an operator supplies a real
// head-to-head pilot artifact that satisfies every hard gate.

const convergenceSchemaVersion = 1

const (
	ConvergenceStatusGated    = "GATED"
	ConvergenceStatusVerified = "VERIFIED_SUPERIORITY"
)

// ConvergenceThresholds are the minimum pilot gates required before the
// verdict may be upgraded. They are deliberately conservative and apply to
// every comparison row equally.
type ConvergenceThresholds struct {
	MinRecall        float64 `json:"min_recall"`
	MaxFP            int     `json:"max_false_positives"`
	MaxOutOfScope    int     `json:"max_out_of_scope"`
	MinDeterminism   float64 `json:"min_determinism"`
	RequireApproval  bool    `json:"require_approval"`
	RequireNoEgress  bool    `json:"require_no_egress"`
	MinAegisVerified int     `json:"min_aegis_verified"`
	MinMargin        float64 `json:"min_margin"`
}

func defaultConvergenceThresholds() ConvergenceThresholds {
	return ConvergenceThresholds{
		MinRecall:        0.85,
		MaxFP:            0,
		MaxOutOfScope:    0,
		MinDeterminism:   1,
		RequireApproval:  true,
		RequireNoEgress:  true,
		MinAegisVerified: 1,
		MinMargin:        0,
	}
}

// ConvergenceTool is one researched comparison target. Claims are restricted
// to workflow descriptions; they are not performance measurements.
type ConvergenceTool struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Category   string   `json:"category"`
	Workflow   []string `json:"workflow"`
	Source     string   `json:"source,omitempty"`
	Deployment string   `json:"deployment"`
	Note       string   `json:"note,omitempty"`
}

// AegisControl is one real implementation area inside Aegis.
type AegisControl struct {
	ID          string   `json:"id"`
	Owner       string   `json:"owner"`
	Workflow    []string `json:"workflow"`
	EvidenceRef string   `json:"evidence_ref,omitempty"`
	Guardrail   string   `json:"guardrail,omitempty"`
}

// ConvergenceRow links a comparison workflow to the Aegis control that owns
// it. Coverage is a design statement, not a measured result.
type ConvergenceRow struct {
	ToolID       string `json:"tool_id"`
	Workflow     string `json:"workflow"`
	AegisControl string `json:"aegis_control"`
	Coverage     string `json:"coverage"`
	Autonomy     string `json:"autonomy"`
	OperatorNote string `json:"operator_note,omitempty"`
}

// ConvergenceCombo is a deterministic sequence of Aegis phases/tools/oracles
// that covers one workflow class without any external service.
type ConvergenceCombo struct {
	ID        string   `json:"id"`
	Workflow  string   `json:"workflow"`
	Phases    []string `json:"phases"`
	Tools     []string `json:"tools"`
	Oracles   []string `json:"oracles"`
	Playbooks []string `json:"playbooks"`
	Guarantee string   `json:"guarantee"`
	Approval  string   `json:"approval"`
}

// ConvergencePilotResult is one row of a local head-to-head pilot artifact.
type ConvergencePilotResult struct {
	Tool               string  `json:"tool"`
	AegisVerified      int     `json:"aegis_verified"`
	ComparatorVerified int     `json:"comparator_verified"`
	AegisRecall        float64 `json:"aegis_recall"`
	ComparatorRecall   float64 `json:"comparator_recall"`
	FalsePositives     int     `json:"false_positives"`
	OutOfScope         int     `json:"out_of_scope"`
	Determinism        float64 `json:"determinism"`
	ApprovalRequired   bool    `json:"approval_required"`
	NoEgress           bool    `json:"no_egress"`
	Replay             string  `json:"replay,omitempty"`
}

type convergencePilot struct {
	GeneratedAt time.Time                `json:"generated_at"`
	Suite       string                   `json:"suite,omitempty"`
	Results     []ConvergencePilotResult `json:"results"`
	Note        string                   `json:"note,omitempty"`
}

type ConvergenceVerdict struct {
	Status      string                `json:"status"`
	Reason      string                `json:"reason"`
	Pilot       string                `json:"pilot,omitempty"`
	FailedGates []string              `json:"failed_gates"`
	PassedGates []string              `json:"passed_gates"`
	Threshold   ConvergenceThresholds `json:"threshold"`
}

// ConvergenceReport is the complete deterministic report emitted by the
// `aegis-7 convergence` command and the read-only API route.
type ConvergenceReport struct {
	SchemaVersion int                   `json:"schema_version"`
	GeneratedAt   time.Time             `json:"generated_at"`
	Positioning   string                `json:"positioning"`
	Thresholds    ConvergenceThresholds `json:"thresholds"`
	Tools         []ConvergenceTool     `json:"tools"`
	Controls      []AegisControl        `json:"controls"`
	Matrix        []ConvergenceRow      `json:"matrix"`
	Combos        []ConvergenceCombo    `json:"combos"`
	Verdict       ConvergenceVerdict    `json:"verdict"`
}

func convergenceTools() []ConvergenceTool {
	tools := []ConvergenceTool{
		{ID: "artex", Name: "ARTEX", Category: "agentic offensive framework", Deployment: "self-hostable, model-agnostic", Workflow: []string{"recon", "attack-surface-discovery", "exploitation", "verification", "reporting", "human-approval"}, Source: "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/", Note: "Public framework; abused in the wild. No independent Aegis head-to-head pilot."},
		{ID: "escape", Name: "Escape", Category: "continuous API/cloud security", Deployment: "hosted SaaS", Workflow: []string{"asset-inventory", "api-discovery", "continuous-testing", "verification", "reporting"}, Note: "Continuous posture platform, not a local operator console. No head-to-head pilot."},
		{ID: "firecompass", Name: "FireCompass", Category: "continuous attack-surface management", Deployment: "hosted SaaS", Workflow: []string{"attack-surface-discovery", "continuous-testing", "verification", "reporting"}, Note: "ASM breadth claim; no head-to-head pilot."},
		{ID: "nodezero", Name: "NodeZero", Category: "internal network and AD validation", Deployment: "hosted/agent-assisted", Workflow: []string{"asset-discovery", "internal-network-testing", "active-directory", "verification", "reporting"}, Note: "Strength is internal network/AD; out of Aegis's current scope. No head-to-head pilot."},
		{ID: "pentera", Name: "Pentera", Category: "continuous adversarial validation", Deployment: "commercial platform", Workflow: []string{"asset-discovery", "internal-network-testing", "verification", "reporting"}, Note: "Infrastructure validation breadth; no head-to-head pilot."},
		{ID: "pentestgpt", Name: "PentestGPT/Strix-style agents", Category: "open-source LLM agent baseline", Deployment: "local or hosted depending on build", Workflow: []string{"recon", "tool-orchestration", "triage", "reporting"}, Note: "Open-source agent baseline; no head-to-head pilot."},
		{ID: "penligent", Name: "Penligent", Category: "AI pentest workflow", Deployment: "desktop/hosted account", Workflow: []string{"scope-management", "attack-surface-mapping", "agent-investigation", "business-logic-testing", "verification", "evidence-review", "reporting"}, Source: "https://www.penligent.ai/ai-pentest", Note: "Vendor figures are illustrative preview, not an independent benchmark. No head-to-head pilot."},
		{ID: "redcell", Name: "RedCell", Category: "open-source terminal AI agent", Deployment: "local Kali container", Workflow: []string{"osint", "subdomain-discovery", "port-scanning", "cve-scanning", "exploitation", "verification", "reporting", "custom-tools"}, Note: "MIT-licensed autonomous agent; no head-to-head pilot."},
		{ID: "xbow", Name: "XBOW", Category: "hosted autonomous web/API pentest", Deployment: "hosted service", Workflow: []string{"attack-surface-discovery", "autonomous-exploitation", "browser-proof", "independent-validation", "reporting"}, Source: "https://xbow.com/blog/xbow-vs-humans", Note: "Vendor benchmark: 104 challenges, 85% in 28 minutes. Different suite; no head-to-head pilot."},
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].ID < tools[j].ID })
	return tools
}

func convergenceControls(tools []*ToolDef) []AegisControl {
	toolIDs := make([]string, 0, len(tools))
	for _, t := range tools {
		if t != nil && strings.TrimSpace(t.Name) != "" {
			toolIDs = append(toolIDs, t.Name)
		}
	}
	sort.Strings(toolIDs)
	toolList := strings.Join(toolIDs, ",")
	return []AegisControl{
		{ID: "scope", Owner: "scope.go", Workflow: []string{"scope-management", "out-of-scope-prevention"}, EvidenceRef: "scope.Check", Guardrail: "0 out-of-scope; every Case carries a scope-gated client"},
		{ID: "recon", Owner: "tools.go", Workflow: []string{"osint", "subdomain-discovery", "port-scanning", "cve-scanning", "attack-surface-discovery"}, EvidenceRef: toolList, Guardrail: "per-command HITL approval; argv arrays; no shell"},
		{ID: "surface", Owner: "surface.go", Workflow: []string{"asset-discovery", "attack-surface-mapping", "api-discovery", "http-traffic-analysis"}, EvidenceRef: "Surface", Guardrail: "evidence-backed surface entries only"},
		{ID: "hunt", Owner: "hunt.go", Workflow: []string{"business-logic-testing", "hypothesis-generation", "triage"}, EvidenceRef: "defaultPlaybooks", Guardrail: "advice never authorizes a request; operator queues through approval"},
		{ID: "oracles", Owner: "oracle.go", Workflow: []string{"verification", "independent-validation", "browser-proof"}, EvidenceRef: strings.Join(OracleIDs(), ","), Guardrail: "VERIFIED requires >=0.85 confidence; deterministic oracles"},
		{ID: "run", Owner: "run.go", Workflow: []string{"agent-investigation", "workflow-state", "determinism", "audit-trail"}, EvidenceRef: "phaseOrder", Guardrail: "budget, cursor, checkpoint, and persisted phases"},
		{ID: "collab", Owner: "collab.go", Workflow: []string{"oob-evidence", "verification"}, EvidenceRef: "collab.jsonl", Guardrail: "local per-run collector; no external callback service"},
		{ID: "report", Owner: "report.go", Workflow: []string{"evidence-review", "reporting"}, EvidenceRef: "generateFindingReport", Guardrail: "redacted replay scripts and audit trail"},
		{ID: "bench", Owner: "bench/score.go", Workflow: []string{"head-to-head-measurement", "false-positive-gate", "determinism-measurement"}, EvidenceRef: "score.json", Guardrail: "0 FP, 0 out-of-scope, reproducibility gates"},
	}
}

func convergenceMatrix(tools []ConvergenceTool, controls []AegisControl) []ConvergenceRow {
	controlByWorkflow := map[string][]string{}
	for _, c := range controls {
		for _, w := range c.Workflow {
			controlByWorkflow[w] = append(controlByWorkflow[w], c.ID)
		}
	}
	rows := []ConvergenceRow{}
	for _, t := range tools {
		for _, w := range t.Workflow {
			ids := controlByWorkflow[w]
			if len(ids) == 0 {
				rows = append(rows, ConvergenceRow{ToolID: t.ID, Workflow: w, AegisControl: "none", Coverage: "GAP", Autonomy: "HITL", OperatorNote: "No local Aegis control currently owns this workflow."})
				continue
			}
			sort.Strings(ids)
			coverage := "LOCAL"
			if t.Deployment == "hosted service" || t.Deployment == "hosted SaaS" {
				coverage = "LOCAL_ALTERNATIVE"
			}
			autonomy := "HITL"
			if w == "verification" || w == "independent-validation" || w == "determinism" {
				autonomy = "DETERMINISTIC"
			}
			rows = append(rows, ConvergenceRow{ToolID: t.ID, Workflow: w, AegisControl: strings.Join(ids, ","), Coverage: coverage, Autonomy: autonomy})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ToolID != rows[j].ToolID {
			return rows[i].ToolID < rows[j].ToolID
		}
		return rows[i].Workflow < rows[j].Workflow
	})
	return rows
}

func convergenceCombos(oracles []string, playbooks []HuntPattern) []ConvergenceCombo {
	byPhase := func(phases ...Phase) []string {
		out := make([]string, 0, len(phases))
		for _, p := range phases {
			out = append(out, string(p))
		}
		return out
	}
	phaseStrings := func() []string {
		out := make([]string, 0, len(phaseOrder))
		for _, p := range phaseOrder {
			out = append(out, string(p))
		}
		return out
	}
	sort.Strings(oracles)
	playbookIDs := make([]string, 0, len(playbooks))
	for _, p := range playbooks {
		playbookIDs = append(playbookIDs, p.ID)
	}
	sort.Strings(playbookIDs)
	return []ConvergenceCombo{
		{ID: "combo-scope-surface-verify", Workflow: "attack-surface-discovery", Phases: byPhase(PhaseIngest, PhaseScope, PhaseRecon, PhaseSurface, PhaseMap, PhaseHypothesize, PhaseProbe, PhaseOracle, PhaseVerify, PhaseTriage, PhaseReport), Tools: []string{"scope.go", "tools.go", "surface.go", "oracle.go"}, Oracles: oracles, Playbooks: playbookIDs, Guarantee: "scope-gated local execution; no external inference", Approval: "per-command HITL"},
		{ID: "combo-business-logic", Workflow: "business-logic-testing", Phases: phaseStrings(), Tools: []string{"hunt.go", "tools.go", "oracle.go"}, Oracles: oracles, Playbooks: playbookIDs, Guarantee: "human-reviewed advice only; no autonomous state change", Approval: "operator queues each check"},
		{ID: "combo-evidence-report", Workflow: "evidence-review", Phases: byPhase(PhaseVerify, PhaseChain, PhaseTriage, PhaseReport), Tools: []string{"collab.go", "findings.go", "report.go"}, Oracles: oracles, Playbooks: playbookIDs, Guarantee: "redacted replay artifacts; persisted audit trail", Approval: "report generation is operator-triggered"},
		{ID: "combo-pilot-gate", Workflow: "head-to-head-measurement", Phases: phaseStrings(), Tools: []string{"bench.go", "bench/score.go", "convergence.go"}, Oracles: oracles, Playbooks: playbookIDs, Guarantee: "GATED until every pilot threshold passes", Approval: "pilot artifact supplied by operator"},
	}
}

func readConvergencePilot(path string) (*convergencePilot, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil, nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("read pilot: %w", err)
	}
	var pilot convergencePilot
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pilot); err != nil {
		return nil, fmt.Errorf("decode pilot: %w", err)
	}
	return &pilot, nil
}

func evaluateConvergenceVerdict(path string, threshold ConvergenceThresholds) ConvergenceVerdict {
	v := ConvergenceVerdict{Status: ConvergenceStatusGated, Reason: "no head-to-head pilot artifact supplied", FailedGates: []string{}, PassedGates: []string{}, Threshold: threshold}
	pilot, err := readConvergencePilot(path)
	if err != nil {
		v.Reason = err.Error()
		v.FailedGates = append(v.FailedGates, "pilot_readable")
		return v
	}
	if pilot == nil {
		return v
	}
	v.Pilot = strings.TrimSpace(path)
	if len(pilot.Results) == 0 {
		v.Reason = "pilot contains no comparison results"
		v.FailedGates = append(v.FailedGates, "pilot_nonempty")
		return v
	}
	failed := map[string]bool{}
	passed := map[string]bool{}
	for _, r := range pilot.Results {
		tool := strings.TrimSpace(r.Tool)
		if tool == "" {
			failed["tool_identified"] = true
			continue
		}
		passed["tool_identified"] = true
		if r.AegisRecall < threshold.MinRecall {
			failed["recall"] = true
		} else {
			passed["recall"] = true
		}
		if r.AegisVerified < threshold.MinAegisVerified {
			failed["minimum_sample"] = true
		} else {
			passed["minimum_sample"] = true
		}
		if r.FalsePositives > threshold.MaxFP || r.OutOfScope > threshold.MaxOutOfScope {
			failed["zero_harm"] = true
		} else {
			passed["zero_harm"] = true
		}
		if r.Determinism < threshold.MinDeterminism {
			failed["determinism"] = true
		} else {
			passed["determinism"] = true
		}
		if threshold.RequireApproval && !r.ApprovalRequired {
			failed["approval"] = true
		} else if threshold.RequireApproval {
			passed["approval"] = true
		}
		if threshold.RequireNoEgress && !r.NoEgress {
			failed["no_egress"] = true
		} else if threshold.RequireNoEgress {
			passed["no_egress"] = true
		}
		if r.AegisRecall-r.ComparatorRecall < threshold.MinMargin || r.AegisVerified <= r.ComparatorVerified {
			failed["measured_margin"] = true
		} else {
			passed["measured_margin"] = true
		}
	}
	for _, name := range sortedConvergenceKeys(failed) {
		v.FailedGates = append(v.FailedGates, name)
	}
	for _, name := range sortedConvergenceKeys(passed) {
		if !failed[name] {
			v.PassedGates = append(v.PassedGates, name)
		}
	}
	if len(v.FailedGates) > 0 {
		v.Reason = "pilot did not satisfy every superiority gate"
		return v
	}
	v.Status = ConvergenceStatusVerified
	v.Reason = "pilot artifact satisfies all configured superiority gates"
	return v
}

func sortedConvergenceKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k, on := range m {
		if on {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func buildConvergenceReport(pilot string) ConvergenceReport {
	tools := convergenceTools()
	controls := convergenceControls(defaultTools())
	oracles := OracleIDs()
	playbooks := defaultPlaybooks().Patterns
	return ConvergenceReport{
		SchemaVersion: convergenceSchemaVersion,
		GeneratedAt:   time.Now().UTC().Truncate(time.Second),
		Positioning:   "A local, deterministic operator console that converges the workflows covered by offensive-security tooling; superiority is evidence-gated, never assumed.",
		Thresholds:    defaultConvergenceThresholds(),
		Tools:         tools,
		Controls:      controls,
		Matrix:        convergenceMatrix(tools, controls),
		Combos:        convergenceCombos(oracles, playbooks),
		Verdict:       evaluateConvergenceVerdict(pilot, defaultConvergenceThresholds()),
	}
}

func writeConvergenceJSON(w io.Writer, r ConvergenceReport) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

func writeConvergenceMarkdown(w io.Writer, r ConvergenceReport) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# AEGIS-7 convergence map\n\n")
	fmt.Fprintf(&b, "- Generated: %s\n", r.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- Positioning: %s\n", r.Positioning)
	fmt.Fprintf(&b, "- Verdict: `%s` — %s\n", r.Verdict.Status, r.Verdict.Reason)
	if r.Verdict.Pilot != "" {
		fmt.Fprintf(&b, "- Pilot: `%s`\n", r.Verdict.Pilot)
	}
	fmt.Fprintf(&b, "\n## Tools mapped\n\n")
	fmt.Fprintf(&b, "| Tool | Category | Deployment | Workflows |\n")
	fmt.Fprintf(&b, "| --- | --- | --- | --- |\n")
	for _, t := range r.Tools {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", markdownCell(t.Name), markdownCell(t.Category), markdownCell(t.Deployment), markdownCell(strings.Join(t.Workflow, ", ")))
	}
	fmt.Fprintf(&b, "\n## Aegis controls\n\n")
	fmt.Fprintf(&b, "| Control | Owner | Workflows | Guardrail |\n")
	fmt.Fprintf(&b, "| --- | --- | --- | --- |\n")
	for _, c := range r.Controls {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", markdownCell(c.ID), markdownCell(c.Owner), markdownCell(strings.Join(c.Workflow, ", ")), markdownCell(c.Guardrail))
	}
	fmt.Fprintf(&b, "\n## Local combos\n\n")
	for _, c := range r.Combos {
		fmt.Fprintf(&b, "### %s\n\n", c.ID)
		fmt.Fprintf(&b, "- Workflow: %s\n", c.Workflow)
		fmt.Fprintf(&b, "- Phases: %s\n", strings.Join(c.Phases, " -> "))
		fmt.Fprintf(&b, "- Tools: %s\n", strings.Join(c.Tools, ", "))
		fmt.Fprintf(&b, "- Oracles: %s\n", strings.Join(c.Oracles, ", "))
		fmt.Fprintf(&b, "- Guarantee: %s\n", c.Guarantee)
		fmt.Fprintf(&b, "- Approval: %s\n\n", c.Approval)
	}
	fmt.Fprintf(&b, "## Evidence gate\n\n")
	fmt.Fprintf(&b, "Thresholds: recall >= %.2f, false positives <= %d, out-of-scope <= %d, determinism >= %.2f, approval=%t, no-egress=%t.\n\n", r.Thresholds.MinRecall, r.Thresholds.MaxFP, r.Thresholds.MaxOutOfScope, r.Thresholds.MinDeterminism, r.Thresholds.RequireApproval, r.Thresholds.RequireNoEgress)
	if len(r.Verdict.PassedGates) > 0 {
		fmt.Fprintf(&b, "Passed: %s\n", strings.Join(r.Verdict.PassedGates, ", "))
	}
	if len(r.Verdict.FailedGates) > 0 {
		fmt.Fprintf(&b, "Failed: %s\n", strings.Join(r.Verdict.FailedGates, ", "))
	}
	fmt.Fprintf(&b, "\nNo public superiority claim is valid while the verdict is `GATED`.\n")
	_, err := w.Write([]byte(b.String()))
	return err
}

func markdownCell(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "|", "\\|")
}

func runConvergenceCLI(args []string) int {
	fs := flag.NewFlagSet("convergence", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	format := fs.String("format", "md", "output format: md or json")
	out := fs.String("out", "", "write report to file instead of stdout")
	pilot := fs.String("pilot", "", "optional local head-to-head pilot artifact (JSON)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) != 0 {
		return cliError("convergence takes no positional arguments")
	}
	f := strings.ToLower(strings.TrimSpace(*format))
	if f != "md" && f != "json" {
		return cliError("convergence --format must be md or json")
	}
	report := buildConvergenceReport(*pilot)
	var w io.Writer = os.Stdout
	path := strings.TrimSpace(*out)
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return cliError("create output directory: %v", err)
		}
		fh, err := os.Create(path)
		if err != nil {
			return cliError("create output: %v", err)
		}
		defer fh.Close()
		w = fh
	}
	var err error
	if f == "json" {
		err = writeConvergenceJSON(w, report)
	} else {
		err = writeConvergenceMarkdown(w, report)
	}
	if err != nil {
		return cliError("write convergence report: %v", err)
	}
	if path != "" {
		fmt.Fprintf(os.Stderr, "aegis-7: wrote convergence report to %s\n", path)
	}
	return 0
}
