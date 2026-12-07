# AEGIS-7 Roadmap

Owner plan. This is an engineering roadmap, not marketing.

## North star

AEGIS-7 wins as the **local, evidence-first, operator-controlled** pentest cockpit.

It should be the safest way to run serious authorized security work:
- deterministic evidence over AI claims
- scope/budget/rate/approval gates that cannot be bypassed by the model
- zero telemetry, single binary, one state file
- composable with the Linux tools and local models an operator already trusts

AEGIS-7 does **not** compete by promising unauthorized autonomy. It competes by being trustworthy, replayable, and fast.

## Positioning (honest)

| Tool class | Examples | Their strength | AEGIS-7 edge | AEGIS-7 gap to close |
| --- | --- | --- | --- | --- |
| Commercial autonomous pentest platforms | XBOW, Horizon3 NodeZero, Pentera, RunSybil | Scale, managed infra, continuous attack paths, enterprise reporting | Local-first, no data egress, auditable evidence, deterministic replay, zero vendor lock-in | Attack-graph depth, integrations (Jira/Slack/CI), RBAC/SSO, managed scheduling |
| Agentic LLM pentest projects | PentestGPT, Pentagi, Strix, Shannon, HexStrike | Fast ideation, flexible agent loops, community prompts | Hard safety gates, measured budget, evidence oracles, reproducible runs, Go binary | Local-model planner UX, richer playbooks, browser agent, memory across engagements |
| Proxy + AI assistants | Burp Suite AI | Best-in-class interception/manual workflow | Orchestrates whole toolchain, asset graph, autopilot verification, CLI-native | Live proxy/MITM UX, plugin ecosystem, scanner parity, intruder-style fuzz UI |

## Principles (non-negotiable)

1. Scope is a contract. Out-of-scope requests are refused before send.
2. Every impactful action is explainable, logged, and approval-gated.
3. Evidence is machine-checkable (request/response/diff/replay/artifact).
4. Budget/rate are measured from real wire requests, not estimates.
5. No telemetry. No hidden egress. No cloud dependency for core operation.
6. No "guaranteed vuln / no duplicates / autonomous pwn" claims.

## What exists today (baseline)

- Single Go binary, embedded UI, JSON state, 0600 vault.
- 88 argv-only tool adapters + tool packs; safety/forbidden-arg validation.
- Scope lock, hard-mode approvals, rate gate, request budget.
- Traffic capture, asset graph, hunt advisor, traffic validators.
- Oracles: reflection, status-diff, SQLi/XSS/SSTI/LFI/SSRF, auth-bypass, CORS, open-redirect, GraphQL field authz, business-logic, race, chain; BOLA two-identity check.
- Autopilot `step()` loop with measured wire budget, constraints, replay, decay, hard stops.
- Evidence-backed findings, human validation gate, markdown report.

## Roadmap

### P0 — Trust and correctness (keep green)
- [x] Measured request budget (wire count), 10% accuracy gate.
- [x] Scope gate inside replay transport (including redirects).
- [x] BOLA verified only on foreign-owner evidence.
- [x] Deterministic race/bench/oracle tests (`-race` twice).
- [x] CI gate: Go formatting, vet, uncached race tests, build, JavaScript syntax, and playbook schema.
- [ ] Fuzz/property tests for scope parser, URL normalizer, argv builder.
- [ ] Signed run manifest (inputs, tool versions, scope hash, timestamps).

### P1 — Operator workflow (next)
- [x] `aegis-7 doctor` and `GET /api/doctor` (tool detection, state/vault health, config warnings).
- [x] Evidence pack export: downloadable JSON with finding, linked task, bounded traffic, and Markdown report.
- [x] SARIF 2.1.0 findings export.
- [ ] JSONL / DefectDojo-compatible export.
- [ ] Session snapshot import/export (redacted).
- [ ] Finding timeline: every claim links to artifact IDs.
- [ ] Replay-from-finding UI (one click, shows argv/request diff).
- [ ] Project workspace selector (separate state files per engagement).

### P2 — Safe agentic planner (local-model first)
- [ ] Planner interface: Ollama / OpenAI-compatible local endpoint.
- [ ] Strict JSON schema output (`candidate`, `rationale`, `expected evidence`, `risk`).
- [ ] Planner can propose only; execution always goes through existing approval/budget/scope gates.
- [ ] Prompt-injection defenses: tool output treated as untrusted data, quoted/structured context, no secret echo.
- [ ] Per-step model trace stored as artifact (redacted).
- [ ] Eval harness for planner quality (no live targets; fixture-based).

### P3 — Coverage & verification depth
- [ ] OpenAPI/Postman/HAR import -> surface map.
- [ ] Auth matrix (unauth/user/admin) with diff evidence.
- [ ] JWT/session checks (exp, alg confusion guard, audience/issuer diff) as evidence-only validators.
- [ ] OAST/collaborator workflow wired into UI (SSRF/XXE/blind checks) with target-hit proof.
- [ ] File upload, path traversal, command-injection oracles (safe fixtures first).
- [ ] Browser evidence recorder (Playwright/CDP trace) for XSS/CSRF flows.
- [ ] GraphQL schema diff + authz depth.

### P4 — Team/local enterprise
- [ ] Local RBAC-lite profiles (viewer/operator/admin) for shared host.
- [ ] Append-only audit log (hash-chained).
- [ ] Report signing and verification.
- [ ] Jira/GitHub/DefectDojo webhook exporters (opt-in).
- [ ] Plugin SDK for custom oracles/tools (same safety contract).

## Metrics (measured, not claimed)

Track per release:
- recall/FP/determinism on pinned local labs (self-graded labeled)
- external-evidence runs (labeled separately)
- requests per verified finding
- out-of-scope request count (must be 0)
- budget accuracy (reported vs wire)
- time-to-first-verified-finding
- crash/timeout/stuck rate

Never publish a competitor comparison without running the same target, same budget, same scope, same evidence bar.

## Definition of "professional"

A release is professional when:
- clean build, tests green twice with race
- docs match behavior
- no dead UI actions
- every finding can be replayed from stored evidence
- every autopilot action has a reason and an artifact
- defaults are safe (loopback bind, manual mode, hard mode available)
