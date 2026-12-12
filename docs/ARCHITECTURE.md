# Architecture

## Shape

One Go binary serving an embedded UI and a JSON REST API over a single
mutex-guarded state file. No database, no queue, no external service.

```
main.go      flags, server wiring, embedded static FS
store.go     State, Update/View, atomic write, logging
auth.go      credential vault (0600 sibling file), redaction
targets.go   target classification and playbook stubs
tools.go     registry, buildArgs, safety gates, runCommand, ingestOutput
hunt.go      surface index, pattern matching, advice, triage
report.go    markdown report generation
api.go       HTTP routes
static/      embedded UI
```

## Hunt and autonomous operation

The Agents page stores operator-visible agent profiles; it is not itself a
multi-agent execution runtime. Hunt is a deterministic, evidence-derived
advisor: it indexes existing in-scope state, matches reviewed playbooks, and
returns approval-gated suggestions. Its ranking is heuristic, not a severity,
confidence, or verification score. Each suggestion exposes its additive
ranking factors so an operator can see why it was ordered.

Autopilot is a separate, explicit mode that can execute bounded checks. Its
budget, timeout, scope, and stop conditions remain independent of Hunt advice.
Captured-traffic validation is read-only and can produce leads, but does not
send requests or change a finding's human-validation state. Each lead includes
the impact or exploitability questions that its captured evidence does not
resolve.

## Request lifecycle

```
proposal (UI or /api/hunt/advice/queue)
  → tool registered and enabled?
  → hard-mode rationale length?
  → buildArgs (placeholder expansion, header/body validation)
  → safetyForTask (scope, exclusions, forbidden classes, local paths)
  → ToolCall{proposed} + Approval{pending}
human decision
  → approved | rejected
run
  → rebuild argv from the live registry
  → re-check scope and exclusions
  → rateGate.wait
  → exec.CommandContext with timeout and cappedWriter
  → redact output, persist artifact, ingest assets on exit 0
```

## State

All mutations go through `store.Update` under one mutex, then an atomic
write-temp-and-rename. Credentials are the only thing outside `state.json`.

## Invariants

- argv arrays only.
- Every run re-validates scope; proposal-time validation is not sufficient.
- Output caps and timeouts are unconditional.
- Scope is derived from the task, never from observed responses.

## Trade-offs

Single-process and single-file means no clustering and a whole-file write per
mutation. Accepted: the working set is one operator and a few thousand entries.
