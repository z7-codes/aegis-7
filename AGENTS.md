# Agent rules
- argv arrays only, never shell strings.
- Never change `safetyForTool`, `checkForbiddenArgs`, `scope.go`, `hostInScope`, or `autopilotArgvSafety` without a dedicated failing test first.
- Every task: write the failing test, run it, confirm red, then implement, then confirm green.
- `go test ./...` and `golangci-lint run` must pass before you finish any task.
- New autopilot behaviour must be behind a field on `AutopilotConfig` with a default that preserves current manual-mode behaviour.
- One task per commit. Do not reformat unrelated files. No new third-party dependencies without saying why.
- Never weaken the append-only step log, the redaction path, or the evidence capture.
- Do not edit numbers in `docs/COMPETITIVE.md` or `docs/M3-RESULTS.md`.
