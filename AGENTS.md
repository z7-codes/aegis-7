# Agent rules
- argv arrays only, never shell strings.
- Never change `safetyForTool`, `checkForbiddenArgs`, `scope.go`, `hostInScope` or the redaction path without a dedicated failing test.
- Test first, then code. `go test ./...` must be green before every commit.
- New autopilot behaviour goes behind an `AutopilotConfig` field whose zero value preserves manual mode.
- One task per commit. No unrelated reformatting. No new dependencies.
- Never weaken the append-only step log or evidence capture.
- Hard stops are opt-in; demotion is default because budget + wall-clock + MaxRPS are the real ceilings.
- Do not edit numbers in docs/COMPETITIVE.md or docs/M3-RESULTS.md.
