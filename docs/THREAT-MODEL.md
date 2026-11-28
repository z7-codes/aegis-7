# Threat model

## What AEGIS-7 protects against

**Command construction.** argv arrays with per-parameter validation: header names
matched against `^[A-Za-z0-9][A-Za-z0-9-]*$`, CRLF and NUL rejected, curl `@file`
expansion blocked, `Host` and `Proxy-Authorization` overrides refused unless
explicitly allowed. No shell means no quoting bugs.

**Scope drift.** Proposal-time and execution-time scope checks, deny-before-allow
ordering, exclusion re-check in `safetyForTask`.

**Secret spill.** Vault in a `0600` sibling file, placeholders expanded only into a
throwaway argv, shape-based redaction across commands, results, notes, traffic,
findings and reports.

**Runaway commands.** Per-tool timeout, 600 s ceiling, 512 KB stdout cap, 128 KB
stderr cap.

**Resource exhaustion of the target.** `MaxRPS` gate plus low default rates
(`-rate 10`, `-rate-limit 5`, `-rl 5`).

## What it does not protect against

**The console itself.** No built-in authentication. A non-loopback `-addr` writes a
warning to the log and nothing more. Put it behind an authenticated proxy.

**A compromised local machine.** The vault is `0600`, not encrypted at rest.

**Malicious tool output.** Output is parsed by regex and truncated; a hostile tool
could still produce misleading assets. Exit code 0 gates ingestion.

**Browser capture.** The extension posts to your local console only, but a page can
still influence what is captured.

## Trust boundaries

| Boundary | Trust |
| --- | --- |
| operator → console | trusted, but scope-checked |
| console → target | untrusted response, scope-checked request |
| console → tool binaries | trusted if present on `PATH` |
| extension → console | local only, body-capped |
| report output | untrusted until human-validated |
