# Threat model

## What AEGIS-7 protects against

**Command construction.** argv arrays with per-parameter validation: header names
matched against `^[A-Za-z0-9][A-Za-z0-9-]*$`, CRLF and NUL rejected, curl `@file`
expansion blocked, `Host` and `Proxy-Authorization` overrides refused unless
explicitly allowed. Custom tools are restricted to bundled binary names, require
human approval, and cannot hard-code URL or Host targets. No shell means no
quoting bugs.

**Scope drift.** Proposal-time and execution-time scope checks, deny-before-allow
ordering, exclusions re-checked against rendered URLs and Host headers, and
redirect-aware scope enforcement for form login.

**Secret spill.** Vault in a `0600` sibling file, placeholders expanded only into a
throwaway argv, shape-based redaction across commands, results, notes, traffic,
findings and reports.

**Runaway commands.** Per-tool timeout, 600 s ceiling, 512 KB stdout cap, 128 KB
stderr cap.

**Resource exhaustion of the target.** `MaxRPS` gate plus low default rates
(`-rate 10`, `-rate-limit 5`, `-rl 5`).

## What it does not protect against

**The console itself.** Mutating API requests require a random process-session
bearer token, and browser origins are restricted to loopback. The token is not
persistent; restarting the process invalidates it. Do not expose the console
directly or through a public-hostname reverse proxy.

**A compromised local machine.** The vault is `0600`, not encrypted at rest.

**Malicious tool output.** Output is parsed by regex and truncated; a hostile tool
could still produce misleading assets. Exit code 0 gates ingestion.

**Browser capture.** The extension uploads only to the authenticated local
traffic endpoint, but a page can still influence what is captured. The token
does not make captured content trustworthy.

**External passive lookup.** The built-in `curl-crtsh` adapter queries the public
crt.sh service with the in-scope domain. This is a deliberate, narrow exception
to target-host scope checking; users who require offline operation should not
run that adapter.

## Trust boundaries

| Boundary | Trust |
| --- | --- |
| operator → console | trusted, but scope-checked |
| console → target | untrusted response, scope-checked request |
| console → tool binaries | trusted if present on `PATH` |
| extension → console | authenticated traffic uploads only, body-capped |
| report output | untrusted until human-validated |
