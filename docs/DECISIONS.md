# Decisions

Short ADR log. Newest last.

## D1 — Single JSON state file, no database
One operator, one working set. Atomic rename keeps writes crash-safe. Revisit only
if the state grows past a few thousand entries.

## D2 — argv arrays, no shell
Eliminates quoting bugs and injection through parameters. Cost: no pipelines; a
tool needing one gets a template of its own.

## D3 — Approval per command, not per session
Programs that forbid unattended testing cannot be served by a session token. Hard
mode enforces one decision per call.

## D4 — No built-in authentication
Keeps the binary dependency-free. Loopback default plus a log warning; the operator
owns the proxy.

## D5 — CSP domains stay out of scope
A CSP allow-list is a trust statement by the target, not an authorization from the
program. Mapping them is useful; probing them uninvited is not.

## D6 — Originality is always `unknown`
Private duplicate databases are not reachable. Claiming non-duplicate status would
be a guess.

## D7 — Advice, not autonomy
The hunt engine ranks; it does not assert. A candidate is a question, not a finding.
