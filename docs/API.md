# API

All routes are JSON. `GET /api/state` returns the full snapshot. The console
binds to `127.0.0.1` by default. Every non-read API request requires the random
process-session bearer token from `GET /api/session` in an `Authorization:
Bearer ...` header. The session endpoint is `no-store`; browser-origin requests
are accepted only from the same loopback origin. Do not expose the console
directly or through a public-hostname reverse proxy. For remote use, connect
through an SSH local port forward.

The browser extension needs the same token for `POST /api/traffic`. Copy it
from **Tools Registry** in the console and paste it into the extension popup.
Its cross-origin access is limited to authenticated traffic uploads; it cannot
read console state. The process-session token changes on restart, so update the
extension's saved token after restarting the console.

## Meta and state

`GET /api/health` · `GET /api/version` · `GET /api/doctor` ·
`GET /api/state` · `GET /api/brand` · `GET /api/logs?level=&limit=`

`GET /api/doctor` returns local checks plus a tool audit. `toolsNative`,
`toolsShim` and `toolsMissing` count adapters; `binariesNative`,
`binariesShim` and `binariesMissing` count unique binaries. The `tools` array
classifies every adapter as `native`, `shim` or `missing`, with a `reason`.
A shim is a wrapper script detected from its shebang/content; it is not an
upstream binary.

## Engagement and credentials

`GET /api/engagement` · `PUT /api/engagement` ·
`POST /api/engagement/mode` (`{"mode":"manual"|"autopilot"}`) ·
`POST /api/engagement/preset/{name}` · `GET /api/auth` · `PUT /api/auth` ·
`DELETE /api/auth/{key}` · `POST /api/auth/login`

## Autopilot

`POST /api/autopilot/start` body: `{"target":"...","scope":["..."],"budget":20,"maxMinutes":20,"allowStateChange":false}` ·
`POST /api/autopilot/stop` · `GET /api/autopilot/status`

Autopilot runs the same `step()` path as manual tool execution, persists append-only step records to
`autopilot/steps.jsonl`, and writes reportable verified findings as draft JSONL with replay and evidence.

## Targets

`GET /api/targets` · `POST /api/targets/classify` · `POST /api/targets` ·
`POST /api/targets/batch` · `POST /api/targets/{id}/plan`

## Tasks, notes and sessions

`POST /api/tasks` · `GET /api/tasks/{id}` · `PATCH /api/tasks/{id}` ·
`POST /api/tasks/{id}/notes` · `POST /api/tasks/{id}/toolcalls` ·
`POST /api/tasks/{id}/sessions`

## Tools, approvals and artifacts

`GET /api/tools` · `POST /api/tools/refresh` · `POST /api/tools` ·
`POST /api/tools/propose` · `POST /api/tools/run` ·
`GET /api/tools/artifact/{approvalId}` ·
`POST /api/tasks/{id}/approvals` · `POST /api/approvals/{id}/decide`

Approval-gated work returns `201` with the approval row; no command executes
until `POST /api/approvals/{id}/decide` approves that exact recorded action.

`tools.json` and `tools_packs.json` together expose 88 argv-only adapters. A
bundled pack is accepted only if every tool passes the same placeholder,
forbidden-argument, risk and approval checks as a custom tool, stays at
low/medium risk and under 180 seconds, and does not duplicate an existing name.
Pack tools carry a `pack` field for provenance; `POST /api/tools` still validates
operator-added definitions at the boundary. Custom entries are limited to
bundled binary names, require human approval, and cannot hard-code URL or Host
targets; use scoped placeholders instead.

## Assets and traffic

`POST /api/assets/sync` · `GET /api/assets` · `POST /api/traffic` ·
`POST /api/traffic/{id}/link` · `GET /api/traffic/search?q=&taskId=&limit=` ·
`GET /api/traffic/analyze?taskId=` · `POST /api/traffic/compare` ·
`POST /api/traffic/validate`

`POST /api/traffic/validate` takes `{"taskId":"...","ids":["..."]}` (either
filter is optional) and returns deterministic `verdicts` for already-captured
traffic. Rules cover credentialed CORS origin reflection, external-URL open
redirects, verbatim script marker reflection, database error disclosure and
directory-index titles. Verdicts are `candidate` or `needs-review`; they never
create a finding, change `validatedBy`, or send a request.

`POST /api/traffic/compare` takes `{"a":"<trafficId>","b":"<trafficId>"}` and
returns a `diff` object with normalized header add/remove/change maps, status
change flags, JSON field additions/removals, content types, lengths and capped
body previews. Legacy fields (`statusA`, `headersAdded`, `bodyChanged`, `bodyA`,
`bodyB`) remain for existing consumers. The endpoint is evidence-only: it sends
no request and creates no approval.

## Convergence and combos

`GET /api/convergence` · `POST /api/combo/plan` (body: `{"targetId":"..."}`)

The convergence report is read-only. The combo endpoint previews a
deterministic, approval-gated plan for an ingested network target; it does not
queue approvals or execute tools.

## Hunt

`GET /api/hunt/playbooks` ·
`GET /api/hunt/advice?taskId=&limit=1..5` ·
`POST /api/hunt/advice/queue` ·
`POST /api/hunt/triage`

Advice candidates may include `validationRules` and matching `hints` when the
underlying surface came from traffic with a deterministic validator verdict.
That signal changes ranking only; scope, exclusions, rationale and the human
approval gate are unchanged.

## Findings and reports

`POST /api/findings` · `PATCH /api/findings/{id}` ·
`GET /api/findings/{id}/export` · `GET /api/findings/export/sarif` ·
`POST /api/reports/generate` · `GET /api/reports/{id}`

The finding export returns a JSON evidence pack with the finding, its linked
task, up to 50 task-linked traffic entries, the generated Markdown report,
version, and export timestamp. Review the bundle before sharing it externally.
The SARIF endpoint exports findings in SARIF 2.1.0 format for CI and code
scanning integrations. Validation state, scope notes, and remediation are
preserved as result properties; no scan is initiated by the export.

## Agents and LLM config

`GET /api/agents` · `PUT /api/agents` · `DELETE /api/agents/{id}` ·
`GET /api/llm` · `PUT /api/llm`

## Conventions

- Errors: `{"error": "..."}` with 4xx/5xx.
- Request bodies are limited to 4 MiB; oversized or invalid JSON is rejected.
- Text fields are redacted on write; credentials stay in the sibling vault and
  are never returned by `GET /api/state`.
- `validatedBy` is `pending` and `originality` is `unknown` until a human changes
  them.
- Program exclusions and scope are re-checked at execution time, not only when a
  tool call is proposed.
