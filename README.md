# AEGIS-7

**AI-Assisted Penetration Testing Operator Console** · `Built for Z7`

AEGIS-7 is a free, self-hosted operator cockpit. It does not replace your judgement and it
does not autonomously attack targets. It gives one place to plan authorized work, orchestrate
the Linux CLI tools you already have, capture browser evidence, map assets, track human
approvals, and produce scope-compliant reports.

AI is **OpenCode (free / limitless)**. No paid AI dependency, no cloud service, no telemetry.

---

## What's inside

| Power | Where it lives in AEGIS-7 |
|---|---|
| Multi-agent orchestration (recon / param / auth / API + coordinator) | Agents page, task notes, XBOW overlay |
| Natural-language command proposals + approval gate | Propose command → Approvals queue → run |
| Workflow engine: discover → enumerate → validate → report | Task phase buttons + Red Cell overlay |
| Web + API focused lab-ready flow | Traffic page, Shannon/Strix overlays |
| Planner → reason → propose → human result → update | Research notes, PentestGPT overlay |
| Internal/lab network posture + rollback notes | NodeZero / Pentera overlays, graph |
| External attack surface + cloud/config evidence | Asset graph, Hadrian/Escape overlays |
| Whitebox source evidence + reproduce-to-verify | Tools registry (`semgrep`, `trufflehog`, `git`), Aikido/Intruder overlays |
| `validatedBy: human` gate | Findings page — remains draft until you validate |
| HITL agent styles + attack-path narrative | Approvals queue, graph + research notes |
| Copilot explanations, operator-driven requests | Burp AI/MCP overlay, traffic inspector |
| Research notes with hypothesis/method/limitation | Task notes (`kind: hypothesis`) |
| Hunter advisor + attack-pattern playbooks + impact triage | Hunt page + `/api/hunt/*` |
| Benchmark truth: vendor claims untrusted | FireCompass overlay |
| **Any Linux PATH tool** | Tools Registry — add a binary + argv template |
| Duplicate reduction | Local fingerprint DB + honest originality statement |

### Safety by design

- **Scope lock** — every task requires explicit in-scope assets; out-of-scope params are rejected.
- **Human-in-the-loop** — no impactful command executes without an approval decision.
- **argv arrays, not shell strings** — no shell injection; timeouts and output caps on every run.
- **Forbidden-class filter** — IMDS, credential paths, PII walking, DoS flags, block evasion, ATO.
- **Sensitive-data stop** — never store secrets/PII in notes, traffic, or reports.
- **No duplicate claims** — private Bugcrowd/HackerOne databases are not accessible.
- **No guaranteed bugs** — the hunter workflow ranks the best next check; a human still decides whether impact is real.

---

## Quick start (Arch / Linux)

```bash
git clone https://github.com/z7-codes/aegis-7.git
cd aegis-7
chmod +x install.sh
./install.sh                       # builds to ~/.local/bin/aegis-7
~/.local/bin/aegis-7 -addr 127.0.0.1:8787
```

Open **http://127.0.0.1:8787**.

Or build in place:

```bash
make build && make run
```

Or Docker:

```bash
docker compose up --build -d      # http://127.0.0.1:8787
```

Windows / macOS cross-compile (from Linux):

```bash
make cross                        # outputs to dist/
```

The Windows `.exe` runs in a terminal; the console is still opened in a browser.

---

## Local benchmark (M1.5)

The M1.5 benchmark runs pinned local Docker targets only, with `--profile safe` and a
loopback-only scope. It does not attack production targets.

```bash
docker compose -f lab/docker-compose.yml config --quiet
aegis-7 bench --suite easy --runs 3 --seed 1337 --profile safe --out bench/<timestamp>/
aegis-7 bench --suite hardened --runs 3 --seed 1337 --profile safe --out bench/<timestamp>/
```

Each output directory contains per-run `result.json`, `score.json`, and `score.md`,
plus aggregate scoring, stability, and `acceptability.md`. Current measured numbers
and the honest list of gaps are in `docs/COMPETITIVE.md`.

---

## Browser extension (authenticated traffic capture)

1. Chrome / Edge → `chrome://extensions` → enable **Developer mode**.
2. **Load unpacked** → select `aegis-7/extension/`.
3. Click the AEGIS-7 toolbar icon → set Console URL `http://127.0.0.1:8787` and an optional Task ID → Save.
4. Browse your authorized target.
5. Open DevTools → **AEGIS-7** panel → confirm Capture is ON.
6. Requests/responses land in `/api/traffic` and appear in the console's Traffic page.

Nothing is sent anywhere except your own local console. Bodies are capped (default 64 KB).

---

## Tools registry

`tools.json` ships with adapters for `subfinder`, `dnsx`, `dig`, `curl-crtsh`,
`httpx`, `ffuf`, `feroxbuster`, `nuclei`, `nmap` (lab-only), `curl`, `jq`,
`python3`, `semgrep`, `trufflehog`, `git`, `whoami`, `uname`, `csprecon` and
`spikee-generate`.

At startup AEGIS-7 scans `PATH` and marks each tool **DETECTED** or **MISSING**.

Add any other tool from the Tools Registry page:

```
name: mytool
binary: mytool
args template: -d {domain} -silent
```

Supported placeholders: `{domain}`, `{url}`, `{host}`, `{path}`, `{wordlist}`,
`{seedfolder}` and `{format}`.

Flow:

```
Propose command → safety + scope check → approval row → you approve → argv executed →
stdout/stderr captured → assets ingested into graph → note written → log recorded
```

High-risk tools always require approval. AEGIS-7 refuses IMDS addresses, credential paths,
destructive commands, and DoS-style flags.

---

## Hunter workflow

The **Hunt** page (and `/api/hunt/*`) turns saved evidence into one narrow next move at a
time. It reads task targets, explicit scope, tool outputs, notes, captured traffic and
assets; it never turns CSP trust domains, wildcard rules or redirect destinations into
authorized assets. Every suggested argv array is rebuilt through the same `buildArgs`,
scope, exclusion and hard-mode rationale checks as a manual proposal, then skipped if the
same tool/parameter pair is already in the task's tool-call history.

Ranking prefers surfaces with identity/auth, object IDs, privileged or debug/config
surfaces, and schema/introspection hints; public reference data, static assets, and
state-changing or bulk-export paths (`logout`, `expire`, `refresh`, `export`, `delete`,
`submit`, …) are penalized so a read-only check wins. Each candidate returns a `hints`
array so the operator can see why it was ranked there. Hints only affect ordering — they
never widen scope or bypass approval.

Endpoints:

- `GET /api/hunt/playbooks` — embedded attack-pattern library.
- `GET /api/hunt/advice?taskId=<id>&limit=1..5` — ranked candidates plus a single
  `recommendation`; omit `taskId` to review all tasks. Default limit is one.
- `POST /api/hunt/advice/queue` with `{"taskId":"...","candidateId":"..."}` — recomputes
  the advice and queues the selected candidate through the normal approval gate. It does
  **not** execute anything.
- `POST /api/hunt/triage` with `observation`, optional `evidence`, `url`, `host`,
  `trafficId` and `createDraft` — converts suspicious evidence into an impact-focused
  candidate. Out-of-scope or excluded assets are rejected. `originality` is always
  `unknown`, `validatedBy` stays `pending`, and `readyToReport` is always `false`. A draft
  finding is created **only** when `createDraft` is explicitly true.

Bundled playbooks cover Vaadin/Flow, GraphQL, REST/JSON, SSO/OIDC/SAML, AI/LLM endpoints,
SPA bundles and source/CI surfaces. Each check is deliberately read-only or minimally
invasive; authenticated or state-changing ideas still require your own/test account and a
separate human decision. This is attacker-style reasoning, not autonomous exploitation and
not a promise that a bug exists.

---

## API

`GET /api/state` gives the whole snapshot. Full list is in
`prompts/00-master-operator.md` §3. Everything the UI does is available over REST, so
OpenCode can drive the console directly.

---

## Prompts

`prompts/00-master-operator.md` is the main OpenCode prompt. Append one overlay from
`prompts/README.md` to switch working style. All prompts are original and local; no vendor
prompt text is copied.

---

## Rules of engagement / VDP presets

Open **Engagement** in the console to set the program name, your Intigriti username,
request budget, scope rules, exclusions and required headers. Rules support exact hosts,
`*.suffix`, simple wildcards, CIDRs and URLs. **Exclusions always win**, even when a broad
scope wildcard would otherwise allow the host.

A bundled preset is available:

```bash
curl -X POST http://127.0.0.1:8787/api/engagement/preset/aspira-vdp \
  -H 'Content-Type: application/json' \
  -d '{"username":"your-intigriti-handle"}'
```

This loads the Aspira VDP scope, the `uat*`/`orms`/staff-host exclusions, the required
`User-Agent: Intigriti-{username}` and `X-Intigriti-Username: {username}` headers, a
10 req/s budget, and creates/updates the authorized task. You can also apply it from the
Engagement view with one click.

Two presets are included for stricter programs:

```bash
curl -X POST http://127.0.0.1:8787/api/engagement/preset/flexport-vdp \
  -H 'Content-Type: application/json' \
  -d '{"username":"your-hackerone-handle"}'

curl -X POST http://127.0.0.1:8787/api/engagement/preset/bpost-etracker-vdp \
  -H 'Content-Type: application/json' \
  -d '{"username":"bugsbymzie"}'
```

Both enable **hard mode**: the request budget is capped at 5 req/s and every proposal
needs a rationale of at least 20 characters. Hard mode is meant for programs that
prohibit unattended testing and require a human-reviewed, narrowly scoped request before
each call. The bpost preset locks scope to the single production asset
`https://etracker.bpost.cloud/pro`; exact host rules no longer authorize subdomains.

The `http-get-identified` tool expands `{username}` into those headers. It refuses to
propose anything until an engagement username is set. `http-head-identified` sends the
same identification without downloading a response body, which is useful for checking
authorization on potentially sensitive endpoints; `http-get-status-identified` does the
same with a GET method for APIs that reject HEAD. `http-get-identified-custom` and
`http-get-identified-custom2` add one or two validated headers (`Origin`, `X-API-Key`,
`X-Requested-With`, etc.). `http-options-identified-preflight` sends a read-only OPTIONS
preflight with three validated headers (`Origin`, `Access-Control-Request-Method`,
`Access-Control-Request-Headers`). CRLF injection, curl `@file` expansion, `Host`
overrides and proxy auth overrides are blocked. Every request is throttled to the
configured budget, and the execution-time safety re-check applies exclusions again.

For JavaScript-heavy applications, `browser-dom` renders an in-scope URL with headless
Chromium and stores the resulting DOM. It is still a read-only, scope-checked tool — not an
autonomous scanner. It is useful for seeing whether a SPA actually boots and which routes
it mounts, but it cannot invent an API when the origin returns its error document for every
script request. That was the case for the bpost e-tracker production asset.

### Passive CSP trust-domain mapping and local AI payload generation

`csprecon` reads the Content Security Policy of one explicitly scoped URL and extracts
the domains that policy trusts. AEGIS-7 exposes it as `csprecon -u {url} -rl 5 -s`: one
read, capped at 5 requests/second, always approval-gated. The `-b`/`-bf` gadget-dataset
options are deliberately not exposed because they fetch external data at runtime.
`csprecon` cannot set VDP identification headers; use it only where passive CSP reads
without custom headers are permitted, otherwise inspect the CSP from an identified
`http-head-identified` response manually.

CSP-listed domains are **observed trust relationships, not authorized assets**. Their
output is recorded as a research note and is never promoted into the asset graph or
treated as in scope. Do not probe those hosts unless they are independently listed in the
program scope.

`spikee-generate` exposes only `spikee generate --seed-folder {seedfolder} --format
{format}`, with `format` restricted to `user-input`, `full-prompt`, `burp` or `document`.
It creates a prompt-injection dataset locally; the Burp-compatible TXT can be loaded into
Intruder as a simple-list payload set. No `spikee test`, dynamic-attack or provider call
is exposed, so generation sends **no** requests to any target. Seed folders are validated
against the local forbidden-path policy and every generation requires an approval decision.

### Universal target ingestion

AEGIS-7 now accepts more than web URLs. Any target class is classified locally first,
then stored as a scoped task with a conservative, **unexecuted** playbook:

```bash
curl -s -X POST http://127.0.0.1:8787/api/targets/classify \
  -H 'Content-Type: application/json' \
  -d '{"input":"*.example.com"}'

curl -s -X POST http://127.0.0.1:8787/api/targets \
  -H 'Content-Type: application/json' \
  -d '{"input":"ai:https://model.example.test/v1/chat/completions","queue":false}'
```

Supported forms and explicit prefixes:

| Input | Kind | Examples |
| --- | --- | --- |
| HTTP(S) URL | `url` / `ai` | `https://app.example.test/`, `ai:https://host/v1/chat/completions` |
| Host or wildcard | `domain` / `wildcard` | `api.example.test`, `*.example.test` |
| IP or CIDR | `ip` / `cidr` | `10.0.0.1`, `10.0.0.0/8` |
| Android artifact | `android` | `./app.apk`, `apk:./app.apk` |
| iOS artifact | `ios` | `./app.ipa`, `ipa:./app.ipa` |
| Device | `device` | `adb:SERIAL`, `ios-device:UDID`, `device:usb` |
| Source tree or code host | `source` | `/home/z7/repo`, `./src/main.go`, `source:https://github.com/ESA` |
| Model identifier | `model` | `model:openai/gpt-4o` |
| Anything else | `other` | `other:lab-router-console` |

Ingestion creates a task with `kind`, normalized `scope`, and suggested tool steps.
Network targets are checked against the active engagement scope; local targets use
path/device allow rules instead. The **Targets** view provides classify, ingest and
queue controls. Queueing only creates approval cards — every command still needs a human
decision. `POST /api/targets/batch` ingests multiple inputs in one call, and
`POST /api/targets/{id}/plan` queues a stored target's playbook.

Suggested tool families include `subfinder`, `dnsx`, `curl-crtsh`, `httpx`, `nmap-lab`,
`browser-dom`, `file-inspect`, `archive-list`, `binary-strings`, `apk-decompile`,
`adb-devices`, `adb-properties`, `adb-packages`, `ios-device-info`, `git-status-path`,
`repo-ls-remote`, `repo-raw-file`, `trufflehog`, `semgrep`, `http-post-json-identified`,
`http-get-bearer` and `http-post-json-bearer`. A listed
GitHub/GitLab organization URL is classified as `source`, not as a generic web URL, but it produces no
automatic Git command; an explicit repository URL is required and its read-only ref listing is scoped
to that exact source path. AEGIS-7 refuses to
invent scope: missing binaries are simply marked `MISSING` in the Tools Registry, and
dynamic mobile/model steps need their own explicit authorization.

### Authenticated testing and the credential vault

Credentials are **not** stored in `state.json`. They live in a sibling file with mode
`0600` (for `data/state.json`, the vault is `data/state.auth.json`) and are never returned
by any API:

```bash
curl -X PUT http://127.0.0.1:8787/api/auth -H 'Content-Type: application/json' \
  -d '{"values":{"bpost_user":"...","bpost_pass":"..."}}'
curl -s http://127.0.0.1:8787/api/auth        # key names and lengths only
curl -X DELETE http://127.0.0.1:8787/api/auth/bpost_user
```

Use `{auth:key}` placeholders in tool parameters. They stay visible as placeholders in
approval cards, state and traffic evidence, and are expanded only into a throwaway argv
at execution time. Cookie, Authorization, token, JWT and password-shaped values are
redacted from command strings, results, notes, logs and captured traffic.

A manual form login is available for programs that provide test credentials:

```bash
curl -X POST http://127.0.0.1:8787/api/auth/login -H 'Content-Type: application/json' \
  -d '{"taskId":"<task>","url":"https://etracker.bpost.cloud/pro/...","userKey":"bpost_user","passKey":"bpost_pass","sessionKey":"bpost_session","userField":"<field>","passField":"<field>","csrfField":"<optional hidden field>","rationale":"Manual login with the authorized test account for in-scope authorization testing"}'
```

It performs one GET (optional) and one POST, stores resulting cookies under
`bpost_session` and `bpost_session:<name>` in the vault, and returns only status, cookie
names, csrf presence and a redacted preview. Then use `http-get-session`,
`http-get-session-header`, `http-get-bearer`, `http-post-form-session` or
`http-post-json-session` for narrowly scoped follow-up requests.

For evidence review without sending new requests:

```bash
curl -s http://127.0.0.1:8787/api/traffic/analyze
curl -s http://127.0.0.1:8787/api/traffic/compare \
  -H 'Content-Type: application/json' \
  -d '{"a":"<traffic-id-1>","b":"<traffic-id-2>"}'
```

`/api/traffic/analyze` reviews stored traffic for CORS reflection, debug/error leakage,
possible token patterns and unauthenticated JSON responses. It is intentionally cautious:
for example, reflected CORS is marked `informational` with an explicit note that many
VDPs treat it as out of scope unless sensitive data or credentials are demonstrated.
`/api/traffic/compare` diffs two captured responses for with/without-header tests. Neither
endpoint sends an outbound request.

> Production VDPs stay production: use only accounts you created, never real payment
> instruments, no bulk data, no DoS/brute force. One record is enough for a PoC.

## Network exposure

AEGIS-7 has **no built-in authentication**. It is designed to bind to `127.0.0.1`
(the default) or Docker's loopback port mapping. If you start it with a non-loopback
`-addr`, the backend writes a WARN to its log. Before exposing it on a LAN, put it
behind an authenticated reverse proxy or an SSH tunnel. Never commit `data/state.json` —
it can contain captured traffic, notes, and findings.

## Storage

All state lives in one JSON file: `data/state.json` locally, `/data/state.json` in Docker.
Back it up like any other sensitive work product. No API keys are stored — OpenCode uses
its own local authentication.

---

## License & attribution

MIT — see `LICENSE`. Inspired by **public methodologies and publicly described workflows**
only. No vendor code, no copied proprietary prompts, no affiliation with any named product.
Branding: **AEGIS-7 · Built for Z7**.
