<p align="center">
  <img src="assets/logo/favicon.svg" width="72" alt="Aegis">
</p>

<h1 align="center">Aegis</h1>

<p align="center">
  <strong>Self-hosted penetration testing operator console.</strong><br>
  One cockpit. Your tools. Your evidence.
</p>

<p align="center">
  <img alt="Go 1.22+" src="https://img.shields.io/badge/go-1.22%2B-0B0C0E?style=flat-square&labelColor=E8A33D&color=0B0C0E">
  <img alt="Self-hosted" src="https://img.shields.io/badge/deployment-self--hosted-0B0C0E?style=flat-square&labelColor=E8A33D&color=0B0C0E">
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-0B0C0E?style=flat-square&labelColor=E8A33D&color=0B0C0E">
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-0B0C0E?style=flat-square&labelColor=E8A33D&color=0B0C0E">
</p>

---

Aegis is a local operator cockpit for authorized security work. It does not
replace your judgement and it does not autonomously attack anything. It gives one
place to plan scoped work, orchestrate the Linux CLI tools you already have,
capture browser evidence, map assets, gate every impactful command behind a human
approval, and produce scope-compliant reports.

Single Go binary. One JSON state file. No cloud, no account, no telemetry, no paid
AI dependency.

## Design principles

1. **Scope is a contract.** A task cannot exist without explicit in-scope assets.
   Exclusions always beat wildcards.
2. **Nothing impactful runs unapproved.** Every proposed argv waits in an approval
   queue. Approval is per-command and visible.
3. **argv arrays, never shell strings.** No shell injection, timeouts and output
   caps on every run.
4. **Evidence over assertion.** Captured traffic, tool output, assets and notes are
   first-class and linked. Findings stay `draft` until a human validates them.
5. **Honest about limits.** No duplicate-database claims, no "guaranteed bug", no
   vendor-claim trust, no scope invented from a redirect or a CSP header.

## Quick start

```bash
git clone https://github.com/z7-codes/aegis-7.git aegis
cd aegis
chmod +x install.sh
./install.sh                       # builds to ~/.local/bin/aegis
~/.local/bin/aegis doctor          # local health check (tools/state/vault)
~/.local/bin/aegis -addr 127.0.0.1:8787
```

The installer also installs `~/.local/bin/aegis-7` for backward compatibility.
Use `aegis` for new scripts and workflows.

Open `http://127.0.0.1:8787`.

Build in place, or run in Docker:

```bash
make build && make run
docker compose up --build -d
```

Cross-compile for Windows and macOS from Linux with `make cross` (outputs to `dist/`).

Requires Go 1.22+ and the CLI tools you intend to use. Aegis scans `PATH` at
startup and marks each registered tool **DETECTED** or **MISSING**; missing tools
are never guessed around.

## What's inside

| Power | Where |
| --- | --- |
| Multi-agent orchestration (recon / param / auth / API + coordinator) | Agents page, task notes |
| Natural-language command proposals with approval gate | Propose → Approvals → run |
| Workflow engine: discover → enumerate → validate → report | Task phase buttons |
| Asset graph with linked evidence | Graph, Traffic, Assets |
| Whitebox source evidence (`semgrep`, `trufflehog`, `git`) | Tools registry |
| `validatedBy: human` gate on findings | Findings page |
| Hunter advisor + attack-pattern playbooks + impact triage | Hunt page, `/api/hunt/*` |
| Deterministic traffic validators with evidence-only verdicts | `/api/traffic/validate` |
| Validated tool packs: 88 argv-only adapters | Tools Registry, `tools_packs.json` |
| Authenticated testing via credential vault | `/api/auth`, session and bearer tools |
| Any Linux PATH tool via argv template | Tools Registry |
| Local duplicate reduction by fingerprint | Findings, report generation |
| Deterministic capability-convergence map with evidence-gated verdict | `aegis convergence`, `GET /api/convergence` |
| Deterministic combo planner with approval-only proposal queue | `aegis combo`, `POST /api/combo/plan` |

## Safety model

- **Scope lock** — proposals are rejected unless the host matches the task scope;
  program exclusions are re-checked at execution time, not just at proposal time.
- **Human-in-the-loop** — hard mode caps the request budget, requires a written
  rationale per proposal, and refuses unattended testing.
- **Forbidden-class filter** — IMDS, credential paths, PII walking, DoS flags,
  block evasion and ATO steps are filtered out by default.
- **Secret handling** — credentials live in a sibling `0600` vault, never in
  `state.json`, and are expanded only into a throwaway argv.
- **Redaction** — cookie, authorization, token, JWT and password-shaped values are
  stripped from commands, output, notes, traffic and reports.

Full detail: [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) and
[`docs/SCOPE-MODEL.md`](docs/SCOPE-MODEL.md).

## Known caveats

- **Chromium XSS proof ceiling.** `confirmXSS` gives headless Chromium a 45 s
  deadline. An earlier 12 s deadline produced a failure that was not reproduced
  when reverted, so the root cause is unconfirmed. The larger bound is a ceiling,
  not a proven fix; XSS-class verdicts obtained while that question is open stay
  provisional.
- **IPv6 host notation.** Bracketed IPv6 literals with an optional port (for
  example `[2001:db8::1]:8080`) are normalized correctly. A bare, unbracketed
  IPv6 address used as an exact scope or exclusion rule is still split at the
  first colon; write it in bracketed form or as a CIDR rule such as
  `2001:db8::1/128`.
- **Benchmark provenance.** Public numbers in `docs/COMPETITIVE.md` / `docs/M3-RESULTS.md`
  are labeled self-graded vs external and are tied to pinned local labs. No
  competitor head-to-head claim is made without same-target, same-budget evidence.

## Tools registry

`tools.json` ships 48 adapters for `subfinder`, `dnsx`, `dig`, `dns-txt`,
`dns-cname`, `dns-ns`, `curl-crtsh`, `httpx`, `ffuf`, `feroxbuster`, `nuclei`, `nmap` (lab-only),
`curl`, `jq`, `python3`, `semgrep`, `trufflehog`, `git`, `whoami`, `uname`,
`csprecon` and `spikee-generate`, plus the identified-HTTP family (including
JSON and custom-header GET/HEAD variants) and vault-backed request family.

`tools_packs.json` adds 40 more read-only adapters in five validated packs:
passive DNS/whois, web GET/HEAD/OPTIONS, local source analyzers, binary
inspection, and connected-device inspection. Packs are not trusted by name: each
tool must pass the same argv/placeholder/forbidden-argument contract as a custom
tool, stay low/medium risk and under 180 seconds, and avoid duplicate names.
Every adapter records its `pack` provenance. The registry now exposes 88 tools.

Add anything else from the Tools Registry page:

```
name: mytool
binary: mytool
args template: -d {domain} -silent
```

Placeholders: `{domain}`, `{url}`, `{host}`, `{path}`, `{wordlist}`,
`{seedfolder}`, `{format}`. Flow:

```
propose → safety + scope check → approval row → approve → argv runs →
stdout/stderr captured → assets ingested → note written → log recorded
```

### Convergence map

`aegis convergence --format md|json [--out FILE] [--pilot FILE]` emits a
deterministic, local-only map of the workflows covered by offensive-security
tools, the Aegis controls that own those workflows, and safe combo sequences.
No external tool is contacted or executed. The verdict stays `GATED` unless a
real head-to-head pilot artifact satisfies the recall, false-positive,
out-of-scope, approval, determinism, and no-egress thresholds. The same report
is available read-only at `GET /api/convergence`.

### Combo planner

`aegis combo --scope FILE --target VALUE [--username NAME] [--engagement STATE]
[--format md|json] [--out FILE]` builds a deterministic plan from a scope and
target. Every step is an argv array, scope-checked, phase-tagged, and marked
`approval_required: true`; no command is executed. Add `--queue --data STATE` to
record the planned steps as pending approval proposals in a local state file.
The same plan can be previewed for an ingested target with
`POST /api/combo/plan`.

For HTTP targets, supply `--username` or `--engagement` so identified HTTP
tools can be rendered. For queuing, the target state file must have the
engagement username set; the CLI flag only affects the preview plan.

## Autopilot

Autopilot runs a single `step()` loop (discover → rank → step → verdict → persist → decay → next)
using the same safety checks as manual approvals. Manual mode remains the default and manual advice
behavior stays unchanged.

CLI:

```bash
aegis autopilot --target http://127.0.0.1:8888 --scope scope.txt --budget 20 --max-minutes 20
```

API: `POST /api/autopilot/start`, `POST /api/autopilot/stop`, `GET /api/autopilot/status`.
The console header toggle calls `POST /api/engagement/mode`.

Hard stops: request budget, MaxRPS rate gate, 3 consecutive inconclusive, 2 consecutive rejected on the
same signature, wall-clock cap, and operator stop between steps. Reportable verified findings are written
as draft JSONL records with replay/evidence; autopilot never marks findings validated or original.

## API

`GET /api/state` returns the whole snapshot. Everything the UI does is available
over REST. See [`docs/API.md`](docs/API.md).

## Browser extension

1. `chrome://extensions` → enable Developer mode.
2. **Load unpacked** → select `extension/`.
3. In the console's **Tools Registry**, click **Copy extension token**.
4. In the extension popup, set the console URL, paste the token, optionally set
   a task ID, and Save.
5. Browse your authorized target and use the DevTools **Aegis** panel.

The token authorizes traffic uploads to the local console. Keep it private;
uploads are accepted only from the extension's traffic endpoint. Bodies are
capped and nothing leaves your machine.

## Engagement presets

Open **Engagement** in the console, or POST a preset. Presets load scope,
exclusions, required identification headers, a request budget and hard mode.

```bash
curl -X POST http://127.0.0.1:8787/api/engagement/preset/aspira-vdp \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <token from GET /api/session>' \
  -d '{"username":"your-handle"}'
```

Bundled: `aspira-vdp`, `flexport-vdp`, `bpost-etracker-vdp`, `esa-vdp`.

## Network exposure and storage

Mutating API routes require a random bearer token generated for each process,
and browser requests must use a loopback origin. The console binds to
`127.0.0.1` by default; do not expose it directly or through a public-hostname
reverse proxy. For remote use, access it through an SSH local port forward so
the browser still uses a loopback URL. Never commit `data/state.json` — it
holds traffic, notes and findings.

## Docs

[Architecture](docs/ARCHITECTURE.md) ·
[Scope model](docs/SCOPE-MODEL.md) ·
[Threat model](docs/THREAT-MODEL.md) ·
[API](docs/API.md) ·
[Playbooks](docs/PLAYBOOKS.md) ·
[Brand](docs/BRAND.md) ·
[Decisions](docs/DECISIONS.md) ·
[Roadmap](docs/ROADMAP.md)

## Contributing

[`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) ·
[`SECURITY.md`](SECURITY.md)

## License

MIT — see [`LICENSE`](LICENSE).

---

<p align="center">
  <img src="assets/logo/favicon.svg" width="16" alt="Aegis"> &nbsp;<sub><strong>Aegis</strong> · MIT</sub>
</p>
