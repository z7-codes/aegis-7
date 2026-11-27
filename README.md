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

`tools.json` ships with adapters for `subfinder`, `dnsx`, `dig`, `httpx`, `ffuf`,
`feroxbuster`, `nuclei`, `nmap` (lab-only), `curl`, `jq`, `python3`, `semgrep`,
`trufflehog`, `git`, `whoami`, `uname`.

At startup AEGIS-7 scans `PATH` and marks each tool **DETECTED** or **MISSING**.

Add any other tool from the Tools Registry page:

```
name: mytool
binary: mytool
args template: -d {domain} -silent
```

Supported placeholders: `{domain}`, `{url}`, `{host}`, `{path}`, `{wordlist}`.

Flow:

```
Propose command → safety + scope check → approval row → you approve → argv executed →
stdout/stderr captured → assets ingested into graph → note written → log recorded
```

High-risk tools always require approval. AEGIS-7 refuses IMDS addresses, credential paths,
destructive commands, and DoS-style flags.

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

The `http-get-identified` tool expands `{username}` into those headers. It refuses to
propose anything until an engagement username is set. `http-get-identified-custom` and
`http-get-identified-custom2` add one or two validated headers (`Origin`, `X-API-Key`,
`X-Requested-With`, etc.). `http-options-identified-preflight` sends a read-only OPTIONS
preflight with three validated headers (`Origin`, `Access-Control-Request-Method`,
`Access-Control-Request-Headers`). CRLF injection, curl `@file` expansion, `Host`
overrides and proxy auth overrides are blocked. Every request is throttled to the
configured budget, and the execution-time safety re-check applies exclusions again.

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
