# AEGIS-7 prompt library

All prompts are original, written for **OpenCode (free / limitless)**, and depend only on
the local AEGIS-7 console. No paid AI, no vendor code, no proprietary prompt copies.

## How to use

1. Put `00-master-operator.md` in OpenCode as the system / instructions prompt.
2. Append **one** overlay file when you want that working style. During the
   principal-pentester trial, append `overlay-principal.md` after the master
   prompt for each authorized engagement; this is a manual experiment, not
   session-start automation.
3. An overlay adds a working style; it never weakens the master safety rules.

## Included overlays

| File | Source idea (public methodology only) | What it adds |
|---|---|---|
| `deep-reasoning.md` | Senior human operator methodology | evidence chaining, six-lens persistence, attack-path narrative, audit-ready handoffs |
| `overlay-principal.md` | Principal pentester methodology | impact-first triage, differential checks, evidence discipline, exclusions, request economy |
| `xbow.md` | XBOW | narrow agent swarm + coordinator |
| `penligent.md` | Penligent | natural-language argv proposals + approval gate |
| `redcell-github.md` | GitHub Red-Cell AI Pentester | discover → enumerate → validate → report workflow |
| `strix.md` | Strix | lab-ready autonomous starting posture |
| `shannon.md` | Shannon | web/API + captured-traffic focus |
| `pentagi.md` | PentAGI | Planner/Recon/Verifier/Reporter roles |
| `pentestgpt.md` | PentestGPT | reason → propose → human result → update |
| `nodezero.md` | Horizon3 NodeZero | authorized lab network posture |
| `pentera.md` | Pentera | production-safe guardrails + rollback note |
| `hadrian-nova.md` | Hadrian Nova | external attack surface |
| `escape.md` | Escape | cloud/config evidence |
| `aikido.md` | Aikido | whitebox source evidence + fix |
| `intruder.md` | Intruder | learn from source/docs, then reproduce |
| `cobalt-h1-synack.md` | Cobalt / HackerOne / Synack | `validatedBy: human` gate |
| `terra-novee-runsybil.md` | Terra / Novee / RunSybil | HITL styles + attack-path narrative |
| `burp-ai-mcp.md` | Burp AI / Burp MCP | copilot explainer, operator-driven requests |
| `redteamllm.md` | RedTeamLLM | hypothesis/method/limitation research notes |
| `firecompass.md` | FireCompass | vendor claims untrusted, lab-measured truth |
| `pypi-redcell.md` | PyPI `redcell` | red-team AI agents / MCP servers |

## Example invocation (Hinglish acceptable)

> "AEGIS-7, task `<task_id>` ke liye `xbow.md` overlay lagao. Recon aur param agents
> notes me likhein, coordinator draft finding banaye. Koi bhi command propose karo,
> execute mat karo."

## Architecture spec

- `apex-engineer.md` — target architecture for the engine, scope gate, oracle layer,
  modules, CLI and quality gates (M1–M6). This is a **design document**, not an active
  overlay. It does not weaken approval gates: autonomous or state-changing execution stays
  disabled for production targets and is only evaluated in local labs under a human-owned
  throwaway account.

## Safety reminder

Duplicate status cannot be verified against private program databases. AEGIS-7 reports
only say *"observed independently; program DB not accessible"*. The local fingerprint DB
prevents resubmitting your own identical finding — it is not a Bugcrowd/HackerOne check.
