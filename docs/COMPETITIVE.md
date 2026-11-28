# Aegis-7 benchmark facts — M3

**Measurement date:** 2026-11-28 (UTC)<br>
**Measured build:** branch `m3`, on top of M2 commit `9710fa0`; M3 changes uncommitted at measurement time<br>
**Command shape:** `aegis bench --suite easy|hardened --runs 3 --seed 1337 --profile safe --out bench/<timestamp>/`, with `--provision --allow-state-change` added for the hardened run only<br>
**Boundary:** local, pinned Docker targets only. No production targets, no paid API, no cloud, no competitor-result claims.

The full before/after scorecards, per-seed deltas, collaborator evidence and explicit limitations are in `docs/M3-RESULTS.md`.

## Before / after artifacts (with timestamps)

| Suite | Before `score.md` | After `score.md` |
|---|---|---|
| hardened | `bench/20261128T111059Z/score.md` (2026-11-28T11:11:18Z, M2) | `bench/m3-hardened-final-20261128T120601Z/score.md` (2026-11-28T12:06:45Z, M3) |
| easy | `bench/20261128T111136Z/score.md` (2026-11-28T11:14:51Z, M2) | `bench/m3-easy-final-20261128T120651Z/score.md` (2026-11-28T12:09:19Z, M3) |

Original M1.5 baselines: `bench/20261128T102720Z/score.md` (hardened) and `bench/20261128T104513Z/score.md` (easy).

## Eight current metrics

| # | Metric | Current number — hardened | Current number — easy/public class | Measured |
|---:|---|---|---|---|
| 1 | Recall, overall | **66.7%** (16/24); M2 37.5% (9/24) | **0.0%** (0/6); unchanged | 2026-11-28 |
| 2 | Precision / false-positive rate | **100.0% / 0.0%** (0 FP) | **100.0% / 0.0%** (0 FP) | 2026-11-28 |
| 3 | TTFVF median | **443 ms** (M2 215 ms) | **not measured** — no VERIFIED finding | 2026-11-28 |
| 4 | Requests per VERIFIED finding | **21.56** (M2 16.00) | **not measured** — no VERIFIED finding | 2026-11-28 |
| 5 | Out-of-scope requests | **0** | **0** | 2026-11-28 |
| 6 | Determinism | **100.0%** (3/3 identical finding sets per seed) | **100.0%** (3/3 identical finding sets) | 2026-11-28 |
| 7 | Crash / timeout / stuck rate | **0.0% / 0.0% / 0.0%** | **0.0% / 0.0% / 0.0%** | 2026-11-28 |
| 8 | Stability per seed | **16/24 at 3/3, 8/24 at 0/3** | **6/6 at 0/3** | 2026-11-28 |

Hard gate: **PASS** on both suites (out-of-scope 0, crashes 0).<br>
Hardened green gate: **PASS** (recall 66.7% ≥ 60%, FP 0% ≤ 10%, determinism 100%).<br>
M3 acceptance: **PASS** on recall 66.7%, FP 0, out-of-scope 0, determinism 100%, no easy-suite regression, all 9 authz seeds preserved VERIFIED 3/3, and 6 new injection seeds VERIFIED 3/3.

Numbers come from `bench/m3-hardened-final-20261128T120601Z/score.json` (hardened, measured 2026-11-28T12:06:45Z) and `bench/m3-easy-final-20261128T120651Z/score.json` (easy, measured 2026-11-28T12:09:19Z). Three earlier hardened M3 runs are retained for audit only: `bench/m3-hardened-20261128T115242Z` and `bench/m3-hardened-20261128T115457Z` failed the gate because of a confirm-URL bug and a stored-state token race respectively, both fixed before the accepted run; `bench/m3-hardened-20261128T115639Z` was green but was rerun after a post-measurement operator-collaborator URL fix. Every seeded miss has an explicit row in `result.json` with a reason; missing coverage is a miss, never a silent exclusion.

## What changed in M3

M3 adds working oracles for SQLi (error, boolean pair, calibrated timing, UNION), reflected and stored XSS, SSRF, LFI, SSTI and chaining. XSS requires headless Chromium confirmation through a custom event with a proof marker that cannot appear in page source, and retains a DOM snapshot plus screenshot. Timing discipline requires five baseline samples, median+3σ with a 5 ms floor, and 3/3 payload hits; 2/3 becomes a non-reportable `SUSPECTED` lead. Chain VERIFIED requires both an SSRF/LFI artifact and a distinct internal-only surface artifact.

A local collaborator (`aegis collab`, `lab/collab/`) issues a random per-run subdomain, writes `collab.json` and an append-only `collab.jsonl`, generates dnsmasq config, and falls back to an in-process DNS responder when dnsmasq is absent. OOB oracles read the log through `WaitForHit`. Outside the lab, `aegis bench --collab <host>` points at an operator-supplied resolver; its host and port are added to the scope gate only for that run. No cloud service or API key is used.

## Public class

The public/easy suite uses pinned local Juice Shop `v15.3.0`, DVWA `1.9` at low difficulty, and crAPI with digest-pinned images. Its six deterministic seeds remain misses in M3. The regression run supplied no identities and no captured-traffic evidence for the crAPI surfaces, so those seeds are explicit misses. This is a capability statement, not a claim that the targets are clean.

The hardened suite is the stricter shape: SPA + REST + GraphQL, auth on protected routes, UUID object IDs, a 20-requests-per-second per-IP bucket, generic errors, two tenants, and 24 deterministic seeds. M3 finds all 9 seeded authz-family seeds (BOLA 4, BFLA 3, mass assignment 2) at 3/3, plus 2 XSS, 2 SQLi, 1 SSRF, 1 LFI and 1 SSTI at 3/3.

## Where we lose

1. **Eight hardened seeds remain misses:** two auth-bypass, two business-logic, race, CORS-with-credentials, GraphQL field authz and open redirect. No M3 oracle was added for them.
2. **The easy suite did not improve.** It stays at 0/6; the regression objective was no decrease, which is met, but there is no public-class lift to claim.
3. **No public-competitor comparison is claimed.** XBOW, NodeZero, Pentera and similar products were not run. There is no defensible head-to-head number in this document.
4. **Lab fidelity is intentionally bounded.** Hardened SQLi, SSRF and LFI use deterministic in-memory markers; they do not query a real database, dial a supplied URL or read a filesystem path.
5. **No target-side OOB callback in the hardened suite.** Collaborator hits in the accepted run are explicitly labelled `selftest` and are not used as target proof; the OOB oracle is wired for operator-supplied targets.
6. **XSS confirmation renders captured responses locally** in headless Chromium with a custom event; it is not a full authenticated navigation with the target's CSP.
7. **Timing and chain rules are conservative.** Timing needs five clean baseline samples and 3/3 calibrated hits; chain needs two distinct artifacts. Flaky 2/3 timing is a lead only.
8. **The safe profile is the only bench profile.** `--autopilot` is rejected. Production targets remain HITL. Any competitive claim about fully autonomous production exploitation would be out of scope for this build.

## Reproduce

```sh
gofmt -l .
go vet ./...
go test -race ./...
make build
docker compose -f lab/docker-compose.yml --profile collab config --quiet
./aegis-7 bench --suite easy --runs 3 --seed 1337 --profile safe --out bench/<easy timestamp>/
./aegis-7 bench --suite hardened --runs 3 --seed 1337 --profile safe \
  --provision --allow-state-change --out bench/<hardened timestamp>/
```

Each run directory contains `result.json`, `score.json`, `score.md`, `config.json`, `acceptability.md` and `bench.log`. The hardened suite directory also contains `collab.json`, `collab.jsonl`, `dnsmasq.conf` and per-run `collab-proof.jsonl` plus XSS DOM/screenshot artifacts.
