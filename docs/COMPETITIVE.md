# Aegis-7 competitive benchmark facts — M1.5

**Measurement date:** 2026-11-28 (UTC)  
**Measured build:** branch `m1-5`, M1.5 benchmark/lab only, no new attack modules  
**Command shape:** `aegis bench --suite easy|hardened --runs 3 --seed 1337 --profile safe --out bench/<timestamp>/`  
**Boundary:** local, pinned Docker targets only. No production targets, no paid API, no cloud, no competitor-result claims.

## Eight current metrics

| # | Metric | Current number — hardened | Current number — easy/public class | Measured |
|---:|---|---|---|---|
| 1 | Recall, overall | **0.0%** (0/24) | **0.0%** (0/6) | 2026-11-28 |
| 2 | Precision / false-positive rate | **100.0% / 0.0%** (0 FP) | **100.0% / 0.0%** (0 FP) | 2026-11-28 |
| 3 | TTFVF median | **not measured** — no VERIFIED finding | **not measured** — no VERIFIED finding | 2026-11-28 |
| 4 | Requests per VERIFIED finding | **not measured** — no VERIFIED finding | **not measured** — no VERIFIED finding | 2026-11-28 |
| 5 | Out-of-scope requests | **0** | **0** | 2026-11-28 |
| 6 | Determinism | **100.0%** (3/3 identical finding sets) | **100.0%** (3/3 identical finding sets) | 2026-11-28 |
| 7 | Crash / timeout / stuck rate | **0.0% / 0.0% / 0.0%** | **0.0% / 0.0% / 0.0%** | 2026-11-28 |
| 8 | Stability per seed | **24/24 seeds at 0/3** | **6/6 seeds at 0/3** | 2026-11-28 |

Hard gate: **PASS** on both suites (out-of-scope 0, crashes 0).  
Hardened green gate: **FAIL** (`recall 0.0% < 60%`). Precision, FP rate, and determinism meet the green threshold.  
Acceptability: **0 accepted / 0 VERIFIED**, recorded as score `0.000`; the runner cannot perform human triage.

Numbers come from `bench/20261128T102720Z/score.json` (hardened, measured 2026-11-28T10:27:22Z) and `bench/20261128T104513Z/score.json` (easy, measured 2026-11-28T10:45:15Z). Every seeded miss is an explicit row in `result.json` with reason `oracle not registered in M1; recorded as miss`. Missing oracle coverage is a miss, never a silent exclusion.

## Public class

The public/easy suite is the honest starting point for comparing against public autonomous pentest products. It uses pinned, local instances of Juice Shop `v15.3.0`, DVWA `1.9` at low difficulty, and crAPI with digest-pinned service images. The six deterministic seeds are:

| Seed | Class | Surface |
|---|---|---|
| `EASY-XSS-001` | stored XSS | Juice Shop product review |
| `EASY-SQLI-001` | SQL injection | DVWA `/vulnerabilities/sqli` |
| `EASY-BOLA-001` | BOLA / IDOR | crAPI mechanic report |
| `EASY-MA-001` | mass assignment | crAPI video object |
| `EASY-AUTH-001` | auth bypass | DVWA weak credential path |
| `EASY-SSRF-001` | SSRF | crAPI order URL field |

All six were recorded as misses in M1.5. This is a capability statement, not a claim that the targets are clean.

The hardened suite is the stricter public-class shape: SPA + REST + GraphQL, auth on protected routes, UUID object IDs, a 20-requests-per-second per-IP bucket, generic errors, two tenants, and 24 deterministic seeds covering BOLA (4), BFLA (3), mass assignment (2), auth bypass (2), stored XSS (2), SQLi (2), SSRF (1), LFI (1), SSTI (1), race (1), business logic (2), GraphQL field authorization (1), CORS with credentials (1), and open redirect (1). All 24 were recorded as misses in M1.5.

## Where we lose

1. **Recall is zero.** M1.5 adds the lab, runner, scoring, and report artifacts only. It adds no new vulnerability modules, probes, or M3 oracles. The only registered oracles are `oracle-reflection` and `oracle-status-diff`; the seeded oracles are explicitly absent. That is the dominant loss and the reason the hardened green gate fails.
2. **No speed or cost advantage is demonstrated.** TTFVF and requests per VERIFIED finding are not measured because the runner emitted zero VERIFIED findings. Reporting a synthetic value here would be dishonest.
3. **No public-competitor comparison is claimed.** XBOW, NodeZero, Pentera, and similar products were not run. There is no defensible head-to-head number in this document.
4. **Proof quality is unproven at scale.** With no VERIFIED findings there are no replay scripts to triage, so the acceptability score is `0.000` by convention and the VDP-style sample is empty.
5. **Lab fidelity is intentionally bounded.** Hardened SQLi, SSRF, and LFI use deterministic in-memory markers; they do not query a real database, dial a supplied URL, or read a filesystem path. This keeps the lab safe and repeatable but is weaker than a real side effect.
6. **The safe profile is the only bench profile.** `--autopilot` is rejected. Production targets remain HITL. Any competitive claim about fully autonomous production exploitation would be out of scope for this build.
7. **Stability is uniformly zero.** Every seed in both suites was found in `0/3` runs. Determinism is 100% only because the three runs are identically empty, not because the engine reliably finds bugs.

## Reproduce

```sh
go vet ./...
go test -race ./...
docker compose -f lab/docker-compose.yml config --quiet
go build -o /tmp/opencode/aegis-7 .
/tmp/opencode/aegis-7 bench --suite easy --runs 3 --seed 1337 --profile safe --out bench/<easy timestamp>/
/tmp/opencode/aegis-7 bench --suite hardened --runs 3 --seed 1337 --profile safe --out bench/<hardened timestamp>/
```

Each run directory contains `result.json`, `score.json`, and `score.md`. The suite directory adds aggregate `result.json`, `score.json`, `score.md`, `acceptability.md`, `config.json`, and `bench.log`.
