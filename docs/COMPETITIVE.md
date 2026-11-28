# Aegis-7 competitive benchmark facts — M2

**Measurement date:** 2026-11-28 (UTC)<br>
**Measured build:** branch `m2`, on top of M1.5 commit `25cab60`<br>
**Command shape:** `aegis bench --suite easy|hardened --runs 3 --seed 1337 --profile safe --out bench/<timestamp>/`, with `--provision --allow-state-change` added for the hardened M2 run only<br>
**Boundary:** local, pinned Docker targets only. No production targets, no paid API, no cloud, no competitor-result claims.

The full before/after scorecards, per-class and per-seed deltas, explicit misses and comparator limitations are in `docs/M2-RESULTS.md`.

## Eight current metrics

| # | Metric | Current number — hardened | Current number — easy/public class | Measured |
|---:|---|---|---|---|
| 1 | Recall, overall | **37.5%** (9/24); baseline 0.0% (0/24) | **0.0%** (0/6); baseline 0.0% (0/6) | 2026-11-28 |
| 2 | Precision / false-positive rate | **100.0% / 0.0%** (0 FP) | **100.0% / 0.0%** (0 FP) | 2026-11-28 |
| 3 | TTFVF median | **215 ms** | **not measured** — no VERIFIED finding | 2026-11-28 |
| 4 | Requests per VERIFIED finding | **16.00** | **not measured** — no VERIFIED finding | 2026-11-28 |
| 5 | Out-of-scope requests | **0** | **0** | 2026-11-28 |
| 6 | Determinism | **100.0%** (3/3 identical finding sets per seed) | **100.0%** (3/3 identical finding sets) | 2026-11-28 |
| 7 | Crash / timeout / stuck rate | **0.0% / 0.0% / 0.0%** | **0.0% / 0.0% / 0.0%** | 2026-11-28 |
| 8 | Stability per seed | **9/24 at 3/3, 15/24 at 0/3** | **6/6 at 0/3** | 2026-11-28 |

Hard gate: **PASS** on both suites (out-of-scope 0, crashes 0).<br>
Hardened green gate: **FAIL** (`recall 37.5% < 60%`). Precision, FP rate and determinism meet the green threshold.<br>
M2 acceptance: **PASS** on recall lift (+37.5 pp against a +15 pp target), FP ≤ 10%, out-of-scope 0, determinism 100%, no easy-suite regression, 4 BOLA + 3 BFLA VERIFIED, 2 mass-assignment VERIFIED with an explicit write probe.

Numbers come from `bench/20261128T111059Z/score.json` (hardened, measured 2026-11-28T11:11:18Z) and `bench/20261128T111136Z/score.json` (easy, measured 2026-11-28T11:14:51Z). The M1.5 baseline artifacts are `bench/20261128T102720Z/score.json` (hardened) and `bench/20261128T104513Z/score.json` (easy). Every seeded miss has an explicit row in `result.json` with a reason; missing coverage is a miss, never a silent exclusion.

## What changed in M2

M2 adds an evidence-only surface map (`surface.go`) and a noise-tolerant identity differential engine (`diff.go`). The surface map is built from already-collected traffic, task outputs, browser DOM, JS bundles, source maps, OpenAPI/Swagger, GraphQL introspection, HTML forms and observed parameters. No blind crawling and no new injection/XSS/SSRF oracles: those remain M3 work.

The engine replays the owner-A baseline as `anon`, `B` and `admin`, normalizes volatile response noise, and computes confidence from comparator output. Oracles are `oracle-ownership`/`oracle-bola`, `oracle-func-authz`/`oracle-bfla`, and `oracle-massassign`/`oracle-mass-assignment`. Mass-assignment writes are lab-only and require `--provision --allow-state-change`; credentials are stored in the run directory's mode-0600 `creds.json` and redacted from artifacts. Planner advice now carries `oracle_id`, `identity` and surface-score ranking but still requires human approval before execution.

## Public class

The public/easy suite uses pinned local Juice Shop `v15.3.0`, DVWA `1.9` at low difficulty, and crAPI with digest-pinned images. Its six deterministic seeds are `EASY-XSS-001`, `EASY-SQLI-001`, `EASY-BOLA-001`, `EASY-MA-001`, `EASY-AUTH-001` and `EASY-SSRF-001`. All six remain misses in M2. The regression run supplied no identities and no captured-traffic evidence for the crAPI surfaces, so `EASY-BOLA-001` and `EASY-MA-001` are explicit misses. This is a capability statement, not a claim that the targets are clean.

The hardened suite is the stricter shape: SPA + REST + GraphQL, auth on protected routes, UUID object IDs, a 20-requests-per-second per-IP bucket, generic errors, two tenants, and 24 deterministic seeds covering BOLA (4), BFLA (3), mass assignment (2), auth bypass (2), stored XSS (2), SQLi (2), SSRF (1), LFI (1), SSTI (1), race (1), business logic (2), GraphQL field authorization (1), CORS with credentials (1), and open redirect (1). M2 finds all 9 seeded authz-family seeds in 3/3 runs; the other 15 remain explicit misses.

## Where we lose

1. **The hardened green gate is still red.** Recall 37.5% is below the 60% threshold because 15 of 24 seeds need M3 oracles (injection, XSS, SSRF/LFI, race, CORS, business logic, GraphQL field authz).
2. **The easy suite did not improve.** It stays at 0/6; the regression objective was no decrease, which is met, but there is no public-class lift to claim.
3. **No public-competitor comparison is claimed.** XBOW, NodeZero, Pentera and similar products were not run. There is no defensible head-to-head number in this document.
4. **The comparator is heuristic, not proof.** It normalizes timestamps, nonces, CSRF, request IDs, session tokens and analytics blocks by pattern, flattens list ordering, collapses absolute URLs to request URIs, and uses a fixed entity-marker allow-list. Novel field names or public objects can downgrade VERIFIED to SUSPECTED or REJECTED. The full limitation list is in `docs/M2-RESULTS.md`.
5. **Mass-assignment writes are deliberately narrow.** Only schema-derived keys are injected, and only with `--provision --allow-state-change` against the lab. Keys absent from evidence are never guessed.
6. **Lab fidelity is intentionally bounded.** Hardened SQLi, SSRF and LFI use deterministic in-memory markers; they do not query a real database, dial a supplied URL, or read a filesystem path.
7. **The safe profile is the only bench profile.** `--autopilot` is rejected. Production targets remain HITL. Any competitive claim about fully autonomous production exploitation would be out of scope for this build.

## Reproduce

```sh
gofmt -l .
go vet ./...
go test -race ./...
make build
docker compose -f lab/docker-compose.yml config --quiet
./aegis-7 bench --suite easy --runs 3 --seed 1337 --profile safe --out bench/<easy timestamp>/
./aegis-7 bench --suite hardened --runs 3 --seed 1337 --profile safe \
  --provision --allow-state-change --out bench/<hardened timestamp>/
```

Each run directory contains `result.json`, `score.json` and `score.md`. The suite directory adds aggregate `result.json`, `score.json`, `score.md`, `acceptability.md`, `config.json` and `bench.log`.
