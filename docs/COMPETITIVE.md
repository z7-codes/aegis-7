# Aegis-7 benchmark facts — M3.5

**Measurement date:** 2026-11-28 (UTC)<br>
**Measured build:** branch `m3`, on top of M3 commit `255b935`; M3.5 changes uncommitted at measurement time<br>
**Command shape:** `aegis bench --suite easy|hardened --runs 3 --seed 1337 --profile safe --no-boot --keep-up --provision --allow-state-change --out bench/<timestamp>/`<br>
**Boundary:** local, pinned Docker targets only. No production targets, no paid API, no cloud, no competitor-result claims.

Full scorecards, OOB evidence paths and per-seed diagnosis are in `docs/M3-RESULTS.md`.

## Accepted artifacts

| Suite | Accepted `score.md` | Measured |
|---|---|---|
| hardened | `bench/m35-hardened-final-20261128T134000Z/score.md` | 2026-11-28T13:36:51Z |
| easy | `bench/m35-easy-final-20261128T140000Z/score.md` | 2026-11-28T13:37:28Z |

Baselines: `bench/20261128T111059Z/score.md` (hardened M2), `bench/20261128T111136Z/score.md` (easy M2), `bench/m3-hardened-final-20261128T120601Z/score.md` and `bench/m3-easy-final-20261128T120651Z/score.md` (M3 before M3.5). M3's SSRF/LFI `VERIFIED` verdicts were marker-only with selftest collaborator hits and are superseded.

## Metrics with recall provenance

Only **external** recall is usable for competitor-facing claims. **self-graded** recall is an engineering regression number against seeds and oracles authored in this repository.

| # | Metric | self-graded hardened | self-graded easy/public class | external live crAPI | Measured |
|---:|---|---|---|---|---|
| 1 | Recall | **66.7%** (16/24) | **16.7%** (1/6) | **100% of the one exercised BOLA family** (1/1, VERIFIED 3/3) | 2026-11-28 |
| 2 | Precision / FP rate | **100.0% / 0.0%** (0 FP) | **100.0% / 0.0%** (0 FP) | **no FP observed** | 2026-11-28 |
| 3 | TTFVF median | **442 ms** | **285 ms** | included in easy measurement | 2026-11-28 |
| 4 | Requests per VERIFIED finding | **21.75** | **9.00** | included in easy measurement | 2026-11-28 |
| 5 | Out-of-scope requests | **0** | **0** | **0** | 2026-11-28 |
| 6 | Determinism | **100.0%** (3/3 identical sets) | **100.0%** | **3/3 VERIFIED** | 2026-11-28 |
| 7 | Crash / timeout / stuck rate | **0.0% / 0.0% / 0.0%** | **0.0% / 0.0% / 0.0%** | **0 / 0 / 0** | 2026-11-28 |
| 8 | OOB proof class | 6 target-hit artifacts, 3 selftests | not applicable | not applicable | 2026-11-28 |

Hard gate: **PASS** on both suites (out-of-scope 0, no crash/timeout/stuck).<br>
Hardened green gate: **PASS** (recall 66.7% ≥ 60%, FP 0% ≤ 10%, determinism 100%).<br>
M3.5 acceptance: **PASS** on target-backed SSRF/LFI, self-graded hardened 66.7%, FP 0, out-of-scope 0, determinism 100%, easy regression improved 0/6 → 1/6, and external crAPI BOLA VERIFIED 3/3.

The intermediate hardened run `bench/m35-hardened-20261128T130000Z/` had 66.7% recall but 66.7% determinism because one Chromium DOM pass was killed under load; a bounded retry with a fresh profile fixed it before the accepted run. Every miss has an explicit row in `result.json` with a reason; missing coverage is a miss, never a silent exclusion.

## What changed in M3.5

- **Real OOB evidence.** The compose `collab` service is DNS-only on `172.28.0.53`; lab services use it as `dns:` and reach the host listener through `host.docker.internal`. `aegis collab` binds `0.0.0.0:8083` for the benchmark. Hardened SSRF/LFI require a container-sourced `kind:"target"` collaborator hit for the injected per-run token. Selftests and loopback hits are `kind:"selftest"` and can never produce `VERIFIED`.
- **External BOLA adapter.** Live crAPI signup/login, reset-test-users, mechanic signup/list, VIN and `report_link` extraction provision disposable identities and one object ref. Seed matching is by normalized observed route, not seed ID.
- **Engine-gap fix.** `objectPathRE` handles `_` and `-` boundaries so the live `mechanic_report` route classifies as an object surface.
- **Determinism repair.** Headless Chromium DOM proof gets one bounded retry with a fresh profile; the custom-event marker remains the only proof condition.
- **Honest metrics.** `self-graded` and `external` recall are reported separately. No competitor product was run.

## Public class and external evidence

The easy suite uses pinned local Juice Shop `v15.3.0`, DVWA `1.9` at low difficulty, and crAPI with digest-pinned images. Five of six easy seeds are descriptive-surface seeds outside the safe evidence-backed differential engine: auth-bypass, mass-assignment, SQLi, SSRF and stored XSS. They stay explicit misses with per-seed reasons in `result.json`.

`EASY-BOLA-001` is external evidence: the pre-existing seed describes cross-user access, but harness provisioning creates the identities and object ref from the running crAPI app. A and B receive the same `mechanic_report` response with owner markers; anonymous is unauthorized. It is VERIFIED 3/3 in `bench/m35-easy-final-20261128T140000Z/result.json`. No seed was added by the same pass that wrote its oracle.

The hardened suite remains self-graded: SPA + REST + GraphQL, auth on protected routes, UUID object IDs, rate limiting, generic errors, two tenants, and 24 deterministic seeds. It finds all 9 seeded authz-family seeds, 2 XSS, 2 SQLi, 1 SSRF, 1 LFI and 1 SSTI at 3/3. SSRF and LFI now have target callback artifacts in every run.

## Where we lose

1. **Eight hardened seeds remain misses:** two auth-bypass, two business-logic, race, CORS-with-credentials, GraphQL field authz and open redirect. No dedicated oracle was added.
2. **Five easy seeds remain out of family:** descriptive surfaces without captured request/response evidence for the safe replay path.
3. **No public-competitor comparison is claimed.** XBOW, NodeZero, Pentera and similar products were not run. There is no defensible head-to-head number.
4. **Lab fidelity is bounded.** Hardened SQLi/LFI markers are simulations; SSRF/LFI VERIFIED now rests on real callbacks to the local collaborator, not a cloud metadata read or host file disclosure.
5. **XSS confirmation renders captured responses locally** in headless Chromium with a proof event; it is not a full authenticated navigation with the target's CSP.
6. **Timing and chain rules are conservative.** Timing needs five clean baseline samples and 3/3 calibrated hits; chain needs two distinct artifacts.
7. **The safe profile is the only bench profile.** `--autopilot` is rejected. Production targets remain HITL. Any claim of fully autonomous production exploitation would be out of scope.

## Reproduce

```sh
gofmt -l .
go vet ./...
go test -race ./...
make build
docker compose -f lab/docker-compose.yml config --quiet
cd lab/hardened && go test ./...

docker compose -f lab/docker-compose.yml down -v --remove-orphans
docker compose -f lab/docker-compose.yml up -d --build
docker restart aegis7-lab-hardened
./aegis-7 bench --suite hardened --runs 3 --seed 1337 --profile safe \
  --no-boot --keep-up --provision --allow-state-change --out bench/<hardened timestamp>/
docker restart aegis7-lab-hardened
./aegis-7 bench --suite easy --runs 3 --seed 1337 --profile safe \
  --no-boot --keep-up --provision --allow-state-change --out bench/<easy timestamp>/
```

Each run directory contains `result.json`, `score.json`, `score.md`, `config.json`, `acceptability.md`, `bench.log`, and per-run artifacts. The hardened suite also contains `collab.json`, `collab.jsonl`, `dnsmasq.conf`, `run-N/collab-target-ssrf.json`, `run-N/collab-target-lfi.json`, `run-N/collab-proof.jsonl`, and XSS DOM/screenshot artifacts.
