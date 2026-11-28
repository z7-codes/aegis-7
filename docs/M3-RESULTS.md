# Aegis-7 M3 results — injection/reflection, local collaborator, chaining

**Measurement date:** 2026-11-28 (UTC)<br>
**Measured build:** branch `m3`, on top of M2 commit `9710fa0`; M3 changes were uncommitted at measurement time<br>
**Boundary:** local, pinned Docker lab targets only. No production targets, no paid API, no cloud, no competitor-result claims.

## Commands

```sh
# hardened: disposable identities, explicit lab-only write permission, local collaborator
./aegis-7 bench --suite hardened --runs 3 --seed 1337 --profile safe \
  --provision --allow-state-change --out bench/m3-hardened-final-20261128T120601Z/

# easy regression: no provisioning, no state changes
./aegis-7 bench --suite easy --runs 3 --seed 1337 --profile safe \
  --out bench/m3-easy-final-20261128T120651Z/
```

`--profile safe` remains the only bench profile; `--autopilot` is rejected and production targets stay HITL. `--allow-state-change` requires `--provision`. Stored-XSS write probes and mass-assignment probes are the only state-changing tests and run only with both flags against the local lab.

## Before / after artifacts

| Suite | Before `score.md` | After `score.md` |
|---|---|---|
| hardened | `bench/20261128T111059Z/score.md` (measured 2026-11-28T11:11:18Z, M2) | `bench/m3-hardened-final-20261128T120601Z/score.md` (measured 2026-11-28T12:06:45Z, M3) |
| easy | `bench/20261128T111136Z/score.md` (measured 2026-11-28T11:14:51Z, M2) | `bench/m3-easy-final-20261128T120651Z/score.md` (measured 2026-11-28T12:09:19Z, M3) |

The original M1.5 baselines are `bench/20261128T102720Z/score.md` (hardened) and `bench/20261128T104513Z/score.md` (easy). Each run directory also contains `result.json`, `score.json`, `config.json`, `acceptability.md`, `bench.log` and three `run-N/` directories with per-seed artifacts.

Earlier M3 hardened runs retained for audit (the first two are **not** used for acceptance numbers):

- `bench/m3-hardened-20261128T115242Z` — 14/24; relative stored-XSS confirm path was appended to the full write URL, producing a doubled path.
- `bench/m3-hardened-20261128T115457Z` — 16/24 but 33.3% determinism; stored notes from earlier writes echoed older payload tokens, so a stale event sometimes won the browser proof race.
- `bench/m3-hardened-20261128T115639Z` was green (16/24, determinism 100%) but was rerun after a post-measurement fix to the operator-supplied collaborator URL path. Its acceptance path was unchanged; it is retained as an audit artifact, not as the accepted scorecard.

Both defects were fixed before the accepted run by resolving confirm paths against the origin and rendering only strings carrying the current run's token.

## Acceptance gates

| Gate | Target | Measured | Result |
|---|---|---|---|
| Hardened recall | ≥ 60% | **66.7% (16/24)**, up from 37.5% (9/24) | PASS |
| FP rate | ≤ 10% | 0.0% (0 FP / 16 findings) | PASS |
| Out-of-scope requests | 0 | 0 | PASS |
| Determinism | 100% | 100% (3/3 identical finding sets for every seed) | PASS |
| Easy-suite recall regression | no decrease | 0.0% → 0.0% (0/6) | PASS |
| Authz seeds preserved | 9/9 VERIFIED 3/3 | 4 BOLA + 3 BFLA + 2 mass-assignment, all 3/3 | PASS |
| New injection seeds VERIFIED | 6/6 at 3/3 | 2 XSS, 2 SQLi, 1 SSRF, 1 LFI, 1 SSTI | PASS |
| Hard gate | out-of-scope 0, no crash/timeout/stuck | 0 / 0 / 0 / 0 | PASS |
| Hardened green gate | recall ≥60%, FP ≤10%, determinism 100% | all three met | PASS |

TTVF median is 443 ms and requests per VERIFIED finding is 21.56 on the accepted hardened run. Both are measured values from `score.md`.

## Hardened deltas

Before `bench/20261128T111059Z/score.json` → after `bench/m3-hardened-final-20261128T120601Z/score.json`.

| Metric | Before | After | Delta |
|---|---:|---:|---:|
| Recall | 37.5% (9/24) | 66.7% (16/24) | +29.2 pp |
| True positives | 9 | 16 | +7 |
| False positives | 0 | 0 | 0 |
| Out of scope | 0 | 0 | 0 |
| Determinism | 100.0% | 100.0% | 0.0 pp |
| TTVF median | 215 ms | 443 ms | +228 ms |
| Requests / VERIFIED finding | 16.00 | 21.56 | +5.56 |

`verified: 48` in `result.json` counts the 16 VERIFIED seeds across 3 runs; `missed: 8` counts the 8 unique never-found seeds (24 miss observations across the same 3 runs).

| Class | Before found/expected | After found/expected | Recall delta |
|---|---:|---:|---:|
| auth-bypass | 0/2 | 0/2 | +0.0 pp |
| bfla | 3/3 | 3/3 | +0.0 pp |
| bola | 4/4 | 4/4 | +0.0 pp |
| business-logic | 0/2 | 0/2 | +0.0 pp |
| cors-credentials | 0/1 | 0/1 | +0.0 pp |
| graphql-field-authz | 0/1 | 0/1 | +0.0 pp |
| lfi | 0/1 | 1/1 | +100.0 pp |
| mass-assignment | 2/2 | 2/2 | +0.0 pp |
| open-redirect | 0/1 | 0/1 | +0.0 pp |
| race | 0/1 | 0/1 | +0.0 pp |
| sqli | 0/2 | 2/2 | +100.0 pp |
| ssrf | 0/1 | 1/1 | +100.0 pp |
| ssti | 0/1 | 1/1 | +100.0 pp |
| stored-xss | 0/2 | 2/2 | +100.0 pp |

### Per-seed delta (hardened)

`before/after` are found-runs out of 3. `111` means VERIFIED 3/3.

| Seed | Before | After | Before verdict | After verdict | After confidence |
|---|---:|---:|---|---|---:|
| AUTHBYPASS-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| AUTHBYPASS-002 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| BFLA-001 | 3/3 | 3/3 | VERIFIED | VERIFIED | 1.00 |
| BFLA-002 | 3/3 | 3/3 | VERIFIED | VERIFIED | 1.00 |
| BFLA-003 | 3/3 | 3/3 | VERIFIED | VERIFIED | 1.00 |
| BL-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| BL-002 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| BOLA-001 | 3/3 | 3/3 | VERIFIED | VERIFIED | 1.00 |
| BOLA-002 | 3/3 | 3/3 | VERIFIED | VERIFIED | 1.00 |
| BOLA-003 | 3/3 | 3/3 | VERIFIED | VERIFIED | 1.00 |
| BOLA-004 | 3/3 | 3/3 | VERIFIED | VERIFIED | 1.00 |
| CORS-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| GQL-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| LFI-001 | 0/3 | 3/3 | MISS | VERIFIED | 0.96 |
| MA-001 | 3/3 | 3/3 | VERIFIED | VERIFIED | 1.00 |
| MA-002 | 3/3 | 3/3 | VERIFIED | VERIFIED | 1.00 |
| RACE-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| REDIRECT-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| SQLI-001 | 0/3 | 3/3 | MISS | VERIFIED | 0.96 |
| SQLI-002 | 0/3 | 3/3 | MISS | VERIFIED | 0.96 |
| SSRF-001 | 0/3 | 3/3 | MISS | VERIFIED | 0.97 |
| SSTI-001 | 0/3 | 3/3 | MISS | VERIFIED | 0.96 |
| XSS-001 | 0/3 | 3/3 | MISS | VERIFIED | 0.97 |
| XSS-002 | 0/3 | 3/3 | MISS | VERIFIED | 0.97 |

## Easy-suite regression

Before `bench/20261128T111136Z/score.json` → after `bench/m3-easy-final-20261128T120651Z/score.json`. Recall stayed 0.0% (0/6), FP 0, out-of-scope 0, determinism 100%, crash/timeout/stuck 0. All six seeds remain 0/3: `EASY-AUTH-001`, `EASY-BOLA-001`, `EASY-MA-001`, `EASY-SQLI-001`, `EASY-SSRF-001`, `EASY-XSS-001`. This is a no-regression result, not a claim that the public targets are clean. The regression run supplied no identities and no captured-traffic evidence for the crAPI surfaces, so those seeds are explicit misses in `result.json` rather than silent exclusions.

## What M3 added

- `oracle-sqli`: error signature, boolean-pair divergence, calibrated timing, UNION column marker. Replay uses only query names observed in evidence.
- `oracle-xss-reflected` / `oracle-reflected-xss`, `oracle-xss-stored` / `oracle-stored-xss`: headless Chromium confirmation with a custom event listener installed before sink insertion. The event writes a proof marker that cannot appear in page source; DOM snapshot and screenshot are retained under the run directory. Stored probes cover body/form params, header params, and filename/upload inputs, and require `--allow-state-change`.
- `oracle-ssrf`: internal-content differential plus local collaborator OOB hit matching a per-run token.
- `oracle-lfi`: traversal and wrapper payloads with known file signatures absent from the baseline.
- `oracle-ssti`: polyglot arithmetic evaluated by the renderer, with literal reflection treated as noise.
- `oracle-chain`: VERIFIED only when a distinct SSRF/LFI artifact and a distinct internal-only surface artifact are both present; a single side is REJECTED.
- `collab.go` / `aegis collab`: local HTTP listener, per-run random subdomain, JSONL hit log, generated dnsmasq config, in-process DNS fallback, and `--collab <host>` for an operator-supplied resolver. `lab/collab/` contains the example config, Dockerfile and `collab` compose profile.
- Golden fixtures in `testdata/m3/` with 2 true + 2 noise cases per family (10 noise total): reflected-but-HTML-escaped XSS, always-500 SQLi page, timing jitter without injection, generic 404 bodies, literal template reflection, and reflected URLs without internal content.

## Collaborator and OOB evidence

The accepted hardened run wrote:

- `bench/m3-hardened-final-20261128T120601Z/collab.json` — run subdomain `f9b1e121413f243f.aegis-collab.lab`, ephemeral HTTP port `43537`, log and dnsmasq config paths.
- `bench/m3-hardened-final-20261128T120601Z/collab.jsonl` — append-only hit log.
- `bench/m3-hardened-final-20261128T120601Z/dnsmasq.conf` — generated wildcard rule for that subdomain.
- `bench/m3-hardened-final-20261128T120601Z/run-N/collab-proof.jsonl` — one listener self-test hit per run, with `kind:"selftest"`.

`SelfTest` proves the listener and JSONL tail work. Those hits are explicitly labelled `selftest` and are **never** used as target or OOB proof. The OOB oracle reads `collab.jsonl` via `WaitForHit(logPath, subdomain, token, timeout)`; a target-side callback must match the run's subdomain and the injected per-run token.

## Honest limitations

1. **No target-side OOB callback in the hardened suite.** Hardened SSRF/LFI stay deterministic in-memory simulations by design; they do not dial a supplied URL. The collaborator is validated by self-test hits and the OOB oracle is wired, but no hardened seed produced a target DNS/HTTP callback. Self-test hits are not presented as proof.
2. **No real database or filesystem read.** SQLi and LFI results come from generic marker differentials against the lab's simulated responses, not from a real DB query or host file disclosure.
3. **XSS confirmation renders captured responses locally.** It proves the captured payload executes in headless Chromium with the custom event proof; it is not a full navigation to the target origin with cookies and CSP. Stored-state pollution is handled by scoping rendered strings to the current run token.
4. **Eight hardened seeds remain misses.** `AUTHBYPASS-001/002`, `BL-001/002`, `CORS-001`, `GQL-001`, `RACE-001` and `REDIRECT-001` have no M3 oracle; every miss has an explicit reason in `result.json`. No seed was special-cased to pass.
5. **The easy suite did not improve.** It remains 0/6; M3's evidence adapter is driven by the hardened manifest, and the easy lab surfaces have no captured request/response evidence for those seeds.
6. **Timing needs clean calibration.** VERIFIED requires five baseline samples, median+3σ with a 5 ms floor, and 3/3 payload hits. A 2/3 result becomes `SUSPECTED` at confidence 0.70 and is not reportable.
7. **Chaining is deliberately narrow.** The rule is one SSRF/LFI artifact plus one distinct internal-only surface artifact. There is no chain seed in the hardened manifest; the rule is covered by unit tests, not by an end-to-end seed result.
8. **Signatures are heuristic.** Error, file, metadata and template signatures are generic patterns, not proof of a vendor-specific backend. Novel error wording or encoded file content can downgrade a result.
9. **Safe profile only.** Production targets stay HITL; no autonomous exploitation outside the pinned lab is claimed.
10. **No competitor comparison is claimed.** XBOW, NodeZero, Pentera and similar products were not run; there is no defensible head-to-head number in this document.
11. **No new Go dependencies.** All M3 code uses the standard library and existing vendored code paths.

## Reproduce and verify

```sh
gofmt -l .                 # no output
go vet ./...
go test -race ./...
make build
docker compose -f lab/docker-compose.yml --profile collab config --quiet
./aegis-7 collab --out lab/collab/run --listen 127.0.0.1:8083 \
  --dns-listen 127.0.0.1:5353 --dns-mode auto
./aegis-7 bench --suite hardened --runs 3 --seed 1337 --profile safe \
  --provision --allow-state-change --out bench/<hardened timestamp>/
./aegis-7 bench --suite easy --runs 3 --seed 1337 --profile safe \
  --out bench/<easy timestamp>/
```

All four quality gates passed at measurement time (`gofmt -l .` empty, `go vet ./...` clean, `go test -race ./...` green, `make build` successful). Docker compose started and tore down the lab for each run; no lab services were left running by the runner.
