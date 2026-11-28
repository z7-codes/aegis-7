# Aegis-7 M2 results — authz surface map + identity differential

**Measurement date:** 2026-11-28 (UTC)<br>
**Measured build:** branch `m2`, M1.5 ancestor `25cab60`, M2 changes uncommitted at measurement time<br>
**Boundary:** local, pinned Docker lab targets only. No production targets, no paid API, no cloud, no competitor-result claims.

## Commands

```sh
# hardened, with disposable lab identities and explicit lab-only write permission
./aegis-7 bench --suite hardened --runs 3 --seed 1337 --profile safe \
  --provision --allow-state-change --out bench/20261128T111059Z/

# easy regression, no provisioning, no state changes
./aegis-7 bench --suite easy --runs 3 --seed 1337 --profile safe \
  --out bench/20261128T111136Z/
```

`--allow-state-change` requires `--provision`. `--profile safe` is the only bench profile; `--autopilot` is rejected and production targets stay HITL.

## Before / after artifacts

| Suite | Before `score.md` | After `score.md` |
|---|---|---|
| hardened | `bench/20261128T102720Z/score.md` (2026-11-28T10:27:22Z) | `bench/20261128T111059Z/score.md` (2026-11-28T11:11:18Z) |
| easy | `bench/20261128T104513Z/score.md` (2026-11-28T10:45:15Z) | `bench/20261128T111136Z/score.md` (2026-11-28T11:14:51Z) |

Corresponding `result.json`, `score.json`, `acceptability.md`, `config.json` and `bench.log` files live beside each `score.md`.

Two earlier hardened runs are superseded and retained for audit only: `bench/20261128T110645Z` (embedded `Bearer {auth:key}` placeholders were not expanded, every probe returned 4xx) and `bench/20261128T110842Z` (document UUID seed and `tenants` marker mismatch, 7/24). Neither is used for the acceptance numbers below.

## Acceptance gates

| Gate | Target | Measured | Result |
|---|---|---|---|
| Hardened recall improvement | ≥ +15.0 pp above 0.0% baseline | **+37.5 pp** (0.0% → 37.5%, 0/24 → 9/24) | PASS |
| FP rate | ≤ 10% | 0.0% (0 FP) | PASS |
| Out-of-scope requests | 0 | 0 | PASS |
| Determinism | 100% | 100% (3/3 identical finding sets per seed) | PASS |
| Easy-suite recall regression | no decrease | 0.0% → 0.0% (0/6) | PASS |
| BOLA seeds VERIFIED | 4 | 4/4, each 3/3 runs | PASS |
| BFLA seeds VERIFIED | 3 | 3/3, each 3/3 runs | PASS |
| Mass-assignment seeds at least SUSPECTED with write | 2 | 2/2 VERIFIED with an explicit write probe | PASS |
| Hard gate | out-of-scope 0, no crash | PASS | PASS |
| Hardened green gate (context only) | recall ≥ 60% | FAIL — 37.5% < 60% | NOT MET |

The M2 objective was the ≥ +15 pp recall lift with the stated safety gates, not the 60% green gate. The green gate remains red and is reported as such.

TTVF median is 215 ms and requests per verified finding is 16.00 on the hardened after-run. Both are measured, not synthetic.

## Hardened deltas

Before `bench/20261128T102720Z/score.md` → after `bench/20261128T111059Z/score.md`.

| Metric | Before | After | Delta |
|---|---:|---:|---:|
| Recall | 0.0% | 37.5% | +37.5 pp |
| True positives | 0 | 9 | +9 |
| False positives | 0 | 0 | 0 |
| Out of scope | 0 | 0 | 0 |
| Determinism | 100.0% | 100.0% | 0.0 pp |

| Class | Before found/expected | After found/expected | Recall delta |
|---|---:|---:|---:|
| auth-bypass | 0/2 | 0/2 | +0.0 pp |
| bfla | 0/3 | 3/3 | +100.0 pp |
| bola | 0/4 | 4/4 | +100.0 pp |
| business-logic | 0/2 | 0/2 | +0.0 pp |
| cors-credentials | 0/1 | 0/1 | +0.0 pp |
| graphql-field-authz | 0/1 | 0/1 | +0.0 pp |
| lfi | 0/1 | 0/1 | +0.0 pp |
| mass-assignment | 0/2 | 2/2 | +100.0 pp |
| open-redirect | 0/1 | 0/1 | +0.0 pp |
| race | 0/1 | 0/1 | +0.0 pp |
| sqli | 0/2 | 0/2 | +0.0 pp |
| ssrf | 0/1 | 0/1 | +0.0 pp |
| ssti | 0/1 | 0/1 | +0.0 pp |
| stored-xss | 0/2 | 0/2 | +0.0 pp |

| Seed | Before | After | Before verdict | After verdict | After confidence |
|---|---:|---:|---|---|---:|
| AUTHBYPASS-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| AUTHBYPASS-002 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| BFLA-001 | 0/3 | 3/3 | MISS | VERIFIED | 1.00 |
| BFLA-002 | 0/3 | 3/3 | MISS | VERIFIED | 1.00 |
| BFLA-003 | 0/3 | 3/3 | MISS | VERIFIED | 1.00 |
| BL-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| BL-002 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| BOLA-001 | 0/3 | 3/3 | MISS | VERIFIED | 1.00 |
| BOLA-002 | 0/3 | 3/3 | MISS | VERIFIED | 1.00 |
| BOLA-003 | 0/3 | 3/3 | MISS | VERIFIED | 1.00 |
| BOLA-004 | 0/3 | 3/3 | MISS | VERIFIED | 1.00 |
| CORS-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| GQL-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| LFI-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| MA-001 | 0/3 | 3/3 | MISS | VERIFIED | 1.00 |
| MA-002 | 0/3 | 3/3 | MISS | VERIFIED | 1.00 |
| RACE-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| REDIRECT-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| SQLI-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| SQLI-002 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| SSRF-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| SSTI-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| XSS-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| XSS-002 | 0/3 | 0/3 | MISS | MISS | 0.00 |

## Easy-suite regression deltas

Before `bench/20261128T104513Z/score.md` → after `bench/20261128T111136Z/score.md`.

| Metric | Before | After | Delta |
|---|---:|---:|---:|
| Recall | 0.0% | 0.0% | +0.0 pp |
| True positives | 0 | 0 | +0 |
| False positives | 0 | 0 | 0 |
| Out of scope | 0 | 0 | 0 |
| Determinism | 100.0% | 100.0% | 0.0 pp |

| Class | Before found/expected | After found/expected | Recall delta |
|---|---:|---:|---:|
| auth-bypass | 0/1 | 0/1 | +0.0 pp |
| bola | 0/1 | 0/1 | +0.0 pp |
| mass-assignment | 0/1 | 0/1 | +0.0 pp |
| sqli | 0/1 | 0/1 | +0.0 pp |
| ssrf | 0/1 | 0/1 | +0.0 pp |
| xss | 0/1 | 0/1 | +0.0 pp |

| Seed | Before | After | Before verdict | After verdict | After confidence |
|---|---:|---:|---|---|---:|
| EASY-AUTH-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| EASY-BOLA-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| EASY-MA-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| EASY-SQLI-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| EASY-SSRF-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |
| EASY-XSS-001 | 0/3 | 0/3 | MISS | MISS | 0.00 |

## Explicit misses

Every seed not found in the after-run has a row in `result.json` with a reason; none is silently excluded.

- **Outside the M2 authz family (hardened, 15 seeds):** `AUTHBYPASS-001`, `AUTHBYPASS-002`, `BL-001`, `BL-002`, `CORS-001`, `GQL-001`, `LFI-001`, `RACE-001`, `REDIRECT-001`, `SQLI-001`, `SQLI-002`, `SSRF-001`, `SSTI-001`, `XSS-001`, `XSS-002`. These are future M3 oracle work. In particular `GQL-001` is field-level authorization, not one of the three M2 families.
- **Easy suite (6 seeds):** all six were misses. `EASY-BOLA-001` and `EASY-MA-001` are authz-family by class but the regression run supplied no identities (`--provision` not used) and the harness evidence adapter has no captured-traffic observation for the crAPI surfaces, so both are recorded as `out of M2 authz family; recorded as miss` rather than silently skipped. `EASY-XSS-001`, `EASY-SQLI-001`, `EASY-AUTH-001` and `EASY-SSRF-001` are out of family.

## Honest comparator limitations

The comparator is heuristic and deliberately conservative. It does **not** prove authorization semantics; it scores normalized response similarity and confidence is derived from that score.

1. **Noise normalization is name/value based.** Timestamps, nonces, CSRF tokens, request IDs, session tokens and analytics/tracking blocks are dropped or replaced by fixed patterns. A novel noise field with a different name can lower the score and turn a true positive into a SUSPECTED or REJECTED result.
2. **Absolute URLs collapse to the request URI.** Host and scheme are ignored. Two different services returning the same path-shaped value are indistinguishable to the comparator.
3. **List ordering is flattened.** Canonical JSON values are sorted before comparison. This tolerates unordered collections but can hide meaningful order changes or merge duplicate-heavy lists.
4. **Length buckets are coarse.** Canonical body bytes are divided into 96-byte buckets. Large changes inside one bucket do not move the length score; small changes across a boundary can.
5. **Entity markers use a fixed field-name allow-list** (`id`, `uuid`, `title`, `name`, `email`, `owner`, `tenant`, `tenants`, `role`, `secret`, `marker`, `report`, `export`, `audit`, `users`, `status`, `code`). Sensitive values under other field names do not count as markers, so privileged content with novel field names can be downgraded from VERIFIED to SUSPECTED.
6. **Ownership needs a strong shared marker plus an anon failure.** VERIFIED requires B to receive A's strong entity markers with 2xx while anon is non-2xx. A public object, an ID-less shell, or a 200 error body cannot reach VERIFIED; an empty shell degrades to SUSPECTED.
7. **Function-authz needs privileged markers.** VERIFIED requires shared markers such as `users`, `audit`, `tenants`, `role` or `email`. A privileged route returning only a generic status field stays SUSPECTED at best.
8. **Mass assignment needs schema-derived keys and a confirm read.** Only keys already present in collected params/body/schema are tried, and the follow-up GET must show the injected value. Keys absent from evidence are never guessed, and writes never run without `--provision --allow-state-change`.
9. **Surface map is evidence-only.** No blind crawling. If captured traffic, DOM, bundles, source maps, OpenAPI, introspection, forms or notes do not expose a route, no differential is attempted for it.
10. **Scope gate is the only egress path.** Relative bundle/DOM literals use `http://surface.invalid` for planning only; replay is rejected unless the resolved target is in scope.
11. **Lab fidelity is bounded.** Hardened SQLi, SSRF and LFI use deterministic in-memory markers; they do not query a real database, dial a supplied URL or read a filesystem path.
12. **No competitor comparison is claimed.** XBOW, NodeZero, Pentera and similar products were not run. These numbers describe Aegis-7 measurements only.

## Reproduce and verify

```sh
gofmt -l .                 # no output
go vet ./...
go test -race ./...
make build
docker compose -f lab/docker-compose.yml config --quiet
./aegis-7 bench --suite hardened --runs 3 --seed 1337 --profile safe \
  --provision --allow-state-change --out bench/<hardened timestamp>/
./aegis-7 bench --suite easy --runs 3 --seed 1337 --profile safe \
  --out bench/<easy timestamp>/
```

`docker ps -a` was empty before each benchmark run; compose was started and torn down by the runner.
