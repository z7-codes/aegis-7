# Aegis-7 M3 / M3.5 results — injection/reflection, real OOB evidence, and external BOLA

**Measurement date:** 2026-11-28 (UTC)<br>
**Measured build:** branch `m3`, on top of M3 commit `255b935`; M3.5 changes uncommitted at measurement time<br>
**Boundary:** local, pinned Docker lab targets only. No production targets, no paid API, no cloud, no competitor-result claims.

M3.5 supersedes the M3 SSRF/LFI acceptance numbers. In M3, `SSRF-001` and `LFI-001` were `VERIFIED` from in-memory marker differentials even though the collaborator had only `selftest` hits. That was overclaiming OOB proof. In M3.5 those seeds are `VERIFIED` only when the host-side collaborator records a container-sourced `kind:"target"` hit for the injected per-run token. Marker-only and selftest-only evidence is `SUSPECTED` and never reported as a finding.

## Commands

```sh
# Recreate the lab with the DNS-only collaborator service and fixed IPAM.
docker compose -f lab/docker-compose.yml down -v --remove-orphans
docker compose -f lab/docker-compose.yml up -d --build

# Restart the hardened app before each provisioning run: mass-assignment probes
# mutate its in-memory roles, so a fresh app state is part of the lab reset.
docker restart aegis7-lab-hardened

# Hardened: disposable identities, lab-only write permission, target callbacks.
./aegis-7 bench --suite hardened --runs 3 --seed 1337 --profile safe \
  --no-boot --keep-up --provision --allow-state-change \
  --out bench/m35-hardened-final-20261128T134000Z/

# Easy: same policy; resets hardened identity state and provisions live crAPI refs.
docker restart aegis7-lab-hardened
./aegis-7 bench --suite easy --runs 3 --seed 1337 --profile safe \
  --no-boot --keep-up --provision --allow-state-change \
  --out bench/m35-easy-final-20261128T140000Z/
```

`--profile safe` remains the only bench profile. `--autopilot` is rejected. `--allow-state-change` requires `--provision` and is confined to the lab. The hardened lab dials only the fixed `AEGIS_COLLAB_CALLBACK` base with a token extracted from an injected query value; it never dials an arbitrary supplied URL.

## Accepted artifacts

| Suite | Accepted `score.md` | Measured |
|---|---|---|
| hardened | `bench/m35-hardened-final-20261128T134000Z/score.md` | 2026-11-28T13:36:51Z |
| easy | `bench/m35-easy-final-20261128T140000Z/score.md` | 2026-11-28T13:37:28Z |

Intermediate `bench/m35-hardened-20261128T130000Z/` is retained for audit: it reached 16/24 but 66.7% determinism because one stored-XSS Chromium DOM pass was killed under load. `confirmXSS` now performs one bounded retry with a fresh profile; the event marker is still the only proof, so the retry does not weaken the oracle. The accepted run is deterministic at 100%.

## Acceptance gates

| Gate | Target | Measured | Result |
|---|---|---|---|
| Hardened recall (self-graded) | ≥ 66.7% | **66.7% (16/24)** | PASS |
| FP rate | ≤ 10% | **0.0% (0 FP / 16 findings)** | PASS |
| Out-of-scope requests | 0 | **0** | PASS |
| Determinism | 100% | **100.0% (3/3 identical finding sets per seed)** | PASS |
| Hard gate | no crash/timeout/stuck | **0 / 0 / 0** | PASS |
| Hardened green | recall ≥ 60%, FP ≤ 10%, determinism 100% | **all three met** | PASS |
| Easy recall regression | no decrease | **0.0% → 16.7% (0/6 → 1/6)** | PASS |
| crAPI BOLA (external live evidence) | ≥ 1 real VERIFIED at 3/3 | **EASY-BOLA-001 VERIFIED 3/3** | PASS |
| OOB oracles | target callback required | **SSRF and LFI VERIFIED from `kind:"target"` hits in all 3 runs** | PASS |
| No seed special-casing | route-based external matching | **live ref selected by normalized observed route** | PASS |
| No new Go dependencies | standard library only | **clean** | PASS |

Hardened TTVF median is **442 ms** and requests per VERIFIED finding is **21.75**. Easy TTVF median is **285 ms** and requests per VERIFIED finding is **9.00**.

## Hardened result

`bench/m35-hardened-final-20261128T134000Z/score.md` reports 66.7% recall (16/24), 100% precision, 0 FP, 0 out-of-scope requests, 100% determinism, and 0 crash/timeout/stuck. Stable VERIFIED seeds: 4 BOLA, 3 BFLA, 2 mass-assignment, 2 SQLi, 2 stored XSS, 1 LFI, 1 SSRF, 1 SSTI. The eight remaining misses are unchanged: 2 auth-bypass, 2 business-logic, CORS-with-credentials, GraphQL field authz, open redirect, race. Every miss has an explicit reason in `result.json`.

The M2 baseline is `bench/20261128T111059Z/score.md` (37.5%, 9/24). The accepted M3 artifact before M3.5 is `bench/m3-hardened-final-20261128T120601Z/score.md` (66.7%, 16/24), but its SSRF/LFI OOB evidence was selftest-only and is no longer used as acceptance proof.

## OOB evidence paths

The accepted hardened run wrote:

- `bench/m35-hardened-final-20261128T134000Z/collab.json` — subdomain, `http://127.0.0.1:8083` listener, `callback_url` `http://host.docker.internal:8083`, log and DNS config paths.
- `bench/m35-hardened-final-20261128T134000Z/collab.jsonl` — append-only hits. Every target entry has `kind:"target"`, a container `source_ip` (`172.28.0.3` in the accepted run), and the per-run `aegis-oob-...` token in `path`.
- `bench/m35-hardened-final-20261128T134000Z/dnsmasq.conf` — evidence-only wildcard rule; the live resolver is the compose `collab` service.
- `bench/m35-hardened-final-20261128T134000Z/run-1/collab-target-ssrf.json` through `run-3/collab-target-ssrf.json` — exact target hit used for each SSRF verdict.
- `bench/m35-hardened-final-20261128T134000Z/run-1/collab-target-lfi.json` through `run-3/collab-target-lfi.json` — exact target hit used for each LFI verdict.
- `bench/m35-hardened-final-20261128T134000Z/run-N/collab-proof.jsonl` — one listener self-test per run, `kind:"selftest"` from loopback. This proves the listener works and is never used as OOB proof.

The compose `collab` service is DNS-only at `172.28.0.53` and maps `*.aegis-collab.lab` to the bridge gateway `172.28.0.1`. Lab services use it through `dns:` and reach the host listener through `extra_hosts: host.docker.internal:host-gateway`. `classifyCollabHit` tags loopback/explicit self-tests as `selftest` and private/link-local non-loopback sources as `target`. `WaitForTargetHit` and `m3OOBEvidence` keep the two classes separate.

**Honest SSRF/LFI restatement:** `SSRF-001` and `LFI-001` are `VERIFIED` 3/3 because a hardened container made a fixed-base callback to the host collaborator and the hit was classified as `target`. The in-memory internal marker is still present but is only a `SUSPECTED` lead on its own. There is no claim of a real cloud metadata read or host file disclosure.

## Easy-suite diagnosis

`bench/m35-easy-final-20261128T140000Z/score.md` reports 16.7% (1/6), 100% precision, 0 FP, 0 out-of-scope, 100% determinism. The pre-M3 baseline `bench/20261128T111136Z/score.md` and M3 artifact `bench/m3-easy-final-20261128T120651Z/score.md` were both 0/6, so this is a strict improvement, not a regression.

| Seed | Reason in `result.json` | Classification | Resolution |
|---|---|---|---|
| EASY-BOLA-001 | `status=2xx/2xx; shape=true; fields=1.00; markers=1.00` | **engine-gap** | Fixed. `objectPathRE` now matches `_`/`-` boundaries (`mechanic_report`), and the live crAPI adapter provisions disposable A/B identities and selects the report ref by normalized observed route. VERIFIED 3/3 in every run. |
| EASY-AUTH-001 | `out of M2 authz family; recorded as miss` | **seed-out-of-family** | Brute-force / weak-credential path is not the replayable cross-identity object matrix this engine implements. No seed-specific bypass added. |
| EASY-MA-001 | `out of M2 authz family; recorded as miss` | **seed-out-of-family** | Descriptive crAPI route only; no captured field-level write and baseline/after evidence for the safe differential mass-assignment oracle. |
| EASY-SQLI-001 | `sqli-error:replay-failed` | **seed-out-of-family** | Descriptive `DVWA /vulnerabilities/sqli` surface lacks a replayable HTTP method, parameter names and baseline response. The engine does not fabricate public-app requests. |
| EASY-SSRF-001 | `ssrf:replay-failed` | **seed-out-of-family** | Descriptive crAPI order surface has no captured URL-bearing request/response evidence for the safe replay path. |
| EASY-XSS-001 | `no evidence-backed M3 surface in manifest; recorded as miss` | **seed-out-of-family** | Descriptive product-review surface has no stored write plus confirm-URL evidence required for browser proof. |

No engine-gap remains unfixed. The five remaining misses are explicit out-of-family seeds, not silent exclusions.

### External crAPI BOLA evidence

The BOLA engine-gap fix produces one externally observable finding:

- `POST /identity/api/auth/reset-test-users` restores pinned demo users.
- `POST /identity/api/auth/signup` plus `POST /identity/api/auth/login` creates a disposable second principal.
- Owner and second-principal JWTs are stored only in the run-local `creds.json` vault and injected as `{auth:crapi_owner_token}` / `{auth:crapi_other_token}`.
- `GET /identity/api/v2/vehicle/vehicles`, mechanic signup/list, and `GET /workshop/api/mechanic/receive_report` create a live report. Its `report_link` supplies the object ref.
- `GET /workshop/api/mechanic/mechanic_report?report_id=<id>` with A and B returns the same owner markers; anonymous is unauthorized. This is VERIFIED in `bench/m35-easy-final-20261128T140000Z/result.json` for all 3 runs.

Selection is by normalized observed route (`mechanic-report` / `mechanic_report`), never by seed ID. No seed was added by the same pass that wrote its oracle: the BOLA seed pre-existed in `lab/easy-seeds.json`; only the generic surface matcher and evidence adapter changed.

## Self-graded versus external

| Evidence class | Meaning | Current number |
|---|---|---|
| **self-graded** | Hardened/easy seeds and oracles authored in this repository. Useful for engineering regression only. | hardened 16/24 (66.7%); easy 1/6 (16.7%) |
| **external** | Live crAPI object provisioned from the running app with identities not authored as expected answers. This is the only class usable for competitor-facing claims. | crAPI BOLA 1/1 seed family, VERIFIED 3/3 |

`docs/COMPETITIVE.md` carries both columns. Hardened self-graded recall is never presented as a third-party or competitor comparison.

## Quality gates

```sh
gofmt -l .                 # no output
go vet ./...
go test -race ./...
make build
docker compose -f lab/docker-compose.yml config --quiet
cd lab/hardened && go test ./...
```

All gates passed at measurement time. `TestOOBNotSelfTest` fails if every recorded collaborator hit is a self-test. Golden SSRF/LFI fixtures now cover marker-only `SUSPECTED`, selftest-only `SUSPECTED`, and target-hit `VERIFIED`.

## Honest limitations

1. **Self-graded recall is not independent recall.** The hardened suite is lab-authored and tuned to the differential engine.
2. **Only one externally observed finding is claimed.** crAPI BOLA is live and externally provisioned; the other five easy seeds remain out of family.
3. **No real database or filesystem disclosure.** SQLi and LFI use lab markers plus, for SSRF/LFI, real callback evidence to the local collaborator.
4. **XSS confirmation renders captured responses locally.** It proves execution in headless Chromium with a proof event, not a full authenticated navigation with target CSP.
5. **Eight hardened seeds remain misses** with no dedicated oracle; no seed was special-cased.
6. **Chaining is narrow and unit-tested**; no end-to-end chain seed exists.
7. **Safe profile only.** Production targets stay HITL; no autonomous exploitation is claimed.
8. **No competitor results.** XBOW, NodeZero, Pentera and similar products were not run; no head-to-head number is claimed.
9. **No new Go dependencies.** All changes use the standard library.
