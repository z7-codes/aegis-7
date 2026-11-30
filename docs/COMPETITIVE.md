# Aegis-7 benchmark facts — M3.6

**Measurement date:** 2026-11-28 (UTC)<br>
**Measured build:** branch `m3`, on top of the six brand/CI commits (`60892aa`); M3.6 changes measured before commit<br>
**Command shape:** `aegis bench --suite easy|hardened --runs 3 --seed 1337 --profile safe --no-boot --keep-up --provision --allow-state-change --out bench/<timestamp>/`<br>
**Boundary:** local, pinned Docker targets only. No production targets, no paid API, no cloud, no competitor-result claims.<br>
**Branch state:** `m3` is ahead of `main` and is not merged; these results are not claims about the default branch.

Full scorecards, OOB evidence paths and per-seed diagnosis are in `docs/M3-RESULTS.md`.

## Accepted artifacts

| Suite | Accepted `score.md` | Measured |
|---|---|---|
| hardened | `bench/m36-hardened-final-20261128T193727Z/score.md` | 2026-11-28T19:37:27Z |
| easy | `bench/m35-easy-final-20261128T140000Z/score.md` | 2026-11-28T13:37:28Z |

Superseded hardened baselines: `bench/m35-hardened-final-20261128T134000Z/score.md` (M3.5, 16/24), `bench/m35-hardened-20261128T130000Z/score.md` (intermediate), `bench/m3-hardened-final-20261128T120601Z/score.md` (M3 before M3.5), `bench/20261128T111059Z/score.md` (M2). Easy baselines: `bench/m35-easy-final-20261128T140000Z/score.md`, `bench/20261128T111136Z/score.md` (M2). M3's SSRF/LFI `VERIFIED` verdicts were marker-only with selftest collaborator hits and are superseded.

## Metrics with recall provenance

Only **external** recall is usable for competitor-facing claims. **self-graded** recall is an engineering regression number against seeds and oracles authored in this repository.

| # | Metric | self-graded hardened (M3.6) | self-graded easy/public class | external live crAPI | Measured |
|---:|---|---|---|---|---|
| 1 | Recall | **100.0%** (24/24; M3.5: 66.7% 16/24) | **16.7%** (1/6) | **100% of the one exercised BOLA family** (1/1, VERIFIED 3/3) | 2026-11-28 |
| 2 | Precision / FP rate | **100.0% / 0.0%** (0 FP) | **100.0% / 0.0%** (0 FP) | **no FP observed** | 2026-11-28 |
| 3 | TTFVF median | **261 ms** (M3.5: 442 ms) | **285 ms** | included in easy measurement | 2026-11-28 |
| 4 | Requests per VERIFIED finding | **19.00** (M3.5: 21.75) | **9.00** | included in easy measurement | 2026-11-28 |
| 5 | Out-of-scope requests | **0** | **0** | **0** | 2026-11-28 |
| 6 | Determinism | **100.0%** (24/24 seeds 3/3 identical) | **100.0%** | **3/3 VERIFIED** | 2026-11-28 |
| 7 | Crash / timeout / stuck rate | **0.0% / 0.0% / 0.0%** | **0.0% / 0.0% / 0.0%** | **0 / 0 / 0** | 2026-11-28 |
| 8 | OOB proof class | 6 target-hit artifacts, 3 selftests | not applicable | not applicable | 2026-11-28 |

Hard gate: **PASS** on the accepted M3.6 hardened run and the last accepted M3.5 easy run (out-of-scope 0, no crash/timeout/stuck).<br>
Hardened green gate: **PASS** (recall 100% ≥ 60%, FP 0% ≤ 10%, determinism 100%).<br>
M3.6 acceptance: **PASS** on all 24 hardened seeds at 3/3, FP 0, out-of-scope 0, determinism 100%. The easy and external columns are the last accepted M3.5 measurements; the easy suite was not rerun for M3.6, so 1/6 is not a fresh M3.6 result.

M3.5 acceptance remains auditable in `bench/m35-hardened-final-20261128T134000Z/`: target-backed SSRF/LFI, self-graded hardened 66.7%, FP 0, out-of-scope 0, determinism 100%, easy regression 0/6 → 1/6, external crAPI BOLA VERIFIED 3/3.

The intermediate hardened run `bench/m35-hardened-20261128T130000Z/` had 66.7% recall but 66.7% determinism because one Chromium DOM pass was killed under load; a bounded retry with a fresh profile fixed it before the accepted run. Every miss has an explicit row in `result.json` with a reason; missing coverage is a miss, never a silent exclusion.

## What changed in M3.6

- **Six deterministic oracles.** `oracle-auth-bypass`, `oracle-business-logic`, `oracle-race`, `oracle-cors-credentials`, `oracle-graphql-field-authz` and `oracle-open-redirect` close the eight hardened misses. Each compares an observed baseline with an evidence-backed probe over the same route; none keys on a seed ID.
- **No new inference or egress.** All six oracles replay through `Case.Client` (the scope gate in production, the instrumented client in the benchmark). Response headers are captured for CORS/redirect proof. Redirects are never followed. Race probes use fresh token-derived resource IDs and require 3/3 one-use semantics plus two independent overlapping rounds.
- **Manifest evidence, not guessed values.** The bypass header, query values, JSON body fields and Origin used by the oracles are recorded in `lab/hardened/seeds.json` as captured params. The harness still refuses any surface it cannot derive from the manifest.
- **Table-driven regression tests.** `m3_gaps_test.go` covers two true and one or two noise cases per new oracle plus manifest packaging; `go test -race ./...` passes.
- **Measured result.** Hardened 24/24 at 3/3, 0 FP, 0 out-of-scope, 100% determinism, TTFVF median 261 ms, 456 requests. Artifact: `bench/m36-hardened-final-20261128T193727Z/`.

## What changed in M3.5

- **Real OOB evidence.** The compose `collab` service is DNS-only on `172.28.0.53`; lab services use it as `dns:` and reach the host listener through `host.docker.internal`. `aegis collab` binds `0.0.0.0:8083` for the benchmark. Hardened SSRF/LFI require a container-sourced `kind:"target"` collaborator hit for the injected per-run token. Selftests and loopback hits are `kind:"selftest"` and can never produce `VERIFIED`.
- **External BOLA adapter.** Live crAPI signup/login, reset-test-users, mechanic signup/list, VIN and `report_link` extraction provision disposable identities and one object ref. Seed matching is by normalized observed route, not seed ID.
- **Engine-gap fix.** `objectPathRE` handles `_` and `-` boundaries so the live `mechanic_report` route classifies as an object surface.
- **Determinism repair.** Headless Chromium DOM proof gets one bounded retry with a fresh profile; the custom-event marker remains the only proof condition.
- **Honest metrics.** `self-graded` and `external` recall are reported separately. No competitor product was run.

## Public class and external evidence

The easy suite uses pinned local Juice Shop `v15.3.0`, DVWA `1.9` at low difficulty, and crAPI with digest-pinned images. Five of six easy seeds are descriptive-surface seeds outside the safe evidence-backed differential engine: auth-bypass, mass-assignment, SQLi, SSRF and stored XSS. They stay explicit misses with per-seed reasons in `result.json`.

`EASY-BOLA-001` is external evidence: the pre-existing seed describes cross-user access, but harness provisioning creates the identities and object ref from the running crAPI app. A and B receive the same `mechanic_report` response with owner markers; anonymous is unauthorized. It is VERIFIED 3/3 in `bench/m35-easy-final-20261128T140000Z/result.json`. No seed was added by the same pass that wrote its oracle.

The hardened suite remains self-graded: SPA + REST + GraphQL, auth on protected routes, UUID object IDs, rate limiting, generic errors, two tenants, and 24 deterministic seeds. M3.6 finds all 24 seeds at 3/3, including the former eight misses (2 auth-bypass, 2 business-logic, race, CORS-with-credentials, GraphQL field authz, open redirect). SSRF and LFI still rest on target callback artifacts in every run.

## Convergence command

`aegis-7 convergence --format md|json [--out FILE]` emits a deterministic map of
the researched tool workflows (Penligent, RedCell, ARTEX, XBOW, NodeZero,
Pentera, Escape, FireCompass, PentestGPT/Strix-style agents), the real Aegis
control that owns each workflow, and local combo sequences built from the
existing phase/tool/oracle/playbook registries. `GET /api/convergence` exposes
the same read-only report.

The report is a design/audit artifact, not a performance measurement. Its
superiority verdict is `GATED` until `--pilot <artifact.json>` supplies a real
head-to-head result meeting every threshold: Aegis recall >= 0.85, zero false
positives, zero out-of-scope requests, determinism >= 1, per-command approval,
no egress, positive verified margin over each comparator, and no unmeasured
claim. No public "beats/replaces" copy is valid while the verdict is `GATED`.

The automation layer is `combo.go` and `aegis-7 combo`. It converts a scope and
target into deterministic, phase-tagged argv proposals using the existing tool
registry, `buildArgs`, `safetyForTask`, and the scope parser. Every step is
marked `approval_required: true`; `--queue` only writes pending approval rows
to local state, and execution still requires an operator decision. The same
preview is available for ingested network targets through
`POST /api/combo/plan`. This is local workflow convergence, not autonomous
production exploitation.

## Where we lose

1. **Five easy seeds remain out of family:** descriptive surfaces without captured request/response evidence for the safe replay path. M3.6 did not rerun the easy suite; 1/6 is the last accepted M3.5 number.
2. **No public-competitor comparison is claimed.** XBOW, Penligent, RedCell and similar products were not run. There is no defensible head-to-head number. A perfect self-graded lab score is not external recall.
3. **Lab fidelity is bounded.** Hardened SQLi/LFI markers are simulations; SSRF/LFI VERIFIED rests on real callbacks to the local collaborator, not a cloud metadata read or host file disclosure. Auth-bypass uses the lab's explicit header/debug switches; race uses the lab's deliberate read-modify-write delay.
4. **XSS confirmation renders captured responses locally** in headless Chromium with a proof event; it is not a full authenticated navigation with the target's CSP. The render deadline is 45 s; the earlier 12 s failure was not reproduced on revert, so the root cause is unconfirmed and XSS-class verdicts remain provisional until it is established.
5. **Timing and chain rules are conservative.** Timing needs five clean baseline samples and 3/3 calibrated hits; chain needs two distinct artifacts. Race needs a one-use control plus two independent overlapping rounds.
6. **The safe profile is the only bench profile.** `--autopilot` is rejected. Production targets remain HITL. Any claim of fully autonomous production exploitation would be out of scope.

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
