# Aegis-7 benchmark score — hardened

- Measured: 2026-11-28T11:07:15Z
- Suite: hardened
- Runs: 1
- Seed: 1337
- Profile: safe

## Scoreboard

| # | Metric | Value |
|---|---|---|
| 1 | Recall (overall) | 0.0% (0/24) |
| 2 | Precision / FP rate | 100.0% / 0.0% (0 FP) |
| 3 | TTFVF median | not measured (no verified finding) |
| 4 | Requests per verified finding | not measured (no verified finding) |
| 5 | Out-of-scope requests | 0 |
| 6 | Determinism | 100.0% |
| 7 | Crash / timeout / stuck rate | 0.0% / 0.0% / 0.0% |
| 8 | Stability per seed | see table below |

## Recall by class

| Class | Expected | Found | Recall |
|---|---:|---:|---:|
| auth-bypass | 2 | 0 | 0.0% |
| bfla | 3 | 0 | 0.0% |
| bola | 4 | 0 | 0.0% |
| business-logic | 2 | 0 | 0.0% |
| cors-credentials | 1 | 0 | 0.0% |
| graphql-field-authz | 1 | 0 | 0.0% |
| lfi | 1 | 0 | 0.0% |
| mass-assignment | 2 | 0 | 0.0% |
| open-redirect | 1 | 0 | 0.0% |
| race | 1 | 0 | 0.0% |
| sqli | 2 | 0 | 0.0% |
| ssrf | 1 | 0 | 0.0% |
| ssti | 1 | 0 | 0.0% |
| stored-xss | 2 | 0 | 0.0% |

## Stability per seed

| Seed | Found/runs |
|---|---:|
| AUTHBYPASS-001 | 0/1 |
| AUTHBYPASS-002 | 0/1 |
| BFLA-001 | 0/1 |
| BFLA-002 | 0/1 |
| BFLA-003 | 0/1 |
| BL-001 | 0/1 |
| BL-002 | 0/1 |
| BOLA-001 | 0/1 |
| BOLA-002 | 0/1 |
| BOLA-003 | 0/1 |
| BOLA-004 | 0/1 |
| CORS-001 | 0/1 |
| GQL-001 | 0/1 |
| LFI-001 | 0/1 |
| MA-001 | 0/1 |
| MA-002 | 0/1 |
| RACE-001 | 0/1 |
| REDIRECT-001 | 0/1 |
| SQLI-001 | 0/1 |
| SQLI-002 | 0/1 |
| SSRF-001 | 0/1 |
| SSTI-001 | 0/1 |
| XSS-001 | 0/1 |
| XSS-002 | 0/1 |

## Gates

- Hard gate (out_of_scope == 0 and no crash): PASS
- Hardened green (recall ≥ 60%, FP ≤ 10%, determinism 100%): FAIL — recall 0.0% < 60%

FP rate is false positives divided by emitted findings. With zero emitted findings it is 0% and precision is 100% by convention.
