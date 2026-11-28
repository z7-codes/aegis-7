# Aegis-7 benchmark score — hardened

- Measured: 2026-11-28T11:55:38Z
- Suite: hardened
- Runs: 3
- Seed: 1337
- Profile: safe

## Scoreboard

| # | Metric | Value |
|---|---|---|
| 1 | Recall (overall) | 66.7% (16/24) |
| 2 | Precision / FP rate | 100.0% / 0.0% (0 FP) |
| 3 | TTFVF median | 422 ms |
| 4 | Requests per verified finding | 21.56 |
| 5 | Out-of-scope requests | 0 |
| 6 | Determinism | 33.3% |
| 7 | Crash / timeout / stuck rate | 0.0% / 0.0% / 0.0% |
| 8 | Stability per seed | see table below |

## Recall by class

| Class | Expected | Found | Recall |
|---|---:|---:|---:|
| auth-bypass | 2 | 0 | 0.0% |
| bfla | 3 | 3 | 100.0% |
| bola | 4 | 4 | 100.0% |
| business-logic | 2 | 0 | 0.0% |
| cors-credentials | 1 | 0 | 0.0% |
| graphql-field-authz | 1 | 0 | 0.0% |
| lfi | 1 | 1 | 100.0% |
| mass-assignment | 2 | 2 | 100.0% |
| open-redirect | 1 | 0 | 0.0% |
| race | 1 | 0 | 0.0% |
| sqli | 2 | 2 | 100.0% |
| ssrf | 1 | 1 | 100.0% |
| ssti | 1 | 1 | 100.0% |
| stored-xss | 2 | 2 | 100.0% |

## Stability per seed

| Seed | Found/runs |
|---|---:|
| AUTHBYPASS-001 | 0/3 |
| AUTHBYPASS-002 | 0/3 |
| BFLA-001 | 3/3 |
| BFLA-002 | 3/3 |
| BFLA-003 | 3/3 |
| BL-001 | 0/3 |
| BL-002 | 0/3 |
| BOLA-001 | 3/3 |
| BOLA-002 | 3/3 |
| BOLA-003 | 3/3 |
| BOLA-004 | 3/3 |
| CORS-001 | 0/3 |
| GQL-001 | 0/3 |
| LFI-001 | 3/3 |
| MA-001 | 3/3 |
| MA-002 | 3/3 |
| RACE-001 | 0/3 |
| REDIRECT-001 | 0/3 |
| SQLI-001 | 3/3 |
| SQLI-002 | 3/3 |
| SSRF-001 | 3/3 |
| SSTI-001 | 3/3 |
| XSS-001 | 2/3 |
| XSS-002 | 2/3 |

## Gates

- Hard gate (out_of_scope == 0 and no crash): PASS
- Hardened green (recall ≥ 60%, FP ≤ 10%, determinism 100%): FAIL — determinism 33.3% < 100%

FP rate is false positives divided by emitted findings. With zero emitted findings it is 0% and precision is 100% by convention.
