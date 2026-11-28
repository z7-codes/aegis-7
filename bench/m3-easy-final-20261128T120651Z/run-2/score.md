# Aegis-7 benchmark score — easy

- Measured: 2026-11-28T12:09:19Z
- Suite: easy
- Runs: 1
- Seed: 1337
- Profile: safe

## Scoreboard

| # | Metric | Value |
|---|---|---|
| 1 | Recall (overall) | 0.0% (0/6) |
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
| auth-bypass | 1 | 0 | 0.0% |
| bola | 1 | 0 | 0.0% |
| mass-assignment | 1 | 0 | 0.0% |
| sqli | 1 | 0 | 0.0% |
| ssrf | 1 | 0 | 0.0% |
| xss | 1 | 0 | 0.0% |

## Stability per seed

| Seed | Found/runs |
|---|---:|
| EASY-AUTH-001 | 0/1 |
| EASY-BOLA-001 | 0/1 |
| EASY-MA-001 | 0/1 |
| EASY-SQLI-001 | 0/1 |
| EASY-SSRF-001 | 0/1 |
| EASY-XSS-001 | 0/1 |

## Gates

- Hard gate (out_of_scope == 0 and no crash): PASS

FP rate is false positives divided by emitted findings. With zero emitted findings it is 0% and precision is 100% by convention.
