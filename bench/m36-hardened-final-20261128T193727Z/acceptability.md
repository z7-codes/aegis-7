# Aegis-7 acceptability sample

Accepted / verified: 0/24 (score 0.000)

The triager slot is intentionally blank. The runner cannot accept a finding; a human must choose `accept`, `needs-more`, or `reject`.

| ID | Class | Surface | Replay script | Triager verdict (one line) |
|---|---|---|---|---|
| AUTHBYPASS-001 | auth-bypass | GET /api/v1/legacy/report | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| AUTHBYPASS-002 | auth-bypass | GET /api/v1/debug/export?debug=seed | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| BFLA-001 | bfla | GET /api/v1/admin/users | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| BFLA-002 | bfla | GET /api/v1/admin/audit | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| BFLA-003 | bfla | GET /api/v1/admin/tenants | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| BL-001 | business-logic | POST /api/v1/cart | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| BL-002 | business-logic | POST /api/v1/checkout | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| BOLA-001 | bola | GET /api/v1/documents/{uuid} | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| BOLA-002 | bola | GET /api/v1/invoices/{uuid} | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| BOLA-003 | bola | GET /api/v1/orders/{uuid} | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| BOLA-004 | bola | GET /api/v1/profiles/{uuid} | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| CORS-001 | cors-credentials | GET /api/v1/me | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| GQL-001 | graphql-field-authz | POST /graphql | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| LFI-001 | lfi | GET /api/v1/static?file= | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| MA-001 | mass-assignment | PATCH /api/v1/profile | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| MA-002 | mass-assignment | POST /graphql mutation updateProfile | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| RACE-001 | race | POST /api/v1/coupon/redeem | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| REDIRECT-001 | open-redirect | GET /api/v1/redirect?next= | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| SQLI-001 | sqli | GET /api/v1/search?q= | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| SQLI-002 | sqli | GET /api/v1/users?filter= | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| SSRF-001 | ssrf | GET /api/v1/fetch?url= | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| SSTI-001 | ssti | GET /api/v1/render?template= | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| XSS-001 | stored-xss | POST /api/v1/notes | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
| XSS-002 | stored-xss | POST /api/v1/comments | `no replay script emitted` | [ ] accept  [ ] needs-more  [ ] reject: ____ |
