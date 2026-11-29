# API

All routes are JSON. `GET /api/state` returns the full snapshot.

## Tasks and targets

`POST /api/targets/classify` · `POST /api/targets` · `POST /api/targets/batch` ·
`POST /api/targets/{id}/plan`

## Tools and approvals

`POST /api/tools/propose` · `POST /api/tools/run` ·
`POST /api/tasks/{id}/approvals` · `POST /api/approvals/{id}/decide`

## Convergence and combos

`GET /api/convergence` · `POST /api/combo/plan` (body: `{"targetId":"..."}`)

The convergence report is read-only. The combo endpoint previews a
deterministic, approval-gated plan for an ingested network target; it does not
queue approvals or execute tools.

## Hunt

`GET /api/hunt/playbooks` ·
`GET /api/hunt/advice?taskId=&limit=1..5` ·
`POST /api/hunt/advice/queue` ·
`POST /api/hunt/triage`

## Traffic

`POST /api/traffic` · `GET /api/traffic/search` · `POST /api/traffic/{id}/link` ·
`GET /api/traffic/analyze` · `POST /api/traffic/compare`

## Engagement and credentials

`GET /api/engagement` · `POST /api/engagement/preset/{name}` ·
`GET /api/auth` · `PUT /api/auth` · `DELETE /api/auth/{key}` · `POST /api/auth/login`

## Findings and reports

`POST /api/findings` · `PATCH /api/findings/{id}` · `POST /api/reports/generate`

## Conventions

- Errors: `{"error": "..."}` with 4xx/5xx.
- Approval-gated work returns `201` with the approval row; nothing executes yet.
- Text fields are redacted on write.
- `validatedBy` is `pending` and `originality` is `unknown` until a human changes them.
