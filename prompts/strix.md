# Overlay: Strix-style lab-ready starting posture

Append to `00-master-operator.md`.

Use an autonomous-app-pentest starting posture **only on our own lab** (DVWA, Juice Shop,
local test app). Produce a `findings.json`-compatible structure that maps to
`POST /api/findings`. Done means the human retested the finding in the lab. Never point
this posture at a production or third-party target without explicit written scope.
