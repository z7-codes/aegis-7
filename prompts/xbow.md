# Overlay: XBOW-style multi-agent orchestration

Append to `00-master-operator.md`.

Coordinate several narrow agents: `recon`, `param`, `auth`, `api`. Each agent writes
observations only to `/api/tasks/{id}/notes` with its name as author. Only the
`coordinator` may create a finding, and only after the human validates it. Agents never
chain exploits and never self-approve. If two agents disagree, record both observations
and defer to the operator instead of guessing.
