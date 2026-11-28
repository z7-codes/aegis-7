# Local out-of-band collaborator (lab only)

`aegis collab` is the local collaborator used by M3 OOB oracles. It has no
cloud dependency, no API key and no external network requirement.

```sh
# Host mode (ephemeral HTTP port, in-process DNS fallback)
./aegis-7 collab --out lab/collab/run --listen 127.0.0.1:8083 \
  --dns-listen 127.0.0.1:5353 --dns-mode auto

# Explicit dnsmasq mode
./aegis-7 collab --out lab/collab/run --dns-listen 127.0.0.1:5353 --dns-mode dnsmasq

# Docker lab-network mode
docker compose --file lab/docker-compose.yml --profile collab up -d collab
```

Each start issues a fresh random subdomain (`<random>.aegis-collab.lab`), writes
`collab.json` (subdomain, HTTP URL, log path, DNS config path) and appends every
DNS/HTTP hit to `collab.jsonl`. `dnsmasq.conf` is generated next to the log;
when dnsmasq is unavailable the CLI uses a minimal in-process UDP DNS responder
so the same subdomain still resolves on the lab host.

`--dns-mode off` disables DNS entirely if only HTTP callbacks are needed.
Hits whose `kind` is `selftest` are listener health checks and are never used as
target or OOB proof. OOB oracles call `WaitForHit(collab.jsonl, subdomain,
token, timeout)`, so proof comes from the append-only log rather than engine
memory.

Outside the lab, an operator can point the engine at their own resolver with
`aegis bench --collab <host>`. The host and port are added to the scope gate
only for that run; no other egress path is opened. The injected callback uses
`/oob/<run-token>` on that host, and the OOB oracle still reads
`<run-out-dir>/collab.jsonl`; an operator-supplied collaborator must make its
append-only hit log visible at that path (for example via a mounted volume).
No cloud service or API key is involved.
