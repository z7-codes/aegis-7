# Local out-of-band collaborator (lab only)

The collaborator has two parts:

1. `aegis collab` runs on the host and owns the HTTP listener plus the
   append-only `collab.jsonl` evidence log. No cloud service or API key is used.
2. The compose `collab` service is a DNS-only dnsmasq resolver on the lab
   network. It maps `*.aegis-collab.lab` to the bridge gateway. Lab services use
   it through `dns: [172.28.0.53]` and also get the `host.docker.internal`
   host-gateway alias through `extra_hosts`.

```sh
# Host-side HTTP listener (fixed port expected by the hardened lab callback)
./aegis-7 collab --out lab/collab/run --listen 0.0.0.0:8083 --dns-mode off

# DNS-only compose service (started with the lab)
docker compose --file lab/docker-compose.yml up -d collab
```

Each start issues a fresh random subdomain (`<random>.aegis-collab.lab`), writes
`collab.json` (subdomain, HTTP URL, callback URL, log path, DNS config path) and
appends every DNS/HTTP hit to `collab.jsonl`.

Every hit is classified by source address. Only non-loopback private or
link-local sources (the shape Docker assigns to containers) are tagged
`kind:"target"`. Explicit self-tests and host loopback hits are tagged
`kind:"selftest"`. OOB oracles call
`WaitForTargetHit(collab.jsonl, subdomain, token, timeout)`; a selftest-only log
can never produce a VERIFIED SSRF or LFI finding.
