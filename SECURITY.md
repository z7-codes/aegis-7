# Security policy

## Reporting

Open a private advisory via **Security → Report a vulnerability**, or mail the
maintainer listed in `CITATION.cff`. Include the version, `-addr`, and a minimal
reproduction. Do not include live credentials.

## Scope

In scope: the console binary, the browser extension, the embedded UI, the tool
registry and safety gates.

Out of scope: findings produced against third-party targets, behaviour of external
CLI tools, and anything requiring a non-loopback deployment without a proxy.

## Known exposure

AEGIS-7 has no built-in authentication. A non-loopback `-addr` is a documented
exposure, not a vulnerability.

## Response

Acknowledgement within 7 days. Fix or documented mitigation for confirmed issues in
the next release. Credit in `CHANGELOG.md` unless you ask otherwise.
