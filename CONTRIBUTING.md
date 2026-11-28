# Contributing

## Before you start

Open an issue for anything larger than a typo. Playbook additions and tool adapters
are welcome as PRs; engine changes need an issue first so the invariant impact is
agreed.

## Ground rules

- argv arrays only. A `sh -c` string will be sent back.
- Every new tool parameter needs validation in `buildArgs` and a case in
  `safetyForTask` if it can carry a host or path.
- Every new proposal path must pass `buildArgs` → `safetyForTask` → approval.
- New behaviour needs a test. Table-driven, in the file it belongs to.
- Keep the state file backward compatible; migrate on load, never on read of an
  older field.
- Do not touch hint weights in an unrelated commit.

## Style

`gofmt`, `go vet`, `golangci-lint run`. Comments explain why, not what. Errors are
lowercase and name the parameter. No emoji in code or docs.

## Commits

`area: imperative summary` — `hunt: cap candidates per surface`. One concern per
commit. Reference the issue.

## Checks

```bash
make check      # fmt, vet, lint, test
```
