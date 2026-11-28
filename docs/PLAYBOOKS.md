# Playbooks

`playbooks/attack-patterns.json` is embedded and versioned. Each pattern has
signals (RE2, case-insensitive) matched against surface text, and checks that
render to argv through the normal gate.

## Rules for a check

1. Read-only or minimally invasive. State change is opt-in and named in `requires`.
2. `rationale` of at least 20 characters, written for a hard-mode program.
3. `expected` describes the observation that would matter, not a verdict.
4. Registered tool only. A check naming an unregistered tool fails the build test.
5. No provider calls, no external dataset fetches at runtime.

## Current patterns

`vaadin-ui`, `graphql-api`, `rest-json-api`, `sso-oidc`, `ai-llm-endpoint`,
`spa-bundles`, `source-ci`.

## Adding one

Append to `patterns`, give it a unique `id`, at least one signal and one check, and
run `go test -run TestDefaultHuntPlaybooks`. Keep scores in the 3–14 band; higher
scores crowd the shortlist, which is capped at five.

## What a playbook does not do

It does not confirm anything. Advice ranks the next move; the operator decides
whether the result has impact.
