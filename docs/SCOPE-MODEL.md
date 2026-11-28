# Scope model

Scope is a contract, not a hint.

## Rules

A task carries a scope list. Rules may be exact hosts, `*.suffix`, simple
wildcards, CIDRs, URLs, or `source:` prefixes. Matching is done by
`hostMatchesRule`, shared by allow and deny.

1. **Deny wins.** Exclusions are evaluated before scope, so a broad wildcard never
   re-authorizes an excluded host.
2. **Exact is exact.** Listing `app.example.com` does not authorize
   `api.example.com`. Use `*.example.com` for that.
3. **Re-checked at execution.** `runTool` re-runs the scope check, so a task edited
   between proposal and approval cannot smuggle an out-of-scope host.
4. **Wildcards are permission, not assets.** A wildcard rule is never probed as
   though it were a host.
5. **Observed trust is not scope.** CSP domains, `Location` targets and redirect
   destinations stay outside scope until listed independently.
6. **Local targets use a different boundary.** Files, devices and source trees use
   path allow rules and a forbidden-path list instead of host allow-lists.

## Out of scope by default

IMDS addresses, `/etc/passwd`, `/etc/shadow`, `.ssh/`, `.aws/`, `id_rsa`,
`credentials`, filesystem root, `rm -rf`, DoS flags.

## Source targets

`source:https://github.com/org` covers that org's public repositories for read-only
Git operations. An org URL alone produces no command; an explicit `owner/repo` URL
is required, and its ref listing is scoped to that exact path.
