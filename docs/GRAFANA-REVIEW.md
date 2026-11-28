# Grafana VDP source review and resulting Aegis fix

**Date:** 2026-11-28 (UTC)<br>
**Asset reviewed:** `grafana/grafana` v13.3.2, commit `b8e90ef2a99c8629339e7233a7a813456d87c075`<br>
**Local clone:** `/tmp/opencode/grafana-v13.3.2`<br>
**Boundary:** local source review only. No live Grafana Cloud/production asset was contacted. No report was submitted.

## Review outcome

No reportable in-scope Grafana finding was confirmed. Four manual workstreams were run against the local source: authz/tenant isolation, injection/path/deserialization, AI/MCP/frontend, and CI/CD/NHI. The strongest candidates were rejected after tracing the actual guards:

- **Panel description/subtitle XSS:** rejected. `@grafana/scenes` passes description through `VizPanel.getDescription()` and subtitle through `renderMarkdown()`; both sanitize by default before `dangerouslySetInnerHTML`.
- **Text panel / table markdown XSS via `disable_sanitize_html`:** expected behavior. Grafana documents that enabling it allows script tags and enables XSS; default is `false`.
- **Provisioning local-repository traversal:** rejected. API/filepath validation runs before the filesystem read, and the PR-preview caller does not use the local repository type.
- **SQL expression and vector filters:** allowlisted fragments and parameterized values; no user-controlled SQL fragment bypass was traced.
- **Plugin zip extraction:** `os.OpenRoot`, relative installation, ZipSlip checks, and symlink revalidation are present.
- **Alerting/webhook and command execution:** traced to external modules, trusted executable paths, or administrator-configured URLs.
- **Cross-org org-user routes:** target-org RBAC resolves the caller identity in the target org; OSS roles granting the relevant actions are seeded only to Grafana Admin/org Admin.

This is a **no-bug outcome**, not a claim that Grafana has no vulnerabilities. Any future report still requires a human to understand, reproduce, and verify the PoC against an in-scope asset.

## Tool gap found and fixed

The authz review made a concrete Aegis gap visible: the identity differential engine could resolve object placeholders such as `{uuid}` and `{id}`, but it could not resolve tenant/org placeholders. A surface like:

```text
GET /api/orgs/{orgId}/users
```

was replayed with the literal `{orgId}` string, so a cross-tenant replay could not target the owner tenant. This mattered directly for Grafana-style `:orgId` routes.

### Change

- `Identity` now carries an optional `Tenant`.
- `replaceTenantPlaceholders` resolves `{tenant}`, `{tenantId}`, `{org}`, and `{orgId}` in both URL and body.
- The owner tenant is used for the baseline and for all identity replays, preserving the BOLA semantics of “second principal accessing the owner’s object.”
- Benchmark identities populate `alpha`/`beta` tenants.
- Admin method-fuzz and API-version-downgrade variants resolve the same placeholders without treating placeholder resolution as an API downgrade.

Files changed: `diff.go`, `bench.go`, `diff_test.go`.

### Regression tests

- `TestRunMatrixTenantPlaceholderReplay` — verifies no literal `{orgId}` reaches the server, the baseline resolves the owner tenant, and B is VERIFIED when it reads owner-tenant data.
- `TestReplaceTenantPlaceholders` — covers all four placeholder names and the empty-tenant no-op.
- `TestMatrixVariantsTenantPlaceholderNoSpuriousDowngrade` — prevents placeholder resolution from manufacturing a false API-downgrade variant.

## Quality gates

All gates passed after the change:

```text
gofmt -l .                      # no output
go vet ./...                    # no output
go test -race ./...             # ok
make build                      # ok
docker compose config --quiet   # ok
cd lab/hardened && go test ./... # ok
```

## Honest boundary

- M3.5 accepted benchmark artifacts and numbers are unchanged; this fix was not used to claim new recall or precision.
- No new Go dependencies were added.
- `--profile safe` remains the only benchmark profile; production targets remain HITL.
- No competitor product was run, and no XBOW/NodeZero/Pentera claim is made.
- No Grafana submission, live PoC, or disclosure was performed.
