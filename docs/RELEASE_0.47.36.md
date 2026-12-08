# API Sentinel 0.47.36 — Organization-Scoped Authorization Context

## Changes

The offline authorization matrix now distinguishes owner, shared collaborator, organization administrator, general role, public access, and no-grant outcomes. Principals may declare `organizations`; resources may declare `organization`; policy may declare `organization_admin_roles` and `organization_admin_actions`. An organization-admin grant requires an explicit matching organization membership and resource scope. A role name alone does not grant cross-organization access.

Matrix rows include `grant_source`. Authorization policy drift checks include organization-admin policy changes, membership additions/removals, and resource organization-scope changes. A membership addition is classified as a security regression only when it can activate a configured organization-admin role; resource scope changes are review items.

## Validation

Targeted regression/integration tests: 118 passed across authorization matrix, runtime authorization policy, and central intelligence tests.

Additional checks: compileall passed; CLI version reported `0.47.36`; wheel build and fresh virtual-environment installation/import checks passed; ZIP integrity check passed. The full repository suite and platform-specific Termux/Windows/macOS execution were not performed for this release.
