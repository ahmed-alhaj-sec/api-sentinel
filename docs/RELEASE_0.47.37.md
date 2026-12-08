# API Sentinel 0.47.37 — Authorization Policy Drift Precision

## Changes

Authorization policy comparison now uses the same defaults as the policy evaluator. In particular, an omitted `organization_admin_roles` setting means an empty set, preventing the comparison from inventing an administrator role named `read` when a configuration is removed or omitted.

Principal-level organization-admin role assignments and membership additions are classified as a potential security regression only when the current model includes at least one resource in the affected organization and the configured organization-admin actions are non-empty. Changes to the configured policy grants themselves are reported as policy-grant changes. Additions outside modeled resource scope are marked for review, not described as confirmed access expansions. This is still an offline model comparison, not proof of deployed runtime access.

## Validation

The combined authorization-matrix, runtime authorization-policy, field-authorization, and central-intelligence test groups completed with 144 passing tests. See `VERIFICATION_0.47.37.md` for the exact test command and packaging checks. The full repository test suite and Termux/Windows/macOS execution are not claimed for this release.
