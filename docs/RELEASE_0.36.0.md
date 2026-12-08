# API Sentinel 0.36.0 — Offline Version Drift Intelligence

## What changed

- Expanded OpenAPI/Swagger baseline comparison to include effective operation security requirements, authentication scheme configuration, nested/inline request and response schemas, enum changes, selected schema constraints, and `readOnly` / `writeOnly` / sensitivity classification annotations.
- Added a distinct `security-regression` compatibility impact. Explicitly weakening a declared operation security requirement or overriding inherited protection with an empty security array is CI-gated with exit code `1`.
- Added `--authz-baseline` to compare validated role/action policy grants from saved authorization matrix documents.
- Added `--field-authz-baseline` to compare validated sensitive-field catalogs, read/update role grants, read-only settings, and shared principal role assignments.
- Policy comparisons exclude runtime observations and dynamic resource fixtures. Field values are not read or emitted by policy comparison.
- Ambiguous changes (including removed authentication scheme definitions and removed field catalog entries) remain review items instead of automatic security-regression claims.
- All comparisons are offline and do not contact an API.

## Verification

See the release test summary generated with this package. Static contract and policy drift does not prove runtime enforcement; validate material changes against an authorized test environment with controlled identities and authoritative observations.
