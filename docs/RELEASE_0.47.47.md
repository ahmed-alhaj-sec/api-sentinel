# API Sentinel 0.47.47 — Central Field-Authorization Drift Integration

## Changes

Central Intelligence now accepts `field_authorization_baseline` alongside `field_authorization` in its version-1 local JSON configuration.

- Validates and compares the current field-authorization document with a baseline using the field engine's existing offline comparator.
- Normalizes potential field-access expansions (new read/update role grants, reduced sensitivity classification, removal of a read-only restriction, and newly added principals assigned an explicitly granted role) into the unified findings stream with `error` severity.
- Normalizes field-catalog, principal/resource inventory, role removals, and other review-only deltas with `warning` severity.
- Preserves field path/location, impact, recommendation, and `protocol_scope: field-authorization-policy` through JSON, HTML, and SARIF renderers.
- Exposes `policy_drift_changes`, `policy_drift_security_regressions`, and `policy_drift_review` in the field engine summary.

## Scope and limitations

The comparison consumes bounded local policy documents only. It does not contact an API, inspect field values, compare runtime observations, or prove that a deployed service exposes or modifies a field. Findings are review leads and still require authoritative validation in an authorized environment.

See `VERIFICATION_0.47.47.md` for test and packaging results. The full repository suite and Termux runtime verification remain outstanding.
