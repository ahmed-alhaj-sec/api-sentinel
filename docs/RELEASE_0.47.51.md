# API Sentinel 0.47.51 — Expanded Sensitive Evidence Path Redaction

## Summary

State-diff evidence now excludes additional common sensitive field-name patterns, including government identity, passport, tax, date-of-birth, banking/routing, biometric, signature, health-record, patient, and driver-license names.

The same expanded denylist is enforced by the Central Intelligence normalization boundary for state-diff paths and heuristic resource-graph metadata. This prevents untrusted imported metadata from reintroducing names that the state-diff generator now suppresses.

## Behavior

- A changed excluded field is not emitted as a path or value.
- The comparison is marked incomplete and receives a generic truncation marker, so a hidden change is not silently treated as a complete, unchanged comparison.
- Non-sensitive paths remain available when the only hidden paths are unchanged.
- Existing credential/contact/financial patterns and legacy state-diff behavior remain compatible.
- The denylist is defense in depth. It cannot identify every application-specific field name; users should classify sensitive properties in their own schemas and policies.

## Verification

See [VERIFICATION_0.47.51.md](VERIFICATION_0.47.51.md) for grouped test results, matrix checks, package build/install validation, and environment limitations.
