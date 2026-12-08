# API Sentinel 0.37.0 — Central Report Boundary Hardening

This development release strengthens the boundary between individual offline analyzers and the unified Central Intelligence report.

## Changes

- Principal, resource, and test-run identifiers are validated and bounded before inclusion or correlation.
- Finding code, status, and message text are normalized and length-limited.
- Unknown severity values are conservatively reported as `info`.
- Non-finite numeric metadata is omitted.
- Regression tests cover malformed labels, oversized text, invalid severity, and non-finite numeric values.

## Validation

- Python 3.13 targeted regression set: 122 passed.
- Full pytest suite and authorization matrix: not run in this development pass.
- Native platform sandbox integrations: not validated here.
- Termux/Python 3.14 validation: pending final acceptance stage.

This release does not claim that Central Intelligence proves causation or confirms a vulnerability. Correlations remain evidence-review aids.
