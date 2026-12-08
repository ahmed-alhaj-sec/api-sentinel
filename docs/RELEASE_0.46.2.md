# API Sentinel 0.46.2 — Evidence Role Context Normalization

## Change

Central evidence groups now include a role when the originating finding supplies exactly one validated value in `roles` and does not provide an explicit `role`. This matches the single-role normalization already used by central cross-engine observation comparison.

Findings with multiple roles remain ambiguous; the central engine does not split them into synthetic observations or attribute their evidence to one role. Source-engine names and report-local finding IDs remain attached to every evidence context.

## Compatibility

The JSON report change is additive: it fills the existing optional `role` dimension for unambiguous single-role evidence groups. Existing correlation identity, evidence counts, provenance fields, and multi-role behavior are preserved.

## Validation

See the accompanying release build summary for the exact targeted test results. Full-suite and Termux acceptance are separate gates and must not be inferred from targeted tests.
