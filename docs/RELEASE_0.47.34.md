# API Sentinel 0.47.34 — Path-Local Resource Relationship Evidence

## Changes

- Resource graph edges now contain bounded path-local evidence indicating whether the corresponding child response schema exposes the exact path-parameter field used by the relationship.
- Evidence is collected per OpenAPI path. A field discovered on another route for the same resource type cannot corroborate a path that does not expose that field.
- Existing `owns` and `scoped_by` relation labels remain for compatibility. The nearest-parent `owns` label is legacy path context, not a verified ownership assertion. `ownership_candidate` is true only when an exact response field match exists on at least one recorded path; `ownership_verified` is always false.
- Central Intelligence JSON, HTML, and SARIF preserve bounded evidence counts and make the unverified status explicit.
- Central resource-graph validation rejects malformed/sensitive paths and mismatched field names, and never trusts caller-supplied `ownership_verified` flags.

## Safety and compatibility

This is offline schema metadata only. It does not send requests, grant permissions, change authorization decisions, or create vulnerability findings. Existing relationship identifiers and legacy relation labels are retained; new evidence fields are additive.
