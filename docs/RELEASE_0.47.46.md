# API Sentinel 0.47.46 — Field Authorization Principal and Resource Lifecycle Drift

This release closes a gap in offline field-authorization policy comparison.

## Changes

- Detects principals newly added to or removed from a field-authorization policy snapshot.
- Marks a newly added principal as a potential security regression only when one of its roles intersects an explicit field read/update grant in the current catalog. A new principal with no granted role remains a review item.
- Reports principal removals as review items so identity lifecycle changes remain visible without misclassifying a tightening of access as an expansion.
- Detects resource inventory additions and removals using RFC 6901-escaped JSON Pointer paths. They remain review items because the current input format applies one field policy across all listed resources and does not express resource-specific field grants.
- Adds CLI regression coverage proving that a new principal with a granted role fails the policy gate.

## Scope and limitations

The comparison is offline. It validates the current and baseline documents, then compares their declared field policy and inventory. Runtime observations are not compared. Resource additions/removals do not automatically become security regressions because this policy format cannot establish that resource-specific access has expanded. A reported delta is a review lead, not proof that a deployed API permits the access.

See `VERIFICATION_0.47.46.md` for the exact tests and packaging checks run for this release.
