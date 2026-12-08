# API Sentinel 0.46.4 — Central Context Integrity and Bounded Configuration Loading

## Change

Central Intelligence now treats contradictory context aliases as ambiguous rather than choosing whichever field happens to be read first. Conflicting `resource`/`resource_id` values prevent correlation for that finding; conflicting `operation`/`action` values are excluded from operation-level comparison; and a singular `role` that is not present in the supplied `roles` list is excluded from role comparison and evidence attribution. The finding remains in the unified output and receives a bounded `context_warnings` label identifying the ambiguity.

A supplied malformed `test_run_id` is also treated as an ambiguous scope marker: the finding remains visible with `test_run_id_invalid` but is excluded from correlation. A missing run ID remains valid for backward compatibility. This prevents a malformed run label from being silently merged with unscoped findings.

Central configuration parsing also now requires an actual JSON integer `version: 1` and reads no more than 64 KiB plus one byte before rejecting an oversized configuration. This avoids accepting a floating-point version such as `1.0` and avoids reading an unbounded config file into memory before enforcing the existing size cap.

## Compatibility

The existing finding IDs, correlation layout, and status vocabulary remain unchanged. `context_warnings` is additive and appears only when a conflict or malformed run identifier is detected. For malformed conflicting resource aliases, or supplied invalid run IDs, correlation is intentionally omitted rather than risking cross-resource or cross-run attribution. Configurations using `version: 1` remain valid; `version: 1.0` is now correctly rejected by the documented integer-version contract.

## Validation

See `VERIFICATION_0.46.4.md` for exact commands and results. The full-suite, cross-platform, and Termux acceptance gates remain pending.
