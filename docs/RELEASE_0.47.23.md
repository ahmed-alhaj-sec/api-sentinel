# API Sentinel 0.47.23 — Streaming Matrix Work Estimation

## What changed

- `estimate_matrix_work()` now processes its identity iterable incrementally and no longer materializes a second list containing every identity row.
- Additional estimator memory is limited to the current identity's deduplicated resource set; the returned counts and the authorization matrix's request behavior are unchanged.
- The implementation remains compatible with ordinary lists while now safely supporting one-shot generators without retaining all rows.

## Compatibility and safety

- No CLI arguments, report schemas, authorization decisions, target request behavior, or request-budget semantics changed.
- Existing bounded identities-file loading remains in place. The change removes avoidable duplicate in-memory retention during the preflight estimate.

## Verification

See [VERIFICATION_0.47.23.md](VERIFICATION_0.47.23.md) for exact test and packaging results.
