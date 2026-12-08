# API Sentinel 0.46.3 — Conservative Observation Coverage Status

## Change

Central Intelligence previously used `consistent_observations` when at least one exact-context comparison succeeded, even if additional explicit observations lacked sufficient semantic context and therefore were not compared. The report already exposed partial coverage and the un-compared finding IDs, but the headline status could overstate the result.

The central engine now uses `consistent_observations` only when all explicit allow/deny observations in that correlation were compared and no engine-local inconsistency exists. If coverage is partial or absent, the status remains `insufficient_comparable_evidence`. Exact-context cross-engine conflicts still use `conflicting_observations`, including when other observations are un-compared.

## Compatibility

The existing three status values are unchanged. Existing JSON fields, finding IDs, conflict records, correlation identity, and evidence structures are preserved. The change is conservative: some reports previously labeled consistent will now be labeled insufficient when the existing coverage metadata shows un-compared observations.

## Validation

See `VERIFICATION_0.46.3.md` for exact commands and results. Full-suite and Termux acceptance are separate gates and must not be inferred from targeted tests.
