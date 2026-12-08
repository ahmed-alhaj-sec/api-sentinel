# API Sentinel 0.47.22 — Historical Coverage Regression Gate

## What changed

- Historical report comparison now includes baseline and current access-pair coverage plus the downward change in percentage points.
- CI policy supports optional `maximum_historical_coverage_drop_percentage_points` (0–100). It is disabled by default for backward compatibility.
- When enabled, a drop above the threshold produces exit code 3. Missing a baseline or comparable coverage also produces exit code 3, so a configured historical-coverage gate cannot silently pass without data.
- Historical comparison output is version 2. The JSON report schema and CI policy version remain unchanged.

## Example policy

```json
{
  "version": 1,
  "fail_on": "high",
  "fail_on_undetermined": true,
  "fail_on_incomplete": true,
  "fail_on_residue": true,
  "minimum_access_pair_coverage": 90,
  "maximum_historical_coverage_drop_percentage_points": 5
}
```

Use `--ci-baseline PREVIOUS_REPORT` together with this policy setting. A threshold of `5` allows a decline of up to and including five percentage points. A larger decline fails the coverage gate.

## Safety and compatibility

- Comparison is offline and validates both sealed reports for the same exact target.
- The comparison digest binds coverage metadata to the complete current/baseline report content.
- Existing CI policies remain valid because the new policy key is optional and defaults to `null`.
- No target requests, active scan behavior, or credentials handling were changed.

## Verification

See [VERIFICATION_0.47.22.md](VERIFICATION_0.47.22.md) for the test groups and environment limitations. The single-process full-suite command exceeded its time limit; no such pass is claimed.
