# Verification — API Sentinel 0.47.31

## Change under test

Central Intelligence now links a field-authorization finding to a validated, value-free state-diff entry when the safe JSON Pointer matches exactly and both findings share the same validated principal, resource, and test run. The link preserves source finding IDs, action, sensitivity, severity, source engine, change type, and completeness. JSON summary counts and Central HTML display are included.

## Regression coverage

- Real field-authorization and workflow analyzers produce an exact `/role` field/state link.
- An incomplete state diff can expose a known visible path match, but the relationship keeps `state_diff_complete: false`; HTML labels it incomplete.
- Distinct `test_run_id` values do not correlate, even when principal/resource/path values match.
- Sensitive `/email` paths are rejected at the state-diff boundary and cannot create field/state links.
- HTML output does not reveal test email values.

## Local verification results

- Targeted cross-engine, field authorization, authorization, workflow, state-diff, validation-integrity, CLI, report-output, and compatibility test groups: **255 passed** (`11.24s`).
- `python -m compileall -q .`: passed.
- Source CLI: `python api_sentinel.py --version` returned `api-sentinel 0.47.31`.
- Wheel build with `python -m pip wheel . --no-deps --no-build-isolation`: passed.
- Fresh virtual-environment installation of the built wheel: passed.
- Installed command `api-sentinel --version`: returned `api-sentinel 0.47.31`.

## Incomplete / external verification

- A full `python -m pytest -q` run was attempted but exceeded the 120-second execution limit at approximately 51% progress. It did not produce a complete pass/fail result and is not claimed as passing.
- GitHub-hosted compatibility jobs, Termux, Windows, and macOS were not executed in this environment.
- This remains offline analysis; no target API was contacted and no target state was modified.
