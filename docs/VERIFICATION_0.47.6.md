# API Sentinel 0.47.6 verification

Date: 2026-12-04

## Implemented changes

- Added optional `--ci-baseline REPORT` to offline `--ci-evaluate`.
- Both current and baseline JSON reports are validated before comparison and must use the same exact target value.
- Historical new findings and transitions to confirmed or higher confirmed severity now fail the same CI gate used for current-report policy checks.
- CI output includes privacy-safe historical counts and distinct reason codes for new findings and confirmed regressions.
- Comparison metadata includes a target fingerprint and content fingerprints for the current and baseline reports. The current fingerprint is checked by `evaluate_ci_report()` before accepting the comparison. Fingerprinting normalizes finding order and excludes only wall-clock `generated_at` and the report-level integrity block; each finding's own integrity metadata remains part of the fingerprint.
- Direct `compare_reports()` calls validate both report objects before comparison.

## Verification performed

- `python -m pytest --collect-only -q`: 608 tests collected across 43 test modules.
- All 43 test modules were executed in separate groups or individually: **606 passed, 2 skipped, 0 failed**.
- Focused CI, report-validation, renderer, security-hardening, performance, response, central-intelligence and workflow acceptance group: **182 passed**.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.6`.
- `python -m pip wheel --no-deps --no-build-isolation --wheel-dir /mnt/data/build0476 .`: built `api_sentinel-0.47.6-py3-none-any.whl` (191,186 bytes).
- Installed the wheel into an isolated virtual environment and verified both the `api-sentinel --version` entry point and imports of `api_sentinel` and `ci_cd_integration`.
- End-to-end CLI test verifies that `--ci-baseline` returns the policy exit code and writes historical regression metadata into JSON output.

## Limits

- The 2 skipped tests are optional plugin-related tests from the existing suite.
- Termux/device acceptance has not been run in this environment.
- Windows and macOS have not been independently verified.
- Report fingerprints are unkeyed SHA-256 content identifiers. They bind a comparison result to report content and detect stale/mismatched inputs, but are not digital signatures and do not prove report origin.
- Passing CI checks does not prove that an API is secure; findings still need human review and authorized verification.
