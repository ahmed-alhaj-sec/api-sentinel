# API Sentinel 0.47.8 verification

Date: 2026-12-04

## Change

- `evaluate_ci_report()` now invokes the complete offline `validate_report_data()` validator after focused shape, category, summary, status, and coverage checks.
- Direct Python callers cannot bypass finding-level or report-level integrity verification by constructing or mutating an in-memory report after sealing.
- Existing focused error messages for malformed findings, inconsistent summaries, invalid coverage values, and invalid policy inputs remain available.
- Validation is read-only: the caller-owned report is not modified.
- Report schema, CI policy schema, and CLI options are unchanged.

## Test results

- `python -m pytest --collect-only -q`: **614 tests collected across 43 test modules**.
- All 43 test modules passed when executed in four bounded groups: **612 passed, 2 skipped, 0 failed**.
  - First 10 modules: 182 passed.
  - Next 10 modules: 122 passed.
  - Next 10 modules: 106 passed, 2 skipped.
  - Final 13 modules: 202 passed.
- Focused CI, state-diff, outputs, security-hardening, central-intelligence, and dashboard run: **119 passed**.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.8`.
- CLI help contains both `--ci-evaluate` and `--ci-baseline`.

## Packaging and installed smoke test

- Built `api_sentinel-0.47.8-py3-none-any.whl` with `pip wheel --no-deps --no-build-isolation` (191,739 bytes).
- Installed the wheel in a new virtual environment; `api-sentinel --version` and CLI help passed.
- Installed-package CI smoke test accepted a valid sealed synthetic report and rejected a finding whose evidence was modified after sealing.
- Final ZIP archive integrity check passed; package contains the source, documentation, examples, workflows, and test suite.

## Scope and limitations

- Tests used synthetic/local report fixtures; no live API target was contacted.
- Two optional plugin tests were skipped by their existing environment-dependent conditions.
- Termux device acceptance and independent Windows/macOS verification remain outstanding.
- SHA-256 report digests provide integrity consistency/tamper detection, not digital signatures or proof of report origin. Store report artifacts in protected CI storage.
