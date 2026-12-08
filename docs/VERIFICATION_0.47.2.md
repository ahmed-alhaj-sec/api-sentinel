# Verification — API Sentinel 0.47.2

Date: 2026-12-04

## Changes covered

- Historical report comparisons require identical `target` values.
- Changed findings expose baseline/current severity and status.
- A finding becoming `confirmed`, or a confirmed finding moving to a higher severity, is emitted under `regressions` and makes `--compare-report` return `EXIT_POLICY`.
- Evidence-only changes remain visible under `changed` but do not alone trigger the regression gate.
- Existing report schema, `new`/`resolved`/`changed`/`unchanged` summary keys, and CLI validation flow are preserved.

## Verification results

- `python -m pytest -q tests/test_validation_integrity.py tests/test_cli.py tests/test_ci_cd_integration.py tests/test_outputs.py`: **81 passed**.
- `python -m pytest -q tests/test_identity_independence.py`: **8 passed**.
- `python -m pytest -q tests/test_demo.py`: **2 passed**.
- `python -m compileall -q .`: passed.
- Focused tests across comparison, CLI/CI/report outputs, identity verification, and the local demo: **91 passed** in separate runs.
- CLI version check: `api-sentinel 0.47.2`.
- Python wheel build: passed; isolated installation and import returned `0.47.2`.
- ZIP archive integrity: passed (`unzip -t` reported no errors).

## Incomplete verification

- Pytest collected 591 tests. The single-process full-suite run exceeded the execution time limit at 48%.
- `python tests/run_all.py` also exceeded the execution time limit during the authorization group, although `test_identity_independence.py` passed when run alone. Therefore, the full acceptance suite is **not claimed as complete**.
- Termux device acceptance and independent Windows/macOS validation have not been performed.
