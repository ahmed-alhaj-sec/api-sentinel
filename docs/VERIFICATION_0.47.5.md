# API Sentinel 0.47.5 verification

Date: 2026-12-04

## Changes covered

- Direct `evaluate_ci_report()` calls now validate in-memory policy mappings against the same defaults and constraints used by `load_ci_policy()`.
- Direct CI evaluation rejects malformed finding entries, unsupported categories or severities, category-summary mismatches, invalid report status, and non-finite or out-of-range access-pair coverage.
- Added regression coverage for malformed findings, forged/mismatched summary counts, invalid policy thresholds, boolean minimum-coverage values, and non-finite report coverage.
- CLI behavior remains unchanged: the CLI validates the report schema and integrity before invoking the CI evaluator.

## Focused test results

The following independent runs completed successfully:

- `python -m pytest -q tests/test_ci_cd_integration.py tests/test_validation_integrity.py tests/test_cli.py tests/test_outputs.py` — **91 passed**.
- `python -m pytest -q tests/test_python_compatibility.py tests/test_cli_performance.py tests/test_performance_scalability.py tests/test_demo.py` — **15 passed**.
- `python -m pytest -q tests/test_identity_independence.py tests/test_authorization_intelligence.py tests/test_field_authorization_intelligence.py` — **37 passed**.
- Total across these independent runs: **143 passed**.
- `pytest --collect-only -q` — **602 tests collected**.

## Authorization matrix

`python tests/authz_matrix/run_matrix.py` — 27 scenarios, 67 cases, 186 accesses, 805 requests; **158 PASS**, **28 NOT_DECIDED**, **0 FAIL**, **0 errors**, and **0 cleanup residue**. The 28 undecided cases remain explicitly undecided and are not counted as passes.

## Build and package checks

- `python -m compileall -q .` — passed.
- `python api_sentinel.py --version` — `api-sentinel 0.47.5`.
- `python -m pip wheel --no-deps --no-build-isolation --wheel-dir /mnt/data/build0475 .` — built `api_sentinel-0.47.5-py3-none-any.whl` (527,414 bytes).
- Installed the wheel with `pip install --no-deps --target /mnt/data/install0475 ...`; import from `/tmp` returned version `0.47.5`.
- Release ZIP integrity verified with `unzip -t`.

## Verification limits

- The full 602-test suite was not run to completion in one process for this release. The results above are the named test groups only; collection count is not a pass count.
- Termux device acceptance and independent Windows/macOS validation remain outstanding.
- The synthetic authorization matrix is a regression harness, not a test against a real API or a proof of security.
