# API Sentinel 0.47.4 verification

Date: 2026-12-04

## Changes covered

- Offline report validation now inspects the full JSON value tree before integrity hashing.
- Non-finite floating-point values (including exponent overflow such as JSON `1e999`), values that are not representable as JSON, nesting deeper than 64 levels, and trees larger than 1,000,000 values are rejected with validation errors.
- Integrity verification fails closed if canonical JSON serialization raises a type, numeric, overflow, or recursion error.
- Report schema versions, historical comparison result fields, and CLI options are unchanged.

## Verification results

- `python -m pytest -q tests/test_validation_integrity.py tests/test_cli.py tests/test_ci_cd_integration.py tests/test_outputs.py`: **86 passed**.
- `python -m pytest -q tests/test_python_compatibility.py tests/test_cli_performance.py tests/test_performance_scalability.py tests/test_demo.py`: **15 passed**.
- Focused total across these independent runs: **101 passed**.
- `python -m pytest --collect-only -q`: **602 tests collected**. This is a collection count, not a claim that all 602 tests passed.
- `python -m compileall -q .`: passed.
- CLI version check: `api-sentinel 0.47.4`.
- Python wheel built successfully: `api_sentinel-0.47.4-py3-none-any.whl`.
- Isolated wheel installation, import, and installed CLI version check: passed (`0.47.4`).
- Release ZIP integrity check: passed.

## Incomplete verification

- The complete 602-test suite was not executed to completion for this release; only the focused groups above are claimed as passed.
- Termux device acceptance and independent Windows/macOS validation have not been performed.
