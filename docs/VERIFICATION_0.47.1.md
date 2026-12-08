# API Sentinel 0.47.1 verification

## Focused checks

- `python -m pytest -q tests/test_ci_cd_integration.py tests/test_validation_integrity.py tests/test_cli.py tests/test_outputs.py` — 81 passed.
- `python -m pytest -q tests/test_python_compatibility.py tests/test_cli_performance.py tests/test_performance_scalability.py` — 13 passed.
- `python -m pytest -q tests/test_demo.py` — 2 passed.
- Focused/compatibility/demo total: 96 passed.
- `python tests/authz_matrix/run_matrix.py` — 27 scenarios, 67 cases, 186 accesses, 805 requests, 0 residue, 0 errors; 158 PASS, 28 NOT_DECIDED, 0 FAIL.

## Build and package checks

- `python -m compileall -q .` — passed.
- `python api_sentinel.py --version` — expected `api-sentinel 0.47.1`.
- Wheel build, isolated install, and installed import/version check — recorded after final build.
- Release ZIP integrity — recorded after final archive creation.

## Full-suite limitation

- `python -m pytest -q` was attempted, but the process terminated with exit status 15 at approximately 48% progress in the available execution window. No test failure was reported before termination. This is not recorded as a full-suite pass.
- `pytest --collect-only -q` count is recorded after the release test set is finalized.
- Termux device acceptance and independent Windows/macOS validation remain outstanding.
