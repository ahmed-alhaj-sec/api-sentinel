# API Sentinel 0.47.3 verification

Date: 2026-12-04

## Focused test results

- `python -m pytest -q tests/test_ci_cd_integration.py tests/test_validation_integrity.py tests/test_cli.py tests/test_outputs.py` — **81 passed**.
- `python -m pytest -q tests/test_python_compatibility.py tests/test_cli_performance.py tests/test_performance_scalability.py` — **13 passed**.
- `python -m pytest -q tests/test_demo.py` — **2 passed**.
- Total across the above independent runs: **96 passed**.
- `pytest --collect-only -q` — **592 tests collected**.

## Authorization matrix

`python tests/authz_matrix/run_matrix.py` — 27 scenarios, 67 cases, 186 accesses, 805 requests, zero residue, zero errors; 158 PASS, 28 NOT_DECIDED, zero FAIL.

## Build and package checks

- `python -m compileall -q .` — passed.
- `python api_sentinel.py --version` — expected `api-sentinel 0.47.3`.
- `python -m pip wheel --no-deps --no-build-isolation --wheel-dir /mnt/data/build0473 .` — built `api_sentinel-0.47.3-py3-none-any.whl` (524,308 bytes).
- Installed the wheel with `pip install --no-deps --target /mnt/data/install0473 ...`; importing from outside the source tree reported `0.47.3`.
- `unzip -t API-Sentinel-0.47.3-history-ci-hardening.zip` — passed; the release archive contains 151 files.

## Full-suite limitation

- An earlier single-process `python -m pytest -q` attempt, before the final bounded-memory candidate-selection change, terminated with exit status 15 at approximately 48% progress in the available execution window. No test assertion failure was reported before termination. This is **not** claimed as a full-suite pass for the final source snapshot.
- After the final candidate-selection change, the affected CI/comparison/output modules, compatibility/performance modules, and demo module listed above completed successfully in separate runs.
- Termux device acceptance and independent Windows/macOS validation remain outstanding.
