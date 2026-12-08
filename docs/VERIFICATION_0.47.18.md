# Verification — API Sentinel 0.47.18

## Change verified

State-diff evidence now uses one shared validator for JSON Pointer privacy and completeness semantics. Workflow input validation and Central Intelligence report normalization apply the same rules.

## Executed checks

- `python -m pytest -q tests/test_state_diff_engine.py tests/test_workflow_intelligence.py tests/test_central_intelligence.py`: **116 passed**.
- `python -m pytest -q tests/test_central_intelligence.py tests/test_workflow_intelligence.py tests/test_state_diff_engine.py tests/test_intelligence_integration.py tests/test_validation_integrity.py tests/test_recheck.py tests/test_ci_cd_integration.py tests/test_outputs.py tests/test_python_compatibility.py tests/test_request_safety.py`: **217 passed**.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.18`.
- Wheel built with `python -m pip wheel . --no-deps --no-build-isolation` and installed in `/mnt/data/venv04718`; installed CLI returned `api-sentinel 0.47.18`.
- Central Intelligence CLI processed bundled authorization/workflow examples, wrote a JSON report, and the report parsed successfully. CLI exit code `6` reflected a review finding, not a report-generation failure.
- `pip check` did not pass cleanly because the shared system environment reports an unrelated missing `setuptools` requirement for the preinstalled `supervisor` package. No claim of a clean dependency environment is made.
- Full `python -m pytest -q` execution exceeded the 120-second command limit after approximately 44% of collected tests had run. The full suite is **not** claimed as passing.

## Scope and limitations

Validation ran in the available Linux/Python 3.13 environment. Termux device execution remains pending; Windows and macOS are not independently verified.
