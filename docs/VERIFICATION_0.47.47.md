# Verification — API Sentinel 0.47.47

## Focused test results

- `python -m pytest -q tests/test_central_intelligence.py tests/test_field_authorization_intelligence.py tests/test_cli.py tests/test_outputs.py tests/test_intelligence_integration.py tests/test_repository_hygiene.py tests/test_security_hardening.py tests/test_python_compatibility.py`: **167 passed**.
- `python tests/run_all.py --group workflow`: **95 passed** across field authorization, workflow transitions, state-diff validation, and intelligence integration.
- `python tests/run_all.py --group outputs`: **26 passed** across scope, output rendering, and local demos.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.47`.

Coverage includes the `field_authorization_baseline` configuration contract, rejection when its primary engine is missing, normalized grant-expansion and review findings, engine drift summary counts, and an end-to-end Central Intelligence CLI smoke test producing JSON, HTML, and SARIF reports from local synthetic policies.

## Packaging and runtime checks

- Built `api_sentinel-0.47.47-py3-none-any.whl` with `python -m pip wheel . --no-deps --no-build-isolation`.
- Installed the wheel into a new virtual environment and verified the installed `api-sentinel --version` command reports `0.47.47`.
- Ran the installed Central Intelligence CLI against local synthetic current/baseline field-policy files. JSON, HTML, and SARIF were written; the added field-role grant appeared with error severity and `protocol_scope: field-authorization-policy`.
- Verified the installed CLI returned its Central Intelligence findings status (`6`) for the synthetic review finding.
- Smoke tests used local synthetic documents only; no external network requests were sent.

## Not run

- Complete repository suite (`python tests/run_all.py` without a group).
- Termux runtime verification.
- Windows/macOS runtime verification or hosted GitHub Actions.

This release integrates the existing field-authorization drift comparator into Central Intelligence. It is not a claim that all 14 project specifications or the complete release gate are finished.
