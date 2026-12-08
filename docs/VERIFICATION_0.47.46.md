# Verification — API Sentinel 0.47.46

## Focused test results

- `python -m pytest -q tests/test_field_authorization_intelligence.py tests/test_cli.py tests/test_central_intelligence.py tests/test_repository_hygiene.py tests/test_security_hardening.py tests/test_python_compatibility.py`: **155 passed**.
- `python tests/run_all.py --group workflow`: passed; 29 field-authorization tests, 48 workflow tests, 15 state-diff tests, and 3 intelligence-integration tests passed (**95 test executions**, including the field-authorization tests also present in the focused command).
- `python -m compileall -q api_sentinel.py field_authorization_intelligence.py central_intelligence.py`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.46`.

Coverage added in this release includes newly added principals with existing field grants, new principals without field grants, removed principals, resource inventory additions/removals, RFC 6901 escaping for inventory paths, and the direct CLI policy-gate exit code.

## Runtime and packaging checks

- Built `api_sentinel-0.47.46-py3-none-any.whl` with the locally installed build backend.
- Installed the wheel into a new virtual environment and verified `api-sentinel --version`.
- Ran the installed CLI against local synthetic baseline/current field-policy files. The added principal had a role explicitly granted access by the field catalog; the report contained one `principal-added` security regression and the CLI exited with policy status `1` as expected.
- The smoke test used local files only; no network requests were sent.

## Not run

- Complete repository suite (`python tests/run_all.py` without a group).
- Termux runtime verification.
- Windows/macOS runtime verification or hosted GitHub Actions.

This release improves field-authorization policy drift coverage. It is not a claim that all 14 project specifications or the complete release gate are finished.
