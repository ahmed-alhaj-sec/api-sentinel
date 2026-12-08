# Verification — API Sentinel 0.47.45

## Focused test results

- `pytest -q tests/test_authorization_intelligence.py tests/test_central_intelligence.py tests/test_cli.py tests/test_repository_hygiene.py tests/test_security_hardening.py tests/test_python_compatibility.py`: **164 passed**.
- `python tests/run_all.py --group auth-intelligence`: **53 passed** (15 authentication and 38 authorization deep-analysis tests).
- `python tests/run_all.py --group central`: **85 passed**.
- `python -m compileall -q authorization_intelligence.py central_intelligence.py api_sentinel.py`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.45`.

Coverage includes resource additions/removals, escaped resource IDs, owner transfers, private-to-public and public-to-private visibility, shared-principal additions/removals, organization-scope changes with and without a modeled destination administrator, direct CLI policy-gate behavior, central finding normalization, and rejection of an orphaned `authorization_baseline` input.

## Runtime and packaging checks

- Built `api_sentinel-0.47.45-py3-none-any.whl` using the locally installed build backend.
- Installed the wheel into a new virtual environment and verified the installed `api-sentinel --version` command.
- Ran the installed CLI against synthetic current/baseline authorization matrices. The direct authorization command reported one modeled sharing-grant expansion and exited with policy status `1`.
- Ran the installed Central Intelligence CLI against the same inputs using `authorization_baseline`. It emitted `authorization-policy-resource-shared-principal-added` with error severity and exited with policy status `6`.
- The smoke test used local synthetic files only; no network requests were sent.

## Not run

- Complete repository suite (`python tests/run_all.py` without a group).
- Termux runtime verification.
- Windows/macOS runtime verification or hosted GitHub Actions.

This release closes a resource-level authorization-policy comparison gap and exposes those deltas in Central Intelligence. It is not a claim that all 14 project specifications or the complete release gate are finished.
