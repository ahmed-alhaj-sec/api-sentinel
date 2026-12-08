# Verification — API Sentinel 0.47.36

- `PYTHONPATH=. pytest -q tests/test_authorization_intelligence.py tests/test_authorization_policy.py tests/test_central_intelligence.py`: 118 passed.
- This targeted run includes regression cases for owner, shared user, organization administrator, cross-organization administrator, unauthorized principal, and policy drift.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.36`.
- Wheel build: passed; fresh virtual-environment install, CLI version, and module imports: passed.
- ZIP integrity check: passed (`testzip()` returned `None`; 205 files).
- Full repository suite and Termux/Windows/macOS execution were not performed.
