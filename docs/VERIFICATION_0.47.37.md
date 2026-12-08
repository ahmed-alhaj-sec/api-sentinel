# Verification — API Sentinel 0.47.37

- `PYTHONPATH=. pytest -q tests/test_authorization_intelligence.py tests/test_authorization_policy.py tests/test_field_authorization_intelligence.py tests/test_central_intelligence.py`: 144 passed.
- The run covers authorization matrix and policy drift, runtime authorization policy, field-level authorization, and central evidence correlation.
- Regression coverage includes organization-admin matching scope, non-matching membership as review-only, empty `organization_admin_roles` default, and policy drift behavior.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.37`.
- Wheel build with `python -m pip wheel . --no-deps --no-build-isolation`: passed.
- Fresh virtual-environment installation of the wheel: passed; installed CLI reported `api-sentinel 0.47.37`; core authorization/central/field modules imported successfully.
- Source ZIP archive integrity: verified (`testzip()` returned `None`; 207 files).
- The full repository suite and Termux/Windows/macOS execution were not performed.
