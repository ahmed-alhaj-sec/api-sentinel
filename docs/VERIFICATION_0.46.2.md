# API Sentinel 0.46.2 — Verification Record

Date: 2026-12-04
Environment: Python 3.13.5, Linux

## Targeted tests

Command:

```bash
python -m pytest -q \
  tests/test_central_intelligence.py \
  tests/test_workflow_intelligence.py \
  tests/test_state_diff_engine.py \
  tests/test_authorization_intelligence.py \
  tests/test_field_authorization_intelligence.py \
  tests/test_intelligence_integration.py \
  tests/test_recheck.py \
  tests/test_validation_integrity.py \
  tests/test_cli.py \
  tests/test_outputs.py
```

Result: **168 passed in 12.30s**.

## Additional checks

- `python -m compileall -q .` — passed.
- `python api_sentinel.py --version` — printed `api-sentinel 0.46.2`.
- Regression coverage confirms that a single role in `roles` appears in the evidence context when `role` is absent, while multiple roles remain unassigned.

## Not yet accepted

- The complete test suite was not run as part of this release check.
- Termux acceptance, cross-platform checks, and final acceptance remain pending.
