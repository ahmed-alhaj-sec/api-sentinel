# API Sentinel 0.46.3 — Verification Record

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

Result: **169 passed in 12.51s**.

## Additional checks

- `python -m compileall -q .` — passed.
- `python api_sentinel.py --version` — printed `api-sentinel 0.46.3`.
- The new regression test fails against 0.46.2 and passes with 0.46.3. It proves that one comparable subset cannot cause a correlation with additional unmatched explicit observations to be labeled fully consistent.
- Existing exact-context conflict and full-coverage consistency tests remain passing.

## Not yet accepted

- The complete test suite was not run as part of this release check.
- Termux acceptance, cross-platform checks, and final acceptance remain pending.
