# API Sentinel 0.46.6 — Verification Record

Date: 2026-12-04
Environment: Linux container, Python 3.13.5

## Regression tests

Added direct-library regression tests proving that Central Intelligence redacts:

- Authorization bearer values.
- URL user-info.
- API-key and refresh-token assignments embedded in diagnostic text.
- Expected/observed credential-like values.
- Common unlabeled key formats and compact JWT strings embedded in diagnostic text.
- Invalid singular `role` or plural `roles` metadata cannot fall back to a clean companion value and trigger an unsupported comparison.

A separate test proves a credential-bearing resource label is omitted, blocks fallback to a simultaneously supplied `resource_id`, and is not correlated with a clean resource identifier. State-diff validation also rejects paths that contain credential syntax.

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
  tests/test_outputs.py \
  tests/test_security_hardening.py
```

Result: **188 passed**.

## Repository test coverage

`pytest --collect-only` collected **578 tests**. All test modules and groups were exercised in isolated invocations, including the 27-scenario authorization matrix harness (`tests/test_matrix.py`) and verification-runner regressions (`tests/test_run_all.py`). Aggregated results: **576 passed, 2 skipped**. The two skips are optional plugin-architecture tests.

A single uninterrupted `python tests/run_all.py` invocation exceeded the execution limit during the authorization group. The test file where it stopped passed when run independently (8 passed), and all remaining groups were subsequently completed separately. The matrix and runner-regression tests passed (14 passed). This is grouped coverage, not a claim that one uninterrupted full-suite command completed.

## Additional checks

- `python -m compileall -q .` — passed.
- `python api_sentinel.py --version` — printed `api-sentinel 0.46.6`.
- `python -m pip wheel --no-deps --no-build-isolation . -w /mnt/data/build0466` — built `api_sentinel-0.46.6-py3-none-any.whl` successfully (186,781 bytes).
- Release ZIP archive integrity — verified after packaging.
- Termux acceptance on the user's device — pending.
- Independent Windows/macOS compatibility checks — pending.
