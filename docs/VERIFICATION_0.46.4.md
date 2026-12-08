# API Sentinel 0.46.4 — Verification Record

Date: 2026-12-04
Environment: available Linux container, Python runtime reported by the interpreter

## Regression tests

Four regression checks were first run against the 0.46.3 source and failed:

- JSON floating-point `version: 1.0` was accepted as version 1.
- Contradictory `resource` and `resource_id` aliases were still correlated using only `resource`.
- Contradictory `operation` and `action` aliases were compared using only `operation`.
- A conflicting singular `role` and plural `roles` list could still produce a cross-engine conflict.

A fifth regression test then reproduced the malformed `test_run_id` issue on the intermediate 0.46.4 source: numeric run IDs were treated as absent and could be correlated with unscoped findings. All five regression tests passed after their respective fixes. A separate test verifies that configuration files over 64 KiB are rejected.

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

Result: **175 passed in 14.25s**.

## Pending checks

- A single uninterrupted `python -m pytest -q` invocation; all 43 test modules were instead completed in grouped runs as described below.
- Termux acceptance on the user's device.
- Independent Windows/macOS compatibility checks.

## Repository-wide grouped coverage

The complete set of **43 `tests/test_*.py` modules** was exercised across separate grouped invocations. Some overly large combined invocations exceeded the execution limit; their constituent modules were then rerun in smaller groups or individually. Across those completed runs, the collected outcomes total **571 passed, 2 skipped** (573 test cases). The two skips are in the plugin architecture suite.

This records coverage of all collected test modules, not a claim that one uninterrupted `pytest -q` invocation completed.

## Additional checks

- `python -m compileall -q .` — passed.
- `python api_sentinel.py --version` — printed `api-sentinel 0.46.4`.
- All four offline engines were run together against the bundled authorization, field-authorization, workflow, and HTTP-observation examples. The command completed with six findings and zero cross-engine correlations; the fixtures did not share the principal/resource pair required for correlation.
- Termux acceptance and independent Windows/macOS checks remain outstanding.
