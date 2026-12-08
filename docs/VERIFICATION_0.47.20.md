# Verification — API Sentinel 0.47.20

Date: 2026-12-04

## Feature-focused regression tests

Command:

```bash
python -m pytest -q tests/test_authorization_intelligence.py tests/test_field_authorization_intelligence.py tests/test_workflow_intelligence.py tests/test_central_intelligence.py
```

Result: **152 passed**.

This group covers the authorization and field-authorization run identifiers, per-run matrix coverage, explicit `default` versus unscoped behavior, workflow run isolation, field-policy JSON Pointer escaping, and Central Intelligence integration across real authorization, field-authorization, and workflow analyzers.

## Isolated suite results

The test runner collects **666 tests**. The complete runner was attempted, but its command timed out during the long-running stateful-recheck file. The remaining groups were then run separately to obtain bounded results. Across files that completed with pytest summaries, **619 tests passed and 2 platform-specific tests were skipped**.

Some long-running files did not complete within the available command window, including stateful recheck, intelligence integration, local demo, and WebSocket test execution. Therefore this release does **not** claim that the full suite passed. A timed-out test file without a final pytest summary is not counted as passed or failed.

## Build and runtime checks

- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.20`.
- `python -m pip wheel . --no-deps --no-build-isolation -w /mnt/data/build04720`: passed; produced `api_sentinel-0.47.20-py3-none-any.whl`.
- Installed the built Wheel into a new virtual environment with `pip install --no-deps`; the installed `api-sentinel --version` command returned `api-sentinel 0.47.20`.
- Ran the installed CLI against local authorization, field-authorization, and workflow fixtures with two run IDs. The generated central JSON contained exactly two run-scoped correlations (`run-one` and `run-two`), each with all three engines; six findings were retained. CLI exit code `6` represented the policy/undetermined findings in the generated report, not a report-writing failure.
- Rebuilt the source ZIP after removing Python and pytest caches. `zipfile.testzip()` returned `None`; it contains 167 files (12 directory entries).
- Wheel size: 197,569 bytes; SHA-256: `f19adbdee216974d872a6cd9257ea810a97c24521ab082ba77d1af3948d0dea8`.

## Environment limitations

- Tests were executed in the available Linux/Python environment.
- Termux was not available for a direct device-level run in this verification.
- Windows and macOS were not independently verified. Platform-specific sandbox tests were skipped where their required OS sandbox was unavailable.
- No external API was contacted; the new feature is offline-only.
