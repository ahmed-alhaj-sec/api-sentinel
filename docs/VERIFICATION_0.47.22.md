# Verification — API Sentinel 0.47.22

Date: 2026-12-04

## Implemented change

- Historical report comparison output is version 2 and includes baseline/current access-pair coverage plus the observed downward change in percentage points.
- Optional CI policy key `maximum_historical_coverage_drop_percentage_points` rejects a decline above the configured threshold. It is disabled by default. When enabled, a missing baseline or missing comparable coverage fails closed with the incomplete/coverage exit code.
- The CI evaluator checks the coverage-delta structure and recomputes comparisons from the validated baseline report before using the result.
- JSON report schema and CI policy version remain unchanged.

## Regression and integration tests

- `tests/test_validation_integrity.py` and `tests/test_ci_cd_integration.py`: **78 passed** in the final focused run.
- Report/output, calibration, CLI and central-intelligence regression group: **181 passed**.
- Authentication, authorization, identity, field authorization, workflow, state-diff and central-intelligence group: **212 passed**.
- Security hardening, plugin architecture, dashboard, GraphQL, schema, WebSocket, performance and compatibility group: **114 passed, 2 skipped**.
- Engine, recheck, stateful recheck, false-positive, text, ID, OpenAPI, request-safety, post-action and cleanup group: **131 passed**.
- Scope, outputs and test-runner group: **27 passed**.
- Response, limits, discovery and resource-graph group: **59 passed**.
- Demo group: **2 passed**.
- Synthetic matrix tests: **12 passed**.
- All 43 top-level `tests/test_*.py` modules were covered by successful grouped invocations. Counts above overlap because some central and CI modules were intentionally re-run after the last edits; do not add these rows as a unique-test total.
- `pytest --collect-only -q`: **679 tests collected**.
- A single-process `python -m pytest -q` run exceeded the available command time limit before completion. No single-process full-suite pass is claimed.

## Build and runtime checks

- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.22`.
- Wheel built with `python -m pip wheel . --no-deps --no-build-isolation`.
- Wheel installed into a new virtual environment and the installed `api-sentinel --version` command returned `0.47.22`.
- The `--no-deps` install intentionally omitted the declared `packaging` dependency, so `pip check` in that isolated environment reports it missing. A second system-site-packages environment also exposed a pre-existing environment issue (`supervisor` requires `setuptools`). These are environment/dependency-check limitations, not claimed as clean dependency checks.
- Source ZIP integrity is checked with `zipfile.testzip()`.

## Scope and limitations

- Tests ran in the available Linux container, not on a physical Termux device.
- Windows and macOS were not independently verified.
- No external API was contacted; changes are offline historical-report and CI policy logic only.
