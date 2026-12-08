# API Sentinel 0.47.10 verification

## Change under test

Central Intelligence now retains safe source-engine context that was previously discarded:

- Authentication/schema `location` and engine `recommendation` text, bounded and passed through the credential redactor.
- Workflow transition endpoints as `from_state` and `to_state`, plus a non-negative integer `observation_index`.
- Field-authorisation `sensitivity`, restricted to `public`, `internal`, `personal`, `sensitive`, or `secret`.
- Invalid optional sensitivity labels are omitted and surfaced through `context_warnings: ["sensitivity_invalid"]`.

All additions are optional. Existing report keys, IDs, correlation behavior, and engine inputs remain unchanged. Missing values are not inferred.

## Test results

- Focused group (`test_central_intelligence.py`, authentication, authorization, field authorization, and workflow): **124 passed**.
- All 43 test files were subsequently executed in bounded groups. Aggregated result: **616 passed, 2 skipped, 0 failed** (618 tests accounted for).
- A single uninterrupted whole-suite run was not used as the acceptance result; the final count comes from the completed per-file/group runs.
- `python -m compileall -q .`: passed.

## Build and installed-package checks

- `python -m pip wheel . --no-deps --no-build-isolation -w /mnt/data/build04710`: built `api_sentinel-0.47.10-py3-none-any.whl` successfully.
- Installed the wheel in a fresh virtual environment with system site packages enabled so the already-installed `packaging>=23` dependency was available offline.
- Installed CLI reported `api-sentinel 0.47.10`; imports of `api_sentinel`, `central_intelligence`, `plugin_architecture`, and `packaging` passed.
- Installed CLI central-report smoke test emitted a report preserving `/components/securitySchemes` and its source recommendation. The synthetic input intentionally contained an invalid security-schemes value, so CLI returned its expected non-zero finding code (6); report assertions passed.
- `pip check` in that environment also reported an unrelated preinstalled system package issue: `supervisor 4.2.5 requires setuptools`, which is absent from the host system-site environment. It did not report an API Sentinel dependency issue; API Sentinel's declared `packaging>=23` dependency resolved to version 25.0.

## Environment limits

- The available environment was Linux with Python 3.13.5.
- Termux device acceptance and independent Windows/macOS validation were not run here.
