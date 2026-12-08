# API Sentinel 0.47.9 verification

Date: 2026-12-04

## Change

- Central Intelligence previously accepted only `critical`, `error`, `warning`, and `info`. Workflow findings use `high`, `warning`, or `info`; `high` findings were therefore silently downgraded to `info`.
- Added an explicit central severity mapping: `critical` → `critical`, `error` → `error`, `high` → `error`, `warning` → `warning`, `medium` → `warning`, `low` → `info`, and `info` → `info`.
- When the source engine level is normalized, the original value is retained as the additive `engine_severity` field. Unknown or malformed severity labels still fall back to `info`.
- Severity summaries count normalized central values. Existing central finding fields and engine input formats remain supported.

## Test results

- `python -m pytest --collect-only -q`: **616 tests collected across 43 test modules**.
- All test modules executed in four bounded groups: **614 passed, 2 skipped, 0 failed**.
  - First 11 modules: 186 passed.
  - Next 11 modules: 135 passed.
  - Next 11 modules: 112 passed, 2 skipped.
  - Final 10 modules: 181 passed.
- Focused central-intelligence and engine-integration tests after the change: **44 passed**.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.9`.
- Installed-package CLI smoke test in a fresh Python 3.13.5 virtual environment: passed.
- Central CLI smoke test with a synthetic workflow role violation emitted central severity `error`, retained `engine_severity: high`, and counted the finding under `by_severity.error`.

## Packaging

- Built `api_sentinel-0.47.9-py3-none-any.whl` using `pip wheel --no-deps --no-build-isolation`.
- Wheel size: 191,917 bytes; 20 entries; no `__pycache__` or `.pyc` files.
- Installed the wheel into a fresh virtual environment; `api-sentinel --version` returned `0.47.9`.
- Final source ZIP archive integrity was checked after creation.

## Scope and limitations

- Tests used local/synthetic fixtures; no live API target was contacted.
- Two existing optional plugin tests were skipped by their environment-dependent conditions.
- Validation was performed in the available Python 3.13.5 Linux environment. Termux device acceptance and independent Windows/macOS verification remain outstanding.
