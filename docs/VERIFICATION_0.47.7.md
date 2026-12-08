# API Sentinel 0.47.7 verification

Date: 2026-12-04

## Security change

- Historical CI evaluation no longer trusts a caller-supplied comparison object merely because its current-report digest and summary counts are structurally plausible.
- A baseline report is now required whenever a comparison object is supplied. The evaluator recomputes the comparison through `api_sentinel.compare_reports()`, which validates the current and baseline reports and enforces exact target matching.
- If a caller supplies a precomputed comparison, it must exactly match the recomputed comparison. Forged zero-regression summaries, stale comparisons, invalid baselines, and comparisons supplied without their baseline are rejected.
- The CLI passes the baseline report to the same evaluator path; its command-line syntax is unchanged.

## Test results

- `python -m pytest --collect-only -q`: **611 tests collected across 43 test modules**.
- All 43 test modules were executed in bounded groups: **609 passed, 2 skipped, 0 failed**.
  - First 10 modules: 179 passed.
  - Next 10 modules: 122 passed.
  - Next 10 modules: 106 passed, 2 skipped.
  - Final 13 modules: 202 passed.
- Focused CI, validation-integrity, state-diff, response-limit, CLI, and intelligence-integration run: **114 passed**.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.7`.
- CLI help confirms `--ci-baseline` remains available.

## Scope and limitations

- All tests ran locally against synthetic or saved report fixtures; no live API target was contacted.
- Termux device acceptance and independent Windows/macOS verification remain outstanding.
- The report digest is a consistency check, not a signature or proof of report origin. Baseline and current reports should remain in protected CI storage.
- Built `api_sentinel-0.47.7-py3-none-any.whl` (191,530 bytes) with `pip wheel --no-deps --no-build-isolation`.
- Installed the wheel in a fresh virtual environment; `api-sentinel --version` and CLI help both passed.
- Installed-package CLI smoke test used synthetic low-severity baseline and high-severity current reports. The gate returned the expected policy exit code `1`, with `historical_security_regressions: 1`.
- Final ZIP archive integrity check passed.
