# Verification — API Sentinel 0.47.21

Date: 2026-12-04

## Regression and integration tests

| Test group | Result |
|---|---:|
| Calibration, report integrity/semantics, outputs, CLI, CI/CD, central intelligence | 173 passed |
| Authorization, field authorization, workflow, state diff, authentication, Python compatibility | 127 passed |
| **Total across the listed non-overlapping groups** | **300 passed** |

The new regression cases cover invalid and non-string recheck metadata, a current-looking calibration marker paired with an invalid outcome, calibration idempotency, semantic inconsistency after report re-sealing, and mismatch between source recheck and calibration metadata.

## Build and runtime checks

- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: expected `api-sentinel 0.47.21`.
- A wheel was built with `python -m pip wheel . --no-deps --no-build-isolation`.
- The wheel was installed into a new virtual environment and its installed `api-sentinel --version` command was checked.
- The source ZIP was rebuilt and checked with `zipfile.testzip()`.

## Scope and limitations

- The 300 passing tests listed above are the completed targeted groups, not a claim that the entire repository test suite passed.
- Tests ran in the available Linux container, not on a physical Termux device.
- Windows and macOS were not independently verified.
- No external API was contacted. The changes are local calibration and report-validation logic only.
