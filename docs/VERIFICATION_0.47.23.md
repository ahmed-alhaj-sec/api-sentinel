# Verification — API Sentinel 0.47.23

Date: 2026-12-04

## Change under test

`performance_scalability.estimate_matrix_work()` now consumes its identity iterable one row at a time. It no longer creates a second list containing every identity. The per-owner resource deduplication and calculated estimate fields are unchanged.

A weak-reference regression test feeds the estimator a generator and verifies that prior identity rows are released as iteration advances. This test would fail if the implementation materialized the generator into a list.

## Automated tests

| Group | Result |
|---|---:|
| `python tests/run_all.py --group ci-performance` | 59 passed |
| `python tests/run_all.py --group authorization` | 75 passed |
| **Total across completed groups** | **134 passed** |

Both groups completed successfully. The full 13-group test runner and synthetic authorization matrix were not run for this release; no full-suite pass is claimed.

## Build and runtime checks

- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.23`.
- Wheel build with `python -m pip wheel . --no-deps --no-build-isolation`: passed.
- Installed the wheel into a new virtual environment: passed.
- Installed CLI reports `api-sentinel 0.47.23`.
- Imported the installed estimator and processed a one-shot generator: passed; expected workload counts returned.
- Project ZIP integrity check: passed (`ZipFile.testzip()` returned `None`).

## Environment limits

- Termux was not available for a direct device/runtime test in this verification.
- macOS and Windows were not tested in this session.
- The full test suite and synthetic authorization matrix remain to be run in final acceptance.

## Scope and compatibility

No CLI options, report schemas, authorization decisions, request behavior, request budgets, or network-safety controls changed. The change removes avoidable duplicate memory retention during workload preflight estimation.
