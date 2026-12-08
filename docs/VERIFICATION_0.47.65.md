# API Sentinel 0.47.65 — Verification record

## Environment

- Build/test interpreter: Python 3.13.5
- Platform: isolated build container (not Android/Termux)
- Package build: `pip wheel . --no-deps --no-build-isolation`

## Test results

- Pytest collection: **899 tests collected**.
- Module-isolated executions across the 49 test modules: **897 passed, 2 skipped, 0 reported failures**. Resource-heavy or process-sensitive files were rerun independently when a combined multi-group invocation reached its execution limit.
- Focused Central/provenance/output/hygiene regression set after final test additions: **133 passed**.
- Synthetic authorization matrix: **28 scenarios, 69 cases, 198 authorization accesses, 842 fixture requests, 0 false positives, 0 false negatives, 0 execution errors, 0 target residue**. Verdict totals: 180 PASS, 0 FAIL, 18 NOT_DECIDED.
- `python -m compileall -q .`: passed.

A single-process `python -m pytest -q` invocation did not complete in the available execution window; it reached approximately 52% before timing out, without printing a test failure. Therefore this record does **not** claim a successful one-shot full-suite run. The test modules were instead run in isolated groups/files, and the independent matrix was run separately.

## Build and install checks

- Wheel built successfully: `api_sentinel-0.47.65-py3-none-any.whl`.
- Wheel installed successfully into a clean target directory.
- Import smoke test from the isolated installation confirmed version `0.47.65` and exposed provenance-chain functions.
- Central-report smoke test confirmed a newly generated report passes integrity validation and that modifying normalized finding content changes the audit status to `review_required`.

## Not yet verified

- Android/Termux execution and Python 3.14.10 compatibility on the user's device remain unverified. Follow `TERMUX_ACCEPTANCE_0.47.65.md` and report the actual output before claiming device acceptance.
- The hash chain and report checksum are unkeyed. They detect changes relative to retained original values but do not provide signatures, identity authentication, trusted timestamps, or evidence custody.
