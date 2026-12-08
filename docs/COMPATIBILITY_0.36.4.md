# API Sentinel 0.36.4 — Compatibility Review

Review date: 2026-12-03

## Scope

This review checks the 0.36.4 source and built wheel for package metadata consistency, clean installation, CLI version reporting, imports of principal public modules, and regression coverage. The release adds optional offline workflow idempotency analysis and does not add or remove command-line flags.

## Packaging and import results

- `pip wheel . --no-deps --no-build-isolation` built `api_sentinel-0.36.4-py3-none-any.whl` successfully.
- The wheel installed into a newly created virtual environment using `pip install --no-deps`.
- Installed `api-sentinel --version` reports `api-sentinel 0.36.4`.
- Installed package metadata reports `0.36.4`.
- The core CLI, workflow, state-diff, field-authorization, GraphQL, WebSocket, schema, authorization, authentication, CI/CD, and plugin modules imported successfully (11 modules).
- Runtime used for this review: Python 3.13.5. `Requires-Python` remains `>=3.9`; native Python 3.9 runtime validation remains a separate platform job.

## Regression tests

The test collection contains 523 tests in total. Excluding the 12 authorization-matrix cases, 511 tests were run in isolated files:

- **509 passed**.
- **2 skipped**: live Bubblewrap and macOS Seatbelt plugin-sandbox integration tests; the required native environments were not available.

The 12 tests in `tests/test_matrix.py` were not completed in this validation pass because the full matrix harness exceeded the available execution window. The 0.36.3 compatibility review documents an earlier completed matrix run (66 true positives, 92 true negatives, zero false positives, zero false negatives, zero harness errors, and 28 not-decided outcomes). That prior result is historical context, not a new 0.36.4 execution.

## Feature smoke test

The included offline idempotency observation example produced a valid JSON report. It recorded one replay with no observed state change, zero replay violations, no missing keys, and no operations without replay evidence. A serialized-report check confirmed that the raw example idempotency key was absent. The CLI returned exit code 0 for this clean, fully evidenced example.

## Compatibility conclusion

The 0.36.4 wheel builds, installs, reports its version consistently, and imports the principal analysis modules. All 511 non-matrix regression tests completed with 509 passes and 2 environment-dependent skips. This is not a full-suite or all-platform pass: the 12-case authorization matrix and native plugin-sandbox integrations remain to be completed in their suitable environments. The project’s 14-specification acceptance review is tracked separately in `docs/ACCEPTANCE_REVIEW_0.36.4.md` and explicitly retains open items.
