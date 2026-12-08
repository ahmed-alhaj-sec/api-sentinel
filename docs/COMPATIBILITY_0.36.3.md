# API Sentinel 0.36.3 — Compatibility Review

Review date: 2026-12-03

## Scope

This review checks the shipped 0.36.3 source and wheel for packaging consistency, upgrade behavior from 0.36.2, preservation of the public CLI and top-level Python symbols, and regression coverage across the existing test suite. No runtime code or public interfaces were changed during this review, so the project version remains 0.36.3.

## Verified results

- A clean virtual environment installed the 0.36.3 wheel successfully.
- The installed `api-sentinel --version` command and installed package metadata both report `0.36.3`.
- The principal modules imported successfully from the installed wheel, including the core CLI, workflow, state-diff, field-authorization, WebSocket, authorization, schema, CI/CD, and plugin modules.
- An environment containing 0.36.2 upgraded to 0.36.3 successfully. The CLI and package metadata both reported 0.36.3 afterward.
- Compared with 0.36.2, all 79 advertised CLI flags remain present; no prior flag was removed.
- An AST comparison of public top-level functions and classes found no removed symbols in the shipped Python modules.
- The source-rebuilt wheel contains Python modules byte-for-byte identical to the source tree. Its metadata reports version `0.36.3` and `Requires-Python: >=3.9`.
- The Python compatibility test parsed project Python files using the Python 3.9 grammar. The runtime used for this review was Python 3.13.5; a native Python 3.9 runtime was not available.

## Regression test results

The suite collected 510 tests. The non-matrix test files were executed in three targeted batches:

- 140 passed, 2 skipped.
- 310 passed.
- 46 passed.

Total: **496 passed, 2 skipped** across 498 executed tests.

The two skips are the live plugin-sandbox integrations: Bubblewrap requires a Linux host with Bubblewrap installed, and Seatbelt requires macOS `sandbox-exec`. Those platform-specific isolation paths were therefore not live-tested in this environment.

The remaining **12 tests** are `tests/test_matrix.py`. The full `pytest -q` run exceeded the 300-second execution limit while entering the matrix harness, so these 12 tests are recorded as **not completed**, not as passed or failed. The matrix harness must still be run in an environment/time budget that supports its full fixture workload.

## Compatibility conclusion

The packaged 0.36.3 build installs cleanly, upgrades from 0.36.2, preserves the prior advertised CLI flags and checked public top-level symbols, and passed the targeted non-matrix regression tests. This is not a claim of full-suite completion or live verification of Bubblewrap/macOS Seatbelt isolation. Before treating the release as fully validated across platforms, run the 12 matrix tests and the two platform-specific sandbox integration tests on their supported hosts. A native Python 3.9 job is also recommended to complement the grammar check.

## Follow-up authorization matrix run

The authorization matrix harness was completed after the initial review using local fixtures only. It produced 66 true positives, 92 true negatives, zero false positives, zero false negatives, and zero harness errors. The 28 NOT DECIDED outcomes remain explicit limitations: 10 undetermined, 12 policy-dependent/indeterminate flagged, and 6 needing input. All 805 requests were directed at the local test fixtures, and residue left on targets was zero. The corpus is deliberately small and hand-built; these results are not a general-world detection-rate claim.
