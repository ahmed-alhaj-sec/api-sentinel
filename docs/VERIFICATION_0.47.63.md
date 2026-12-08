# Verification — API Sentinel 0.47.63

## Build and import

- Runtime used for this validation: Python 3.13.5 on Linux.
- `python -m compileall -q .`: passed.
- Built the wheel with `python -m pip wheel . --no-deps --no-build-isolation`: passed.
- Installed the wheel into an isolated target directory and imported `api_sentinel` and `central_intelligence`: passed.
- Confirmed `api_sentinel.__version__ == "0.47.63"`, and both the normalized-finding checksum helper and provenance validator are callable.

## Automated tests

- Test collection across the 49 `tests/test_*.py` modules: 885 tests collected.
- All test modules were run in bounded batches after the single full `tests/run_all.py` invocation exceeded the execution limit during the engine/recheck group.
- Aggregated module results: 883 passed, 2 skipped, 0 failures.
- `python tests/run_all.py --group central`: passed all 111 tests across central intelligence, provenance audit, and provenance integration.
- Synthetic authorization matrix: 28 scenarios, 69 cases, 198 accesses, 842 local fixture requests; PASS=180, FAIL=0, NOT_DECIDED=18, residue=0.

## Not yet verified

- The release has not been installed or executed on the user's physical Android/Termux environment. Python 3.14.10 on that device remains an acceptance check.
- No Windows or macOS validation is claimed.

## Assurance note

The `central_finding_sha256` value is an unkeyed checksum over the normalized finding. It detects a changed normalized record when the original checksum is retained, but it is not a digital signature, source-row hash recomputation, authorship authentication, or evidence-custody proof.
