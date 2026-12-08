# Verification — API Sentinel 0.47.62

## Build and import

- `python -m compileall -q .`: passed.
- Wheel build using `python -m pip wheel . --no-deps --no-build-isolation`: passed.
- Installed the built wheel into an isolated target directory and imported both `api_sentinel` and `central_intelligence`: passed.
- Verified `api_sentinel.__version__ == "0.47.62"` and that `validate_provenance_integrity` is callable: passed.

## Automated tests

- Test collection: 881 tests across 49 test modules.
- All 49 modules were executed in smaller batches to avoid the environment's per-command execution timeout.
- Aggregated segmented results: 879 passed, 2 skipped, 0 failures.
- Focused central/provenance/export regression set after the final counter fix: 113 passed.
- A single monolithic `python -m pytest -q` invocation timed out at approximately 52% under the available execution limit. It did not finish, so it is not reported as a successful monolithic run. The module batches completed and collectively cover the collected test set.

## Not yet verified

- The release has not been installed or executed on the user's physical Android/Termux environment in this session. Python 3.14 compatibility on that device remains a required acceptance check.
- No Windows or macOS validation is claimed.
