# Verification — API Sentinel 0.47.34

## Scope

- Added path-local matching between a nested route parameter and top-level properties in successful response schemas.
- Kept path evidence isolated by route, including when multiple routes map to the same inferred resource type.
- Added explicit candidate/unverified ownership metadata.
- Extended Central Intelligence graph validation and JSON/HTML/SARIF display.

## Automated tests

- All test files enumerated in the 13 groups from `tests/run_all.py` were run in isolated processes. The workflow group hit the execution limit during its final portion; the remaining state-diff and intelligence-integration files were then run separately.
- Result across the complete set of listed test files: **695 passed, 2 skipped, 0 failed**.
- The 2 skips are the existing platform-specific plugin isolation checks for Bubblewrap and Seatbelt; their hosted Linux/macOS execution remains environment-dependent.
- Synthetic authorization matrix: **27 scenarios, 67 cases, 186 access checks; TP=66, TN=92, FP=0, FN=0, ERROR=0; residue=0**. Matrix results apply only to the bundled synthetic fixtures, not to arbitrary live APIs.
- Focused regression tests cover route-local evidence isolation, exact field-name matching, candidate-vs-verified semantics, central sanitization, and HTML/SARIF reporting.

## Build and package verification

- `python -m pip wheel . --no-deps --no-build-isolation -w /mnt/data/build04734`: passed; Wheel size 214,380 bytes.
- Wheel installed in a new Python 3.13.5 virtual environment with host site packages enabled so the already-installed `packaging 25.0` dependency could be used without network access.
- Imports of `api_sentinel`, `resource_graph`, `central_intelligence`, and `api_schema_intelligence`: passed.
- Installed CLI returned `api-sentinel 0.47.34`.
- `pip check` in the shared-site environment also reports an unrelated host-level `supervisor` dependency missing `setuptools`; API Sentinel's declared `packaging>=23` requirement is present and the package imports successfully.
- `python -m compileall -q .`: passed.
- Source ZIP integrity check: passed; **195 files** included, including the compatibility workflow, dedicated graph module, tests, and release/verification notes. SHA-256 values are recorded in `SHA256SUMS_0.47.34.txt`.

## Not claimed

- The test groups were run as separate processes; the single top-level `python tests/run_all.py` command was not completed in one uninterrupted run.
- No real Termux, Windows, macOS, or hosted GitHub Actions execution is claimed by this local verification.
- The inferred resource graph is metadata only. A matching response field is a candidate signal, not proof of ownership or authorization behavior.
