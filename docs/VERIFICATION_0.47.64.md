# Verification — API Sentinel 0.47.64

## Changes validated

- Central Intelligence reports include `central_report_sha256`, which covers the report payload except the checksum field and the derived `provenance_integrity` summary.
- The provenance validator detects report checksum mismatch, malformed checksum, and missing checksums on version-3 reports.
- HTML and SARIF recalculate the current audit instead of trusting a stored PASS summary.
- The CLI recomputes provenance before selecting its process exit code and returns `EXIT_UNDETERMINED` for an integrity issue even when the finding array is empty.
- Legacy reports without the new checksum remain readable and show `not_available` for report checksum status.

## Runtime and verification

- Build/test runtime: Python 3.13.5 on Linux.
- `python -m compileall -q .`: passed.
- Focused regression suite after final hardening: 155 passed.
- Isolated Central test group after final hardening: 117 passed.
- All 49 `tests/test_*.py` files were run individually or through isolated test groups: 889 passed, 2 skipped, 0 test failures (891 collected). `tests/test_matrix.py` is run separately from `tests/run_all.py` by design.
- Synthetic authorization matrix: 28 scenarios, 69 cases, 198 accesses, 842 local fixture requests; PASS=180, FAIL=0, NOT_DECIDED=18, residue=0.
- Built `api_sentinel-0.47.64-py3-none-any.whl` using `pip wheel --no-deps --no-build-isolation`, installed it into an isolated target, and verified imports and version `0.47.64`.
- Installed-wheel smoke test: generated a central report, verified report checksum PASS, checked HTML and SARIF status, changed a summary field, and confirmed report checksum mismatch detection.

## Execution limitation

A single-process `python -m pytest -q tests` run exceeded the execution time limit at approximately 48%. The full test inventory was therefore run in isolated per-file groups; all individual files completed without failures. The synthetic authorization matrix also completed separately.

## Not yet verified

- No execution on the user's physical Android/Termux device has been performed in this environment.
- Python 3.14.10 on Termux remains an explicit acceptance step. No Windows or macOS validation is claimed.

## Assurance boundary

`central_report_sha256` covers findings, correlations, summaries, source-report metadata, optional resource-graph metadata, evidence summaries, engine summaries, and limitations. It intentionally excludes its own field and `provenance_integrity`, which is derived from the same report payload and recalculated by supported renderers. Both normalized-finding and report checksums are unkeyed SHA-256 values; they can detect content changes while the original digest is retained but are not digital signatures, authorship authentication, or proof of evidence custody.
