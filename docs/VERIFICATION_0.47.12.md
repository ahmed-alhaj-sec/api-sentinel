# API Sentinel 0.47.12 verification

## Change under test

Central Intelligence now binds every unified finding's report-local `source_finding_index` to a deterministic SHA-256 fingerprint of the exact analyzer report snapshot:

- Each engine appears in top-level `source_reports` with `sha256` and `finding_count`.
- Each unified finding includes `source_report_sha256` matching its engine's `source_reports` entry.
- `finding_count` counts every raw source row, including malformed rows skipped during normalization, preserving the validity of zero-based source indices.
- Fingerprints use compact, key-sorted JSON encoding; they are stable across object key insertion order and change when report content changes.
- The digest is a content-identity aid only, not a signature or proof of authorship. It exposes no raw source text.

## Test results

- Focused central + authentication + authorization + field authorization + workflow group: **127 passed**.
- The complete 43-file `tests/test_*.py` set was executed by file in bounded groups, with slow files (`test_demo.py` and `test_matrix.py`) rerun independently after group timeouts.
- Aggregated per-file result: **619 passed, 2 skipped, 0 failed** (**621 tests accounted for**).
- `python -m pytest --collect-only -q`: **621 tests collected**.
- Group invocations that exceeded the outer shell timeout were not counted as passed as a whole; every test file's own pytest process emitted its completion summary. The two skips are the optional plugin tests.
- `python -m compileall -q .`: passed.

## Build and installed-package checks

- Built `api_sentinel-0.47.12-py3-none-any.whl` with `python -m pip wheel . --no-deps --no-build-isolation`; size **193,576 bytes**, SHA-256 `613c958e11ad8797c5458460fa320e5411ae72538c81828ecebb4537824541e9`.
- Installed the wheel into a fresh Python 3.13.5 virtual environment with system-site packages enabled for offline dependency resolution. `api-sentinel --version` returned `api-sentinel 0.47.12`.
- Ran the installed CLI against four local example engines. It emitted six findings and four `source_reports` entries. Assertions verified each finding's `source_report_sha256` matches the corresponding engine entry, every source index is a valid integer within the raw source row count, and every digest is 64 lowercase hexadecimal characters.
- The CLI returned exit code `6` (`EXIT_UNDETERMINED`) because the fixture intentionally produced findings; the report was written and all source-trace assertions passed.
- `pip check` reported an unrelated preinstalled host package issue (`supervisor` requires `setuptools`, which is absent in the host system-site environment). It did not report a dependency issue for API Sentinel; its declared `packaging>=23` dependency resolved to version 25.0.

## Environment limits

- Validated on Linux with Python 3.13.5 in the available environment.
- Termux device acceptance and independent Windows/macOS runtime validation were not run here.
