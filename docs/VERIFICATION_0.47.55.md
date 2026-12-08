# Verification — API Sentinel 0.47.55

Date: 2026-12-07

## Scope and safety

- Source baseline: API Sentinel 0.47.54.
- All HTTP integration tests use local synthetic loopback fixtures.
- No external API target was contacted.
- The feature remains conservative: a response that has neither a usable resource identifier nor ownership metadata cannot establish ownership. An exact same-path representation match remains an undetermined review candidate.

## Changes verified

- `--id-field` accepts a top-level name, dotted object path, or RFC 6901 JSON Pointer.
- The configured identifier path is applied consistently in direct authorization matching and collection discovery.
- JSON Pointer escaping for `~0` and `~1` is tested.
- Malformed pointer escapes, empty path segments, and over-deep paths are rejected before requests.
- Object-path traversal does not walk arrays or treat array positions as stable identifiers.
- A nested resource identifier plus explicit owner-field/owner-value corroboration can be attributed using the existing authorization rules.
- Findings with an exact representation match but no response identifier and no owner metadata are marked `path_bound_exact_candidate`, retain `authorization-undetermined`, and state `ownership_established: false`.
- Attribution metadata contains only fixed labels, booleans, and counts; response values and raw resource identifiers are not duplicated into that object.
- Existing no-ID false-positive controls remain undetermined rather than becoming confirmed findings.

## Tests executed

`pytest --collect-only` reported **830 tests** across 46 test modules.

All modules were run through the isolated test groups or separately where the group runner stalled:

- Isolated group files: **813 passed, 2 skipped**.
- `tests/test_matrix.py`: **15 passed**.
- Total observed: **828 passed, 2 skipped**.
- The 2 skips are plugin-isolation tests whose OS sandbox backends (Bubblewrap/Seatbelt) are not available in this environment.
- The test runner's combined invocation intermittently exceeded the execution window around the demo/matrix subprocesses. Those test files were rerun separately and passed. No one-shot `pytest -q` completion is claimed.

### Synthetic authorization matrix

`python tests/authz_matrix/run_matrix.py`:

- 28 scenarios, 69 fixtures/cases, 198 oracle accesses.
- 842 requests to local fixtures.
- TP 70, TN 110, FP 0, FN 0, ERROR 0.
- 10 undetermined and 8 needs-input outcomes; these are not counted as passes or as incorrect findings.
- No fixture residue.

These counts describe the hand-built test corpus, not detection rates or a guarantee about arbitrary APIs.

## Build and installed-wheel validation

- `py_compile` / `compileall`: passed.
- `api_sentinel.__version__` and `pyproject.toml` both report `0.47.55`.
- `python -m pip wheel --no-deps --no-build-isolation .`: passed; built `api_sentinel-0.47.55-py3-none-any.whl`.
- Installed the wheel into a new virtual environment with system-site-packages enabled for the declared `packaging` dependency; `api-sentinel --version` reported `0.47.55` and `--help` completed.
- Installed-wheel loopback smoke: nested JSON Pointer matching, discovery by explicit owner values, and no-ID/no-owner conservative candidate classification all passed.

## Platform acceptance

- Termux/Android installation and runtime testing have not yet been completed.
- Windows and macOS compatibility have not been independently verified. The two platform-specific plugin isolation tests were skipped as noted above.
