# API Sentinel 0.46.9 verification

## Scope

This release fixes order-dependent duplicate matching in offline historical report comparison. Findings sharing the same identity are grouped, identical canonical finding states are matched first, and only remaining states are paired deterministically as changes. Excess current/baseline findings remain new/resolved. Existing report schema, comparison output fields, identity dimensions, and CLI exit semantics are preserved.

## Checks run

- `python -m pytest -q tests/test_validation_integrity.py tests/test_cli.py tests/test_outputs.py tests/test_ci_cd_integration.py` — 73 passed.
- All 43 `tests/test_*.py` modules were executed in isolated file/group runs: **582 passed, 2 skipped**. The two skips are optional plugin tests. `pytest --collect-only` confirmed 584 collected tests.
- The all-in-one `python tests/run_all.py` invocation exceeded the execution window while running `test_identity_independence.py`; that file passed separately (8 passed). A later grouped run also exceeded the execution window while running `test_intelligence_integration.py`; that file passed separately (3 passed). No test failure was reported by these timed-out wrapper runs.
- `python tests/authz_matrix/run_matrix.py` — 27 scenarios, 67 cases, 186 accesses, 805 requests, zero residue, zero errors; 158 PASS, 28 NOT_DECIDED, zero FAIL.
- `python -m compileall -q .` — passed.
- `python api_sentinel.py --version` — `api-sentinel 0.46.9`.
- `pip wheel --no-deps --no-build-isolation` — package wheel built successfully.
- Local target install/import and ZIP integrity — see final artifact verification.

## Not yet verified

Termux device acceptance and independent Windows/macOS testing remain outstanding. Report SHA-256 digests remain unkeyed integrity checks, not digital signatures or proof of origin.
- The newly built wheel was installed into an isolated target directory and imported successfully; installed version reported `0.46.9`.
- The release ZIP was checked with `unzip -t` and contains the project source, tests, examples, and documentation without Python cache or build artifacts.
