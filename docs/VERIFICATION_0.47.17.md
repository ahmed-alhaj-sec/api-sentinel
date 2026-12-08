# Verification — API Sentinel 0.47.17

## Change

State-diff evidence now has a shared semantic validator. Change labels must agree with before/after value types, and whole-resource add/remove markers must use the root JSON Pointer. Workflow input validation and Central Intelligence evidence normalization use the same check.

## Executed checks

- `python -m pytest -q tests/test_state_diff_engine.py tests/test_workflow_intelligence.py tests/test_central_intelligence.py`: 103 passed.
- `python tests/run_all.py --group workflow`: all 4 workflow-group modules passed (70 tests).
- `python tests/run_all.py --group central`: 52 passed.
- `python -m pytest -q tests/test_python_compatibility.py tests/test_outputs.py tests/test_ci_cd_integration.py`: 45 passed.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.17`.
- Wheel built with `python -m pip wheel . --no-deps --no-build-isolation` and installed into a fresh virtual environment; the declared `packaging>=23` dependency was supplied from the existing local Python installation because network access was unavailable. `pip check` reported no broken requirements, and the installed CLI returned `api-sentinel 0.47.17`.
- End-to-end Central Intelligence CLI check using the bundled authorization and workflow examples: output JSON was created, parsed successfully, and reported both engines; exit code `6` was the expected undetermined result because one finding was produced.
- ZIP archive integrity check: passed (`zipfile.testzip()` returned no corrupt entry).

## Scope and limitations

Checks are performed in the available Linux environment. Termux device execution remains pending; no Windows or macOS verification is claimed. The full test suite is not claimed as passing.
