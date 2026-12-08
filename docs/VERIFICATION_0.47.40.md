# Verification — API Sentinel 0.47.40

## Focused tests

- `PYTHONPATH=. pytest -q tests/test_graphql_intelligence.py tests/test_central_intelligence.py`: 96 passed.
- `PYTHONPATH=. pytest -q tests/test_repository_hygiene.py tests/test_graphql_intelligence.py tests/test_central_intelligence.py tests/test_cli.py tests/test_compatibility_workflow.py`: 128 passed.
- `python tests/run_all.py --group intelligence`: GraphQL 16 passed; OpenAPI schema intelligence 21 passed.
- `python tests/run_all.py --group central`: 80 passed.
- `python tests/run_all.py --group security-hardening`: security hardening 9 passed; repository hygiene 1 passed.
- Regression coverage includes SDL and introspection type wrappers, breaking field/argument changes, required input-field additions, enum and union changes, direct CLI baseline output, central finding normalization, and rejection of an orphaned GraphQL baseline.

## Release checks

- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.40`.
- Wheel built with `python -m pip wheel . --no-deps --no-build-isolation`; no `.pyc` or `__pycache__` entries are present in the wheel.
- Wheel installed in a fresh virtual environment; installed CLI version and imports of `api_sentinel`, `graphql_intelligence`, and `central_intelligence` passed.
- Source ZIP contains 216 entries, passes `ZipFile.testzip()`, and contains no bytecode/cache entries. SHA256 values are provided in `SHA256SUMS_0.47.40.txt`.
- Not run: complete repository suite via `python tests/run_all.py`, Termux, Windows and macOS runtime tests, or hosted GitHub Actions.
