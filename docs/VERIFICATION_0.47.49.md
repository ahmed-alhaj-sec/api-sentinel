# Verification — API Sentinel 0.47.49

## Focused tests

- `python -m pytest -q tests/test_graphql_intelligence.py tests/test_central_intelligence.py`: 110 passed.
- Coverage includes SDL directive definitions, introspection directive metadata, location removals, directive additions, repeatability changes, optional/required argument changes, and central finding normalization.
- Existing GraphQL union membership, enum, wrapped type, field, root, and argument compatibility tests remain passing.

## Release checks

- Python compilation, source ZIP integrity, Wheel build/install, and installed CLI smoke checks are recorded below after release assembly.
- Not run: complete repository suite, Termux, Windows/macOS runtime tests, or hosted GitHub Actions.
- `python -m pytest -q tests/test_graphql_intelligence.py tests/test_central_intelligence.py`: 111 passed after adding the missing-introspection-metadata safeguard.
- Additional focused groups: GraphQL/API schema intelligence 39 passed; Central Intelligence 93 passed; output/demo group 26 passed; CLI 30 passed; repository hygiene 1 passed (189 total across these targeted groups).

## Release checks

- `python -m compileall -q .`: passed.
- `python -m pip wheel . --no-deps --no-build-isolation`: built `api_sentinel-0.47.49-py3-none-any.whl`.
- Installed the Wheel into a fresh virtual environment; `api-sentinel --version` reported `0.47.49`, and imports of the CLI, GraphQL analyzer, and Central Intelligence passed.
- Installed CLI GraphQL baseline smoke test detected directive-location removal and a newly required directive argument; direct CLI returned exit code `1` for breaking schema changes.
- Installed CLI Central Intelligence smoke test preserved `graphql_directive`, `graphql_argument`, and `graphql_location` metadata in normalized findings. Central review exit code was `6`.
- Source ZIP contains 242 entries, passes ZIP integrity validation, and contains no bytecode/cache entries. Wheel contains 21 entries and no bytecode/cache entries.
- SHA256 checks passed for the source ZIP and Wheel.
- Not run: complete repository suite via `python tests/run_all.py`, Termux, Windows/macOS runtime tests, or hosted GitHub Actions.
