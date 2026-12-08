# API Sentinel 0.47.24 — Verification

**Date:** 2026-12-04
**Environment:** Python 3.13.5, Linux x86_64

## Changes verified

- Central Intelligence runs `api_schema`, `graphql`, and `websocket` from a local configuration.
- Optional OpenAPI baseline and GraphQL operation document paths are accepted only with their matching primary engine inputs.
- OpenAPI compatibility changes are included in the unified findings collection with bounded source location and allowlisted impact.
- OpenAPI `pointer`, GraphQL `field_path`, and WebSocket `location` survive central normalization as `location`.
- Protocol-only findings do not receive fabricated principal/resource context.
- CLI writes a strict unified JSON report for protocol-engine inputs.

## Test results

Command group 1:

```bash
python -m pytest -q \
  tests/test_central_intelligence.py \
  tests/test_graphql_intelligence.py \
  tests/test_schema_intelligence.py \
  tests/test_websocket_intelligence.py \
  tests/test_authentication_intelligence.py \
  tests/test_authorization_intelligence.py \
  tests/test_field_authorization_intelligence.py \
  tests/test_workflow_intelligence.py
```

**214 passed in 4.00s.**

Command group 2:

```bash
python -m pytest -q \
  tests/test_outputs.py \
  tests/test_python_compatibility.py \
  tests/test_ci_cd_integration.py
```

**52 passed in 3.04s.**

**Total across the two non-overlapping targeted groups: 266 passed.**

## Build and smoke checks

- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.24`.
- `python -m pip wheel . --no-deps --no-build-isolation -w /mnt/data/build04724`: succeeded.
- Installed `api_sentinel-0.47.24-py3-none-any.whl` into a fresh virtual environment: succeeded.
- Installed CLI `api-sentinel --version`: `api-sentinel 0.47.24`.
- Installed-package Central Intelligence smoke test ran OpenAPI, GraphQL, and WebSocket analyzers together, wrote a JSON report, and verified all three source report records and SHA-256 fields.
- ZIP integrity: verified with `zipfile.testzip()`.

## Explicitly not claimed

- The entire repository test suite was not run as one command.
- Termux, Android, Windows, and macOS were not tested in this environment.
- No live API, network, WebSocket, or GraphQL requests were made.
