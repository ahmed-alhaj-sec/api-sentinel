# API Sentinel 0.47.25 — Verification

**Date:** 2026-12-04
**Environment:** Python 3.13.5, Linux x86_64

## Changes verified

- WebSocket messages accept optional bounded `principal`, `resource`/`resource_id`, `test_run_id`, and normalized `operation` context.
- Conflicting resource aliases and credential-like context labels are rejected.
- Explicit protected-event allow/deny outcomes retain operation, role, and supplied context in findings.
- Central Intelligence correlates matching WebSocket and Authorization Deep Analysis observations with exact principal/resource/run/operation/role context.
- A contradictory pair is reported as a cross-engine observation conflict.
- Field-less matching remains restricted to Authorization plus WebSocket; unrelated engines do not gain wildcard matching.
- Existing input files without the optional context fields remain supported.
- CLI redaction preserves engine-name keys such as `authorization` inside Central Intelligence engine maps while still redacting actual credential-named fields.

## Tests

Command:

```bash
python -m pytest -q \
  tests/test_central_intelligence.py \
  tests/test_graphql_intelligence.py \
  tests/test_schema_intelligence.py \
  tests/test_websocket_intelligence.py \
  tests/test_authentication_intelligence.py \
  tests/test_authorization_intelligence.py \
  tests/test_field_authorization_intelligence.py \
  tests/test_workflow_intelligence.py \
  tests/test_outputs.py \
  tests/test_python_compatibility.py \
  tests/test_ci_cd_integration.py
```

**271 passed in 6.81s.**

## Build and smoke checks

- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.25`.
- Python Wheel built with `python -m pip wheel . --no-deps --no-build-isolation`: passed.
- Wheel installed into a fresh virtual environment: passed.
- Installed CLI `api-sentinel --version`: `api-sentinel 0.47.25`.
- Installed CLI Central Intelligence smoke test: passed with Authorization and WebSocket inputs; one exact principal/resource/run correlation was produced, and the opposing `allow`/`deny` observations were reported as a conflict.
- CLI JSON serialization preserved `authorization` engine labels in engine context and source provenance while actual credential-named fields remained redacted.
- ZIP integrity: verified with `zipfile.testzip()`.

## Explicitly not claimed

- The entire repository test suite was not run as one command.
- Termux/Android, Windows, and macOS were not tested in this environment.
- No live API requests, WebSocket connections, frames, or GraphQL operations were sent.
