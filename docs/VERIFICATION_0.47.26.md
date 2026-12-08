# API Sentinel 0.47.26 — Verification

**Date:** 2026-12-04
**Environment:** Python 3.13.5, Linux x86_64

## Changes verified

- GraphQL findings flattened into the top-level report retain the originating operation type and operation name when named.
- Existing nested `operations[].findings` shapes remain unchanged.
- OpenAPI compatibility findings retain both API path and HTTP method in Central Intelligence.
- `SCHEMA` and `INFO` OpenAPI diff scopes are not mislabeled as HTTP methods.
- Central report normalization validates these optional labels and omits unsupported values.
- Protocol provenance metadata does not create identity/resource correlations or infer missing identifiers.

## Automated tests

Protocol, central, identity, authorization, workflow, outputs, compatibility, CI, and CLI batch:

```bash
python -m pytest -q \
  tests/test_central_intelligence.py \
  tests/test_graphql_intelligence.py \
  tests/test_schema_intelligence.py \
  tests/test_websocket_intelligence.py \
  tests/test_authorization_intelligence.py \
  tests/test_field_authorization_intelligence.py \
  tests/test_workflow_intelligence.py \
  tests/test_authentication_intelligence.py \
  tests/test_outputs.py \
  tests/test_python_compatibility.py \
  tests/test_ci_cd_integration.py \
  tests/test_cli.py
```

**302 passed in 15.13s.**

Plugin isolation and safety batch:

```bash
python -m pytest -q \
  tests/test_plugin_architecture.py \
  tests/test_security_hardening.py \
  tests/test_request_safety.py \
  tests/test_input_size_limits.py \
  tests/test_cleanup_safety.py
```

**61 passed, 2 skipped in 3.65s.** The two skips are environment-dependent sandbox tests.

A full `python -m pytest -q` run was attempted but exceeded the 120-second execution limit at approximately 52% progress. No full-suite pass is claimed. The two targeted batches above account for 363 passing tests and 2 skips across separate commands.

## Build and smoke checks

- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.26`.
- Wheel built with `python -m pip wheel . --no-deps --no-build-isolation`: passed.
- Wheel installed in a new virtual environment: passed.
- Installed CLI `api-sentinel --version`: `api-sentinel 0.47.26`.
- Installed CLI Central Intelligence smoke test with OpenAPI current/baseline and GraphQL schema/query: passed. The output retained OpenAPI `POST /legacy` and GraphQL `query ReadViewer` with source report fingerprints. CLI exit code `6` was the expected undetermined/review result for findings, not an execution failure.
- ZIP integrity: checked with `zipfile.testzip()` after archive creation.

## Explicitly not claimed

- The entire repository test suite was not completed in one run because of the execution timeout.
- The environment-dependent sandbox tests were skipped.
- Termux/Android, Windows, and macOS were not tested.
- No live API requests, GraphQL operations, WebSocket connections, frames, or payloads were sent or processed.
