# API Sentinel 0.47.35 — Successful Response Evidence Union

## Changes

Resource graph inference now evaluates all documented successful 2xx response schemas and all media types for each operation, rather than choosing only the first available schema. This prevents path-local ownership-candidate evidence from being missed when a matching field appears only in an alternate successful response (for example 202/206) or representation (for example XML).

This remains schema-derived heuristic metadata. A matching response field is only a candidate; ownership is never marked verified and authorization decisions are not changed.

## Validation

- `PYTHONPATH=. pytest -q tests/test_resource_graph.py tests/test_central_intelligence.py tests/test_schema_intelligence.py`: 104 passed.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: 0.47.35.
- Wheel build: passed.

Full test suite and platform-specific Termux/Windows/macOS execution were not performed for this release.
