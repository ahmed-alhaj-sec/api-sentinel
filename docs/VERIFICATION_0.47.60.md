# Verification record — API Sentinel 0.47.60

## Feature verification

- Each normalized finding contains a SHA-256 digest of its exact source finding row.
- Key ordering does not affect the row digest.
- A source-report summary-only change changes the report digest but leaves an unchanged finding-row digest stable.
- A source finding mutation changes both the row digest and the source-report digest.
- Malformed row-digest metadata is omitted by SARIF and rendered as unavailable in HTML.
- HTML and SARIF preserve valid row digests.
- Existing source report digest and zero-based source index behavior remains unchanged.

## Test execution

- `tests/test_central_intelligence.py`: 98 passed.
- Central Intelligence, CLI, output, engine, and repository-hygiene regression group: 166 passed.
- Authentication, authorization, field authorization, workflow, GraphQL, API schema, WebSocket, state-diff, resource-graph, binary, and response-intelligence group: 309 passed.
- `python -m compileall -q .`: passed.
- Wheel build: `api_sentinel-0.47.60-py3-none-any.whl` built successfully.
- `api_sentinel.__version__` and `pyproject.toml` both report `0.47.60`.

The full 872-test suite did not complete within the 240-second environment limit; it reached approximately 49% before the runner timed out. A retry excluding `tests/test_plugin_architecture.py` also reached approximately 51% before timing out. No full-suite pass is claimed.

## Not claimed

- SHA-256 does not authenticate source authorship or establish evidence custody.
- No production API or external host was contacted.
- Termux/Android, Windows, and macOS device validation has not been performed in this environment.
