# API Sentinel 0.47.27 — Verification

## Environment

- Runtime used for this verification: Linux container, current Python interpreter.
- The project archive was extracted from the preceding 0.47.26 ZIP.
- No API target or external service was contacted.

## Changes verified

- Added Central Intelligence HTML renderer with bounded rendering, HTML escaping, and credential redaction.
- Added Central Intelligence SARIF 2.1.0 renderer. Every result is explicitly marked as a review lead requiring human review; principal/resource identifiers are omitted from SARIF.
- Added optional CLI outputs `--central-html-output` and `--central-sarif-output`; the existing JSON output remains available.
- All central report formats use atomic file replacement.
- Added tests for HTML injection escaping, credential redaction, OpenAPI and GraphQL source context, SARIF status and source fingerprints, and combined CLI output.

## Automated tests

Command:

```text
python -m pytest -q tests/test_central_intelligence.py tests/test_cli.py tests/test_outputs.py tests/test_validation_integrity.py tests/test_ci_cd_integration.py tests/test_openapi.py tests/test_graphql_intelligence.py tests/test_websocket_intelligence.py tests/test_python_compatibility.py
```

Result: **209 passed**.

Central Intelligence-specific tests: **67 passed**.

## Real local-fixture CLI integration

A local JSON configuration ran six offline engines: API Schema/OpenAPI, Authorization, Field Authorization, GraphQL, WebSocket, and Workflow.

- Findings: 9
- Cross-engine correlations: 0
- JSON output: created and parsed successfully
- HTML output: created and checked for source-report section
- SARIF output: created and parsed as version 2.1.0 with 9 results
- CLI exit code: 6 (`EXIT_UNDETERMINED`), expected because this fixture run emitted findings requiring review

## Static and distribution checks

- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.27`.
- Wheel build: passed with `python -m pip wheel . --no-deps --no-build-isolation`.
- Wheel: `api_sentinel-0.47.27-py3-none-any.whl` (207,635 bytes).
- Wheel installation in a new virtual environment: passed.
- Installed CLI `api-sentinel --version`: `api-sentinel 0.47.27`.
- Installed CLI ran the same six-engine local fixture and wrote JSON, HTML, and SARIF; SARIF parsed as 2.1.0 with 9 results. The expected CLI code was 6 because the synthetic inputs produced review findings.
- `pip check` in the shared-site verification environment reported an unrelated host package issue: `supervisor 4.2.5 requires setuptools, which is not installed`. This did not prevent package installation or CLI execution.

## Limitations

- The full test suite was not run as a single command.
- Termux, Windows, and macOS were not tested in this environment.
- Source report SHA-256 values are content identifiers, not digital signatures or proof of source authenticity.
