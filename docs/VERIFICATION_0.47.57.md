# Verification — API Sentinel 0.47.57

Date: 2026-12-07

## Scope and safety

- Source baseline: API Sentinel 0.47.56.
- New behavior is opt-in per declared POST action through `protected_response_fields`.
- Comparisons use only explicitly named dotted JSON object paths and exact, non-null scalar values from the owner's pre-action snapshot.
- POST actions are never replayed. A response-only action does not claim to verify state changes.
- Field names and values are omitted from findings and reports.
- HTTP integration tests use local synthetic loopback fixtures only; no external API was contacted.

## Changes verified

- Existing `expect`-based state-changing POST actions remain compatible.
- Response-only POST actions may omit `expect` only when `protected_response_fields` is present.
- Matching protected values are detected even in a 403 response body; the status code does not suppress evidence in the body.
- A matching value yields `evidence_kind=response_data_disclosure`; calibration identifies the impact basis as cross-identity response-data disclosure and applies the normal no-recheck confidence cap.
- The configured paths and compared values are not included in the finding, request trail or JSON report.
- A complete empty response such as 204 is treated as having no body data to disclose.
- Partial 206, truncated, malformed, non-JSON, missing-baseline-path and missing-response-path cases remain inconclusive rather than being treated as matches.
- The response-only branch does not make an extra owner-side verification GET; it proceeds to the ordinary cleanup path for the resource created by the stateful test.

## Tests executed

- `pytest --collect-only -q`: **853 tests collected**.
- Isolated official groups and the separate authorization matrix: **851 passed, 2 skipped, 0 failures**.
- Response group: **87 passed**, including 26 POST-action tests and the binary-intelligence suite.
- Authorization group: **97 passed**.
- Central Intelligence: **96 passed**.
- Workflow group: **110 passed**.
- Engine/recheck group: **51 passed**.
- False-positive/CLI group: **109 passed**.
- Outputs and local demo group: **26 passed**.
- GraphQL/OpenAPI intelligence: **40 passed**.
- Authentication/authorization intelligence: **53 passed**.
- Plugin/dashboard group: **51 passed, 2 skipped**. The skipped tests require Bubblewrap/Seatbelt sandbox backends unavailable in this environment.
- CI/performance/compatibility group: **66 passed**.
- Security-hardening/repository-hygiene group: **11 passed**.
- WebSocket group: **39 passed**.
- Authorization matrix tests: **15 passed**; 28 scenarios and 69 cases remain pinned. The matrix checks harness/oracle consistency and is not a proof of complete coverage.
- A single uninterrupted `tests/run_all.py` process is not claimed; groups were run in isolated processes and the matrix separately.

## Build and installed-wheel validation

- `api_sentinel.__version__` and `pyproject.toml` both report `0.47.57`.
- Wheel built using `python -m pip wheel --no-deps --no-build-isolation .`.
- Wheel inspection confirmed the program modules are present and no `__pycache__` or `.pyc` entries are packaged.
- Wheel installed in a new virtual environment; `api-sentinel --version` returned `api-sentinel 0.47.57`.
- Installed-wheel smoke invoked the response-only comparison against a synthetic 403 JSON response, confirmed the expected evidence kind, checked calibration metadata, and verified that neither the protected value nor the configured path appears in the finding.

## Known limitations

- Only operator-declared POST actions and operator-declared protected response paths are evaluated; undeclared POST endpoints are never discovered.
- Response-only checks compare complete JSON objects, dotted object paths, and scalar non-null values only. Arrays, object-valued fields and arbitrary text/binary response bodies are not compared by this feature.
- A response-only finding is based on one POST response because replaying a possibly mutating POST is unsafe. The result is confidence-calibrated and should be followed by a separate read-only verification.
- Response-only mode does not determine whether the POST also changed server state; configure `expect` when state-change verification is required.
- Termux/Android runtime verification remains outstanding. Windows and macOS have not been independently verified.
