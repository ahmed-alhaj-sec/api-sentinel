# Verification — API Sentinel 0.47.33

## Changes verified

- Resource graph inference is implemented in the dedicated `resource_graph.py` module and imported by the CLI and OpenAPI analyzer.
- The schema analyzer infers the resource graph from successful response schemas, including referenced response objects and top-level properties reached through schema composition.
- Concrete 2xx response codes are considered in deterministic order before the `2XX` and `default` fallbacks.
- Central Intelligence propagates a bounded, validated resource graph as metadata only; malformed labels, credential-like identifiers, and sensitive path segments are filtered.
- Graph edges do not create authorization findings or change authorization decisions.

## Local verification results

- Combined regression/integration command covering resource graph, Central Intelligence JSON/HTML/SARIF, CLI, OpenAPI schema analysis, authorization, field authorization, workflow, identity, state diffs, authentication, compatibility workflow, and plugin architecture: **324 passed, 2 skipped**.
- The two skips are platform-dependent live sandbox integrations: Bubblewrap requires Linux plus `bubblewrap`; Seatbelt requires macOS `sandbox-exec`.
- `python -m compileall -q api_sentinel.py resource_graph.py api_schema_intelligence.py central_intelligence.py`: passed.
- `python api_sentinel.py --version`: returned `api-sentinel 0.47.33`.
- Wheel build with `python -m pip wheel . --no-deps --no-build-isolation`: passed.
- Wheel installed into a new virtual environment; `api-sentinel --version` returned `api-sentinel 0.47.33`; imports of `resource_graph`, `api_schema_intelligence`, and `central_intelligence` passed.
- Source ZIP integrity check: passed; **193 files** included, including `resource_graph.py`, the compatibility workflow, and this verification document.
- ZIP and Wheel SHA-256 values are recorded in `SHA256SUMS_0.47.33.txt` alongside the release artifacts.
- Final Wheel SHA-256: `de65781a10ea327f98f5949a4d232facc02f6551e11177fb68492c9d5583978a`.

## Scope and limits

- Full-suite completion is not claimed.
- No live API requests were sent.
- The resource graph remains a heuristic review aid, not proof of ownership, policy, or vulnerability.
- Termux, Windows, macOS, and hosted GitHub Actions execution have not been run here.
