# Verification — API Sentinel 0.47.32

## Changes verified

- Nested OpenAPI route parameters are separated into own-resource IDs vs. parent identifiers.
- Parent owner fields remain detectable in nested resource schemas.
- The nearest distinct parent is represented as an `owns` heuristic edge and more distant ancestors as `scoped_by` context.
- Repeated inferred relationships across route variants are deduplicated and deterministically ordered.

## Local verification results

- Focused regression/integration command covering resource graphs, OpenAPI/schema analysis, Central Intelligence, authorization policy, authorization matrix, and identity checks: **147 passed**.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: returned `api-sentinel 0.47.32`.
- Wheel build with `python -m pip wheel . --no-deps --no-build-isolation`: passed.
- Wheel installed into a new virtual environment; `api-sentinel --version` returned `api-sentinel 0.47.32`.
- Source ZIP integrity check: passed; **190 files** included and the compatibility workflow is present.
- Additional isolated test-runner attempt: the first two groups completed with **160 passed**; execution timed out while beginning the authorization group. This is not a complete test-runner result.
- A separate `python -m pytest -q` full-suite attempt timed out at approximately 52% progress. No full-suite pass is claimed.

## Scope and limits

- The resource graph is a heuristic derived from OpenAPI path structure and schema property names; it does not establish real ownership or policy.
- No live API requests were performed as part of this offline resource-graph change.
- Termux, Windows, and macOS execution have not been independently verified in this environment.
- Timed-out runs and groups that did not finish are inconclusive, not passed.
