# API Sentinel 0.47.33 — Central Resource Graph Context and Schema Coverage

## What changed

- Moved heuristic OpenAPI resource-graph inference into the dedicated `resource_graph` module. The CLI graph command and OpenAPI analyzer share this implementation.
- OpenAPI analysis now recognizes owner-field candidates found in referenced response objects and composed schemas, including successful response codes such as `202` beyond the previous `200`/`201` subset.
- Central Intelligence exposes the graph as a bounded `resource_graph` metadata section when an `api_schema` input is configured. JSON retains the bounded graph; HTML renders escaped resource/relationship context; SARIF carries counts and the disclaimer in run properties. The metadata is validated and filtered before entering reports.

## Security and interpretation limits

The graph is inferred from route nesting and schema property names. It is not proof of real ownership, sharing, tenancy, or access-control policy. It does not create security findings, grant permissions, or change runtime authorization decisions. Central report correlations continue to require independently supplied, validated principal/resource/run context.

## Compatibility

The `infer_resource_graph` and `format_graph` names remain available from `api_sentinel` for existing callers. The OpenAPI analyzer adds a `resource_graph` field to its output, and Central Intelligence adds an optional top-level `resource_graph` section only when a valid API schema graph is available. Existing findings and authorization engines retain their behavior.
