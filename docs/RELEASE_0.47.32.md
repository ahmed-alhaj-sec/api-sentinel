# API Sentinel 0.47.32 — Nested Resource Ownership Graph Accuracy

## What changed

OpenAPI resource-graph inference now distinguishes a resource's own identifier from identifiers belonging to parent path segments. For a route such as `/organizations/{organization_id}/users/{user_id}/orders/{order_id}`, `order_id` is the Order identifier; `user_id` and `organization_id` remain parent ownership/scope context and may be recognized as ownership fields in the Order schema.

The closest distinct parent is emitted as an `owns` heuristic edge. More distant ancestors are emitted as `scoped_by` context edges. Repeated edges across route variants are deduplicated and sorted for stable output.

## Important limitation

Path nesting does not prove application-level ownership or authorization policy. The graph is an inference aid and must be reviewed against the API's actual data model and policy. This release does not change runtime authorization decisions and does not send requests.

## Compatibility

The resource graph retains its existing top-level `resources` and `relationships` structure. `id_params` is now more precise: it contains only the resource's own path identifier, rather than all ancestor identifiers observed on nested routes. Relationships can now include the `scoped_by` relation for ancestor context.
