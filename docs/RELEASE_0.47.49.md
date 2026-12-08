# API Sentinel 0.47.49 — GraphQL Directive Definition Compatibility

This release extends offline GraphQL schema comparison to directive definitions.

- SDL and introspection snapshots retain directive argument types and requiredness, allowed locations, and repeatability.
- Baseline comparison reports added/removed directives, location changes, repeatability changes, and directive argument changes.
- Central Intelligence carries validated directive, argument, and location labels into unified findings.
- Introspection snapshots that omit the `directives` field are treated as incomplete. The analyzer emits a review item rather than falsely reporting every baseline directive as removed.
- Applied directive runtime behavior and resolver behavior remain outside this offline analysis.

Run `python -m pytest -q tests/test_graphql_intelligence.py tests/test_central_intelligence.py` for the focused regression suite.
