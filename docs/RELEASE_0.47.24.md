# API Sentinel 0.47.24

**Release date:** 2026-12-04
**Release focus:** Central Protocol Adapter Integration

## Summary

Central Intelligence can now run the existing offline OpenAPI/Swagger, GraphQL, and WebSocket analyzers in the same configuration as Authentication, Authorization, Field Authorization, and Workflow Intelligence.

## Configuration additions

- `api_schema`: local OpenAPI/Swagger JSON document.
- `api_schema_baseline`: optional previous OpenAPI/Swagger JSON document; requires `api_schema`.
- `graphql`: local GraphQL SDL or introspection JSON schema.
- `graphql_query`: optional local GraphQL operation document; requires `graphql`.
- `websocket`: local bounded WebSocket observation document.

All paths are resolved relative to the Central Intelligence configuration file. The existing configuration version remains integer `1`.

## Unified report behavior

- OpenAPI structural findings and optional compatibility changes enter the central findings list.
- Compatibility impacts are mapped conservatively: `breaking` and `security-regression` to `error`, `review` to `warning`, and `non-breaking`/`info` to `info`.
- Native source references are preserved as bounded `location` values: OpenAPI `pointer`, GraphQL `field_path`, or WebSocket `location`.
- Engine summaries fall back to `finding_summary` or `schema_summary` when the analyzer does not provide a generic `summary`.
- No principal/resource identifiers are synthesized. Findings without explicit matching context remain uncorrelated.
- Existing source report fingerprint and source finding index behavior is retained.

## Safety and scope

These integrations call local analyzers only. They do not send HTTP requests, open WebSocket connections, send frames, execute GraphQL operations, fetch external references, or contact a target API.

## Compatibility

Existing Central Intelligence configurations using the four original engines remain supported. Auxiliary paths are optional and must be paired with their primary engine inputs. The central report's top-level version remains `1`; the new per-finding fields are additive.
