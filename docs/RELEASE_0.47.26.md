# API Sentinel 0.47.26

**Release date:** 2026-12-04
**Release focus:** Protocol Operation Provenance

## Summary

This release closes a provenance gap in the Central Intelligence protocol adapters. Previously, flattened GraphQL findings retained their field path but lost the name/type of the operation that produced them. OpenAPI compatibility changes also lost the HTTP method while being normalized into central findings.

## Changes

- GraphQL flattened findings now carry `graphql_operation_type` (`query`, `mutation`, or `subscription`) and `graphql_operation_name` when the document names the operation. Existing nested operation finding structures remain unchanged.
- OpenAPI compatibility findings now retain `api_path` and allowlisted `http_method` values. `SCHEMA` and `INFO` differences are represented as a `protocol_scope` instead of an HTTP method.
- Central Intelligence validates and copies these values into unified findings using bounded normalization. They are provenance labels only and do not infer principal/resource ownership or create correlation keys.

## Compatibility and safety

- Existing configuration inputs and report fields remain valid; additions are optional and additive.
- Existing nested GraphQL operation result shapes are unchanged.
- Analysis remains offline and local. No API, GraphQL, or WebSocket network operations are performed.
