# API Sentinel 0.47.25

**Release date:** 2026-12-04
**Release focus:** WebSocket Authorization Evidence Correlation

## Summary

WebSocket event observations can now be correlated with Authorization Deep Analysis findings using explicit, bounded context. This closes a gap where the WebSocket analyzer recorded role/event allow-deny decisions but could not associate those observations with a principal, resource, or test run in Central Intelligence.

## Input additions

Each WebSocket message may optionally include:

- `principal`: bounded principal identifier.
- `resource` or `resource_id`: bounded resource identifier; if both are supplied they must match.
- `test_run_id`: bounded test-run label, preserving run isolation.
- `operation`: normalized authorization action. If omitted, the event name is used.

Identifiers reject whitespace, control characters, and common credential-like forms. Existing input files remain valid without these optional fields.

## Central correlation behavior

- Explicit protected-event allow/deny observations are retained with role, operation, and any supplied principal/resource/run context.
- A WebSocket observation can be compared with an Authorization Deep Analysis observation when principal, resource, test run, operation, and role match exactly.
- Because WebSocket events do not necessarily name a data field, a missing-field comparison is permitted only for the Authorization and WebSocket engine pair. Other field-less engines are not treated as wildcards.
- Observations remain evidence requiring validation, not independently reproduced proof.
- CLI serialization preserves the `authorization` engine label in Central Intelligence summary/provenance maps without weakening redaction of actual credential fields.

## Safety and compatibility

- The adapter remains offline and never opens a WebSocket connection, sends frames, or reads message payloads.
- The new input fields are optional and additive. Existing WebSocket and Central Intelligence configuration versions remain unchanged.
- No live API activity is introduced.
