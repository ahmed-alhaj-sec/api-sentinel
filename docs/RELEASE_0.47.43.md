# API Sentinel 0.47.43 — WebSocket Subprotocol Negotiation Validation

## Changes

WebSocket Intelligence now flags upgrade responses that select multiple `Sec-WebSocket-Protocol` values, including multiple header fields or comma-separated selections. The check runs even when no explicit policy allowlist is configured, avoiding a false pass when the negotiation response itself is ambiguous. A single selected value must also be a valid HTTP token. Allowlist membership is still evaluated independently.

This builds on 0.47.42's offline RFC 6455 `Sec-WebSocket-Accept` derivation check and 0.47.41's policy-drift comparison. The adapter remains offline and metadata-only.

## Validation

See `VERIFICATION_0.47.43.md` for targeted tests and packaging checks. Complete repository-suite and Termux validation remain release-gate work.
