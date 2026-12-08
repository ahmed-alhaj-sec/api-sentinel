# API Sentinel 0.47.42 — Offline WebSocket Handshake Verification

## Changes

WebSocket Intelligence can now verify the RFC 6455 `Sec-WebSocket-Accept` derivation when a capture includes the paired request `Sec-WebSocket-Key`. The optional `request_headers` object is strictly validated, the request key must be a canonical base64 encoding of a 16-byte nonce, and the response must contain exactly one accept value for a conclusive comparison.

The analyzer reports a verified match, a mismatch, an invalid request nonce, or an ambiguous/missing capture condition without echoing either header value. Older observation files remain compatible: without `request_headers`, the response accept value is treated as an unverified observation rather than a pass or failure. No network connection is made and no frames or payloads are transmitted or inspected.

This supplements the 0.47.41 WebSocket policy-drift comparison and the existing REST/OpenAPI and GraphQL offline adapters.

## Validation

See `VERIFICATION_0.47.42.md` for tests and packaging checks. Complete repository-suite and Termux validation remain release-gate work.
