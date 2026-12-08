# API Sentinel 0.47.44 — WebSocket Client-Offer Negotiation Verification

## Changes

WebSocket Intelligence now checks that a valid, single server-selected `Sec-WebSocket-Protocol` value was included in the captured client request offer. This is distinct from checking whether the selected protocol is syntactically valid or present in an operator allowlist.

The result is conservative when capture metadata is incomplete: absent request headers produce an unverified informational finding, while a captured request that omitted the protocol offer, contained invalid offer syntax, or offered a different protocol produces a warning. Raw protocol names and handshake header values are not copied into findings. Central Intelligence retains the protocol finding without inventing correlation context.

The adapter remains offline and metadata-only. It does not open a socket, send frames, or inspect payloads.

## Validation

See `VERIFICATION_0.47.44.md` for focused tests and packaging checks. The complete repository suite and Termux verification remain release-gate work.
