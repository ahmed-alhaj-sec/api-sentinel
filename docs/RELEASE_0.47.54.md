# API Sentinel 0.47.54 — Partial HTTP Representation Safety

Date: 2026-12-07

## What's new

- Detects HTTP `206 Partial Content`, any response containing `Content-Range`, and
  `multipart/byteranges` content types as partial representations.
- Tracks partial-response state independently from local body-size truncation.
- Refuses to parse partial JSON as a complete document or accept a partial owner
  response as the resource baseline.
- Keeps partial text, binary, and otherwise unevaluated representations in the
  undetermined state instead of comparing them as complete resources.
- Suppresses whole-object digest metadata for partial binary responses.
- A partial owner verification read after a stateful write cannot prove either
  that the write had no effect or that its effect was verified.
- Request trails expose a boolean `partial_response` marker. Response-intelligence
  summaries identify partial completeness without exposing the `Content-Range`
  value or raw response payload.

## Limits

Binary formats continue to be identified through bounded MIME/signature checks.
Complete binary responses may be fingerprinted, but PDF/image/archive/Office
contents are not extracted or interpreted. A partial response remains incomplete;
this release does not assemble multi-range responses or infer unseen bytes.

All changes are local response-handling and reporting logic. Tests use loopback
synthetic fixtures; no external API is contacted.
