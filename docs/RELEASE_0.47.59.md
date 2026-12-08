# API Sentinel 0.47.59 — Offline CORS policy review

## What changed

Authentication Intelligence now extracts bounded, value-free CORS metadata from one saved HTTP request/response observation.

- Compares a captured `Origin` with `Access-Control-Allow-Origin`, classifying absent, wildcard, exact-match, different, null, and multiple-value responses.
- Flags the invalid wildcard-origin plus credential-support combination as a configuration review signal; it does not claim that credentials were exposed.
- Reviews an `OPTIONS` preflight's requested method and request-header names against `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers`.
- Requires explicit `Authorization` allowance; the wildcard in `Access-Control-Allow-Headers` is not treated as covering Authorization.
- Handles wildcard methods/headers conservatively when `Access-Control-Allow-Credentials: true` is present.
- Adds an informational `Vary: Origin` review signal when the captured Origin exactly matches the allowed origin but the response does not declare that cache variation.
- Reports classifications and counts only. Origin values, request-header names, tokens, cookies, query values and JWT claims are not included.

## Evidence boundaries

This is passive review of a single operator-supplied observation. It does not send requests, enumerate origins, test browser behavior, prove arbitrary-origin reflection, reconstruct the complete origin allowlist, or establish sensitive data exposure. A single exact origin match without `Vary: Origin` is informational because a fixed single-origin policy may not require variation.

## Build

- Python package version: `0.47.59`
- Runtime dependencies: `packaging>=23`
- Python requirement: `>=3.9`
