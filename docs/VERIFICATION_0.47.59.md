# Verification record — API Sentinel 0.47.59

## Feature verification

- CORS metadata is added only to saved HTTP observation analysis; OpenAPI-only analysis remains unchanged.
- A request without an `Origin` header does not receive an inferred per-request allow/deny verdict.
- Wildcard origin is accepted as a no-credentials policy signal; when credential support is declared, the combination is reported for review and the analyzer abstains from inferring the browser credentials mode.
- Multiple `Access-Control-Allow-Origin` values are marked invalid for browser CORS processing.
- A captured `null` origin is identified for review when the response explicitly allows `null`.
- Preflight checks compare requested methods and header names to declared allowlists; `Authorization` must be explicit, and wildcard coverage is conservative when credentials are supported.
- Missing `Vary: Origin` for an exact captured origin match is informational only.
- Origin values, preflight requested header names, credentials, cookies, query values and JWT claim values are not copied to output.
- Results describe one saved observation; no live network requests are sent by this feature.

## Tests executed

- `tests/test_authentication_intelligence.py`: 24 passed.
- `tests/test_authentication_intelligence.py`, `tests/test_authorization_intelligence.py`, and `tests/test_central_intelligence.py`: 158 passed.

## Not claimed

- The complete repository test workflow has not yet been completed in one invocation for this snapshot.
- Termux/Android device validation has not yet been performed.
- Windows and macOS runtime validation have not been performed in this session.
- No production API or external host was contacted.
