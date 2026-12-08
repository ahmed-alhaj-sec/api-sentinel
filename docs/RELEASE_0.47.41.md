# API Sentinel 0.47.41 — WebSocket Policy Drift Comparison

## Changes

WebSocket Intelligence now compares a current observation document's declared policy with an optional prior policy snapshot supplied by `--websocket-baseline`. The baseline schema is intentionally small and strict:

```json
{
  "schema_version": 1,
  "policy": {
    "require_origin": true,
    "require_auth_header": true,
    "allowed_origins": ["https://app.example.test"],
    "allowed_subprotocols": ["graphql-transport-ws"],
    "max_message_bytes": 1048576,
    "event_roles": {
      "private.profile.read": ["admin", "support"]
    }
  }
}
```

The comparator detects changes in Origin and subprotocol allowlists, handshake requirements, message-size limits, and event-role rules. It labels more restrictive policy changes as potential compatibility breaks, and broader trust/access or removed constraints as security regressions. Additional subprotocols are non-breaking review items. Changes are sorted deterministically and summarized in the JSON report and CLI output.

The command returns the policy exit code when the comparison finds breaking changes or security regressions. Existing observation findings retain their existing policy-exit behavior. Central Intelligence accepts `websocket_baseline` beside `websocket` and normalizes the changes into protocol-scoped findings (`protocol_scope: websocket-policy`) with native policy locations and impact labels.

The feature is offline and compares declared configuration only; it neither connects to a WebSocket endpoint nor validates runtime server behavior or actual client impact.

## Validation

See `VERIFICATION_0.47.41.md` for the test groups and packaging checks run for this release. Complete repository and Termux testing remain separate release-gate work.
