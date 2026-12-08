# API Sentinel 0.47.58 — Bounded HTTP 202 operation tracking

## What changed

- Declared state-changing POST actions may opt into an `async_operation` policy.
- The action's POST is sent once. When it returns HTTP 202, the tool reads the response's `Location` header and polls that operation resource with GET only.
- Polling is permitted only for a same-origin URL with no embedded credentials or fragment, and it must also pass the configured host allowlist.
- Poll count is limited to 1–10 and the interval to 0–2 seconds. Polling uses the common request budget, pacing, timeout, and total scan deadline.
- Pending, successful, and failed status values must be explicitly declared and mutually exclusive.
- Unknown, malformed, partial, cross-origin, missing-Location, transport-failed, or still-pending operation states are inconclusive.
- A terminal status is not proof of a resource change. The owner's own resource read is still compared with the configured `expect` values.
- Query strings and operation paths are omitted from request-trail entries because they may contain opaque capability tokens.
- Existing synchronous `expect` actions and `protected_response_fields` checks remain supported.

## Example

```json
{
  "actions": [
    {
      "name": "approve",
      "url": "https://staging.example.test/orders/{id}/approve",
      "body": {},
      "expect": {"status": "approved"},
      "async_operation": {
        "status_field": "operation.state",
        "pending_values": ["accepted", "running"],
        "success_values": ["completed", "succeeded"],
        "failure_values": ["failed", "rejected"],
        "max_polls": 5,
        "interval_seconds": 0.2
      }
    }
  ]
}
```

Use only on a disposable, explicitly authorized staging environment. The action is opt-in and the POST is never replayed.

## Verification scope

Targeted pytest groups passed for response handling, workflow intelligence, engine/recheck, outputs/scope, central correlation, and regression/security checks. The aggregate all-groups runner was not completed as one uninterrupted command in this environment. Android/Termux validation has not yet been performed.
