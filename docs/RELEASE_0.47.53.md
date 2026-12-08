# API Sentinel 0.47.53 — Release notes

## Explicit tenant-scope authorization policy

The read-only authorization policy now supports an explicit resource scope field. Identities may declare scalar `scope_values`; the policy's `resource.scope_field` selects the corresponding field from the owner record.

- Same-scope owner/accessor reads are permitted by the declared policy.
- Cross-scope reads are expected to be denied unless an explicitly configured role, public-resource, or shared-principal rule grants access.
- Missing or contradictory scope evidence is undetermined rather than guessed.
- When the identity preflight is configured, authenticated credentials are checked against a read-only principal endpoint before authorization comparisons. Duplicate or mismatched principal identities stop the run.

Example identity entries:

```json
{
  "identities": [
    {
      "name": "alice",
      "principal_id": "user-100",
      "scope_values": {"tenant_id": "org-north"},
      "headers": {"Authorization": "Bearer ${ALICE_TOKEN}"},
      "owns": [1001]
    },
    {
      "name": "bob",
      "principal_id": "user-200",
      "scope_values": {"tenant_id": "org-south"},
      "headers": {"Authorization": "Bearer ${BOB_TOKEN}"},
      "owns": [2001]
    }
  ]
}
```

Corresponding resource policy:

```json
{
  "version": 1,
  "resource": {
    "owner_field": "user_id",
    "scope_field": "tenant_id"
  }
}
```

Use only synthetic or explicitly authorized test accounts and targets. This policy applies to the read-only authorization matrix; it does not authorize or govern stateful writes.

## Acceptance evidence

The synthetic matrix now includes explicitly declared administrator, public-resource, shared-principal, distinct-principal preflight, and same-/cross-tenant cases. Current results are documented in [`VERIFICATION_0.47.53.md`](VERIFICATION_0.47.53.md) and [`TEST_MATRIX_RESULTS.md`](TEST_MATRIX_RESULTS.md).

This release resolves G08 for explicitly declared read rules and G09 when identity preflight is configured. It does not infer hidden application rules. G04 and G16 remain open; G02 and G03 remain partial.
