# Release Notes — API Sentinel 0.47.52

## Policy-declared custom field-path redaction

Field-authorization catalog entries may now opt in to hiding a custom JSON Pointer's name with `redact_path: true`.
This controls the visibility of the field name itself; it is distinct from the `sensitivity` classification of the field value.

Central Intelligence applies the opt-in consistently to:

- finding field and location metadata that overlaps the declared pointer;
- state-diff changes at the declared pointer or at an ancestor/descendant pointer that could reveal its presence;
- JSON, HTML, and SARIF central exports.

The current field catalog and the optional `field_authorization_baseline` are both consulted. A path remains hidden for the comparison if it was marked for redaction in either snapshot, preventing a policy downgrade from re-exposing it in the same central report.

Policy comparison classifies disabling a previously enabled path redaction as a security regression and enabling it as a review change. `redact_path` is optional, must be a boolean, and is omitted from legacy inventory entries when false, preserving existing input behavior.

## Configuration example

```json
{
  "path": "/profile/member_ref",
  "sensitivity": "personal",
  "read_roles": ["owner"],
  "update_roles": ["owner"],
  "redact_path": true
}
```

The option affects Central Intelligence report redaction. It does not infer sensitivity, alter the application's authorization policy, or make a finding a verified vulnerability. The field-authorization current and baseline examples include an opt-in custom path. Analysis remains local/offline for this feature.

## Limitations

- The flag must be explicitly set on the field-catalog entry; the analyzer does not infer custom field-name sensitivity from application semantics.
- Path redaction suppresses overlapping path metadata and state-diff evidence, but does not change the underlying source catalog or field-authorization audit output.
- Termux validation is not included in this release build.
