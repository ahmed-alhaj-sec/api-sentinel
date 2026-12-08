# API Sentinel 0.47.39 — Evidence Attribution Context Precision

## Changes

Central Intelligence previously linked field-authorization findings to state-diff paths when principal, resource, test run, and JSON-Pointer path matched. That could still attach evidence from a different operation or role within the same run. The link now requires an exact validated match for operation and role as well. Both dimensions must be present and unambiguous; missing dimensions do not act as wildcards. The link record includes the matched role and names the complete match context.

The link is an evidence-provenance association only. It does not claim that the operation caused the field change or independently establish a vulnerability. The change is offline and does not send requests to APIs or modify authorization behavior.

## Validation

Focused central-intelligence, authorization, field-authorization, workflow, and state-diff suites completed with 199 passing tests. See `VERIFICATION_0.47.39.md` for packaging and verification details.
