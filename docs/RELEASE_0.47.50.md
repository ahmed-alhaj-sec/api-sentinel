# API Sentinel 0.47.50 — Workflow Evidence Presence and Null Semantics

This release makes resource-presence semantics explicit in workflow state-diff evidence. A JSON `null` value is no longer confused with a missing resource when presence metadata is supplied. Confirmed `404` and `410` owner reads remain resource removals; failed, truncated, undecodable, or non-JSON owner reads are marked incomplete and their response bodies are not treated as resource state.

Existing callers that omit the new presence arguments retain the legacy behavior where Python `None` denotes an absent resource. The change is offline and value-free; it does not infer runtime causation.

Focused verification: 168 tests passed across state-diff, workflow, integration, and Central Intelligence groups. The complete repository suite and Termux acceptance remain outstanding.
