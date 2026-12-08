# API Sentinel 0.47.10 — Central Source-Context Preservation

Central Intelligence previously retained normalized finding codes, severity, status, principal/resource identifiers, operation/field/role context, message text, and selected scalar observations, but discarded several useful details already emitted by its source engines. This made central reports less actionable and weakened traceability back to the original analysis.

## Changes

- Preserve bounded, credential-redacted `location` and `recommendation` text when supplied by an engine.
- Preserve workflow transition endpoints as `from_state` and `to_state`, after the same bounded context validation used for correlation labels.
- Preserve a non-negative integer workflow observation index as `observation_index`; booleans, negative values, and non-integers are omitted.
- Preserve field sensitivity only when it is one of `public`, `internal`, `personal`, `sensitive`, or `secret`. Invalid supplied values are omitted and marked with `sensitivity_invalid`.
- Keep the unified report backward-compatible: all new fields are optional and existing fields retain their previous names and meanings.

## Safety and limits

The central engine remains offline. It does not infer missing source context, copy raw field values, or treat a recommendation as proof of a finding. Source text is length-bounded and passed through the existing credential redactor.
