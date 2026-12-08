# API Sentinel 0.47.3 — Historical Comparison and CI Artifact Hardening

## Included changes

This release consolidates the 0.47.1 and 0.47.2 work into one tested package:

- GitLab Code Quality candidates are ordered by the safe artifact tuple `(check, method, severity)` before occurrence-based fingerprint assignment. Reordered duplicate findings with different severities no longer exchange fingerprints.
- Candidate selection is capped at 5,000 entries through `heapq.nsmallest`, bounding the working candidate set while making the selected output independent of source-list order.
- Historical report comparison refuses different `target` values to avoid comparing unrelated APIs or environments.
- Changed findings expose baseline/current severity and status. A finding becoming confirmed or a confirmed finding increasing in severity is included in `regressions` and causes the offline comparison CLI to return `EXIT_POLICY`.
- Evidence-only changes remain visible as changes but do not independently fail the regression gate.

The report schema, existing comparison summary fields, and CLI option surface are preserved. CI artifacts do not gain endpoint paths, evidence, identity names, or resource identifiers.

## Limits

The GitLab fingerprint is derived only from the privacy-safe fields emitted by the artifact. Two findings identical across check, method, and severity are interchangeable in that artifact; the renderer does not use sensitive endpoint/resource/identity fields to distinguish them. Termux, Windows, and macOS acceptance still require separate environment testing.
