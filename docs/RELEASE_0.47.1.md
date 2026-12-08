# API Sentinel 0.47.1 — Deterministic Duplicate CI Fingerprints

## Summary

This maintenance release hardens the GitLab Code Quality export. Confirmed findings are selected in a canonical order using only the fields already exposed in the artifact (rule/check, method, and mapped severity). Reordering a report can no longer exchange occurrence-based fingerprints between duplicate rule/method findings with different severities.

Candidate selection is bounded to 5,000 results and uses `heapq.nsmallest`, retaining bounded working memory rather than sorting and retaining every candidate. The cap is deterministic for a given set of safe candidate tuples.

No endpoint, evidence text, identity name, resource identifier, request data, or credential is added to the GitLab artifact. The report JSON schema and the existing CLI surface are unchanged. The 0.47.0 historical-comparison safeguards remain included: comparison refuses different report targets and CI regression detection flags findings that become confirmed or increase in confirmed severity.

## Limitations

Occurrence-based fingerprints cannot distinguish otherwise identical findings that have the same safe rule, method, and severity tuple. Such entries are identical in the exported artifact, so their individual ordering is not meaningful. A changed severity can still produce a different occurrence assignment when several indistinguishable duplicates share the same rule and method; the exporter deliberately does not use endpoint paths, resource IDs, or identity data to create a more identifying fingerprint.
