# API Sentinel 0.47.12 — Central Source-Report Fingerprints

Central Intelligence already exposed a report-local source-array index for each unified finding. That index was useful for locating the matching row, but it did not independently identify which exact analyzer report snapshot the index referred to after reports were copied, archived, or regenerated.

## Changes

- Calculate a deterministic SHA-256 fingerprint for each analyzer report snapshot using compact JSON serialization with sorted object keys.
- Add `source_report_sha256` to every unified finding, alongside `engine` and `source_finding_index`.
- Add a top-level `source_reports` mapping. Each engine entry contains its report digest and `finding_count`, which counts raw source rows including malformed rows skipped during normalization.
- Keep source fingerprints out of raw source text; only the digest and row count are exported.
- Preserve existing central report version, finding IDs, correlations, previous fields, and CLI options.

## Interpretation and limits

The digest makes it possible to associate a source index with the exact analyzer-report content snapshot used by Central Intelligence. JSON object key insertion order does not affect the digest; changes to report content do. The fingerprint is a content-identity check, not a digital signature, origin authentication, or proof of authorship. Anyone who has the source report can recompute it. It does not replace existing report-integrity validation, trusted evidence storage, or custody procedures.

Central Intelligence remains an offline analysis mode. It does not contact API targets or infer missing source identities, resources, or evidence.
