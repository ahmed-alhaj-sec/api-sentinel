# API Sentinel 0.47.63 — Normalized finding integrity checks

## What changed

Each normalized Central Intelligence finding now carries `central_finding_sha256`, calculated over its completed normalized record while excluding the checksum field itself. The provenance audit recomputes the digest and reports `central_finding_digest_mismatch` when a record changes after central analysis.

The audit now reports an explicit `pass` or `review_required` status. To avoid unbounded output growth, it retains at most 100 issue records while preserving the total `issue_count` and reporting `omitted_issue_records`. HTML and SARIF expose the normalized checksum; HTML, SARIF, and CLI expose the audit status and counts. HTML and SARIF recompute the audit for version-2 reports at render time, so a modified finding does not retain an outdated stored `pass` status.

## Assurance boundary

The normalized checksum is an unkeyed SHA-256 content checksum. It helps detect later record changes when the original checksum is retained, but a party able to rewrite the record can recompute it. It does not authenticate authorship, verify a digital signature, prove evidence custody, or allow raw source-row hashes to be recomputed because raw source rows are not copied into the central report.

## Test runner

The isolated `tests/run_all.py --group central` command now includes the standalone provenance audit and central provenance integration suites.
