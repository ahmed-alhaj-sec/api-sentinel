# API Sentinel 0.47.60 — Row-level Central Intelligence evidence fingerprints

## What changed

Central Intelligence now adds `source_finding_sha256` to each normalized finding. The value is calculated from the exact raw analyzer finding using canonical JSON serialization with sorted keys, compact separators, ASCII escaping, and the same NaN/Infinity hashing behavior used for source-report fingerprints.

Each finding can now carry three complementary provenance values:

- `engine`: the analyzer that produced the source report.
- `source_report_sha256` and `source_finding_index`: the exact report snapshot and zero-based row locator.
- `source_finding_sha256`: a content fingerprint for that one raw row, independent of its position in the report.

The row digest is included in JSON output and preserved in HTML and SARIF. No raw source finding object or local source path is copied into the report for this feature.

## Evidence boundaries

SHA-256 values are content-identity aids, not signatures. They do not authenticate the report's author, prove that a capture came from a live API, or replace trusted evidence custody. Two byte-equivalent/canonically equivalent finding objects have the same row digest; identical duplicate rows remain distinguishable only through their source report digest and zero-based row index. Reordering the finding array changes the source report digest and row index context, but not the digest of each unchanged row.

The feature is offline and does not send requests to external systems.

## Build

- Python package version: `0.47.60`
- Runtime dependencies: `packaging>=23`
- Python requirement: `>=3.9`
