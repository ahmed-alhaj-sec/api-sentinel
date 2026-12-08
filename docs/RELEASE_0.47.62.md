# API Sentinel 0.47.62 — Integrated central provenance integrity

## What changed

Central Intelligence now runs `validate_provenance_integrity()` against its completed normalized findings list before returning the report. The resulting `provenance_integrity` object is included in central JSON and summarized in HTML, SARIF run properties, and the CLI output.

Invalid or absent provenance metadata is surfaced as a review issue; findings are retained. This keeps older or custom analyzer adapters observable without silently treating missing metadata as verified.

## Assurance boundary

The audit checks metadata structure and consistency only. It does not recompute source-row hashes because raw source records are not copied into the central output. It does not verify digital signatures, authenticate authorship, or establish evidence custody.

## Compatibility

HTML and SARIF renderers continue to accept older central reports without a `provenance_integrity` property.
