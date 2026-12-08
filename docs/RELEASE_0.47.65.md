# API Sentinel 0.47.65 — Ordered finding provenance chain

## What changed

Central Intelligence now emits `finding_chain`, an ordered SHA-256 linked-record chain over the normalized finding stream. Every record includes its zero-based position, the associated `central_finding_sha256`, the previous chain digest, and its own chain digest. The chain summary includes a record count and head digest.

Version-4 provenance validation checks record count, sequence positions, per-record finding digest links, previous-link continuity, record hashes, and the final head. It detects accidental or partial tampering such as removal, insertion, reordering, or modification of chain records. The existing whole-report checksum includes the chain, and live chain status is surfaced in JSON, HTML, SARIF, and CLI output.

Version-3 reports remain readable and do not require the new chain. Newly generated central reports use audit version 4.

## Assurance boundary

The chain and report checksum are unkeyed SHA-256 values. They provide tamper-evidence only while the original chain/checksum reference remains trusted. A party able to rewrite the complete report can rebuild the chain and checksum. This feature does not provide digital signatures, authorship authentication, trusted timestamps, or evidence custody. For stronger assurance, store a signed report digest or chain head in an independently controlled evidence store.

## Verification

Focused tests cover valid chains, removed records, reordered findings, broken previous links, missing required chains, version-3 compatibility, and HTML/SARIF/CLI exposure. The full test matrix and Termux acceptance status are recorded separately in `VERIFICATION_0.47.65.md` and `TERMUX_ACCEPTANCE_0.47.65.md`.
