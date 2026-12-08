# API Sentinel 0.47.27

## Central Intelligence HTML and SARIF exports

This release adds dedicated HTML and SARIF 2.1.0 renderers for the offline Central Intelligence mode. The existing JSON report remains unchanged.

### Changes

- Added `--central-html-output` and `--central-sarif-output`.
- HTML displays unified findings, source-engine/source-row references, protocol operations and locations, correlation summaries, and source-report hashes. Untrusted text is escaped and credential-like values are redacted.
- SARIF exports central findings as review leads, maps normalized severity to SARIF levels, carries bounded engine/source provenance and protocol context, omits principal/resource identifiers, and sets `requires_human_review: true` on every result.
- Source fingerprints are deterministic content references, not signatures or proof of origin.
- JSON, HTML, and SARIF outputs are written using the existing atomic writer.
- No network activity was added; Central Intelligence remains offline.

### Compatibility

- Central input configuration remains version 1.
- Central JSON output structure remains unchanged.
- The new output arguments are optional.
- Existing `--central-output` usage is unchanged.

### Validation

See `VERIFICATION_0.47.27.md` for the actual test and packaging results.
