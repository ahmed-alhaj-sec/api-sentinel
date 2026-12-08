# API Sentinel 0.47.61 — Central provenance integrity audit

## What's new

- `validate_provenance_integrity(report)` audits normalized Central Intelligence provenance metadata.
- Detects malformed/missing SHA-256 fields, invalid source row indexes, duplicate source locators, and inconsistent source report digests within one engine.
- Returns counts and value-free issue codes. It does not authenticate report authorship, recompute raw row hashes, or replace signed evidence custody.
- Prior 0.47.60 row-level fingerprints and earlier features are retained.

## Validation

- Focused suite: 111 passed (`test_provenance_integrity_audit.py`, `test_central_intelligence.py`, `test_outputs.py`, `test_repository_hygiene.py`).
- Full suite: execution timed out at approximately 52%; no failing assertion was reported before timeout. Full-suite status is therefore incomplete.
- Runtime/platform: Linux environment only; Termux device acceptance remains pending.
