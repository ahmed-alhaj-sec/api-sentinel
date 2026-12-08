# API Sentinel 0.47.14 — Central Metadata and Strict JSON Hardening

Central Intelligence accepts reports from multiple offline analyzers. This release makes the central normalization boundary more tolerant of malformed optional metadata while preserving conservative interpretation:

- Severity values must be known strings. Lists, objects, and other unexpected JSON types become `info` and are not echoed as engine severity labels.
- Engine summary sanitization filters keys before sorting and safely skips non-string keys in direct in-memory calls.
- Integer `expected`, `observed`, and `confidence` values are retained only within the interoperable exact-integer range.
- Central CLI output uses strict JSON serialization so non-finite values cannot be emitted as non-standard JSON tokens.

No central report schema fields or CLI options are removed or renamed. This release does not add network activity; Central Intelligence remains an offline analysis mode.
