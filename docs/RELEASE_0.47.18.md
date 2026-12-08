# API Sentinel 0.47.18

This release hardens privacy and completeness validation for state-diff evidence across offline workflow analysis and Central Intelligence.

- Added a shared JSON Pointer validator for bounded path length, control characters, RFC 6901 `~0`/`~1` escape syntax, and secret/PII-like field segments.
- Applied the shared validator when accepting workflow observations and when normalizing state-diff data at the central report boundary.
- Added a shared completeness invariant: complete evidence cannot contain a truncation marker; incomplete evidence must contain a marker unless the 128-change cap leaves no room.
- Added regression tests for sensitive paths, escaped sensitive names, malformed pointers, and contradictory completeness metadata.

No network behavior or active scanning behavior was added. The changes apply to local/offline evidence validation.
