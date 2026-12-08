# API Sentinel 0.36.1

## Security hardening

`request()` now rejects request bodies that are not `bytes` (or `None`) and rejects outbound bodies larger than 16 MiB before any network I/O. This applies to direct library calls as well as CLI execution. The limit complements the existing request-count, pacing, deadline, response-size, and same-origin redirect controls.

## Validation

- Focused safety, hardening, plugin, input-size, response-limit, and cleanup tests: 64 passed, 2 skipped.
- `compileall`: passed.
- Full `pytest -q`: did not finish within the 120-second execution window; it reached approximately 42% before timeout.
