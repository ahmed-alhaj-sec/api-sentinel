# API Sentinel 0.30.2 — Input Guardrails & Plugin Consent

This patch release hardens local configuration ingestion, changes external plugin execution to fail closed by default, and removes avoidable quadratic duplicate checks in identity and action loading. No active-scan semantics or report schema changes are intended.

## Changes

- Added pre-parse, limit-plus-one reads for the main OpenAPI (16 MiB), identity (8 MiB), authorization-policy (1 MiB), and post-action (1 MiB) JSON files.
- The shared loader rejects duplicate object keys, non-standard JSON numeric constants, malformed UTF-8, non-object roots, and files above their configured size limit.
- Third-party entry-point metadata remains listable without importing plugin code. Loading an external plugin is now blocked unless `--allow-unsafe-plugins` is supplied. The explicit opt-in is not a sandbox: external Python code still runs with the current process permissions. Use it only for code that has been reviewed and is trusted.
- Identity-name, normalized-header fingerprint, and action-name duplicate detection now use hash-indexed lookups rather than repeated linear scans.

## Verification

- **386 tests collected**; all 10 isolated test groups passed individually during this patch verification.
- A single invocation of `tests/run_all.py` hit the execution-time limit during group 3. The groups were therefore run and verified separately; the synthetic matrix was also run separately.
- The new targeted suite for plugin opt-in and bounded file loading passed.
- A local Python 3.13.5/Linux benchmark loaded 10,000 synthetic identities from a 916,686-byte JSON file in 0.1152 seconds. This is a single-run local measurement, not a portable performance guarantee.
- The synthetic authorization matrix remains a separate acceptance check and is run independently of unit tests.

## Limitations

- Third-party plugins are still not sandboxed. The new flag only prevents accidental/default execution; it does not safely contain malicious code. A real sandbox requires OS-level isolation with separately validated implementations for Linux, macOS, and Windows.
- Python 3.9 and macOS/Windows were not executed in this environment. Syntax compatibility checks are not substitutes for running the package on those interpreters and operating systems.
- GitHub Actions and GitLab CI hosted pipelines on real repositories were not executed as part of this patch.
- The 10,000-identity measurement is not a stress test of the entire scanner, dashboard, or report pipeline.
