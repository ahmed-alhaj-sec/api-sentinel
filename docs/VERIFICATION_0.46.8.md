# API Sentinel 0.46.8 verification

## Scope

This release improves integrity provenance in SARIF exports while preserving the existing JSON report schema and digest field names. SARIF receives a finding `partialFingerprints` reference only when the digest verifies against the redacted finding, and a run-level source-report digest only when the report digest verifies. Human-readable HTML and Markdown now label the existing digest as a complete finding-integrity digest rather than an evidence-only digest.

## Checks run

- `python -m compileall -q .` — passed.
- `python api_sentinel.py --version` — `api-sentinel 0.46.8`.
- `python -m pytest -q tests/test_validation_integrity.py tests/test_security_hardening.py tests/test_outputs.py tests/test_cli.py tests/test_python_compatibility.py` — 61 passed.
- Isolated acceptance groups `false-positive`, `outputs`, `security-hardening`, and `ci-performance` — 158 passed across the listed group modules.
- SARIF regression tests verify valid finding/report digest propagation and omission of invalid digest references after report tampering.
- `pip wheel --no-deps --no-build-isolation` — built `api_sentinel-0.46.8-py3-none-any.whl` successfully.

## Not yet verified

The full isolated project test runner, Termux device acceptance, and independent Windows/macOS testing have not been completed for this snapshot. Hashes remain unkeyed integrity checks, not signatures or proof of origin.
