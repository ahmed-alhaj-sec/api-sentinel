# Verification — API Sentinel 0.47.43

## Focused test results

- `PYTHONPATH=. pytest -q tests/test_websocket_intelligence.py tests/test_central_intelligence.py tests/test_cli.py tests/test_repository_hygiene.py tests/test_python_compatibility.py`: **148 passed**.
- `python tests/run_all.py --group websocket`: **34 passed**.
- `python tests/run_all.py --group central`: **82 passed**.
- `python tests/run_all.py --group security-hardening`: **9 passed**, plus **1 repository-hygiene test**.
- `python -m compileall -q websocket_intelligence.py central_intelligence.py api_sentinel.py`: passed.

Coverage includes paired RFC 6455 request/response accept derivation, mismatch and malformed-key handling, absent/ambiguous metadata, strict request-header validation, output redaction, multiple selected subprotocols in a single comma-separated field or multiple header values, invalid protocol tokens, no-allowlist behavior, allowlist membership, and Central Intelligence propagation of findings without copying raw handshake values.

## Runtime and packaging checks

- `python api_sentinel.py --version`: `api-sentinel 0.47.43`.
- Built `api_sentinel-0.47.43-py3-none-any.whl` with `pip wheel`.
- Installed the Wheel into a fresh virtual environment; installed CLI version and Python imports passed.
- Installed CLI generated a JSON report from `examples/websocket-observations.json` containing `websocket-accept-verified`.
- The generated report did not contain the sample request key or accept value.
- Source ZIP passes `ZipFile.testzip()` and SHA-256 checksum verification; generated caches and build metadata are excluded.

## Not run

- Complete repository suite (`python tests/run_all.py` without a group).
- Termux runtime verification.
- Windows/macOS runtime verification or hosted GitHub Actions.

This is a focused release candidate, not a claim that all 14 project specifications or the complete release gate are finished.
