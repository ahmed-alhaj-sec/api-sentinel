# Verification — API Sentinel 0.47.44

## Focused test results

- `PYTHONPATH=. pytest -q tests/test_websocket_intelligence.py tests/test_central_intelligence.py tests/test_cli.py tests/test_repository_hygiene.py tests/test_security_hardening.py tests/test_python_compatibility.py`: **163 passed**.
- `python tests/run_all.py --group websocket`: **39 passed**.
- `python tests/run_all.py --group central`: **83 passed**.
- `python tests/run_all.py --group security-hardening`: **9 security-hardening tests and 1 repository-hygiene test passed**.
- `python -m compileall -q websocket_intelligence.py central_intelligence.py api_sentinel.py`: passed.

Coverage includes a matching client offer, a server-selected protocol absent from the offer, request metadata not captured, captured request headers without a protocol offer, malformed client offer syntax, finding-value redaction, and propagation through Central Intelligence. Existing WebSocket handshake, policy, event authorization, and central correlation tests remain passing.

## Runtime and packaging checks

- `python api_sentinel.py --version`: `api-sentinel 0.47.44`.
- Built `api_sentinel-0.47.44-py3-none-any.whl` using the locally installed build backend.
- Installed the wheel into a new virtual environment with system site packages enabled, then verified the installed `api-sentinel --version` command.
- Ran the packaged CLI against `examples/websocket-observations.json`; the report contained `websocket-accept-verified` and `subprotocol-selection-verified`.
- The example report did not contain the sample request key, accept value, placeholder authorization token, or selected protocol name.
- Source ZIP passes `ZipFile.testzip()` and SHA-256 checksum verification; Python caches and build metadata are excluded.

## Not run

- Complete repository suite (`python tests/run_all.py` without a group).
- Termux runtime verification.
- Windows/macOS runtime verification or hosted GitHub Actions.

This is a focused release candidate, not a claim that all 14 project specifications or the complete release gate are finished.
