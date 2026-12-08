# Verification — API Sentinel 0.47.42

## Focused test results

- `PYTHONPATH=. pytest -q tests/test_websocket_intelligence.py tests/test_central_intelligence.py tests/test_cli.py tests/test_repository_hygiene.py tests/test_python_compatibility.py`: **145 passed**.
- `python tests/run_all.py --group websocket`: **31 passed**.
- `python tests/run_all.py --group central`: **82 passed**.
- `python tests/run_all.py --group security-hardening`: **9 passed**, plus **1 repository-hygiene test**.
- `python -m compileall -q websocket_intelligence.py central_intelligence.py api_sentinel.py`: passed.

Coverage includes the RFC 6455 sample request key/accept pair, valid derivation, mismatched accept values, malformed/non-canonical keys, missing paired request metadata, ambiguous response values, strict request-header shape validation, output redaction, and Central Intelligence propagation without copying raw handshake values.

## Runtime and packaging checks

- `python api_sentinel.py --version`: `api-sentinel 0.47.42`.
- Source CLI generated a JSON report from `examples/websocket-observations.json` containing `websocket-accept-verified`.
- Built `api_sentinel-0.47.42-py3-none-any.whl` with `pip wheel`.
- Installed the Wheel into a fresh virtual environment; installed CLI version, Python imports, and the installed CLI example all passed.
- The resulting JSON report did not contain the sample `Sec-WebSocket-Key` or `Sec-WebSocket-Accept` values.

## Not run

- Complete repository suite (`python tests/run_all.py` without a group).
- Termux runtime verification.
- Windows/macOS runtime verification or hosted GitHub Actions.

This is a focused release candidate, not a claim that all 14 project specifications or the complete release gate are finished.
