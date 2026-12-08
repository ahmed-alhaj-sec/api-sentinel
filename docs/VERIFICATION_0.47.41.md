# Verification — API Sentinel 0.47.41

## Focused tests

- `PYTHONPATH=. pytest -q tests/test_websocket_intelligence.py tests/test_central_intelligence.py tests/test_cli.py tests/test_repository_hygiene.py`: 138 passed.
- `python tests/run_all.py --group websocket`: 25 passed.
- `python tests/run_all.py --group central`: 82 passed.
- `python tests/run_all.py --group security-hardening`: 10 passed.
- Regression coverage includes Origin trust expansion/removal, handshake requirement changes, subprotocol allowlist changes, message-size limit changes, event-role allowlist expansion/removal, unchanged policies, strict baseline input, JSON output, CLI exit behavior, Central Intelligence normalization, SARIF metadata preservation, and rejection of an orphaned WebSocket baseline.

## Release checks

- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.41`.
- Wheel build with `python -m pip wheel . --no-deps --no-build-isolation`: passed.
- Wheel installed in a new virtual environment; installed CLI version and imports of `api_sentinel` and `websocket_intelligence` passed.
- Example observation and identical policy baseline generated a JSON report with zero drift changes and exit code `0`.
- Source ZIP passes `ZipFile.testzip()` and contains no bytecode/cache entries. SHA-256 values are provided in `SHA256SUMS_0.47.41.txt`.
- Not run: complete repository suite via `python tests/run_all.py`, Termux, Windows/macOS runtime tests, or hosted GitHub Actions.
