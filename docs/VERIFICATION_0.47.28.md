# Verification — API Sentinel 0.47.28

## Change under test

Third-party plugin staging now checks that the entry-point module is owned by the selected distribution's declared file inventory. Invalid import targets, traversal/absolute inventory paths, and filesystem-root distribution bases fail closed.

Plugin CLI results are recursively redacted before serialization and written with atomic replacement. Aggregate category/severity/status labels with numeric counts are preserved as labels; credential-named fields and credential-like values remain redacted. This prevents plain-text redaction from corrupting structured JSON.

## Tests and build

- Targeted command: `python -m pytest -q tests/test_plugin_architecture.py tests/test_security_hardening.py tests/test_cleanup_safety.py tests/test_central_intelligence.py tests/test_ci_cd_integration.py tests/test_outputs.py tests/test_python_compatibility.py`
- Result: **166 passed, 2 skipped**.
- The two skipped tests require live Bubblewrap on Linux or Apple's Seatbelt on macOS; neither live OS sandbox is claimed as tested by this run.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.28`.
- Python Wheel build: passed; `api_sentinel-0.47.28-py3-none-any.whl`, 576,480 bytes.
- Fresh virtual environment install from the built Wheel: passed; installed CLI reports `0.47.28`.
- Installed CLI `--plugin-list`: passed.
- Installed CLI `report-overview` smoke test: passed; output file parsed as valid JSON and preserved `finding_categories.authorization = 1`.
- Wheel ZIP integrity: passed.
- Source ZIP integrity: passed; the release handoff records the archive member count.

## Scope and limitations

- Tests use local fixtures and do not contact external APIs or run a real target scan.
- Termux, Windows, and macOS runtime acceptance have not been performed in this environment.
- A full repository-wide test run is not claimed by this verification document.
