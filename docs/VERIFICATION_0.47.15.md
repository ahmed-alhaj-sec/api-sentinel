# Verification — API Sentinel 0.47.15

Date: 2026-12-04

## Change verified

- Central report output now serializes the redacted result with strict JSON (`allow_nan=False`) before opening or writing the destination.
- Serialization failures (`TypeError` or `ValueError`) are converted to a concise controlled internal-error message.
- A regression test injects a non-finite value, confirms the controlled message, and confirms that no partial output file is created.
- The central report schema and valid JSON output are unchanged.

## Checks run

- `python -m pytest -q tests/test_central_intelligence.py tests/test_cli.py tests/test_outputs.py tests/test_ci_cd_integration.py tests/test_python_compatibility.py tests/test_run_all.py` — **127 passed**.
- `python -m compileall -q .` — passed.
- `python api_sentinel.py --version` — `api-sentinel 0.47.15`.
- Built `api_sentinel-0.47.15-py3-none-any.whl` with `pip wheel --no-deps --no-build-isolation` — passed.
- Installed the wheel into a fresh virtual environment and ran `api-sentinel --version` — passed.

## Environment and limits

- Verification host: Linux, Python 3.13.5.
- Termux was not available in this build environment; this release has not been claimed as device-tested on Termux.
- The complete test suite was not run as part of this release verification. The 127 passing tests are the exact selected test files listed above.
