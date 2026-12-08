# Verification — API Sentinel 0.47.50

## Change under test

Workflow state-diff comparison now distinguishes three cases that were previously collapsed: a resource with a JSON `null` body, a resource confirmed absent by `404`/`410`, and a read whose result is unavailable or unparseable. Unavailable observations are retained only as incomplete, value-free evidence.

## Focused tests

- `python -m pytest -q tests/test_state_diff_engine.py tests/test_workflow_intelligence.py tests/test_intelligence_integration.py tests/test_central_intelligence.py`: 168 passed.
- Regression coverage includes JSON `null` as a present value, explicit resource addition/removal, unknown presence, backward-compatible implicit presence inference, confirmed `404` removal, and failure-body redaction.
- Existing workflow, state-diff, and Central Intelligence attribution tests in the focused groups remain passing.

## Release checks

- Python compilation, Wheel build/install in a fresh virtual environment, installed CLI version/import checks, and a local workflow-analysis smoke test are recorded after release assembly.
- Not run: full repository suite via `python tests/run_all.py`, Termux, Windows/macOS runtime tests, or hosted GitHub Actions.

## Completed release checks

- `python -m compileall -q .`: passed.
- `python -m pip wheel . --no-deps --no-build-isolation`: built `api_sentinel-0.47.50-py3-none-any.whl`.
- Installed the Wheel into a fresh virtual environment; `api-sentinel --version` reported `0.47.50`, and imports of the CLI, state-diff engine, workflow engine, and Central Intelligence passed.
- Installed CLI offline workflow smoke test on a neutral local fixture returned exit code `0` and produced a valid JSON report. A separate documented example fixture produced exit code `1` because it intentionally contains a workflow-role violation; its JSON report was valid.
- Final focused test command: `python -m pytest -q tests/test_state_diff_engine.py tests/test_workflow_intelligence.py tests/test_intelligence_integration.py tests/test_central_intelligence.py tests/test_cli.py tests/test_repository_hygiene.py tests/test_python_compatibility.py`: **201 passed**.
- Not run: complete repository suite via `python tests/run_all.py`, Termux, Windows/macOS runtime tests, or hosted GitHub Actions.
