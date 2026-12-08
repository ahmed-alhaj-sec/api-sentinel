# Verification — API Sentinel 0.47.51

## Environment

- Linux x86_64, Python 3.13.5.
- Tests use local fixtures and synthetic data; no external API targets were contacted.
- Termux has not been exercised in this environment.

## Tests

The repository's isolated test groups were run individually, followed by the separate synthetic authorization matrix and the test-runner contract tests.

| Group | Test cases | Result |
|---|---:|---|
| false-positive | 109 | passed |
| engine | 51 | passed |
| authorization | 81 | passed |
| central | 92 | passed |
| response | 57 | passed |
| outputs | 26 | passed |
| intelligence | 40 | passed |
| auth-intelligence | 53 | passed |
| extensions | 53 | 51 passed, 2 skipped |
| ci-performance | 62 | passed |
| security-hardening | 10 | passed |
| websocket | 39 | passed |
| workflow | 107 | passed |
| `tests/test_run_all.py` | 3 | passed |
| `tests/test_matrix.py` | 12 | passed |

Totals: **793 passed, 2 skipped** (795 test cases). The two skips are environment-specific live sandbox checks: Bubblewrap integration requires Linux with `bubblewrap` installed, and Seatbelt integration requires macOS `sandbox-exec`.

The initial monolithic `python -m pytest -q` invocation exceeded the command time limit while entering the authorization matrix. The project-prescribed isolated groups and the matrix test module were then run separately and completed successfully. No monolithic full-suite pass is claimed.

## New regression coverage

- State-diff generation suppresses newly covered government-identity, financial, biometric, signature, health-record, and license field names and marks hidden changes incomplete.
- Workflow and Central Intelligence reject externally supplied state-diff paths using the expanded sensitive-name patterns.
- Resource-graph normalization removes sensitive route/identifier metadata using the same expanded categories.
- Release version consistency is tested across `api_sentinel.__version__` and `pyproject.toml`.

## Remaining acceptance work

- A real Termux installation and smoke test remain outstanding.
- Live plugin sandbox enforcement was not runtime-validated here; the two relevant integration tests were skipped because the required host sandbox tools are unavailable.
- The path-name denylist is not a complete semantic classifier for custom application fields.

## Build and installation

- `python -m compileall -q api_sentinel.py central_intelligence.py state_diff_engine.py workflow_intelligence.py`: passed.
- `python -m pip wheel --no-deps --no-build-isolation .`: built `api_sentinel-0.47.51-py3-none-any.whl` successfully.
- Installed the built wheel in a new virtual environment using the host's system site packages; `api-sentinel --version` reported `0.47.51`, imports succeeded, and a functional smoke test confirmed the expanded sensitive-path redaction.
- `pip check` reported a pre-existing host-environment issue: `supervisor 4.2.5 requires setuptools`, which is not installed in the base environment. No API Sentinel dependency error was reported. This environment-level `pip check` is not claimed as clean.
