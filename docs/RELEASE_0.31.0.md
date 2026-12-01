# API Sentinel 0.31.0 — Sandbox, CI and Dashboard Hardening

This is a development release built on 0.30.2. It addresses the most important remaining issues identified in the previous review: third-party plugin execution, CI secret serialization, and browsing large report directories. It does not change the saved report schema or active-scan evidence rules.

## Implemented

- External plugin entry-point metadata is listed without importing plugin code in the main process. When explicitly enabled, execution is delegated to a child interpreter under bubblewrap on Linux or macOS Seatbelt (`sandbox-exec`). The execution path is fail-closed when the expected OS sandbox is unavailable; no in-process fallback is provided.
- The sandbox worker receives bounded JSON input and output, clears inherited environment variables, blocks network access, uses read-only runtime and plugin mounts, discards plugin console output, and applies time/resource limits where supported. This is defense-in-depth, not a formal guarantee against kernel or sandbox escapes.
- GitLab and GitHub CI examples now use `examples/ci/create_identities.py` to serialize secret tokens as JSON. The helper writes atomically and uses owner-only POSIX permissions. GitLab is restricted to protected refs; both examples remove the temporary identities file.
- The Dashboard now serves cursor-based pages of at most 100 reports, caps visible findings at 25 per report, and offers a Load More control. Each response retains only one page plus a look-ahead filename, rather than materializing all report paths in memory.
- Added a hosted compatibility workflow for Python 3.9–3.13 on Ubuntu and macOS, plus local parsing against Python 3.9 grammar.

## Local verification completed

- **397/397 collected unit tests passed** across the ten isolated test groups. Each test file was launched in its own pytest process via the group runner. A single-process `pytest tests` run exceeded the execution host's time limit, so this result is based on the isolated runs, not a single monolithic pytest process.
- Synthetic authorization matrix: 27 scenarios, 67 cases, 186 accesses, 805 local fixture requests, and zero cleanup residue. Results: TP 66, TN 92, FP 0, FN 0, UNDETERMINED 10, UNDECIDABLE_FLAGGED 12, UNDECIDABLE_SILENT 0, NEEDS_INPUT 6, ERROR 0.
- YAML parsing and Bash syntax checks passed for the GitLab example, GitHub Actions example, and compatibility workflow.
- Python 3.9 grammar check passed for the project source. This is not equivalent to executing the suite under a Python 3.9 interpreter.
- Built `api_sentinel-0.31.0-py3-none-any.whl`, installed it in a clean virtual environment, verified `api-sentinel --version`, listed built-in plugin metadata, ran the built-in `report-overview` plugin, and completed `pip check` without broken requirements.
- Python source compilation completed successfully under Python 3.13.5 on Linux.

## Not yet verified / release blockers

- The available host is Linux/Python 3.13.5 and does not have `bubblewrap` installed. Therefore, the external-plugin sandbox launcher was not exercised against a live plugin in a real OS sandbox here. Command construction and fail-closed behavior are covered by tests, but containment is **not yet runtime-validated**.
- The macOS Seatbelt launch path was not executed on macOS. The Windows path deliberately fails closed for external plugins.
- Python 3.9 and 3.10–3.12 runtime jobs have not yet run; the GitHub Actions matrix has been added but has not been run on hosted runners in this session.
- GitHub Actions and GitLab CI examples were parsed and shell syntax-checked locally, but neither was executed on a real hosted repository/runner.
- Dashboard pagination logic is covered by unit/integration tests, but a sustained benchmark with millions of reports has not been run.
- No independent third-party security audit has been performed. This code review and test work is not a substitute for one.

Do not treat this development release as a fully verified stable release until the hosted OS/Python matrix, live sandbox containment tests, and real CI provider runs have passed.
