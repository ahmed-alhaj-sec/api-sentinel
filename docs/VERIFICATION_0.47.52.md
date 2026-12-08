# Verification — API Sentinel 0.47.52

## Environment

- Linux x86_64, Python 3.13.5.
- Test and smoke-test targets are local fixtures and synthetic data; no external API targets were contacted.
- `pyproject.toml` and `api_sentinel.__version__` both report `0.47.52`.
- `python -m compileall -q *.py` passed.

## Test results

The project currently collects **802 tests**. Test modules were exercised in isolated pytest processes and named groups. The policy-redaction changes were rechecked together across Central Intelligence, field authorization, state-diff, and workflow modules: **203 passed**.

| Group | Passed | Skipped | Result |
|---|---:|---:|---|
| false-positive controls, text, IDs, validation, CLI | 109 | 0 | passed |
| engine and recheck flows | 51 | 0 | passed |
| authorization policy, identities, discovery, resources, calibration | 81 | 0 | passed |
| Central Intelligence | 96 | 0 | passed |
| response, OpenAPI, request safety, cleanup | 57 | 0 | passed |
| scope, outputs, local demos | 26 | 0 | passed; demo tests run separately |
| GraphQL and schema intelligence | 40 | 0 | passed |
| authentication and authorization intelligence | 53 | 0 | passed |
| extensions and dashboard | 51 | 2 | passed with environment skips |
| CI and performance | 62 | 0 | passed |
| security hardening and repository hygiene | 10 | 0 | passed |
| WebSocket | 39 | 0 | passed |
| field authorization, workflow, state diff, integration | 110 | 0 | passed |
| test-runner and matrix unit-test contracts | 15 | 0 | passed |

Totals across the isolated test runs: **800 passed, 2 skipped**. The two skips require host sandbox tools (Bubblewrap on Linux and Seatbelt on macOS). The monolithic `python tests/run_all.py` invocation exceeded the execution window during `test_stateful_recheck.py`; that module passed when run by itself and the engine group passed when run independently. The discovery test also passed by itself after a timeout in a multi-group sequence. No monolithic-runner pass is claimed.

## Synthetic authorization matrix

`python tests/authz_matrix/run_matrix.py --write` completed on local synthetic scenarios:

- 27 scenarios, 67 cases, 186 access checks, 805 local requests;
- 66 true positives, 92 true negatives, 0 false positives, 0 false negatives;
- 10 undetermined, 12 undecidable-flagged, 0 undecidable-silent, 6 needing input, 0 errors;
- 0 residual state (`residue=0`).

Matrix verdicts: 158 PASS, 0 FAIL, 28 NOT_DECIDED. Undetermined/needs-input cases remain explicitly undecided; they are not counted as confirmed passes or failures.

## Custom field-path redaction regression checks

- The field-catalog `redact_path` flag is optional and strictly boolean-validated. It controls visibility of the field name itself and is distinct from the field-value sensitivity classification.
- The current and baseline field catalogs are both consulted, so removing a previously enabled redaction does not re-expose the path in the same central report.
- Equal, ancestor, and descendant state-diff pointers overlapping a protected path are omitted.
- Valid evidence withheld by the policy increments `policy_sensitive_state_diffs_omitted`; malformed evidence remains counted as invalid rather than being mislabeled as policy-redacted.
- Disabling a prior path-redaction flag is classified as a security-regression policy change; enabling it is a review change.
- Regression tests cover Central JSON/HTML/SARIF, custom current and baseline paths, malformed evidence, JSON Pointer ancestry, and legacy field-catalog compatibility.

## Build and installed-wheel smoke test

- `python -m pip wheel --no-deps --no-build-isolation . -w /mnt/data/build04752`: passed; built `api_sentinel-0.47.52-py3-none-any.whl`.
- Installed the wheel in a fresh virtual environment without system site packages; `api-sentinel --version` reported `0.47.52`.
- Ran the installed CLI against local field-catalog fixtures and generated Central JSON, HTML, and SARIF reports.
- Verified that the custom example path marker `member_ref` was absent from all three report formats.
- The smoke command returned exit code `6`, which means the synthetic report contains findings requiring review; it is not a clean/no-findings result.

## Remaining acceptance work

- Termux installation, runtime, Android-specific compatibility, and filesystem behavior have not been validated.
- Bubblewrap and macOS Seatbelt plugin sandbox integrations were skipped because their host tools are unavailable in this environment.
- Custom path-name redaction is opt-in; applications must explicitly mark field-catalog entries with `redact_path: true`.
- The complete monolithic runner still needs a successful end-to-end execution in an environment with sufficient execution time.
