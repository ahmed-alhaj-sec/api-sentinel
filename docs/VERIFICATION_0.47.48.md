# Verification — API Sentinel 0.47.48

## Change under test

Central Intelligence now accepts `workflow_baseline` alongside `workflow`. It compares offline policy snapshots and normalizes state-transition additions, role-grant additions/removals, state catalog changes, `state_field` changes, and idempotent-operation declaration changes into the central findings stream.

## Targeted automated tests

- `python tests/run_all.py --group central`: 91 passed.
- `python tests/run_all.py --group workflow`: 29 field-authorization tests, 51 workflow tests, 15 state-diff tests, and 3 integration tests passed (98 total).
- `python -m pytest -q tests/test_repository_hygiene.py tests/test_python_compatibility.py`: 2 passed.
- Direct combined run of `tests/test_workflow_intelligence.py` and `tests/test_central_intelligence.py`: 142 passed.
- `python -m compileall -q .`: passed.

These are targeted groups for the changed integration and adjacent acceptance controls. The complete repository test workflow and synthetic authorization matrix were not run for this release.

## Packaging and smoke test

- `python -m pip wheel . --no-deps --no-build-isolation -w /mnt/data/build04748`: succeeded.
- Installed the wheel into a new virtual environment and verified `api-sentinel --version` prints `api-sentinel 0.47.48`.
- Ran the installed CLI using the local `workflow-audit.json` and `workflow-policy-baseline.json` examples. JSON, HTML, and SARIF outputs were created. The report contained workflow-policy drift findings, and SARIF retained `protocol_scope: workflow-policy` and error-level review-lead severity.
- The smoke-test CLI returned exit code `6` (undetermined/review required); this is not a clean-pass assertion and does not claim runtime vulnerability confirmation.
- ZIP integrity test passed; the archive contains 249 files.

## Outstanding acceptance

The complete test suite and synthetic authorization matrix, Termux runtime acceptance, and independent Windows/macOS checks remain outstanding. Workflow-policy comparison is offline and compares declared policy snapshots only; it does not prove that a deployed API enforces either snapshot.
