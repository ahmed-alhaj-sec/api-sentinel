# API Sentinel 0.36.0 — Verification Record

Date: 2026-12-03

## Test results

- 501 tests collected.
- 499 passed; 2 skipped. The skipped cases require native OS sandbox facilities unavailable in this environment.
- Test modules were run in isolated processes. The single all-groups orchestration command exceeded the environment execution timeout; the test files not reached by that invocation were run individually and passed.
- Python 3.9 grammar compatibility test passed under the available Python 3.13.5 interpreter.
- Synthetic authorization regression matrix: 158 PASS, 0 FAIL, 28 NOT DECIDED; 0 fixture errors and 0 cleanup residue.

## Build and installed-package smoke tests

- Built `api_sentinel-0.36.0-py3-none-any.whl` using locally installed build tooling (`--no-build-isolation`).
- Installed the wheel into a clean target directory and verified imports and CLI version output.
- Executed the installed CLI against three local synthetic baseline/current pairs:
  - OpenAPI global authentication requirement removal: one security regression.
  - Authorization role/action grant expansion: one security regression.
  - Sensitive-field read-role expansion: one security regression.
- Each synthetic gate returned exit code `1` and wrote its JSON report as expected.

## Scope and limitations

All version-drift analyzers are offline and read local JSON documents only. They do not connect to an API, infer runtime enforcement, or prove that a deployed endpoint exposes or modifies a field. Ambiguous changes are review items. Validate important policy changes with authorized, controlled runtime observations.

The two skipped sandbox tests require platform-native containment facilities. Windows and macOS runtime behavior was not independently verified in this environment.
