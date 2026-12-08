# Verification record — API Sentinel 0.47.67

## Automated tests

All 13 isolated groups in `tests/run_all.py` completed individually. Totals:

| Group | Passed | Skipped |
|---|---:|---:|
| false-positive | 109 | 0 |
| engine | 51 | 0 |
| authorization | 97 | 0 |
| central | 134 | 0 |
| response | 95 | 0 |
| outputs | 26 | 0 |
| intelligence | 40 | 0 |
| auth-intelligence | 62 | 0 |
| extensions | 51 | 2 |
| ci-performance | 66 | 0 |
| security-hardening | 11 | 0 |
| websocket | 39 | 0 |
| workflow | 110 | 0 |
| **Total** | **891** | **2** |

The 2 skips are optional plugin sandbox tests. The single-process `python tests/run_all.py` command exceeded the execution environment's time limit during the authorization group. Each of the 13 groups was subsequently run separately and completed successfully; do not report the timed-out monolithic invocation as a pass.

## Central / receipt regression coverage

- Focused Central set: 134 passed.
- Regression verifies that central sensitive-field redaction occurs before derived checksums are refreshed and before the detached receipt is created.
- Invalid provenance is not repaired by redaction: the CLI refreshes checksums only if the pre-redaction report passed its audit.
- V1 unkeyed receipts still verify under the legacy flow.
- V2 HMAC-SHA256 receipt creation and verification pass with the correct key; missing key and wrong key are rejected; short keys are refused.
- CLI HMAC key is read from an environment variable, not a command-line value. Tests verify HMAC success, wrong-key exit code 6, and that key bytes are not written into the receipt.

## Synthetic authorization matrix

`python tests/authz_matrix/run_matrix.py --write` completed:

- 28 scenarios; 69 cases; 198 access decisions; 842 requests.
- 0 errors; 0 residual test resources.
- 180 PASS, 18 NOT_DECIDED; 0 FAIL.

## Build and installed-wheel smoke test

- Build Python: 3.13.5.
- Wheel built with `python -m pip wheel . --no-deps --no-build-isolation`.
- Wheel installed into an isolated target directory.
- Installed CLI returned `api-sentinel 0.47.67`.
- Installed-wheel smoke test exported a v2 HMAC receipt, verified it with the correct key (exit 0), and rejected a different key with `receipt_hmac_mismatch` (exit 6).
- `python -m compileall -q .` completed without errors.

## Termux status

The user previously reported 125 passing tests on Python 3.14 / Termux for the 0.47.65 Central audit path. The 0.47.67 changes have not yet been run on the user's Termux device. Follow `TERMUX_ACCEPTANCE_0.47.67.md` for the device-side Central and HMAC checks.

## Security limits

A v1 receipt is unkeyed and only detects changes relative to a separately retained trusted receipt. A v2 HMAC proves possession of the shared key; it does not identify a person, provide non-repudiation, prove evidence custody, validate a vulnerability, or demonstrate that an API is secure. Protect report, receipt, and HMAC key independently.
