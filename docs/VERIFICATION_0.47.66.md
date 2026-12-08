# Verification record — API Sentinel 0.47.66

## Build environment

- Python: 3.13.5
- Wheel: built with `python -m pip wheel . --no-deps --no-build-isolation`.
- Install check: wheel installed into an isolated target directory; import reported `0.47.66` and both detached-receipt API functions were callable.
- Installed CLI: `python -m api_sentinel --version` reported `api-sentinel 0.47.66`.

## Automated test results

All 13 `tests/run_all.py` groups were run individually and completed. Their test totals were:

| Group | Passed | Skipped |
|---|---:|---:|
| false-positive | 109 | 0 |
| engine | 51 | 0 |
| authorization | 97 | 0 |
| central | 130 | 0 |
| response | 95 | 0 |
| outputs | 26 | 0 |
| intelligence | 40 | 0 |
| auth-intelligence | 62 | 0 |
| extensions | 51 | 2 |
| ci-performance | 66 | 0 |
| security-hardening | 11 | 0 |
| websocket | 39 | 0 |
| workflow | 110 | 0 |
| **Total** | **887** | **2** |

Pytest collection reported 889 test items. The two skips are the existing optional plugin sandbox tests. The synthetic authorization matrix also completed: 28 scenarios, 69 cases, 198 access decisions, 842 requests, zero errors or residue, and 180 PASS / 18 NOT_DECIDED verdicts.

A single invocation of `python tests/run_all.py` hit the execution time limit during the third group. The group itself completed successfully when run separately, as did every other group. Therefore this record reports the individually completed groups, not a successful monolithic invocation.

## Detached-receipt verification

- Focused Central/provenance set: 130 passed.
- Receipt API: valid report/receipt round trip passed.
- Adversarial integrity check: a changed report with its embedded finding hashes, chain, and report checksum recomputed was still rejected against the original detached receipt.
- Malformed receipts and unknown receipt fields were rejected.
- Installed-wheel smoke test: receipt export passed, verification returned exit code 0, and report tampering returned exit code 6 with `receipt_report_digest_mismatch`.
- CLI smoke test against the included authorization-matrix example generated a Central JSON report and receipt, then verified the pair successfully.

## Termux status

The user previously ran the 0.47.65 Central audit/integration checks on Termux with Python 3.14 and reported 125 passing tests. The new 0.47.66 detached-receipt tests have **not yet** been run on the user's Termux device. See `TERMUX_ACCEPTANCE_0.47.66.md` for the next device check.

## Integrity limitations

The receipt hashes are unkeyed. Keep the receipt separate from the report in a trusted location. It does not authenticate authorship, verify a digital signature, or prove evidence custody. A report containing findings can still return the CLI's existing `EXIT_UNDETERMINED` even when its integrity receipt is valid; receipt validity means only that the report matches the detached reference.
