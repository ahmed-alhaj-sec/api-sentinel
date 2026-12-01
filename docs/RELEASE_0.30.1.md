# API Sentinel 0.30.1 — Security & Reliability Hardening

This patch release addresses five issues found during a manual review of 0.30.0. It does not add active scanning behavior.

## Changes

- Report output now redacts URL user-info, credential-like query parameter values, and values stored under credential-named fields before hashes are sealed.
- Offline JSON input readers use bounded `limit + 1` reads rather than reading an untrusted file fully before checking its size.
- GitHub Job Summary renders only validated semantic-version strings and known report statuses.
- JWT expiry metadata rejects booleans, NaN, and positive/negative Infinity.
- Partial JSON records matching a strict subset of the owner's response are surfaced as undetermined review leads. Status-only and state-only 2xx views are also surfaced for manual review when they cannot be attributed to the requested resource.

## Verification results

- **379/379 unit tests passed** across 10 isolated test groups. Every test file passed when invoked through its group.
- Synthetic authorization matrix: 27 scenarios, 67 fixture cases, 186 access comparisons, 805 local fixture requests, zero residue. Outcomes: 66 TP, 92 TN, 0 FP, 0 FN, 10 UNDETERMINED, 12 UNDECIDABLE_FLAGGED, 0 UNDECIDABLE_SILENT, 6 NEEDS_INPUT, 0 ERROR.
- The S24 status-only case changed from a silent undecidable result to an undetermined manual-review result. The pinned baseline was deliberately updated, and a subsequent run matched it.

## Verification limits

A single invocation of the complete test runner exceeded the execution window in this environment; all 10 test groups were then run and passed separately, and the synthetic matrix passed separately. Passing tests do not prove complete vulnerability coverage. The report SHA-256 integrity digest is unkeyed and is not a digital signature. External Python plugins remain trusted code and are not sandboxed. Windows and macOS have not been verified in this patch release.
