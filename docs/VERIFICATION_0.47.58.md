# Verification record — API Sentinel 0.47.58

## Feature verification

- HTTP 202 operation URL is resolved only from `Location`.
- Only same-origin HTTP/HTTPS URLs without embedded credentials or fragments may be polled; configured host allowlisting remains active.
- Polling uses GET only and is bounded to 1–10 polls with a 0–2 second interval.
- Poll requests share the global request budget, pacing, per-request timeout, and scan deadline.
- Pending, successful, and failed operation state values must be explicitly declared, unique, and mutually exclusive.
- Missing/unsafe `Location`, cross-origin `Location`, unknown or malformed status, partial response, transport failure, and poll exhaustion remain undetermined.
- The triggering POST is sent once and never replayed.
- A terminal operation state is not proof of an authorized state change; the owner's own resource read must still show the configured `expect` values.
- Operation status paths and query strings are redacted from request-trail entries.
- CLI integration verifies completion, reporting, one POST, two GET polls, and absence of opaque Location query values from the report.

## Test groups

All groups in `tests/run_all.py` were run individually. Counts below are per isolated group:

| Group | Passed | Skipped |
|---|---:|---:|
| false-positive | 109 | 0 |
| engine | 51 | 0 |
| authorization | 97 | 0 |
| central | 96 | 0 |
| response | 95 | 0 |
| outputs | 26 | 0 |
| intelligence | 40 | 0 |
| auth-intelligence | 53 | 0 |
| extensions | 51 | 2 |
| ci-performance | 66 | 0 |
| security-hardening | 11 | 0 |
| websocket | 39 | 0 |
| workflow | 110 | 0 |
| **Total** | **844** | **2** |

The two skipped extension isolation tests require OS sandbox facilities (Bubblewrap/Seatbelt) unavailable in this runtime. Counts are the sum of the isolated test groups, not a claim that a single uninterrupted all-groups pytest process was run.

## Synthetic authorization matrix

`python tests/authz_matrix/run_matrix.py` completed with:

- 28 scenarios, 69 cases, 198 access checks, 842 local requests.
- 70 true positives, 110 true negatives, 0 false positives, 0 false negatives.
- 18 undecided/needs-input cases; 0 errors; 0 residue.

This small synthetic corpus is not a real-world detection-rate claim.

## Packaging smoke test

- Wheel built successfully with version metadata `0.47.58`.
- Wheel contains `api_sentinel.py` and `binary_intelligence.py`; no `__pycache__` or `.pyc` entries.
- Wheel installed in a new virtual environment.
- `api-sentinel --version` returned `0.47.58`.
- Installed-wheel local HTTP smoke test completed operation polling with two GETs, one pre-supplied POST observation, and redacted the operation path/query in its trail record.
- Source ZIP and SHA-256 checksums were validated.

## Not claimed

- Termux/Android runtime validation has not yet been performed.
- Windows and macOS runtime validation has not been performed in this session.
- No production API was contacted; runtime integration tests use loopback fixtures only.
