# API Sentinel 0.36.4 — Acceptance Review

Review date: 2026-12-03

This review distinguishes implemented code, tests run during this pass, and remaining acceptance work. A module or CLI flag existing is not by itself evidence that a specification is complete.

| # | Agreed specification | Current evidence | Acceptance state |
|---:|---|---|---|
| 1 | Central analysis and relationship understanding | Core scanner plus separate schema, identity, authorization, workflow, field and state-diff analyzers exist. No single cross-domain reasoning engine has been demonstrated against the full acceptance model. | Partial — needs integrated end-to-end scenarios. |
| 2 | Multi-identity authorization | Authorization matrix, identity/resource fixtures, policy comparison, and authorization unit tests exist. The full 12-test matrix suite was not rerun to completion in this pass. | Partial — matrix and broader ownership/sharing coverage remain. |
| 3 | Workflow lifecycle and idempotency | Offline transition/role analysis exists. This version adds opt-in idempotency-key correlation, observed state-change detection, and conservative handling of incomplete evidence. Live mode never replays writes. | Partial — tests cover recorded evidence; external side effects and runtime retry behavior are not independently verified. |
| 4 | State comparison and evidence | Bounded before/after JSON diff filters sensitive paths; workflow and stateful recheck integrate resource, principal, operation, and state evidence. | Partial — end-to-end evidence chain and staging recheck acceptance need broader fixtures. |
| 5 | Sensitive field authorization | Separate field-policy analyzer and tests cover read/update grants, sensitive fields and read-only fields. | Implemented baseline; broaden role/resource combinations and verify runtime integrations. |
| 6 | REST, GraphQL, WebSocket and OpenAPI adapters | REST is handled by the active HTTP scanner; OpenAPI, GraphQL and WebSocket have separate offline analyzers. GraphQL analyzes supplied schema/operations; WebSocket analyzes local observations, not live sockets or frames. | Partial — live protocol parity is not claimed for GraphQL/WebSocket. |
| 7 | API version drift | OpenAPI comparison covers operations, security schemes/requirements, parameters, request/response and schema changes; authz/field policy comparisons also exist. Added regression tests for property requiredness/removal and request/response removals. | Partial — more nested/edge cases and a full regression matrix remain. |
| 8 | Confidence and false-positive reduction | Evidence calibration, explicit confirmation states, recheck handling, conservative inconclusive classifications, and false-positive tests exist. | Partial — measured accuracy must be refreshed on the complete current authorization corpus. |
| 9 | Safety and containment | Scope validation, bounded requests/input, redaction, cleanup controls, opt-in state-changing actions, and sandbox architecture/tests exist. | Partial — live Bubblewrap/Seatbelt isolation tests require supported hosts; not exercised here. |
| 10 | Modular architecture | Dedicated analysis modules exist for workflow, state diff, field authz, schema, GraphQL, WebSocket, auth, plugins, CI and performance. `api_sentinel.py` remains a large CLI/orchestration module. | Partial — avoid broad refactor until public interfaces and boundaries have dedicated compatibility tests. |
| 11 | Reports, evidence export and CI/CD | JSON/HTML/Markdown/SARIF and CI artifact/gate modules are present and covered by targeted tests. Specialized schema compatibility reports use their own CLI exit gate; generic CI evaluation is for integrity-sealed active-scan reports. | Partial — validate each output end-to-end and test evidence/history workflows as a single pipeline. |
| 12 | Quality assurance | 511 non-matrix tests collected: 509 passed and 2 skipped. The 2 skips are native sandbox integrations. The 12 matrix tests were not completed in this pass. Performance, safety, CLI and report tests were run in isolated groups. | Partial — finish matrix and platform-specific sandbox tests. |
| 13 | Ordered implementation phases | Core, authorization, workflow, evidence, protocol expansion and reporting modules are present in varying maturity. | In progress — complete phases against measurable exit criteria rather than treating module presence as completion. |
| 14 | Final acceptance criteria | Backward-compatibility, reproducibility, scope/safety, evidence, documented limitations and test gates are present in part. Some matrix/platform and protocol limitations remain. | Not yet accepted — maintain release/acceptance review until open items close. |

## Verification from this pass

- Non-matrix test files: 509 passed, 2 skipped, 511 collected.
- The workflow feature group passed: 14 field-authorization tests, 32 workflow tests, 8 state-diff tests, and 2 integration tests.
- The GraphQL/schema group passed: 7 GraphQL tests and 19 schema tests.
- WebSocket unit tests passed: 16.
- The offline idempotency example generated valid JSON with one replay showing no observed state change, zero replay violations, and no raw key in the report.
- The matrix file (`tests/test_matrix.py`, 12 cases) did not complete within the execution window. The 0.36.3 compatibility document records an earlier separate matrix run; this review does not count that as a new 0.36.4 execution.
- Two plugin integration tests skipped because Bubblewrap is not installed on the Linux host and macOS Seatbelt is unavailable.

## Remaining acceptance work

1. Run the complete synthetic authorization matrix under a suitable execution budget and review any behavior changes.
2. Run live plugin isolation integration tests on supported Linux/Bubblewrap and macOS/Seatbelt hosts.
3. Expand end-to-end checks that connect identities, permissions, workflow operations, before/after evidence, rechecks, and CI artifacts in one repeatable run.
4. Verify actual runtime REST behavior and retain the documented offline-only limits for GraphQL and WebSocket unless dedicated live adapters are separately specified.
5. Continue reducing the size of the CLI/orchestration module only behind compatibility tests; no broad refactor is included in this patch.

No claim is made that all 14 specifications are complete.

## Post-build evidence correction

A follow-up review found that sensitive fields were filtered from state diffs without marking the comparison incomplete when those fields changed. This could overstate evidence completeness during idempotency replay analysis. The state-diff engine now marks such comparisons incomplete without exposing sensitive paths or values, and workflow analysis ignores truncation markers as proof of a state change. Targeted regression validation passed 92 tests on Python 3.13.5. This closes that specific evidence-handling defect; it does not change the remaining acceptance states above or imply that all 14 specifications are complete.


## Follow-up: CI artifact fingerprint stability

GitLab Code Quality fingerprints previously included the absolute candidate index. Inserting an unrelated finding could therefore change fingerprints for otherwise unchanged findings and cause avoidable CI churn. Fingerprints now use the finding check, method, and a per-signature occurrence number. This keeps unrelated additions/reordering from shifting other fingerprints while retaining distinct fingerprints for duplicate findings. Regression coverage passed in the follow-up validation. This is a targeted CI artifact stability fix, not completion of the full reporting/CI acceptance item.


## Follow-up: referenced OpenAPI request-body drift

- Fixed compatibility comparison for OpenAPI operations whose `requestBody` uses a local `$ref` to `components/requestBodies`.
- The comparison now resolves the referenced request-body object before evaluating its `required` flag and request media schemas. Referenced schema changes are passed through the existing bounded schema comparator.
- Removing a referenced request body remains a breaking change; the regression test also verifies that removal does not create a spurious `request-body-now-required` result.
- Added two regression tests covering referenced schema/requiredness changes and referenced request-body removal.
- Targeted validation on Python 3.13: 88 passed across schema, authorization policy, field authorization, CI integration and output tests. The complete test suite was not run in this follow-up.
- This closes a specific OpenAPI `$ref` comparison gap; it does not establish complete API-drift acceptance or complete specification #7.
## Follow-up: field-authorization role-drift precision

- Principal role additions are security-regression findings only when the added role is referenced by a current field `read_roles` or `update_roles` grant. Roles with no field-level grants remain review items.
- Regression coverage verifies both cases.
- Targeted validation on Python 3.13: 78 tests passed across field authorization, authorization, intelligence integration, OpenAPI schema comparison, CI integration and output rendering. The complete suite was not run in this follow-up.
- This narrows false-positive classification in the field-policy drift model; it does not establish full authorization-matrix or end-to-end runtime acceptance.



## Follow-up: workflow evidence run isolation

- Added optional bounded `test_run_id` correlation to workflow observations. Resource sequence continuity and idempotency-key reuse are isolated per test run, avoiding false sequence gaps or false replay matches when separate runs reuse the same resource identifiers or keys.
- Existing documents without `test_run_id` retain the prior default correlation and report shape. Supplied run IDs are included in findings and observation evidence.
- Added regression tests for independent run sequences, idempotency-key isolation, and input bounds.
- This improves evidence correlation for specification #4 and workflow repeatability for #3; it does not authenticate run IDs or establish full end-to-end evidence acceptance.


## Follow-up: central intelligence orchestration (2026-12-04)

A first offline orchestration layer now runs the authentication, authorization, field-authorization, and workflow analyzers from one bounded JSON configuration. It unifies findings with engine provenance and correlates only exact shared principal/resource identifiers. The CLI exposes this as `--central-audit` with optional `--central-output`.

This closes part of the integration gap for specification 1, but does not establish a complete semantic model across all engines. Authentication findings without principal/resource identifiers remain uncorrelated; REST/GraphQL/WebSocket/OpenAPI and state-diff evidence are not yet all represented in this central run. Correlation is a review aid, not proof of causation or a vulnerability. Full-suite and end-to-end acceptance remain pending.


## Follow-up: central correlation run isolation

- Central Intelligence now includes an optional `test_run_id` in the correlation key whenever a finding supplies it. This prevents cross-run aggregation for reused principal/resource identifiers while preserving the prior behavior for reports that omit run identifiers.
- Correlation entries expose the run identifier and the limitations list documents the isolation behavior.
- Added a regression test with two test runs sharing the same principal/resource, confirming that only findings from the same run are grouped together.
- Targeted validation on Python 3.13: 66 tests passed across central intelligence, workflow, integration, stateful recheck, and validation-integrity suites. Full-suite acceptance remains pending.


## Follow-up: central state evidence and recheck integration (2026-12-04)

- Central Intelligence now carries forward workflow state-diff evidence only after validating the bounded value-free schema (maximum 128 changes, bounded paths, approved change/type labels, internally consistent counts). Invalid evidence is omitted and counted rather than copied into the unified report.
- The central report exposes counts for complete, incomplete, and invalid state diffs, plus explicitly supplied recheck outcomes. Absence of recheck metadata is not interpreted as successful verification.
- Regression tests cover valid/incomplete state evidence, malformed and oversized evidence, and raw-value non-disclosure.
- Targeted validation on Python 3.13: 118 tests passed across central intelligence, workflow, stateful/stateless recheck, validation integrity, CLI and report outputs. The full suite was not run.
- This closes a specific evidence-propagation gap in specification #1/#4; staging recheck, full cross-engine semantic reasoning, and end-to-end acceptance remain open.

## Follow-up: central context and evidence linking (2026-12-04)

- Cross-engine correlations now expose operation, field, and role dimensions grouped by originating engine. Distinct operations/fields remain distinguishable and are not automatically labeled contradictory, because different analyzers can legitimately inspect different dimensions.
- Each correlation now includes a bounded summary of validated state diffs and explicit recheck outcomes from that exact principal/resource/test-run group. This links evidence for review without claiming causality or treating a state change as proof of an authorization defect.
- Central context labels reject control characters, oversized values, and non-string objects. Tests cover engine-specific context preservation, evidence linkage, and omission of untrusted context values.
- Targeted validation on Python 3.13.5: 120 passed across central intelligence, workflow, integration, stateful/stateless recheck, validation integrity, CLI and output suites. The full suite and Termux validation remain pending.


## Follow-up: central evidence privacy and integrity (0.38.0)

- The central report boundary now independently filters sensitive JSON-pointer path segments in supplied state-diff evidence, including escaped segments. This protects the report even when analyzer reports are supplied independently of the local state-diff engine.
- Summary counters are checked against the retained change records, and `complete` must agree with `summary.truncated`; inconsistent evidence is rejected.
- Regression coverage includes credential/PII-like paths, escaped sensitive segments, forged summary counts, and inconsistent completion metadata.
- Targeted validation on Python 3.13: 133 tests passed. Full-suite, authorization matrix, native sandbox, and Termux acceptance remain pending.

## Follow-up: central cross-engine observation consistency (0.39.0)

- Correlations now compare explicit observed `allow`/`deny` outcomes only when principal, resource, test run, operation, field, and role all match across engines.
- Exact-context disagreements are surfaced as review signals with engine provenance. The central engine does not decide which source is correct and does not promote disagreement to a vulnerability finding.
- Missing dimensions are not wildcards, so broad resource-level observations are not compared against narrower field-level observations.
- Regression tests cover both exact-context disagreement and conservative abstention when dimensions are missing.
- Targeted validation is recorded in the 0.39.0 release result; full-suite, matrix, native sandbox, and Termux acceptance remain pending.


## Follow-up: central finding traceability and comparison coverage (0.40.0)

- Unified findings receive report-local IDs; correlations and conflict records refer to those IDs so review can trace aggregated signals to their originating findings.
- Observation consistency includes an explicit status and coverage counts. Missing semantic context is counted as insufficient evidence rather than silently appearing as agreement.
- Finding IDs are scoped to one report and are not stable identifiers across separate runs.
- Targeted validation is recorded in the 0.40.0 release result; full-suite, authorization matrix, native sandbox, and Termux acceptance remain pending.


## Follow-up: central comparison coverage and role normalization (0.41.0)

- Comparison coverage now counts only observations participating in an exact-context, multi-engine comparison. Context-complete observations without a counterpart are listed as unpaired rather than counted as compared.
- Correlations report complete/partial/no comparison coverage, compared observation counts, and report-local IDs for unpaired observations. Conflict records retain outcomes per engine.
- A single validated role in a `roles` array is accepted as an unambiguous role dimension; multi-role arrays remain non-comparable rather than being expanded into synthetic observations.
- Targeted regression validation: 129 passed on Python 3.13. Full-suite, matrix, native sandbox, and Termux acceptance remain pending.


## Follow-up: central engine summary boundary hardening (0.42.0)

- Engine `summary` objects are treated as untrusted report data and are no longer copied verbatim into the central output.
- Only bounded scalar metrics and one level of bounded scalar counters are retained; sensitive-looking keys, arbitrary objects, arrays, oversized values, control characters, and non-finite floats are omitted.
- This hardens report output and does not change the underlying engine findings or their classifications.
- Targeted validation: 131 tests passed across central intelligence, workflow, integration, recheck, validation integrity, CLI and report outputs. A four-adapter offline example run completed with five findings; no correlations were reported because the supplied examples did not share matching principal/resource identifiers.
- Full-suite, authorization matrix, native sandbox, cross-platform, and Termux acceptance remain pending.


## Follow-up: central observation input validation (0.43.0)

- Cross-engine decision observations are now type-checked before allow/deny membership tests. Malformed JSON arrays, objects, numbers, booleans, and null values remain non-comparable and cannot abort report generation.
- State-diff change kinds and before/after types are checked as strings before allowlist membership tests, rejecting malformed unhashable values safely.
- Regression coverage added for malformed decision observations and malformed state-diff enums.
- Targeted validation on Python 3.13.5: 133 passed across central intelligence, workflow, integration, recheck, validation integrity, CLI, and report outputs.
- Full-suite, authorization matrix, native sandbox, cross-platform, and Termux acceptance remain pending.
