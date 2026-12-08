# API Sentinel 0.36.4

## Offline workflow idempotency evidence

- Workflow policies may declare `idempotent_operations`; observations may attach an `idempotency_key` for those operations.
- Replays are correlated by principal, resource, operation, and key. A second observed state change is reported as a confirmed `workflow-idempotency-violation`.
- A replay is recorded as `replay-no-observed-change` only when the before/after diff is complete and reports zero changed paths. This does not prove that external side effects or response bodies are identical.
- Raw idempotency keys are used only during local analysis and are not serialized into findings or reports.
- Live stateful scanning does not repeat writes; configuring replay checks in live workflow policy is rejected. Replay analysis is offline-only.
- Workflow CLI, JSON, HTML and Markdown outputs include bounded idempotency summary counters.
- Added a synthetic offline example and regression tests for replay success, repeated state change, incomplete evidence, missing keys, invalid declarations and live-mode refusal.
- Added OpenAPI diff regression coverage for schema property removal/requiredness, request and response removals, and security-scheme changes.

## Validation

- Non-matrix unit tests: **509 passed, 2 skipped** across 511 collected tests.
- The 12 authorization-matrix pytest cases were not completed in this validation pass; the matrix harness exceeded the available execution window. The prior 0.36.3 compatibility review records a separate completed matrix run, but that historical result is not represented as a new 0.36.4 run.
- The two skipped tests require Linux Bubblewrap and macOS Seatbelt integration environments, respectively.
- The offline idempotency example produced a valid JSON report, one no-observed-change replay, zero violations, and no serialized raw key.
- Full clean-wheel installation and version verification are recorded in the compatibility review for this build after packaging validation.

This is a patch-level implementation and verification update, not a claim that all 14 project acceptance specifications are complete. GraphQL and WebSocket remain offline adapters, the authorization matrix and native plugin sandbox integrations require their dedicated environments, and the core CLI/orchestration module remains a large module alongside the separate analysis engines.

## Evidence completeness correction (post-build review)

- A state diff that encounters a changed, added, or removed sensitive field now marks the comparison incomplete while keeping the sensitive field name, path, and value out of the evidence.
- Visible non-sensitive changes are still reported when a separate sensitive change makes the overall diff incomplete.
- Workflow idempotency analysis no longer treats a truncation marker as an observed resource change. A replay with only hidden/incomplete state evidence is classified as inconclusive rather than verified or confirmed as a violation.
- Regression coverage verifies changed/unchanged/added/removed sensitive fields, privacy preservation, and idempotency classification when a sensitive field changes during replay.
- Targeted validation on Python 3.13.5: 92 passed across state-diff, workflow, integration, recheck, validation-integrity, security-hardening, and test-runner tests.


### Workflow evidence run correlation

- Workflow observations may include an optional `test_run_id` (non-empty, at most 128 characters) to identify a distinct test execution.
- Resource-state sequence checks and idempotency-key correlation are now scoped to that run, preventing separate executions that reuse resource identifiers or idempotency keys from being stitched together.
- Omitting `test_run_id` preserves the existing `default` correlation behavior and existing report shape. When supplied, the run identifier is included in corresponding observation and finding evidence.
- This is offline evidence correlation only; it does not create or authenticate run identifiers.
