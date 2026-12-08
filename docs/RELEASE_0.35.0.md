# API Sentinel 0.35.0 — Confirmation-State and Confidence Guardrails

Date: 2026-12-03

## Summary

This release closes a report-classification gap that could allow a BOLA finding to be categorized as confirmed solely
because its `check` field named a BOLA check, even when the finding status was unresolved or required manual review.

## Changes

- Only findings with a BOLA check and explicit `status: confirmed` are categorized as confirmed.
- BOLA findings marked `needs_input`, `needs_manual_confirmation`, `not_reproduced`, `not_rechecked`, or
  `second_pass_only` are categorized as undetermined.
- Report calibration forcibly converts stale confirmed findings with non-reproducing or incomplete second-pass metadata
  into `authorization-undetermined` with `status: needs_input`, `severity: info`, `confidence: low`, and score `0`.
- The report keeps `original_check` and a structured `confirmation_downgrade` reason for traceability.
- Calibration is applied to report copies; raw engine findings are not mutated by report construction.
- JSON, HTML, Markdown, SARIF, severity/confidence summaries, and validation use the same confirmation gate.

## Verification

All test files registered in `tests/run_all.py` were run in their isolated groups or individually after group-level
runtime limits. Result: 484 passed, 2 skipped. The skipped tests require OS sandbox backends that are unavailable in
the current environment. Python compilation and clean wheel installation checks were also performed.

The synthetic authorization matrix and other previously documented environment-specific checks are not used here as
proof of real-world target behavior. A confirmed result remains a lead supported by the configured evidence rules,
not a substitute for analyst validation.
