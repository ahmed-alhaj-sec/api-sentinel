# API Sentinel 0.46.7 — Report Renderer Redaction Boundaries

This update closes a gap for callers that use API Sentinel's Python report-rendering functions directly instead of going through the CLI.

## Changes

- HTML, Markdown, and SARIF renderers now redact reports at their public entry points.
- SARIF artifact paths are also sanitized.
- Unlabelled common API-key formats and compact JWTs are scrubbed from exported report text.
- Rendering operates on a sanitized copy and leaves the caller's original report object unchanged.

## Verification

All 579 collected tests were exercised in isolated groups: 577 passed and 2 optional plugin tests were skipped. Termux device acceptance and independent Windows/macOS checks remain pending.

See `VERIFICATION_0.46.7.md` for commands and detailed results.
