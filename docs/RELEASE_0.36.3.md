# API Sentinel 0.36.3

## Report and CI workflow consistency

- Workflow Intelligence results are now rendered in HTML and Markdown as well as retained in JSON.
- Confirmed workflow-policy violations are included in SARIF 2.1.0 and GitLab Code Quality output without exporting resource IDs, principals, or raw state diffs.
- CI evaluation now fails on confirmed workflow violations at or above the configured severity and can route suspected, inconclusive, and unexpected-denial workflow results to human review.
- CI validates that the workflow confirmed count matches its finding records and rejects unsupported severity values rather than silently passing them.
- The SARIF artifact URI now references the generated JSON report filename; it no longer points to the identities file that may contain secret references.
- Standalone and live workflow analysis return the human-review exit code for suspected or inconclusive observations when no confirmed violation takes precedence.

## Validation

- Report/CI/workflow/CLI/compatibility/plugin focused suites: 111 passed, 2 skipped.
- The full `pytest -q` run timed out after reaching 48%; it is not claimed as a full-suite pass.
- Clean wheel build, installation into a fresh virtual environment, CLI version output (`0.36.3`), and module imports: passed.
- Hosted GitHub/GitLab integrations: not run in this environment.
- SARIF is checked structurally by local tests; official-schema validation and hosted code-scanning upload remain unverified.
