# API Sentinel 0.46.7 — Verification Record

Date: 2026-12-04
Environment: Linux container, Python 3.13.5

## Change under test

The public report renderers now enforce redaction at their own library boundaries:

- `render_html(report)` redacts a copied report before interpolation.
- `render_markdown(report)` redacts a copied report before Markdown escaping.
- `render_sarif(report, artifact_uri)` redacts a copied report and the caller-provided artifact URI.
- The shared text sanitization path recognizes common self-identifying API-key formats and compact JWT strings, even when no credential label is present.
- Regression coverage confirms the three renderers do not expose synthetic opaque tokens/JWTs and do not mutate the caller's report object.

## Targeted regression group

```bash
python -m pytest -q \
  tests/test_security_hardening.py \
  tests/test_outputs.py \
  tests/test_engine.py \
  tests/test_central_intelligence.py
```

Result: **84 passed**.

## Repository test coverage

`pytest --collect-only` collected **579 tests** across 43 test modules. All modules were exercised in isolated groups to stay within the execution limit:

- Targeted renderer/security and core-report group: 84 passed.
- Authentication, authorization, policy, calibration, CI, cleanup, CLI, dashboard, discovery, field authorization and false-positive coverage group: 187 passed.
- GraphQL, identity, validation, input limits, integration, OpenAPI, performance, plugins, post-actions and recheck group: 117 passed, 2 skipped.
- Request safety, resource graph, response analysis/limits, schemas, scope, state diff, text bodies, validation integrity, WebSocket and workflow group: 187 passed.
- Test-runner regression module: 2 passed.

Aggregated result: **577 passed, 2 skipped**. The two skips are optional plugin-architecture tests. The test groups were all completed; they were not run as one uninterrupted pytest process.

## Additional checks

- `python -m compileall -q .` — passed.
- `python api_sentinel.py --version` — printed `api-sentinel 0.46.7`.
- `python -m pip wheel --no-deps --no-build-isolation . -w /mnt/data/build0467` — wheel build passed.
- Release ZIP archive integrity — verified after packaging.
- Termux acceptance on the user's device — pending.
- Independent Windows/macOS compatibility checks — pending.
