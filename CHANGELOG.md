# Changelog

## 0.31.1 — 2026-12-01 — External Plugin Sandbox Hardening

- Corrected Bubblewrap namespace setup: explicitly create the user namespace before disabling further user-namespace creation; removed the assert-only option that did not establish the restriction itself.
- Added an explicit read-only plugin-distribution root argument to the isolated worker, avoiding reliance on inherited `PYTHONPATH` or ambient environment configuration.
- The parent now resolves and validates the selected entry-point module/attribute from metadata and passes only that target to the worker; the worker no longer rescans all installed entry points before importing the selected plugin.
- Extended the Linux seccomp policy to deny additional socket/message and namespace syscalls, while retaining thread creation needed by Python libraries.
- Fixed the macOS result channel to reside under the dedicated writable work directory and explicitly allowed `/dev/null` I/O required by redirected standard streams.
- Added live integration tests for host-file denial, network and process restrictions, workspace writes, plugin crashes, and hard timeouts on Linux/Bubblewrap and macOS/Seatbelt. These tests skip when their native backend is unavailable.
- Linux seccomp probe and plugin unit tests pass in the available Linux/Python 3.13.5 host. Live Bubblewrap and macOS Seatbelt containment remain release blockers because Bubblewrap is absent and no macOS runner is available in this session.

## 0.31.0 — 2026-11-30 — Sandbox, CI and Scale Hardening

- External plugin execution is now delegated to a separate interpreter and requires an OS sandbox: bubblewrap on Linux or Seatbelt on macOS. Plugin imports are never performed in the parent process; sandbox absence, unsupported platforms, execution errors and timeouts fail closed. No unsandboxed fallback is provided.
- Added sandbox execution limits for wall-clock time, CPU, address space, file size and open descriptors where the operating system exposes those controls. Plugin stdin/stdout are bounded JSON channels; plugin console output is discarded.
- Replaced the GitLab and GitHub CI examples' quoted heredoc identity files with a shared JSON generator that reads protected secrets from environment variables, escapes them correctly, writes atomically, and applies owner-only POSIX permissions. GitLab is restricted to protected refs.
- Added cursor-based dashboard paging (up to 100 reports per page), bounded per-report finding summaries, total-file counts and a Load More interface. A request processes one page without accumulating prior-page filenames.
- Added a Python 3.9–3.13 compatibility workflow for Ubuntu and macOS plus a local Python 3.9 grammar check. Hosted workflow runs remain the source of truth for actual interpreter/platform support.
- Expanded regression tests for sandbox opt-in/fail-closed behavior, secret JSON serialization, GitHub/GitLab example wiring and report pagination.

## 0.30.2 — 2026-11-30 — Input Guardrails & Plugin Consent

- Added a shared bounded JSON-object loader for primary OpenAPI, identities, authorization-policy and post-action inputs. Files are read with a strict limit-plus-one cap before parsing; duplicate keys and non-standard numeric constants are rejected.
- Set explicit limits: OpenAPI 16 MiB, identities 8 MiB, authorization policy 1 MiB and post-actions 1 MiB.
- Blocked third-party plugin loading by default. External entry-point metadata may still be listed, but plugin code is not imported unless the operator passes `--allow-unsafe-plugins` after reviewing the source. The flag is an explicit trust acknowledgement, not a sandbox; enabled plugins still inherit the process permissions.
- Replaced pairwise duplicate identity/action scans with hash-indexed lookups. A local Python 3.13.5/Linux run loaded 10,000 synthetic identities (916,686-byte JSON file) in 0.1152 seconds. This is an environment-specific measurement, not a cross-platform guarantee.
- Added regression tests for size caps, duplicate/non-standard JSON rejection, plugin opt-in enforcement, and 10,000-identity loading.
- macOS, Python 3.9, Windows, and real hosted CI workflows remain outside this release's verified matrix.

## 0.30.1 — 2026-11-30 — Security & Reliability Hardening

- Extended recursive report redaction to scrub URL user-info, credential-like query parameters, and credential-named fields before integrity sealing and serialization.
- Replaced unbounded `read_bytes()` calls in offline analyzers, plugin input, CI policy and report loading with limit-plus-one bounded reads.
- Hardened GitHub Job Summary rendering by validating version tokens and restricting report status to known values.
- Rejected non-finite JWT `exp` values (NaN and Infinity) as invalid NumericDate metadata.
- Surfaced matching partial-record subsets as undetermined authorization review leads instead of silently ignoring them.
- Added regression coverage for all five review findings; 379 unit tests passed across 10 isolated groups.
- Replayed the synthetic authorization matrix: zero FP/FN/ERROR, and the prior silent S24 partial-status case now produces an undetermined review result.

## 0.30.0 — 2026-11-30 — Stable Release

- Promoted the 0.29.0 feature set to the first stable release after release-gate review.
- Froze the report schema at version 5 for this release; schema 3 and 4 validation compatibility remains covered by regression tests.
- Froze the plugin contract at API version 1.0. External plugins remain trusted Python code and are not sandboxed.
- No new active-scan behaviour was added in the stable cut; this release focuses on verified packaging, regression coverage, and release documentation.
- Verified 371 unit tests across nine isolated test groups and replayed the synthetic authorization matrix (186 accesses, 805 fixture requests, zero FP/FN, zero cleanup residue).
- Verified source compilation, the command-line version, wheel installation in a clean virtual environment, installed-module imports, and a built-in plugin smoke test. Offline analyzer CLI behaviour is covered by its dedicated regression groups.
- Platform verification for Windows and macOS remains outside this release's tested matrix.

## 0.29.0 — 2026-11-30

- Added workload estimation and a configurable preflight budget for distinct authorization matrix comparisons (`--max-matrix-checks`), checked before matrix requests and again after bounded discovery.
- Deduplicated repeated resource IDs per owner so duplicate declarations do not multiply HTTP requests or findings.
- Added opt-in privacy-preserving performance telemetry for wall/CPU time, request counts, estimated matrix size and throughput; telemetry omits target and identity details.
- Changed dashboard report selection to bounded-memory top-N selection so very large report directories do not require materializing and sorting every directory entry.

## 0.28.0 — 2026-11-30

- Added offline CI quality-gate evaluation for previously saved, schema- and integrity-validated JSON reports.
- Added strict versioned JSON policy controls for severity thresholds, undetermined/incomplete/residue handling and minimum access-pair coverage.
- Added GitHub Job Summary Markdown, GitLab Code Quality JSON and generic JSON gate artifacts with endpoint/evidence redaction.
- Added example manual-only GitHub Actions and GitLab CI configurations and extended the composite GitHub Action with matrix-work and performance-output controls.

## 0.27.0 — 2026-11-30

- Added a read-only local dashboard for validated API Sentinel JSON reports, with aggregate metrics and limited finding labels.
- Dashboard binds exclusively to 127.0.0.1, exposes fixed GET endpoints only, uses a restrictive Content Security Policy, and does not serve arbitrary files or mutate reports.
- Report loading is bounded by file count and size; invalid or unsupported reports are skipped and counted.

## 0.26.0 — 2026-11-30

- Added a versioned Python plugin contract using the `api_sentinel.plugins` entry-point group and a built-in `report-overview` example plugin.
- External plugins are not imported when listing; they are loaded only after explicit `--plugin-run` selection.
- Added bounded JSON plugin input/output, duplicate-key rejection, API-version and manifest validation, and isolated plugin errors.
- Documented that third-party plugins are trusted Python code and are not sandboxed.

## 0.25.0 — 2026-11-30

- Added Authentication Intelligence (0.24.0): offline review of OpenAPI/Swagger security schemes and saved HTTP observations, including effective operation security, risky scheme placement, legacy OAuth flows, authentication-cookie flags, credential-like query parameter names, cache-policy hints and selected response headers.
- Authentication reports never include credential, cookie, or query-string values; static and capture-based observations are review signals, not proof of a live vulnerability.
- Added Authorization Deep Analysis (0.25.0): explicit role/resource/action policy evaluation, full matrix generation, observed allow/deny/unknown comparison, unexpected-allow and unexpected-deny signals, and honest coverage gaps.
- New analysis modes are offline-only, have dedicated JSON output flags, refuse to mix with network scanning or credentials, and require explicit observation outcomes rather than inferring authorization from HTTP status codes.
- Added regression tests for schema edge cases, secret redaction, cookie flags, policy validation, matrix coverage and CLI mode isolation.

## 0.23.0 — 2026-11-30

- Added API Schema Intelligence for offline OpenAPI 3.x and Swagger 2.0 JSON auditing: path/parameter consistency, operation IDs, responses, local references, security-scheme references and schema review heuristics.
- Added schema compatibility comparison for removed/added operations, parameters, response codes, schema components and properties; breaking changes return exit code 1 for CI gating.
- External `$ref` documents are recorded but never fetched; potentially sensitive fields and missing schema bounds are review notes, not vulnerability claims.
- Added separate offline CLI entry points and JSON reports; these modes cannot be combined with active scanning or credentials.

## 0.22.0 — 2026-11-30

- Added GraphQL Intelligence for local SDL schemas and introspection JSON, with optional operation-document analysis.
- Added static checks for unknown fields/arguments, missing required arguments, selection-set rules and fragment references/cycles, plus depth/field metrics and sensitive-name review notes.
- GraphQL analysis is offline: it does not send introspection requests or execute queries. Introspection references and mutations are not treated as confirmed vulnerabilities.

## 0.21.0 — 2026-11-30

- Added planned/tested/unrun owner-resource-accessor pair counts and an access-pair coverage percentage to reports.
- Added owner-baseline attempted/succeeded/failed/not-run counts, request counts by kind and logged response status buckets.
- Added schema 5 coverage validation while retaining schema 3 (0.17.0) and schema 4 (0.19.0) report compatibility.
- Updated console, HTML and Markdown summaries to surface coverage gaps without exposing per-resource identifiers in aggregate sections.

## 0.20.0 — 2026-11-30

- Added conservative normalization for explicitly named request-scoped fields (CSRF/XSRF tokens, nonce, request/trace/correlation IDs and request/response timestamps); generic business timestamps such as `updated_at` are preserved.
- Downgraded high-similarity text responses that differ outside known request-scoped fields to undetermined manual review rather than automatically confirming them.
- Changed list-response judging to inspect the requested item and require owner-specific corroboration; whole-list equality alone is no longer treated as a confirmed disclosure.
- Fixed the test runner to delegate to pytest, which is required by the repository's fixture-based tests.

## 0.19.0 — 2026-11-30

- Added per-finding SHA-256 evidence fingerprints and a whole-report integrity digest after environment-secret redaction.
- Added an explicit integrity scope and canonicalization identifier; documentation clarifies that unkeyed hashes are not signatures or proof of origin.
- Added offline report validation for schema, finding categories, summary counts, severity/confidence totals and integrity hashes.
- Added bounded strict JSON loading (32 MiB maximum, duplicate-key and non-standard-number rejection).
- Added report comparison for new, resolved, changed and unchanged findings; new findings return exit code 1 for CI regression gating.
- Bumped JSON report schema to version 4 while retaining schema 3 validation compatibility.

## 0.18.0 — 2026-11-30

- Added a local Validation & Regression Lab entry point using `--validate-report` and `--compare-report`; it does not contact the target.
- Added structural checks that recompute category and severity/confidence summaries from findings rather than trusting report totals.
- Added regression tests for tampering, stale summaries, duplicate JSON keys, legacy reports and comparison outcomes.

## 0.17.0 — 2026-11-30

- Added conservative severity calibration: automated single-resource BOLA evidence is capped at High; Critical is not inferred without analyst-validated business impact and blast-radius context.
- Separated severity from confidence. Findings without a reproduced second pass are capped at Medium confidence and a 70-point heuristic evidence score; a reproduced result may retain High confidence.
- Added per-finding severity/confidence rationale, impact limitations, critical-escalation evidence requirements, severity/confidence summaries and calibration model metadata. JSON report schema is now version 3.
- Clarified that the numeric evidence score is not CVSS and is not a business-impact score.
- Added a copy-ready Markdown report output and included Markdown in `--report-dir`; output values from the API are escaped.
- Enriched HTML and SARIF outputs with calibration context and regression tests for severity ceilings, score semantics, confidence caps, report consistency and Markdown escaping.

## 0.16.0 — 2026-11-30

- Added bounded response-format detection for PDF, common images, archives, Office files, audio and video using MIME types and file signatures.
- Added bounded PNG/GIF/BMP/WebP dimension extraction from header bytes only; no image decoding, OCR or file extraction is performed.
- Added bounded gzip/deflate decoding with the same decompressed-size cap; unsupported or malformed encodings are not parsed as JSON/text.
- Added SHA-256 fingerprints for complete response bodies; reports expose only a short digest prefix, media kind, detected format, decoded size and image dimensions.
- Owner/accessor binary responses can now be compared. Byte-identical binary responses create an undetermined manual-review signal, never an automatic confirmed BOLA finding.
- Added `--max-response-bytes` (default 2 MiB, hard ceiling 16 MiB) and matching GitHub Action input.
- Added regression tests for signatures, dimensions, compressed JSON, decompression limits, unsupported encodings and binary comparison.

## 0.15.0 — 2026-11-30

- Added one run-wide HTTP request budget with a hard request cap, global pacing and a wall-clock deadline.
- Same-origin redirects count as separate outbound requests; redirects share the same budget and rate limit.
- Per-request socket timeouts are capped by the remaining scan time; bounded response reads check the deadline between chunks.
- Stateful scans reserve part of the hard cap for cleanup and post-delete verification. Cleanup requests remain inside the same hard cap.
- Request-budget stops exit as incomplete and write a partial JSON report with exact request counts and retained cleanup-residue findings.
- Added regression tests for hard caps, cleanup reserves, global pacing, slow responses, redirects and CLI budget aborts.

## 0.14.0 — 2026-11-30

- Resource discovery follows bounded same-origin pagination from RFC-style `Link` headers and common URL-valued JSON next-link fields. The per-identity default is five pages and the configurable maximum is 25.
- Added support for common nested list envelopes and OData `value` collections; ambiguous competing arrays are refused rather than guessed.
- Partial discovery is reported as incomplete when a page fails, is truncated, loops, exceeds the configured limit, exposes only an opaque cursor, or contains items without recognised IDs.
- Stateful creation now accepts a recognised JSON resource ID or a validated same-origin `Location` header identifying exactly one child resource.
- Added regression tests for pagination, cursor abstention, cross-origin-link rejection, partial discovery, and Location-only creation.

## 0.13.0 — 2026-11-30

- Added an optional, explicit read-authorization policy for owner, public, shared-with and role-based access.
- Added identity roles to the identities configuration and strict policy schema validation.
- Policy decisions suppress evidence only when access is explicitly allowed; missing or contradictory policy evidence
  is downgraded to undetermined rather than treated as a confirmed authorization violation.
- Policy use requires configured principal IDs and identity-verification preflight. It governs read-only matrix checks;
  stateful write checks remain separate.

## 0.12.0 — 2026-11-30

- Added an optional identity-independence preflight using a read-only identity endpoint. Each configured identity must
  resolve to its own unique `principal_id`; failures stop the authorization scan before matrix requests begin.
- Added optional `--principal-owner-field` binding so a verified principal ID is checked against the matching owner field
  on resource records. Contradictory owner evidence is classified as undetermined.
- Identity-check request trails record match status only, not principal values.
- Hardened JSON handling against recursion errors in the safe response parser.
- Added CLI, identity-preflight, and owner-field regression tests.
- Replayed the 67-case/186-access regression matrix: no changes from the pinned outcome baseline, no fixture/tool errors,
  and no cleanup residue.

## 0.11.0

- Bounded HTTP response reads, bounded JSON-shape traversal, strengthened cleanup verification, validated identity
  configuration, and removed the secret-bearing pull-request workflow trigger.
