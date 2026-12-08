## 0.47.68 — HMAC receipt key-ID pinning

- Added optional expected-key-ID pinning when verifying HMAC-authenticated detached receipts, so operators can reject a valid receipt that identifies an unexpected key slot during key rotation or multi-environment operations.
- Added CLI option `--central-receipt-expected-key-id`; it is available only with offline receipt verification and an HMAC key environment variable.
- Legacy unkeyed receipts remain verifiable by default, but cannot satisfy an explicitly requested HMAC key-ID pin.
- Added API and CLI regression tests for matching IDs, mismatched IDs, and legacy receipts under a key-ID requirement.

## 0.47.67 — Redaction-safe receipts and optional HMAC authentication

- Fixed Central CLI export ordering: sensitive data is redacted first, then normalized-finding, ordered-chain, and report checksums are refreshed for the exact safe report written to disk.
- Existing invalid provenance is never silently repaired during redaction; only a report that passes its pre-redaction audit may have derived checksums refreshed.
- Added receipt v2 with optional HMAC-SHA256 authentication and constant-time MAC comparison. HMAC keys are read from a named environment variable, must contain at least 32 UTF-8 bytes, and never appear in CLI arguments or generated receipts.
- Retained receipt v1 verification for backward compatibility. V2 verification requires the same shared key; missing or incorrect keys return an undetermined verification result.
- Added regression tests for redaction-safe export, valid/invalid HMAC keys, missing-key behavior, wrong-key rejection, CLI environment-variable handling, and legacy receipt compatibility.

## 0.47.66 — Detached Central Intelligence integrity receipts

- Added detached JSON integrity receipts containing the central report SHA-256, ordered finding-chain head, finding count, receipt format/version, and tool version.
- Receipt creation is permitted only when the report's live metadata, finding checksums, report checksum, and ordered finding chain pass validation.
- Added offline receipt verification against a saved Central Intelligence JSON report. A separately retained receipt detects later edits even when an editor recomputes the unkeyed hashes embedded inside the report.
- Added `--central-receipt-output` (requires `--central-output`) and standalone `--verify-central-receipt REPORT --central-receipt FILE` CLI flows.
- Receipts contain digests and bounded metadata only. They are unkeyed anchors, not digital signatures, authorship proof, or evidence-custody guarantees; store them separately in a trusted location.
- Added regression tests for round-trip verification, rehashed tampering, malformed receipts, and CLI export/verification.

## 0.47.65 — Ordered finding provenance chain

- Added a version-4 ordered SHA-256 chain over normalized Central Intelligence findings. Every record binds its position, normalized finding digest, and previous chain digest; the report carries the chain record count and head digest.
- The live provenance audit detects missing, inserted, removed, reordered, or modified chain records and validates that each link corresponds to the current finding stream.
- Exposed finding-chain status and record count in HTML, SARIF, and the central CLI. Version-3 reports remain supported without requiring a chain.
- The complete report checksum also covers the ordered chain. Documentation reiterates that unkeyed checksums/chains detect changes only while the original reference remains trusted; they are not signatures or authorship proof.
- Added tests for valid chains, record removal, finding reordering, broken links, missing chains, v3 compatibility, and renderer/CLI exposure.

## 0.47.64 — Central report integrity checksum

- Added `central_report_sha256`, a recomputable checksum over the complete Central Intelligence payload, including findings, correlations, summaries, source-report metadata, resource-graph metadata, and limitations.
- The report checksum excludes only its own field and the derived `provenance_integrity` summary to avoid circular hashing; the summary is recalculated by HTML/SARIF rendering.
- Version-3 provenance audits detect missing, malformed, or mismatched report checksums and mark the report `review_required`.
- The central CLI now returns `EXIT_UNDETERMINED` when provenance integrity needs review, even when the report contains no findings.
- Legacy reports without a report checksum remain readable and are marked `not_available` rather than being rejected.
- Added regression tests for report-payload tampering, missing checksums, renderer refresh, and CLI exit behavior.

## 0.47.63 — Normalized finding integrity checks

- Added `central_finding_sha256`, a deterministic checksum over each completed normalized Central Intelligence finding. The audit recomputes it to detect changes made after normalization.
- Kept source-row and normalized-finding checks distinct: raw source rows remain unavailable for recomputation, and the normalized checksum is unkeyed, not a digital signature or proof of authorship.
- Added explicit `pass` / `review_required` status and bounded issue samples (maximum 100 records) with an accurate total and omitted-record count.
- Exposed normalized-finding checksums in HTML and SARIF, and integrity status/counts in HTML, SARIF, and CLI summaries.
- Added regression tests for post-normalization tampering and issue-record bounds.
- Fixed `tests/run_all.py` so its Central group includes both provenance audit and integration test modules.

## 0.47.62 — Integrated central provenance integrity

- Runs provenance metadata validation automatically on every newly generated Central Intelligence report.
- Adds a value-free `provenance_integrity` summary to central JSON, with checked/valid/invalid counts and issue codes; incomplete legacy-style engine metadata is reported for review rather than causing findings to be discarded.
- Shows the integrity counts in the HTML report, SARIF run properties, and CLI summary.
- Explicitly states that this is metadata consistency checking, not raw-row hash recomputation, digital-signature verification, authorship authentication, or evidence-custody proof.
- Adds integration and export regression coverage while preserving compatibility for rendering older reports that do not contain the new summary.

## 0.47.61 — Central provenance integrity audit

- Added `validate_provenance_integrity` to audit normalized finding metadata for missing/malformed SHA-256 digests, invalid source indices, conflicting report digests per engine, and duplicate report-local source locators.
- Returns bounded, value-free issue codes and counts; does not claim to recompute row hashes, authenticate authorship, or replace signed evidence custody.
- Added regression coverage for valid metadata, malformed fields, duplicate locators, and inconsistent engine snapshots.

## 0.47.60 — Row-level Central Intelligence evidence fingerprints

- Added `source_finding_sha256` to each normalized central finding, computed from the exact raw analyzer finding using deterministic, key-sorted JSON encoding.
- Preserved the existing `source_report_sha256` and zero-based `source_finding_index`; together, engine name, report digest and index remain the exact locator when a source report contains duplicate identical finding rows.
- Exposed the row digest in Central Intelligence HTML and SARIF exports without including raw source finding objects or local file paths.
- Documented that content hashes support content identity and traceability but do not authenticate authorship or replace evidence custody controls.

## 0.47.59 — Offline CORS policy review for HTTP observations

- Added value-free CORS metadata to Authentication Intelligence for saved HTTP observations.
- Reviews a captured `Origin` against `Access-Control-Allow-Origin`, identifies wildcard/credential incompatibility, and flags multiple allowed-origin values and observed `null` origins for review.
- Reviews OPTIONS preflight method and requested-header allowlists, including explicit Authorization handling and credential-aware wildcard semantics.
- Adds an informational `Vary: Origin` signal for exact origin matches without that cache variation header.
- Does not include origin values, requested header names, credentials, or cookie values in reports. A single capture does not prove arbitrary-origin reflection or data exposure.
- Added regression tests for wildcard combinations, preflight rules, case normalization, origin redaction, null origins, and missing Vary metadata.


## 0.47.58 — Bounded HTTP 202 operation tracking

- Added opt-in `async_operation` policy for declared state-changing POST actions.
- A POST is still sent once; only a same-origin `Location` operation resource may be polled, using GET.
- Polling is bounded to 1–10 requests and a 0–2 second interval, and shares the scan request budget/deadline.
- Operation states must be explicitly configured as pending, success, or failure values. Unknown/malformed states, missing Location, cross-origin Location, partial status responses, and polling exhaustion remain undetermined.
- The owner-side resource read remains the source of truth for the expected state change; HTTP 202 or an operation-completed marker alone is never treated as proof.
- Operation URL query strings are omitted from trail entries to avoid persisting opaque tokens.
- Added tests for success, failure, pending timeout, malformed/unknown status, missing/cross-origin Location, strict configuration, and CLI reporting without POST replay.

## 0.47.57 — Explicit POST Response-Disclosure Checks

- Extended declared stateful POST actions with optional `protected_response_fields`, a bounded list of dotted JSON object paths selected by the operator.
- A response-only action may omit `expect`; the complete JSON response is compared against the owner's pre-action resource snapshot at only those configured paths.
- Exact non-null scalar matches are reported as cross-identity response-data disclosure even when the target responds with a denial status but includes the protected value in its body.
- Field names and values are not copied into findings or reports; only counts and an evidence-kind label are retained.
- POST actions are never replayed. Partial, truncated, malformed, non-JSON, missing-path, null, and compound-value comparisons remain inconclusive; response-only mode does not claim to assess state changes.
- Existing `expect`-based state-change actions remain backward-compatible. Added loader, engine, calibration, CLI/report, non-match, and one-send-only regression tests.

## 0.47.56 — Bounded Binary Structure Intelligence

- Added a metadata-only binary inspection module for complete PDF, JPEG, ZIP, and OpenXML responses.
- PDF inspection reports bounded marker hints (page-object marker count, encryption, JavaScript, embedded-file, launch, and open-action markers); these are review hints, not PDF validation or vulnerability findings.
- JPEG dimensions are read from a bounded header scan without decoding pixels or parsing EXIF metadata.
- ZIP/OpenXML inspection reads only central-directory metadata. It never extracts members, decompresses archive entries, or returns archive member names/content.
- Reports expose only fixed-schema counts and flags: entry count, declared sizes, compression-ratio hint, encrypted/duplicate/unsafe-path entry counts, and an OpenXML container type hint.
- Partial, truncated, unsupported, malformed, Zip64, oversized, or over-entry-limit inputs are explicitly left incomplete/unsupported rather than guessed.
- Added regression coverage for malformed archives, metadata redaction, path traversal hints, expansion ratios, partial responses, and size limits.

## 0.47.55 — Nested Resource Identifier Paths and Conservative Attribution

- `--id-field` now accepts top-level keys, dotted JSON object paths, and RFC 6901 JSON Pointers.
- The configured identifier path is used consistently for direct resource matching and collection discovery.
- Malformed JSON Pointer escapes, empty path segments, overly deep paths, and array traversal are refused before any target request.
- Findings now include bounded `resource_attribution` metadata that describes response-ID presence, owner-field corroboration, declared owner-value corroboration, and exact-representation matching without including response values.
- An exact response copy on a configured resource path that has neither a response identifier nor ownership metadata remains `authorization-undetermined`; the report labels it `path_bound_exact_candidate` and explicitly leaves ownership unestablished.
- A confirmed finding still requires the existing identity/resource corroboration rules; no owner is inferred from similarity alone.

## 0.47.54 — 2026-12-07 — Partial HTTP Representation Safety

- HTTP `206 Partial Content`, responses carrying `Content-Range`, and `multipart/byteranges` are now explicitly marked as partial representations, separately from body-size truncation.
- Partial JSON is never parsed as a complete object; partial owner responses cannot establish an authorization baseline; and partial text/binary responses remain undetermined rather than being compared as complete resources.
- A partial owner re-read after a stateful write cannot be used to claim that the operation had no effect or that its effect was verified.
- Request trails and response-intelligence metadata record partial-response status; full-object binary digest metadata is suppressed for partial representations.
- Added regression tests for status-only 206 responses, `Content-Range`, multipart byte ranges, text/binary comparison, and stateful verification.
- File/document contents are still not extracted; binary-format support remains bounded signature and complete-response fingerprinting only.

## 0.47.53 — 2026-12-07 — Explicit Tenant-Scope Authorization Policy

- Added optional `scope_values` metadata to identity configuration, with strict scalar and field-name validation.
- Added `resource.scope_field` to the read-only authorization policy. A resource scope must match the owner's declared
  scope; a matching accessor scope permits the read, a different scope expects denial, and missing or contradictory
  scope evidence remains undetermined.
- Added synthetic authorization-matrix coverage for same-tenant reads, cross-tenant denials, cross-tenant policy
  regressions, role-based reads, public resources, sharing exceptions, and distinct-principal preflight.
- Updated the acceptance matrix and documentation to mark the explicitly modelled G08/G09 cases resolved while
  retaining the limits around undeclared application rules and optional identity verification.

## 0.47.52 — 2026-12-06 — Policy-Declared Sensitive Field-Path Redaction

- Field-authorization catalog entries may opt in to hiding the field name itself with `redact_path: true`; this is separate from the sensitivity classification of the field value.
- Central Intelligence omits opted-in field paths from finding field/location metadata and rejects state diffs that contain the path or any overlapping ancestor/descendant pointer; policy-redacted evidence has its own summary counter and warning rather than being mislabeled malformed.
- Both current and baseline redaction settings are honored, so a path remains hidden in the same comparison when a current policy disables a baseline redaction.
- Disabling a previously enabled path redaction is reported as a security-regression policy change; enabling it is a review change.
- The option is backward-compatible and omitted from inventory records when false. Existing heuristic masking and exact field-state correlation for fields not marked for path redaction remain unchanged.
- Added tests for flag validation, baseline drift, custom path filtering, JSON/HTML/SARIF output, and legacy behavior.

## 0.47.51 — 2026-12-06 — Expanded Sensitive Evidence Path Redaction

- Expanded state-diff path exclusions to cover common government identity, tax, passport, date-of-birth, banking, routing, biometric, signature, medical-record, patient, and driver-license field names.
- Applied the same expanded exclusions at the Central Intelligence state-diff and resource-graph report boundaries so externally supplied metadata cannot reintroduce the newly excluded names.
- Changed diffs containing those fields are marked incomplete without exposing the sensitive path or value; unaffected non-sensitive paths remain available.
- Added regression tests for generated evidence, central state-diff ingestion, and resource-graph metadata filtering. The denylist is defense in depth and cannot identify every application-specific sensitive field.

## 0.47.50 — 2026-12-06 — Workflow Evidence Presence and Null Semantics

- State-diff evidence now accepts explicit before/after presence metadata, distinguishing a JSON `null` value from a resource that is confirmed absent.
- Confirmed `404`/`410` owner reads are represented as resource removals; successful JSON `null` bodies remain present values and are compared by type.
- Failed, truncated, undecodable, or non-JSON owner reads produce incomplete evidence instead of interpreting error bodies as resource state or fabricating a resource removal.
- Preserved legacy `None`-means-absent behavior for callers that omit presence metadata.
- Added regression tests for null-to-object transitions, confirmed absence, unknown presence, and error-response redaction.

## 0.47.49 — 2026-12-06 — GraphQL Directive Definition Compatibility

- GraphQL SDL and introspection parsing now retain directive definitions, including argument signatures/requirements, allowed locations, and repeatability.
- Baseline comparison detects removed/added directives, removed/added locations, repeatability changes, removed/added arguments, argument type changes, and newly required directive arguments.
- Central Intelligence normalizes directive drift into its GraphQL findings and retains validated directive, argument, and location labels.
- Updated GraphQL compatibility limitations and added SDL, introspection, and central-integration regression tests. Applied directive runtime behavior and resolver behavior remain outside offline static analysis.

## 0.47.48 — 2026-12-06 — Central Workflow Policy Drift

- Added offline comparison of current and baseline workflow policies, including state and transition inventory, role-grant expansion/removal, state-field mapping, and idempotent-operation declarations.
- Central Intelligence accepts `workflow_baseline` with `workflow`, normalizing newly permitted transitions and role grants as potential security regressions and removed permissions as compatibility breaks.
- Added regression coverage for policy classification, JSON Pointer escaping, invalid snapshots, and central configuration dependencies.
- Updated examples and Central Intelligence documentation; full-suite and Termux acceptance remain outstanding.

## 0.47.47 — 2026-12-06 — Central Field-Authorization Drift Integration

- Central Intelligence now accepts `field_authorization_baseline` alongside `field_authorization` and compares both validated snapshots using the existing offline field-policy comparator.
- Field read/update grant expansions, lowered sensitivity classifications, newly writable read-only fields, and newly privileged principal assignments are normalized as error-severity security-regression review leads; inventory and non-expanding policy changes remain warnings.
- The unified JSON, HTML, and SARIF outputs retain the field path/location, impact, and `field-authorization-policy` protocol scope. Engine summaries now expose drift counts.
- Added tests for required primary-engine pairing, security-regression versus review severity, engine summaries, and end-to-end CLI export to all three report formats.
- No field values are read or included, and policy differences remain offline review leads rather than proof of runtime exposure.

## 0.47.46 — 2026-12-05 — Field Authorization Principal and Resource Lifecycle Drift

- Field-authorization policy comparison now detects newly added and removed principals, in addition to role changes for identities present in both snapshots.
- A newly added principal is elevated as a potential security regression only when at least one assigned role has an explicit read/update grant in the current field catalog; unprivileged additions remain review items and removals remain review items.
- Field-authorization policy comparison now reports resource inventory additions/removals with RFC 6901-escaped pointer paths. These remain review items because the input format applies field grants across its listed resources and does not model resource-specific field permissions.
- Added regression tests for privileged/unprivileged principal additions, principal removals, resource inventory changes, pointer escaping, and CLI policy-gate behavior.
- Comparison remains offline and excludes runtime observations; a policy delta is not proof of deployed access.

## 0.47.45 — 2026-12-05 — Resource-Level Authorization Policy Drift

- Authorization policy drift now compares resource additions/removals and changes to owners, visibility, shared principals, and organization scope.
- Ownership transfers, private-to-public visibility changes, new shared principals, and moves into organizations with modeled administrators are elevated only when the current policy configures a grant that may expand access; reductions and resource inventory changes remain review items.
- Central Intelligence accepts the optional `authorization_baseline` input and normalizes resource/policy deltas into its unified findings stream, including review severity and source location.
- Added regression tests for resource identity changes, owner/visibility/sharing/organization grant expansion, access reductions, central normalization, and orphaned baseline rejection.
- Analysis remains offline and model-based; policy changes are review leads, not proof of deployed access.

## 0.47.44 — 2026-12-05 — WebSocket Client-Offer Negotiation Verification

- WebSocket Intelligence now verifies that a single valid server-selected `Sec-WebSocket-Protocol` value was present in the captured client request offer, as required by RFC 6455.
- Missing request capture is reported as unverified rather than as a protocol violation; a captured request with no offer, an invalid offer list, or a selected value absent from the offer is reported distinctly.
- Raw protocol names and handshake header values are not copied into findings. Central Intelligence preserves the negotiation finding as a protocol-scoped review item.
- Updated the synthetic WebSocket example and added regression coverage for matching offers, unoffered selections, absent captures, absent offers, malformed offers, redaction, and central-report propagation.
- The adapter remains offline and metadata-only; it does not establish connections or inspect frame payloads.

## 0.47.40 — 2026-12-05 — GraphQL Schema Compatibility Drift

- Added offline comparison of a current GraphQL SDL/introspection schema against a prior baseline.
- Detects removed/added types and fields, root changes, wrapped field and argument type changes, removed/added arguments, newly required arguments and input fields, enum value changes, and union member changes.
- Central Intelligence accepts the `graphql_baseline` auxiliary input and normalizes compatibility changes into protocol-scoped GraphQL findings with impact and native schema paths.
- Added `--graphql-baseline` to direct CLI analysis; existing GraphQL analyzer output remains backward compatible when no baseline is supplied.
- Comparison remains static; directive/resolver behavior and actual deployed-client impact are not inferred. Additive enum/union changes are review items due to exhaustive-client compatibility risk.
- Added regression tests for SDL/introspection wrapper preservation, object/input/enum/union changes, central normalization, CLI output and orphaned baseline rejection.
- Added root-scoped `.gitignore` rules for local credentials, environments, caches, and generated reports without excluding the synthetic identity fixture under `examples/`.

## 0.47.39 — 2026-12-05 — Evidence Attribution Context Precision

- Central field/state-diff links now require an exact validated match for principal, resource, test run, operation, role, and JSON-Pointer field path.
- Missing operation or role metadata is no longer treated as a wildcard; identical field paths from different operations or roles cannot be cross-attributed.
- Linked evidence explicitly records the matched role and uses a status label that documents the full matching context.
- Added regression tests for operation mismatches, role mismatches, missing dimensions, and the valid exact-match case.
- The central report limitations now document the stricter evidence-link contract. This remains offline evidence attribution and does not establish causation.

## 0.47.38 — 2026-12-05 — Principal Lifecycle Authorization Drift

- Authorization policy drift now detects newly added and removed principals instead of comparing only identities present in both policy files.
- A new principal is marked as a potential security regression only when the current model assigns an explicit role grant, a matching organization-admin grant, ownership, or shared-resource access; otherwise the change is marked for review.
- Removed principals are marked for review so identity lifecycle changes remain visible without misclassifying access removal as a security regression.
- Updated the comparison limitations to state that resource additions/removals are not comprehensively diffed and runtime observations are excluded.
- Added regression tests for newly privileged principals, unprivileged additions, and removals.

## 0.47.37 — 2026-12-05 — Authorization Policy Drift Precision

- Corrected authorization-policy comparison defaults so `organization_admin_roles` is empty when omitted, matching the authorization evaluator; removing the final organization-admin role no longer produces a fabricated `read` grant.
- Organization-admin membership and role-assignment expansions are classified as security regressions only when the added membership intersects an organization containing a modeled resource. Other additions remain review items rather than asserted access expansions.
- Added regression tests for empty defaults, membership expansion into an organization with modeled resources, and membership additions into organizations with no modeled resources.
- No network execution or runtime authorization grants were added; policy-drift output remains an offline review aid.

## 0.47.36 — 2026-12-05 — Organization-Scoped Authorization Context

- Authorization matrix principals can declare organization memberships and resources can declare their organization scope.
- Added explicit `organization_admin_roles` and `organization_admin_actions` policy rules. These grants require both the configured administrator role and a matching organization membership; role names alone do not cross organization boundaries.
- Matrix rows now expose the expected grant source (`owner`, `shared`, `organization_admin`, `role`, `public`, or `none`) so owner, collaborator, organization administrator, and unauthorized access are distinguishable.
- Policy drift now detects organization-admin grant changes, privileged organization membership additions, and resource organization-scope changes. Membership expansion is elevated only when it can activate configured organization-admin access; resource moves remain review items.
- Added regression tests for same-organization and cross-organization administrators, unauthorized principals, and organization policy drift.

## 0.47.35 — 2026-12-05 — Union Successful Response Schema Evidence

- Resource-graph inference now examines every documented successful 2xx response schema and every media type instead of selecting only the first schema.
- Ownership-field candidates and path-local corroboration therefore retain evidence documented only in alternate success responses or representations.
- The graph remains heuristic metadata: response-field presence never verifies ownership or changes authorization decisions.
- Added regression coverage for 200/202/206 responses and JSON/XML representations.

## 0.47.34 — 2026-12-05 — Path-Local Resource Relationship Evidence

- Resource-graph relationships now record path-local evidence showing whether the child response schema exposes a field that exactly matches the corresponding parent path parameter.
- Corroboration is kept per route so an owner-like field found on another route for the same resource type cannot incorrectly strengthen this relationship.
- Legacy `owns`/`scoped_by` labels remain for output compatibility, but nearest-parent ownership is explicitly marked as a candidate only when a matching response field exists; ownership is never marked verified.
- Central JSON, HTML, and SARIF preserve the bounded evidence and make the unverified status explicit. The central sanitizer rejects path evidence with unsafe paths or mismatched field names and ignores externally supplied claims of verified ownership.
- Added regression coverage for path-local aggregation, matching/missing fields, hostile metadata, and central report propagation. No live API requests or authorization decisions are added or changed.

## 0.47.33 — 2026-12-05 — Central Resource Graph Context and Schema Coverage

- Extracted OpenAPI resource-graph inference into the standalone `resource_graph` module; the CLI and schema analyzer now use the same implementation.
- Central Intelligence includes a bounded, redacted resource graph when an OpenAPI schema input is configured. The graph is explicitly metadata-only and never generates authorization findings or grants permissions.
- Resource inference now examines concrete 2xx responses beyond 200/201, referenced response objects, and top-level properties composed through `allOf`/`oneOf`/`anyOf` and local `$ref` references.
- Added regression tests for 202 responses, referenced response objects, composed schemas, central report propagation, metadata-only semantics, and filtering of malformed/sensitive graph labels.
- No live API requests or authorization decision behavior changed.

## 0.47.32 — 2026-12-05 — Nested Resource Ownership Graph Accuracy

- OpenAPI resource-graph inference now records only the identifier parameter immediately following the resource's final collection segment as that resource's own ID; ancestor path parameters are no longer misclassified as child-resource IDs.
- Parent identifier fields remain eligible ownership fields, including user and tenant identifiers in nested routes.
- The nearest distinct parent is represented as the ownership candidate (`owns`); more distant ancestors are retained as scope context (`scoped_by`). These relations remain explicitly heuristic and are not verified authorization policy.
- Repeated parent/resource relationships across route variants are deduplicated deterministically.
- Added regression tests for deeply nested organization/user/order paths, own-ID separation, parent ownership fields, and relationship deduplication. No network behavior or authorization decision semantics changed.

## 0.47.31 — 2026-12-05 — Field Authorization and Workflow Evidence Linking

- Central Intelligence now adds report-local links when a field-authorization finding's safe JSON Pointer exactly matches a path in a validated state diff for the same principal, resource, and test run.
- Each link preserves both source finding IDs, field action/sensitivity/severity, state-diff provenance, and completeness; incomplete diffs remain explicitly marked.
- JSON summaries expose the number of field/state links, and Central HTML renders the matched paths for review.
- A path match is evidence linkage only: it does not establish causation, prove which operation changed the field, or independently confirm a policy violation. Cross-run, malformed, or sensitive-path matches are excluded.
- Added real-engine integration tests for exact matching and run isolation. Analysis remains offline and sends no API requests.

## 0.47.30 — 2026-12-05 — Restore Compatibility Workflow in the Source Archive

- Restored the documented Python 3.9–3.13 Ubuntu/macOS GitHub Actions workflow to the distributable source tree.
- The workflow runs isolated test groups and the synthetic authorization matrix, compile checks, and CLI version validation.
- Updated the README snapshot summary and added a regression test to prevent the workflow file from being omitted from future source archives.
- Hosted CI execution remains pending; this release does not claim cross-platform runtime verification.

## 0.47.29 — 2026-12-04 — Matrix Estimate Input Normalization

- Matrix workload estimation treats string/bytes `owns` values as one resource identifier instead of iterating individual characters.
- Invalid non-iterable `owns` values raise a clear `ValueError`; list, tuple, set, and generator behavior remains streaming and deduplicated per identity.
- Added regression coverage; no request execution, report schema, or authorization decision semantics changed.

## 0.47.28 — 2026-12-04 — Plugin Entry-Point Ownership Validation

- External plugin staging now requires the entry-point module to be present in the selected distribution's own file inventory, preventing metadata from redirecting plugin imports to the standard library or an unrelated transitive dependency.
- Staging validates inventory path safety before module ownership and rejects a filesystem-root distribution base; file resolution remains confined to the distribution root.
- Added regression coverage for foreign-module entry points and valid nested package entry points, while preserving dependency staging behavior.
- Plugin CLI exports now redact structured values before serialization and use atomic JSON writes; aggregate category/severity/status labels are preserved as labels rather than corrupting JSON or hiding harmless counts.
- No plugin is imported in the parent process; external execution remains opt-in, sandbox-only, offline, and fail-closed.

## 0.47.27 — 2026-12-04 — Central Intelligence HTML and SARIF Exports

- Added dedicated Central Intelligence HTML and SARIF 2.1.0 outputs alongside the existing JSON output.
- Central HTML renders engine findings, correlations, source-report hashes, and protocol provenance with HTML escaping and credential redaction.
- Central SARIF exports normalized findings as review leads, preserves bounded source provenance, omits principal/resource identifiers, and marks every result as requiring human review.
- All three central report formats use atomic writes; existing JSON-only behavior and report schemas remain unchanged.
- Added renderer, redaction, XSS-escaping, source-provenance, and CLI integration regression tests.

## 0.47.26 — 2026-12-04 — Protocol Operation Provenance

- Flattened GraphQL findings now retain the originating query, mutation, or subscription type and the operation name when supplied. Existing nested `operations[].findings` records keep their previous shape for backward compatibility.
- OpenAPI compatibility findings now retain the affected API path and HTTP method in Central Intelligence instead of collapsing different methods on the same path into indistinguishable records. Schema/info-only differences are labeled by protocol scope, not misrepresented as HTTP methods.
- Central report normalization validates these new labels and keeps them as provenance metadata only; they do not create inferred identity/resource correlations.
- Added regression tests for multiple GraphQL operations reporting the same field issue, OpenAPI method/path preservation, central JSON export, and compatibility behavior.
- Analysis remains local/offline; no API requests, GraphQL operations, WebSocket connections, or frames are sent.

## 0.47.25 — 2026-12-04 — WebSocket Authorization Evidence Correlation

- WebSocket message observations may now include bounded `principal`, `resource`/`resource_id`, `test_run_id`, and normalized `operation` context; resource aliases must agree and credential-like identifiers are rejected.
- Protected client-event allow/deny results now retain explicit role and decision evidence in findings, without treating observations as independently reproduced proof.
- Central Intelligence correlates WebSocket and Authorization Deep Analysis observations only when principal, resource, test run, operation, and role match. Field-less comparisons are restricted to this engine pair; other missing dimensions remain non-wildcards.
- Added regression tests for real Authorization/WebSocket cross-engine conflicts, run-scoped context, unsafe identifiers, and non-WebSocket missing-field isolation.
- Analysis remains local/offline: no sockets, frames, API requests, or payloads are sent or processed.
- Fixed CLI report redaction to preserve `authorization` as an analyzer-name key only inside Central Intelligence engine maps, while continuing to redact actual credential-named fields.

## 0.47.24 — 2026-12-04 — Central Protocol Adapter Integration

- Central Intelligence now orchestrates local OpenAPI/Swagger, GraphQL, and WebSocket analyzers alongside authentication, authorization, field authorization, and workflow engines.
- Added optional `api_schema_baseline` and `graphql_query` companion paths, with strict pairing validation and config-relative path resolution.
- OpenAPI compatibility changes are normalized into central findings with allowlisted impact/severity mapping, so baseline regressions are not omitted from unified output.
- Native protocol source references are retained as bounded central `location` values (`pointer`, `field_path`, or `location`), and engine summaries fall back to protocol-specific summary fields.
- Added integration and configuration regression tests. All new analysis remains local/offline; no network connections, requests, WebSocket frames, or GraphQL operations are sent.

## 0.47.23 — 2026-12-04 — Streaming Matrix Work Estimation

- Matrix workload estimation now consumes identity iterables incrementally instead of copying every identity into a second in-memory list.
- Peak estimator retention is reduced to the current identity and its owned-resource deduplication set; request estimates and matrix behavior are unchanged.
- Added a weak-reference regression test proving prior identity rows are released as a generator advances, plus existing estimate and budget checks.
- No target API requests, authorization decisions, report schemas, or CLI options changed.

## 0.47.22 — 2026-12-04 — Historical Coverage Regression Gate

- Historical report comparisons now include baseline/current access-pair coverage and the measured coverage drop in percentage points; unavailable coverage remains explicitly unknown.
- Added optional `maximum_historical_coverage_drop_percentage_points` CI policy threshold. When configured, excessive drops fail the CI gate, and missing baseline/comparable coverage fails closed rather than silently skipping the check.
- Historical comparison output is now version 2 so consumers can distinguish the extended comparison contract. Report schema and existing CI policy version remain unchanged; the new policy key is optional and defaults to disabled.
- The CI evaluator verifies the coverage delta against the comparison fields and recomputes the comparison from the validated baseline before making a decision.
- Added regression tests for coverage decline, exact-threshold acceptance, unavailable history, forged deltas, and safe GitHub summary rendering.

## 0.47.21 — 2026-12-04 — Strict Recheck Calibration and Report Semantics

- Calibration now validates any supplied second-pass outcome before considering the idempotency shortcut. Unknown or non-string outcomes are downgraded to an undetermined result, even if a caller supplied a current-version-looking calibration block.
- The calibration idempotency shortcut now checks the recorded outcome, confidence basis, impact basis, severity ceiling, score semantics, and finite score before retaining an existing assessment.
- Current-schema report validation now checks calibration consistency: the recorded recheck must match the finding, impact must not be claimed as assessed automatically, critical severity is not inferred, and high confidence requires a reproduced second pass.
- Added regression tests for invalid recheck metadata, stale/current calibration markers, inconsistent confidence/score combinations, and reports that have been re-sealed after semantic tampering.
- No target API requests, scan behavior, or report schema changes were added. Existing valid report fields remain unchanged; reports with internally contradictory calibration metadata are rejected.

## 0.47.20 — 2026-12-04 — Cross-Engine Test-Run Isolation

- Added optional bounded `test_run_id` support to Authorization Deep Analysis and Field Authorization observations.
- Duplicate principal/resource/action (and field) observations are now allowed across separate run IDs but remain rejected within the same run.
- Expected matrices and coverage counts are calculated independently for every represented run, subject to existing matrix limits.
- Authorization and field-authorization findings and matrix rows retain their run ID for Central Intelligence correlation.
- Changed Workflow Intelligence to use `None` for the legacy unscoped run, so a literal explicit `test_run_id: "default"` remains distinct.
- Added cross-engine regression coverage proving that real authorization, field-authorization, and workflow findings remain isolated by run ID.
- Corrected Field Authorization policy-drift JSON Pointer paths for role assignments, including escaping `/` and `~` in principal names and pointing to the `roles` member.
- Documented run scoping, duplicate rules, and the expanded matrix-check accounting.

## 0.47.19 — 2026-12-04 — Principal-Role Context and Authorization Drift Integration

- Authorization and field-authorization findings now retain the validated role assignments of the affected principal, allowing Central Intelligence to report role context from the real analyzers rather than relying on manually enriched input reports.
- Authorization policy comparison now detects role assignments added or removed for principals present in both snapshots. Adding a role with declared action grants is classified as a security regression; adding a role with no action grants and removing a role remain review items.
- Added regression tests for role provenance, real cross-engine role correlation, role-assignment additions/removals, and classification of grants that do or do not expand effective permissions.
- No target API requests or new active-scan behavior were added; all new analysis remains offline.

## 0.47.18 — 2026-12-04 — Unified State-Diff Privacy and Completeness Validation

- Added shared JSON Pointer validation for state-diff paths, including bounded path length, control-character rejection, valid `~0`/`~1` escapes, and exclusion of secret/PII-like path segments.
- Applied the same path rules to untrusted offline workflow observations and the central report trust boundary, preventing imported evidence from exposing sensitive field names.
- Added a shared completeness invariant: complete diffs cannot contain truncation markers, while incomplete diffs require an explicit marker unless the 128-change hard cap leaves no room.
- Added regression coverage for sensitive and malformed paths, forged completeness flags, and cross-engine acceptance consistency.
- Targeted validation: 116 tests passed across state-diff, workflow, and central-intelligence suites. Full-suite execution exceeded the command time limit before completion; no full-suite pass is claimed.

## 0.47.17 — 2026-12-04 — State-Diff Evidence Semantic Validation

- Added one shared semantic validator for state-diff change records. Added/removed/modified/type-changed and whole-resource added/removed records must agree with their before/after value types; whole-resource records must use the root JSON Pointer.
- Applied the same validation at the workflow input boundary and the Central Intelligence evidence boundary, preventing malformed but count-consistent evidence from being treated as reliable state-change evidence.
- Added regression coverage for contradictory metadata and confirmation that state-diff records produced by the engine satisfy the shared contract. Existing valid evidence shape and central report schema are unchanged.

## 0.47.16 — 2026-12-04 — Atomic Central Report Replacement

- Central JSON output is now written to a temporary file in the destination directory and atomically replaced only after the complete serialized report has been flushed.
- If writing or replacement fails, an existing report remains intact and temporary files are cleaned up.
- Added regression coverage for successful complete replacement and simulated replacement failure; the central report schema and CLI remain unchanged.

## 0.47.15 — 2026-12-04 — Central Strict-JSON Failure Handling

- Central report serialization now converts non-serializable values and non-finite JSON numbers into a concise controlled internal-error message instead of leaking a raw serialization traceback.
- The CLI does not create or overwrite the requested central report when strict JSON encoding fails.
- Added a regression test covering NaN in an unexpected central result, the documented error path, and absence of a partial output file.
- The central report schema, valid report output, and Termux command workflow remain unchanged.

## 0.47.14 — 2026-12-04 — Central Metadata and Strict JSON Hardening

- Central Intelligence now handles malformed non-string severity values without raising a type error; unsupported values remain informational and are not copied as engine severity labels.
- Engine summary normalization now filters string keys before sorting, including nested summaries, so mixed in-memory key types cannot break deterministic sanitization.
- Integer observations outside the interoperable exact-integer range are omitted, and central CLI output uses strict JSON serialization with non-finite values rejected.
- Added regression tests for malformed severity types, mixed summary keys, oversized integer observations, and strict JSON serialization.
- Added a dedicated `central` group to the isolated test runner and documented its Termux-friendly command so cross-engine coverage is included in the standard verification workflow.
- The central report schema and supported Termux/Python command workflow remain unchanged.

## 0.47.13 — 2026-12-04 — Source-Provenance Export Compatibility

- Added a regression check that central source-report fingerprints, raw finding counts, and source finding indices survive JSON export/import without losing their relationship.
- Confirmed the provenance metadata remains additive: existing central finding identifiers and correlation references are unchanged, and legacy source findings without optional context fields continue to normalize.
- This release adds no new runtime behavior; it strengthens the compatibility contract for consumers that persist and reload central reports.

## 0.47.12 — 2026-12-04 — Central Source-Report Fingerprints

- Added a deterministic SHA-256 content fingerprint for each analyzer report snapshot and exposed the digest with the source finding index on each unified finding.
- Added a `source_reports` map containing each source engine fingerprint and raw findings-row count, including malformed rows skipped during normalization, so `source_finding_index` can be interpreted against the exact originating report snapshot.
- Fingerprints are calculated from compact, key-sorted JSON encoding; they are content-identity aids only, not signatures, provenance authentication, or proof of authorship.
- Added regression tests for digest format, deterministic key ordering, source-row count preservation, no raw-text disclosure, and digest changes after source content changes.
- Existing finding IDs, correlation links, central report version, and previous output fields remain unchanged; additions are backward-compatible.

## 0.47.11 — 2026-12-04 — Central Finding Source Traceability

- Added `source_finding_index` to each unified central finding. The zero-based index points to the original finding position in that engine report's `findings` array, including gaps caused by malformed rows skipped during normalization.
- Documented that the index is report-local and must be paired with the exact source engine report; it is not a persistent cross-run identifier. Existing `finding_id`, correlation links, and report fields remain unchanged.
- Added regression coverage for source index preservation across engines and skipped malformed source rows.

## 0.47.10 — 2026-12-04 — Central Source-Context Preservation

- Central Intelligence now retains safe source-engine `location` and `recommendation` text after length-bounding and credential redaction.
- Workflow findings preserve validated `from_state` and `to_state` labels plus a bounded non-negative `observation_index`, improving traceability without copying arbitrary source payloads.
- Field authorization findings preserve only allowlisted sensitivity labels (`public`, `internal`, `personal`, `sensitive`, `secret`); invalid labels are omitted and surfaced through `context_warnings`.
- Added regression tests for source-context preservation, recommendation redaction, and invalid sensitivity handling. All additions are optional and do not remove or rename existing central report fields. Verification details and environment limits are recorded in `docs/VERIFICATION_0.47.10.md`.

## 0.47.9 — 2026-12-04 — Central Severity Normalization

- Central intelligence now recognizes the full severity vocabulary used by configured engines. Workflow `high` findings map to central `error`, `medium` maps to `warning`, and `low` maps to `info`; `critical`, `error`, `warning`, and `info` retain their levels.
- When an engine level is normalized, the original level is preserved as `engine_severity` on that finding so consumers can trace the source classification. Unknown or malformed levels continue to fail safe to `info`.
- Central severity summaries now count the normalized values, preventing confirmed workflow-policy violations from being silently downgraded to informational findings.
- Added real workflow-to-central regression coverage plus alias-mapping tests for high, medium, low, and unknown severity labels.
- No engine inputs, central config keys, or existing report fields were removed; the new `engine_severity` field is additive. Verification details and environment limitations are recorded in `docs/VERIFICATION_0.47.9.md`.

## 0.47.8 — 2026-12-04 — Direct CI Report Integrity Validation

- Direct calls to `evaluate_ci_report()` now run the complete offline report validator after focused input-shape checks and before producing a CI decision.
- Stale or missing report/finding integrity digests and schema inconsistencies are rejected for library callers, matching the integrity guarantees already applied by the CLI and historical comparison path.
- Existing focused error messages for malformed findings, inconsistent summaries, invalid coverage values, and malformed policy inputs remain available.
- Added tests proving tampered findings and missing report-level integrity fail closed, and a valid sealed report is accepted without mutating caller-owned data.
- The report schema, CI policy schema, and CLI arguments are unchanged. Verification details and environment limitations are recorded in `docs/VERIFICATION_0.47.8.md`.

## 0.47.7 — 2026-12-04 — Verified Historical CI Comparisons

- Direct CI evaluation now requires the actual baseline report whenever historical comparison data is supplied; a comparison object without its baseline is rejected because its claimed baseline digest cannot establish authenticity.
- CI recomputes the historical comparison from the current and baseline reports using the same integrity-validated `compare_reports()` implementation. If a caller also supplies a comparison object, it must exactly match the recomputed result.
- The CLI passes the validated baseline report into the evaluator, centralizing comparison verification in one path and preventing fabricated zero-regression summaries from weakening a gate.
- Added tests for forged no-regression comparisons, missing baseline reports, invalid baselines, stale comparisons, and valid historical regression evaluation.
- Verification details and environment limitations are recorded in `docs/VERIFICATION_0.47.7.md`.

## 0.47.6 — 2026-12-04 — Historical Baseline Integration in CI Gate

- Added optional `--ci-baseline REPORT` to offline `--ci-evaluate`; both the current and baseline reports are fully validated and must identify the same exact API target.
- Historical new findings and confirmed security regressions now affect the same CI decision as current-report policy findings. GitHub summaries and JSON gate output include privacy-safe historical counts and reason codes.
- Comparison metadata carries target and report-content fingerprints. The current fingerprint is bound to the exact semantic report used by the evaluator; finding-list order and wall-clock `generated_at` do not affect the fingerprint, matching the order-independent comparison behavior.
- `evaluate_ci_report()` checks the comparison version, target fingerprint, current-report fingerprint, list/summary consistency, and that every regression is present in the changed entries.
- Direct `compare_reports()` calls now validate both reports before comparing, rather than relying exclusively on CLI callers to validate first.
- Added tests for new-finding gates, severity-regression gates, stale comparison rejection, summary tampering, target mismatch, CLI artifacts, and order-independent fingerprints.
- Verification details and environment limitations are recorded in `docs/VERIFICATION_0.47.6.md`.

## 0.47.5 — 2026-12-04 — Fail-Closed Direct CI Evaluation

- Direct calls to `evaluate_ci_report()` now validate in-memory policy mappings using the same defaults and constraints as the bounded JSON policy loader; invalid thresholds, booleans, unknown keys, and non-finite coverage values are rejected.
- CI evaluation rejects malformed findings, unsupported categories/severities, summary counts that do not match finding categories, invalid report status, and non-finite/out-of-range access-pair coverage instead of silently ignoring malformed data.
- The CLI path remains unchanged: full report integrity/schema validation still runs before CI evaluation. The direct API checks are additional defensive validation for library integrations.
- Added regression tests for malformed direct inputs, mismatched summaries, invalid in-memory policy, and non-finite coverage.
- Verification details and environment limitations are recorded in `docs/VERIFICATION_0.47.5.md`.

## 0.47.4 — 2026-12-04 — Bounded Offline Report Validation

- Offline report validation now traverses the complete JSON value tree before integrity hashing, rejecting non-finite numbers, non-JSON Python values, nesting deeper than 64 levels, and trees exceeding 1,000,000 values.
- Integrity verification now fails closed if canonical serialization raises a type, numeric, overflow, or recursion error, rather than allowing malformed data to escape validation as an uncaught exception.
- The report schema and comparison output contract are unchanged; valid supported historical report schemas remain accepted.
- Added regression tests for exponent-overflow JSON numbers, deep nested values, unsupported in-memory values, and malformed integrity payloads.
- Verification details and environment limitations are recorded in `docs/VERIFICATION_0.47.4.md`.

## 0.47.3 — 2026-12-04 — Historical Comparison and CI Artifact Hardening

- Consolidates the 0.47.1 deterministic GitLab Code Quality fingerprint ordering and the 0.47.2 historical comparison regression gate.
- GitLab Code Quality now selects the lexicographically first 5,000 safe candidate tuples with bounded memory; source finding order cannot change the selected set or swap occurrence fingerprints between duplicate rule/method findings with different severities.
- Historical comparisons continue to refuse reports from different API targets and identify transitions to confirmed findings or increases in confirmed severity as regressions.
- Preserves report schema 5, existing comparison summary fields, and the existing CLI interface.
- Validation details and limits are recorded in `docs/VERIFICATION_0.47.3.md`.

## 0.47.2 — 2026-12-04 — Historical Comparison Regression Gate

- Offline report comparison now refuses reports whose `target` values differ, avoiding false new/resolved classifications across unrelated APIs or environments.
- Changed findings now retain current/baseline severity and status metadata. A transition into `confirmed` or an increase in confirmed finding severity is recorded as a security regression.
- `--compare-report` now returns the policy exit code for new findings or detected security regressions, not only for newly added findings. Evidence-only changes remain visible as changes without automatically failing the gate.
- Preserved the JSON report schema and existing `new`/`resolved`/`changed`/`unchanged` summary fields.
- Added regression coverage for target mismatch refusal, severity escalation, newly confirmed findings, and non-regression evidence-only changes.
- Validation results are recorded in `docs/VERIFICATION_0.47.2.md`.

## 0.47.1 — 2026-12-04 — Deterministic Duplicate CI Fingerprints

- GitLab Code Quality candidates are now sorted by privacy-safe rule, method, and severity fields before assigning occurrence-based fingerprints.
- Reordering duplicate findings with different severities no longer swaps fingerprints between severity entries; the 5,000-result cap is now deterministic with respect to source order.
- No endpoint, resource identifier, identity, or evidence content is added to CI artifacts.
- Validation results are recorded in `docs/VERIFICATION_0.47.1.md`.

## 0.46.9 — 2026-12-04 — Order-Independent Historical Comparison

- Offline report comparison now matches identical finding states first within each finding-identity group before pairing remaining observations as changes.
- Reordering duplicate findings between current and baseline reports no longer creates false `changed` regressions. Remaining duplicate changes are paired using canonical state ordering, making comparison output deterministic regardless of input finding order.
- Preserved existing comparison result fields, finding identity dimensions, JSON report schema, and CLI exit behavior.
- Added regression tests for duplicate reordering, mixed unchanged/changed duplicates, and deterministic pairing.
- Validation results are recorded in `docs/VERIFICATION_0.46.9.md`.

## 0.46.8 — 2026-12-04 — SARIF Integrity Provenance

- SARIF results now carry a `partialFingerprints.apiSentinelFindingIntegrity` value only when the source finding digest verifies against the redacted finding. Tampered or stale digests are omitted.
- SARIF runs now carry the source JSON report integrity digest only when the report-level digest verifies.
- HTML and Markdown now label the existing per-finding SHA-256 value as a finding-integrity digest, not an evidence-only digest. The JSON schema and existing digest field names remain unchanged.
- Added tests for valid provenance propagation, suppression of invalid integrity metadata, and accurate renderer labels.
- Validation: 61 focused tests passed; 158 tests passed across the isolated `false-positive`, `outputs`, `security-hardening`, and `ci-performance` acceptance groups. `compileall`, CLI version check, and wheel build passed. Full project, Termux, Windows, and macOS acceptance remain outstanding.

## 0.46.7 — 2026-12-04 — Report Renderer Redaction Boundaries

- Public `render_html`, `render_markdown`, and `render_sarif` calls now redact a copied report before serializing it, so library callers receive the same output-boundary protection as CLI report generation.
- SARIF artifact URIs are passed through text redaction as well, preventing opaque credential formats embedded in a caller-supplied artifact path from appearing in output.
- Output-boundary redaction now recognizes common self-identifying API-key/token formats and compact JWTs, including when diagnostics contain no `Bearer` or `token=` label.
- Added regression coverage for all three renderers, including a check that rendering does not mutate the caller-owned input report.
- Validation: 577 passed and 2 optional plugin tests skipped across all 579 collected tests, executed in isolated groups. `compileall`, CLI version check, wheel build, and ZIP integrity checks passed. Termux acceptance and independent Windows/macOS checks remain pending; see `docs/VERIFICATION_0.46.7.md`.

## 0.46.6 — 2026-12-04 — Unlabelled Token Format Redaction

- Central finding text redaction now also recognizes common self-identifying API-key/token formats and compact JWTs when diagnostics omit labels such as `Bearer` or `token=`.
- Added regression coverage proving raw token-shaped strings are removed from direct Python API results.
- Targeted validation: 188 passed across central intelligence, workflow, state-diff, authorization, field authorization, integration, recheck, validation-integrity, CLI, report-output, and security-hardening suites. All 578 collected tests were exercised in isolated groups: 576 passed and 2 optional plugin tests skipped. A single uninterrupted `tests/run_all.py` invocation exceeded the environment limit, so groups and authorization-matrix checks were run separately. Termux acceptance remains pending; see `docs/VERIFICATION_0.46.6.md`.

## 0.46.5 — 2026-12-04 — Central Finding Credential Redaction

- Central Intelligence now scrubs common credential material from finding text even when the public Python analysis function is called directly without the CLI output layer.
- Credential-bearing context labels are omitted rather than rewritten, preventing redaction from creating a different principal/resource identifier and false correlation. A supplied invalid alias blocks fallback to its alternate name, including singular/plural role metadata. State-diff paths containing credential syntax are rejected.
- Added regression coverage for bearer/header values, URL user-info, credential query assignments, direct-library output, and context-link suppression.
- Targeted validation: 187 passed across central intelligence, workflow, state-diff, authorization, field authorization, integration, recheck, validation-integrity, CLI, report-output, and security-hardening suites. All 577 collected tests were exercised in isolated groups: 575 passed and 2 optional plugin tests skipped. A single uninterrupted `tests/run_all.py` invocation exceeded the environment limit, so groups and the authorization matrix checks were run separately. Termux acceptance remains pending; see `docs/VERIFICATION_0.46.5.md`.

## 0.46.4 — 2026-12-04 — Central Context Integrity and Bounded Configuration Loading

- Central correlation now rejects contradictory `resource`/`resource_id` aliases rather than attaching a finding to an arbitrary resource; the finding remains visible with a `resource_alias_mismatch` context warning.
- Contradictory `operation`/`action` and `role`/`roles` metadata are marked in `context_warnings`; those ambiguous dimensions are omitted from comparisons and evidence attribution.
- A supplied malformed `test_run_id` is now warned about and excluded from correlation instead of being silently treated as missing; absent run IDs remain supported for compatibility.
- Central configuration loading now reads at most 64 KiB plus one byte before rejecting oversized input, and requires the version to be an actual JSON integer rather than accepting `1.0`.
- Added regression tests for context-alias conflicts, malformed run identifiers, strict version typing, and the configuration-size limit.
- Targeted validation: 175 passed across central intelligence, workflow, state-diff, authorization, field authorization, integration, recheck, validation-integrity, CLI, and output suites. All 43 test modules were covered in grouped runs: 571 passed, 2 skipped. Termux acceptance remains pending; see `docs/VERIFICATION_0.46.4.md`.

## 0.46.3 — 2026-12-04 — Conservative Observation Coverage Status

- Central observation consistency is now reported as `consistent_observations` only when every explicit allow/deny observation in the correlation has been compared in an exact matching context and no engine-local inconsistency exists.
- Partial comparison coverage remains `insufficient_comparable_evidence` with `coverage_status: partial`; exact-context conflicts continue to take precedence and remain visible.
- Preserved the existing status vocabulary and the report's finding IDs, conflict records, correlation keys, and evidence structure.
- Added a regression test that reproduced the prior overstatement with two comparable observations and one observation missing semantic context.
- Targeted validation: 169 passed across central intelligence, workflow, state-diff, authorization, field authorization, integration, recheck, validation-integrity, CLI, and output suites. `compileall` and CLI version checks passed. Full-suite and Termux acceptance remain pending; see `docs/VERIFICATION_0.46.3.md`.

## 0.46.2 — 2026-12-04 — Evidence Role Context Normalization

- Evidence context grouping now uses a single validated role from `roles` when an explicit `role` is absent, matching the central observation-comparison rule.
- Findings with multiple roles remain ambiguous; no role is inferred or assigned to their evidence context.
- Preserved source-engine provenance, finding IDs, evidence counts, and the existing correlation grouping dimensions.
- Added regression tests for single-role normalization and multi-role ambiguity in evidence contexts.
- Targeted validation: 168 passed across central intelligence, workflow, state-diff, authorization, field authorization, integration, recheck, validation-integrity, CLI, and output suites. Compileall and CLI version checks passed. The full suite and Termux acceptance remain pending; see `docs/VERIFICATION_0.46.2.md`.

## 0.46.1 — 2026-12-04 — Evidence Source Provenance

- Central `evidence_contexts` now include `source_engines`, explicitly identifying which engine reports supplied evidence within that exact operation/field/role context.
- Existing report-local `finding_ids` remain unchanged and provide record-level traceability; correlation-wide evidence totals and prior fields are preserved.
- Added regression coverage for evidence contributed by multiple engines in the same semantic context.
- Targeted validation: 102 tests passed across central intelligence, workflow, state-diff, authorization, and field-authorization suites; `compileall` and CLI version checks passed. Full-suite and Termux acceptance remain pending.

## 0.46.0 — 2026-12-04 — Recheck Outcome Validation

- Central Intelligence now accepts only the four recheck outcomes emitted by the core engine: `reproduced`, `not_reproduced`, `not_rechecked`, and `second_pass_only`.
- Unrecognized or malformed recheck labels are omitted from findings and evidence summaries and counted in `invalid_recheck_outcomes`.
- Added regression coverage ensuring untrusted labels cannot appear as authoritative verification evidence.
- Targeted validation: 101 tests passed across central intelligence, workflow, state-diff, authorization, and field-authorization suites; `compileall` and CLI version checks passed. The full-suite run exceeded the available execution window and remains pending, as do Termux acceptance tests.

## 0.45.0 — 2026-12-04 — Context-Scoped Evidence Traceability

- Added `evidence_contexts` to central correlations, grouping validated state-diff and recheck evidence by the exact operation, field, and role labels available on each source finding.
- Each evidence context lists report-local source finding IDs; absent dimensions remain absent rather than acting as wildcards.
- Preserved existing correlation-wide evidence totals for backward compatibility and documented the narrower provenance semantics.
- Added regression tests proving evidence from one operation is not attributed to another operation on the same resource, and that missing context is not inferred.
- Targeted validation: 164 tests passed across central intelligence, workflow, integration, authorization, recheck, validation-integrity, CLI, and report-output suites; `compileall` and CLI version check passed. Full-suite, authorization matrix, native sandbox, cross-platform, and Termux acceptance remain pending.

## 0.43.0 — 2026-12-04 — Central Observation Input Validation

- Central cross-engine comparison now accepts only string `allow`/`deny` observation labels; arrays, objects, numbers, booleans, and null values are treated as non-comparable rather than causing a type error.
- State-diff validation now verifies enum value types before allowlist membership checks, safely rejecting malformed JSON values.
- Added regression tests for malformed observation types and unhashable state-diff enum values.
- Updated README, package metadata, and CLI version to 0.43.0.
- Targeted validation on Python 3.13.5: 133 tests passed across central intelligence, workflow, integration, recheck, validation integrity, CLI, and report outputs. Full-suite, authorization matrix, native sandbox, cross-platform, and Termux acceptance remain pending.

## 0.42.0 — 2026-12-04 — Central Engine Summary Boundary Hardening

- Central reports no longer copy engine `summary` objects verbatim. Summary output is now limited to bounded scalar metrics and one level of bounded scalar counters.
- Sensitive-looking keys, arbitrary objects, arrays, control characters, oversized strings/integers, non-finite floats, and deeply nested values are omitted at the central trust boundary.
- Added regression coverage for summary metadata redaction, type filtering, and bounded nested counters.
- Corrected the README development snapshot and aligned package metadata and CLI version with 0.42.0.
- Targeted validation: 131 tests passed across central intelligence, workflow, integration, recheck, validation integrity, CLI and report outputs. All four configured offline adapters were also invoked together against the bundled examples, producing five findings; those examples did not provide matching principal/resource pairs, so no cross-engine correlation was claimed. Full-suite, authorization matrix, native sandbox, cross-platform and Termux acceptance remain pending.

## 0.41.0 — 2026-12-04 — Central Comparison Coverage and Role Normalization

- Central observation comparison now counts a finding as compared only when another engine supplies the same exact principal/resource/run/operation/field/role context. Findings with complete-looking dimensions but no cross-engine counterpart are no longer counted as compared.
- Correlations expose `coverage_status` (`complete`, `partial`, or `none`), the count and report-local IDs of compared observations, and IDs of observations that remain unpaired.
- Conflict records now preserve per-engine outcome sets, making it possible to see whether one or several engines supplied each side of a disagreement.
- A single validated role in a `roles` list can supply the role dimension. Multiple roles remain ambiguous and are not expanded into synthetic observations.
- Regression tests cover partial comparison coverage, per-engine provenance, single-role normalization, and conservative handling of multi-role observations.
- Targeted validation on Python 3.13: 129 passed across central intelligence, workflow, integration, recheck, validation-integrity, CLI, and report-output suites. Full-suite, authorization matrix, native sandbox, and Termux acceptance remain pending.

## 0.40.0 — 2026-12-04 — Central Finding Traceability and Comparison Coverage

- Unified central findings now receive deterministic report-local IDs, and cross-engine correlations list the exact finding IDs they contain.
- Exact-context observation conflicts include their source finding IDs, allowing reviewers to trace each disagreement to the originating engine finding without searching by message text.
- Observation consistency now reports an explicit status (`conflicting_observations`, `consistent_observations`, or `insufficient_comparable_evidence`) plus counts of explicit observations and observations lacking required context.
- Missing semantic dimensions remain non-comparable; a lack of conflicts is not reported as agreement when no exact comparable context exists.
- Added regression tests for finding-to-correlation traceability, conflict provenance, and comparison coverage.
- Targeted validation on Python 3.13: 127 tests passed across central intelligence, workflow, integration, recheck, validation-integrity, CLI, and report-output suites. Full-suite, authorization matrix, native sandbox, and Termux acceptance remain pending.

## 0.39.0 — 2026-12-04 — Central Cross-Engine Observation Consistency

- Central correlations now compare observed `allow`/`deny` outcomes only when findings from multiple engines share the same principal, resource, test run, operation, field, and role.
- Exact-context disagreements are reported as `conflicting_observations` review signals with engine provenance; the report does not choose a winning engine or label the disagreement as a confirmed vulnerability.
- Missing operation, field, or role dimensions are never treated as wildcards, preventing resource-level and field-level observations from being compared as if they described the same check.
- Regression tests cover exact-context conflicts and abstention when semantic dimensions are missing.
- Targeted validation on Python 3.13.5: pending in this release build. Full-suite and Termux acceptance remain pending.

## 0.38.0 — 2026-12-04 — Central Evidence Privacy and Integrity

- Central Intelligence now independently rejects sensitive field names in state-diff JSON-pointer paths, including escaped path segments, even when an incoming evidence object otherwise matches the accepted schema.
- State-diff summary counters must now match the retained change records, and the completion/truncation flags must agree; forged or inconsistent evidence is omitted rather than propagated.
- Added regression tests for sensitive-path leakage, escaped path segments, forged counters, and inconsistent completion metadata.
- Targeted validation on Python 3.13: 133 tests passed across central intelligence, state-diff, workflow, recheck, validation-integrity, integration, CLI and report outputs. Full-suite, matrix, native-sandbox, and Termux acceptance remain pending.

## 0.37.0 — 2026-12-04 — Central Report Boundary Hardening

- Central Intelligence now validates principal/resource/run identifiers before using them in findings or correlation keys; control characters and oversized identifiers are omitted rather than propagated.
- Finding code, status, and message fields are bounded and normalized before entering the unified report. Unknown or malformed severity values are conservatively mapped to `info`.
- Non-finite floating-point metadata is omitted so central JSON output cannot inherit NaN or infinity values from an analyzer report.
- Added regression coverage for control-character injection, oversized labels/messages/run IDs, invalid severities, and non-finite confidence metadata.
- Targeted validation on Python 3.13: 122 tests passed across central intelligence, workflow, integration, recheck, validation integrity, CLI, and report outputs. Full-suite, matrix, native-sandbox, and Termux acceptance remain pending.

## 0.36.4 — 2026-12-04 — Central Evidence and Recheck Integration

- Central Intelligence now retains workflow before/after state-diff evidence only when it matches the bounded, value-free state-diff schema; malformed, oversized, inconsistent, or value-bearing evidence is omitted and counted.
- Added central evidence counts for complete/incomplete/invalid state diffs and a summary of explicitly supplied recheck outcomes. Missing recheck data is not treated as a successful recheck.
- Unified findings retain supported recheck outcome metadata and preserve the originating engine.
- Added regression coverage for valid evidence retention, incomplete evidence accounting, malformed evidence rejection, and prevention of raw-value leakage.
- Validation on Python 3.13: 118 targeted central/workflow/recheck/integrity/CLI/report tests passed. Full-suite acceptance remains pending.

## 0.36.4 — 2026-12-04 — Central Intelligence Integration Follow-up

- Central cross-engine correlations now include `test_run_id` when supplied, so findings from distinct test runs cannot be merged merely because principal and resource identifiers match.
- Correlation output preserves the run identifier and documents this isolation rule; inputs without run identifiers retain their prior behavior.
- Added a regression test proving that two runs using the same principal/resource remain separate while same-run engine findings still correlate.

## 0.36.4 — 2026-12-04 — Central Intelligence Integration

- Added an offline Central Intelligence orchestrator for authentication, authorization, field-authorization, and workflow reports.
- Added principal/resource correlation across engine findings while preserving engine provenance and conservative limitations.
- Added `--central-audit` and `--central-output` for a single-config, multi-engine run.
- Added validation for bounded config size, supported engine names, duplicate JSON keys, and config-relative input paths.
- Added regression coverage for cross-engine correlation, invalid configuration, and CLI report output.
- Validation: targeted central/security/reporting test groups passed; this is not a full-suite acceptance run.

## 0.36.4 — 2026-12-03 — Workflow Evidence Run Isolation

- Added optional `test_run_id` to workflow observations.
- Scoped resource sequence continuity and idempotency-key correlation to each test run to avoid cross-run evidence contamination.
- Preserved the default behavior and output shape for existing workflow documents.
- Added regression tests for run isolation and input validation.

## 0.36.4 — 2026-12-04 — Field Authorization Drift Precision Fix

- Principal role additions in field-authorization policy drift are now classified as security regressions only when the added role is granted read or update access by the current field catalog.
- Role assignments without any field-level grants remain visible as review changes instead of inflating security-regression counts.
- Added regression tests for both unprivileged and field-granted role additions.
- Validation on Python 3.13: 78 targeted field-authorization, authorization, integration, OpenAPI, CI and output tests passed. Full suite not run in this follow-up.

## 0.36.4 — 2026-12-04 — OpenAPI Referenced Request-Body Drift Fix

- OpenAPI compatibility analysis now resolves local `components/requestBodies` references before checking request-body requiredness and comparing inline request schemas.
- Referenced request-body schema changes and optional-to-required transitions are now reported; removing a referenced request body is still classified as a breaking change without a false requiredness finding.
- Added regression tests for referenced request-body schema/requiredness changes and request-body removal.
- Validation on Python 3.13: 88 targeted schema, authorization-policy, field-authorization, CI and output tests passed. Full suite not run in this follow-up.

## 0.36.4 — 2026-12-03 — Evidence and CI Stability Follow-up

- State-diff comparisons now mark the result incomplete when a sensitive field is added, removed, changed, or cannot be safely compared, without exposing the sensitive field name or value.
- Workflow idempotency analysis does not treat a diff truncation marker as proof that the resource state changed.
- GitLab Code Quality fingerprints now remain stable when unrelated findings are inserted or reordered; duplicate findings with the same check/method retain distinct occurrence fingerprints.
- Added regression tests for sensitive-field evidence completeness and stable CI fingerprints.
- Validation on Python 3.13: 27 CI/output/runner tests passed; 52 plugin-isolation/security/request-safety tests passed and 2 platform-dependent sandbox tests skipped; all 67 Python files compile successfully.
- Full test suite was not completed in this follow-up; native Bubblewrap and macOS Seatbelt integration remain environment-dependent.

## 0.36.4 — 2026-12-03 — Offline Workflow Idempotency Evidence

- Added optional `idempotent_operations` policy declarations and `idempotency_key` observation metadata to offline Workflow Intelligence.
- Correlates repeated keys within the same principal, resource, and operation; reports an observed second state change as `workflow-idempotency-violation`.
- Requires complete privacy-preserving before/after state-diff evidence to classify a replay as having no observed state change. Missing or incomplete evidence remains undetermined.
- Never includes raw idempotency keys in findings or reports. Live stateful mode refuses replay configuration and never resends write requests.
- Added JSON, HTML, Markdown and CLI idempotency summaries, an offline example, and regression tests for successful, violating, missing-evidence, and invalid-configuration cases.
- Added OpenAPI regression tests for property removal, requiredness, request/response removals, and authentication-scheme review classification.
- Hardened workflow evidence validation: before/after diff summaries must agree with their change entries, and a contradictory or incomplete diff cannot verify an idempotency replay.

## 0.36.3 — 2026-12-03 — Report and CI Workflow Consistency

- Added live/offline Workflow Intelligence findings to HTML and Markdown reports, SARIF 2.1.0, and GitLab Code Quality artifacts.
- CI gates now account for confirmed workflow violations and configurable human-review handling of suspected/inconclusive workflow observations; malformed workflow result structures fail closed.
- Added fail-closed validation for workflow findings and summary consistency.
- Corrected SARIF artifact locations to reference the generated report JSON, not the identities file.
- Aligned standalone/live workflow review outcomes with exit code 6.

## 0.36.2 — 2026-12-03 — Plugin Isolation and Release Consistency

- Fixed macOS Seatbelt worker arguments to load the staged, private plugin distribution instead of the original installation path.
- Added regression coverage proving the staged path is passed to the worker and the temporary plugin workspace is removed after worker failure.
- Confirmed fail-closed behavior remains in place when no supported OS sandbox is available; external plugins remain disabled by default.
- Aligned the CLI/report version, package metadata, release documentation, and installation example at 0.36.2.
- Reviewed module boundaries: protocol and analysis engines remain separate modules; the CLI/orchestration module remains large and is intentionally not split in this maintenance patch to avoid a risky public API/import-layout change.
- Targeted extension, dashboard, cleanup, request safety, hardening, and workflow groups passed; native Linux Bubblewrap and macOS Seatbelt integration remain environment-dependent.

## 0.36.1

- Added a hard 16 MiB outbound HTTP request-body limit for both CLI and direct library callers.
- Reject non-bytes request bodies before constructing or sending an HTTP request.
- Added regression tests proving invalid and oversized bodies are refused before network I/O.

## 0.36.0 — 2026-12-03 — Offline Version Drift Intelligence

- Expanded OpenAPI/Swagger baseline diffing to cover effective operation security requirements, authentication scheme changes, inline and nested request/response schemas, enums, selected constraints, and field visibility/sensitivity annotations.
- Added a distinct `security-regression` impact for explicitly weakened declared operation security; security regressions and breaking contract changes fail the schema compatibility gate.
- Added `--authz-baseline` to compare validated role/action grants between saved authorization matrix policies.
- Added `--field-authz-baseline` to compare validated field sensitivity, read/update role grants, read-only settings and shared principal-role assignments.
- Policy drift excludes dynamic resource fixtures and runtime observations; ambiguous changes remain review items, and no network requests are sent.
- Added regression tests for authentication weakening, nested field classification, constraint changes, authz grant expansion, and field-policy drift.

## 0.35.0 — 2026-12-03 — Confirmation-State and Confidence Guardrails

- Corrected report categorization so a BOLA check name alone cannot promote a result to confirmed; the finding must carry explicit `status: confirmed`.
- BOLA records with manual-review, unresolved, or non-reproduced states are categorized as undetermined, not as violations in summaries or SARIF.
- Enforced second-pass downgrade at report calibration: `not_reproduced`, `not_rechecked`, and `second_pass_only` cannot remain confirmed even if stale status metadata says `confirmed`.
- Preserved the original check name and downgrade reason in report details for auditability; raw engine findings remain unchanged because report calibration operates on a copy.
- Added regression cases for status/category consistency and false-positive prevention.

## 0.34.0 — 2026-12-03 — Offline WebSocket Intelligence

- Added a bounded, offline WebSocket observation adapter for handshake metadata, Origin and subprotocol policy, message-size limits, and event-role authorization outcomes.
- Added a dedicated CLI mode (`--websocket-audit`) and a sanitized example capture.
- The adapter never opens sockets, sends frames, accepts payload bodies, validates credentials, or treats a recorded allow/deny outcome as independently reproduced proof.
- Added isolated tests for handshake checks, authorization mismatches, input bounds, duplicate headers/JSON keys, and secret redaction.

# Changelog

## 0.47.41 — 2026-12-05 — WebSocket Policy Drift Comparison

- WebSocket Intelligence accepts an optional version-1 policy baseline through `--websocket-baseline` and compares it with the policy declared by the current offline observation document.
- The comparison detects changes to allowed Origins, required Origin/authentication headers, allowed subprotocols, maximum message size, and per-event role allowlists.
- Compatibility-tightening changes are classified separately from security regressions caused by broadened trust or access, removed handshake requirements, or relaxed message-size limits. Added subprotocols are reported as non-breaking review items.
- The CLI includes drift counts and individual change summaries in its output, emits the comparison in JSON, and returns the policy exit code for breaking changes or security regressions.
- Central Intelligence accepts `websocket_baseline` alongside `websocket` and normalizes policy changes into protocol-scoped findings while preserving native policy locations and impact classifications.
- Baseline input is restricted to a bounded version-1 JSON policy snapshot; no connections, frames, or payloads are processed. The comparison is a static policy review, not proof of deployed behavior.
- Added regression tests for tightening, relaxation, unchanged policies, invalid baselines, output, and CLI exit behavior.


## 0.33.0 — Field Authorization Intelligence

- Added an offline field-level authorization analyzer for declared field sensitivity, read roles, update roles, and read-only properties.
- Added per-principal/resource/field read and update matrices, with explicit allow/deny/unknown observations, coverage gaps, and manual-review findings for unexpected disclosure or modification.
- Added bounded JSON loading, duplicate-key and unknown-key rejection, JSON Pointer validation, role-reference checks, and matrix expansion limits.
- Added `--field-authz-audit` and `--field-authz-output`, a sample field policy/observation document, and regression tests. The mode sends no requests and never includes field values in reports.
- Bumped the development package version to 0.33.0 and documented the observation semantics and limitations.
- Added a cross-engine integration regression covering field authorization, workflow-role evaluation, and before/after state-diff evidence for the same principal and resource; the test also verifies that secret and personal values do not enter serialized evidence.
- Registered field-authorization and cross-engine integration tests in the isolated full-suite runner.

## 0.32.0 — Workflow Intelligence and State Diff Evidence

- Added an offline workflow policy analyzer for recorded resource-state transitions, including role checks, unexpected state changes, sequence-gap reporting, and conservative confirmed/suspected/inconclusive classifications.
- Added the `--workflow-audit` and `--workflow-output` CLI options plus an example policy/observation file; the analyzer never contacts a target or changes resources.
- Added bounded JSON input, duplicate-key and unknown-field rejection, and regression tests for transition decisions and CLI behavior.
- Added `--workflow-policy` for authorized `--stateful` runs. It records state values from the resource owner's before/after reads, applies declared role/operation transitions, and embeds the result in the normal report without adding requests.
- Added example live-policy, identity-role and POST-action files, plus tests for automatic capture, multiple roles, missing state values and unlisted observed states.
- Added a bounded before/after JSON resource comparison for stateful workflow observations. Evidence records changed JSON paths and value types only; raw values are not copied into state-diff output.
- Excluded common credential and personal-data fields from state-diff evidence; capped change counts and recursion depth and marked incomplete comparisons explicitly.
- Integrated state diffs into live workflow observations and findings without adding API requests or new CLI options.
- Added tests for nested changes, sensitive-field exclusion, list handling, limits, validation and report propagation.
- The tool does not infer business rules: the operator must define the state field, valid states, operations and role policy. Missing or ambiguous state evidence remains inconclusive or suspected, not confirmed.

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

## 0.36.4 — 2026-12-04 — Central Context and Evidence Linking

- Cross-engine correlation output now retains bounded operation, field, and role context per originating engine instead of flattening distinct dimensions into one ambiguous context.
- Correlation groups now summarize only their own validated state-diff evidence and explicitly supplied recheck outcomes, preserving the distinction between shared identifiers and proof of causation.
- Central context labels reject control characters, oversized values, and non-string objects; regression tests cover context separation, evidence linkage, and untrusted metadata omission.
- Targeted validation on Python 3.13: 120 tests passed across central intelligence, workflow, integration, recheck, validation integrity, CLI and report outputs. Full-suite acceptance remains pending.


## 0.44.0

- Distinguish engine-local mixed allow/deny observations from genuine cross-engine disagreements.
- Report internally inconsistent engine evidence conservatively instead of overstating a cross-engine conflict.
- Add regression coverage for mixed observations from a single engine.

## 0.47.56 — Bounded Binary Structure Intelligence

- Added a metadata-only binary inspection module for complete PDF, JPEG, ZIP, and OpenXML responses.
- PDF inspection reports bounded marker hints (page-object marker count, encryption, JavaScript, embedded-file, launch, and open-action markers); these are review hints, not PDF validation or vulnerability findings.
- JPEG dimensions are read from a bounded header scan without decoding pixels or parsing EXIF metadata.
- ZIP/OpenXML inspection reads only central-directory metadata. It never extracts members, decompresses archive entries, or returns archive member names/content.
- Reports expose only fixed-schema counts and flags: entry count, declared sizes, compression-ratio hint, encrypted/duplicate/unsafe-path entry counts, and an OpenXML container type hint.
- Partial, truncated, unsupported, malformed, Zip64, oversized, or over-entry-limit inputs are explicitly left incomplete/unsupported rather than guessed.
- Added regression coverage for malformed archives, metadata redaction, path traversal hints, expansion ratios, partial responses, and size limits.
