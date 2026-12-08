# API Sentinel 0.47.55 — Nested Resource Identifier Paths and Conservative Attribution

Date: 2026-12-07

## What's new

- `--id-field` accepts a top-level field name, a dotted JSON object path such as
  `metadata.resource.key`, or an RFC 6901 JSON Pointer such as
  `/metadata/resource/key`.
- Matching and listing discovery use the same path resolver.
- Array indexes are not accepted as identifiers because array positions are not
  stable resource keys. Invalid pointers and paths are rejected before requests.
- Authorization findings include bounded `resource_attribution` metadata with
  booleans/counts only, not response values.
- If the response has neither a resource identifier nor owner metadata, an exact
  same-path representation match is recorded as `path_bound_exact_candidate` and
  remains undetermined. It is not treated as proof of private ownership because
  public/shared access cannot be excluded.

## Safety boundaries

- No ownership is inferred from response similarity alone.
- Unattributed collection items remain ambiguous and are not tested.
- Findings based on an explicitly declared or inferred identifier still follow the
  existing owner-field, principal, policy, and recheck rules.
- Tests use local synthetic HTTP fixtures only; no external API is contacted.

## Verification summary

- 830 tests collected across 46 modules; 828 passed and 2 sandbox-dependent plugin tests were skipped.
- The 28-scenario synthetic authorization matrix completed with 842 local requests, 0 false positives, 0 false negatives, 0 errors, and no fixture residue.
- Wheel build, version/help commands, and installed-wheel loopback smoke passed.
- The monolithic runner was not claimed as a single uninterrupted pass; test modules were completed using isolated groups and separately run demo/matrix modules.
- Termux/Android runtime verification remains outstanding.
