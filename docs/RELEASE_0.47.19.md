# API Sentinel 0.47.19

This release improves principal-to-role provenance across the authorization analyzers and Central Intelligence, and detects role-assignment drift in authorization policy comparisons.

- Authorization Deep Analysis findings now include the validated roles assigned to the affected principal.
- Field Authorization findings now include the validated roles assigned to the affected principal.
- Central Intelligence preserves role context from the real analyzer outputs. A single role can be used as an unambiguous role dimension; multiple roles remain grouped as a list and are not expanded into synthetic observations.
- Authorization policy drift now compares role assignments for principals present in both snapshots. A newly assigned role with declared action grants is classified as a potential security regression; an addition without action grants and a removal are review items.
- Added regression coverage for role provenance, cross-engine correlation, additions/removals, and the CLI policy gate.

No network behavior, active scanning behavior, or target interaction was added. All changes operate on local policy files and analyzer reports.

Validation covered all 649 collected test cases in bounded groups: 647 passed and 2 platform-specific sandbox tests were skipped. A monolithic test run hit the command time limit, so no single-invocation full-suite pass is claimed. See `VERIFICATION_0.47.19.md` for the exact checks and limitations.
