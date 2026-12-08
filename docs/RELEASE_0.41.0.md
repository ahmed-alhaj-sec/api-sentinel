# API Sentinel 0.41.0

## Central comparison coverage

This release tightens central cross-engine observation comparison. An observation is considered compared only when another engine supplies an observation with the same validated principal, resource, test run, operation, field, and role context. Correlations expose complete, partial, or absent comparison coverage and list report-local finding IDs for observations without a cross-engine counterpart.

Conflict records now show outcome sets per engine. A single validated role in a `roles` array is accepted as an unambiguous role; arrays containing multiple roles remain ambiguous and are not expanded into synthetic observations.

## Validation

129 targeted tests passed on Python 3.13 across central intelligence, workflow, integration, recheck, validation-integrity, CLI, and report-output suites. Python compilation and archive integrity are checked during packaging. The full suite, complete authorization matrix, native sandbox tests, and Termux acceptance are still pending.
