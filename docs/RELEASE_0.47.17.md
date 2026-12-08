# API Sentinel 0.47.17

This release strengthens the state-diff evidence contract without changing report fields or CLI options.

- Added a shared validator that checks whether each change kind agrees with its before/after value types.
- Applied the validator in both Workflow Intelligence input validation and Central Intelligence evidence normalization.
- Whole-resource additions and removals are accepted only at the root JSON Pointer.
- Added regression tests for malformed semantic metadata and valid state-diff engine output.

The change is defensive validation only. It does not contact APIs or activate additional scanning behavior.
