# API Sentinel 0.47.20

## Cross-engine test-run isolation

This release makes `test_run_id` available consistently in offline authorization, field-authorization, and workflow observations.

- Authorization observations may carry an optional 1–128 character printable `test_run_id`.
- Field-authorization observations accept the same optional run identifier.
- Repeated authorization or field observations for the same principal/resource/action (and field, where applicable) are valid when they belong to different runs, and remain invalid as duplicates within the same run.
- Each represented run receives a separate expected matrix and coverage calculation. Existing matrix-size limits are applied after multiplying by the run count.
- Findings and matrix rows retain the run identifier so Central Intelligence can correlate only within the same execution.
- Workflow now represents an omitted run ID as an unscoped `None` value. A literal `test_run_id: "default"` is preserved as a named run and no longer collides with the omitted legacy value.
- Field-authorization policy drift now emits correctly escaped JSON Pointer paths for principal-role assignments, ending at `/roles`.

No target API requests or active-scan behavior were added. These changes apply to local, offline input documents and reports.

## Compatibility

Documents that omit `test_run_id` retain the unscoped behavior and report rows continue to omit the field. Documents with one run are treated as one matrix. Documents with multiple run IDs receive one full policy matrix per represented run; the configured matrix-check limits still apply.

## Verification status

See [VERIFICATION_0.47.20.md](VERIFICATION_0.47.20.md) for the exact targeted tests, grouped-suite results, build/install checks, and remaining timeout limitations.
