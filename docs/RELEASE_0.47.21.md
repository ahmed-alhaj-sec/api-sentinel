# API Sentinel 0.47.21

Date: 2026-12-04

## Strict recheck calibration and report semantics

This release closes a trust-boundary gap in finding calibration. A `Finding` supplied by a library caller could contain an unrecognized `details.recheck` value together with a calibration block carrying the current calibration model label. The old idempotency shortcut could preserve the confirmed state without validating that outcome.

The calibration path now validates a supplied recheck outcome before considering an existing calibration block. Unrecognized and non-string outcomes are converted into an undetermined result, with low confidence and zero score. The existing calibration shortcut now checks its core semantic fields and a finite score before reusing the result.

The current report schema validator also checks calibration semantics after structural and integrity checks. It rejects confirmed BOLA findings whose calibration metadata contradicts the source recheck, claims automatic impact assessment, infers critical severity, or grants high confidence without a reproduced second pass. This remains compatible with existing report fields and schema version 5; no new scan behavior or target requests were introduced.

See [VERIFICATION_0.47.21.md](VERIFICATION_0.47.21.md) for the exact test groups and build results.
