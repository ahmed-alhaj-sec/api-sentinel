# API Sentinel 0.47.29 — Matrix Estimate Input Normalization

- Matrix workload estimation treats string/bytes `owns` values as one resource identifier rather than iterating their characters.
- Invalid non-iterable `owns` values now raise a clear `ValueError` instead of leaking an incidental `TypeError`.
- Existing list, tuple, set, and generator handling remains streaming and deduplicated per identity.
- Added regression tests for string shorthand and malformed non-iterable values.
- No request execution, network behavior, report schema, or authorization decision semantics changed.

## Verification

See `VERIFICATION_0.47.29.md` for exact test groups and packaging checks. Full-suite and Termux verification remain outstanding.
