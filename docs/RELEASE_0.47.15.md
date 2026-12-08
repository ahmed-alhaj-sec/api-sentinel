# API Sentinel 0.47.15

This maintenance release hardens the central-report serialization failure path.

- Strict JSON serialization is completed before the output file is written.
- Non-serializable values and non-finite numbers produce a concise controlled error rather than a raw serialization traceback.
- Regression coverage confirms that failed serialization does not create a partial central report.
- Valid central report fields and the existing Termux command workflow remain unchanged.

See `VERIFICATION_0.47.15.md` for the exact checks and environment limitations.
