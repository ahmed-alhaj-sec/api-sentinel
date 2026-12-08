# Verification record — API Sentinel 0.47.68

## Feature verification

- Matching expected HMAC key ID is accepted when the MAC is valid.
- Mismatched expected key ID is rejected with `receipt_key_id_mismatch`.
- A legacy v1 receipt is rejected when an expected HMAC key ID is explicitly required.
- CLI verification accepts a matching key ID and returns an undetermined status for a mismatch.
- Existing v1/v2 receipt behavior remains covered by the receipt regression suite.

## Local build environment

- Python: 3.13
- `python -m compileall -q .`: passed.
- Focused regression set: 145 passed.
- Central group: 137 passed across four test files.
- False-positive group: 30 passed.
- Engine group: 9 passed.
- Wheel build with `--no-build-isolation`: passed.
- Wheel installed into an isolated target directory and import/version check: passed (`0.47.68`).

The remaining full test groups were not all completed in this build session; one combined group loop exceeded the execution time limit while entering Authorization. No claim of a complete all-groups run is made. The user's Android/Termux Python 3.14 validation is still required for this release.
