# API Sentinel 0.47.68

## HMAC receipt key-ID pinning

This release adds optional key-slot pinning for detached HMAC receipt verification. Supply `--central-receipt-expected-key-id ID` together with `--central-receipt-hmac-env ENV` and the offline verification arguments. A receipt whose authenticated `key_id` does not match the expected value is rejected before report-integrity checks are accepted.

The option is intentionally opt-in. Existing HMAC v2 receipts and unkeyed v1 receipts continue to verify as before when no expected key ID is specified. If a key ID is required, an unkeyed legacy receipt is rejected because it has no authenticated key identity.

The key ID is a label for a shared-key slot, not a person identity. HMAC proves possession of the shared key; it does not provide non-repudiation.
