# API Sentinel 0.47.67 — Redaction-safe receipts and optional HMAC

## Included

- Central report redaction now happens before checksum refresh, JSON export, HTML/SARIF rendering, and detached receipt creation.
- Derived normalized-finding checksums, ordered finding chain, and whole-report checksum are rebuilt only when the original report passes its provenance audit. Existing invalid provenance is never silently repaired.
- Receipt v2 optionally authenticates the detached receipt metadata using HMAC-SHA256.
- HMAC key material is read only from a named environment variable. The UTF-8 value must be at least 32 bytes. It is not accepted as a CLI argument and is never embedded in the report or receipt.
- Receipt v1 remains supported for backward compatibility. V2 verification requires the original shared key; missing/wrong keys return an undetermined verification result.
- HMAC verification uses constant-time comparison.

## Create a keyed receipt

Generate a random key in the current Termux shell (keep it in a trusted secret store for later verification):

```bash
export API_SENTINEL_RECEIPT_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

Create a report and receipt:

```bash
python -m api_sentinel --central-audit central-config.json \
  --central-output central-report.json \
  --central-receipt-output central-report.receipt.json \
  --central-receipt-hmac-env API_SENTINEL_RECEIPT_KEY
```

Verify them later with the same key available in the environment:

```bash
python -m api_sentinel \
  --verify-central-receipt central-report.json \
  --central-receipt central-report.receipt.json \
  --central-receipt-hmac-env API_SENTINEL_RECEIPT_KEY
```

The key must be retained securely; do not put it in command-line arguments, reports, source control, chat, or screenshots. A lost key makes a v2 receipt unverifiable. A v1 receipt remains unkeyed and can still be checked without HMAC.

## Security boundaries

HMAC proves that the receipt was created or authenticated by someone possessing the shared secret. It does not identify a person, provide non-repudiation, prove evidence custody, validate a reported vulnerability, or prove that an API is secure. Keep the report and receipt in separate trusted storage. Rotate shared keys with a documented process and keep prior keys available as needed to verify older receipts.
