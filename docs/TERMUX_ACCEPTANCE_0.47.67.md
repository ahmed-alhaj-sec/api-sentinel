# Termux acceptance — API Sentinel 0.47.67

This version adds HMAC receipt v2 and changes the Central CLI export order. Run the focused group on the actual Android/Termux installation:

```bash
termux-setup-storage
cd ~/storage/downloads
unzip -o API-Sentinel-0.47.67-redaction-safe-hmac-receipts.zip -d "$HOME"
cd "$HOME/API-Sentinel-0.47.67"
python -m pip install pytest packaging
python -m compileall -q .
python tests/run_all.py --group central
python -m api_sentinel --version
```

Expected version: `api-sentinel 0.47.67`.

## HMAC smoke test

Create an ephemeral key in the current shell. Preserve it securely if the receipt must be verified in a later shell/session:

```bash
export API_SENTINEL_RECEIPT_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

Create and verify a receipt using the bundled offline authorization example:

```bash
cat > central-config.json <<'JSON'
{
  "version": 1,
  "inputs": {
    "authorization": "examples/authorization-matrix.json"
  }
}
JSON

python -m api_sentinel \
  --central-audit central-config.json \
  --central-output central-report.json \
  --central-receipt-output central-report.receipt.json \
  --central-receipt-hmac-env API_SENTINEL_RECEIPT_KEY

python -m api_sentinel \
  --verify-central-receipt central-report.json \
  --central-receipt central-report.receipt.json \
  --central-receipt-hmac-env API_SENTINEL_RECEIPT_KEY
```

Expected verification: `Detached central receipt: pass`, `authentication=pass`, and exit code 0. Then try a different 32-byte-or-longer key and confirm that verification returns exit code 6 with `receipt_hmac_mismatch`. Do not share the key in terminal screenshots or chat logs.

The HMAC key is a shared secret. A valid HMAC demonstrates possession of that key, not personal identity or non-repudiation. Keep the key and receipt separately protected from the report.
