# API Sentinel 0.47.66 — Detached Central Intelligence integrity receipts

## Included

- Detached JSON receipt for a verified Central Intelligence report.
- Receipt fields: report SHA-256, ordered finding-chain head, finding count, receipt version, algorithm, scope, and tool version.
- Offline CLI verification against the saved report.
- Receipt creation is refused unless the live report audit, report digest, and finding chain all pass.
- Backward compatibility: existing 0.47.65 reports and commands remain readable; receipt support is additive.

## CLI

Create a report and its separate receipt:

```bash
python -m api_sentinel --central-audit central.json \
  --central-output central-report.json \
  --central-receipt-output central-report.receipt.json
```

Verify later:

```bash
python -m api_sentinel \
  --verify-central-receipt central-report.json \
  --central-receipt central-report.receipt.json
```

Store the receipt independently from the report (for example, in a controlled artifact store or a separately retained backup). It is an unkeyed reference, not a digital signature, authorship proof, or evidence-custody guarantee.
