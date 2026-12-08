# Termux acceptance — API Sentinel 0.47.66

The prior 0.47.65 Central checks were reported passing on Termux/Python 3.14. This release adds detached receipt support, so run the receipt-aware Central group once on the device.

```bash
termux-setup-storage
cd ~/storage/downloads
unzip -o API-Sentinel-0.47.66-detached-central-integrity-receipts.zip -d "$HOME"
cd "$HOME/API-Sentinel-0.47.66"
python -m pip install pytest packaging
python -m compileall -q .
python tests/run_all.py --group central
python -m api_sentinel --version
```

Expected version output:

```text
api-sentinel 0.47.66
```

The Central group runs the cross-engine tests, provenance audit, integration tests, and detached-receipt round-trip/tamper tests. The pytest deprecation warning previously observed from the installed `anyio` plugin is not itself a test failure; record the warning if it remains, but report the actual pytest exit code and pass/skip/fail totals.

To manually exercise the CLI receipt flow with the bundled authorization example, from the project directory:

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
  --central-receipt-output central-report.receipt.json

python -m api_sentinel \
  --verify-central-receipt central-report.json \
  --central-receipt central-report.receipt.json
```

The verification command should report `Detached central receipt: pass` and exit with code 0. The receipt is an unkeyed reference, not a signature; store it separately in a trusted location.
