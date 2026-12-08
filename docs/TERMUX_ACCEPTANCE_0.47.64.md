# Termux acceptance — API Sentinel 0.47.64

Run on the Android device from the folder containing the ZIP:

```bash
termux-setup-storage
cd ~/storage/downloads
unzip -o API-Sentinel-0.47.64-central-report-integrity.zip -d "$HOME"
cd "$HOME/API-Sentinel-0.47.64"
python -m pip install pytest packaging
python -m compileall -q .
python tests/run_all.py --group central
python -m api_sentinel --version
```

Expected version: `0.47.64`. A successful local run is still required before claiming Android/Termux or Python 3.14.10 validation.
