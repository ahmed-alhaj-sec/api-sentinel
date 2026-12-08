# Termux acceptance check — API Sentinel 0.47.62

These commands check the release on the Android/Termux device. They do not contact or scan any API target; the listed tests use local fixtures.

## 1. Extract the source archive

After downloading `API-Sentinel-0.47.62-integrated-provenance-audit.zip` to Android Downloads:

```sh
termux-setup-storage
pkg update && pkg upgrade -y
pkg install python unzip -y
cd ~/storage/downloads
unzip -o API-Sentinel-0.47.62-integrated-provenance-audit.zip -d "$HOME"
cd "$HOME/API-Sentinel-0.47.62"
python --version
```

## 2. Install test dependencies

```sh
python -m pip install packaging pytest
```

## 3. Run local release checks

```sh
python -m compileall -q .
python -m pytest -q tests/test_provenance_integrity_audit.py tests/test_central_provenance_integration.py tests/test_central_intelligence.py tests/test_outputs.py
python -c "import api_sentinel; print(api_sentinel.__version__)"
```

Expected version output: `0.47.62`.

## 4. Additional verification

To run every test module, execute them in smaller groups if a single command reaches the Termux memory or time limit. Record the exact passed/skipped/failed counts and any traceback. A timeout is not a pass. Do not use live target URLs or credentials for this offline acceptance check.
