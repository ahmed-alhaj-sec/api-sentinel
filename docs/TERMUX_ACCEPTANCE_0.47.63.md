# Termux acceptance — API Sentinel 0.47.63

Run these commands in Termux after downloading the release ZIP into Android's Downloads folder:

```bash
termux-setup-storage
pkg update
pkg install python unzip -y
cd ~/storage/downloads
unzip -o API-Sentinel-0.47.63-integrated-normalized-finding-integrity.zip -d "$HOME"
cd "$HOME/API-Sentinel-0.47.63"
python -m pip install pytest packaging
python -m compileall -q .
python tests/run_all.py --group central
python -m api_sentinel --version
```

The expected version output is `api-sentinel 0.47.63`. The central group should complete without failures. A successful result on this device is still needed before claiming Termux/Python 3.14 compatibility.
