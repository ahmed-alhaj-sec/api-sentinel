# API Sentinel 0.47.13 Verification

## Scope

This release adds a regression assertion for JSON persistence compatibility of Central Intelligence source provenance. The source finding index, source report SHA-256, and raw finding count must remain linked after JSON serialization and parsing.

## Validation

- Targeted Central Intelligence, response intelligence, CI integration, output, and Python compatibility tests are run for this release.
- Full-suite execution exceeded the available execution window in this environment and is not counted as a pass.
- Windows, macOS, and Termux are not independently validated in this environment.

## Provenance limitation

SHA-256 fingerprints identify report content but are not digital signatures and do not authenticate authorship or custody.

## Results

- Targeted test groups: **103 passed**.
- `python -m compileall -q .`: passed.
- CLI version from source: `api-sentinel 0.47.13`.
- Wheel built with the locally installed setuptools using `--no-build-isolation` (network access was unavailable for isolated build dependency installation).
- Wheel installed in a clean virtual environment with system site packages; installed CLI reported `api-sentinel 0.47.13`.
- ZIP integrity check: passed.
