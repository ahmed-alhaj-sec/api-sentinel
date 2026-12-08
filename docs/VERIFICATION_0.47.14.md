# API Sentinel 0.47.14 Verification

## Scope

This release hardens Central Intelligence against malformed source-report metadata while preserving the existing central report schema. Invalid non-string severities normalize to `info`; mixed in-memory summary key types are filtered before sorting; oversized integer observations are omitted; and the central CLI serializes strict JSON.

## Environment

Validation is performed in the available Linux/Python environment. Termux is the user's target runtime but is not executed in this build environment. Windows and macOS are not independently tested and are not claimed as verified platforms.

## Results

- Central Intelligence regression suite: **49 passed**.
- Focused engine, workflow, integration, rendering, schema and safety groups: **over 500 passing test executions across isolated groups**; 2 optional plugin tests skipped. A combined identity/workflow batch exceeded its execution window, but its component files passed when rerun as smaller isolated groups.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.14`.
- Wheel build and installation in a clean virtual environment: passed.
- Installed CLI smoke test: 4 offline engines ran and emitted strict JSON; the expected exit status was 6 because the sample produced review findings.
- ZIP integrity: `unzip -t` reported no errors; the extracted archive passed the Central Intelligence group (**49 passed**) and the test-runner/Python-compatibility checks (**4 passed**).

The local environment is Linux/Python 3.13.5. Native Termux execution remains pending; Windows and macOS are not independently tested.

## Termux acceptance commands

After extracting the source archive in Termux, run:

```bash
python -m pip install -e ".[dev]"
python api_sentinel.py --version
python tests/run_all.py --group central
```

These commands are documented for the later device-side acceptance pass; they were not executed in this Linux build environment.
