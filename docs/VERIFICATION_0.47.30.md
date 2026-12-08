# Verification — API Sentinel 0.47.30

Environment: Linux container, Python 3.13.5.

- The compatibility-workflow regression test checks that `.github/workflows/compatibility.yml` is present and declares Python 3.9–3.13 on Ubuntu and macOS, with the isolated test runner, compilation, and CLI check.
- All 13 isolated test groups completed individually: **683 passed, 2 skipped, 0 failed**. The two skips are the platform-dependent plugin sandbox integration tests.
- Synthetic authorization matrix: **27 scenarios, 67 cases, 186 accesses, 805 fixture requests, 0 residue**; TP=66, TN=92, FP=0, FN=0, UNDETERMINED=10, UNDECIDABLE_FLAGGED=12, NEEDS_INPUT=6, ERROR=0; PASS=158, FAIL=0, NOT_DECIDED=28. These are fixture-corpus results, not detection rates.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.30`.
- The single ungrouped `python tests/run_all.py` invocation exceeded the 300-second execution limit during group 3. The full set of 13 groups was then executed independently and completed successfully; the synthetic matrix was run separately.
- GitHub-hosted Ubuntu/macOS matrix jobs have not been run from this environment.
- Native Python 3.9–3.12, Termux/Android, Windows, and macOS runtime acceptance remain unverified here.
- A single end-to-end `python tests/run_all.py` invocation is not claimed as passing; its 13 constituent groups and synthetic matrix were validated independently.
- Compatibility workflow YAML parsed successfully in the available environment.
- Wheel build: `api_sentinel-0.47.30-py3-none-any.whl` built successfully (208,432 bytes; SHA-256 `32f37d25d9d8eba2e26b4ad13e540ea090d4bae0f582b81246152edcddac3aa2`).
- Fresh virtual environment: Wheel installation succeeded and its `api-sentinel --version` command returned `api-sentinel 0.47.30`.
- Source ZIP: integrity check passed (`ZipFile.testzip()` returned `None`); 186 entries; `.github/workflows/compatibility.yml` is included.
