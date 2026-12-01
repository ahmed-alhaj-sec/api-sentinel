# API Sentinel 0.31.1 — Remediation Report

## Changes in this patched working copy

- The external-plugin worker receives a parent-resolved module/attribute target and imports it only in the sandboxed child.
- Python starts with isolated mode and `-S`; Linux masks shared `site-packages`, and macOS denies reads from those shared package trees.
- Added private plugin staging: only the selected distribution and its transitive declared dependencies are copied from metadata file inventories into a temporary package root.
- Dependency markers and installed versions are validated using the declared `packaging` runtime dependency. Missing dependencies, incompatible versions, unsafe paths, conflicting files, incomplete inventories, or missing validation support fail closed.
- Staging is bounded to 20,000 files and 256 MiB. The staged tree is mounted read-only and removed with the temporary execution directory.
- Linux and macOS sandbox command builders accept the staged root explicitly; the worker no longer needs the original shared package directory.
- The ineffective `RLIMIT_DATA` fallback remains removed. If address-space limits are unavailable, execution fails closed.

## Verification performed in this working copy

- **412 tests collected; 410 passed and 2 skipped** when run in isolated test modules/groups.
- `tests/test_plugin_architecture.py`: **29 passed, 2 skipped**; Dashboard tests: **16 passed**.
- Python 3.9 grammar compatibility test passed under Python 3.13.5. This is not a Python 3.9 runtime test.
- Synthetic authorization matrix: 27 scenarios, 67 cases, 186 accesses, 805 local fixture requests, 0 residue; 158 PASS, 0 FAIL, 28 NOT DECIDED.
- Python compilation checks passed. A wheel built successfully with `pip wheel --no-deps --no-build-isolation`.

The two skipped tests are live OS containment integrations: Bubblewrap was not installed on the Linux verification host, and the host was not macOS. Test modules/groups and the synthetic matrix completed separately; a single monolithic `tests/run_all.py` invocation exceeded the execution-host time limit.

## Remaining verification limits

1. Live Bubblewrap containment still needs to run on a supported Linux host with Bubblewrap and user namespaces.
2. Live Seatbelt containment still needs to run on macOS.
3. Python 3.9 runtime execution, Android/Termux runtime execution, and hosted GitHub Actions/GitLab CI runs have not been performed here.
4. A sustained benchmark with millions of reports and an independent adversarial security audit remain outstanding.
5. These tests do not prove that the sandbox is immune to kernel or sandbox escapes.

Built-in plugin behavior and existing project test coverage passed in the available Linux/Python 3.13.5 environment.
