# API Sentinel 0.31.1 — Patch Review

## Scope

This patch repairs the existing external-plugin sandbox path. It adds no user-facing feature and does not change the report schema or active-scan behavior.

## Changes

- The parent resolves and validates the selected entry-point module/attribute from metadata; plugin code is imported only in the sandbox worker.
- The selected plugin distribution and transitive declared dependencies are staged from their metadata file inventories into a private temporary package root.
- Dependency markers and version constraints are checked; incomplete inventories, unsafe paths, missing/incompatible dependencies, conflicts, and staging-limit violations fail closed.
- Staging is limited to 20,000 files and 256 MiB. Only the staged package root is exposed to the worker; shared host `site-packages` remains masked/denied.
- Linux Bubblewrap and macOS Seatbelt command builders receive the staged root explicitly and mount/read it read-only.
- `packaging>=23` is declared because dependency parsing and version validation are required for safe staging.
- Added regression tests for staging selected files, transitive dependencies, unrelated-package exclusion, unsafe paths, and missing dependencies.

## Verification

- **412 tests collected; 410 passed, 2 skipped** across isolated test modules/groups.
- Plugin architecture: 29 passed, 2 skipped; Dashboard: 16 passed.
- Python 3.9 grammar check passed under Python 3.13.5; this is not execution under Python 3.9.
- Synthetic authorization matrix: 158 PASS, 0 FAIL, 28 NOT DECIDED; 805 fixture requests; 0 cleanup residue.
- Python compilation and wheel build passed.

## Not yet verified

- The two skipped tests are live Bubblewrap and macOS Seatbelt integrations. Bubblewrap was unavailable and this host was Linux, not macOS.
- Python 3.9 runtime, Android/Termux runtime, real hosted GitHub Actions/GitLab CI, and sustained million-report benchmarks have not been run.
- No independent adversarial security audit has been performed. This patch does not claim that the OS sandboxes are escape-proof.
