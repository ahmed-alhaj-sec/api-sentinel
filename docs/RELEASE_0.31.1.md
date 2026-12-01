# API Sentinel 0.31.1 — External Plugin Sandbox Hardening

Development patch release building on 0.31.0. This release focuses on the external-plugin containment boundary; it does not change the report schema or active scanning behavior.

## Implemented

- Corrected Bubblewrap namespace ordering. `--disable-userns` is now paired with an explicit `--unshare-user`; the assert-only flag was removed because it checks a condition but does not establish it.
- Explicitly pass the plugin distribution root to the worker, which adds that read-only root to its isolated import path. No inherited `PYTHONPATH` is required.
- Expanded Linux seccomp denials for socket message APIs, namespace entry/creation, and sensitive kernel interfaces. The filter is installed after the interpreter starts but before external plugin metadata/import execution. Threads remain available for ordinary Python libraries.
- Corrected macOS output-channel placement so the worker writes its result into the dedicated writable work directory. `/dev/null` standard-stream redirection is explicitly allowed by the Seatbelt profile.
- Added gated live integration tests that exercise host-file access, network socket creation, child-process creation, the permitted temporary workspace, plugin crashes, and hard timeout cleanup.

## Verification in this session

- Plugin and Dashboard test group: **40 passed, 2 skipped** (`test_plugin_architecture.py`: 24 passed / 2 skipped; `test_dashboard.py`: 16 passed).
- The Linux seccomp worker probe ran on Linux x86_64 / Python 3.13.5: socket creation was denied, subprocess creation was denied, and a normal Python thread was allowed.
- Resource-limit checks verified core dumps disabled, open file descriptors capped at 32, CPU capped at 5/6 seconds, and individual file size capped at 2 MiB.
- A Linux user/mount/PID/network namespace smoke check using the host `unshare` utility succeeded. This is a kernel capability check only; it does not validate the Bubblewrap launcher.
- The complete ten-group test runner exceeded the execution-host time limit during the authorization group; groups after that point were not run in that invocation. No full-suite pass is claimed.
- The two live integration tests were skipped: Bubblewrap is not installed on the available host, and the host is not macOS. Therefore no claim is made that the full Linux Bubblewrap or macOS Seatbelt boundary passed live containment testing.

## Release blockers / not verified

- Run the live Linux Bubblewrap test on a supported Linux host with Bubblewrap installed and user namespaces available.
- Run the live macOS Seatbelt test on an actual macOS runner. `sandbox-exec` availability and profile behavior vary by macOS release.
- Run dedicated adversarial sandbox review and independent security review. The synthetic probes validate selected controls, not every possible escape path.
- This is a development patch, not a declaration that the sandbox is escape-proof or production-certified. Both platform-specific live tests must pass before considering the plugin sandbox fully verified.


## Follow-up remediation in the patched working copy

- Added a fail-closed check that refuses external plugin distributions whose metadata root
  overlaps the active interpreter's shared `site-packages` or interpreter prefix. Read-only
  access is not confidentiality isolation; a normal pip installation exposes unrelated
  packages in that directory.
- Linux now masks shared site-package directories with tmpfs mounts and starts Python with
  `-I -S`; the selected isolated plugin root is mounted separately at `/opt/api-sentinel-plugin`.
- macOS now starts Python with `-I -S` and adds explicit deny rules for shared site-package
  subtrees, even when they sit beneath a broader standard-library read grant.
- Removed the misleading `RLIMIT_DATA` fallback: if address-space limits are unavailable,
  external plugin execution fails closed rather than claiming an equivalent memory cap.
- Updated plugin sandbox regression tests for shared-root rejection, site-package masking,
  and disabled automatic site initialization.

### Follow-up verification

- All 409 collected tests were executed in separate test batches: **407 passed, 2 skipped**.
  The two skips are the live Bubblewrap and macOS Seatbelt integration tests because the
  available host does not provide those platform runtimes.
- Plugin architecture tests: **26 passed, 2 skipped**.
- Python compatibility, security-hardening, dashboard, CI/CD and scalability group: **48 passed**.
- Wheel build completed successfully with `pip wheel --no-deps --no-build-isolation`.
- The complete suite was not completed in a single pytest process within the execution time
  limit; all collected test files were instead run in batches.

### Remaining release blockers

- Implement and test dedicated plugin distribution staging/discovery before restoring ordinary
  pip-installed third-party plugin execution.
- Run live Bubblewrap and Seatbelt containment tests on their actual operating systems.
- Run adversarial sandbox review and independent security review.
- Python 3.9 and Android/Termux runtime execution were not available in this verification host.


## Latest remediation update — private plugin staging

- Implemented staging of the selected plugin distribution and transitive declared dependencies into a private temporary package root.
- Validates dependency markers and version constraints, rejects unsafe paths/conflicting files/incomplete inventories, and enforces 20,000-file / 256-MiB staging limits.
- Added `packaging>=23` as a runtime dependency for requirement parsing and version checks.
- The staged root is passed directly to the Linux/macOS sandbox command and exposed read-only; shared host package directories remain hidden/denied.
- Added regression coverage for dependency staging and unrelated package exclusion.

### Latest verification

- 412 tests collected: 410 passed, 2 skipped across isolated test modules/groups.
- Plugin architecture: 29 passed, 2 skipped; Dashboard: 16 passed.
- Synthetic authorization matrix: 158 PASS, 0 FAIL, 28 NOT DECIDED; 805 fixture requests; 0 residue.
- Python compile checks and wheel build passed.

### Remaining release blockers

- Live Bubblewrap and macOS Seatbelt containment tests remain unexecuted on their native hosts.
- Python 3.9 runtime, Android/Termux runtime, hosted GitHub Actions/GitLab CI, and sustained large-dashboard benchmarks remain unverified.
- Independent adversarial security review remains outstanding.
