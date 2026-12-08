# API Sentinel 0.36.2

## Plugin isolation and cleanup

- Fixed the macOS Seatbelt command to pass the staged private plugin distribution directory to the isolated worker. The prior code could pass the original installation root even though only the staged directory was granted read access.
- Added a regression test for the worker's staged-plugin path.
- Added a failure-path test proving the temporary workspace is deleted after a sandbox worker exits unsuccessfully. The workspace remains managed by `TemporaryDirectory`; timeout handling still terminates the sandbox process group before cleanup.
- External plugins remain opt-in and fail closed when Bubblewrap (Linux) or Seatbelt (macOS) is unavailable. Windows and unsupported environments do not get an unsandboxed fallback.

## Architecture review

- REST/orchestration, GraphQL, OpenAPI, authentication, authorization, workflow, state diff, field authorization, WebSocket, plugin, dashboard, CI, and performance logic have dedicated top-level modules.
- `api_sentinel.py` remains the main CLI and runtime orchestrator (approximately 273 KB in this source snapshot). A broad split is not included in this patch because moving its public functions and shared runtime state would risk breaking imports and integrations.
- The package continues to use the existing `py-modules` layout to preserve current import names and the `api-sentinel` entry point. A future modularization should be staged behind compatibility tests rather than performed as a large rewrite.

## Version consistency

The Python CLI/report version and package metadata now both identify this release as `0.36.2`. The README wheel-install example is updated accordingly.

## Validation

- Plugin and dashboard group: 32 passed, 2 skipped; 16 dashboard tests passed.
- CLI/output version tests: 5 passed; both source and installed CLI report `0.36.2`.
- Request, cleanup, response-limit, and input-limit group: 57 passed.
- Security-hardening group: 8 passed.
- Workflow/field/state-diff integration group: 46 passed.
- The completed groups plus CLI/output version smoke tests total 164 passing tests and 2 skips.
- The separate CI/performance/compatibility group did not complete within the command's 120-second execution window; no success claim is made for that group or for the complete suite.
- Native Bubblewrap and Seatbelt live containment were not both available in this environment; the two platform-dependent integration tests remained skipped.
