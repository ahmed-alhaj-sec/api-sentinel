# Verification — API Sentinel 0.47.19

## Change verified

Authorization and field-authorization findings now retain the validated roles assigned to each affected principal. Central Intelligence receives those role lists from the real analyzer outputs and exposes the role context in engine correlations. Authorization policy comparison now identifies role assignment drift for principals present in both snapshots. Adding a role with declared action grants is classified as a potential security regression; a role addition without declared action grants and a role removal are review items.

## Executed checks

- Targeted authorization/field/central/workflow/schema/CI/reporting group: **200 passed**.
- Remaining test modules, run in bounded groups: **154 passed**, **69 passed**, **51 passed / 2 skipped**, and **173 passed**.
- Across the partitioned groups, all **649 collected test cases** were covered: **647 passed and 2 skipped**. The skipped cases are live Bubblewrap integration (Linux + bubblewrap required) and live Seatbelt integration (macOS `sandbox-exec` required).
- A single unpartitioned `python -m pytest -q` invocation exceeded the command time limit at approximately 44%; no single-command full-suite pass is claimed. The test modules were instead covered through the bounded group runs listed above.
- `python -m compileall -q .`: passed.
- `python api_sentinel.py --version`: `api-sentinel 0.47.19`.
- `python -m pip wheel . --no-deps --no-build-isolation`: passed; produced `api_sentinel-0.47.19-py3-none-any.whl`.
- Installed the wheel into a fresh virtual environment and verified the installed `api-sentinel --version` command and imports for the authorization, field-authorization, and central-intelligence modules.
- ZIP archive integrity was checked with `ZipFile.testzip()` and the archive was extracted for a second source-tree verification.

## Scope and limitations

All new behavior is offline and consumes local policy documents/reports. Role assignment is derived from the supplied principal policy entry; it is not independently authenticated runtime identity evidence. Linux validation does not establish execution on a physical Termux device. Termux execution remains a separate acceptance check; Windows and macOS are not generally certified by this release. The macOS-specific Seatbelt test was skipped in this Linux environment.
