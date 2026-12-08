# Verification — API Sentinel 0.47.53

## Environment and scope

- Linux x86_64, Python 3.13.5.
- `api_sentinel.__version__` and `pyproject.toml` both report `0.47.53`.
- Tests and smoke checks use local synthetic fixtures only. No external API target was contacted.
- Tenant-scope policy is an offline, read-only authorization-matrix rule. It does not change the separate stateful write workflow.

## Changes verified

- Identity entries can declare scalar `scope_values`, for example `{"tenant_id": "org-north"}`. Unsupported nested values, empty names/strings, and invalid values are rejected.
- An authorization policy can set `resource.scope_field` to the property in the owner record that carries the scope identifier.
- The owner record must agree with the owner's declared scope. A matching accessor scope is allowed; a different accessor scope is expected to be denied.
- Missing or contradictory scope evidence is undetermined; it is not guessed as allow or deny.
- Explicit `read_any_roles`, public-resource and shared-principal exceptions are evaluated before scope comparison. They must only be configured when the application actually permits those cross-scope reads.
- When configured, the read-only matrix performs identity preflight against the declared principal endpoint and refuses comparisons if credentials do not resolve to distinct expected principal IDs. Without preflight, identity independence remains unverified and is warned about.
- README and the generated acceptance matrix document the boundaries. G08 is resolved for explicitly declared rules; G09 is resolved only when preflight is configured.

## Targeted tests executed

| Test module | Result |
|---|---:|
| `tests/test_authorization_policy.py` + `tests/test_identity_independence.py` | 30 passed |
| `tests/test_matrix.py` | 15 passed |
| `tests/test_cli.py` | 30 passed |
| `tests/test_workflow_intelligence.py` | 55 passed |
| **Total targeted tests** | **130 passed** |

- `python -m compileall -q api_sentinel.py tests`: passed.
- `python -m pytest --collect-only -q`: 812 tests collected.
- The targeted modules above passed in separate pytest invocations. This is not a claim that all 812 tests passed.

## Synthetic authorization matrix

Generated with `python tests/authz_matrix/run_matrix.py --update-baseline --write`:

- 28 scenarios, 69 fixture cases, 198 oracle accesses, 842 local requests.
- TP 70, TN 110, FP 0, FN 0.
- UNDETERMINED 10, UNDECIDABLE_FLAGGED 0, UNDECIDABLE_SILENT 0.
- NEEDS_INPUT 8, ERROR 0.
- Verdicts: PASS 180, FAIL 0, NOT_DECIDED 18.
- Residual fixture state: 0.
- Six vulnerable accesses were declined as undetermined; this is an abstention cost, not a pass.

These are small, hand-built synthetic characterization results, not real-world detection rates or proof that an API is secure. The 18 undecided cases remain undecided and are not counted as passes.

## Remaining known gaps

- G04 remains open: binary response contents are fingerprinted but not extracted; partial views and some identical binary responses remain undetermined.
- G16 remains open: representations without a resource ID and without an owner field cannot be attributed reliably, so the engine abstains.
- G02 and G03 remain partial: delayed asynchronous effects and data-returning POST actions without state changes have limited coverage.
- Hidden business rules and undocumented cross-tenant exceptions cannot be inferred; operators must declare policy accurately.

## Build and installed-wheel validation

- `python -m pip wheel --no-deps --no-build-isolation . -w /mnt/data/build04753`: passed; built `api_sentinel-0.47.53-py3-none-any.whl`.
- Installed the wheel into a fresh virtual environment created without system site packages; `api-sentinel --version` reported `0.47.53`.
- Installed CLI help completed successfully.
- A smoke test imported the installed package and evaluated same-scope allow, cross-scope deny, and missing-scope unknown decisions: passed.
- Source ZIP integrity and SHA256 verification were completed for the delivered artifacts.

## Platform acceptance not yet completed

- Termux/Android installation, runtime and filesystem behavior have not been tested.
- Full 812-test suite has not been certified as one successful monolithic run. No full-suite pass is claimed here.
- Windows/macOS compatibility has not been independently verified.
