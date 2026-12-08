# Verification — API Sentinel 0.47.54

Date: 2026-12-07

## Environment and scope

- Source baseline: API Sentinel 0.47.53.
- Targeted regression tests use local synthetic HTTP fixtures only.
- No external API target was contacted.

## Changes verified

- `206 Partial Content` is detected even without a `Content-Range` header.
- A response with `Content-Range` is marked partial even if a nonconforming server
  sends status 200.
- `multipart/byteranges` is marked partial.
- Partial JSON is not parsed and cannot establish an owner baseline.
- Partial text and binary bodies remain undetermined rather than being compared as
  full representations.
- Full-object binary digest metadata is omitted for partial responses.
- Partial owner re-reads after stateful writes cannot be used to report `no_effect`
  or confirm a write.
- Request-trail entries include the `partial_response` boolean.

## Tests executed

| Test group | Result |
|---|---:|
| Focused response intelligence and limits, text, authorization, workflow, central, state diff, stateful, CLI, and output regression selection | 328 passed |
| Full test collection | 821 collected |

The monolithic `pytest -q` run did not complete within the execution window. A
second run excluding `tests/test_matrix.py` also did not complete in the allotted
window while running longer integration/sandbox-related tests. These attempts are
not counted as full-suite passes. The 327 tests above completed successfully.

## Build and installed-wheel validation

- `python -m compileall -q api_sentinel.py tests`: passed.
- `api_sentinel.__version__` and `pyproject.toml` both report `0.47.54`.
- `python -m pip wheel --no-deps --no-build-isolation .`: passed; built
  `api_sentinel-0.47.54-py3-none-any.whl`.
- Installed the wheel into a fresh virtual environment without system site packages;
  `api-sentinel --version` reported `0.47.54` and CLI help completed.
- An installed-wheel smoke test used a local loopback HTTP server returning a 206 JSON
  range response. The installed package marked it partial, declined JSON parsing, and
  omitted full-object digest metadata: passed.

## Platform acceptance not yet completed

- Termux/Android installation, runtime and filesystem behavior have not been tested.
- Full 821-test suite has not completed in the available execution window. Attempts
  both with and without `tests/test_matrix.py` timed out; no full-suite pass is claimed.
- Windows/macOS compatibility has not been independently verified.
