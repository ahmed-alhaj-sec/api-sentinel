# API Sentinel 0.47.57 — Explicit POST Response-Disclosure Checks

## What changed

`--actions FILE` now supports an optional `protected_response_fields` array for a declared POST sub-action. Each entry is a dotted JSON object path selected by the operator. The path is resolved in the owner's pre-action resource snapshot and in the non-owner's complete JSON POST response.

A response-only action may omit `expect` and provide `protected_response_fields` instead. A matching non-null scalar value is reported as a cross-identity response-data disclosure even if the HTTP status is 403. This is deliberately explicit: the tool does not infer which arbitrary response fields are sensitive.

Existing state-changing actions using `expect` remain compatible. A POST is never replayed. When `expect` is absent, the response-only check does not claim to assess server-side state changes and does not add an owner-side post-write read.

## Evidence and privacy limits

- Only complete, valid JSON response bodies are compared.
- Only non-null scalar JSON values are used as equality tokens; arrays and compound objects are not followed or compared.
- Partial, truncated, malformed, non-JSON, missing-path, null and non-scalar evidence is not treated as a match. Incomplete comparisons remain undetermined.
- A complete empty response (for example 204) has no response-body field disclosure to report.
- Field names and values are omitted from findings and reports. Only counts and an evidence-kind marker are retained.
- The POST is sent once and is not replayed. The finding is calibrated without a second POST, and the response-only mode does not assess state changes.
- Only actions declared by the operator are sent. The feature still requires the opt-in stateful flow and `--allow-destructive`; use it only against a disposable, explicitly authorized environment.

## Build

- Python package version: `0.47.57`
- Wheel: `api_sentinel-0.47.57-py3-none-any.whl`
- Runtime dependencies: `packaging>=23`
- Python requirement: `>=3.9`
