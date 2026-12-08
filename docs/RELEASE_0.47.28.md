# API Sentinel 0.47.28 — Plugin Entry-Point Ownership Validation

## Changes

- External plugin distribution staging verifies that the module named by the selected entry point is actually included in that distribution's own file inventory.
- Entry points that redirect to a standard-library module or a module owned only by a dependency are rejected before staging or plugin import.
- Unsafe/absolute/traversal inventory paths are rejected before the ownership check, and a filesystem-root distribution base is rejected.
- Plugin CLI results are recursively redacted before JSON serialization and written atomically. Numeric category/severity/status aggregates retain their harmless labels, while credential-named fields and credential-like values remain redacted.
- Existing transitive dependency staging, bounded resource controls, and OS-sandbox-only execution remain in place.

## Compatibility

- Plugin API version remains `1.0`.
- JSON report schemas and CLI options are unchanged.
- Built-in `report-overview` remains in-process; third-party plugins remain disabled by default and require an available supported OS sandbox.

## Build artifacts

- Source ZIP: 190 files; ZIP integrity verification passed.
- Python Wheel: `api_sentinel-0.47.28-py3-none-any.whl`, 576,480 bytes.
- SHA-256 checksums are provided separately in `SHA256SUMS_0.47.28.txt`.

## Safety boundaries

- No network requests or target API interactions are performed by this change.
- A valid plugin entry point must refer to a module shipped by the selected plugin distribution, not a module supplied only by another dependency.
