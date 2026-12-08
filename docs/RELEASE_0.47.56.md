# API Sentinel 0.47.56 — Bounded Binary Structure Intelligence

## What's new

- PDF responses receive bounded structural marker hints without extracting document text.
- JPEG dimensions are read from the image header; pixels and EXIF metadata are not decoded.
- ZIP/OpenXML files are inspected through central-directory metadata only. No archive members are extracted or decompressed, and member names/content are not placed in reports.
- Reports include counts and bounded structural indicators that can guide manual review.
- Partial, truncated, malformed, oversized, Zip64, multi-disk, and over-entry-limit inputs remain incomplete or unsupported.

## Safety and interpretation

- PDF marker indicators and archive expansion ratios are review hints, not confirmed findings.
- The inspector does not claim malware detection, complete PDF validation, or full document-content extraction.
- Local synthetic fixtures are used for integration tests; no external API is contacted.

## Verification summary

- 845 tests collected; 843 passed and 2 sandbox-dependent plugin-isolation tests were skipped.
- All test modules were run in isolated groups or individually. The one-shot `tests/run_all.py` command exceeded its execution window and is not claimed as a single uninterrupted pass.
- Wheel build, clean virtual-environment installation, version/help commands, and installed-wheel import smoke passed.
- Termux/Android runtime validation remains outstanding.
