# Verification — API Sentinel 0.47.56

Date: 2026-12-07

## Scope and safety

- Source baseline: API Sentinel 0.47.55.
- Binary inspection is metadata-only and bounded to at most 16 MiB per payload and 2,048 ZIP directory entries.
- The implementation does not extract document text, EXIF metadata, archive members, or embedded objects.
- ZIP inspection reads central-directory metadata only and never decompresses archive members.
- HTTP integration tests use local synthetic loopback fixtures only; no external API was contacted.

## Changes verified

- Added PDF marker hints for page-object markers, encryption, JavaScript, embedded-file, launch-action, and open-action indicators. These are review hints, not a PDF parser or vulnerability verdict.
- Added JPEG dimensions from a bounded header scan without decoding pixel data or parsing EXIF blocks.
- Added ZIP/OpenXML central-directory metadata inspection with a bounded entry count.
- Reports include only entry counts, declared compressed/uncompressed sizes, maximum declared expansion ratio, encrypted/duplicate/unsafe-path counts, and a coarse OpenXML container type hint.
- Archive member names and member payload text are not returned in analysis metadata or reports.
- Partial, truncated, malformed, oversized, Zip64, multi-disk, and over-entry-limit inputs are not treated as complete analyzed files.
- Added a dedicated isolated binary-intelligence test module to the official response group.

## Tests executed

- `pytest --collect-only -q`: **845 tests collected**.
- All test modules completed through isolated official groups or separately where the aggregate runner exceeded its execution window: **843 passed, 2 skipped**.
- `tests/test_binary_intelligence.py`, `tests/test_response_intelligence.py`, and `tests/test_response_limits.py`: **40 passed**.
- The response group including the new binary module: **79 passed**.
- The synthetic authorization matrix test module: **15 passed**.
- Two plugin isolation tests were skipped because the OS sandbox backends (Bubblewrap/Seatbelt) are unavailable in this environment.
- A one-shot `python tests/run_all.py` attempt exceeded the execution window during the authorization group. The affected test files were completed separately; no uninterrupted one-shot run is claimed.

## Build and installed-wheel validation

- `compileall`: passed.
- `api_sentinel.__version__` and `pyproject.toml` both report `0.47.56`.
- Wheel built with `python -m pip wheel --no-deps --no-build-isolation .`.
- Wheel installed in a newly created virtual environment; version and help commands completed.
- Installed-wheel smoke checked the binary inspection module import and the PDF/ZIP metadata-only APIs.

## Known limitations

- PDF text and embedded objects are not extracted. Marker scanning can produce false positives because markers may appear inside streams or other objects.
- ZIP/OpenXML XML member contents are not parsed; only central-directory metadata is inspected.
- Zip64 and multi-disk archives are reported as unsupported by this bounded inspector.
- Declared archive expansion ratios can be forged; a suspicious expansion hint is not proof of a zip bomb.
- No malware detection, complete PDF validation, or full document-content extraction is claimed.
- Termux/Android runtime verification remains outstanding.
