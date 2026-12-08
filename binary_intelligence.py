"""Bounded, metadata-only inspection for selected binary API responses.

This module deliberately does not extract document text, image metadata blocks,
archive members, or embedded objects.  It returns a small fixed schema containing
structural hints only; archive entry names and payload bytes never leave this module.
"""
from __future__ import annotations

import io
import re
import struct
import zipfile
from typing import Any

MAX_BINARY_INSPECTION_BYTES = 16 * 1024 * 1024
MAX_ZIP_ENTRIES = 2048
MAX_PDF_MARKER_SCAN_BYTES = 8 * 1024 * 1024
MAX_JPEG_SEGMENTS = 256
MAX_JPEG_HEADER_BYTES = 512 * 1024

_PDF_MARKERS = {
    "encrypted": re.compile(rb"/Encrypt\b"),
    "javascript": re.compile(rb"/JavaScript\b|/JS\b"),
    "embedded_files": re.compile(rb"/EmbeddedFile\b|/EmbeddedFiles\b"),
    "launch_actions": re.compile(rb"/Launch\b"),
    "open_actions": re.compile(rb"/OpenAction\b"),
    "additional_actions": re.compile(rb"/AA\b"),
}


def _jpeg_dimensions(data: bytes) -> tuple[int, int] | None:
    """Read JPEG SOF dimensions without decoding pixels or EXIF metadata."""
    if not data.startswith(b"\xff\xd8"):
        return None
    pos = 2
    scanned = 0
    sof_markers = {
        0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
        0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
    }
    while pos + 4 <= len(data) and pos <= MAX_JPEG_HEADER_BYTES and scanned < MAX_JPEG_SEGMENTS:
        scanned += 1
        if data[pos] != 0xFF:
            return None
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            return None
        marker = data[pos]
        pos += 1
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7 or marker == 0x01:
            if marker == 0xD9:
                return None
            continue
        if pos + 2 > len(data):
            return None
        segment_length = int.from_bytes(data[pos:pos + 2], "big")
        if segment_length < 2 or pos + segment_length > len(data):
            return None
        if marker in sof_markers:
            if segment_length < 7:
                return None
            height = int.from_bytes(data[pos + 3:pos + 5], "big")
            width = int.from_bytes(data[pos + 5:pos + 7], "big")
            if 0 < width <= 100000 and 0 < height <= 100000:
                return (width, height)
            return None
        if marker == 0xDA:  # Start of scan: dimensions should have appeared before compressed data.
            return None
        pos += segment_length
    return None


def _pdf_metadata(data: bytes) -> dict[str, Any]:
    """Return marker hints only; page count and action markers are not authoritative."""
    scan = data[:MAX_PDF_MARKER_SCAN_BYTES]
    tail = data[-2048:] if len(data) > 2048 else data
    page_markers = len(re.findall(rb"/Type\s*/Page(?!s)\b", scan))
    hints = {name: bool(pattern.search(scan)) for name, pattern in _PDF_MARKERS.items()}
    complete = b"%%EOF" in tail
    return {
        "inspection": "pdf_marker_hints",
        "structure_complete_hint": complete,
        "page_object_marker_count": page_markers,
        "active_content_marker_hints": hints,
        "marker_scan_truncated": len(data) > MAX_PDF_MARKER_SCAN_BYTES,
    }


def _zip_metadata(data: bytes) -> dict[str, Any]:
    """Read only ZIP central-directory metadata; never decompress or extract members."""
    # Locate a valid EOCD inside the maximum ZIP comment window before asking
    # zipfile to allocate ZipInfo objects from the central directory.
    search_start = max(0, len(data) - (22 + 65535))
    eocd_at = data.rfind(b"PK\x05\x06", search_start)
    if eocd_at < 0 or eocd_at + 22 > len(data):
        return {"inspection": "zip_invalid_or_unsupported", "archive_index_valid": False}
    try:
        (signature, disk_no, cd_disk, entries_disk, entries_total,
         cd_size, cd_offset, comment_len) = struct.unpack_from("<4s4H2LH", data, eocd_at)
    except struct.error:
        return {"inspection": "zip_invalid_or_unsupported", "archive_index_valid": False}
    if signature != b"PK\x05\x06" or eocd_at + 22 + comment_len != len(data):
        return {"inspection": "zip_invalid_or_unsupported", "archive_index_valid": False}
    if disk_no or cd_disk or entries_disk != entries_total:
        return {"inspection": "zip_multidisk_unsupported", "archive_index_valid": False}
    if entries_total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        return {"inspection": "zip64_index_not_inspected", "archive_index_valid": False}
    if entries_total > MAX_ZIP_ENTRIES:
        return {
            "inspection": "zip_entry_limit_exceeded",
            "archive_index_valid": False,
            "entry_count_limit": MAX_ZIP_ENTRIES,
        }
    if cd_offset + cd_size > eocd_at:
        return {"inspection": "zip_invalid_or_unsupported", "archive_index_valid": False}

    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
            infos = archive.infolist()
            if len(infos) != entries_total or len(infos) > MAX_ZIP_ENTRIES:
                return {"inspection": "zip_invalid_or_unsupported", "archive_index_valid": False}
            names_seen: set[str] = set()
            duplicate_count = 0
            unsafe_path_count = 0
            encrypted_count = 0
            declared_uncompressed = 0
            declared_compressed = 0
            max_ratio_x100 = 0
            has_word = has_sheet = has_slides = has_content_types = False
            for info in infos:
                name = info.filename
                normalized = name.replace("\\", "/")
                segments = normalized.split("/")
                if normalized.startswith("/") or (len(normalized) > 1 and normalized[1:2] == ":") or ".." in segments:
                    unsafe_path_count += 1
                if name in names_seen:
                    duplicate_count += 1
                names_seen.add(name)
                if info.flag_bits & 0x1:
                    encrypted_count += 1
                file_size = max(0, int(info.file_size))
                compressed_size = max(0, int(info.compress_size))
                declared_uncompressed += file_size
                declared_compressed += compressed_size
                if file_size:
                    ratio_x100 = (file_size * 100 // max(1, compressed_size))
                    max_ratio_x100 = max(max_ratio_x100, min(ratio_x100, 2_000_000_000))
                lower = normalized.lower()
                has_content_types |= lower == "[content_types].xml"
                has_word |= lower == "word/document.xml"
                has_sheet |= lower == "xl/workbook.xml"
                has_slides |= lower == "ppt/presentation.xml"
            office_kind = "docx" if has_word else "xlsx" if has_sheet else "pptx" if has_slides else ""
            return {
                "inspection": "zip_central_directory_metadata",
                "archive_index_valid": True,
                "entry_count": len(infos),
                "declared_uncompressed_bytes": declared_uncompressed,
                "declared_compressed_bytes": declared_compressed,
                "max_entry_expansion_ratio_x100": max_ratio_x100,
                "encrypted_entry_count": encrypted_count,
                "duplicate_entry_name_count": duplicate_count,
                "unsafe_path_entry_count": unsafe_path_count,
                "openxml_container_hint": office_kind if has_content_types else "",
                "suspicious_expansion_hint": max_ratio_x100 >= 10_000 or declared_uncompressed >= 1_000_000_000,
            }
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, RuntimeError, ValueError, struct.error):
        return {"inspection": "zip_invalid_or_unsupported", "archive_index_valid": False}


def inspect_binary_payload(
    data: bytes,
    detected_format: str,
    *,
    complete: bool,
    truncated: bool = False,
    partial: bool = False,
) -> dict[str, Any]:
    """Inspect a bounded complete payload and return metadata-only structural hints."""
    fmt = (detected_format or "").lower()
    if not isinstance(data, bytes) or not data:
        return {}
    if truncated or partial or not complete:
        return {"inspection": "incomplete_response", "analysis_performed": False}
    if len(data) > MAX_BINARY_INSPECTION_BYTES:
        return {"inspection": "analysis_size_limit_exceeded", "analysis_performed": False}
    if fmt == "jpeg":
        if not data.startswith(b"\xff\xd8"):
            return {"inspection": "jpeg_signature_mismatch", "analysis_performed": False}
        dimensions = _jpeg_dimensions(data)
        return {
            "inspection": "jpeg_header_metadata",
            "image_dimensions": list(dimensions) if dimensions else None,
        }
    if fmt == "pdf" and data.startswith(b"%PDF-"):
        return _pdf_metadata(data)
    if fmt in {"zip", "office"} and data.startswith(b"PK"):
        return _zip_metadata(data)
    return {}
