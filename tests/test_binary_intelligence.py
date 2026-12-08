from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import api_sentinel as sentinel  # noqa: E402
from binary_intelligence import inspect_binary_payload  # noqa: E402
from authz_matrix.fixtures import Fixture, Resp  # noqa: E402


def _zip_bytes(entries: dict[str, bytes], *, compression=zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=compression) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def test_jpeg_header_dimensions_are_read_without_decoding_pixels_or_exif():
    # SOI + baseline SOF0 segment: precision=8, height=480, width=640, 3 components.
    payload = (
        b"\xff\xd8\xff\xc0\x00\x11\x08"
        + (480).to_bytes(2, "big")
        + (640).to_bytes(2, "big")
        + b"\x03\x01\x11\x00\x02\x11\x00\x03\x11\x00"
        + b"\xff\xda"
    )
    result = inspect_binary_payload(payload, "jpeg", complete=True)
    assert result == {"inspection": "jpeg_header_metadata", "image_dimensions": [640, 480]}


def test_pdf_analysis_returns_structural_hints_only_and_never_document_text():
    payload = (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Page >> endobj\n"
        b"2 0 obj << /Type /Page >> endobj\n"
        b"3 0 obj << /OpenAction 4 0 R /AA 7 0 R /JavaScript 5 0 R /EmbeddedFile 6 0 R >> endobj\n"
        b"%%EOF\n"
    )
    result = inspect_binary_payload(payload, "pdf", complete=True)
    assert result["inspection"] == "pdf_marker_hints"
    assert result["structure_complete_hint"] is True
    assert result["page_object_marker_count"] == 2
    assert result["active_content_marker_hints"] == {
        "encrypted": False,
        "javascript": True,
        "embedded_files": True,
        "launch_actions": False,
        "open_actions": True,
        "additional_actions": True,
    }
    assert "text" not in result and "body" not in result and "payload" not in result


def test_pdf_without_eof_is_marked_structurally_incomplete_not_rejected_as_malicious():
    result = inspect_binary_payload(b"%PDF-1.7\n/Type /Page\n", "pdf", complete=True)
    assert result["inspection"] == "pdf_marker_hints"
    assert result["structure_complete_hint"] is False


def test_zip_analysis_reads_central_directory_only_and_redacts_member_names():
    payload = _zip_bytes({
        "[Content_Types].xml": b"<Types/>",
        "word/document.xml": b"<document>private text must not be extracted</document>",
        "../outside.txt": b"x",
    })
    result = inspect_binary_payload(payload, "zip", complete=True)
    assert result["inspection"] == "zip_central_directory_metadata"
    assert result["archive_index_valid"] is True
    assert result["entry_count"] == 3
    assert result["openxml_container_hint"] == "docx"
    assert result["unsafe_path_entry_count"] == 1
    rendered = repr(result)
    assert "word/document.xml" not in rendered
    assert "outside.txt" not in rendered
    assert "private text" not in rendered


def test_zip_declared_expansion_ratio_is_only_a_review_hint():
    payload = _zip_bytes({"large.txt": b"A" * 500_000})
    result = inspect_binary_payload(payload, "zip", complete=True)
    assert result["archive_index_valid"] is True
    assert result["suspicious_expansion_hint"] is True
    assert result["max_entry_expansion_ratio_x100"] > 10_000


def test_zip64_and_entry_count_limits_are_bounded_without_member_extraction():
    result = inspect_binary_payload(b"PK\x03\x04", "zip", complete=True)
    assert result["inspection"] == "zip_invalid_or_unsupported"
    assert result["archive_index_valid"] is False


def test_partial_or_truncated_binary_is_never_structurally_inspected():
    payload = _zip_bytes({"file.txt": b"content"})
    partial = inspect_binary_payload(payload, "zip", complete=False, partial=True)
    truncated = inspect_binary_payload(payload, "zip", complete=False, truncated=True)
    assert partial == {"inspection": "incomplete_response", "analysis_performed": False}
    assert truncated == {"inspection": "incomplete_response", "analysis_performed": False}


def test_response_intelligence_surfaces_safe_binary_metadata_for_zip():
    payload = _zip_bytes({"[Content_Types].xml": b"<Types/>", "xl/workbook.xml": b"<workbook/>"})
    with Fixture(lambda req: Resp(200, payload, "application/octet-stream")) as fixture:
        fp = sentinel.request("GET", fixture.base + "/book")
    info = sentinel._response_intelligence(fp)
    assert info["detected_format"] == "zip"
    assert info["binary_analysis"]["openxml_container_hint"] == "xlsx"
    assert "xl/workbook.xml" not in repr(info)
    assert "workbook" not in repr(info)


def test_response_intelligence_does_not_report_binary_structure_for_partial_zip():
    payload = _zip_bytes({"file.txt": b"content"})
    with Fixture(lambda req: Resp(206, payload, "application/zip", {"Content-Range": "bytes 0-10/100"})) as fixture:
        fp = sentinel.request("GET", fixture.base + "/partial")
    info = sentinel._response_intelligence(fp)
    assert info["response_completeness"] == "partial"
    assert info["binary_analysis"]["analysis_performed"] is False
    assert info["binary_analysis"]["inspection"] == "incomplete_response"


def test_metadata_inspection_size_limit_is_fail_closed():
    payload = b"%PDF-1.7\n" + (b"x" * (16 * 1024 * 1024))
    result = inspect_binary_payload(payload, "pdf", complete=True)
    assert result == {"inspection": "analysis_size_limit_exceeded", "analysis_performed": False}


def test_zip64_is_reported_as_unsupported_without_attempting_extraction():
    import struct

    eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0, 0, 0)
    result = inspect_binary_payload(b"PK\x03\x04" + eocd, "zip", complete=True)
    assert result == {"inspection": "zip64_index_not_inspected", "archive_index_valid": False}


def test_zip_entry_count_limit_is_enforced_from_eocd_before_parsing_members():
    entries = {f"item-{index:04d}.txt": b"x" for index in range(2049)}
    payload = _zip_bytes(entries, compression=zipfile.ZIP_STORED)
    result = inspect_binary_payload(payload, "zip", complete=True)
    assert result["inspection"] == "zip_entry_limit_exceeded"
    assert result["archive_index_valid"] is False
    assert result["entry_count_limit"] == 2048


def test_pdf_metadata_hints_flow_through_http_response_intelligence_without_body_text():
    payload = b"%PDF-1.7\n/Type /Page\n/JavaScript 2 0 R\n%%EOF\n"
    with Fixture(lambda req: Resp(200, payload, "application/pdf")) as fixture:
        fp = sentinel.request("GET", fixture.base + "/document")
    info = sentinel._response_intelligence(fp)
    analysis = info["binary_analysis"]
    assert analysis["inspection"] == "pdf_marker_hints"
    assert analysis["active_content_marker_hints"]["javascript"] is True
    assert "body" not in analysis and "payload" not in analysis
    assert payload.decode("ascii") not in repr(info)
