from __future__ import annotations

import gzip
import json
import zlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import api_sentinel as s  # noqa: E402
from authz_matrix.fixtures import Fixture, Resp  # noqa: E402


def test_signature_detection_recognises_pdf_png_gif_jpeg_and_zip():
    assert s._sniff_binary_format(b"%PDF-1.7\n")[0] == "pdf"
    assert s._sniff_binary_format(b"\x89PNG\r\n\x1a\n")[0] == "png"
    assert s._sniff_binary_format(b"GIF89a\x10\x00\x20\x00")[0] == "gif"
    assert s._sniff_binary_format(b"\xff\xd8\xff\xe0")[0] == "jpeg"
    assert s._sniff_binary_format(b"PK\x03\x04")[0] == "zip"
    assert s._sniff_binary_format(b"BZh9")[0] == "bzip2"
    assert s._sniff_binary_format(b"\x28\xb5\x2f\xfd")[0] == "zstd"


def test_png_dimensions_are_read_from_the_bounded_header_only():
    payload = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + (640).to_bytes(4, "big") + (480).to_bytes(4, "big")
    fmt, dimensions = s._sniff_binary_format(payload)
    assert fmt == "png"
    assert dimensions == (640, 480)


def test_gzip_json_is_boundedly_decoded_before_json_analysis():
    payload = gzip.compress(b'{"id": 1001, "padding": "' + b'x' * 2048 + b'"}')
    with Fixture(lambda req: Resp(200, payload, "application/json", {"Content-Encoding": "gzip"})) as fx:
        fp = s.request("GET", fx.base + "/record")
    assert not fp.truncated
    assert not fp.decode_error
    assert fp.decoded_content_encoding == "gzip"
    assert s._safe_json(fp) == {"id": 1001, "padding": "x" * 2048}
    assert fp.size == len(payload)
    assert fp.decoded_size > fp.size


def test_deflate_encoded_json_is_decoded_for_analysis():
    payload = zlib.compress(b'{"id": 77, "state": "ready"}')
    with Fixture(lambda req: Resp(200, payload, "application/json", {"Content-Encoding": "deflate"})) as fx:
        fp = s.request("GET", fx.base + "/record")
    assert not fp.truncated and not fp.decode_error
    assert s._safe_json(fp) == {"id": 77, "state": "ready"}


def test_decompression_bomb_is_stopped_at_the_decoded_limit():
    payload = gzip.compress(b"A" * 100_000)
    with Fixture(lambda req: Resp(200, payload, "text/plain", {"Content-Encoding": "gzip"})) as fx:
        fp = s.request("GET", fx.base + "/large", max_response_bytes=1024)
    assert fp.truncated
    assert fp.decoded_size <= 1024
    assert "exceeded" in fp.decode_error


def test_unsupported_content_encoding_is_not_misparsed_as_json():
    payload = b"opaque-compressed-data"
    with Fixture(lambda req: Resp(200, payload, "application/json", {"Content-Encoding": "br"})) as fx:
        fp = s.request("GET", fx.base + "/encoded")
    assert fp.decode_error.startswith("unsupported content-encoding")
    assert s._safe_json(fp) is None
    assert s._body_kind(fp) == "other"


def test_octet_stream_png_is_classified_from_its_signature():
    payload = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + (4).to_bytes(4, "big") + (3).to_bytes(4, "big")
    with Fixture(lambda req: Resp(200, payload, "application/octet-stream")) as fx:
        fp = s.request("GET", fx.base + "/image")
    assert fp.detected_format == "png"
    assert fp.image_dimensions == (4, 3)
    assert s._body_kind(fp) == "image"
    assert len(fp.body_sha256) == 64


def test_response_size_configuration_has_a_hard_ceiling():
    try:
        s.request("GET", "http://127.0.0.1:1/", max_response_bytes=s.MAX_RESPONSE_BYTES_LIMIT + 1)
    except s.ConfigError:
        pass
    else:
        raise AssertionError("expected an oversized response limit to be rejected")


def test_binary_fingerprint_metadata_does_not_include_payload_content():
    fp = s.ResponseFP(status=200, elapsed_ms=1, size=8, content_type="application/pdf", entropy=0,
                      headers=[], shape=None, preview="", body="", body_sha256="a" * 64,
                      decoded_size=8, detected_format="pdf")
    info = s._response_intelligence(fp)
    assert info["media_kind"] == "pdf"
    assert info["sha256_prefix"] == "a" * 16
    assert "body" not in info
    assert "payload" not in info


def test_error_status_that_still_carries_the_identical_pdf_is_not_silently_ignored():
    from test_text_bodies import PageApp, run_matrix, evidence_of

    result = run_matrix(PageApp(owner="pdf", bob="deny_leak"))
    assert result.code == s.EXIT_UNDETERMINED
    reasons = evidence_of(result.findings, "undetermined")
    assert any("byte-identical pdf" in reason for reason in reasons), reasons


def test_pdf_matrix_case_is_verified_and_now_undetermined_with_no_residue():
    from authz_matrix import harness, scenarios

    case = next(case for case in scenarios.CASES if case.id == "S10-pdf")
    result = harness.run_case(case)
    assert result.tool_error is None
    assert result.fixture_errors == []
    assert result.residue == 0
    assert all(row.verified for row in result.rows)
    assert len(result.rows) == 2
    assert all(row.state == "UNDETERMINED" and row.outcome == "UNDETERMINED" for row in result.rows)


def test_openxml_file_with_zip_signature_is_classified_as_office_not_plain_archive():
    fp = s.ResponseFP(status=200, elapsed_ms=1, size=4,
                      content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                      entropy=0, headers=[], shape=None, preview="", body="", detected_format="zip",
                      body_sha256="b" * 64, decoded_size=4)
    assert s._body_kind(fp) == "office"


def test_partial_content_range_json_is_not_parsed_or_used_as_complete_baseline():
    payload = b'{"id": 1001, "owner_id": 42}'
    with Fixture(lambda req: Resp(206, payload, "application/json", {
        "Content-Range": "bytes 0-27/100",
    })) as fx:
        fp = s.request("GET", fx.base + "/record")
    assert fp.partial_response is True
    assert s._safe_json(fp) is None
    assert not s._owner_baseline_ok(fp, None, "1001", collection=False)
    info = s._response_intelligence(fp)
    assert info["response_completeness"] == "partial"
    assert info["partial_response"] is True
    assert "sha256_prefix" not in info
    assert "decoded_bytes" not in info


def test_partial_status_is_detected_even_when_content_range_header_is_missing():
    with Fixture(lambda req: Resp(206, b'{"id": 1001}', "application/json")) as fx:
        fp = s.request("GET", fx.base + "/record")
    assert fp.partial_response is True
    assert s._safe_json(fp) is None


def test_content_range_header_marks_otherwise_successful_status_as_partial():
    with Fixture(lambda req: Resp(200, b'{"id": 1001}', "application/json", {
        "Content-Range": "bytes 0-10/11",
    })) as fx:
        fp = s.request("GET", fx.base + "/record")
    assert fp.status == 200
    assert fp.partial_response is True
    assert s._safe_json(fp) is None


def test_multipart_byteranges_is_not_treated_as_a_complete_json_or_file_body():
    payload = b"--range-boundary\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.7"
    with Fixture(lambda req: Resp(200, payload, "multipart/byteranges; boundary=range-boundary")) as fx:
        fp = s.request("GET", fx.base + "/record")
    assert fp.partial_response is True
    assert s._response_intelligence(fp)["response_completeness"] == "partial"


def test_partial_owner_response_is_recorded_as_incomplete_baseline_in_authorization_matrix():
    owner = s.Identity(name="owner", headers={}, owns=["1001"])
    with Fixture(lambda req: Resp(206, {"id": 1001, "owner_id": 42}, "application/json")) as fx:
        findings, trail = s.run_authorization_matrix(
            fx.base + "/records/{id}", [owner], "GET", ["owner_id"], timeout=2.0)
    assert len(findings) == 1
    assert findings[0].check == "authorization-incomplete"
    assert "partial HTTP representation" in findings[0].details["reason"]
    assert trail[0]["partial_response"] is True
    assert trail[0]["response_completeness"] == "partial"
