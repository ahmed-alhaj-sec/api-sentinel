from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import api_sentinel as s  # noqa: E402
from authz_matrix.fixtures import Fixture, Resp  # noqa: E402


def test_response_body_is_bounded_and_marked_truncated():
    with Fixture(lambda req: Resp(200, "x" * 100, "text/plain")) as fx:
        fp = s.request("GET", fx.base + "/large", max_response_bytes=16)
    assert fp.size == 16
    assert fp.truncated is True
    assert len(fp.body.encode("utf-8")) == 16
    assert "[truncated]" in fp.preview


def test_truncated_json_is_never_parsed_as_a_complete_object():
    with Fixture(lambda req: Resp(200, {"id": 123, "secret": "x" * 100})) as fx:
        fp = s.request("GET", fx.base + "/large", max_response_bytes=12)
    assert fp.truncated is True
    assert s._safe_json(fp) is None
    assert fp.shape is None


def test_response_at_or_below_limit_is_not_marked_truncated():
    with Fixture(lambda req: Resp(200, "small", "text/plain")) as fx:
        fp = s.request("GET", fx.base + "/small", max_response_bytes=5)
    assert fp.size == 5
    assert fp.truncated is False


def test_invalid_response_limits_and_timeouts_are_configuration_errors_before_request():
    for kwargs in ({"max_response_bytes": 0}, {"max_response_bytes": -1}, {"timeout": 0},
                   {"timeout": float("inf")}, {"timeout": float("nan")}):
        try:
            s.request("GET", "http://127.0.0.1:1/", **kwargs)
        except s.ConfigError:
            continue
        raise AssertionError(f"expected ConfigError for {kwargs!r}")


def test_json_shape_stops_at_a_bounded_depth():
    nested = {}
    current = nested
    for _ in range(100):
        current["child"] = {}
        current = current["child"]
    shape = s.json_shape(nested)
    for _ in range(32):
        shape = shape["child"]
    assert shape == "max-depth"


def test_truncated_text_response_is_undetermined_not_compared_as_a_complete_page():
    fp = s.ResponseFP(status=200, elapsed_ms=1, size=20, content_type="text/html", entropy=0,
                      headers=[], shape=None, preview="Order 123", body="Order 123", truncated=True)
    result = s._judge_text("123", "Order 123", fp)
    assert result.verdict == "undetermined"
    assert "truncated" in result.reasons[0]
    assert not s._owner_text_ok(fp, "123")


def test_partial_text_representation_is_undetermined_even_when_it_matches_owner_text():
    fp = s.ResponseFP(status=206, elapsed_ms=1, size=20, content_type="text/plain", entropy=0,
                      headers=["content-range"], shape=None, preview="Order 123", body="Order 123",
                      partial_response=True)
    result = s._judge_text("123", "Order 123", fp)
    assert result.verdict == "undetermined"
    assert "partial HTTP representation" in result.reasons[0]


def test_partial_binary_representations_are_never_compared_as_complete_files():
    owner = s.ResponseFP(status=206, elapsed_ms=1, size=12, content_type="application/pdf", entropy=0,
                         headers=["content-range"], shape=None, preview="", body="", body_sha256="a" * 64,
                         decoded_size=12, detected_format="pdf", partial_response=True)
    accessor = s.ResponseFP(status=206, elapsed_ms=1, size=12, content_type="application/pdf", entropy=0,
                            headers=["content-range"], shape=None, preview="", body="", body_sha256="a" * 64,
                            decoded_size=12, detected_format="pdf", partial_response=True)
    result = s._judge_binary("1001", owner, accessor)
    assert result.verdict == "undetermined"
    assert "partial HTTP representations" in result.reasons[0]
    assert not any("byte-identical" in reason for reason in result.reasons)


def test_partial_unevaluated_response_is_not_misclassified_as_a_complete_resource():
    fp = s.ResponseFP(status=206, elapsed_ms=1, size=18, content_type="application/octet-stream", entropy=0,
                      headers=["content-range"], shape=None, preview="", body="binary data",
                      partial_response=True)
    result = s._judge_unevaluated("1001", "json", fp)
    assert result.verdict == "undetermined"
    assert "partial HTTP representation" in result.reasons[0]


def test_stateful_write_verification_does_not_report_no_effect_from_partial_owner_reread():
    from api_sentinel import _Attempt, Identity, _judge_write

    owner = Identity(name="owner", headers={"Authorization": "Bearer owner"}, roles=[], owns=["1001"], params={})
    accessor = Identity(name="accessor", headers={"Authorization": "Bearer accessor"}, roles=[], owns=[], params={})
    att = _Attempt("1001", owner, accessor, "http://127.0.0.1:1/records/1001", 1.0, [], False)
    write = s.ResponseFP(status=204, elapsed_ms=1, size=0, content_type="", entropy=0,
                         headers=[], shape=None, preview="")
    partial_read = s.ResponseFP(status=206, elapsed_ms=1, size=10, content_type="application/json", entropy=0,
                                headers=["content-range"], shape=None, preview="", body="{}",
                                partial_response=True)
    findings = _judge_write(att, "PATCH", att.creator_url, write, partial_read,
                            lambda _: False, what="PATCH")
    assert len(findings) == 1
    assert findings[0].check == "authorization-undetermined"
    assert findings[0].status == "needs_input"
    assert "partial HTTP representation" in findings[0].evidence[0]
