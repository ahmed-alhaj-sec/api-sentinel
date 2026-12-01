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
