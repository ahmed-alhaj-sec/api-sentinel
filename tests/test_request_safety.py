from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import api_sentinel as s  # noqa: E402
from authz_matrix.fixtures import Fixture, OrdersApp, Resp  # noqa: E402
from test_engine import Recorder  # noqa: E402


def test_global_request_budget_blocks_before_the_hard_cap_is_exceeded():
    with Fixture(lambda req: Resp(200, {"ok": True})) as fx:
        s._REQUEST_BUDGET = s.RequestBudget(2, 100, 10)
        try:
            s.request("GET", fx.base + "/one")
            s.request("GET", fx.base + "/two")
            try:
                s.request("GET", fx.base + "/three")
            except s.RequestSafetyStop as exc:
                assert "maximum request limit" in str(exc)
            else:
                raise AssertionError("third request should have been refused")
            stats = s._REQUEST_BUDGET.summary()
            assert stats["requests_sent"] == 2
            assert stats["remaining_requests"] == 0
        finally:
            s._REQUEST_BUDGET = None


def test_stateful_reserve_is_unavailable_to_normal_requests_but_available_to_cleanup():
    with Fixture(lambda req: Resp(200, {"ok": True})) as fx:
        s._REQUEST_BUDGET = s.RequestBudget(5, 100, 10, cleanup_reserve=2)
        try:
            for path in ("/one", "/two", "/three"):
                s.request("GET", fx.base + path)
            try:
                s.request("GET", fx.base + "/normal-overflow")
            except s.RequestSafetyStop as exc:
                assert "reserved for cleanup" in str(exc)
            else:
                raise AssertionError("normal request consumed cleanup reserve")
            s.request("GET", fx.base + "/cleanup-one", _cleanup=True)
            s.request("DELETE", fx.base + "/cleanup-two", _cleanup=True)
            try:
                s.request("GET", fx.base + "/cleanup-overflow", _cleanup=True)
            except s.RequestSafetyStop as exc:
                assert "hard request limit" in str(exc)
            else:
                raise AssertionError("cleanup exceeded the hard request cap")
            stats = s._REQUEST_BUDGET.summary()
            assert stats["normal_requests"] == 3
            assert stats["cleanup_requests"] == 2
            assert stats["requests_sent"] == 5
        finally:
            s._REQUEST_BUDGET = None


def test_global_rate_limit_paces_requests_across_endpoints():
    with Fixture(lambda req: Resp(200, {"ok": True})) as fx:
        s._REQUEST_BUDGET = s.RequestBudget(3, 20, 10)
        try:
            started = time.perf_counter()
            s.request("GET", fx.base + "/one")
            s.request("GET", fx.base + "/two")
            elapsed = time.perf_counter() - started
            assert elapsed >= 0.035
        finally:
            s._REQUEST_BUDGET = None


def test_deadline_refuses_request_without_sending_it():
    budget = s.RequestBudget(2, 100, 0.01)
    time.sleep(0.02)
    try:
        budget.acquire(1)
    except s.RequestSafetyStop as exc:
        assert "total scan timeout" in str(exc)
    else:
        raise AssertionError("expired deadline should stop before a request")
    assert budget.requests_sent == 0


def test_cli_request_cap_stops_before_sending_an_extra_request(tmp_path):
    rec = Recorder(OrdersApp({"GET": "deny"}))
    identities = tmp_path / "identities.json"
    identities.write_text(json.dumps({"identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer alice-token"}, "owns": ["1001"]},
        {"name": "bob", "headers": {"Authorization": "Bearer bob-token"}, "owns": ["2001"]},
    ]}), encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    report = tmp_path / "report.json"
    with Fixture(rec) as fx, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = s.cli(["--yes-i-am-authorized", "--url", fx.base + "/orders/{id}",
                      "--identities", str(identities), "--output", str(report),
                      "--max-requests", "1", "--rate-limit", "20"])
    saved = json.loads(report.read_text(encoding="utf-8"))
    assert code == s.EXIT_INCOMPLETE
    assert len(rec.calls) == 1
    assert saved["status"] == "incomplete" and saved["scan_aborted"] is True
    assert saved["request_safety"]["requests_sent"] == 1
    assert saved["coverage"]["requests_sent"] == 1
    assert "maximum request limit" in err.getvalue()
    assert "after 1 of 1" in err.getvalue()
    assert s._REQUEST_BUDGET is None


def test_stateful_budget_keeps_three_slots_for_cleanup(tmp_path):
    rec = Recorder(OrdersApp({"GET": "allow", "PATCH": "allow", "DELETE": "allow"}))
    identities = tmp_path / "identities.json"
    identities.write_text(json.dumps({"identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer alice-token"}, "owns": []},
        {"name": "bob", "headers": {"Authorization": "Bearer bob-token"}, "owns": []},
    ]}), encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    report = tmp_path / "report.json"
    with Fixture(rec) as fx, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = s.cli(["--yes-i-am-authorized", "--url", fx.base + "/orders/{id}",
                      "--identities", str(identities), "--output", str(report),
                      "--stateful", "--allow-destructive", "--collection-url", fx.base + "/orders",
                      "--max-requests", "5", "--cleanup-reserve", "3", "--rate-limit", "20"])
        remaining = sorted(rec.app.orders)
    methods = [call[0] for call in rec.calls]
    assert code == s.EXIT_INCOMPLETE
    saved = json.loads(report.read_text(encoding="utf-8"))
    assert len(rec.calls) == 5
    assert methods[-3:] == ["GET", "DELETE", "GET"]
    assert 5000 not in remaining
    assert saved["request_safety"]["cleanup_requests"] == 3
    assert saved["coverage"]["requests_sent"] == 5
    assert not [f for f in saved["findings"] if f["check"] == "stateful-cleanup"]
    assert "reserved for cleanup" in err.getvalue()


def test_invalid_request_safety_values_are_rejected_before_http(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = s.cli(["--yes-i-am-authorized", "--url", "http://127.0.0.1:1/items/{id}",
                      "--test-id", "1", "--token-a", "a", "--token-b", "b", "--max-requests", "0"])
    assert code == s.EXIT_CONFIG
    assert "--max-requests" in err.getvalue()


def test_total_deadline_stops_a_slow_http_response():
    def slow_app(req):
        time.sleep(0.15)
        return Resp(200, {"ok": True})

    with Fixture(slow_app) as fx:
        s._REQUEST_BUDGET = s.RequestBudget(2, 20, 0.05)
        try:
            try:
                s.request("GET", fx.base + "/slow", timeout=2)
            except s.RequestSafetyStop as exc:
                assert "total scan timeout" in str(exc)
            else:
                raise AssertionError("a response beyond the total deadline should abort the scan")
        finally:
            s._REQUEST_BUDGET = None


def test_same_origin_redirects_count_as_separate_http_requests():
    def redirect_app(req):
        if req.path == "/start":
            return Resp(302, None, headers={"Location": "/final"})
        return Resp(200, {"ok": True})

    with Fixture(redirect_app) as fx:
        s._REQUEST_BUDGET = s.RequestBudget(2, 20, 10)
        try:
            response = s.request("GET", fx.base + "/start")
            assert response.status == 200
            assert s._REQUEST_BUDGET.summary()["requests_sent"] == 2
        finally:
            s._REQUEST_BUDGET = None


def test_redirect_cannot_bypass_the_global_hard_request_cap():
    def redirect_app(req):
        if req.path == "/start":
            return Resp(302, None, headers={"Location": "/final"})
        return Resp(200, {"ok": True})

    with Fixture(redirect_app) as fx:
        s._REQUEST_BUDGET = s.RequestBudget(1, 20, 10)
        try:
            try:
                s.request("GET", fx.base + "/start")
            except s.RequestSafetyStop as exc:
                assert "maximum request limit" in str(exc)
            else:
                raise AssertionError("redirect should have consumed a second request slot")
            assert s._REQUEST_BUDGET.summary()["requests_sent"] == 1
        finally:
            s._REQUEST_BUDGET = None


def test_request_rejects_non_bytes_body_before_network_io():
    try:
        s.request("POST", "http://127.0.0.1:1/items", data="not-bytes")
    except s.ConfigError as exc:
        assert "must be bytes or None" in str(exc)
    else:
        raise AssertionError("non-bytes request body should be rejected")


def test_request_rejects_oversized_body_before_network_io():
    oversized = b"x" * (s.MAX_REQUEST_BODY_BYTES + 1)
    try:
        s.request("POST", "http://127.0.0.1:1/items", data=oversized)
    except s.ConfigError as exc:
        assert "request body exceeds the hard limit" in str(exc)
    else:
        raise AssertionError("oversized request body should be rejected")
