from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

import api_sentinel as sentinel
from dashboard import (
    APP_JS, INDEX_HTML, collect_dashboard_data, create_dashboard_server,
)


def write_valid_report(folder: Path, name: str = "report.json") -> Path:
    coverage = sentinel._coverage([], [], [])
    report = sentinel.make_report("https://api.example.test/orders/{id}", None, [], coverage, "complete")
    report = sentinel.seal_report(sentinel.redact(report))
    path = folder / name
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def test_dashboard_collects_validated_report_aggregates(tmp_path):
    write_valid_report(tmp_path)
    data = collect_dashboard_data(tmp_path)
    assert data["reports_count"] == 1
    assert data["totals"]["confirmed"] == 0
    assert data["reports"][0]["target_host"] == "api.example.test"
    assert "findings" in data["reports"][0]


def test_dashboard_skips_invalid_and_oversized_reports(tmp_path):
    (tmp_path / "broken.json").write_text("{bad", encoding="utf-8")
    (tmp_path / "too-large.json").write_bytes(b" " * (32 * 1024 * 1024 + 1))
    data = collect_dashboard_data(tmp_path)
    assert data["reports_count"] == 0
    assert data["invalid_files_skipped"] == 2


def test_dashboard_rejects_non_directory(tmp_path):
    file_path = tmp_path / "file"
    file_path.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="directory"):
        collect_dashboard_data(file_path)


def test_dashboard_html_and_js_use_text_content_not_untrusted_html():
    assert b"/api/reports" in APP_JS
    assert b"textContent" in APP_JS
    assert b"innerHTML" not in APP_JS
    assert b"URLSearchParams" in APP_JS
    assert b"load-more" in APP_JS and b"next_cursor" in APP_JS
    assert b"/app.js" in INDEX_HTML and b"load-more" in INDEX_HTML


def test_dashboard_server_binds_loopback_and_serves_safe_routes(tmp_path):
    write_valid_report(tmp_path)
    server = create_dashboard_server(tmp_path, 0)
    assert server.server_address[0] == "127.0.0.1"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with urllib.request.urlopen(base + "/", timeout=3) as response:
            assert response.status == 200
            assert "default-src 'none'" in response.headers["Content-Security-Policy"]
            assert response.headers.get("Access-Control-Allow-Origin") is None
        with urllib.request.urlopen(base + "/api/reports", timeout=3) as response:
            data = json.loads(response.read())
            assert data["reports_count"] == 1
        with urllib.request.urlopen(base + "/app.js", timeout=3) as response:
            assert b"textContent" in response.read()
        with urllib.request.urlopen(base + "/../../etc/passwd", timeout=3) as response:
            assert response.status == 404
    except urllib.error.HTTPError as exc:
        assert exc.code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_dashboard_rejects_post_requests(tmp_path):
    server = create_dashboard_server(tmp_path, 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        request = urllib.request.Request(base + "/api/reports", data=b"{}", method="POST")
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(request, timeout=3)
        assert error.value.code == 405
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_dashboard_server_refuses_invalid_port(tmp_path):
    with pytest.raises(ValueError, match="port"):
        create_dashboard_server(tmp_path, 70000)


def test_dashboard_rejects_unrecognized_host_header(tmp_path):
    server = create_dashboard_server(tmp_path, 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/health"
    try:
        request = urllib.request.Request(url, headers={"Host": "attacker.example"})
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(request, timeout=3)
        assert error.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_dashboard_cli_dispatch_isolated_and_loopback_only(tmp_path, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(sentinel, "serve_dashboard", lambda path, port: calls.append((path, port)))
    assert sentinel.cli(["--dashboard", str(tmp_path), "--dashboard-port", "9001"]) == sentinel.EXIT_OK
    assert calls == [(str(tmp_path), 9001)]
    assert "--dashboard" not in capsys.readouterr().err


def test_dashboard_cli_refuses_scan_options(tmp_path, capsys):
    code = sentinel.cli(["--dashboard", str(tmp_path), "--url", "https://example.test/items/{id}"])
    assert code == sentinel.EXIT_CONFIG
    assert "cannot be combined" in capsys.readouterr().err


def test_dashboard_port_option_requires_dashboard(capsys):
    code = sentinel.cli(["--dashboard-port", "9001", "--plugin-list"])
    assert code == sentinel.EXIT_CONFIG
    assert "requires --dashboard" in capsys.readouterr().err


def test_dashboard_uses_bounded_selection_for_large_directories(tmp_path):
    for index in range(205):
        (tmp_path / f"report-{index:03d}.json").write_text("{bad", encoding="utf-8")
    data = collect_dashboard_data(tmp_path)
    assert data["reports_count"] == 0
    assert data["invalid_files_skipped"] == 100
    assert data["total_reports"] == 205
    assert data["truncated_file_list"] is True
    assert data["next_cursor"] is not None


def test_dashboard_pagination_is_deterministic_and_does_not_repeat_files(tmp_path):
    for index in range(205):
        (tmp_path / f"report-{index:03d}.json").write_text("{bad", encoding="utf-8")
    first = collect_dashboard_data(tmp_path, limit=40)
    second = collect_dashboard_data(tmp_path, limit=40, after=first["next_cursor"])
    third = collect_dashboard_data(tmp_path, limit=40, after=second["next_cursor"])
    names = [first["next_cursor"], second["next_cursor"], third["next_cursor"]]
    assert first["reports_count"] == 0
    assert first["invalid_files_skipped"] == 40
    assert second["invalid_files_skipped"] == 40
    assert third["invalid_files_skipped"] == 40
    assert len(set(names)) == 3
    assert first["total_reports"] == second["total_reports"] == third["total_reports"] == 205
    assert third["next_cursor"] is not None


def test_dashboard_rejects_invalid_pagination_arguments(tmp_path):
    with pytest.raises(ValueError, match="page limit"):
        collect_dashboard_data(tmp_path, limit=0)
    with pytest.raises(ValueError, match="cursor"):
        collect_dashboard_data(tmp_path, after="../outside.json")


def test_dashboard_http_api_supports_cursor_pagination(tmp_path):
    for index in range(3):
        write_valid_report(tmp_path, f"report-{index}.json")
    server = create_dashboard_server(tmp_path, 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with urllib.request.urlopen(base + "/api/reports?limit=1", timeout=3) as response:
            first = json.loads(response.read())
        assert first["reports_count"] == 1
        assert first["total_reports"] == 3
        assert first["next_cursor"] == "report-0.json"
        with urllib.request.urlopen(base + "/api/reports?limit=1&after=report-0.json", timeout=3) as response:
            second = json.loads(response.read())
        assert second["reports_count"] == 1
        assert second["reports"][0]["file"] == "report-1.json"
        assert second["next_cursor"] == "report-1.json"
        with urllib.request.urlopen(base + "/api/reports?limit=1&after=report-1.json", timeout=3) as response:
            third = json.loads(response.read())
        assert third["reports"][0]["file"] == "report-2.json"
        assert third["next_cursor"] is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_dashboard_http_api_rejects_duplicate_or_unknown_query_parameters(tmp_path):
    server = create_dashboard_server(tmp_path, 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        for suffix in ("?limit=1&limit=2", "?unexpected=1", "?limit=100000"):
            with pytest.raises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(base + "/api/reports" + suffix, timeout=3)
            assert error.value.code == 400
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
