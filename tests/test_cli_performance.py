from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import api_sentinel as sentinel  # noqa: E402
from authz_matrix.fixtures import Fixture, OrdersApp  # noqa: E402


IDENTITIES = {
    "identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer alice-token"}, "owns": ["1001", "1001"]},
        {"name": "bob", "headers": {"Authorization": "Bearer bob-token"}, "owns": ["2001"]},
    ]
}


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = sentinel.cli(argv)
    return code, out.getvalue(), err.getvalue()


def test_matrix_work_budget_refuses_before_target_connection(tmp_path):
    identities = tmp_path / "identities.json"
    identities.write_text(json.dumps(IDENTITIES), encoding="utf-8")
    code, _, err = run_cli([
        "--yes-i-am-authorized", "--url", "http://127.0.0.1:9/orders/{id}",
        "--identities", str(identities), "--max-matrix-checks", "1",
    ])
    assert code == sentinel.EXIT_CONFIG
    assert "2 distinct cross-identity checks" in err
    assert "connection failed" not in err




def test_duplicate_resource_ids_do_not_duplicate_matrix_requests(tmp_path):
    identities = tmp_path / "identities.json"
    identities.write_text(json.dumps(IDENTITIES), encoding="utf-8")

    class Recorder:
        def __init__(self):
            self.app = OrdersApp({"GET": "deny"})
            self.calls = []

        def __call__(self, request):
            self.calls.append((request.method, request.path))
            return self.app(request)

    recorder = Recorder()
    with Fixture(recorder) as fixture:
        code, _, _ = run_cli([
            "--yes-i-am-authorized", "--url", fixture.base + "/orders/{id}",
            "--identities", str(identities), "--rate-limit", "20",
            "--output", str(tmp_path / "report.json"),
        ])
    # Denied owner baselines mean one request per distinct owner/resource; Alice's duplicate ID
    # must not send a second baseline request.
    assert code == sentinel.EXIT_OK
    assert len(recorder.calls) == 4
    assert (tmp_path / "report.json").exists()


def test_performance_output_is_written_without_target_or_identity_secrets(tmp_path):
    identities = tmp_path / "identities.json"
    identities.write_text(json.dumps(IDENTITIES), encoding="utf-8")
    report_path = tmp_path / "report.json"
    perf_path = tmp_path / "performance.json"
    with Fixture(OrdersApp({"GET": "deny"})) as fixture:
        code, out, _ = run_cli([
            "--yes-i-am-authorized", "--url", fixture.base + "/orders/{id}",
            "--identities", str(identities), "--rate-limit", "20",
            "--output", str(report_path), "--performance-output", str(perf_path),
        ])
    perf = json.loads(perf_path.read_text(encoding="utf-8"))
    assert "Performance metrics" in out
    assert code in (sentinel.EXIT_INCOMPLETE, sentinel.EXIT_OK)
    assert perf["execution"]["requests_sent"] > 0
    assert perf["workload"]["cross_identity_checks_estimate"] == 2
    encoded = json.dumps(perf)
    assert fixture.base not in encoded
    assert "alice-token" not in encoded and "bob-token" not in encoded
