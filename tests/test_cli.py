"""Command-line tests: exit codes, the write opt-in, the destructive-method refusal, fail-on semantics, configuration
errors, transport errors, internal errors, and the report files that the CLI writes.

The CLI runs in-process (api_sentinel.cli) against loopback fixtures; stdout and stderr are captured.
"""
from __future__ import annotations

import contextlib
import io
import json
import socket
import sys
import tempfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import api_sentinel as s  # noqa: E402
from authz_matrix.fixtures import Fixture, NestedApp, OrdersApp, ReprApp  # noqa: E402

from test_engine import Recorder  # noqa: E402

ALICE = {"name": "alice", "headers": {"Authorization": "Bearer alice-token"}, "owns": ["1001"]}
BOB = {"name": "bob", "headers": {"Authorization": "Bearer bob-token"}, "owns": ["2001"]}
ALICE_BARE = {"name": "alice", "headers": {"Authorization": "Bearer alice-token"}, "owns": []}
BOB_BARE = {"name": "bob", "headers": {"Authorization": "Bearer bob-token"}, "owns": []}


def run_cli(argv):
    # Loopback integration tests use a high explicit test rate; pacing itself is covered separately.
    if "--rate-limit" not in argv:
        argv = [*argv, "--rate-limit", "20"]
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = s.cli(argv)
    return code, out.getvalue(), err.getvalue()


def write_identities(td, entries, name="identities.json"):
    path = Path(td) / name
    path.write_text(json.dumps({"identities": entries}), encoding="utf-8")
    return str(path)


def closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _base_args(url, ids_path, output, *extra):
    return ["--yes-i-am-authorized", "--url", url, "--identities", ids_path, "--output", output, *extra]


# --- authorization, refusals, configuration -----------------------------------------------

def test_missing_authorization_flag_exits_2():
    code, _, err = run_cli(["--url", "http://127.0.0.1:9/orders/{id}"])
    assert code == s.EXIT_CONFIG and "--yes-i-am-authorized" in err


def test_a_non_get_method_is_refused_and_nothing_is_sent():
    rec = Recorder(OrdersApp({"DELETE": "allow"}))
    with tempfile.TemporaryDirectory() as td, Fixture(rec) as fx:
        ids = write_identities(td, [ALICE, BOB])
        code, _, err = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(Path(td) / "r.json"),
                                          "--method", "DELETE", "--allow-destructive"))
    assert code == s.EXIT_CONFIG and "read-only" in err
    assert rec.calls == [] and 1001 in rec.app.orders


def test_stateful_without_the_opt_in_is_refused_and_nothing_is_sent():
    rec = Recorder(OrdersApp({"GET": "allow"}))
    with tempfile.TemporaryDirectory() as td, Fixture(rec) as fx:
        ids = write_identities(td, [ALICE_BARE, BOB_BARE])
        code, _, err = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(Path(td) / "r.json"),
                                          "--stateful", "--collection-url", fx.base + "/orders"))
    assert code == s.EXIT_CONFIG and "--allow-destructive" in err
    assert rec.calls == []




def test_max_response_bytes_is_validated_before_any_request():
    rec = Recorder(OrdersApp({"GET": "deny"}))
    with tempfile.TemporaryDirectory() as td, Fixture(rec) as fx:
        ids = write_identities(td, [ALICE, BOB])
        code, _, err = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(Path(td) / "r.json"),
                                          "--max-response-bytes", str(s.MAX_RESPONSE_BYTES_LIMIT + 1)))
    assert code == s.EXIT_CONFIG and "--max-response-bytes" in err
    assert rec.calls == []


def test_identities_without_owns_exit_2():
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "allow"})) as fx:
        ids = write_identities(td, [{**ALICE, "owns": []}, {**BOB, "owns": []}])
        code, _, err = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(Path(td) / "r.json")))
    assert code == s.EXIT_CONFIG and "no 'owns'" in err


def test_invalid_identities_json_exits_2():
    with tempfile.TemporaryDirectory() as td:
        bad = Path(td) / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        code, _, err = run_cli(_base_args("http://127.0.0.1:9/orders/{id}", str(bad), str(Path(td) / "r.json")))
    assert code == s.EXIT_CONFIG and "not readable JSON" in err


def test_a_url_parameter_without_an_identity_value_exits_2_before_any_request():
    rec = Recorder(NestedApp("child_vuln"))
    with tempfile.TemporaryDirectory() as td, Fixture(rec) as fx:
        ids = write_identities(td, [ALICE, BOB])
        code, _, err = run_cli(_base_args(fx.base + "/users/{user_id}/orders/{id}", ids, str(Path(td) / "r.json")))
    assert code == s.EXIT_CONFIG and "params.user_id" in err
    assert rec.calls == []


def test_the_example_identities_file_loads():
    ids = s.load_identities(str(ROOT / "examples" / "identities.json"))
    assert [i.name for i in ids] == ["alice", "bob"] and ids[0].owns == ["1001"]


# --- exit codes: the CI contract -----------------------------------------------------------

def test_transport_failure_exits_4_without_a_traceback():
    with tempfile.TemporaryDirectory() as td:
        ids = write_identities(td, [ALICE, BOB])
        code, _, err = run_cli(_base_args(f"http://127.0.0.1:{closed_port()}/orders/{{id}}", ids,
                                          str(Path(td) / "r.json")))
    assert code == s.EXIT_TRANSPORT
    assert "Traceback" not in err and "failed" in err


def test_location_only_create_response_is_supported_and_cleanup_leaves_no_residue():
    with tempfile.TemporaryDirectory() as td, \
            Fixture(OrdersApp({"GET": "allow", "PATCH": "allow", "DELETE": "allow"}, create_responds="location")) as fx:
        ids = write_identities(td, [ALICE_BARE, BOB_BARE])
        out = Path(td) / "r.json"
        code, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(out),
                                        "--stateful", "--allow-destructive", "--collection-url", fx.base + "/orders"))
        rep = json.loads(out.read_text(encoding="utf-8"))
        remaining = sorted(fx.server.app.orders)
    assert code == s.EXIT_POLICY and rep["status"] == "complete"
    assert rep["summary"]["confirmed"] >= 1
    assert not any(f["check"] == "stateful-flow-setup" for f in rep["findings"])
    assert 5000 not in remaining


def test_an_owner_baseline_that_cannot_be_read_exits_3():
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "deny"})) as fx:
        ids = write_identities(td, [{**ALICE, "owns": ["9999"]}, BOB])
        out = Path(td) / "r.json"
        code, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(out)))
        rep = json.loads(out.read_text(encoding="utf-8"))
    assert code == s.EXIT_INCOMPLETE
    assert rep["summary"]["incomplete"] >= 1 and rep["summary"]["confirmed"] == 0


def test_cli_response_limit_marks_a_large_owner_baseline_incomplete():
    from authz_matrix.fixtures import Resp

    class LargeApp:
        def __call__(self, req):
            if req.token == "alice-token":
                return Resp(200, {"id": 1001, "padding": "x" * 4096})
            return Resp(403, {"error": "forbidden"})

    with tempfile.TemporaryDirectory() as td, Fixture(LargeApp()) as fx:
        ids = write_identities(td, [ALICE, BOB])
        output = Path(td) / "r.json"
        code, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(output),
                                        "--max-response-bytes", "1024"))
        report = json.loads(output.read_text(encoding="utf-8"))
    assert code == s.EXIT_INCOMPLETE
    assert report["summary"]["incomplete"] >= 1
    assert any("truncated" in " ".join(f["evidence"]) for f in report["findings"])


def test_a_confirmed_finding_exits_1_by_default():
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "allow"})) as fx:
        ids = write_identities(td, [ALICE, BOB])
        out = Path(td) / "r.json"
        code, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(out)))
        rep = json.loads(out.read_text(encoding="utf-8"))
    assert code == s.EXIT_POLICY and rep["summary"]["confirmed"] == 2


def test_a_secure_api_exits_0():
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "deny"})) as fx:
        ids = write_identities(td, [ALICE, BOB])
        out = Path(td) / "r.json"
        code, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(out)))
        rep = json.loads(out.read_text(encoding="utf-8"))
    assert code == s.EXIT_OK and rep["summary"]["confirmed"] == 0 and rep["status"] == "complete"


def test_fail_on_none_reports_without_failing():
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "allow"})) as fx:
        ids = write_identities(td, [ALICE, BOB])
        code, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(Path(td) / "r.json"), "--fail-on", "none"))
    assert code == s.EXIT_OK


def test_fail_on_separates_high_from_critical():
    """A leak that is only 'high' does not fail a gate set to critical, but fails a gate set to high."""
    with tempfile.TemporaryDirectory() as td, Fixture(ReprApp("ref_full")) as fx:
        ids = write_identities(td, [ALICE, BOB])
        code_critical, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(Path(td) / "a.json"),
                                                 "--fail-on", "critical"))
        code_high, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(Path(td) / "b.json"),
                                             "--fail-on", "high"))
    assert code_critical == s.EXIT_OK and code_high == s.EXIT_POLICY


def test_undetermined_only_exits_6():
    declared = {**ALICE, "owner_values": {"user_id": 7}}   # the record says 42: the declaration contradicts it
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "allow"})) as fx:
        ids = write_identities(td, [declared, {**BOB, "owns": []}])
        out = Path(td) / "r.json"
        code, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(out)))
        rep = json.loads(out.read_text(encoding="utf-8"))
    assert code == s.EXIT_UNDETERMINED
    assert rep["summary"]["confirmed"] == 0 and rep["summary"]["undetermined"] >= 1


def test_an_internal_error_exits_5_with_a_controlled_message():
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "allow"})) as fx:
        ids = write_identities(td, [ALICE, BOB])
        with mock.patch.object(s, "run_authorization_matrix", side_effect=RuntimeError("boom")):
            code, _, err = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(Path(td) / "r.json")))
    assert code == s.EXIT_INTERNAL and "internal error" in err and "Traceback" not in err


def test_fuzz_without_a_baseline_exits_2():
    code, _, err = run_cli(["--yes-i-am-authorized", "--url", "http://127.0.0.1:9/orders/{id}", "--fuzz"])
    assert code == s.EXIT_CONFIG and "--baseline-ids" in err


# --- the write opt-in on a disposable target --------------------------------------------------

def test_stateful_with_the_opt_in_flags_the_vulnerable_api_and_leaves_no_residue():
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "allow", "PATCH": "allow", "DELETE": "allow"})) as fx:
        ids = write_identities(td, [ALICE_BARE, BOB_BARE])
        out = Path(td) / "r.json"
        code, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(out), "--stateful",
                                        "--allow-destructive", "--collection-url", fx.base + "/orders"))
        rep = json.loads(out.read_text(encoding="utf-8"))
    assert code == s.EXIT_POLICY and rep["summary"]["confirmed"] >= 3 and rep["summary"]["residue"] == 0
    assert {f["method"] for f in rep["findings"] if f["category"] == "confirmed"} >= {"GET", "PATCH", "DELETE"}


def test_test_id_shorthand_flags_the_vulnerable_api_and_clears_the_secure_one():
    with tempfile.TemporaryDirectory() as td:
        with Fixture(OrdersApp({"GET": "allow"})) as fx:
            code_v, _, _ = run_cli(["--yes-i-am-authorized", "--url", fx.base + "/orders/{id}", "--test-id", "1001",
                                    "--token-a", "alice-token", "--token-b", "bob-token",
                                    "--output", str(Path(td) / "v.json")])
        with Fixture(OrdersApp({"GET": "deny"})) as fx:
            code_s, _, _ = run_cli(["--yes-i-am-authorized", "--url", fx.base + "/orders/{id}", "--test-id", "1001",
                                    "--token-a", "alice-token", "--token-b", "bob-token",
                                    "--output", str(Path(td) / "s.json")])
    assert code_v == s.EXIT_POLICY and code_s == s.EXIT_OK


# --- report files ------------------------------------------------------------------------------

def test_json_html_and_sarif_are_written_and_agree_with_each_other():
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "allow"})) as fx:
        ids = write_identities(td, [ALICE, BOB])
        out, html, sarif = Path(td) / "r.json", Path(td) / "r.html", Path(td) / "r.sarif"
        code, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(out),
                                        "--html-output", str(html), "--sarif-output", str(sarif)))
        rep = json.loads(out.read_text(encoding="utf-8"))
        sar = json.loads(sarif.read_text(encoding="utf-8"))
        page = html.read_text(encoding="utf-8")
    assert code == s.EXIT_POLICY
    assert rep["version"] == s.__version__ and rep["schema_version"] == 5
    assert rep["operator_attested_authorization"] is True and rep["status"] == "complete"
    assert sum(rep["summary"].values()) == len(rep["findings"])
    assert {"checks_run", "passed", "confirmed", "requests_sent", "owned_resources_tested"} <= set(rep["coverage"])
    assert len(sar["runs"][0]["results"]) == rep["summary"]["confirmed"] == 2
    assert sar["runs"][0]["tool"]["driver"]["version"] == s.__version__
    assert "CONFIRMED" in page


def test_a_run_with_no_authorization_check_configured_is_refused_before_any_request():
    code, _, err = run_cli(["--yes-i-am-authorized", "--url", "http://127.0.0.1:9/orders/{id}"])
    assert code == s.EXIT_CONFIG and "nothing to test" in err


def test_baseline_alone_does_not_show_authorization_and_is_refused():
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "allow"})) as fx:
        code, _, err = run_cli(["--yes-i-am-authorized", "--url", fx.base + "/orders/{id}", "--token-a", "alice-token",
                                "--baseline-ids", "1001,1001,1001", "--output", str(Path(td) / "r.json")])
    assert code == s.EXIT_CONFIG and "nothing to test" in err


def test_cli_identity_preflight_happens_before_matrix_and_is_reported():
    from authz_matrix.fixtures import USERS, Resp

    calls = []
    orders = OrdersApp({"GET": "allow"})

    def app(req):
        calls.append(req.path)
        if req.path == "/v1/me":
            user = USERS.get(req.token)
            return Resp(200, {"data": {"user": {"id": user["id"]}}}) if user else Resp(401, {})
        return orders(req)

    alice = {**ALICE, "principal_id": "42"}
    bob = {**BOB, "principal_id": "91"}
    with tempfile.TemporaryDirectory() as td, Fixture(app) as fx:
        ids = write_identities(td, [alice, bob])
        report = Path(td) / "report.json"
        code, out, err = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(report),
                                          "--identity-check-url", fx.base + "/v1/me",
                                          "--identity-check-field", "data.user.id",
                                          "--principal-owner-field", "user_id"))
        saved = json.loads(report.read_text())
    assert code == s.EXIT_POLICY
    assert "2 distinct principals verified" in out
    assert saved["identity_verification"]["status"] == "verified"
    assert saved["identity_verification"]["subject_values_logged"] is False
    assert saved["identity_verification"]["principal_owner_field"] == "user_id"
    assert any("declared owner value matches on user_id" in evidence
               for finding in saved["findings"] for evidence in finding["evidence"])
    assert calls[:2] == ["/v1/me", "/v1/me"]
    assert "/orders/1001" in calls[2:]


def test_cli_identity_preflight_stops_before_authorization_matrix_for_same_account_tokens():
    from authz_matrix.fixtures import USERS, Resp

    calls = []
    def app(req):
        calls.append(req.path)
        user = USERS.get(req.token)
        if req.path == "/v1/me":
            return Resp(200, {"id": user["id"]})
        return Resp(404, {})

    alice = {"name": "alice", "headers": {"Authorization": "Bearer alice-token"},
             "principal_id": "42", "owns": ["1001"]}
    second_session = {"name": "alice-mobile", "headers": {"Authorization": "Bearer alice-mobile-token"},
                      "principal_id": "91", "owns": ["2001"]}
    with tempfile.TemporaryDirectory() as td, Fixture(app) as fx:
        ids = write_identities(td, [alice, second_session])
        code, _, err = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(Path(td) / "r.json"),
                                          "--identity-check-url", fx.base + "/v1/me",
                                          "--identity-check-field", "id"))
    assert code == s.EXIT_INCOMPLETE
    assert "did not match" in err
    assert calls == ["/v1/me", "/v1/me"]


def test_no_recheck_caps_confirmed_report_confidence_and_score():
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "allow"})) as fx:
        ids = write_identities(td, [ALICE, BOB])
        output = Path(td) / "single-pass.json"
        code, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(output), "--no-recheck"))
        report = json.loads(output.read_text(encoding="utf-8"))
    confirmed = [f for f in report["findings"] if f["category"] == "confirmed"]
    assert code == s.EXIT_POLICY and len(confirmed) == 2
    assert all(f["severity"] == "high" for f in confirmed)
    assert all(f["confidence"] == "medium" and f["score"] == 70 for f in confirmed)
    assert all(f["details"]["calibration"]["recheck"] == "not_recorded" for f in confirmed)


def test_rechecked_cli_findings_keep_high_confidence_and_calibrated_high_severity():
    with tempfile.TemporaryDirectory() as td, Fixture(OrdersApp({"GET": "allow"})) as fx:
        ids = write_identities(td, [ALICE, BOB])
        output = Path(td) / "rechecked.json"
        code, _, _ = run_cli(_base_args(fx.base + "/orders/{id}", ids, str(output)))
        report = json.loads(output.read_text(encoding="utf-8"))
    confirmed = [f for f in report["findings"] if f["category"] == "confirmed"]
    assert code == s.EXIT_POLICY and len(confirmed) == 2
    assert all(f["severity"] == "high" for f in confirmed)
    assert all(f["confidence"] == "high" and f["score"] == 90 for f in confirmed)
    assert all(f["details"]["calibration"]["recheck"] == "reproduced" for f in confirmed)


def test_plan_only_rejects_multi_format_report_outputs_before_writing():
    with tempfile.TemporaryDirectory() as td:
        spec = Path(td) / "openapi.json"
        spec.write_text(json.dumps({"openapi": "3.0.3", "paths": {}}), encoding="utf-8")
        output = Path(td) / "plan.md"
        code, _, err = run_cli(["--yes-i-am-authorized", "--openapi", str(spec), "--plan-only",
                                "--markdown-output", str(output)])
    assert code == s.EXIT_CONFIG and "--plan-only writes a JSON plan only" in err
    assert not output.exists()


def test_cli_authorization_policy_baseline_detects_new_grants(tmp_path):
    import json
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).parents[1]
    base = {
        "version": 1, "principals": [{"name": "support", "roles": ["support"]}],
        "resources": [{"id": "r1", "owner": "support"}], "actions": ["read", "export"],
        "policy": {"role_permissions": {"support": ["read"]}}, "observations": [],
    }
    current = json.loads(json.dumps(base))
    current["policy"]["role_permissions"]["support"].append("export")
    base_path, current_path, output = tmp_path / "base.json", tmp_path / "current.json", tmp_path / "result.json"
    base_path.write_text(json.dumps(base), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(root / "api_sentinel.py"), "--authz-audit", str(current_path),
                           "--authz-baseline", str(base_path), "--authz-output", str(output)],
                          capture_output=True, text=True)
    assert proc.returncode == 1
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["policy_drift"]["summary"]["security_regressions"] == 1
