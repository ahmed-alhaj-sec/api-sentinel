from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import authorization_intelligence as authz  # noqa: E402
import api_sentinel as sentinel  # noqa: E402


def fixture_doc():
    return {
        "version": 1,
        "principals": [
            {"name": "alice", "roles": ["user"]},
            {"name": "bob", "roles": ["user"]},
            {"name": "support", "roles": ["support"]},
        ],
        "resources": [
            {"id": "order-a", "owner": "alice", "visibility": "private", "shared_with": ["bob"]},
            {"id": "public-doc", "owner": "alice", "visibility": "public"},
        ],
        "actions": ["read", "update", "delete", "export"],
        "policy": {
            "owner_actions": ["read", "update", "delete", "export"],
            "public_actions": ["read"],
            "shared_actions": ["read"],
            "role_permissions": {"support": ["read", "export"]},
        },
        "observations": [
            {"principal": "bob", "resource": "order-a", "action": "read", "outcome": "allow"},
            {"principal": "bob", "resource": "order-a", "action": "delete", "outcome": "allow"},
            {"principal": "bob", "resource": "public-doc", "action": "read", "outcome": "unknown"},
            {"principal": "support", "resource": "order-a", "action": "export", "outcome": "deny"},
        ],
    }


def write_json(tmp_path, doc):
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


def test_detects_unexpected_allow_and_underpermission(tmp_path):
    result = authz.analyze_authorization_matrix(write_json(tmp_path, fixture_doc()))
    codes = [item["code"] for item in result["findings"]]
    assert codes.count("unexpected-allow") == 1
    assert codes.count("unexpected-deny") == 1
    assert codes.count("observation-undetermined") == 1
    assert result["summary"]["expected_checks"] == 24
    assert result["summary"]["observations"] == 4
    assert result["summary"]["coverage_percent"] == round(100 * 4 / 24, 2)


def test_policy_evaluates_owner_public_shared_and_role_grants(tmp_path):
    doc = fixture_doc()
    doc["observations"] = []
    result = authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    row = {(item["principal"], item["resource"], item["action"]): item["expected"] for item in result["matrix"]}
    assert row[("alice", "order-a", "delete")] == "allow"
    assert row[("bob", "order-a", "read")] == "allow"
    assert row[("bob", "order-a", "delete")] == "deny"
    assert row[("bob", "public-doc", "read")] == "allow"
    assert row[("bob", "public-doc", "update")] == "deny"
    assert row[("support", "order-a", "export")] == "allow"


def test_missing_observations_are_coverage_gaps_not_findings(tmp_path):
    doc = fixture_doc()
    doc["observations"] = []
    result = authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    assert result["summary"]["not_tested"] == 24
    assert result["summary"]["coverage_percent"] == 0
    assert result["findings"] == []


def test_rejects_duplicate_observations(tmp_path):
    doc = fixture_doc()
    doc["observations"] = [
        {"principal": "bob", "resource": "order-a", "action": "read", "outcome": "allow"},
        {"principal": "bob", "resource": "order-a", "action": "read", "outcome": "deny"},
    ]
    try:
        authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    except ValueError as exc:
        assert "duplicate observation" in str(exc)
    else:
        raise AssertionError("duplicate observations must be rejected")


def test_rejects_unknown_principal_and_invalid_policy_action(tmp_path):
    doc = fixture_doc()
    doc["observations"] = [{"principal": "mallory", "resource": "order-a", "action": "read", "outcome": "allow"}]
    try:
        authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    except ValueError as exc:
        assert "unknown principal" in str(exc)
    else:
        raise AssertionError("unknown principal must be rejected")

    doc = fixture_doc()
    doc["policy"]["owner_actions"] = ["root-shell"]
    try:
        authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    except ValueError as exc:
        assert "undeclared action" in str(exc)
    else:
        raise AssertionError("undeclared policy action must be rejected")


def test_rejects_unknown_owner_or_shared_principal(tmp_path):
    doc = fixture_doc()
    doc["resources"][0]["owner"] = "ghost"
    try:
        authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    except ValueError as exc:
        assert "unknown owner" in str(exc)
    else:
        raise AssertionError("unknown owner must be rejected")


def test_cli_authz_mode_returns_policy_exit_for_unexpected_allow(tmp_path, capsys):
    path = write_json(tmp_path, fixture_doc())
    output = str(tmp_path / "authz-report.json")
    code = sentinel.cli(["--authz-audit", path, "--authz-output", output])
    assert code == sentinel.EXIT_POLICY
    report = json.loads(Path(output).read_text())
    assert report["summary"]["unexpected_allows"] == 1
    assert "Authorization Deep Analysis" in capsys.readouterr().out


def test_cli_authz_refuses_to_mix_with_auth_mode(tmp_path, capsys):
    path = write_json(tmp_path, fixture_doc())
    code = sentinel.cli(["--authz-audit", path, "--auth-audit", path])
    assert code == sentinel.EXIT_CONFIG
    assert "choose one offline" in capsys.readouterr().err


def test_rejects_non_integer_version(tmp_path):
    doc = fixture_doc()
    doc["version"] = 1.0
    try:
        authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    except ValueError as exc:
        assert "integer version: 1" in str(exc)
    else:
        raise AssertionError("float version must be rejected")


def test_rejects_non_string_visibility_as_configuration_error(tmp_path):
    doc = fixture_doc()
    doc["resources"][0]["visibility"] = {"private": True}
    try:
        authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    except ValueError as exc:
        assert "visibility" in str(exc)
    else:
        raise AssertionError("non-string visibility must be rejected")


def test_rejects_matrix_expansion_above_safety_limit(tmp_path):
    doc = {
        "version": 1,
        "principals": [{"name": f"p{i}", "roles": []} for i in range(101)],
        "resources": [{"id": f"r{i}", "owner": "p0"} for i in range(1000)],
        "actions": ["read"],
        "observations": [],
    }
    try:
        authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    except ValueError as exc:
        assert "limit is" in str(exc)
    else:
        raise AssertionError("oversized matrix must be refused before expansion")
