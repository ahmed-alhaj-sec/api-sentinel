from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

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
    tmp_path.mkdir(parents=True, exist_ok=True)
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
    by_code = {item["code"]: item for item in result["findings"]}
    assert by_code["unexpected-allow"]["roles"] == ["user"]
    assert by_code["unexpected-deny"]["roles"] == ["support"]
    assert by_code["observation-undetermined"]["roles"] == ["user"]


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




def test_organization_admin_access_is_scoped_to_matching_organization(tmp_path):
    doc = {
        "version": 1,
        "principals": [
            {"name": "owner", "roles": ["user"], "organizations": ["org-a"]},
            {"name": "member", "roles": ["user"], "organizations": ["org-a"]},
            {"name": "admin-a", "roles": ["org_admin"], "organizations": ["org-a"]},
            {"name": "admin-b", "roles": ["org_admin"], "organizations": ["org-b"]},
            {"name": "outsider", "roles": ["user"], "organizations": []},
        ],
        "resources": [
            {"id": "doc-a", "owner": "owner", "organization": "org-a",
             "visibility": "private", "shared_with": ["member"]},
        ],
        "actions": ["read", "update", "delete"],
        "policy": {
            "owner_actions": ["read", "update", "delete"],
            "shared_actions": ["read"],
            "organization_admin_roles": ["org_admin"],
            "organization_admin_actions": ["read", "update"],
        },
        "observations": [],
    }

    result = authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    rows = {(item["principal"], item["action"]): item
            for item in result["matrix"] if item["resource"] == "doc-a"}

    assert rows[("owner", "delete")]["expected"] == "allow"
    assert rows[("owner", "delete")]["grant_source"] == "owner"
    assert rows[("member", "read")]["expected"] == "allow"
    assert rows[("member", "read")]["grant_source"] == "shared"
    assert rows[("admin-a", "read")]["expected"] == "allow"
    assert rows[("admin-a", "read")]["grant_source"] == "organization_admin"
    assert rows[("admin-a", "delete")]["expected"] == "deny"
    assert rows[("admin-b", "read")]["expected"] == "deny"
    assert rows[("outsider", "read")]["expected"] == "deny"
    assert rows[("outsider", "read")]["grant_source"] == "none"


def test_organization_admin_role_requires_matching_membership_and_resource_scope(tmp_path):
    doc = fixture_doc()
    doc["principals"].append({"name": "org-admin", "roles": ["org_admin"],
                              "organizations": ["org-a"]})
    doc["resources"][0]["organization"] = "org-b"
    doc["policy"]["organization_admin_roles"] = ["org_admin"]
    doc["policy"]["organization_admin_actions"] = ["read"]
    doc["observations"] = []

    result = authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    row = next(item for item in result["matrix"]
               if item["principal"] == "org-admin" and item["resource"] == "order-a"
               and item["action"] == "read")
    assert row["expected"] == "deny"
    assert row["grant_source"] == "none"


def test_missing_observations_are_coverage_gaps_not_findings(tmp_path):
    doc = fixture_doc()
    doc["observations"] = []
    result = authz.analyze_authorization_matrix(write_json(tmp_path, doc))
    assert result["summary"]["not_tested"] == 24
    assert result["summary"]["coverage_percent"] == 0
    assert result["findings"] == []


def test_authorization_observations_are_isolated_by_test_run_id(tmp_path):
    doc = fixture_doc()
    doc["observations"] = [
        {"principal": "bob", "resource": "order-a", "action": "delete",
         "outcome": "allow", "test_run_id": "run-one"},
        {"principal": "bob", "resource": "order-a", "action": "delete",
         "outcome": "deny", "test_run_id": "run-two"},
    ]

    result = authz.analyze_authorization_matrix(write_json(tmp_path, doc))

    assert result["summary"]["test_runs"] == 2
    assert result["summary"]["expected_checks"] == 48
    assert result["summary"]["observations"] == 2
    rows = [item for item in result["matrix"]
            if item["principal"] == "bob" and item["resource"] == "order-a"
            and item["action"] == "delete"]
    assert {item["test_run_id"]: item["observed"] for item in rows} == {
        "run-one": "allow", "run-two": "deny"}
    assert [item["test_run_id"] for item in result["findings"]
            if item["code"] == "unexpected-allow"] == ["run-one"]


def test_explicit_default_run_id_is_distinct_from_unscoped_observations(tmp_path):
    doc = fixture_doc()
    doc["observations"] = [
        {"principal": "bob", "resource": "order-a", "action": "delete", "outcome": "allow"},
        {"principal": "bob", "resource": "order-a", "action": "delete", "outcome": "deny",
         "test_run_id": "default"},
    ]

    result = authz.analyze_authorization_matrix(write_json(tmp_path, doc))

    rows = [item for item in result["matrix"]
            if item["principal"] == "bob" and item["resource"] == "order-a"
            and item["action"] == "delete"]
    assert result["summary"]["test_runs"] == 2
    assert len(rows) == 2
    assert {item.get("test_run_id"): item["observed"] for item in rows} == {
        None: "allow", "default": "deny"}


@pytest.mark.parametrize("run_id", ["", "  ", "x" * 129, "bad\nrun", 42])
def test_authorization_rejects_invalid_test_run_ids(tmp_path, run_id):
    doc = fixture_doc()
    doc["observations"] = [{"principal": "bob", "resource": "order-a",
                             "action": "delete", "outcome": "deny", "test_run_id": run_id}]
    with pytest.raises(ValueError, match="test_run_id must be a non-empty string"):
        authz.analyze_authorization_matrix(write_json(tmp_path, doc))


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


def test_compares_authorization_policy_grant_expansions_only(tmp_path):
    baseline = fixture_doc()
    current = fixture_doc()
    current["policy"]["public_actions"].append("export")
    current["policy"]["role_permissions"]["support"].append("delete")
    # Runtime observations/resources are deliberately not part of the policy diff.
    current["observations"] = []
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")
    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))
    assert result["summary"]["security_regressions"] == 2
    assert {item["change"] for item in result["changes"]} == {"authorization-grant-added"}


def test_policy_permission_reduction_is_review_not_security_regression(tmp_path):
    baseline = fixture_doc()
    current = fixture_doc()
    baseline["policy"]["role_permissions"]["support"] = ["read", "export"]
    current["policy"]["role_permissions"]["support"] = ["read"]
    base_path = tmp_path / "base.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")
    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))
    assert result["summary"]["security_regressions"] == 0
    assert result["summary"]["review"] == 1


def test_principal_role_assignment_with_action_grants_is_security_regression(tmp_path):
    baseline = fixture_doc()
    current = fixture_doc()
    # Bob gains the support role, which already grants read/export actions.
    current["principals"][1]["roles"].append("support")
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))

    role_change = next(item for item in result["changes"] if item["change"] == "principal-role-added")
    assert role_change["impact"] == "security-regression"
    assert role_change["path"] == "/principals/bob/roles"
    assert result["summary"]["security_regressions"] == 1


def test_principal_role_assignment_without_action_grants_is_review(tmp_path):
    baseline = fixture_doc()
    current = fixture_doc()
    current["principals"][1]["roles"].append("auditor")
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))

    role_change = next(item for item in result["changes"] if item["change"] == "principal-role-added")
    assert role_change["impact"] == "review"
    assert result["summary"]["security_regressions"] == 0


def test_principal_role_removal_is_review_not_security_regression(tmp_path):
    baseline = fixture_doc()
    current = fixture_doc()
    baseline["principals"][1]["roles"].append("support")
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))

    role_change = next(item for item in result["changes"] if item["change"] == "principal-role-removed")
    assert role_change["impact"] == "review"
    assert result["summary"]["security_regressions"] == 0


def test_policy_drift_detects_new_principal_with_assigned_role_grants(tmp_path):
    baseline = fixture_doc()
    current = json.loads(json.dumps(baseline))
    current["principals"].append({"name": "new-support", "roles": ["support"]})
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))
    added = next(item for item in result["changes"] if item["change"] == "principal-added")
    assert added["impact"] == "security-regression"
    assert added["path"] == "/principals/new-support"
    assert "role" in added["message"]
    assert result["summary"]["security_regressions"] == 1


def test_policy_drift_marks_new_principal_without_modeled_grants_for_review(tmp_path):
    baseline = fixture_doc()
    current = json.loads(json.dumps(baseline))
    current["principals"].append({"name": "auditor", "roles": ["audit_only"]})
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))
    added = next(item for item in result["changes"] if item["change"] == "principal-added")
    assert added["impact"] == "review"
    assert result["summary"]["security_regressions"] == 0


def test_policy_drift_marks_removed_principal_for_review(tmp_path):
    baseline = fixture_doc()
    baseline["principals"].append({"name": "audit-only", "roles": ["audit_only"]})
    current = json.loads(json.dumps(baseline))
    current["principals"] = [item for item in current["principals"]
                             if item["name"] != "audit-only"]
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))
    removed = next(item for item in result["changes"] if item["change"] == "principal-removed")
    assert removed["impact"] == "review"
    assert result["summary"]["security_regressions"] == 0


def test_policy_drift_detects_new_organization_admin_role_assignment(tmp_path):
    baseline = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["user", "org_admin"], "organizations": ["org-a"]},
                       {"name": "member", "roles": ["user"], "organizations": ["org-a"]}],
        "resources": [{"id": "doc-a", "owner": "owner", "organization": "org-a"},
                      {"id": "doc-b", "owner": "owner", "organization": "org-b"}],
        "actions": ["read"],
        "policy": {"organization_admin_roles": ["org_admin"],
                   "organization_admin_actions": ["read"],
                   "role_permissions": {"org_admin": []}},
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["principals"][1]["roles"].append("org_admin")
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))

    role = next(item for item in result["changes"] if item["change"] == "principal-role-added")
    assert role["impact"] == "security-regression"


def test_policy_drift_detects_organization_membership_expansion(tmp_path):
    baseline = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["user"], "organizations": ["org-a"]},
                       {"name": "admin", "roles": ["org_admin"], "organizations": ["org-a"]}],
        "resources": [{"id": "doc-a", "owner": "owner", "organization": "org-a"},
                      {"id": "doc-b", "owner": "owner", "organization": "org-b"}],
        "actions": ["read"],
        "policy": {"organization_admin_roles": ["org_admin"],
                   "organization_admin_actions": ["read"]},
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["principals"][1]["organizations"].append("org-b")
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))

    membership = next(item for item in result["changes"]
                      if item["change"] == "principal-organization-added")
    assert membership["impact"] == "security-regression"
    assert result["summary"]["security_regressions"] == 1


def test_policy_drift_marks_resource_organization_change_for_review(tmp_path):
    baseline = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["user"]}],
        "resources": [{"id": "doc", "owner": "owner", "organization": "org-a"}],
        "actions": ["read"],
        "policy": {},
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["resources"][0]["organization"] = "org-b"
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))

    change = next(item for item in result["changes"]
                  if item["change"] == "resource-organization-changed")
    assert change["impact"] == "review"


def test_policy_drift_compares_resource_identity_additions_and_removals(tmp_path):
    baseline = fixture_doc()
    current = json.loads(json.dumps(baseline))
    current["resources"].append({
        "id": "new/public~resource", "owner": "alice", "visibility": "public",
        "shared_with": ["bob"],
    })
    current["resources"] = [item for item in current["resources"]
                            if item["id"] != "public-doc"]
    baseline["observations"] = []
    current["observations"] = []
    result = authz.compare_authorization_policy_files(
        write_json(tmp_path / "current", current),
        write_json(tmp_path / "baseline", baseline),
    )

    added = next(item for item in result["changes"] if item["change"] == "resource-added")
    removed = next(item for item in result["changes"] if item["change"] == "resource-removed")
    assert added["path"] == "/resources/new~1public~0resource"
    assert added["impact"] == "review"
    assert "public" in added["message"] and "shared" in added["message"]
    assert removed["path"] == "/resources/public-doc"
    assert removed["impact"] == "review"


def test_policy_drift_detects_resource_grant_expansion(tmp_path):
    baseline = {
        "version": 1,
        "principals": [
            {"name": "alice", "roles": ["user"]},
            {"name": "bob", "roles": ["user"]},
            {"name": "carol", "roles": ["org_admin"], "organizations": ["org-b"]},
        ],
        "resources": [{"id": "doc", "owner": "alice", "visibility": "private",
                       "shared_with": [], "organization": "org-a"}],
        "actions": ["read", "update"],
        "policy": {
            "owner_actions": ["read", "update"],
            "public_actions": ["read"],
            "shared_actions": ["read"],
            "organization_admin_roles": ["org_admin"],
            "organization_admin_actions": ["read"],
        },
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["resources"][0]["owner"] = "bob"
    current["resources"][0]["visibility"] = "public"
    current["resources"][0]["shared_with"] = ["bob"]
    current["resources"][0]["organization"] = "org-b"

    result = authz.compare_authorization_policy_files(
        write_json(tmp_path / "current", current),
        write_json(tmp_path / "baseline", baseline),
    )
    by_change = {item["change"]: item for item in result["changes"]}
    assert by_change["resource-owner-changed"]["impact"] == "security-regression"
    assert by_change["resource-visibility-changed"]["impact"] == "security-regression"
    assert by_change["resource-shared-principal-added"]["impact"] == "security-regression"
    assert by_change["resource-organization-changed"]["impact"] == "security-regression"
    assert result["summary"]["security_regressions"] == 4


def test_policy_drift_classifies_resource_access_reductions_as_review(tmp_path):
    baseline = {
        "version": 1,
        "principals": [{"name": "alice", "roles": ["user"]},
                       {"name": "bob", "roles": ["user"]}],
        "resources": [{"id": "doc", "owner": "alice", "visibility": "public",
                       "shared_with": ["bob"]}],
        "actions": ["read"],
        "policy": {"public_actions": ["read"], "shared_actions": ["read"]},
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["resources"][0]["visibility"] = "private"
    current["resources"][0]["shared_with"] = []
    result = authz.compare_authorization_policy_files(
        write_json(tmp_path / "current", current),
        write_json(tmp_path / "baseline", baseline),
    )
    relevant = [item for item in result["changes"]
                if item["change"] in {"resource-visibility-changed",
                                      "resource-shared-principal-removed"}]
    assert len(relevant) == 2
    assert all(item["impact"] == "review" for item in relevant)


def test_org_admin_membership_for_unmodeled_organization_is_review_only(tmp_path):
    baseline = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["user"]},
                       {"name": "admin", "roles": ["org_admin"], "organizations": ["org-a"]}],
        "resources": [{"id": "doc", "owner": "owner", "organization": "org-a"}],
        "actions": ["read"],
        "policy": {"organization_admin_roles": ["org_admin"],
                   "organization_admin_actions": ["read"]},
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["principals"][1]["organizations"].append("org-b")
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))
    membership = next(item for item in result["changes"]
                      if item["change"] == "principal-organization-added")
    assert membership["impact"] == "review"
    assert result["summary"]["security_regressions"] == 0


def test_missing_org_admin_role_default_is_empty_not_read(tmp_path):
    baseline = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["user", "org_admin"]}],
        "resources": [{"id": "doc", "owner": "owner", "organization": "org-a"}],
        "actions": ["read"],
        "policy": {"organization_admin_roles": ["org_admin"]},
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["policy"].pop("organization_admin_roles")
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = authz.compare_authorization_policy_files(str(current_path), str(base_path))
    assert not any(item["change"] == "authorization-grant-added"
                   and "organization_admin_roles" in item["path"]
                   for item in result["changes"])
    assert any(item["change"] == "authorization-grant-removed"
               and item["path"] == "/policy/organization_admin_roles"
               for item in result["changes"])
    assert result["summary"]["security_regressions"] == 0


def test_cli_policy_gate_detects_new_privileged_principal_role(tmp_path):
    baseline = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["owner"]},
                       {"name": "alice", "roles": ["member"]},
                       {"name": "service", "roles": ["reader"]}],
        "resources": [{"id": "doc-1", "owner": "owner"}],
        "actions": ["read"],
        "policy": {"owner_actions": ["read"], "role_permissions": {"reader": ["read"]}},
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["principals"][1]["roles"].append("reader")
    base_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    output_path = tmp_path / "report.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    code = sentinel.cli(["--authz-audit", str(current_path), "--authz-baseline", str(base_path),
                         "--authz-output", str(output_path)])

    report = json.loads(output_path.read_text(encoding="utf-8"))
    assert code == sentinel.EXIT_POLICY
    assert report["policy_drift"]["summary"]["security_regressions"] == 1
    assert report["policy_drift"]["changes"][0]["change"] == "principal-role-added"


def test_cli_policy_gate_detects_new_resource_sharing_grant(tmp_path):
    baseline = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["user"]},
                       {"name": "member", "roles": ["user"]}],
        "resources": [{"id": "doc-1", "owner": "owner", "visibility": "private",
                       "shared_with": []}],
        "actions": ["read"],
        "policy": {"shared_actions": ["read"]},
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["resources"][0]["shared_with"] = ["member"]
    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    output_path = tmp_path / "report.json"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    code = sentinel.cli(["--authz-audit", str(current_path), "--authz-baseline", str(baseline_path),
                         "--authz-output", str(output_path)])

    report = json.loads(output_path.read_text(encoding="utf-8"))
    assert code == sentinel.EXIT_POLICY
    assert report["policy_drift"]["summary"]["security_regressions"] == 1
    assert report["policy_drift"]["changes"][0]["change"] == "resource-shared-principal-added"
