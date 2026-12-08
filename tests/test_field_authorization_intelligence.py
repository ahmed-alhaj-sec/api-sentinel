from __future__ import annotations

import json
import sys

import pytest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import api_sentinel as sentinel  # noqa: E402
from field_authorization_intelligence import analyze_field_authorization  # noqa: E402


def fixture_doc():
    return {
        "version": 1,
        "principals": [
            {"name": "alice", "roles": ["owner"]},
            {"name": "bob", "roles": ["member"]},
            {"name": "support", "roles": ["support"]},
        ],
        "resources": [{"id": "profile-1"}],
        "fields": [
            {"path": "/name", "sensitivity": "public", "read_roles": ["owner", "member"],
             "update_roles": ["owner", "member"]},
            {"path": "/email", "sensitivity": "personal", "read_roles": ["owner", "support"],
             "update_roles": ["owner"]},
            {"path": "/role", "sensitivity": "sensitive", "read_roles": ["owner", "support"],
             "read_only": True},
        ],
        "observations": [
            {"principal": "bob", "resource": "profile-1", "action": "read", "field": "/email", "outcome": "allow"},
            {"principal": "bob", "resource": "profile-1", "action": "update", "field": "/role", "outcome": "allow"},
            {"principal": "support", "resource": "profile-1", "action": "read", "field": "/email", "outcome": "allow"},
            {"principal": "alice", "resource": "profile-1", "action": "update", "field": "/email", "outcome": "deny"},
            {"principal": "bob", "resource": "profile-1", "action": "read", "field": "/role", "outcome": "unknown"},
        ],
    }


def write_doc(tmp_path, doc):
    path = tmp_path / "field-authz.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


def test_detects_sensitive_field_disclosure_readonly_modification_and_denial(tmp_path):
    result = analyze_field_authorization(write_doc(tmp_path, fixture_doc()))
    by_code = {item["code"]: item for item in result["findings"]}
    assert "unauthorized-field-disclosure" in by_code
    assert by_code["unauthorized-field-disclosure"]["field"] == "/email"
    assert by_code["unauthorized-field-disclosure"]["severity"] == "warning"
    assert by_code["unauthorized-field-disclosure"]["roles"] == ["member"]
    assert by_code["read-only-field-modified"]["roles"] == ["member"]
    assert by_code["unexpected-field-denial"]["roles"] == ["owner"]
    assert "read-only-field-modified" in by_code
    assert "unexpected-field-denial" in by_code
    assert "field-observation-undetermined" in by_code
    assert result["summary"]["sensitive_fields"] == 2
    assert result["summary"]["read_only_fields"] == 1


def test_role_permissions_and_readonly_policy_are_applied():
    doc = fixture_doc()
    doc["observations"] = []
    from field_authorization_intelligence import analyze_field_authorization_document
    result = analyze_field_authorization_document(doc)
    row = {(item["principal"], item["action"], item["field"]): item["expected"]
           for item in result["matrix"]}
    assert row[("alice", "update", "/email")] == "allow"
    assert row[("bob", "read", "/email")] == "deny"
    assert row[("support", "read", "/email")] == "allow"
    assert row[("support", "update", "/email")] == "deny"
    assert row[("alice", "update", "/role")] == "deny"


def test_unobserved_combinations_are_coverage_gaps_not_findings():
    doc = fixture_doc()
    doc["observations"] = []
    from field_authorization_intelligence import analyze_field_authorization_document
    result = analyze_field_authorization_document(doc)
    assert result["summary"]["observations"] == 0
    assert result["summary"]["not_tested"] == result["summary"]["expected_checks"]
    assert result["summary"]["coverage_percent"] == 0
    assert result["findings"] == []


def test_field_authorization_observations_are_isolated_by_test_run_id(tmp_path):
    from field_authorization_intelligence import analyze_field_authorization_document

    doc = fixture_doc()
    doc["observations"] = [
        {"principal": "bob", "resource": "profile-1", "action": "read",
         "field": "/email", "outcome": "allow", "test_run_id": "run-one"},
        {"principal": "bob", "resource": "profile-1", "action": "read",
         "field": "/email", "outcome": "deny", "test_run_id": "run-two"},
    ]

    result = analyze_field_authorization_document(doc)

    assert result["summary"]["test_runs"] == 2
    assert result["summary"]["expected_checks"] == 36
    assert result["summary"]["observations"] == 2
    rows = [item for item in result["matrix"]
            if item["principal"] == "bob" and item["field"] == "/email"
            and item["action"] == "read"]
    assert {item["test_run_id"]: item["observed"] for item in rows} == {
        "run-one": "allow", "run-two": "deny"}
    assert [item["test_run_id"] for item in result["findings"]
            if item["code"] == "unauthorized-field-disclosure"] == ["run-one"]


def test_explicit_default_field_run_id_is_distinct_from_unscoped(tmp_path):
    from field_authorization_intelligence import analyze_field_authorization_document

    doc = fixture_doc()
    doc["observations"] = [
        {"principal": "bob", "resource": "profile-1", "action": "read",
         "field": "/email", "outcome": "allow"},
        {"principal": "bob", "resource": "profile-1", "action": "read",
         "field": "/email", "outcome": "deny", "test_run_id": "default"},
    ]

    result = analyze_field_authorization_document(doc)

    rows = [item for item in result["matrix"]
            if item["principal"] == "bob" and item["field"] == "/email"
            and item["action"] == "read"]
    assert result["summary"]["test_runs"] == 2
    assert {item.get("test_run_id"): item["observed"] for item in rows} == {
        None: "allow", "default": "deny"}


@pytest.mark.parametrize("run_id", ["", "  ", "x" * 129, "bad\nrun", 42])
def test_field_authorization_rejects_invalid_test_run_ids(tmp_path, run_id):
    doc = fixture_doc()
    doc["observations"] = [{"principal": "bob", "resource": "profile-1",
                             "action": "read", "field": "/email", "outcome": "deny",
                             "test_run_id": run_id}]
    with pytest.raises(ValueError, match="test_run_id must be a non-empty string"):
        analyze_field_authorization(write_doc(tmp_path, doc))


def test_report_never_contains_field_values(tmp_path):
    doc = fixture_doc()
    result = analyze_field_authorization(write_doc(tmp_path, doc))
    rendered = json.dumps(result).lower()
    assert "@example" not in rendered
    assert "password_value" not in rendered
    assert all("before_value" not in item and "after_value" not in item for item in result["findings"])


def test_rejects_unknown_roles_duplicate_fields_and_invalid_pointer(tmp_path):
    doc = fixture_doc()
    doc["fields"][0]["read_roles"] = ["ghost"]
    with pytest.raises(ValueError, match="undeclared role"):
        analyze_field_authorization(write_doc(tmp_path, doc))

    doc = fixture_doc()
    doc["fields"].append(dict(doc["fields"][0]))
    with pytest.raises(ValueError, match="duplicate field path"):
        analyze_field_authorization(write_doc(tmp_path, doc))

    doc = fixture_doc()
    doc["fields"][0]["path"] = "/bad~2path"
    with pytest.raises(ValueError, match="invalid JSON Pointer escape"):
        analyze_field_authorization(write_doc(tmp_path, doc))


def test_rejects_readonly_with_update_roles_and_duplicate_observations(tmp_path):
    doc = fixture_doc()
    doc["fields"][2]["update_roles"] = ["owner"]
    with pytest.raises(ValueError, match="must not declare update_roles"):
        analyze_field_authorization(write_doc(tmp_path, doc))

    doc = fixture_doc()
    observation = dict(doc["observations"][0])
    doc["observations"].append(observation)
    with pytest.raises(ValueError, match="duplicate observation"):
        analyze_field_authorization(write_doc(tmp_path, doc))


def test_rejects_matrix_over_configured_limit(tmp_path):
    doc = {
        "version": 1,
        "principals": [{"name": f"p{i}", "roles": []} for i in range(51)],
        "resources": [{"id": f"r{i}"} for i in range(1000)],
        "fields": [{"path": "/f", "sensitivity": "internal"}],
        "observations": [],
    }
    with pytest.raises(ValueError, match="limit is"):
        analyze_field_authorization(write_doc(tmp_path, doc))



def test_rejects_duplicate_json_keys(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"version":1,"version":1}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        analyze_field_authorization(str(path))

def test_cli_writes_offline_report_and_returns_policy_exit(tmp_path, capsys):
    source = write_doc(tmp_path, fixture_doc())
    output = str(tmp_path / "field-report.json")
    code = sentinel.cli(["--field-authz-audit", source, "--field-authz-output", output])
    report = json.loads(Path(output).read_text(encoding="utf-8"))
    assert code == sentinel.EXIT_POLICY
    assert report["summary"]["unexpected_allows"] == 2
    assert "Field Authorization Intelligence" in capsys.readouterr().out


def test_cli_requires_one_offline_mode_and_requires_audit_input(tmp_path):
    source = write_doc(tmp_path, fixture_doc())
    assert sentinel.cli(["--field-authz-output", str(tmp_path / "out.json")]) == sentinel.EXIT_CONFIG
    assert sentinel.cli(["--field-authz-audit", source, "--authz-audit", source]) == sentinel.EXIT_CONFIG


def test_compares_field_policy_downgrades_and_new_role_grants(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files
    baseline = fixture_doc()
    current = fixture_doc()
    base_email = next(item for item in baseline["fields"] if item["path"] == "/email")
    current_email = next(item for item in current["fields"] if item["path"] == "/email")
    base_email["sensitivity"] = "sensitive"
    current_email["sensitivity"] = "personal"
    current_email["read_roles"].append("member")
    current_email["update_roles"].append("member")
    base_path, current_path = tmp_path / "base.json", tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")
    result = compare_field_authorization_policy_files(str(current_path), str(base_path))
    assert result["summary"]["security_regressions"] == 3
    assert {item["change"] for item in result["changes"]} == {
        "field-sensitivity-changed", "field-role-grant-added"
    }


def test_field_policy_removed_readonly_field_is_security_regression(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files
    baseline = fixture_doc()
    current = fixture_doc()
    current["fields"] = [item for item in current["fields"] if item["path"] != "/role"]
    current["observations"] = [item for item in current["observations"] if item["field"] != "/role"]
    base_path, current_path = tmp_path / "base.json", tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")
    result = compare_field_authorization_policy_files(str(current_path), str(base_path))
    assert any(item["change"] == "field-policy-entry-removed" and
               item["impact"] == "review" for item in result["changes"])


def test_cli_field_policy_baseline_fails_gate_for_expanded_sensitive_access(tmp_path):
    import subprocess
    import sys
    from pathlib import Path
    base = fixture_doc()
    current = fixture_doc()
    current_email = next(item for item in current["fields"] if item["path"] == "/email")
    current_email["read_roles"].append("member")
    base_path, current_path, output = tmp_path / "base.json", tmp_path / "current.json", tmp_path / "out.json"
    base_path.write_text(json.dumps(base), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(ROOT / "api_sentinel.py"), "--field-authz-audit", str(current_path),
                           "--field-authz-baseline", str(base_path), "--field-authz-output", str(output)],
                          capture_output=True, text=True)
    assert proc.returncode == 1
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["policy_drift"]["summary"]["security_regressions"] == 1


def test_tighter_field_sensitivity_and_permissions_are_review_not_regression(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files
    baseline = fixture_doc()
    current = fixture_doc()
    baseline_email = next(item for item in baseline["fields"] if item["path"] == "/email")
    current_email = next(item for item in current["fields"] if item["path"] == "/email")
    baseline_email["sensitivity"] = "personal"
    current_email["sensitivity"] = "sensitive"
    current_email["read_roles"] = ["owner"]
    base_path, current_path = tmp_path / "base.json", tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")
    result = compare_field_authorization_policy_files(str(current_path), str(base_path))
    assert result["summary"]["security_regressions"] == 0
    assert result["summary"]["review"] == 2


def test_principal_role_assignment_without_field_grants_is_review_not_regression(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files
    baseline = fixture_doc()
    current = fixture_doc()
    current["principals"][1]["roles"].append("auditor")
    base_path, current_path = tmp_path / "base.json", tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = compare_field_authorization_policy_files(str(current_path), str(base_path))
    change = next(item for item in result["changes"] if item["change"] == "principal-role-added")
    assert change["impact"] == "review"
    assert result["summary"]["security_regressions"] == 0
    assert result["summary"]["review"] == 1


def test_principal_role_assignment_with_field_grants_remains_security_regression(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files
    baseline = fixture_doc()
    current = fixture_doc()
    current["principals"][1]["roles"].append("auditor")
    current["fields"][0]["read_roles"].append("auditor")
    base_path, current_path = tmp_path / "base.json", tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = compare_field_authorization_policy_files(str(current_path), str(base_path))
    role_change = next(item for item in result["changes"]
                       if item["change"] == "principal-role-added")
    assert role_change["impact"] == "security-regression"
    assert result["summary"]["security_regressions"] == 2


def test_field_policy_drift_escapes_principal_names_as_json_pointer(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files

    baseline = fixture_doc()
    current = fixture_doc()
    baseline["principals"][1]["name"] = "team/alice~admin"
    current["principals"][1]["name"] = "team/alice~admin"
    for document in (baseline, current):
        for observation in document["observations"]:
            if observation["principal"] == "bob":
                observation["principal"] = "team/alice~admin"
    current["principals"][1]["roles"].append("auditor")
    current["fields"][1]["read_roles"].append("auditor")
    base_path = tmp_path / "baseline-pointer.json"
    current_path = tmp_path / "current-pointer.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = compare_field_authorization_policy_files(str(current_path), str(base_path))

    role_change = next(item for item in result["changes"]
                       if item["change"] == "principal-role-added")
    assert role_change["path"] == "/principals/team~1alice~0admin/roles"


def test_field_policy_drift_detects_new_principal_with_existing_field_grants(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files

    baseline = fixture_doc()
    current = fixture_doc()
    current["principals"].append({"name": "new-support", "roles": ["support"]})
    baseline["observations"] = []
    current["observations"] = []
    base_path, current_path = tmp_path / "base.json", tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = compare_field_authorization_policy_files(str(current_path), str(base_path))
    change = next(item for item in result["changes"] if item["change"] == "principal-added")
    assert change["impact"] == "security-regression"
    assert change["path"] == "/principals/new-support"
    assert result["summary"]["security_regressions"] == 1


def test_field_policy_drift_new_principal_without_granted_role_is_review(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files

    baseline = fixture_doc()
    current = fixture_doc()
    current["principals"].append({"name": "new-auditor", "roles": ["auditor"]})
    baseline["observations"] = []
    current["observations"] = []
    base_path, current_path = tmp_path / "base.json", tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = compare_field_authorization_policy_files(str(current_path), str(base_path))
    change = next(item for item in result["changes"] if item["change"] == "principal-added")
    assert change["impact"] == "review"
    assert result["summary"]["security_regressions"] == 0


def test_field_policy_drift_detects_removed_principal_as_review(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files

    baseline = fixture_doc()
    current = fixture_doc()
    current["principals"] = [item for item in current["principals"] if item["name"] != "bob"]
    # The format rejects policies that reference a role no principal holds.
    for field in current["fields"]:
        field["read_roles"] = [role for role in field.get("read_roles", []) if role != "member"]
        field["update_roles"] = [role for role in field.get("update_roles", []) if role != "member"]
    current["observations"] = []
    baseline["observations"] = []
    base_path, current_path = tmp_path / "base.json", tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = compare_field_authorization_policy_files(str(current_path), str(base_path))
    change = next(item for item in result["changes"] if item["change"] == "principal-removed")
    assert change["impact"] == "review"
    assert result["summary"]["security_regressions"] == 0


def test_field_policy_drift_detects_resource_inventory_changes_with_pointer_escaping(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files

    baseline = fixture_doc()
    current = fixture_doc()
    baseline["resources"] = [{"id": "old/resource~1"}]
    current["resources"] = [{"id": "new/resource~1"}]
    baseline["observations"] = []
    current["observations"] = []
    base_path, current_path = tmp_path / "base.json", tmp_path / "current.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = compare_field_authorization_policy_files(str(current_path), str(base_path))
    changes = {item["change"]: item for item in result["changes"]}
    assert changes["resource-added"]["path"] == "/resources/new~1resource~01"
    assert changes["resource-removed"]["path"] == "/resources/old~1resource~01"
    assert changes["resource-added"]["impact"] == "review"
    assert changes["resource-removed"]["impact"] == "review"
    assert result["summary"]["security_regressions"] == 0


def test_cli_field_policy_baseline_gates_new_principal_with_granted_role(tmp_path):
    import subprocess
    import sys

    baseline = fixture_doc()
    current = fixture_doc()
    current["principals"].append({"name": "new-support", "roles": ["support"]})
    baseline["observations"] = []
    current["observations"] = []
    base_path, current_path, output = tmp_path / "base.json", tmp_path / "current.json", tmp_path / "out.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(ROOT / "api_sentinel.py"), "--field-authz-audit", str(current_path),
         "--field-authz-baseline", str(base_path), "--field-authz-output", str(output)],
        capture_output=True, text=True,
    )
    assert proc.returncode == sentinel.EXIT_POLICY
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["policy_drift"]["summary"]["security_regressions"] == 1
    assert any(item["change"] == "principal-added" and item["impact"] == "security-regression"
               for item in report["policy_drift"]["changes"])


def test_explicit_redact_path_flag_is_optional_and_validated():
    from field_authorization_intelligence import analyze_field_authorization_document

    doc = fixture_doc()
    doc["fields"].append({
        "path": "/custom/private_marker", "sensitivity": "personal",
        "read_roles": ["owner"], "redact_path": True,
    })
    result = analyze_field_authorization_document(doc)
    custom = next(item for item in result["field_inventory"]
                  if item["path"] == "/custom/private_marker")
    assert custom["redact_path"] is True
    legacy = next(item for item in result["field_inventory"] if item["path"] == "/name")
    assert "redact_path" not in legacy

    doc["fields"][-1]["redact_path"] = "yes"
    with pytest.raises(ValueError, match="redact_path must be a boolean"):
        analyze_field_authorization_document(doc)


def test_field_policy_redaction_flag_changes_are_compared(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files

    baseline = fixture_doc()
    current = fixture_doc()
    baseline["fields"][0]["redact_path"] = True
    current["fields"][0]["redact_path"] = False
    base_path, current_path = tmp_path / "base-redaction.json", tmp_path / "current-redaction.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = compare_field_authorization_policy_files(str(current_path), str(base_path))
    change = next(item for item in result["changes"]
                  if item["change"] == "field-path-redaction-disabled")
    assert change["impact"] == "security-regression"
    assert result["summary"]["security_regressions"] == 1


def test_enabling_field_path_redaction_is_review_not_regression(tmp_path):
    from field_authorization_intelligence import compare_field_authorization_policy_files

    baseline = fixture_doc()
    current = fixture_doc()
    baseline["fields"][0]["redact_path"] = False
    current["fields"][0]["redact_path"] = True
    base_path, current_path = tmp_path / "base-redaction-on.json", tmp_path / "current-redaction-on.json"
    base_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    result = compare_field_authorization_policy_files(str(current_path), str(base_path))
    change = next(item for item in result["changes"]
                  if item["change"] == "field-path-redaction-enabled")
    assert change["impact"] == "review"
    assert result["summary"]["security_regressions"] == 0
