from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from central_intelligence import analyze_central_intelligence  # noqa: E402


def _write(path: Path, document: dict) -> None:
    path.write_text(json.dumps(document), encoding="utf-8")


def test_central_engine_runs_and_correlates_authorization_field_and_workflow(tmp_path):
    authz = {
        "version": 1,
        "principals": [{"name": "alice", "roles": ["owner"]}, {"name": "bob", "roles": ["member"]}],
        "resources": [{"id": "order-1", "owner": "alice", "visibility": "private"}],
        "actions": ["read", "approve"],
        "policy": {"owner_actions": ["read", "approve"]},
        "observations": [{"principal": "bob", "resource": "order-1", "action": "read", "outcome": "allow"}],
    }
    fields = {
        "version": 1,
        "principals": [{"name": "alice", "roles": ["owner"]}, {"name": "bob", "roles": ["member"]}],
        "resources": [{"id": "order-1"}],
        "fields": [{"path": "/classification", "sensitivity": "sensitive", "read_roles": ["owner"]}],
        "observations": [{"principal": "bob", "resource": "order-1", "action": "read",
                          "field": "/classification", "outcome": "allow"}],
    }
    workflow = {
        "version": 1,
        "states": ["draft", "approved"],
        "transitions": [{"operation": "approve", "from": "draft", "to": "approved", "roles": ["owner"]}],
        "observations": [{"resource_id": "order-1", "principal": "bob", "role": "member",
                          "operation": "approve", "from": "draft", "to": "approved", "outcome": "applied"}],
    }
    for name, doc in (("authz", authz), ("fields", fields), ("workflow", workflow)):
        _write(tmp_path / f"{name}.json", doc)
    config = {"version": 1, "inputs": {"authorization": "authz.json",
              "field_authorization": "fields.json", "workflow": "workflow.json"}}
    _write(tmp_path / "central.json", config)

    result = analyze_central_intelligence(str(tmp_path / "central.json"))

    assert result["summary"]["engine_count"] == 3
    assert result["summary"]["findings"] >= 3
    assert result["summary"]["cross_engine_correlations"] == 1
    correlation = result["correlations"][0]
    assert correlation["principal"] == "bob"
    assert correlation["resource"] == "order-1"
    assert set(correlation["engines"]) == {"authorization", "field_authorization", "workflow"}
    assert {item["engine"] for item in result["findings"]} == {
        "authorization", "field_authorization", "workflow"}
    workflow_finding = next(item for item in result["findings"] if item["engine"] == "workflow")
    assert workflow_finding["role"] == "member"
    assert workflow_finding["roles"] == ["member"]


def test_central_engine_rejects_unknown_engine_and_duplicate_config_keys(tmp_path):
    unknown = tmp_path / "unknown.json"
    _write(unknown, {"version": 1, "inputs": {"scanner": "input.json"}})
    try:
        analyze_central_intelligence(str(unknown))
    except ValueError as exc:
        assert "supported engine" in str(exc)
    else:
        raise AssertionError("unknown engines must be rejected")

    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"version":1,"inputs":{"workflow":"a","workflow":"b"}}', encoding="utf-8")
    try:
        analyze_central_intelligence(str(duplicate))
    except ValueError as exc:
        assert "duplicate JSON key" in str(exc)
    else:
        raise AssertionError("duplicate configuration keys must be rejected")


def test_central_engine_cli_writes_unified_report(tmp_path):
    import api_sentinel

    authz = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["owner"]}, {"name": "reader", "roles": ["reader"]}],
        "resources": [{"id": "doc-1", "owner": "owner", "visibility": "private"}],
        "actions": ["read"],
        "policy": {"owner_actions": ["read"]},
        "observations": [{"principal": "reader", "resource": "doc-1", "action": "read", "outcome": "allow"}],
    }
    _write(tmp_path / "authz.json", authz)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {"authorization": "authz.json"}})
    output = tmp_path / "central-report.json"

    code = api_sentinel.cli(["--central-audit", str(tmp_path / "central.json"),
                             "--central-output", str(output)])

    assert code == api_sentinel.EXIT_UNDETERMINED
    def reject_nonstandard_constant(value):
        raise ValueError(f"non-standard JSON constant: {value}")

    report = json.loads(output.read_text(encoding="utf-8"),
                        parse_constant=reject_nonstandard_constant)
    assert report["tool"] == "api-sentinel-central-intelligence"
    assert report["summary"]["engines_run"] == ["authorization"]


def test_central_authorization_baseline_normalizes_resource_policy_drift(tmp_path):
    baseline = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["user"]},
                       {"name": "collaborator", "roles": ["user"]}],
        "resources": [{"id": "doc-1", "owner": "owner", "visibility": "private",
                       "shared_with": []}],
        "actions": ["read"],
        "policy": {"shared_actions": ["read"]},
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["resources"][0]["shared_with"] = ["collaborator"]
    _write(tmp_path / "authz-current.json", current)
    _write(tmp_path / "authz-baseline.json", baseline)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "authorization": "authz-current.json",
        "authorization_baseline": "authz-baseline.json",
    }})

    result = analyze_central_intelligence(str(tmp_path / "central.json"))

    drift = next(item for item in result["findings"]
                 if item["code"] == "authorization-policy-resource-shared-principal-added")
    assert drift["engine"] == "authorization"
    assert drift["severity"] == "error"
    assert drift["impact"] == "security-regression"
    assert drift["location"] == "/resources/doc-1/shared_with"
    assert result["summary"]["by_severity"]["error"] == 1
    assert result["engine_summaries"]["authorization"]["findings"] == 1


def test_central_rejects_orphaned_authorization_baseline(tmp_path):
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "authorization_baseline": "baseline.json",
    }})
    try:
        analyze_central_intelligence(str(tmp_path / "central.json"))
    except ValueError as exc:
        assert "authorization_baseline requires authorization" in str(exc)
    else:
        raise AssertionError("authorization baseline must require its current authorization input")



def test_central_links_roles_from_real_authorization_and_field_engines(tmp_path):
    """Real analyzers must preserve principal-role context for central correlation."""
    from central_intelligence import analyze_central_intelligence

    authz_doc = {
        "version": 1,
        "principals": [
            {"name": "owner", "roles": ["owner"]},
            {"name": "alice", "roles": ["reader"]},
        ],
        "resources": [{"id": "doc-1", "owner": "owner", "visibility": "private"}],
        "actions": ["read"],
        "policy": {"owner_actions": ["read"]},
        "observations": [{"principal": "alice", "resource": "doc-1",
                          "action": "read", "outcome": "allow"}],
    }
    field_doc = {
        "version": 1,
        "principals": [
            {"name": "owner", "roles": ["owner"]},
            {"name": "alice", "roles": ["reader"]},
        ],
        "resources": [{"id": "doc-1"}],
        "fields": [{"path": "/email", "sensitivity": "personal",
                    "read_roles": ["owner"]}],
        "observations": [{"principal": "alice", "resource": "doc-1",
                          "action": "read", "field": "/email", "outcome": "allow"}],
    }
    _write(tmp_path / "authz.json", authz_doc)
    _write(tmp_path / "fields.json", field_doc)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json"}})

    result = analyze_central_intelligence(str(tmp_path / "central.json"))

    assert result["summary"]["cross_engine_correlations"] == 1
    correlation = result["correlations"][0]
    assert correlation["principal"] == "alice"
    assert correlation["resource"] == "doc-1"
    assert correlation["engines"] == ["authorization", "field_authorization"]
    assert correlation["engine_context"] == {
        "authorization": {"operations": ["read"], "roles": ["reader"]},
        "field_authorization": {"operations": ["read"], "fields": ["/email"],
                                "roles": ["reader"]},
    }


def test_central_keeps_real_engine_findings_separate_across_test_runs(tmp_path):
    """Authorization, field and workflow findings retain the same run boundary."""
    authz = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["owner"]},
                       {"name": "bob", "roles": ["member"]}],
        "resources": [{"id": "doc-1", "owner": "owner", "visibility": "private"}],
        "actions": ["read"],
        "policy": {"owner_actions": ["read"]},
        "observations": [
            {"principal": "bob", "resource": "doc-1", "action": "read",
             "outcome": "allow", "test_run_id": "run-one"},
            {"principal": "bob", "resource": "doc-1", "action": "read",
             "outcome": "unknown", "test_run_id": "run-two"},
        ],
    }
    fields = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["owner"]},
                       {"name": "bob", "roles": ["member"]}],
        "resources": [{"id": "doc-1"}],
        "fields": [{"path": "/email", "sensitivity": "personal", "read_roles": ["owner"]}],
        "observations": [
            {"principal": "bob", "resource": "doc-1", "action": "read", "field": "/email",
             "outcome": "allow", "test_run_id": "run-one"},
            {"principal": "bob", "resource": "doc-1", "action": "read", "field": "/email",
             "outcome": "unknown", "test_run_id": "run-two"},
        ],
    }
    workflow = {
        "version": 1,
        "states": ["draft", "approved"],
        "transitions": [{"operation": "approve", "from": "draft", "to": "approved",
                          "roles": ["owner"]}],
        "observations": [
            {"resource_id": "doc-1", "principal": "bob", "role": "member",
             "operation": "approve", "from": "draft", "to": "approved", "outcome": "applied",
             "test_run_id": "run-one"},
            {"resource_id": "doc-1", "principal": "bob", "role": "member",
             "operation": "approve", "from": "draft", "to": "approved", "outcome": "applied",
             "test_run_id": "run-two"},
        ],
    }
    for name, document in (("authz", authz), ("fields", fields), ("workflow", workflow)):
        _write(tmp_path / f"{name}.json", document)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json",
        "workflow": "workflow.json"}})

    result = analyze_central_intelligence(str(tmp_path / "central.json"))

    assert result["summary"]["cross_engine_correlations"] == 2
    by_run = {item["test_run_id"]: item for item in result["correlations"]}
    assert set(by_run) == {"run-one", "run-two"}
    assert set(by_run["run-one"]["engines"]) == {"authorization", "field_authorization", "workflow"}
    assert set(by_run["run-two"]["engines"]) == {"authorization", "field_authorization", "workflow"}
    assert all(item.get("test_run_id") in by_run for item in result["findings"])


def test_central_correlations_do_not_mix_distinct_test_runs(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [
            {"code": "AUTHZ", "severity": "warning", "principal": "alice",
             "resource": "doc-1", "test_run_id": "run-a"},
            {"code": "AUTHZ", "severity": "warning", "principal": "alice",
             "resource": "doc-1", "test_run_id": "run-b"},
        ]},
        "field_authorization": {"findings": [
            {"code": "FIELD", "severity": "warning", "principal": "alice",
             "resource": "doc-1", "test_run_id": "run-a"},
        ]},
        "workflow": {"findings": [
            {"code": "FLOW", "severity": "warning", "principal": "alice",
             "resource": "doc-1", "test_run_id": "run-b"},
        ]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json",
        "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    assert result["summary"]["cross_engine_correlations"] == 2
    by_run = {item["test_run_id"]: item for item in result["correlations"]}
    assert set(by_run) == {"run-a", "run-b"}
    assert by_run["run-a"]["engines"] == ["authorization", "field_authorization"]
    assert by_run["run-b"]["engines"] == ["authorization", "workflow"]
    assert all(item["test_run_id"] in {"run-a", "run-b"} for item in result["findings"])


def test_central_report_preserves_bounded_state_evidence_and_recheck_summary(tmp_path, monkeypatch):
    import central_intelligence

    state_diff = {
        "complete": False,
        "summary": {"changed_paths": 2, "added": 0, "removed": 0,
                     "modified": 1, "type_changed": 0, "truncated": True},
        "changes": [
            {"path": "/status", "change": "modified",
             "before_type": "string", "after_type": "string"},
            {"path": "/", "change": "truncated",
             "before_type": "object", "after_type": "object"},
        ],
    }
    report = {"findings": [
        {"code": "FLOW", "severity": "warning", "status": "confirmed",
         "principal": "alice", "resource_id": "doc-1", "test_run_id": "run-1",
         "state_diff": state_diff, "recheck": "reproduced"},
        {"code": "BAD-EVIDENCE", "severity": "info", "status": "review",
         "principal": "alice", "resource_id": "doc-1", "state_diff": {
             "complete": True, "summary": {"changed_paths": 1},
             "changes": [{"path": "/password", "raw_value": "must-not-leak"}] }},
    ]}
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "workflow", lambda _path: report)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    first, second = result["findings"]
    assert first["state_diff"] == state_diff
    assert first["recheck"] == "reproduced"
    assert second.get("state_diff") is None
    assert result["evidence_summary"] == {
        "state_diffs": 1, "complete_state_diffs": 0,
        "incomplete_state_diffs": 1, "invalid_state_diffs": 1,
        "policy_sensitive_state_diffs_omitted": 0,
        "invalid_recheck_outcomes": 0, "recheck_outcomes": {"reproduced": 1},
    }
    assert "must-not-leak" not in json.dumps(result)


def test_central_state_diff_rejects_oversized_or_inconsistent_evidence():
    from central_intelligence import _safe_state_diff

    invalid = {
        "complete": True,
        "summary": {"changed_paths": 0, "added": 0, "removed": 0,
                    "modified": 0, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/x", "change": "modified",
                     "before_type": "string", "after_type": "string"}],
    }
    assert _safe_state_diff(invalid) is None
    oversized = {"complete": True, "summary": {"changed_paths": 129, "added": 0,
                 "removed": 0, "modified": 129, "type_changed": 0, "truncated": False},
                 "changes": [{"path": "/x", "change": "modified",
                              "before_type": "string", "after_type": "string"}] * 129}
    assert _safe_state_diff(oversized) is None


def test_central_correlation_preserves_engine_specific_operation_field_and_evidence_context(tmp_path, monkeypatch):
    import central_intelligence

    state_diff = {
        "complete": True,
        "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                     "modified": 1, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/status", "change": "modified",
                     "before_type": "string", "after_type": "string"}],
    }
    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ-READ", "severity": "warning", "principal": "alice",
            "resource": "doc-1", "action": "read", "role": "reader",
        }]},
        "field_authorization": {"findings": [{
            "code": "FIELD-READ", "severity": "warning", "principal": "alice",
            "resource": "doc-1", "action": "read", "field": "/private_note",
            "roles": ["reader"],
        }]},
        "workflow": {"findings": [{
            "code": "FLOW-UPDATE", "severity": "warning", "principal": "alice",
            "resource": "doc-1", "operation": "update", "role": "reader",
            "state_diff": state_diff, "recheck": "reproduced",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json",
        "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    assert result["summary"]["cross_engine_correlations"] == 1
    correlation = result["correlations"][0]
    assert correlation["engine_context"] == {
        "authorization": {"operations": ["read"], "roles": ["reader"]},
        "field_authorization": {"operations": ["read"],
                                "fields": ["/private_note"], "roles": ["reader"]},
        "workflow": {"operations": ["update"], "roles": ["reader"]},
    }
    assert correlation["evidence"] == {
        "state_diffs": 1, "complete_state_diffs": 1,
        "incomplete_state_diffs": 0, "recheck_outcomes": ["reproduced"],
    }


def test_central_context_labels_are_bounded_and_untrusted_objects_are_omitted(tmp_path, monkeypatch):
    import central_intelligence

    report = {"findings": [{
        "code": "AUTHZ", "principal": "alice", "resource": "doc-1",
        "action": "read\nforged-context", "field": {"raw": "secret"},
        "role": "r" * 257,
    }]}
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization",
                        lambda _path: report)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    finding = result["findings"][0]
    assert "operation" not in finding
    assert "field" not in finding
    assert "role" not in finding
    assert "secret" not in json.dumps(result)


def test_central_report_bounds_untrusted_finding_labels_and_messages(tmp_path, monkeypatch):
    import central_intelligence

    report = {"findings": [
        {"code": "C" * 129, "severity": "urgent-secret", "status": "S" * 65,
         "principal": "alice\nforged", "resource": "doc-1", "message": "M" * 1025,
         "confidence": float("nan"), "test_run_id": "run-1"},
        {"code": "AUTHZ", "severity": "warning", "status": "confirmed",
         "principal": "alice", "resource": "doc-1", "message": "safe\tmessage",
         "confidence": 0.75, "test_run_id": "run-1"},
    ]}
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization",
                        lambda _path: report)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    invalid, valid = result["findings"]
    assert invalid["code"] == "unspecified"
    assert invalid["severity"] == "info"
    assert invalid["status"] == "review"
    assert invalid["principal"] is None
    assert invalid["message"] == ""
    assert "confidence" not in invalid
    assert valid["message"] == "safe message"
    assert valid["confidence"] == 0.75
    assert result["summary"]["cross_engine_correlations"] == 0


def test_central_correlation_omits_invalid_and_oversized_run_identifiers(tmp_path, monkeypatch):
    import central_intelligence

    report = {"findings": [
        {"code": "A", "principal": "alice", "resource": "doc-1",
         "test_run_id": "run-1"},
        {"code": "B", "principal": "alice", "resource": "doc-1",
         "test_run_id": "x" * 257},
    ]}
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization",
                        lambda _path: report)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    assert result["findings"][0]["test_run_id"] == "run-1"
    assert "test_run_id" not in result["findings"][1]
    assert result["correlations"] == []


def test_central_state_diff_rejects_sensitive_paths_even_with_valid_shape():
    from central_intelligence import _safe_state_diff

    for path in ("/password", "/profile/email", "/nested/api_key", "/a~1secret"):
        evidence = {
            "complete": True,
            "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                        "modified": 1, "type_changed": 0, "truncated": False},
            "changes": [{"path": path, "change": "modified",
                         "before_type": "string", "after_type": "string"}],
        }
        assert _safe_state_diff(evidence) is None


def test_central_state_diff_rejects_semantically_inconsistent_change_types():
    from central_intelligence import _safe_state_diff

    cases = [
        ("added", "string", "string", {"added": 1}),
        ("removed", "missing", "missing", {"removed": 1}),
        ("modified", "string", "integer", {"modified": 1}),
        ("type_changed", "string", "string", {"type_changed": 1}),
        ("resource_added", "object", "object", {}),
        ("resource_removed", "object", "array", {}),
    ]
    for kind, before_type, after_type, count in cases:
        summary = {"changed_paths": 1, "added": 0, "removed": 0,
                   "modified": 0, "type_changed": 0, "truncated": False}
        summary.update(count)
        path = "/" if kind.startswith("resource_") else "/status"
        evidence = {"complete": True, "summary": summary,
                    "changes": [{"path": path, "change": kind,
                                 "before_type": before_type, "after_type": after_type}]}
        assert _safe_state_diff(evidence) is None


def test_central_state_diff_rejects_forged_summary_counts_and_completion_flag():
    from central_intelligence import _safe_state_diff

    evidence = {
        "complete": True,
        "summary": {"changed_paths": 1, "added": 1, "removed": 0,
                    "modified": 1, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/status", "change": "modified",
                     "before_type": "string", "after_type": "string"}],
    }
    assert _safe_state_diff(evidence) is None
    evidence["summary"]["added"] = 0
    evidence["summary"]["truncated"] = True
    assert _safe_state_diff(evidence) is None


def test_central_reports_conflicting_observations_only_for_exact_matching_context(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ", "principal": "alice", "resource": "doc-1",
            "action": "read", "field": "/private_note", "role": "reader",
            "observed": "allow",
        }]},
        "field_authorization": {"findings": [{
            "code": "FIELD", "principal": "alice", "resource": "doc-1",
            "action": "read", "field": "/private_note", "role": "reader",
            "observed": "deny",
        }]},
        "workflow": {"findings": [{
            "code": "FLOW", "principal": "alice", "resource": "doc-1",
            "operation": "update", "field": "/private_note", "role": "reader",
            "observed": "allow",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json",
        "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    consistency = result["correlations"][0]["observation_consistency"]
    assert consistency == {
        "status": "conflicting_observations",
        "comparable_contexts": 1,
        "explicit_observations": 3,
        "compared_observations": 2,
        "insufficient_context_observations": 1,
        "insufficient_observation_ids": ["F000003"],
        "coverage_status": "partial",
        "conflict_count": 1,
        "conflicts": [{
            "operation": "read", "field": "/private_note", "role": "reader",
            "engines": ["authorization", "field_authorization"],
            "engine_outcomes": {"authorization": ["allow"], "field_authorization": ["deny"]},
            "finding_ids": ["F000001", "F000002"],
            "observed_outcomes": ["allow", "deny"],
            "status": "conflicting_observations",
        }],
    }


def test_central_does_not_compare_observations_when_context_dimensions_are_missing(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ", "principal": "alice", "resource": "doc-1",
            "action": "read", "observed": "allow",
        }]},
        "field_authorization": {"findings": [{
            "code": "FIELD", "principal": "alice", "resource": "doc-1",
            "action": "read", "observed": "deny",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    consistency = result["correlations"][0]["observation_consistency"]
    assert consistency == {
        "status": "insufficient_comparable_evidence", "comparable_contexts": 0,
        "explicit_observations": 2, "compared_observations": 0,
        "insufficient_context_observations": 2,
        "insufficient_observation_ids": ["F000001", "F000002"],
        "coverage_status": "none", "conflict_count": 0, "conflicts": [],
    }


def test_central_finding_ids_trace_correlations_back_to_unified_findings(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{"code": "AUTHZ", "principal": "alice",
            "resource": "doc-1", "action": "read", "field": "/note", "role": "reader",
            "observed": "allow"}]},
        "field_authorization": {"findings": [{"code": "FIELD", "principal": "alice",
            "resource": "doc-1", "action": "read", "field": "/note", "role": "reader",
            "observed": "allow"}]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    assert [item["finding_id"] for item in result["findings"]] == ["F000001", "F000002"]
    correlation = result["correlations"][0]
    assert correlation["finding_ids"] == ["F000001", "F000002"]
    consistency = correlation["observation_consistency"]
    assert consistency["status"] == "consistent_observations"
    assert consistency["comparable_contexts"] == 1
    assert consistency["compared_observations"] == 2
    assert consistency["insufficient_context_observations"] == 0
    assert consistency["coverage_status"] == "complete"


def test_central_uses_single_role_list_for_exact_context_comparison(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{"code": "AUTHZ", "principal": "alice",
            "resource": "doc-1", "action": "read", "field": "/note",
            "role": "reader", "observed": "allow"}]},
        "field_authorization": {"findings": [{"code": "FIELD", "principal": "alice",
            "resource": "doc-1", "action": "read", "field": "/note",
            "roles": ["reader"], "observed": "deny"}]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    consistency = result["correlations"][0]["observation_consistency"]
    assert consistency["status"] == "conflicting_observations"
    assert consistency["coverage_status"] == "complete"
    assert consistency["conflicts"][0]["engine_outcomes"] == {
        "authorization": ["allow"], "field_authorization": ["deny"]}


def test_central_does_not_expand_ambiguous_multiple_roles(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{"code": "AUTHZ", "principal": "alice",
            "resource": "doc-1", "action": "read", "field": "/note",
            "role": "reader", "observed": "allow"}]},
        "field_authorization": {"findings": [{"code": "FIELD", "principal": "alice",
            "resource": "doc-1", "action": "read", "field": "/note",
            "roles": ["reader", "editor"], "observed": "deny"}]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    consistency = result["correlations"][0]["observation_consistency"]
    assert consistency["status"] == "insufficient_comparable_evidence"
    assert consistency["coverage_status"] == "none"
    assert consistency["insufficient_context_observations"] == 2


def test_central_engine_summaries_are_bounded_and_redacted(tmp_path, monkeypatch):
    import central_intelligence

    report = {
        "summary": {
            "findings": 3,
            "by_severity": {"error": 1, "warning": 2, "token_value": "must-not-leak"},
            "email_count": 99,
            "description": "safe summary label",
            "oversized": "x" * 129,
            "non_finite": float("nan"),
            "raw_object": {"nested": {"deeper": "must-not-leak"}},
            "raw_list": ["must-not-leak"],
        },
        "findings": [],
    }
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS,
                        "authorization", lambda _path: report)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    assert result["engine_summaries"] == {
        "authorization": {
            "by_severity": {"error": 1, "warning": 2},
            "description": "safe summary label",
            "findings": 3,
        }
    }
    serialized = json.dumps(result, allow_nan=False)
    assert "must-not-leak" not in serialized
    assert "email_count" not in serialized


def test_central_engine_summaries_ignore_non_dictionary_values(tmp_path, monkeypatch):
    import central_intelligence

    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "workflow",
                        lambda _path: {"summary": ["untrusted"], "findings": []})
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    assert result["engine_summaries"] == {"workflow": {}}


def test_central_ignores_malformed_observation_types_without_crashing(tmp_path, monkeypatch):
    import central_intelligence

    malformed = [[], {}, None, 7, True]
    reports = {
        "authorization": {"findings": [
            {"code": f"BAD-{index}", "principal": "alice", "resource": "doc-1",
             "operation": "read", "field": "title", "role": "reader",
             "observed": value}
            for index, value in enumerate(malformed)
        ]},
        "field_authorization": {"findings": [{
            "code": "GOOD", "principal": "alice", "resource": "doc-1",
            "operation": "read", "field": "title", "role": "reader",
            "observed": "allow",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    correlation = result["correlations"][0]
    consistency = correlation["observation_consistency"]
    assert consistency["explicit_observations"] == 1
    assert consistency["compared_observations"] == 0
    assert consistency["coverage_status"] == "none"
    assert consistency["status"] == "insufficient_comparable_evidence"
    assert consistency["conflict_count"] == 0


def test_central_state_diff_rejects_unhashable_enum_values():
    from central_intelligence import _safe_state_diff

    for invalid_value in ([], {}, ["modified"]):
        candidate = {
            "complete": True,
            "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                        "modified": 1, "type_changed": 0, "truncated": False},
            "changes": [{"path": "/status", "change": invalid_value,
                         "before_type": "string", "after_type": "string"}],
        }
        assert _safe_state_diff(candidate) is None


def test_central_evidence_is_not_attributed_across_different_operations(tmp_path, monkeypatch):
    import central_intelligence

    state_diff = {
        "complete": True,
        "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                    "modified": 1, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/status", "change": "modified",
                     "before_type": "string", "after_type": "string"}],
    }
    report = {"findings": [
        {"code": "FLOW-UPDATE", "principal": "alice", "resource": "doc-1",
         "operation": "update", "role": "editor", "state_diff": state_diff,
         "recheck": "reproduced"},
        {"code": "AUTHZ-READ", "principal": "alice", "resource": "doc-1",
         "operation": "read", "role": "reader"},
    ]}
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "workflow", lambda _path: report)
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization", lambda _path: {
        "findings": [{"code": "AUTHZ-READ", "principal": "alice", "resource": "doc-1"}]})
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "workflow": "workflow.json", "authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    correlation = result["correlations"][0]
    assert correlation["evidence"]["state_diffs"] == 1  # legacy group total remains stable
    assert correlation["evidence_contexts"] == [{
        "operation": "update", "role": "editor", "source_engines": ["workflow"],
        "finding_ids": ["F000001"], "state_diffs": 1, "complete_state_diffs": 1,
        "incomplete_state_diffs": 0, "recheck_outcomes": ["reproduced"],
    }]
    assert "F000002" not in correlation["evidence_contexts"][0]["finding_ids"]


def test_central_evidence_context_keeps_missing_dimensions_explicitly_unset(tmp_path, monkeypatch):
    import central_intelligence

    report = {"findings": [{
        "code": "FLOW", "principal": "alice", "resource": "doc-1",
        "recheck": "not_reproduced",
    }]}
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "workflow", lambda _path: report)
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization", lambda _path: {
        "findings": [{"code": "AUTHZ", "principal": "alice", "resource": "doc-1"}]})
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "workflow": "workflow.json", "authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    assert result["correlations"][0]["evidence_contexts"] == [{
        "source_engines": ["workflow"], "finding_ids": ["F000001"], "state_diffs": 0,
        "complete_state_diffs": 0, "incomplete_state_diffs": 0,
        "recheck_outcomes": ["not_reproduced"],
    }]


def test_central_recheck_outcome_rejects_unrecognized_labels(tmp_path, monkeypatch):
    import central_intelligence

    report = {"findings": [{
        "code": "FLOW", "principal": "alice", "resource": "doc-1",
        "operation": "update", "recheck": "verified-by-untrusted-input",
    }]}
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "workflow", lambda _path: report)
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization", lambda _path: {
        "findings": [{"code": "AUTHZ", "principal": "alice", "resource": "doc-1"}]})
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "workflow": "workflow.json", "authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    finding = result["findings"][0]
    assert "recheck" not in finding
    assert result["evidence_summary"]["invalid_recheck_outcomes"] == 1
    assert result["evidence_summary"]["recheck_outcomes"] == {}
    assert result["correlations"][0]["evidence_contexts"] == []


def test_central_evidence_context_exposes_source_engine_provenance(tmp_path, monkeypatch):
    import central_intelligence

    state_diff = {
        "complete": True,
        "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                    "modified": 1, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/status", "change": "modified",
                     "before_type": "string", "after_type": "string"}],
    }
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "workflow", lambda _path: {
        "findings": [{"code": "FLOW", "principal": "alice", "resource": "doc-1",
                      "operation": "update", "field": "status", "role": "editor",
                      "state_diff": state_diff}]})
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization", lambda _path: {
        "findings": [{"code": "AUTHZ", "principal": "alice", "resource": "doc-1",
                      "operation": "update", "field": "status", "role": "editor",
                      "recheck": "reproduced"}]})
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "workflow": "workflow.json", "authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    evidence_context = result["correlations"][0]["evidence_contexts"][0]
    assert evidence_context["source_engines"] == ["authorization", "workflow"]
    assert evidence_context["finding_ids"] == ["F000001", "F000002"]
    assert evidence_context["state_diffs"] == 1
    assert evidence_context["recheck_outcomes"] == ["reproduced"]


def test_central_evidence_context_normalizes_a_single_role_list(tmp_path, monkeypatch):
    import central_intelligence

    state_diff = {
        "complete": True,
        "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                    "modified": 1, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/status", "change": "modified",
                     "before_type": "string", "after_type": "string"}],
    }
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "workflow", lambda _path: {
        "findings": [{"code": "FLOW", "principal": "alice", "resource": "doc-1",
                      "operation": "update", "roles": ["editor"],
                      "state_diff": state_diff}]})
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization", lambda _path: {
        "findings": [{"code": "AUTHZ", "principal": "alice", "resource": "doc-1"}]})
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "workflow": "workflow.json", "authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    evidence_context = result["correlations"][0]["evidence_contexts"][0]
    assert evidence_context["role"] == "editor"
    assert evidence_context["finding_ids"] == ["F000001"]


def test_central_evidence_context_does_not_infer_from_multiple_roles(tmp_path, monkeypatch):
    import central_intelligence

    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "workflow", lambda _path: {
        "findings": [{"code": "FLOW", "principal": "alice", "resource": "doc-1",
                      "operation": "update", "roles": ["editor", "reader"],
                      "recheck": "reproduced"}]})
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization", lambda _path: {
        "findings": [{"code": "AUTHZ", "principal": "alice", "resource": "doc-1"}]})
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "workflow": "workflow.json", "authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    evidence_context = result["correlations"][0]["evidence_contexts"][0]
    assert "role" not in evidence_context


def test_central_does_not_label_partial_observation_coverage_as_fully_consistent(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ", "principal": "alice", "resource": "doc-1",
            "action": "read", "field": "/note", "role": "reader",
            "observed": "allow",
        }]},
        "field_authorization": {"findings": [{
            "code": "FIELD", "principal": "alice", "resource": "doc-1",
            "action": "read", "field": "/note", "role": "reader",
            "observed": "allow",
        }]},
        "workflow": {"findings": [{
            "code": "FLOW", "principal": "alice", "resource": "doc-1",
            "action": "read", "observed": "allow",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json",
        "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    consistency = result["correlations"][0]["observation_consistency"]
    assert consistency["status"] == "insufficient_comparable_evidence"
    assert consistency["comparable_contexts"] == 1
    assert consistency["explicit_observations"] == 3
    assert consistency["compared_observations"] == 2
    assert consistency["insufficient_context_observations"] == 1
    assert consistency["coverage_status"] == "partial"
    assert consistency["insufficient_observation_ids"] == ["F000003"]


def test_central_rejects_non_integer_config_versions(tmp_path):
    import central_intelligence

    for version in (1.0, True, "1"):
        config = tmp_path / f"config-{type(version).__name__}.json"
        _write(config, {"version": version, "inputs": {"authorization": "authz.json"}})
        try:
            central_intelligence._load_config(str(config))
        except ValueError as exc:
            assert "integer version: 1" in str(exc)
        else:
            raise AssertionError(f"non-integer config version was accepted: {version!r}")


def test_central_does_not_correlate_conflicting_resource_aliases(tmp_path, monkeypatch):
    import central_intelligence

    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization", lambda _path: {
        "findings": [{"code": "AUTHZ", "principal": "alice", "resource": "doc-1",
                      "resource_id": "doc-2", "action": "read"}]})
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "workflow", lambda _path: {
        "findings": [{"code": "FLOW", "principal": "alice", "resource_id": "doc-1",
                      "operation": "read"}]})
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    assert result["correlations"] == []
    assert result["findings"][0]["context_warnings"] == ["resource_alias_mismatch"]


def test_central_does_not_compare_conflicting_operation_aliases(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ", "principal": "alice", "resource": "doc-1",
            "operation": "read", "action": "update", "field": "/note",
            "role": "reader", "observed": "allow",
        }]},
        "field_authorization": {"findings": [{
            "code": "FIELD", "principal": "alice", "resource": "doc-1",
            "action": "read", "field": "/note", "role": "reader", "observed": "deny",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    consistency = result["correlations"][0]["observation_consistency"]
    assert consistency["status"] == "insufficient_comparable_evidence"
    assert consistency["conflict_count"] == 0
    assert result["findings"][0]["context_warnings"] == ["operation_alias_mismatch"]
    assert "operation" not in result["findings"][0]


def test_central_does_not_compare_conflicting_role_aliases(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ", "principal": "alice", "resource": "doc-1",
            "action": "read", "field": "/note", "role": "reader",
            "roles": ["editor"], "observed": "allow",
        }]},
        "field_authorization": {"findings": [{
            "code": "FIELD", "principal": "alice", "resource": "doc-1",
            "action": "read", "field": "/note", "role": "reader", "observed": "deny",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    consistency = result["correlations"][0]["observation_consistency"]
    assert consistency["status"] == "insufficient_comparable_evidence"
    assert consistency["conflict_count"] == 0
    assert result["findings"][0]["context_warnings"] == ["role_roles_mismatch"]
    assert "role" not in result["findings"][0]
    assert "roles" not in result["findings"][0]


def test_central_config_rejects_files_over_size_limit(tmp_path):
    import central_intelligence

    config = tmp_path / "oversized.json"
    config.write_bytes(b" " * (central_intelligence._MAX_CONFIG_BYTES + 1))
    try:
        central_intelligence._load_config(str(config))
    except ValueError as exc:
        assert "exceeds 64 KiB" in str(exc)
    else:
        raise AssertionError("oversized central config must be rejected")


def test_central_does_not_merge_invalid_run_id_with_unscoped_findings(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ", "principal": "alice", "resource": "doc-1",
            "test_run_id": 7,
        }]},
        "field_authorization": {"findings": [{
            "code": "FIELD", "principal": "alice", "resource": "doc-1",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    assert result["correlations"] == []
    assert "test_run_id" not in result["findings"][0]
    assert result["findings"][0]["context_warnings"] == ["test_run_id_invalid"]


def test_central_api_redacts_credentials_from_untrusted_finding_text(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ",
            "principal": "alice",
            "resource": "doc-1",
            "message": (
                "Authorization: Bearer DIRECTTOKEN at "
                "https://tester:URLPASS@example.test/v1?api_key=URLTOKEN "
                "and refresh_token=REFRESHTOKEN"
            ),
            "expected": 'api_key="EXPECTEDTOKEN"',
            "observed": "Bearer OBSERVEDTOKEN",
        }]},
        "workflow": {"findings": [{
            "code": "FLOW", "principal": "alice", "resource": "doc-1",
            "message": "safe workflow summary",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))
    serialized = json.dumps(result, ensure_ascii=False)

    for secret in ("DIRECTTOKEN", "URLPASS", "URLTOKEN", "REFRESHTOKEN",
                   "EXPECTEDTOKEN", "OBSERVEDTOKEN"):
        assert secret not in serialized
    assert "[REDACTED]" in result["findings"][0]["message"]
    assert "observed" not in result["findings"][0]
    assert result["summary"]["cross_engine_correlations"] == 1


def test_central_omits_credential_bearing_context_labels_instead_of_linking_them(
    tmp_path, monkeypatch
):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ", "principal": "alice",
            "resource": "doc-1?access_token=CONTEXTSECRET",
            "resource_id": "doc-1",
        }]},
        "workflow": {"findings": [{
            "code": "FLOW", "principal": "alice", "resource": "doc-1",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))
    serialized = json.dumps(result, ensure_ascii=False)

    assert "CONTEXTSECRET" not in serialized
    assert result["findings"][0]["resource"] is None
    assert result["findings"][0]["context_warnings"] == ["resource_alias_mismatch"]
    assert result["summary"]["cross_engine_correlations"] == 0


def test_central_does_not_fall_back_to_valid_role_when_roles_list_is_credential_bearing(
    tmp_path, monkeypatch
):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ", "principal": "alice", "resource": "doc-1",
            "role": "reader", "roles": ["access_token=ROLESECRET"],
            "operation": "read", "field": "/note", "observed": "allow",
        }]},
        "field_authorization": {"findings": [{
            "code": "FIELD", "principal": "alice", "resource": "doc-1",
            "role": "reader", "operation": "read", "field": "/note",
            "observed": "deny",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))
    serialized = json.dumps(result, ensure_ascii=False)

    assert "ROLESECRET" not in serialized
    assert "role" not in result["findings"][0]
    assert "roles" not in result["findings"][0]
    assert result["findings"][0]["context_warnings"] == ["roles_invalid"]
    consistency = result["correlations"][0]["observation_consistency"]
    assert consistency["conflict_count"] == 0
    assert consistency["status"] == "insufficient_comparable_evidence"


def test_central_does_not_fall_back_to_valid_roles_list_when_role_is_credential_bearing(
    tmp_path, monkeypatch
):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ", "principal": "alice", "resource": "doc-1",
            "role": "Bearer ROLESECRET", "roles": ["reader"],
            "operation": "read", "field": "/note", "observed": "allow",
        }]},
        "field_authorization": {"findings": [{
            "code": "FIELD", "principal": "alice", "resource": "doc-1",
            "role": "reader", "operation": "read", "field": "/note",
            "observed": "deny",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "field_authorization": "fields.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))
    serialized = json.dumps(result, ensure_ascii=False)

    assert "ROLESECRET" not in serialized
    assert "role" not in result["findings"][0]
    assert "roles" not in result["findings"][0]
    assert result["findings"][0]["context_warnings"] == ["role_invalid"]
    consistency = result["correlations"][0]["observation_consistency"]
    assert consistency["conflict_count"] == 0
    assert consistency["status"] == "insufficient_comparable_evidence"


def test_central_api_redacts_unlabelled_common_token_formats(tmp_path, monkeypatch):
    import central_intelligence

    report = {"findings": [{
        "code": "AUTHN", "principal": "alice", "resource": "doc-1",
        "message": (
            "opaque credentials "
            "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 "
            "ghp_123456789012345678901234567890AB "
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signedpayload12345678"
        ),
    }]}
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authentication",
                        lambda _path: report)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"authentication": "http.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))
    serialized = json.dumps(result, ensure_ascii=False)

    for credential in (
        "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
        "ghp_123456789012345678901234567890AB",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "signedpayload12345678",
    ):
        assert credential not in serialized
    assert result["findings"][0]["message"].count("[REDACTED]") == 3


def test_central_preserves_workflow_high_severity_instead_of_downgrading_to_info(tmp_path):
    """Confirmed high-severity workflow findings remain blocking-level in central output."""
    workflow = {
        "version": 1,
        "states": ["draft", "approved"],
        "transitions": [{
            "operation": "approve", "from": "draft", "to": "approved", "roles": ["owner"],
        }],
        "observations": [{
            "resource_id": "invoice-1", "principal": "bob", "role": "member",
            "operation": "approve", "from": "draft", "to": "approved", "outcome": "applied",
        }],
    }
    _write(tmp_path / "workflow.json", workflow)
    _write(tmp_path / "central.json", {
        "version": 1, "inputs": {"workflow": "workflow.json"},
    })

    result = analyze_central_intelligence(str(tmp_path / "central.json"))

    finding = next(item for item in result["findings"]
                   if item["code"] == "workflow-role-violation")
    assert finding["severity"] == "error"
    assert finding["engine_severity"] == "high"
    assert result["summary"]["by_severity"]["error"] >= 1
    assert result["summary"]["by_severity"]["info"] < result["summary"]["findings"]


def test_central_normalizes_known_severity_aliases_and_keeps_original_level(tmp_path, monkeypatch):
    import central_intelligence

    report = {"findings": [
        {"code": "HIGH", "severity": "high"},
        {"code": "MEDIUM", "severity": "medium"},
        {"code": "LOW", "severity": "low"},
        {"code": "UNKNOWN", "severity": "urgent"},
    ]}
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization",
                        lambda _path: report)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    findings = {item["code"]: item for item in result["findings"]}
    assert findings["HIGH"]["severity"] == "error"
    assert findings["HIGH"]["engine_severity"] == "high"
    assert findings["MEDIUM"]["severity"] == "warning"
    assert findings["MEDIUM"]["engine_severity"] == "medium"
    assert findings["LOW"]["severity"] == "info"
    assert findings["LOW"]["engine_severity"] == "low"
    assert findings["UNKNOWN"]["severity"] == "info"
    assert "engine_severity" not in findings["UNKNOWN"]
    assert result["summary"]["by_severity"] == {
        "critical": 0, "error": 1, "warning": 1, "info": 2,
    }


def test_central_preserves_safe_source_details_from_each_engine(tmp_path, monkeypatch):
    import central_intelligence

    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authentication", lambda _path: {
        "findings": [{
            "code": "AUTHN-LOCATION", "severity": "warning", "location": "/paths/orders/{id}/get/security",
            "recommendation": "Prefer Authorization Code with PKCE.",
        }],
    })
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "field_authorization", lambda _path: {
        "findings": [{
            "code": "FIELD-DISCLOSURE", "severity": "warning", "principal": "alice",
            "resource": "order-1", "action": "read", "field": "/profile/email",
            "sensitivity": "personal", "observed": "allow", "recommendation": "Restrict this field to approved roles.",
        }],
    })
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "workflow", lambda _path: {
        "findings": [{
            "code": "WORKFLOW-TRANSITION", "severity": "high", "principal": "alice",
            "resource": "order-1", "operation": "approve", "from": "draft", "to": "approved",
            "observation": 3, "recommendation": "Review the approval transition policy.",
        }],
    })
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authentication": "authn.json", "field_authorization": "fields.json", "workflow": "workflow.json",
    }})

    result = central_intelligence.analyze_central_intelligence(str(config))
    findings = {item["code"]: item for item in result["findings"]}

    assert findings["AUTHN-LOCATION"]["location"] == "/paths/orders/{id}/get/security"
    assert findings["AUTHN-LOCATION"]["recommendation"] == "Prefer Authorization Code with PKCE."
    assert findings["FIELD-DISCLOSURE"]["sensitivity"] == "personal"
    assert findings["FIELD-DISCLOSURE"]["operation"] == "read"
    assert findings["WORKFLOW-TRANSITION"]["from_state"] == "draft"
    assert findings["WORKFLOW-TRANSITION"]["to_state"] == "approved"
    assert findings["WORKFLOW-TRANSITION"]["observation_index"] == 3
    assert findings["WORKFLOW-TRANSITION"]["recommendation"] == "Review the approval transition policy."


def test_central_redacts_source_recommendations_and_rejects_unknown_sensitivity(tmp_path, monkeypatch):
    import central_intelligence

    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authentication", lambda _path: {
        "findings": [{
            "code": "AUTHN", "location": "/request/headers/authorization",
            "recommendation": "Rotate api_key=VERYSECRET and use a managed credential store.",
        }],
    })
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "field_authorization", lambda _path: {
        "findings": [{
            "code": "FIELD", "principal": "alice", "resource": "order-1",
            "action": "read", "field": "/profile/email", "sensitivity": "ultra-secret",
        }],
    })
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authentication": "authn.json", "field_authorization": "fields.json",
    }})

    result = central_intelligence.analyze_central_intelligence(str(config))
    findings = {item["code"]: item for item in result["findings"]}
    serialized = json.dumps(result)

    assert "VERYSECRET" not in serialized
    assert "api_key=[REDACTED]" in serialized
    assert "sensitivity" not in findings["FIELD"]
    assert findings["FIELD"]["context_warnings"] == ["sensitivity_invalid"]


def test_central_findings_preserve_zero_based_source_indices_per_engine(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [
            None,
            {"code": "AUTHZ-A", "principal": "alice", "resource": "doc-1"},
            {"code": "AUTHZ-B", "principal": "alice", "resource": "doc-2"},
        ]},
        "workflow": {"findings": [
            {"code": "FLOW-A", "principal": "bob", "resource": "job-1"},
            {"code": "FLOW-B", "principal": "bob", "resource": "job-2"},
        ]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    by_code = {item["code"]: item for item in result["findings"]}
    assert by_code["AUTHZ-A"]["finding_id"] == "F000001"
    assert by_code["AUTHZ-A"]["engine"] == "authorization"
    assert by_code["AUTHZ-A"]["source_finding_index"] == 1
    assert by_code["AUTHZ-B"]["source_finding_index"] == 2
    assert by_code["FLOW-A"]["source_finding_index"] == 0
    assert by_code["FLOW-B"]["source_finding_index"] == 1


def test_central_source_indices_remain_linked_through_correlation_ids(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [
            {"code": "AUTHZ", "principal": "alice", "resource": "doc-1",
             "state_diff": {"complete": True,
                 "summary": {"changed_paths": 0, "added": 0, "removed": 0,
                             "modified": 0, "type_changed": 0, "truncated": False},
                 "changes": []}},
        ]},
        "workflow": {"findings": [
            {"code": "FLOW", "principal": "alice", "resource": "doc-1",
             "state_diff": {"complete": True,
                 "summary": {"changed_paths": 0, "added": 0, "removed": 0,
                             "modified": 0, "type_changed": 0, "truncated": False},
                 "changes": []}},
        ]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "authorization": "authz.json", "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))
    by_id = {item["finding_id"]: item for item in result["findings"]}
    correlation = result["correlations"][0]

    assert set(correlation["finding_ids"]) == set(by_id)
    assert correlation["evidence_contexts"][0]["finding_ids"] == sorted(by_id)
    assert {(by_id[finding_id]["engine"],
             by_id[finding_id]["source_finding_index"])
            for finding_id in correlation["evidence_contexts"][0]["finding_ids"]} == {
                ("authorization", 0), ("workflow", 0)}


def test_central_findings_include_hash_linked_source_report_fingerprints(tmp_path, monkeypatch):
    import re
    import central_intelligence

    source_report = {
        "summary": {"findings": 2, "note": "do-not-expose-this-source-text"},
        "findings": [
            None,
            {"code": "AUTHZ-FP", "severity": "warning", "principal": "alice",
             "resource": "doc-7", "message": "Review this authorization decision."},
        ],
    }
    monkeypatch.setitem(
        central_intelligence._ENGINE_ANALYZERS,
        "authorization",
        lambda _path: source_report,
    )
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"authorization": "authz.json"}})

    first = central_intelligence.analyze_central_intelligence(str(config))
    finding = first["findings"][0]
    source_meta = first["source_reports"]["authorization"]
    fingerprint = source_meta["sha256"]

    assert re.fullmatch(r"[0-9a-f]{64}", fingerprint)
    row_fingerprint = central_intelligence._source_finding_sha256(source_report["findings"][1])
    assert re.fullmatch(r"[0-9a-f]{64}", row_fingerprint)
    assert source_meta["finding_count"] == 2  # Includes skipped malformed source rows.
    assert finding["source_finding_index"] == 1
    assert finding["source_report_sha256"] == fingerprint
    assert finding["source_finding_sha256"] == row_fingerprint
    assert set(source_meta) == {"sha256", "finding_count"}
    assert "do-not-expose-this-source-text" not in json.dumps(source_meta)

    # Provenance references must survive ordinary JSON export/import unchanged.
    round_tripped = json.loads(json.dumps(first, sort_keys=True))
    round_tripped_finding = round_tripped["findings"][0]
    round_tripped_source = round_tripped["source_reports"]["authorization"]
    assert round_tripped_finding["source_finding_index"] == 1
    assert round_tripped_finding["source_report_sha256"] == round_tripped_source["sha256"]
    assert round_tripped_finding["source_finding_sha256"] == row_fingerprint
    assert round_tripped_source["finding_count"] == 2

    # Deterministic serialization must not depend on object insertion order.
    reordered_report = {
        "findings": source_report["findings"],
        "summary": source_report["summary"],
    }
    reordered_digest = central_intelligence._source_report_sha256(reordered_report)
    assert reordered_digest == fingerprint
    reordered_row_digest = central_intelligence._source_finding_sha256(
        {"message": source_report["findings"][1]["message"],
         "resource": "doc-7", "principal": "alice", "severity": "warning",
         "code": "AUTHZ-FP"})
    assert reordered_row_digest == row_fingerprint

    # A report-only change changes the snapshot fingerprint but not the row digest.
    source_report["summary"]["note"] = "updated-summary-only"
    summary_only = central_intelligence.analyze_central_intelligence(str(config))
    assert summary_only["source_reports"]["authorization"]["sha256"] != fingerprint
    assert summary_only["findings"][0]["source_finding_sha256"] == row_fingerprint

    # A material source finding change changes both the row and report fingerprints.
    source_report["findings"][1]["message"] = "Updated source observation."
    second = central_intelligence.analyze_central_intelligence(str(config))
    assert second["source_reports"]["authorization"]["sha256"] != fingerprint
    assert second["findings"][0]["source_report_sha256"] == second["source_reports"]["authorization"]["sha256"]
    assert second["findings"][0]["source_finding_sha256"] != row_fingerprint


def test_central_row_fingerprint_is_preserved_in_html_and_sarif(tmp_path, monkeypatch):
    import central_intelligence

    raw_finding = {
        "code": "ROW-HASH", "severity": "warning", "message": "Review the captured result.",
        "principal": "alice", "resource": "doc-3",
    }
    report = {"findings": [raw_finding], "summary": {"by_severity": {"warning": 1}}}
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization", lambda _path: report)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))
    expected = central_intelligence._source_finding_sha256(raw_finding)

    html_output = central_intelligence.render_central_html(result)
    assert f"Source finding SHA-256: {expected}" in html_output

    sarif = central_intelligence.render_central_sarif(result, "0.47.60")
    properties = sarif["runs"][0]["results"][0]["properties"]
    assert properties["source_finding_sha256"] == expected


def test_central_row_fingerprint_renderer_rejects_malformed_digest():
    import central_intelligence

    report = {"findings": [{
        "engine": "authorization", "severity": "warning", "status": "review",
        "code": "ROW-HASH", "message": "Review this finding.",
        "source_finding_sha256": "not-a-sha256-value",
    }]}
    html_output = central_intelligence.render_central_html(report)
    sarif = central_intelligence.render_central_sarif(report, "0.47.60")

    assert "Source finding SHA-256: not available" in html_output
    assert "source_finding_sha256" not in sarif["runs"][0]["results"][0]["properties"]


def test_central_normalization_survives_malformed_severity_and_oversized_integer_metadata(tmp_path, monkeypatch):
    import central_intelligence

    source_report = {
        "summary": {"findings": 2, "unstable_metric": float("nan")},
        "findings": [
            {"code": "BAD-SEVERITY-LIST", "severity": ["critical"],
             "principal": "alice", "resource": "doc-1", "observed": 10 ** 100},
            {"code": "BAD-SEVERITY-OBJECT", "severity": {"value": "high"},
             "principal": "alice", "resource": "doc-2", "expected": -(10 ** 100),
             "observed": 1},
        ],
    }
    monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, "authorization",
                        lambda _path: source_report)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"authorization": "authz.json"}})

    result = central_intelligence.analyze_central_intelligence(str(config))

    assert [item["severity"] for item in result["findings"]] == ["info", "info"]
    assert all("engine_severity" not in item for item in result["findings"])
    assert "observed" not in result["findings"][0]
    assert "expected" not in result["findings"][1]
    assert result["findings"][1]["observed"] == 1
    # The normalized central report is interoperable strict JSON even when an
    # input engine summary contains a non-finite metric.
    json.dumps(result, allow_nan=False)


def test_safe_engine_summary_filters_mixed_key_types_before_sorting():
    from central_intelligence import _safe_engine_summary

    summary = {
        "ok": 3,
        7: "ignore non-string key",
        "nested": {"valid": True, 8: "ignore nested non-string key", "api_key": "secret"},
        "password": "must-not-copy",
    }

    assert _safe_engine_summary(summary) == {"nested": {"valid": True}, "ok": 3}



def test_central_cli_refuses_non_finite_output_without_creating_a_file(tmp_path, monkeypatch):
    import contextlib
    import io
    import api_sentinel

    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"authorization": "authz.json"}})
    output = tmp_path / "central-report.json"
    monkeypatch.setattr(api_sentinel, "analyze_central_intelligence",
                        lambda _path: {"summary": {"bad": float("nan")}})
    stderr = io.StringIO()

    with contextlib.redirect_stderr(stderr):
        code = api_sentinel.cli(["--central-audit", str(config),
                                 "--central-output", str(output)])

    assert code == api_sentinel.EXIT_INTERNAL
    assert not output.exists()
    assert "cannot be encoded as strict JSON" in stderr.getvalue()
    assert "Traceback" not in stderr.getvalue()


def test_central_output_atomic_replace_preserves_previous_report_on_failure(tmp_path, monkeypatch):
    import api_sentinel

    output = tmp_path / "central-report.json"
    output.write_text("previous-valid-report", encoding="utf-8")

    def fail_replace(_source, _destination):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(api_sentinel.os, "replace", fail_replace)
    try:
        api_sentinel._write_atomic(str(output), '{"new": true}')
    except OSError as exc:
        assert "simulated replace failure" in str(exc)
    else:
        raise AssertionError("replace failure must be propagated")

    assert output.read_text(encoding="utf-8") == "previous-valid-report"
    assert list(tmp_path.glob(".central-report.json.*.tmp")) == []


def test_central_output_atomic_replace_writes_complete_json(tmp_path):
    import api_sentinel

    output = tmp_path / "central-report.json"
    api_sentinel._write_atomic(str(output), '{"complete": true}')

    assert json.loads(output.read_text(encoding="utf-8")) == {"complete": True}
    assert list(tmp_path.glob(".central-report.json.*.tmp")) == []


def test_central_state_diff_rejects_malformed_pointer_and_truncation_in_complete_diff():
    from central_intelligence import _safe_state_diff

    for path in ("/malformed~2escape", "/trailing~", "/line\nbreak", "/national_id",
                 "/passport_number", "/tax_id", "/date_of_birth", "/bank_account",
                 "/biometric_template", "/medical_record_number", "/driver_license_number"):
        evidence = {
            "complete": True,
            "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                        "modified": 1, "type_changed": 0, "truncated": False},
            "changes": [{"path": path, "change": "modified",
                         "before_type": "string", "after_type": "string"}],
        }
        assert _safe_state_diff(evidence) is None

    truncated = {
        "complete": True,
        "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                    "modified": 0, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/", "change": "truncated",
                     "before_type": "object", "after_type": "object"}],
    }
    assert _safe_state_diff(truncated) is None


def test_central_state_diff_rejects_incomplete_evidence_without_truncation_marker():
    from central_intelligence import _safe_state_diff

    evidence = {
        "complete": False,
        "summary": {"changed_paths": 0, "added": 0, "removed": 0,
                    "modified": 0, "type_changed": 0, "truncated": True},
        "changes": [],
    }
    assert _safe_state_diff(evidence) is None


def test_central_orchestrates_openapi_graphql_and_websocket_with_native_locations(tmp_path):
    """Protocol reports join the central stream while retaining their native evidence locations."""
    openapi_current = {
        "openapi": "3.0.3",
        "info": {"title": "Demo API", "version": "2"},
        "paths": {"/users/{userId}": {"get": {
            "operationId": "getUser", "responses": {}
        }}},
    }
    openapi_baseline = {
        "openapi": "3.0.3",
        "info": {"title": "Demo API", "version": "1"},
        "paths": {"/legacy": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    (tmp_path / "openapi.json").write_text(json.dumps(openapi_current), encoding="utf-8")
    (tmp_path / "baseline.json").write_text(json.dumps(openapi_baseline), encoding="utf-8")
    (tmp_path / "schema.graphql").write_text(
        "type Query { viewer: Account } type Account { id: ID! accessToken: String }",
        encoding="utf-8",
    )
    (tmp_path / "query.graphql").write_text(
        "query ReadAccount { viewer { accessToken } }", encoding="utf-8"
    )
    websocket = {
        "schema_version": 1,
        "endpoint": "wss://api.example.test/realtime",
        "policy": {
            "allowed_origins": ["https://app.example.test"],
            "require_origin": True,
            "require_auth_header": True,
            "allowed_subprotocols": ["graphql-transport-ws", "graphql-ws"],
            "event_roles": {"private.profile.read": ["admin"]},
        },
        "observations": [{
            "handshake": {"status": 101, "request_headers": {
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
            }, "headers": {
                "Upgrade": "websocket", "Connection": "Upgrade",
                "Sec-WebSocket-Accept": "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
                "Origin": "https://app.example.test",
                "Sec-WebSocket-Protocol": "graphql-transport-ws, graphql-ws",
                "Authorization": "Bearer synthetic-redacted-value",
            }},
            "messages": [{"direction": "client_to_server", "event": "private.profile.read",
                          "role": "guest", "authorization": "allowed", "size_bytes": 64}],
        }],
    }
    _write(tmp_path / "websocket.json", websocket)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "api_schema": "openapi.json", "api_schema_baseline": "baseline.json",
        "graphql": "schema.graphql", "graphql_query": "query.graphql",
        "websocket": "websocket.json",
    }})

    result = analyze_central_intelligence(str(tmp_path / "central.json"))

    assert result["summary"]["engines_run"] == ["api_schema", "graphql", "websocket"]
    by_code = {item["code"]: item for item in result["findings"]}
    assert "openapi-compatibility-operation-removed" in by_code
    assert by_code["openapi-compatibility-operation-removed"]["impact"] == "breaking"
    assert by_code["openapi-compatibility-operation-removed"]["location"] == "/legacy"
    assert by_code["openapi-compatibility-operation-removed"]["api_path"] == "/legacy"
    assert by_code["openapi-compatibility-operation-removed"]["http_method"] == "GET"
    assert "undeclared-path-parameter" in by_code
    assert by_code["graphql-sensitive-name"]["location"] == "viewer.accessToken"
    assert by_code["graphql-sensitive-name"]["graphql_operation_type"] == "query"
    assert by_code["graphql-sensitive-name"]["graphql_operation_name"] == "ReadAccount"
    assert by_code["event-authorization-policy-mismatch"]["location"].startswith("observations[0].messages[0]")
    assert "websocket-accept-verified" in by_code
    assert "subprotocol-selection-ambiguous" in by_code
    central_json = json.dumps(result)
    assert "dGhlIHNhbXBsZSBub25jZQ==" not in central_json
    assert "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" not in central_json
    assert all(name in result["engine_summaries"] for name in ("api_schema", "graphql", "websocket"))
    # Protocol-only records have no principal/resource identifiers, so central
    # analysis must not invent cross-engine correlation keys for them.
    assert result["summary"]["cross_engine_correlations"] == 0



def test_central_preserves_websocket_subprotocol_offer_mismatch_without_raw_values(tmp_path):
    websocket = {
        "schema_version": 1,
        "endpoint": "wss://api.example.test/realtime",
        "policy": {},
        "observations": [{
            "handshake": {
                "status": 101,
                "request_headers": {"Sec-WebSocket-Protocol": "graphql-ws"},
                "headers": {
                    "Upgrade": "websocket",
                    "Connection": "Upgrade",
                    "Sec-WebSocket-Accept": "opaque-accept-value",
                    "Sec-WebSocket-Protocol": "graphql-transport-ws",
                },
            },
            "messages": [],
        }],
    }
    _write(tmp_path / "websocket.json", websocket)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {"websocket": "websocket.json"}})

    report = analyze_central_intelligence(str(tmp_path / "central.json"))
    finding = next(item for item in report["findings"]
                   if item["code"] == "subprotocol-selected-not-offered")

    assert finding["engine"] == "websocket"
    assert finding["severity"] == "warning"
    rendered = json.dumps(report)
    assert "graphql-ws" not in rendered
    assert "graphql-transport-ws" not in rendered
    assert "opaque-accept-value" not in rendered

def test_central_normalizes_graphql_baseline_compatibility_changes(tmp_path):
    (tmp_path / "current.graphql").write_text(
        "type Query { viewer: User } type User { id: ID! displayName: String }", encoding="utf-8")
    (tmp_path / "baseline.graphql").write_text(
        "type Query { viewer: User } type User { id: ID! name: String }", encoding="utf-8")
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "graphql": "current.graphql", "graphql_baseline": "baseline.graphql",
    }})

    report = analyze_central_intelligence(str(tmp_path / "central.json"))
    finding = next(item for item in report["findings"]
                   if item["code"] == "graphql-compatibility-field-removed")
    assert finding["engine"] == "graphql"
    assert finding["severity"] == "error"
    assert finding["impact"] == "breaking"
    assert finding["protocol_scope"] == "schema"
    assert finding["location"] == "/types/User/fields/name"


def test_central_rejects_orphaned_graphql_baseline(tmp_path):
    baseline_only = tmp_path / "graphql-baseline-only.json"
    _write(baseline_only, {"version": 1, "inputs": {"graphql_baseline": "baseline.graphql"}})
    try:
        analyze_central_intelligence(str(baseline_only))
    except ValueError as exc:
        assert "graphql_baseline requires graphql" in str(exc)
    else:
        raise AssertionError("GraphQL baseline input must require a current schema")


def test_central_rejects_orphaned_protocol_auxiliary_inputs(tmp_path):
    query_only = tmp_path / "query-only.json"
    _write(query_only, {"version": 1, "inputs": {"graphql_query": "query.graphql"}})
    try:
        analyze_central_intelligence(str(query_only))
    except ValueError as exc:
        assert "graphql_query requires graphql" in str(exc)
    else:
        raise AssertionError("GraphQL query input must require a schema input")

    baseline_only = tmp_path / "baseline-only.json"
    _write(baseline_only, {"version": 1, "inputs": {"api_schema_baseline": "baseline.json"}})
    try:
        analyze_central_intelligence(str(baseline_only))
    except ValueError as exc:
        assert "api_schema_baseline requires api_schema" in str(exc)
    else:
        raise AssertionError("OpenAPI baseline input must require a current schema")


def test_central_cli_writes_protocol_findings_to_unified_report(tmp_path):
    import api_sentinel

    (tmp_path / "schema.graphql").write_text(
        "type Query { viewer: Account } type Account { id: ID! }", encoding="utf-8"
    )
    (tmp_path / "query.graphql").write_text(
        "query ReadAccount { viewer { missingField } }", encoding="utf-8"
    )
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "graphql": "schema.graphql", "graphql_query": "query.graphql",
    }})
    output = tmp_path / "central-report.json"

    code = api_sentinel.cli([
        "--central-audit", str(tmp_path / "central.json"),
        "--central-output", str(output),
    ])

    assert code == api_sentinel.EXIT_UNDETERMINED
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["summary"]["engines_run"] == ["graphql"]
    finding = next(item for item in report["findings"]
                   if item["code"] == "graphql-unknown-field")
    assert finding["location"] == "viewer.missingField"
    assert finding["graphql_operation_type"] == "query"
    assert finding["graphql_operation_name"] == "ReadAccount"
    assert finding["source_report_sha256"] == report["source_reports"]["graphql"]["sha256"]


def test_central_compares_websocket_event_observations_with_authorization_matrix(tmp_path):
    authorization = {
        "version": 1,
        "principals": [
            {"name": "owner", "roles": ["owner"]},
            {"name": "reader", "roles": ["reader"]},
        ],
        "resources": [{"id": "doc-1", "owner": "owner", "visibility": "private"}],
        "actions": ["read"],
        "policy": {"owner_actions": ["read"], "role_permissions": {"reader": []}},
        "observations": [{"principal": "reader", "resource": "doc-1", "action": "read",
                           "outcome": "allow", "test_run_id": "run-1"}],
    }
    websocket = {
        "schema_version": 1,
        "endpoint": "wss://api.example.test/realtime",
        "policy": {"event_roles": {"read": ["reader"]}},
        "observations": [{
            "handshake": {"status": 101, "headers": {}},
            "messages": [{"direction": "client_to_server", "event": "read", "role": "reader",
                          "authorization": "denied", "size_bytes": 4, "principal": "reader",
                          "resource": "doc-1", "test_run_id": "run-1"}],
        }],
    }
    _write(tmp_path / "authorization.json", authorization)
    _write(tmp_path / "websocket.json", websocket)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "authorization": "authorization.json", "websocket": "websocket.json"}})

    result = analyze_central_intelligence(str(tmp_path / "central.json"))

    assert result["summary"]["cross_engine_correlations"] == 1
    correlation = result["correlations"][0]
    assert correlation["principal"] == "reader"
    assert correlation["resource"] == "doc-1"
    assert correlation["test_run_id"] == "run-1"
    consistency = correlation["observation_consistency"]
    assert consistency["status"] == "conflicting_observations"
    assert consistency["coverage_status"] == "complete"
    assert consistency["conflict_count"] == 1
    conflict = consistency["conflicts"][0]
    assert conflict["operation"] == "read"
    assert conflict["field"] is None
    assert conflict["role"] == "reader"
    assert conflict["engines"] == ["authorization", "websocket"]
    assert conflict["engine_outcomes"] == {"authorization": ["allow"], "websocket": ["deny"]}


def test_central_does_not_treat_missing_field_as_wildcard_for_other_engines(tmp_path, monkeypatch):
    import central_intelligence

    reports = {
        "authorization": {"findings": [{
            "code": "AUTHZ", "principal": "alice", "resource": "doc-1",
            "action": "read", "role": "reader", "observed": "allow",
        }]},
        "workflow": {"findings": [{
            "code": "FLOW", "principal": "alice", "resource": "doc-1",
            "operation": "read", "role": "reader", "observed": "deny",
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "authorization": "authorization.json", "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(tmp_path / "central.json"))

    consistency = result["correlations"][0]["observation_consistency"]
    assert consistency["status"] == "insufficient_comparable_evidence"
    assert consistency["conflict_count"] == 0


def test_cli_redactor_preserves_central_engine_labels_but_redacts_credentials():
    import api_sentinel

    value = {
        "engine_context": {"authorization": {"operations": ["read"], "roles": ["reader"]}},
        "engine_outcomes": {"authorization": ["allow"], "websocket": ["deny"]},
        "engine_summaries": {"authorization": {"findings": 2}},
        "source_reports": {"authorization": {"sha256": "a" * 64}},
        "finding": {"authorization": "Bearer do-not-leak"},
    }
    cleaned = api_sentinel.redact(value)

    assert cleaned["engine_context"]["authorization"]["operations"] == ["read"]
    assert cleaned["engine_outcomes"]["authorization"] == ["allow"]
    assert cleaned["engine_summaries"]["authorization"]["findings"] == 2
    assert cleaned["source_reports"]["authorization"]["sha256"] == "a" * 64
    assert cleaned["finding"]["authorization"] == "[REDACTED]"


def _central_render_fixture():
    return {
        "tool": "api-sentinel-central-intelligence",
        "version": 1,
        "summary": {
            "engines_run": ["api_schema", "graphql"],
            "engine_count": 2,
            "findings": 2,
            "cross_engine_correlations": 1,
            "by_severity": {"critical": 0, "error": 1, "warning": 1, "info": 0},
        },
        "findings": [
            {
                "finding_id": "F000001", "engine": "api_schema", "source_finding_index": 0,
                "source_report_sha256": "a" * 64, "code": "openapi-route-removed",
                "severity": "error", "status": "review_required",
                "message": "Removed GET operation requires review <script>alert(1)</script>",
                "api_path": "/users/{id}", "http_method": "GET",
                "location": "/paths/~1users~1{id}/get", "recommendation": "Review the API contract.",
                "principal": "alice", "resource": "user-1", "operation": "read", "role": "reader",
            },
            {
                "finding_id": "F000002", "engine": "graphql", "source_finding_index": 1,
                "source_report_sha256": "b" * 64, "code": "graphql-field-risk",
                "severity": "warning", "status": "review_required",
                "message": "Authorization: Bearer sample-secret-value", "location": "Query.user.email",
                "graphql_operation_type": "query", "graphql_operation_name": "CurrentUser",
            },
        ],
        "correlations": [{
            "principal": "alice", "resource": "user-1", "engines": ["api_schema", "graphql"],
            "finding_count": 2,
            "observation_consistency": {"status": "insufficient_comparable_evidence"},
        }],
        "source_reports": {
            "api_schema": {"sha256": "a" * 64, "finding_count": 1},
            "graphql": {"sha256": "b" * 64, "finding_count": 1},
        },
        "limitations": ["Offline analysis only; findings require human review."],
    }


def test_central_html_renderer_escapes_untrusted_text_and_preserves_protocol_provenance():
    from central_intelligence import render_central_html

    rendered = render_central_html(_central_render_fixture())

    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "<script>alert(1)</script>" not in rendered
    assert "API operation:" in rendered and "GET /users/{id}" in rendered
    assert "Query.user.email" in rendered
    assert "Source report SHA-256" in rendered
    assert "sample-secret-value" not in rendered
    assert "[REDACTED]" in rendered
    assert "insufficient_comparable_evidence" in rendered


def test_central_sarif_renderer_keeps_review_status_and_source_fingerprints_without_id_leakage():
    from central_intelligence import render_central_sarif
    import json

    sarif = render_central_sarif(_central_render_fixture(), "0.47.27")
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert run["tool"]["driver"]["version"] == "0.47.27"
    assert len(run["results"]) == 2
    first = run["results"][0]
    assert first["level"] == "error"
    assert first["properties"]["requires_human_review"] is True
    assert first["properties"]["validation_status"] == "review_required"
    assert first["properties"]["http_method"] == "GET"
    assert first["partialFingerprints"]["apiSentinelSourceFinding"]
    assert "alice" not in json.dumps(sarif)
    assert "user-1" not in json.dumps(sarif)
    assert "sample-secret-value" not in json.dumps(sarif)


def test_central_cli_writes_json_html_and_sarif_reports_atomically(tmp_path, monkeypatch, capsys):
    import api_sentinel
    import json

    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {"authorization": "authz.json"}})
    json_path = tmp_path / "central.json.out"
    html_path = tmp_path / "central.html"
    sarif_path = tmp_path / "central.sarif"
    monkeypatch.setattr(api_sentinel, "analyze_central_intelligence",
                        lambda _path: _central_render_fixture())

    code = api_sentinel.cli([
        "--central-audit", str(config), "--central-output", str(json_path),
        "--central-html-output", str(html_path), "--central-sarif-output", str(sarif_path),
    ])

    assert code == api_sentinel.EXIT_UNDETERMINED
    assert json.loads(json_path.read_text(encoding="utf-8"))["summary"]["findings"] == 2
    assert "Central Intelligence" in html_path.read_text(encoding="utf-8")
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert "[+] Central Intelligence SARIF report:" in capsys.readouterr().out


def test_central_report_output_flags_require_central_audit(tmp_path, capsys):
    import api_sentinel

    code = api_sentinel.cli(["--central-html-output", str(tmp_path / "x.html")])

    assert code == api_sentinel.EXIT_CONFIG
    assert "require --central-audit" in capsys.readouterr().err
    assert not (tmp_path / "x.html").exists()


def test_central_renderers_ignore_malformed_optional_metadata_without_crashing():
    from central_intelligence import render_central_html, render_central_sarif

    report = {
        "summary": {"engines_run": [{"bad": "value"}], "by_severity": []},
        "findings": [{
            "engine": ["not", "a", "name"], "code": "bad-metadata", "severity": [],
            "status": {"unexpected": True}, "message": "safe fallback",
            "source_finding_index": True, "source_report_sha256": "not-a-digest",
        }],
        "correlations": [{"engines": [{"bad": "engine"}], "finding_count": True}],
        "source_reports": {"bad": {"sha256": "not-a-digest", "finding_count": True}},
    }

    html_report = render_central_html(report)
    sarif = render_central_sarif(report, "0.47.27")

    assert "safe fallback" in html_report
    assert "unknown" in html_report
    assert sarif["runs"][0]["results"][0]["level"] == "note"
    assert "partialFingerprints" not in sarif["runs"][0]["results"][0]


def test_central_links_exact_field_path_to_same_run_state_diff_and_html(tmp_path):
    """Field-policy and workflow evidence share an explicit path link, not a causal claim."""
    from state_diff_engine import diff_resource_state
    from central_intelligence import render_central_html

    field_doc = {
        "version": 1,
        "principals": [{"name": "bob", "roles": ["member"]},
                        {"name": "owner", "roles": ["owner"]}],
        "resources": [{"id": "profile-1"}],
        "fields": [{"path": "/role", "sensitivity": "sensitive",
                    "read_roles": ["owner"], "read_only": True}],
        "observations": [{"principal": "bob", "resource": "profile-1",
                          "action": "update", "field": "/role", "outcome": "allow",
                          "test_run_id": "run-42"}],
    }
    workflow_doc = {
        "version": 1,
        "states": ["draft", "approved"],
        "transitions": [{"operation": "update", "from": "draft", "to": "approved",
                         "roles": ["owner"]}],
        "observations": [{
            "resource_id": "profile-1", "principal": "bob", "role": "member",
            "operation": "update", "from": "draft", "to": "approved",
            "outcome": "applied", "test_run_id": "run-42",
            "state_diff": diff_resource_state(
                {"role": "member", "email": "old@example.test"},
                {"role": "admin", "email": "new@example.test"}),
        }],
    }
    _write(tmp_path / "fields.json", field_doc)
    _write(tmp_path / "workflow.json", workflow_doc)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "field_authorization": "fields.json", "workflow": "workflow.json"}})

    report = analyze_central_intelligence(str(tmp_path / "central.json"))
    correlation = report["correlations"][0]
    link = correlation["field_state_change_links"][0]

    assert correlation["field_state_change_link_count"] == 1
    assert report["summary"]["field_state_change_links"] == 1
    assert link["field"] == link["path"] == "/role"
    assert link["change"] == "modified"
    assert link["sensitivity"] == "sensitive"
    assert link["field_finding_code"] == "read-only-field-modified"
    assert link["state_diff_engine"] == "workflow"
    assert link["state_diff_complete"] is False
    assert link["status"] == "same_principal_resource_run_operation_role_path_match"
    assert link["field_action"] == "update"
    assert link["role"] == "member"
    assert link["field_finding_id"] in correlation["finding_ids"]
    assert link["state_diff_finding_id"] in correlation["finding_ids"]
    assert "do not establish causation" in " ".join(report["limitations"])

    html_report = render_central_html(report)
    assert "/role" in html_report
    assert "field/state path links" in html_report
    assert "(incomplete diff)" in html_report
    assert "old@example.test" not in html_report
    assert "new@example.test" not in html_report
    assert "same_resource_run_path_match" not in html_report


def test_central_does_not_link_field_paths_across_test_runs(tmp_path):
    """Identical principal/resource/path values cannot bridge distinct test runs."""
    from state_diff_engine import diff_resource_state

    field_doc = {
        "version": 1,
        "principals": [{"name": "bob", "roles": ["member"]},
                        {"name": "owner", "roles": ["owner"]}],
        "resources": [{"id": "profile-1"}],
        "fields": [{"path": "/role", "sensitivity": "sensitive",
                    "read_roles": ["owner"], "read_only": True}],
        "observations": [{"principal": "bob", "resource": "profile-1",
                          "action": "update", "field": "/role", "outcome": "allow",
                          "test_run_id": "run-field"}],
    }
    workflow_doc = {
        "version": 1,
        "states": ["draft", "approved"],
        "transitions": [{"operation": "approve", "from": "draft", "to": "approved",
                         "roles": ["owner"]}],
        "observations": [{
            "resource_id": "profile-1", "principal": "bob", "role": "member",
            "operation": "approve", "from": "draft", "to": "approved",
            "outcome": "applied", "test_run_id": "run-workflow",
            "state_diff": diff_resource_state({"role": "member"}, {"role": "admin"}),
        }],
    }
    _write(tmp_path / "fields.json", field_doc)
    _write(tmp_path / "workflow.json", workflow_doc)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "field_authorization": "fields.json", "workflow": "workflow.json"}})

    report = analyze_central_intelligence(str(tmp_path / "central.json"))

    assert report["summary"]["cross_engine_correlations"] == 0
    assert report["correlations"] == []


@__import__("pytest").mark.parametrize(
    "workflow_operation,workflow_role",
    [("approve", "member"), ("update", "owner"), (None, "member"), ("update", None)],
)
def test_central_does_not_link_field_state_evidence_across_operation_or_role(
        tmp_path, monkeypatch, workflow_operation, workflow_role):
    """A path match is insufficient when operation or role provenance differs/is absent."""
    import central_intelligence
    from state_diff_engine import diff_resource_state

    reports = {
        "field_authorization": {"findings": [{
            "code": "read-only-field-modified", "severity": "warning",
            "principal": "bob", "resource": "profile-1", "action": "update",
            "field": "/role", "roles": ["member"], "test_run_id": "run-1",
        }]},
        "workflow": {"findings": [{
            "code": "workflow-role-violation", "severity": "warning",
            "principal": "bob", "resource": "profile-1",
            **({"operation": workflow_operation} if workflow_operation is not None else {}),
            **({"role": workflow_role} if workflow_role is not None else {}),
            "test_run_id": "run-1",
            "state_diff": diff_resource_state({"role": "member"}, {"role": "admin"}),
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    _write(tmp_path / "fields.json", {})
    _write(tmp_path / "workflow.json", {})
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "field_authorization": "fields.json", "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(tmp_path / "central.json"))
    correlation = result["correlations"][0]
    assert correlation["field_state_change_link_count"] == 0
    assert correlation["field_state_change_links"] == []


def test_central_never_links_sensitive_field_names_to_state_diff_paths(tmp_path, monkeypatch):
    """A PII-like path is excluded even when a synthetic source report imitates a diff."""
    import central_intelligence

    reports = {
        "field_authorization": {"findings": [{
            "code": "unauthorized-field-disclosure", "severity": "warning",
            "principal": "bob", "resource": "profile-1", "action": "read",
            "field": "/email", "sensitivity": "personal", "test_run_id": "run-1",
        }]},
        "workflow": {"findings": [{
            "code": "workflow-role-violation", "severity": "warning",
            "principal": "bob", "resource": "profile-1", "operation": "approve",
            "test_run_id": "run-1",
            "state_diff": {
                "complete": True,
                "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                            "modified": 1, "type_changed": 0, "truncated": False},
                "changes": [{"path": "/email", "change": "modified",
                             "before_type": "string", "after_type": "string"}],
            },
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "field_authorization": "fields.json", "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(tmp_path / "central.json"))

    correlation = result["correlations"][0]
    assert result["evidence_summary"]["invalid_state_diffs"] == 1
    assert result["evidence_summary"]["policy_sensitive_state_diffs_omitted"] == 0
    assert correlation["field_state_change_link_count"] == 0
    assert correlation["field_state_change_links"] == []


def test_central_report_includes_resource_graph_as_metadata_not_authorization(tmp_path):
    schema = {
        "openapi": "3.0.3",
        "info": {"title": "Example", "version": "1"},
        "paths": {
            "/users/{user_id}/orders/{order_id}": {
                "get": {"responses": {"200": {"description": "ok", "content": {
                    "application/json": {"schema": {"$ref": "#/components/schemas/Order"}}
                }}}}
            }
        },
        "components": {"schemas": {"Order": {"type": "object", "properties": {
            "order_id": {"type": "string"}, "user_id": {"type": "string"}
        }}}},
    }
    _write(tmp_path / "schema.json", schema)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {"api_schema": "schema.json"}})

    report = analyze_central_intelligence(str(tmp_path / "central.json"))

    graph = report["resource_graph"]
    assert graph["authorization_effect"] == "metadata_only"
    assert graph["resources"]["Order"]["id_params"] == ["order_id"]
    assert graph["resources"]["Order"]["owner_fields"] == ["user_id"]
    assert len(graph["relationships"]) == 1
    edge = graph["relationships"][0]
    assert (edge["from"], edge["to"], edge["via"], edge["relation"]) == (
        "User", "Order", "user_id", "owns")
    assert edge["ownership_candidate"] is True
    assert edge["ownership_verified"] is False
    assert edge["path_evidence"][0]["matched_field"] == "user_id"
    assert report["summary"]["engines_run"] == ["api_schema"]
    assert all(item["engine"] == "api_schema" for item in report["findings"])
    assert any("never grant permissions" in item for item in report["limitations"])


def test_central_resource_graph_rejects_sensitive_and_malformed_metadata():
    from central_intelligence import _safe_resource_graph

    graph = _safe_resource_graph({
        "resources": {
            "Order": {"paths": ["/orders/{order_id}", "/users/{email}",
                                 "/users/{national_id}", "/patients/{medical_record_number}"],
                      "id_params": ["order_id", "api_key", "passport_number"],
                      "owner_fields": ["user_id", 17]},
            "ApiKey": {"paths": ["/keys"], "id_params": [], "owner_fields": []},
        },
        "relationships": [
            {"from": "User", "to": "Order", "via": "user_id", "relation": "owns"},
            {"from": "ApiKey", "to": "Order", "via": "id", "relation": "arbitrary"},
        ],
    })

    assert graph is not None
    assert graph["resources"]["Order"]["paths"] == ["/orders/{order_id}"]
    assert graph["resources"]["Order"]["id_params"] == ["order_id"]
    assert graph["resources"]["Order"]["owner_fields"] == ["user_id"]
    assert len(graph["relationships"]) == 1
    edge = graph["relationships"][0]
    assert (edge["from"], edge["to"], edge["via"], edge["relation"]) == (
        "User", "Order", "user_id", "owns")
    assert "path_evidence" not in edge


def test_central_html_and_sarif_preserve_resource_graph_as_review_metadata():
    from central_intelligence import render_central_html, render_central_sarif

    report = {
        "findings": [], "correlations": [], "limitations": [],
        "summary": {"engines_run": ["api_schema"], "findings": 0,
                    "cross_engine_correlations": 0, "by_severity": {}},
        "source_reports": {},
        "resource_graph": {
            "resources": {
                "Order": {"paths": ["/orders/{order_id}"], "id_params": ["order_id"],
                          "owner_fields": ["user_id"]}
            },
            "relationships": [{
                "from": "User", "to": "Order", "via": "user_id", "relation": "owns",
                "ownership_candidate": True, "ownership_verified": True,
                "path_evidence": [{
                    "path": "/users/{user_id}/orders/{order_id}",
                    "response_field_match": True, "matched_field": "user_id",
                }],
            }],
        },
    }

    html_report = render_central_html(report)
    sarif = render_central_sarif(report, "0.47.33")
    metadata = sarif["runs"][0]["properties"]["resource_graph_metadata"]

    assert "Heuristic resource graph" in html_report
    assert "metadata only" not in html_report  # rendered disclaimer is explanatory text
    assert "User" in html_report and "Order" in html_report
    assert "matching response field on 1 of 1 path(s)" in html_report
    assert "ownership remains unverified" in html_report
    assert "metadata_only" in metadata["authorization_effect"]
    assert metadata["resource_count"] == 1
    assert metadata["relationship_count"] == 1
    assert metadata["relationships_with_response_field_match"] == 1
    assert metadata["ownership_candidates"] == 1
    assert metadata["ownership_verified"] == 0
    assert metadata["disclaimer"]


def test_central_resource_graph_never_trusts_claimed_ownership_verification():
    from central_intelligence import _safe_resource_graph

    graph = _safe_resource_graph({
        "resources": {"Order": {"paths": ["/orders/{order_id}"],
                                 "id_params": ["order_id"], "owner_fields": ["user_id"]}},
        "relationships": [{
            "from": "User", "to": "Order", "via": "user_id", "relation": "owns",
            "ownership_candidate": True, "ownership_verified": True,
            "path_evidence": [
                {"path": "/users/{user_id}/orders/{order_id}",
                 "response_field_match": True, "matched_field": "user_id"},
                {"path": "/users/{user_id}/orders/{order_id}?token=secret",
                 "response_field_match": True, "matched_field": "user_id"},
                {"path": "/users/{user_id}/orders/{order_id}",
                 "response_field_match": True, "matched_field": "admin_id"},
            ],
        }],
    })

    edge = graph["relationships"][0]
    assert edge["ownership_candidate"] is True
    assert edge["ownership_verified"] is False
    assert len(edge["path_evidence"]) == 1
    assert edge["path_evidence"][0]["matched_field"] == "user_id"



def test_central_normalizes_websocket_policy_drift_into_protocol_findings(tmp_path):
    current = {
        "schema_version": 1,
        "endpoint": "wss://api.example.test/realtime",
        "policy": {
            "allowed_origins": ["https://app.example.test"],
            "require_origin": True,
            "require_auth_header": True,
            "event_roles": {"private.profile.read": ["admin", "guest"]},
        },
        "observations": [{
            "handshake": {"status": 101, "headers": {
                "Upgrade": "websocket", "Connection": "Upgrade",
                "Sec-WebSocket-Accept": "synthetic-value",
                "Origin": "https://app.example.test", "Authorization": "Bearer synthetic-value",
            }},
            "messages": [{"direction": "client_to_server", "event": "private.profile.read",
                          "role": "guest", "authorization": "allowed", "size_bytes": 16}],
        }],
    }
    baseline = {
        "schema_version": 1,
        "policy": {
            "allowed_origins": ["https://app.example.test"],
            "require_origin": True,
            "require_auth_header": True,
            "event_roles": {"private.profile.read": ["admin"]},
        },
    }
    _write(tmp_path / "websocket.json", current)
    _write(tmp_path / "websocket-baseline.json", baseline)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "websocket": "websocket.json", "websocket_baseline": "websocket-baseline.json",
    }})

    report = analyze_central_intelligence(str(tmp_path / "central.json"))

    finding = next(item for item in report["findings"]
                   if item["code"] == "websocket-policy-event-role-added")
    assert finding["engine"] == "websocket"
    assert finding["severity"] == "error"
    assert finding["impact"] == "security-regression"
    assert finding["protocol_scope"] == "websocket-policy"
    assert finding["location"] == "/policy/event_roles/private.profile.read"
    assert report["engine_summaries"]["websocket"]["findings"] >= 1
    assert report["source_reports"]["websocket"]["finding_count"] >= 1


def test_central_rejects_orphaned_websocket_baseline(tmp_path):
    config = tmp_path / "websocket-baseline-only.json"
    _write(config, {"version": 1, "inputs": {"websocket_baseline": "baseline.json"}})
    try:
        analyze_central_intelligence(str(config))
    except ValueError as exc:
        assert "websocket_baseline requires websocket" in str(exc)
    else:
        raise AssertionError("WebSocket baseline input must require current observation input")


def test_central_field_authorization_baseline_normalizes_policy_drift(tmp_path):
    baseline = {
        "version": 1,
        "principals": [
            {"name": "owner", "roles": ["owner"]},
            {"name": "member", "roles": ["member"]},
        ],
        "resources": [{"id": "profile-1"}],
        "fields": [{
            "path": "/profile/email", "sensitivity": "personal",
            "read_roles": ["owner"], "update_roles": [], "read_only": True,
        }],
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["fields"][0]["read_roles"].append("member")
    current["fields"].append({
        "path": "/profile/created_at", "sensitivity": "internal",
        "read_roles": [], "update_roles": [], "read_only": True,
    })
    _write(tmp_path / "field-current.json", current)
    _write(tmp_path / "field-baseline.json", baseline)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "field_authorization": "field-current.json",
        "field_authorization_baseline": "field-baseline.json",
    }})

    result = analyze_central_intelligence(str(tmp_path / "central.json"))

    grant = next(item for item in result["findings"]
                 if item["code"] == "field-authorization-policy-field-role-grant-added")
    assert grant["engine"] == "field_authorization"
    assert grant["severity"] == "error"
    assert grant["impact"] == "security-regression"
    assert grant["field"] == "/profile/email"
    assert grant["location"] == "/profile/email"
    assert grant["protocol_scope"] == "field-authorization-policy"

    added = next(item for item in result["findings"]
                 if item["code"] == "field-authorization-policy-field-policy-entry-added")
    assert added["severity"] == "warning"
    assert added["impact"] == "review"
    assert result["summary"]["by_severity"]["error"] == 1
    assert result["summary"]["by_severity"]["warning"] == 1
    assert result["engine_summaries"]["field_authorization"]["policy_drift_changes"] == 2
    assert result["engine_summaries"]["field_authorization"]["policy_drift_security_regressions"] == 1


def test_central_rejects_orphaned_field_authorization_baseline(tmp_path):
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "field_authorization_baseline": "baseline.json",
    }})
    try:
        analyze_central_intelligence(str(tmp_path / "central.json"))
    except ValueError as exc:
        assert "field_authorization_baseline requires field_authorization" in str(exc)
    else:
        raise AssertionError("field authorization baseline must require its primary engine")


def test_central_cli_exports_field_authorization_drift_to_json_html_and_sarif(tmp_path, capsys):
    import api_sentinel

    baseline = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["owner"]},
                       {"name": "viewer", "roles": ["viewer"]}],
        "resources": [{"id": "profile-1"}],
        "fields": [{"path": "/profile/contact", "sensitivity": "personal",
                    "read_roles": ["owner"], "update_roles": [], "read_only": True}],
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["fields"][0]["read_roles"].append("viewer")
    _write(tmp_path / "field-current.json", current)
    _write(tmp_path / "field-baseline.json", baseline)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "field_authorization": "field-current.json",
        "field_authorization_baseline": "field-baseline.json",
    }})
    json_output = tmp_path / "central-output.json"
    html_output = tmp_path / "central-output.html"
    sarif_output = tmp_path / "central-output.sarif"

    code = api_sentinel.cli([
        "--central-audit", str(config), "--central-output", str(json_output),
        "--central-html-output", str(html_output), "--central-sarif-output", str(sarif_output),
    ])

    assert code == api_sentinel.EXIT_UNDETERMINED
    json_report = json.loads(json_output.read_text(encoding="utf-8"))
    drift = next(item for item in json_report["findings"]
                 if item["code"] == "field-authorization-policy-field-role-grant-added")
    assert drift["severity"] == "error"
    assert "field-authorization-policy-field-role-grant-added" in html_output.read_text(encoding="utf-8")
    sarif = json.loads(sarif_output.read_text(encoding="utf-8"))
    sarif_drift = next(item for item in sarif["runs"][0]["results"]
                       if item["properties"]["source_code"] ==
                       "field-authorization-policy-field-role-grant-added")
    assert sarif_drift["level"] == "error"
    assert sarif_drift["properties"]["protocol_scope"] == "field-authorization-policy"
    assert "Central Intelligence SARIF report:" in capsys.readouterr().out


def test_central_workflow_baseline_normalizes_transition_and_role_drift(tmp_path):
    baseline = {
        "version": 1,
        "state_field": "status",
        "states": ["draft", "submitted", "approved"],
        "transitions": [
            {"operation": "submit", "from": "draft", "to": "submitted", "roles": ["customer"]},
            {"operation": "approve", "from": "submitted", "to": "approved", "roles": ["approver"]},
        ],
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["transitions"][0]["roles"].append("guest")
    current["transitions"].append({"operation": "reopen", "from": "approved", "to": "draft",
                                   "roles": ["guest"]})
    _write(tmp_path / "workflow-current.json", current)
    _write(tmp_path / "workflow-baseline.json", baseline)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "workflow": "workflow-current.json",
        "workflow_baseline": "workflow-baseline.json",
    }})

    result = analyze_central_intelligence(str(tmp_path / "central.json"))

    role_finding = next(item for item in result["findings"]
                        if item["code"] == "workflow-policy-transition-role-added")
    transition_finding = next(item for item in result["findings"]
                              if item["code"] == "workflow-policy-transition-added")
    assert role_finding["severity"] == "error"
    assert role_finding["impact"] == "security-regression"
    assert role_finding["protocol_scope"] == "workflow-policy"
    assert role_finding["operation"] == "submit"
    assert role_finding["role"] == "guest"
    assert transition_finding["operation"] == "reopen"
    assert transition_finding["from_state"] == "approved"
    assert transition_finding["to_state"] == "draft"
    assert result["summary"]["by_severity"]["error"] == 2


def test_central_rejects_orphaned_workflow_baseline(tmp_path):
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "workflow_baseline": "baseline.json",
    }})
    try:
        analyze_central_intelligence(str(tmp_path / "central.json"))
    except ValueError as exc:
        assert "workflow_baseline requires workflow" in str(exc)
    else:
        raise AssertionError("workflow baseline must require its current workflow input")


def test_central_cli_exports_workflow_policy_drift_to_json_html_and_sarif(tmp_path, capsys):
    import api_sentinel

    baseline = {
        "version": 1,
        "states": ["draft", "approved"],
        "transitions": [{"operation": "approve", "from": "draft", "to": "approved",
                         "roles": ["approver"]}],
        "observations": [],
    }
    current = json.loads(json.dumps(baseline))
    current["transitions"][0]["roles"].append("guest")
    _write(tmp_path / "workflow-current.json", current)
    _write(tmp_path / "workflow-baseline.json", baseline)
    config = tmp_path / "central.json"
    _write(config, {"version": 1, "inputs": {
        "workflow": "workflow-current.json",
        "workflow_baseline": "workflow-baseline.json",
    }})
    json_output = tmp_path / "central-output.json"
    html_output = tmp_path / "central-output.html"
    sarif_output = tmp_path / "central-output.sarif"

    code = api_sentinel.cli([
        "--central-audit", str(config), "--central-output", str(json_output),
        "--central-html-output", str(html_output), "--central-sarif-output", str(sarif_output),
    ])

    assert code == api_sentinel.EXIT_UNDETERMINED
    json_report = json.loads(json_output.read_text(encoding="utf-8"))
    drift = next(item for item in json_report["findings"]
                 if item["code"] == "workflow-policy-transition-role-added")
    assert drift["severity"] == "error"
    assert drift["protocol_scope"] == "workflow-policy"
    assert "workflow-policy-transition-role-added" in html_output.read_text(encoding="utf-8")
    sarif = json.loads(sarif_output.read_text(encoding="utf-8"))
    sarif_drift = next(item for item in sarif["runs"][0]["results"]
                       if item["properties"]["source_code"] ==
                       "workflow-policy-transition-role-added")
    assert sarif_drift["level"] == "error"
    assert sarif_drift["properties"]["protocol_scope"] == "workflow-policy"
    assert "Central Intelligence SARIF report:" in capsys.readouterr().out


def test_central_normalizes_graphql_directive_baseline_changes(tmp_path):
    (tmp_path / "current.graphql").write_text(
        "directive @auth(role: String!) on FIELD_DEFINITION type Query { ping: String }",
        encoding="utf-8")
    (tmp_path / "baseline.graphql").write_text(
        "directive @auth(role: String) on FIELD_DEFINITION | OBJECT type Query { ping: String }",
        encoding="utf-8")
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "graphql": "current.graphql", "graphql_baseline": "baseline.graphql",
    }})

    report = analyze_central_intelligence(str(tmp_path / "central.json"))
    finding = next(item for item in report["findings"]
                   if item["code"] == "graphql-compatibility-directive-location-removed")
    assert finding["engine"] == "graphql"
    assert finding["severity"] == "error"
    assert finding["graphql_directive"] == "auth"
    assert finding["graphql_location"] == "OBJECT"
    required = next(item for item in report["findings"]
                   if item["code"] == "graphql-compatibility-directive-argument-made-required")
    assert required["graphql_argument"] == "role"


def test_central_redacts_policy_declared_custom_sensitive_paths_from_findings_and_state_diffs(tmp_path):
    """Custom field sensitivity must survive into unified output, including downgraded baselines."""
    from central_intelligence import render_central_html, render_central_sarif
    from state_diff_engine import diff_resource_state

    marker = "customer_reference_marker_947"
    field_path = f"/profile/{marker}"
    current_fields = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["owner"]},
                       {"name": "reader", "roles": ["reader"]}],
        "resources": [{"id": "doc-1"}],
        # The current policy downgrades this field, but the previous policy
        # classified it as secret. Central output must honor both snapshots.
        "fields": [{"path": field_path, "sensitivity": "public", "read_roles": ["owner"],
                    "redact_path": False}],
        "observations": [{"principal": "reader", "resource": "doc-1", "action": "read",
                          "field": field_path, "outcome": "allow", "test_run_id": "run-1"}],
    }
    baseline_fields = json.loads(json.dumps(current_fields))
    baseline_fields["fields"][0]["sensitivity"] = "secret"
    baseline_fields["fields"][0]["redact_path"] = True
    workflow = {
        "version": 1,
        "states": ["pending", "approved"],
        "transitions": [{"operation": "update", "from": "pending", "to": "approved",
                         "roles": ["owner"]}],
        "observations": [{
            "resource_id": "doc-1", "principal": "reader", "role": "reader",
            "operation": "update", "from": "pending", "to": "approved",
            "outcome": "applied", "test_run_id": "run-1",
            "state_diff": diff_resource_state(
                {"profile": {marker: {"value": "before-secret"}}, "status": "pending"},
                {"profile": {marker: {"value": "after-secret"}}, "status": "approved"}),
        }],
    }
    _write(tmp_path / "fields-current.json", current_fields)
    _write(tmp_path / "fields-baseline.json", baseline_fields)
    _write(tmp_path / "workflow.json", workflow)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "field_authorization": "fields-current.json",
        "field_authorization_baseline": "fields-baseline.json",
        "workflow": "workflow.json",
    }})

    result = analyze_central_intelligence(str(tmp_path / "central.json"))
    serialized = json.dumps(result, sort_keys=True)
    assert marker not in serialized
    assert field_path not in serialized
    assert "before-secret" not in serialized
    assert "after-secret" not in serialized
    assert result["evidence_summary"]["invalid_state_diffs"] == 0
    assert result["evidence_summary"]["policy_sensitive_state_diffs_omitted"] == 1
    field_findings = [item for item in result["findings"] if item["engine"] == "field_authorization"]
    assert field_findings
    assert all("field" not in item and "location" not in item for item in field_findings)

    html_report = render_central_html(result)
    sarif_report = json.dumps(render_central_sarif(result, "0.47.52"), sort_keys=True)
    assert marker not in html_report
    assert marker not in sarif_report


def test_central_policy_redaction_rejects_ancestor_diff_paths():
    from central_intelligence import _safe_state_diff

    value = {
        "complete": True,
        "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                    "modified": 1, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/profile", "change": "modified",
                     "before_type": "object", "after_type": "object"}],
    }
    assert _safe_state_diff(value, {"/profile/private_marker"}) is None


def test_central_honors_current_catalog_redact_path_without_baseline(tmp_path):
    from state_diff_engine import diff_resource_state

    marker = "custom_ref_current_only_582"
    field_doc = {
        "version": 1,
        "principals": [{"name": "owner", "roles": ["owner"]},
                       {"name": "reader", "roles": ["reader"]}],
        "resources": [{"id": "doc-2"}],
        "fields": [{"path": f"/profile/{marker}", "sensitivity": "internal",
                    "read_roles": ["owner"], "redact_path": True}],
        "observations": [],
    }
    workflow_doc = {
        "version": 1, "states": ["a", "b"],
        "transitions": [{"operation": "advance", "from": "a", "to": "b", "roles": ["owner"]}],
        "observations": [{
            "resource_id": "doc-2", "principal": "reader", "role": "reader",
            "operation": "advance", "from": "a", "to": "b", "outcome": "applied",
            "state_diff": diff_resource_state(
                {"profile": {marker: {"value": 1}}, "state": "a"},
                {"profile": {marker: {"value": 2}}, "state": "b"}),
        }],
    }
    _write(tmp_path / "fields.json", field_doc)
    _write(tmp_path / "workflow.json", workflow_doc)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "field_authorization": "fields.json", "workflow": "workflow.json"}})

    result = analyze_central_intelligence(str(tmp_path / "central.json"))
    assert marker not in json.dumps(result, sort_keys=True)
    assert result["evidence_summary"]["invalid_state_diffs"] == 0
    assert result["evidence_summary"]["policy_sensitive_state_diffs_omitted"] == 1


def test_central_does_not_count_malformed_policy_path_diff_as_redaction(tmp_path, monkeypatch):
    import central_intelligence

    marker = "malformed_policy_marker_291"
    path = f"/profile/{marker}"
    reports = {
        "field_authorization": {
            "findings": [],
            "field_inventory": [{"path": path, "redact_path": True}],
        },
        "workflow": {"findings": [{
            "code": "workflow-evidence", "severity": "warning",
            # This is malformed: it intentionally lacks complete/summary and the
            # required before/after type metadata. It must not be counted as a
            # valid diff withheld by the field-path redaction policy.
            "state_diff": {"changes": [{"path": path}]},
        }]},
    }
    for engine, report in reports.items():
        monkeypatch.setitem(central_intelligence._ENGINE_ANALYZERS, engine,
                            lambda _path, value=report: value)
    _write(tmp_path / "central.json", {"version": 1, "inputs": {
        "field_authorization": "fields.json", "workflow": "workflow.json"}})

    result = central_intelligence.analyze_central_intelligence(str(tmp_path / "central.json"))

    assert result["evidence_summary"]["invalid_state_diffs"] == 1
    assert result["evidence_summary"]["policy_sensitive_state_diffs_omitted"] == 0
    assert marker not in json.dumps(result, sort_keys=True)
