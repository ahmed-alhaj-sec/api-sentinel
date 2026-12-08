from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import api_sentinel as sentinel  # noqa: E402
import workflow_intelligence as workflow  # noqa: E402


def document():
    return {
        "version": 1,
        "states": ["draft", "submitted", "approved", "completed"],
        "transitions": [
            {"operation": "submit", "from": "draft", "to": "submitted", "roles": ["customer"]},
            {"operation": "approve", "from": "submitted", "to": "approved", "roles": ["approver"]},
            {"operation": "complete", "from": "approved", "to": "completed", "roles": ["operator"]},
        ],
        "observations": [
            {"resource_id": "order-1", "principal": "alice", "role": "customer",
             "operation": "submit", "from": "draft", "to": "submitted", "outcome": "applied"},
            {"resource_id": "order-1", "principal": "bob", "role": "customer",
             "operation": "approve", "from": "submitted", "to": "approved", "outcome": "applied"},
            {"resource_id": "order-2", "principal": "carol", "role": "customer",
             "operation": "approve", "from": "submitted", "to": "submitted", "outcome": "denied"},
        ],
    }


def write_doc(tmp_path, doc):
    path = tmp_path / "workflow.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


def test_detects_applied_transition_by_unauthorized_role():
    result = workflow.analyze_workflow_document(document())
    assert result["summary"]["valid_transitions"] == 1
    assert result["summary"]["confirmed_violations"] == 1
    assert result["findings"][0]["code"] == "workflow-role-violation"
    assert result["findings"][0]["status"] == "confirmed"


def test_allowed_transitions_are_not_reported_as_violations():
    doc = document()
    doc["observations"] = [doc["observations"][0]]
    result = workflow.analyze_workflow_document(doc)
    assert result["summary"]["valid_transitions"] == 1
    assert result["summary"]["confirmed_violations"] == 0
    assert result["findings"] == []
    assert result["observations"][0]["role"] == "customer"


def test_detects_undeclared_target_state_for_an_allowed_operation():
    doc = document()
    doc["observations"] = [{
        "resource_id": "order-3", "principal": "alice", "role": "approver",
        "operation": "approve", "from": "submitted", "to": "completed", "outcome": "applied",
    }]
    result = workflow.analyze_workflow_document(doc)
    assert result["summary"]["confirmed_violations"] == 1
    assert result["findings"][0]["code"] == "unexpected-workflow-state"


def test_denied_operation_that_did_not_change_state_is_not_a_vulnerability():
    doc = document()
    doc["observations"] = [doc["observations"][2]]
    result = workflow.analyze_workflow_document(doc)
    assert result["summary"]["confirmed_violations"] == 0
    assert result["findings"] == []
    assert result["observations"][0]["result"] == "denied-as-expected"


def test_permitted_transition_denied_by_application_is_review_only():
    doc = document()
    doc["observations"] = [{
        "resource_id": "order-4", "principal": "alice", "role": "customer",
        "operation": "submit", "from": "draft", "to": "draft", "outcome": "denied",
    }]
    result = workflow.analyze_workflow_document(doc)
    assert result["summary"]["unexpected_denials"] == 1
    assert result["findings"][0]["code"] == "unexpected-workflow-denial"
    assert result["findings"][0]["status"] == "review"


def test_unknown_outcome_and_observation_gap_are_inconclusive():
    doc = document()
    doc["observations"] = [
        {"resource_id": "order-5", "principal": "alice", "role": "customer",
         "operation": "submit", "from": "draft", "to": "submitted", "outcome": "applied"},
        {"resource_id": "order-5", "principal": "bob", "role": "customer",
         "operation": "approve", "from": "draft", "to": "approved", "outcome": "unknown"},
    ]
    result = workflow.analyze_workflow_document(doc)
    assert result["summary"]["inconclusive"] == 2
    assert any(item["code"] == "workflow-observation-gap" for item in result["findings"])


def test_denied_response_with_changed_state_is_only_suspected():
    doc = document()
    doc["observations"] = [{
        "resource_id": "order-6", "principal": "bob", "role": "customer",
        "operation": "approve", "from": "submitted", "to": "approved", "outcome": "denied",
    }]
    result = workflow.analyze_workflow_document(doc)
    assert result["summary"]["suspected_state_changes"] == 1
    assert result["summary"]["confirmed_violations"] == 0


def test_rejects_unknown_policy_keys_and_undeclared_states():
    doc = document()
    doc["unexpected"] = True
    with pytest.raises(ValueError, match="unknown workflow document key"):
        workflow.analyze_workflow_document(doc)

    doc = document()
    doc["version"] = True
    with pytest.raises(ValueError, match="integer 1"):
        workflow.analyze_workflow_document(doc)

    doc = document()
    doc["transitions"][0]["to"] = "missing"
    with pytest.raises(ValueError, match="undeclared state"):
        workflow.analyze_workflow_document(doc)


def test_rejects_duplicate_json_keys(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"version":1,"version":1}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        workflow.load_workflow_document(str(path))


def test_cli_writes_report_and_returns_policy_failure(tmp_path):
    source = write_doc(tmp_path, document())
    output = tmp_path / "workflow-report.json"
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = sentinel.cli(["--workflow-audit", source, "--workflow-output", str(output)])
    assert code == sentinel.EXIT_POLICY
    assert "confirmed violations=1" in stdout.getvalue()
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["summary"]["confirmed_violations"] == 1


def test_cli_rejects_output_without_input():
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = sentinel.cli(["--workflow-output", "unused.json"])
    assert code == sentinel.EXIT_CONFIG
    assert "--workflow-output requires --workflow-audit" in stderr.getvalue()


def test_cli_rejects_workflow_analysis_mixed_with_ci_evaluation(tmp_path):
    source = write_doc(tmp_path, document())
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = sentinel.cli(["--workflow-audit", source, "--ci-evaluate", "unused-report.json"])
    assert code == sentinel.EXIT_CONFIG
    assert "CI report evaluation is offline and cannot be combined" in stderr.getvalue()


def test_extracts_nested_workflow_state_without_coercing_objects():
    assert workflow.extract_workflow_state(
        {"data": {"order": {"status": "submitted"}}}, "data.order.status") == "submitted"
    assert workflow.extract_workflow_state({"status": True}, "status") is None
    assert workflow.extract_workflow_state({"data": {}}, "data.status") is None


def test_live_policy_requires_state_field_and_no_manual_observations():
    policy = {
        "version": 1,
        "state_field": "data.status",
        "states": ["draft", "submitted"],
        "transitions": [
            {"operation": "submit", "from": "draft", "to": "submitted", "roles": ["customer"]}
        ],
    }
    assert workflow.validate_live_workflow_policy(policy)["state_field"] == "data.status"
    with pytest.raises(ValueError, match="state_field"):
        workflow.validate_live_workflow_policy({key: value for key, value in policy.items()
                                                if key != "state_field"})
    with pytest.raises(ValueError, match="pre-recorded observations"):
        workflow.validate_live_workflow_policy({**policy, "observations": document()["observations"]})


def test_live_observation_can_report_a_state_not_listed_in_policy():
    doc = {
        "version": 1,
        "states": ["draft", "submitted"],
        "transitions": [
            {"operation": "submit", "from": "draft", "to": "submitted", "roles": ["customer"]}
        ],
        "observations": [{
            "resource_id": "order-7", "principal": "alice", "roles": ["approver"],
            "operation": "submit", "from": "draft", "to": "approved", "outcome": "applied",
        }],
    }
    with pytest.raises(ValueError, match="undeclared state"):
        workflow.analyze_workflow_document(doc)
    result = workflow.analyze_workflow_document(doc, allow_unlisted_observation_states=True)
    assert result["summary"]["confirmed_violations"] == 1
    assert result["findings"][0]["code"] == "unexpected-workflow-state"


def test_multiple_roles_are_supported_for_one_observation():
    doc = {
        "version": 1,
        "states": ["draft", "submitted"],
        "transitions": [
            {"operation": "submit", "from": "draft", "to": "submitted", "roles": ["customer"]}
        ],
        "observations": [{
            "resource_id": "order-8", "principal": "alice", "roles": ["auditor", "customer"],
            "operation": "submit", "from": "draft", "to": "submitted", "outcome": "applied",
        }],
    }
    result = workflow.analyze_workflow_document(doc)
    assert result["summary"]["valid_transitions"] == 1
    assert "role" not in result["observations"][0]
    assert result["observations"][0]["roles"] == ["auditor", "customer"]


def _state_diff(changes=None, *, complete=True):
    changes = changes or []
    changed = len(changes)
    return {
        "complete": complete,
        "summary": {
            "changed_paths": changed,
            "added": 0,
            "removed": 0,
            "modified": changed,
            "type_changed": 0,
            "truncated": not complete,
        },
        "changes": changes,
    }


def test_declared_idempotent_operation_accepts_replay_with_complete_no_change_evidence():
    doc = document()
    doc["idempotent_operations"] = ["submit"]
    doc["observations"] = [
        {
            "resource_id": "order-20", "principal": "alice", "role": "customer",
            "operation": "submit", "from": "draft", "to": "submitted", "outcome": "applied",
            "idempotency_key": "retry-secret-value",
            "state_diff": _state_diff([{
                "path": "/status", "change": "modified",
                "before_type": "string", "after_type": "string",
            }]),
        },
        {
            "resource_id": "order-20", "principal": "alice", "role": "customer",
            "operation": "submit", "from": "submitted", "to": "submitted", "outcome": "applied",
            "idempotency_key": "retry-secret-value",
            "state_diff": _state_diff(),
        },
    ]

    result = workflow.analyze_workflow_document(doc)

    assert result["summary"]["confirmed_violations"] == 0
    assert result["summary"]["idempotency"] == {
        "configured_operations": 1,
        "observations": 2,
        "replays": 1,
        "verified_replays": 1,
        "violations": 0,
        "inconclusive_replays": 0,
        "missing_keys": 0,
        "operations_without_replays": 0,
    }
    assert result["observations"][1]["result"] == "idempotent-replay-no-state-change"
    assert result["observations"][1]["idempotency_status"] == "replay-no-observed-change"
    assert "retry-secret-value" not in json.dumps(result)


def test_declared_idempotent_operation_detects_second_observed_state_change():
    doc = document()
    doc["idempotent_operations"] = ["submit"]
    doc["transitions"].append({
        "operation": "submit", "from": "submitted", "to": "approved", "roles": ["customer"],
    })
    doc["observations"] = [
        {
            "resource_id": "order-21", "principal": "alice", "role": "customer",
            "operation": "submit", "from": "draft", "to": "submitted", "outcome": "applied",
            "idempotency_key": "retry-21", "state_diff": _state_diff([{
                "path": "/status", "change": "modified",
                "before_type": "string", "after_type": "string",
            }]),
        },
        {
            "resource_id": "order-21", "principal": "alice", "role": "customer",
            "operation": "submit", "from": "submitted", "to": "approved", "outcome": "applied",
            "idempotency_key": "retry-21", "state_diff": _state_diff([{
                "path": "/status", "change": "modified",
                "before_type": "string", "after_type": "string",
            }]),
        },
    ]

    result = workflow.analyze_workflow_document(doc)

    assert result["summary"]["idempotency"]["violations"] == 1
    assert result["summary"]["confirmed_violations"] == 1
    assert any(item["code"] == "workflow-idempotency-violation" for item in result["findings"])
    assert result["observations"][1]["idempotency_status"] == "violation"


def test_idempotency_replay_without_complete_evidence_is_inconclusive():
    doc = document()
    doc["idempotent_operations"] = ["submit"]
    doc["observations"] = [
        {
            "resource_id": "order-22", "principal": "alice", "role": "customer",
            "operation": "submit", "from": "draft", "to": "submitted", "outcome": "applied",
            "idempotency_key": "retry-22",
        },
        {
            "resource_id": "order-22", "principal": "alice", "role": "customer",
            "operation": "submit", "from": "submitted", "to": "submitted", "outcome": "applied",
            "idempotency_key": "retry-22",
        },
    ]

    result = workflow.analyze_workflow_document(doc)

    assert result["summary"]["idempotency"]["inconclusive_replays"] == 1
    assert result["summary"]["confirmed_violations"] == 0
    assert any(item["code"] == "workflow-idempotency-inconclusive" for item in result["findings"])


def test_idempotent_operation_without_key_is_counted_as_not_tested():
    doc = document()
    doc["idempotent_operations"] = ["submit"]
    doc["observations"] = [document()["observations"][0]]

    result = workflow.analyze_workflow_document(doc)

    assert result["summary"]["idempotency"]["missing_keys"] == 1
    assert result["observations"][0]["idempotency_status"] == "missing-key"


def test_included_idempotency_example_is_clean_and_redacts_the_key():
    example = ROOT / "examples" / "workflow-idempotency-audit.json"
    result = workflow.analyze_workflow(str(example))

    assert result["summary"]["confirmed_violations"] == 0
    assert result["summary"]["idempotency"]["verified_replays"] == 1
    assert result["summary"]["idempotency"]["operations_without_replays"] == 0
    assert "example-retry-key-001" not in json.dumps(result)


def test_idempotency_configuration_rejects_unknown_operations_and_unconfigured_keys():
    doc = document()
    doc["idempotent_operations"] = ["missing-operation"]
    with pytest.raises(ValueError, match="undeclared operation"):
        workflow.analyze_workflow_document(doc)

    doc = document()
    doc["observations"] = [{**doc["observations"][0], "idempotency_key": "key-1"}]
    with pytest.raises(ValueError, match="requires the operation to be listed"):
        workflow.analyze_workflow_document(doc)


def test_capture_uses_only_owner_verified_state_changes():
    identity = sentinel.Identity("approver", {"Authorization": "test-token"}, [], roles=["approver"])
    observations = []
    before = {"status": "submitted"}
    operation_response = sentinel.ResponseFP(403, 1.0, 0, "application/json", 0.0, [], {}, "", body="{}")
    after_response = sentinel.ResponseFP(
        200, 1.0, 20, "application/json", 0.0, [], {}, "",
        body='{"status":"approved"}',
    )
    sentinel._capture_workflow_observation(
        "order-9", identity, "approve", before, operation_response, after_response,
        "status", observations)
    assert len(observations) == 1
    observation = observations[0]
    assert {key: observation[key] for key in (
        "resource_id", "principal", "roles", "operation", "from", "to", "outcome"
    )} == {
        "resource_id": "order-9", "principal": "approver", "roles": ["approver"],
        "operation": "approve", "from": "submitted", "to": "approved", "outcome": "denied",
    }
    assert observation["state_diff"]["changes"] == [{
        "path": "/status", "change": "modified", "before_type": "string", "after_type": "string"
    }]
    analyzed = workflow.analyze_workflow_document({
        "version": 1,
        "states": ["submitted", "approved"],
        "transitions": [
            {"operation": "approve", "from": "submitted", "to": "approved", "roles": ["approver"]}
        ],
        "observations": observations,
    })
    assert analyzed["summary"]["suspected_state_changes"] == 1


def test_stateful_flow_feeds_workflow_engine_without_manual_observations(monkeypatch):
    action = sentinel.PostAction(
        name="approve",
        url="https://api.example.test/orders/{id}/approve",
        body={"decision": "approve"},
        expect={"status": "approved"},
    )
    owner = sentinel.Identity("owner", {"Authorization": "owner-token"}, [], roles=["customer"])
    actor = sentinel.Identity("approver", {"Authorization": "approver-token"}, [], roles=["approver"])
    observations = []
    trail = []

    def response(status, body=None):
        raw = "" if body is None else json.dumps(body)
        return sentinel.ResponseFP(status, 1.0, len(raw), "application/json", 0.0, [], {}, "", body=raw)

    responses = iter([
        response(201, {"id": "order-10"}),
        response(200, {"id": "order-10", "status": "pending", "total": 0.01}),
        response(200, {"accepted": True}),
        response(200, {"id": "order-10", "status": "approved", "total": 0.01}),
        response(200, {"id": "order-10", "status": "approved", "total": 0.01}),
        response(200, {"id": "order-10", "status": "approved", "total": 0.01}),
        response(204),
        response(404),
    ])

    monkeypatch.setattr(sentinel, "_attempts", lambda *args: [(action, action.url)])
    monkeypatch.setattr(sentinel, "request", lambda *args, **kwargs: next(responses))
    sentinel.run_stateful_flow(
        "https://api.example.test/orders",
        "https://api.example.test/orders/{id}",
        [owner, actor],
        {"status": "pending"},
        2.0,
        allow_destructive=True,
        log=trail,
        recheck=True,
        actions=[action],
        workflow_state_field="status",
        workflow_observations=observations,
    )

    assert len(observations) == 1
    observation = observations[0]
    assert {key: observation[key] for key in (
        "resource_id", "principal", "roles", "operation", "from", "to", "outcome"
    )} == {
        "resource_id": "order-10",
        "principal": "approver",
        "roles": ["approver"],
        "operation": "approve",
        "from": "pending",
        "to": "approved",
        "outcome": "applied",
    }
    assert {item["path"] for item in observation["state_diff"]["changes"]} == {"/status"}
    policy = {
        "version": 1,
        "state_field": "status",
        "states": ["pending", "approved"],
        "transitions": [
            {"operation": "approve", "from": "pending", "to": "approved", "roles": ["approver"]}
        ],
        "observations": observations,
    }
    analyzed = workflow.analyze_workflow_document(policy, allow_unlisted_observation_states=True)
    assert analyzed["summary"]["valid_transitions"] == 1
    assert analyzed["summary"]["confirmed_violations"] == 0



def test_state_diff_is_preserved_in_workflow_results_and_findings():
    doc = document()
    doc["observations"] = [doc["observations"][1]]
    doc["observations"][0]["state_diff"] = {
        "complete": True,
        "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                    "modified": 1, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/status", "change": "modified",
                     "before_type": "string", "after_type": "string"}],
    }
    result = workflow.analyze_workflow_document(doc)
    assert result["observations"][0]["state_diff"]["summary"]["changed_paths"] == 1
    assert result["findings"][0]["state_diff"]["changes"][0]["path"] == "/status"


def test_workflow_rejects_semantically_inconsistent_state_diff_types():
    doc = document()
    doc["observations"] = [dict(doc["observations"][0], state_diff={
        "complete": True,
        "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                    "modified": 1, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/status", "change": "modified",
                     "before_type": "string", "after_type": "integer"}],
    })]
    with pytest.raises(ValueError, match="inconsistent change and before/after types"):
        workflow.analyze_workflow_document(doc)


def test_state_diff_rejects_summary_counts_that_contradict_change_entries():
    doc = document()
    doc["observations"] = [{
        "resource_id": "order-31", "principal": "alice", "role": "customer",
        "operation": "submit", "from": "draft", "to": "submitted", "outcome": "applied",
        "state_diff": {
            "complete": True,
            "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                        "modified": 0, "type_changed": 0, "truncated": False},
            "changes": [{"path": "/status", "change": "modified",
                         "before_type": "string", "after_type": "string"}],
        },
    }]
    with pytest.raises(ValueError, match="summary.modified does not match"):
        workflow.analyze_workflow_document(doc)


def test_idempotency_replay_cannot_be_verified_from_a_contradictory_empty_diff():
    doc = document()
    doc["idempotent_operations"] = ["submit"]
    doc["observations"] = [
        {"resource_id": "order-32", "principal": "alice", "role": "customer",
         "operation": "submit", "from": "draft", "to": "submitted", "outcome": "applied",
         "idempotency_key": "retry-32", "state_diff": _state_diff([{
             "path": "/status", "change": "modified",
             "before_type": "string", "after_type": "string",
         }])},
        {"resource_id": "order-32", "principal": "alice", "role": "customer",
         "operation": "submit", "from": "submitted", "to": "submitted", "outcome": "applied",
         "idempotency_key": "retry-32",
         "state_diff": {"complete": True,
                        "summary": {"changed_paths": 0, "added": 0, "removed": 0,
                                    "modified": 1, "type_changed": 0, "truncated": False},
                        "changes": []}},
    ]
    with pytest.raises(ValueError, match="summary.modified does not match"):
        workflow.analyze_workflow_document(doc)


def test_state_diff_input_is_validated():
    doc = document()
    doc["observations"] = [doc["observations"][0]]
    doc["observations"][0]["state_diff"] = {
        "complete": True,
        "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                    "modified": 1, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/status", "change": "modified",
                     "before_type": "string", "after_type": "string", "before_value": "pending"}],
    }
    with pytest.raises(ValueError, match="invalid fields"):
        workflow.analyze_workflow_document(doc)

def test_live_workflow_policy_requires_stateful_mode():
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = sentinel.cli(["--yes-i-am-authorized", "--workflow-policy", "policy.json"])
    assert code == sentinel.EXIT_CONFIG
    assert "--workflow-policy requires --stateful" in stderr.getvalue()


def test_live_workflow_policy_refuses_idempotency_replay_configuration():
    policy = {
        "version": 1,
        "state_field": "status",
        "states": ["draft", "submitted"],
        "transitions": [
            {"operation": "submit", "from": "draft", "to": "submitted", "roles": ["customer"]}
        ],
        "idempotent_operations": ["submit"],
    }
    with pytest.raises(ValueError, match="does not replay writes"):
        workflow.validate_live_workflow_policy(policy)


def test_workflow_cli_requests_review_when_idempotent_operation_has_no_replay(tmp_path):
    doc = document()
    doc["idempotent_operations"] = ["submit"]
    doc["observations"] = [{**document()["observations"][0], "idempotency_key": "one-use-only"}]
    source = write_doc(tmp_path, doc)
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = sentinel.cli(["--workflow-audit", source])
    assert code == sentinel.EXIT_UNDETERMINED
    assert "operations-without-replays=1" in stdout.getvalue()


def test_state_diff_validation_rejects_unhashable_change_kind():
    doc = document()
    doc["observations"] = [doc["observations"][0]]
    doc["observations"][0]["state_diff"] = {
        "complete": True,
        "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                    "modified": 1, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/status", "change": ["modified"],
                     "before_type": "string", "after_type": "string"}],
    }
    with pytest.raises(ValueError, match="change is invalid"):
        workflow.analyze_workflow_document(doc)



def test_workflow_cli_returns_human_review_code_for_suspected_state_change(tmp_path):
    doc = document()
    doc["observations"] = [{
        "resource_id": "order-1", "principal": "alice", "role": "customer",
        "operation": "submit", "from": "draft", "to": "submitted", "outcome": "denied",
    }]
    path = write_doc(tmp_path, doc)
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = sentinel.cli(["--workflow-audit", str(path)])
    assert code == sentinel.EXIT_UNDETERMINED
    assert "suspected=1" in stdout.getvalue()


def test_idempotency_keys_are_scoped_to_principal_and_resource():
    doc = document()
    doc["idempotent_operations"] = ["submit"]
    base = {
        "resource_id": "order-30", "principal": "alice", "role": "customer",
        "operation": "submit", "from": "draft", "to": "draft", "outcome": "applied",
        "idempotency_key": "shared-key",
        "state_diff": _state_diff(),
    }
    doc["observations"] = [
        {**base},
        {**base, "resource_id": "order-31"},
        {**base, "principal": "bob"},
    ]

    result = workflow.analyze_workflow_document(doc)

    assert result["summary"]["idempotency"]["replays"] == 0
    assert result["summary"]["idempotency"]["operations_without_replays"] == 1
    assert all(item["idempotency_status"] == "first-use" for item in result["observations"])


def test_test_run_id_isolates_resource_sequences_without_changing_default_behavior():
    doc = document()
    first = {
        "resource_id": "order-run", "principal": "alice", "role": "customer",
        "operation": "submit", "from": "draft", "to": "submitted", "outcome": "applied",
        "test_run_id": "run-one",
    }
    second_run = {
        **first, "principal": "bob", "from": "draft", "to": "submitted",
        "test_run_id": "run-two",
    }
    doc["observations"] = [first, second_run]

    result = workflow.analyze_workflow_document(doc)

    assert not any(item["code"] == "workflow-observation-gap" for item in result["findings"])
    assert [item["test_run_id"] for item in result["observations"]] == ["run-one", "run-two"]


def test_idempotency_keys_are_scoped_to_test_run():
    doc = document()
    doc["idempotent_operations"] = ["submit"]
    base = {
        "resource_id": "order-run", "principal": "alice", "role": "customer",
        "operation": "submit", "from": "draft", "to": "draft", "outcome": "applied",
        "idempotency_key": "same-key", "state_diff": _state_diff(),
    }
    doc["observations"] = [
        {**base, "test_run_id": "run-one"},
        {**base, "test_run_id": "run-two"},
    ]

    result = workflow.analyze_workflow_document(doc)

    assert result["summary"]["idempotency"]["replays"] == 0
    assert [item["idempotency_status"] for item in result["observations"]] == ["first-use", "first-use"]


def test_explicit_default_run_id_is_distinct_from_unscoped_workflow_observations():
    doc = document()
    base = {
        "resource_id": "order-default", "principal": "alice", "role": "customer",
        "operation": "submit", "from": "draft", "to": "submitted", "outcome": "applied",
    }
    doc["observations"] = [{**base}, {**base, "test_run_id": "default"}]

    result = workflow.analyze_workflow_document(doc)

    assert "test_run_id" not in result["observations"][0]
    assert result["observations"][1]["test_run_id"] == "default"


def test_test_run_id_is_bounded_and_non_empty():
    doc = document()
    doc["observations"] = [{**doc["observations"][0], "test_run_id": " "}]
    with pytest.raises(ValueError, match="test_run_id must be a non-empty string"):
        workflow.analyze_workflow_document(doc)

    doc["observations"] = [{**doc["observations"][0], "test_run_id": "x" * 129}]
    with pytest.raises(ValueError, match="test_run_id must be a non-empty string"):
        workflow.analyze_workflow_document(doc)


@pytest.mark.parametrize("path", [
    "/password", "/profile/email", "/nested/api_key", "/a~1secret",
    "/malformed~2escape", "/trailing~", "/control\ncharacter",
])
def test_workflow_rejects_sensitive_or_malformed_external_state_diff_paths(path):
    doc = document()
    doc["observations"] = [dict(document()["observations"][0], state_diff=_state_diff([{
        "path": path, "change": "modified",
        "before_type": "string", "after_type": "string",
    }]))]
    with pytest.raises(ValueError, match="privacy-preserving JSON pointer"):
        workflow.analyze_workflow_document(doc)


def test_workflow_rejects_truncated_marker_inside_complete_state_diff():
    doc = document()
    doc["observations"] = [dict(document()["observations"][0], state_diff={
        "complete": True,
        "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                    "modified": 0, "type_changed": 0, "truncated": False},
        "changes": [{"path": "/", "change": "truncated",
                     "before_type": "object", "after_type": "object"}],
    })]
    with pytest.raises(ValueError, match="cannot be truncated"):
        workflow.analyze_workflow_document(doc)


def test_workflow_rejects_incomplete_state_diff_without_truncation_evidence():
    doc = document()
    doc["observations"] = [dict(document()["observations"][0], state_diff={
        "complete": False,
        "summary": {"changed_paths": 0, "added": 0, "removed": 0,
                    "modified": 0, "type_changed": 0, "truncated": True},
        "changes": [],
    })]
    with pytest.raises(ValueError, match="completeness flag contradicts"):
        workflow.analyze_workflow_document(doc)


def test_workflow_policy_comparison_classifies_transition_and_metadata_drift():
    baseline = {
        "version": 1,
        "state_field": "status",
        "states": ["draft", "submitted", "approved"],
        "transitions": [
            {"operation": "submit", "from": "draft", "to": "submitted", "roles": ["customer"]},
            {"operation": "approve", "from": "submitted", "to": "approved", "roles": ["approver"]},
        ],
        "idempotent_operations": ["submit"],
        "observations": [],
    }
    current = {
        "version": 1,
        "state_field": "data.status",
        "states": ["draft", "submitted", "approved", "completed"],
        "transitions": [
            {"operation": "submit", "from": "draft", "to": "submitted",
             "roles": ["customer", "guest"]},
            {"operation": "approve", "from": "submitted", "to": "approved",
             "roles": ["approver"]},
            {"operation": "complete", "from": "approved", "to": "completed",
             "roles": ["operator"]},
        ],
        "idempotent_operations": [],
        "observations": [],
    }

    result = workflow.compare_workflow_policy_documents(current, baseline)
    changes = {item["change"]: item for item in result["changes"]}

    assert result["summary"] == {
        "changes": 5, "security_regressions": 2, "breaking": 0,
        "review": 2, "non_breaking": 1,
    }
    assert changes["transition-role-added"]["impact"] == "security-regression"
    assert changes["transition-role-added"]["role"] == "guest"
    assert changes["transition-added"]["impact"] == "security-regression"
    assert changes["state-added"]["impact"] == "non-breaking"
    assert changes["state-field-changed"]["impact"] == "review"
    assert changes["idempotent-operation-removed"]["impact"] == "review"


def test_workflow_policy_comparison_classifies_removed_access_as_breaking():
    baseline = {
        "version": 1, "states": ["draft", "approved"],
        "transitions": [{"operation": "approve", "from": "draft", "to": "approved",
                         "roles": ["approver", "admin"]}],
    }
    current = {
        "version": 1, "states": ["draft", "approved"],
        "transitions": [{"operation": "approve", "from": "draft", "to": "approved",
                         "roles": ["approver"]}],
    }
    result = workflow.compare_workflow_policy_documents(current, baseline)
    assert result["summary"]["breaking"] == 1
    assert result["changes"][0]["change"] == "transition-role-removed"
    assert result["changes"][0]["role"] == "admin"


def test_workflow_policy_comparison_escapes_pointer_segments_and_rejects_invalid_policy():
    baseline = {"version": 1, "states": ["draft"],
                "transitions": [{"operation": "move/a", "from": "draft", "to": "draft",
                                 "roles": ["owner"]}]}
    current = {"version": 1, "states": ["draft"],
               "transitions": [{"operation": "move/a", "from": "draft", "to": "draft",
                                "roles": ["owner", "guest/~"]}]}
    result = workflow.compare_workflow_policy_documents(current, baseline)
    assert result["changes"][0]["path"].endswith("/guest~1~0")

    invalid = dict(current)
    invalid["unexpected"] = True
    with pytest.raises(ValueError, match="current workflow policy is invalid"):
        workflow.compare_workflow_policy_documents(invalid, baseline)


def test_capture_treats_valid_json_null_as_a_present_resource_value():
    identity = sentinel.Identity("approver", {"Authorization": "test-token"}, [], roles=["approver"])
    observations = []
    operation_response = sentinel.ResponseFP(200, 1.0, 0, "application/json", 0.0, [], {}, "", body="{}")
    after_response = sentinel.ResponseFP(
        200, 1.0, 4, "application/json", 0.0, [], {}, "", body="null")
    sentinel._capture_workflow_observation(
        "order-10", identity, "approve", {"status": "submitted"}, operation_response,
        after_response, "status", observations)
    diff = observations[0]["state_diff"]
    assert diff["complete"] is True
    assert diff["changes"] == [{
        "path": "/", "change": "type_changed",
        "before_type": "object", "after_type": "null",
    }]
    assert observations[0]["outcome"] == "unknown"


def test_capture_marks_a_confirmed_404_as_resource_removal():
    identity = sentinel.Identity("approver", {"Authorization": "test-token"}, [], roles=["approver"])
    observations = []
    operation_response = sentinel.ResponseFP(200, 1.0, 0, "application/json", 0.0, [], {}, "", body="{}")
    after_response = sentinel.ResponseFP(404, 1.0, 0, "application/json", 0.0, [], {}, "", body="")
    sentinel._capture_workflow_observation(
        "order-11", identity, "delete", {"id": "order-11", "status": "submitted"},
        operation_response, after_response, "status", observations)
    diff = observations[0]["state_diff"]
    assert diff["complete"] is True
    assert diff["changes"][0]["change"] == "resource_removed"


def test_capture_does_not_compare_failed_owner_read_error_body_as_resource_state():
    identity = sentinel.Identity("approver", {"Authorization": "test-token"}, [], roles=["approver"])
    observations = []
    operation_response = sentinel.ResponseFP(200, 1.0, 0, "application/json", 0.0, [], {}, "", body="{}")
    after_response = sentinel.ResponseFP(
        500, 1.0, 28, "application/json", 0.0, [], {}, "",
        body='{"error":"temporary failure"}')
    sentinel._capture_workflow_observation(
        "order-12", identity, "approve", {"id": "order-12", "status": "submitted"},
        operation_response, after_response, "status", observations)
    diff = observations[0]["state_diff"]
    assert diff["complete"] is False
    assert diff["changes"] == [{
        "path": "/", "change": "truncated",
        "before_type": "object", "after_type": "unsupported",
    }]
    rendered = json.dumps(observations)
    assert "temporary failure" not in rendered and "error" not in rendered
    assert observations[0]["outcome"] == "unknown"


def test_workflow_preserves_unknown_read_as_incomplete_value_free_state_diff():
    doc = document()
    doc["observations"] = [{
        **doc["observations"][0],
        "from": "draft",
        "to": "unknown",
        "outcome": "unknown",
        "state_diff": {
            "complete": False,
            "summary": {"changed_paths": 1, "added": 0, "removed": 0,
                        "modified": 0, "type_changed": 0, "truncated": True},
            "changes": [{"path": "/", "change": "truncated",
                         "before_type": "object", "after_type": "unsupported"}],
        },
    }]
    result = workflow.analyze_workflow_document(doc)
    assert result["observations"][0]["state_diff"]["complete"] is False
    assert result["observations"][0]["state_diff"]["changes"][0]["after_type"] == "unsupported"
    assert result["summary"]["inconclusive"] == 1
