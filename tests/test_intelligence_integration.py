from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from field_authorization_intelligence import analyze_field_authorization_document  # noqa: E402
from state_diff_engine import diff_resource_state  # noqa: E402
from workflow_intelligence import analyze_workflow_document  # noqa: E402


def test_field_authz_workflow_and_state_diff_correlate_without_exposing_values():
    """All three engines analyze the same authorized test observation independently."""
    principal = "bob"
    resource = "profile-1"

    before = {
        "status": "draft",
        "role": "member",
        "access_token": "old-secret-token",
        "email": "before@example.test",
    }
    after = {
        "status": "approved",
        "role": "admin",
        "access_token": "new-secret-token",
        "email": "after@example.test",
    }
    state_diff = diff_resource_state(before, after)

    workflow_result = analyze_workflow_document({
        "version": 1,
        "states": ["draft", "approved"],
        "transitions": [
            {"operation": "approve", "from": "draft", "to": "approved", "roles": ["owner"]}
        ],
        "observations": [{
            "resource_id": resource,
            "principal": principal,
            "role": "member",
            "operation": "approve",
            "from": "draft",
            "to": "approved",
            "outcome": "applied",
            "state_diff": state_diff,
        }],
    })

    field_result = analyze_field_authorization_document({
        "version": 1,
        "principals": [
            {"name": principal, "roles": ["member"]},
            {"name": "alice", "roles": ["owner"]},
        ],
        "resources": [{"id": resource}],
        "fields": [
            {"path": "/role", "sensitivity": "sensitive", "read_roles": ["owner"], "read_only": True},
            {"path": "/email", "sensitivity": "personal", "read_roles": ["owner"]},
        ],
        "observations": [
            {"principal": principal, "resource": resource, "action": "update", "field": "/role", "outcome": "allow"},
            {"principal": principal, "resource": resource, "action": "read", "field": "/email", "outcome": "allow"},
        ],
    })

    # Sensitive fields changed too, so the safe diff must disclose incompleteness
    # while retaining the visible non-sensitive paths.
    assert state_diff["complete"] is False
    assert {item["path"] for item in state_diff["changes"]} == {"/status", "/role", "/"}

    workflow_finding = next(item for item in workflow_result["findings"]
                            if item["code"] == "workflow-role-violation")
    assert workflow_finding["resource_id"] == resource
    assert workflow_finding["principal"] == principal
    assert workflow_finding["state_diff"] == state_diff

    field_codes = {item["code"] for item in field_result["findings"]}
    assert "read-only-field-modified" in field_codes
    assert "unauthorized-field-disclosure" in field_codes
    assert all(item["resource"] == resource and item["principal"] == principal
               for item in field_result["findings"])

    # Raw values must never enter either engine's serialized evidence.
    rendered = json.dumps({"workflow": workflow_result, "fields": field_result}, sort_keys=True)
    for secret in ("old-secret-token", "new-secret-token", "before@example.test", "after@example.test"):
        assert secret not in rendered
    assert "access_token" not in rendered
    assert "/email" in rendered  # policy paths are metadata; field values are not emitted


def test_workflow_engine_rejects_malformed_state_diff_from_upstream_engine():
    document = {
        "version": 1,
        "states": ["draft", "approved"],
        "transitions": [
            {"operation": "approve", "from": "draft", "to": "approved", "roles": ["owner"]}
        ],
        "observations": [{
            "resource_id": "profile-1", "principal": "bob", "role": "member",
            "operation": "approve", "from": "draft", "to": "approved", "outcome": "applied",
            "state_diff": {"complete": True, "summary": {}, "changes": []},
        }],
    }
    import pytest
    with pytest.raises(ValueError, match="state_diff.summary"):
        analyze_workflow_document(document)


def test_sensitive_state_change_cannot_be_counted_as_verified_idempotent_replay():
    from workflow_intelligence import analyze_workflow_document

    first_diff = diff_resource_state(
        {"status": "draft", "email": "before@example.test"},
        {"status": "submitted", "email": "before@example.test"},
    )
    replay_diff = diff_resource_state(
        {"status": "submitted", "email": "before@example.test"},
        {"status": "submitted", "email": "after@example.test"},
    )
    assert first_diff["complete"] is True
    assert replay_diff["complete"] is False

    result = analyze_workflow_document({
        "version": 1,
        "states": ["draft", "submitted"],
        "transitions": [{
            "operation": "submit", "from": "draft", "to": "submitted", "roles": ["member"],
        }],
        "idempotent_operations": ["submit"],
        "observations": [
            {
                "resource_id": "order-1", "principal": "alice", "role": "member",
                "operation": "submit", "from": "draft", "to": "submitted", "outcome": "applied",
                "idempotency_key": "key-1", "state_diff": first_diff,
            },
            {
                "resource_id": "order-1", "principal": "alice", "role": "member",
                "operation": "submit", "from": "submitted", "to": "submitted", "outcome": "applied",
                "idempotency_key": "key-1", "state_diff": replay_diff,
            },
        ],
    })
    assert result["summary"]["idempotency"]["verified_replays"] == 0
    assert result["summary"]["idempotency"]["inconclusive_replays"] == 1
    assert any(item["code"] == "workflow-idempotency-inconclusive" for item in result["findings"])
    assert "before@example.test" not in str(result)
    assert "after@example.test" not in str(result)
