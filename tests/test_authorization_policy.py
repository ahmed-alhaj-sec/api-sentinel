from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import api_sentinel as s  # noqa: E402
from authz_matrix.fixtures import CollectionApp, Fixture, OrdersApp, Resp, TenantOrdersApp  # noqa: E402


def make_identities(*, bob_roles=(), bob_principal="91"):
    return [
        s.Identity("alice", {"Authorization": "Bearer alice-token"}, ["1001"],
                   principal_id="42", roles=["user"]),
        s.Identity("bob", {"Authorization": "Bearer bob-token"}, [],
                   principal_id=bob_principal, roles=list(bob_roles)),
    ]


def policy(**overrides):
    values = {
        "owner_field": "user_id",
        "public_field": "visibility",
        "public_values": ("public",),
        "shared_with_field": "shared_with",
        "read_any_roles": ("admin", "support"),
    }
    values.update(overrides)
    return s.AuthorizationPolicy(**values)


def test_policy_denies_cross_identity_read_when_owner_is_verified():
    alice, bob = make_identities()
    assert s.evaluate_authorization_policy(policy(), alice, bob,
                                           {"id": 1001, "user_id": 42}) == (
        "deny", "owner field 'user_id' belongs to another verified principal")


def test_policy_allows_privileged_role():
    alice, support = make_identities(bob_roles=["SUPPORT"])
    decision, reason = s.evaluate_authorization_policy(policy(), alice, support,
                                                       {"id": 1001, "user_id": 42})
    assert decision == "allow" and "support" in reason


def test_policy_allows_public_resource():
    alice, bob = make_identities()
    decision, reason = s.evaluate_authorization_policy(
        policy(), alice, bob, {"id": 1001, "user_id": 42, "visibility": "public"})
    assert decision == "allow" and "public" in reason


def test_policy_allows_resource_shared_with_accessor_principal():
    alice, bob = make_identities()
    decision, reason = s.evaluate_authorization_policy(
        policy(), alice, bob, {"id": 1001, "user_id": 42, "shared_with": ["91"]})
    assert decision == "allow" and "shared_with" in reason


def test_policy_returns_unknown_for_missing_or_contradictory_owner_evidence():
    alice, bob = make_identities()
    assert s.evaluate_authorization_policy(policy(), alice, bob, {"id": 1001})[0] == "unknown"
    assert s.evaluate_authorization_policy(policy(), alice, bob,
                                          {"id": 1001, "user_id": 777})[0] == "unknown"


def test_policy_returns_unknown_for_malformed_shared_with_field():
    alice, bob = make_identities()
    decision, reason = s.evaluate_authorization_policy(
        policy(), alice, bob, {"id": 1001, "user_id": 42, "shared_with": "91"})
    assert decision == "unknown" and "not a list" in reason


def test_policy_allows_matching_scope_and_denies_cross_scope_access():
    alice, bob = make_identities()
    alice.scope_values = {"tenant_id": "north"}
    bob.scope_values = {"tenant_id": "north"}
    tenant_policy = policy(scope_field="tenant_id")
    decision, reason = s.evaluate_authorization_policy(
        tenant_policy, alice, bob, {"id": 1001, "user_id": "42", "tenant_id": "north"})
    assert decision == "allow" and "share the declared scope" in reason

    bob.scope_values = {"tenant_id": "south"}
    decision, reason = s.evaluate_authorization_policy(
        tenant_policy, alice, bob, {"id": 1001, "user_id": "42", "tenant_id": "north"})
    assert decision == "deny" and "outside" in reason


def test_policy_returns_unknown_when_resource_scope_conflicts_with_owner_declaration():
    alice, bob = make_identities()
    alice.scope_values = {"tenant_id": "north"}
    bob.scope_values = {"tenant_id": "south"}
    decision, reason = s.evaluate_authorization_policy(
        policy(scope_field="tenant_id"), alice, bob,
        {"id": 1001, "user_id": "42", "tenant_id": "south"})
    assert decision == "unknown" and "does not match" in reason


def test_policy_returns_unknown_when_scope_evidence_is_missing():
    alice, bob = make_identities()
    alice.scope_values = {"tenant_id": "north"}
    bob.scope_values = {"tenant_id": "south"}
    decision, reason = s.evaluate_authorization_policy(
        policy(scope_field="tenant_id"), alice, bob, {"id": 1001, "user_id": "42"})
    assert decision == "unknown" and "missing or invalid" in reason


def test_policy_suppresses_confirmed_behavior_when_access_is_explicitly_allowed():
    identities = make_identities(bob_roles=["support"])
    with Fixture(OrdersApp({"GET": "allow"})) as fx:
        findings, _ = s.run_authorization_matrix(fx.base + "/orders/{id}", identities,
                                                  "GET", s.OWNER_FIELDS_DEFAULT, 3,
                                                  policy=policy())
    assert not [finding for finding in findings if finding.check in s.BOLA_CHECKS]


def test_policy_keeps_confirmed_behavior_when_access_is_explicitly_denied():
    identities = make_identities()
    with Fixture(OrdersApp({"GET": "allow"})) as fx:
        findings, log = s.run_authorization_matrix(fx.base + "/orders/{id}", identities,
                                                    "GET", s.OWNER_FIELDS_DEFAULT, 3,
                                                    policy=policy())
    confirmed = [finding for finding in findings if finding.check in s.BOLA_CHECKS]
    assert len(confirmed) == 1
    assert any("authorization policy expects this read to be denied" in item
               for item in confirmed[0].evidence)
    assert any(entry.get("policy_decision") == "deny" for entry in log)


def test_policy_downgrades_unverifiable_owner_to_undetermined_not_a_finding():
    identities = make_identities()
    app = OrdersApp({"GET": "allow"}, orders={1001: {"id": 1001, "user_id": 777, "item": "private"}})
    with Fixture(app) as fx:
        findings, _ = s.run_authorization_matrix(fx.base + "/orders/{id}", identities,
                                                  "GET", s.OWNER_FIELDS_DEFAULT, 3,
                                                  policy=policy())
    assert not [finding for finding in findings if finding.check in s.BOLA_CHECKS]
    assert any(finding.check == "authorization-undetermined" for finding in findings)


def test_policy_is_applied_to_the_matching_item_in_a_collection_response():
    identities = make_identities()
    with Fixture(CollectionApp("leaky")) as fx:
        findings, log = s.run_authorization_matrix(fx.base + "/orders", identities,
                                                    "GET", s.OWNER_FIELDS_DEFAULT, 3,
                                                    policy=policy())
    confirmed = [finding for finding in findings if finding.check in s.BOLA_CHECKS]
    assert len(confirmed) == 1
    assert any(entry.get("policy_decision") == "deny" for entry in log)


def test_policy_loader_requires_principal_id_for_every_identity(tmp_path):
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps({"version": 1, "resource": {"owner_field": "user_id"}}),
                           encoding="utf-8")
    identities = make_identities()
    identities[1] = s.replace(identities[1], principal_id=None)
    try:
        s.load_authorization_policy(str(policy_file), identities)
    except s.ConfigError as exc:
        assert "principal_id" in str(exc)
    else:
        raise AssertionError("policy must require stable principal IDs")


def test_policy_loader_requires_scope_value_for_every_identity(tmp_path):
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps({"version": 1, "resource": {
        "owner_field": "user_id", "scope_field": "tenant_id"}}), encoding="utf-8")
    identities = make_identities()
    identities[0].scope_values = {"tenant_id": "north"}
    try:
        s.load_authorization_policy(str(policy_file), identities)
    except s.ConfigError as exc:
        assert "scope_values" in str(exc) and "bob" in str(exc)
    else:
        raise AssertionError("scope policy must require declared scope values for every identity")


def test_identity_loader_reads_scope_values_without_exposing_them_in_summary(tmp_path):
    identity_file = tmp_path / "identities.json"
    identity_file.write_text(json.dumps({"identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer one"}, "principal_id": "42",
         "scope_values": {"tenant_id": "north"}},
        {"name": "bob", "headers": {"Authorization": "Bearer two"}, "principal_id": "91",
         "scope_values": {"tenant_id": "south"}},
    ]}), encoding="utf-8")
    identities = s.load_identities(str(identity_file))
    assert identities[0].scope_values == {"tenant_id": "north"}
    assert identities[1].scope_values == {"tenant_id": "south"}
    summary = s.AuthorizationPolicy(owner_field="user_id", scope_field="tenant_id").summary()
    assert summary["scope_field"] == "tenant_id"
    assert "north" not in json.dumps(summary) and "south" not in json.dumps(summary)


def test_identity_loader_rejects_non_scalar_scope_values(tmp_path):
    identity_file = tmp_path / "identities.json"
    identity_file.write_text(json.dumps({"identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer one"},
         "scope_values": {"tenant_id": ["north"]}},
        {"name": "bob", "headers": {"Authorization": "Bearer two"}},
    ]}), encoding="utf-8")
    try:
        s.load_identities(str(identity_file))
    except s.ConfigError as exc:
        assert "scope_values" in str(exc)
    else:
        raise AssertionError("scope values must be simple scalar values")


def test_policy_cli_requires_identity_verification_before_any_target_request(tmp_path, capsys):
    identities_file = tmp_path / "identities.json"
    identities_file.write_text(json.dumps({"identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer one"},
         "principal_id": "42", "owns": [1001]},
        {"name": "bob", "headers": {"Authorization": "Bearer two"},
         "principal_id": "91", "owns": [2001]},
    ]}), encoding="utf-8")
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps({"version": 1, "resource": {"owner_field": "user_id"}}),
                           encoding="utf-8")
    exit_code = s.cli([
        "--yes-i-am-authorized", "--url", "http://127.0.0.1:1/orders/{id}",
        "--identities", str(identities_file), "--authorization-policy", str(policy_file),
    ])
    assert exit_code == s.EXIT_CONFIG
    assert "identity-check-url" in capsys.readouterr().err


def test_cli_enforces_declared_tenant_scope_against_local_fixture(tmp_path):
    identities_file = tmp_path / "identities.json"
    identities_file.write_text(json.dumps({"identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer alice-token"},
         "principal_id": "42", "scope_values": {"tenant_id": "north"}, "owns": [1001]},
        {"name": "bob", "headers": {"Authorization": "Bearer bob-token"},
         "principal_id": "91", "scope_values": {"tenant_id": "south"}, "owns": [2001]},
    ]}), encoding="utf-8")
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps({"version": 1, "resource": {
        "owner_field": "user_id", "scope_field": "tenant_id"}}), encoding="utf-8")
    subjects = {"alice-token": "42", "bob-token": "91"}
    target = TenantOrdersApp(enforce_scope=False)  # intentionally misconfigured: cross-tenant reads are returned

    def app(req):
        if req.method == "GET" and req.path == "/v1/me":
            return Resp(200, {"sub": subjects.get(req.token)})
        return target(req)

    report_file = tmp_path / "report.json"
    with Fixture(app) as fx:
        exit_code = s.cli([
            "--yes-i-am-authorized", "--allow-host", "127.0.0.1",
            "--url", fx.base + "/orders/{id}", "--identities", str(identities_file),
            "--identity-check-url", fx.base + "/v1/me", "--identity-check-field", "sub",
            "--authorization-policy", str(policy_file), "--output", str(report_file), "--timeout", "2",
        ])
    report = json.loads(report_file.read_text(encoding="utf-8"))
    assert exit_code == 1
    assert report["authorization_policy"]["scope_field"] == "tenant_id"
    assert any(finding["check"] in s.BOLA_CHECKS for finding in report["findings"])


def test_policy_version_must_be_integer_one(tmp_path):
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps({"version": 1.0, "resource": {"owner_field": "user_id"}}),
                           encoding="utf-8")
    try:
        s.load_authorization_policy(str(policy_file), make_identities())
    except s.ConfigError as exc:
        assert "version: 1" in str(exc)
    else:
        raise AssertionError("policy version must be integer 1")


def test_identity_loader_accepts_and_normalizes_roles(tmp_path):
    identity_file = tmp_path / "identities.json"
    identity_file.write_text(json.dumps({"identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer one"}, "principal_id": "42",
         "roles": ["User", "Support"]},
        {"name": "bob", "headers": {"Authorization": "Bearer two"}, "principal_id": "91",
         "roles": ["user"]},
    ]}), encoding="utf-8")
    identities = s.load_identities(str(identity_file))
    assert identities[0].roles == ["user", "support"]


def test_identity_loader_rejects_duplicate_roles(tmp_path):
    identity_file = tmp_path / "identities.json"
    identity_file.write_text(json.dumps({"identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer one"}, "roles": ["user", "USER"]},
        {"name": "bob", "headers": {"Authorization": "Bearer two"}},
    ]}), encoding="utf-8")
    try:
        s.load_identities(str(identity_file))
    except s.ConfigError as exc:
        assert "duplicates" in str(exc)
    else:
        raise AssertionError("duplicate normalized roles must be rejected")
