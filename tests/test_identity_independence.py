from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import api_sentinel as s  # noqa: E402
from authz_matrix.fixtures import Fixture, Resp  # noqa: E402


def identities(expected=("42", "91")):
    return [
        s.Identity("alice", {"Authorization": "Bearer alice-token"}, ["1001"], principal_id=expected[0]),
        s.Identity("bob", {"Authorization": "Bearer bob-token"}, ["2001"], principal_id=expected[1]),
    ]


def test_identity_preflight_verifies_distinct_authenticated_principals_without_logging_subjects():
    subjects = {"alice-token": 42, "bob-token": 91}

    def app(req):
        return Resp(200, {"data": {"user": {"id": subjects[req.token]}}})

    trail = []
    with Fixture(app) as fx:
        result = s.verify_identity_independence(identities(), fx.base + "/v1/me", "data.user.id", 2, trail)

    assert result == {"status": "verified", "identities": 2, "field": "data.user.id",
                      "requests": 2, "subject_values_logged": False}
    assert len(trail) == 2 and all(x["matched_expected"] for x in trail)
    assert all("observed_principal" not in x and "principal_id" not in x for x in trail)


def test_identity_preflight_stops_when_two_credentials_resolve_to_the_same_account():
    def app(req):
        return Resp(200, {"data": {"user": {"id": 42}}})

    trail = []
    with Fixture(app) as fx:
        try:
            s.verify_identity_independence(identities(), fx.base + "/v1/me", "data.user.id", 2, trail)
        except s.IdentityVerificationError as exc:
            assert "bob" in str(exc) and "no authorization tests were run" in str(exc)
        else:
            raise AssertionError("same authenticated principal must not pass identity verification")
    assert len(trail) == 2 and trail[-1]["matched_expected"] is False


def test_duplicate_expected_principal_ids_are_rejected_before_any_request():
    trail = []
    with Fixture(lambda req: Resp(200, {"id": 42})) as fx:
        try:
            s.verify_identity_independence(identities(("42", "42")), fx.base + "/me", "id", 2, trail)
        except s.ConfigError as exc:
            assert "principal_id" in str(exc) and "unique" in str(exc)
        else:
            raise AssertionError("duplicate expected principal IDs must be rejected")
    assert trail == []


def test_identity_preflight_rejects_http_error_and_does_not_start_authorization_checks():
    trail = []
    with Fixture(lambda req: Resp(401, {"error": "unauthorized"})) as fx:
        try:
            s.verify_identity_independence(identities(), fx.base + "/me", "id", 2, trail)
        except s.IdentityVerificationError as exc:
            assert "HTTP 401" in str(exc)
        else:
            raise AssertionError("non-2xx identity response must fail closed")
    assert len(trail) == 1


def test_identity_field_must_be_a_real_dotted_json_path():
    trail = []
    with Fixture(lambda req: Resp(200, {"id": 42})) as fx:
        try:
            s.verify_identity_independence(identities(), fx.base + "/me", "data..id", 2, trail)
        except s.ConfigError as exc:
            assert "dotted JSON" in str(exc)
        else:
            raise AssertionError("empty path segment must be rejected")
    assert trail == []


def test_verified_principal_can_be_bound_to_a_resource_owner_field():
    bound = s.bind_principal_owner_field(identities(), "account_ref")
    assert bound[0].owner_values == {"account_ref": "42"}
    assert bound[1].owner_values == {"account_ref": "91"}
    assert identities()[0].owner_values == {}  # original configuration is not mutated


def test_principal_owner_field_conflict_is_rejected():
    configured = identities()
    configured[0].owner_values["account_ref"] = "someone-else"
    try:
        s.bind_principal_owner_field(configured, "account_ref")
    except s.ConfigError as exc:
        assert "conflicts with principal_id" in str(exc)
    else:
        raise AssertionError("contradictory ownership configuration must be rejected")


def test_resource_owner_field_conflict_with_verified_principal_is_undetermined():
    owner = s.bind_principal_owner_field([identities()[0]], "account_ref")[0]
    owner_record = {"id": "1001", "account_ref": "someone-else", "item": "private"}
    other_record = dict(owner_record)
    judgement = s._judge_record("1001", owner, owner_record, other_record, ["user_id"], served=True)
    assert judgement.verdict == "undetermined"
    assert "contradicts the declared owner" in judgement.reasons[0]
