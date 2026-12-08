"""Resource attribution for nested identifiers and records without owner metadata.

All integration fixtures are local synthetic HTTP services. A missing owner/id field must remain a review lead,
never be turned into an inferred ownership assertion.
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402
import api_sentinel as s  # noqa: E402
from authz_matrix.fixtures import Fixture, Resp, parts_of, unauthorized, not_found  # noqa: E402


class NestedIdentifierApp:
    def __init__(self):
        self.records = {
            "alpha": {"holder": "alice", "secret": "alpha-private"},
            "beta": {"holder": "bob", "secret": "beta-private"},
        }

    def __call__(self, req):
        users = {"alice-token": "alice", "bob-token": "bob"}
        user = users.get(req.token)
        if user is None:
            return unauthorized()
        parts = parts_of(req)
        if parts == ["records"] and req.method == "GET":
            return Resp(200, {"items": [
                {"meta": {"key": key}, **record} for key, record in self.records.items()
            ]})
        if len(parts) == 2 and parts[0] == "records" and req.method == "GET":
            record = self.records.get(parts[1])
            if record is None:
                return not_found()
            # Deliberately expose data to exercise the read-only authorization matrix.
            return Resp(200, {"meta": {"key": parts[1]}, **record})
        return not_found()


def identity(name: str, resource: str | None = None, owner_value: str | None = None) -> s.Identity:
    return s.Identity(name, {"Authorization": f"Bearer {name}-token"}, [resource] if resource else [], params={},
                      owner_values={"holder": owner_value} if owner_value is not None else {})


def test_dotted_identifier_path_matches_nested_resource_key():
    identities = [identity("alice", "alpha", "alice"), identity("bob", "beta", "bob")]
    with Fixture(NestedIdentifierApp()) as fx, s.resource_id_field("meta.key"):
        findings, _ = s.run_authorization_matrix(fx.base + "/records/{id}", identities, "GET", ["holder"], 5)
    confirmed = [item for item in findings if item.check in s.BOLA_CHECKS]
    assert {(f.details["owner_identity"], f.details["accessing_identity"], f.details["resource_id"])
            for f in confirmed} == {("alice", "bob", "alpha"), ("bob", "alice", "beta")}


def test_json_pointer_identifier_path_is_supported_in_discovery():
    identities = [identity("alice"), identity("bob")]
    with Fixture(NestedIdentifierApp()) as fx, s.resource_id_field("/meta/key"):
        disc = s.discover_owned_ids(identities, fx.base + "/records", ["holder"], 5, [])
    assert disc.owns == {"alice": [], "bob": []}
    assert disc.sources == {}
    assert disc.ambiguous == ["alpha", "beta"]
    assert all(row["items_without_id"] == 0 for row in disc.per_identity)


def test_nested_identifier_discovery_uses_explicit_owner_values():
    identities = [identity("alice", owner_value="alice"), identity("bob", owner_value="bob")]
    with Fixture(NestedIdentifierApp()) as fx, s.resource_id_field("meta.key"):
        disc = s.discover_owned_ids(identities, fx.base + "/records", ["holder"], 5, [])
    assert disc.owns == {"alice": ["alpha"], "bob": ["beta"]}
    assert disc.sources == {("alice", "alpha"): "owner-field", ("bob", "beta"): "owner-field"}
    assert disc.ambiguous == []


def test_invalid_json_pointer_is_rejected_before_any_request():
    with pytest.raises(s.ConfigError, match="invalid JSON Pointer escape"):
        with s.resource_id_field("/meta/bad~2key"):
            pass


def test_array_indexes_are_not_interpreted_as_identifier_paths():
    with pytest.raises(s.ConfigError, match="non-empty object-field segments"):
        with s.resource_id_field("meta..key"):
            pass


def test_path_bound_exact_copy_without_identifier_or_owner_field_stays_undetermined_with_reasoned_attribution():
    from test_engine import alice, bob
    from authz_matrix.fixtures import OrdersApp as FixtureOrdersApp

    with Fixture(FixtureOrdersApp({"GET": "allow"}, view="no_id")) as fx:
        findings, _ = s.run_authorization_matrix(
            fx.base + "/orders/{id}", [alice(), bob()], "GET", s.OWNER_FIELDS_DEFAULT, 5)
    undetermined = [item for item in findings if item.check == "authorization-undetermined"]
    assert undetermined
    assert all(f.details["resource_attribution"]["status"] == "path_bound_exact_candidate"
               for f in undetermined)
    assert all(f.details["resource_attribution"]["resource_reference"] == "requested_path"
               for f in undetermined)
    assert all(f.details["resource_attribution"]["ownership_established"] is False
               for f in undetermined)
    assert not [item for item in findings if item.check in s.BOLA_CHECKS]


def test_cli_discovery_uses_nested_json_pointer_id_field(tmp_path):
    identities_path = tmp_path / "identities.json"
    identities_path.write_text(json.dumps({"identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer alice-token"},
         "owner_values": {"holder": "alice"}},
        {"name": "bob", "headers": {"Authorization": "Bearer bob-token"},
         "owner_values": {"holder": "bob"}},
    ]}), encoding="utf-8")
    report_path = tmp_path / "nested-id-report.json"
    with Fixture(NestedIdentifierApp()) as fx:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = s.cli([
                "--yes-i-am-authorized", "--url", fx.base + "/records/{id}",
                "--collection-url", fx.base + "/records", "--discover",
                "--id-field", "/meta/key", "--ownership-fields", "holder",
                "--identities", str(identities_path), "--output", str(report_path),
                "--rate-limit", "20",
            ])
        report = json.loads(report_path.read_text(encoding="utf-8"))
    assert code == s.EXIT_POLICY
    assert report["discovery"]["attributed"] == {"alice": 1, "bob": 1}
    confirmed = [item for item in report["findings"] if item["category"] == "confirmed"]
    assert len(confirmed) == 2
    assert all(item["details"].get("ownership_source") == "owner-field" for item in confirmed)


def test_json_pointer_escape_sequences_resolve_literal_slash_and_tilde_keys():
    sample = {"meta": {"record/key": {"~stable": "resource-9"}}}
    with s.resource_id_field("/meta/record~1key/~0stable"):
        assert s._item_id(sample) == "resource-9"


def test_identifier_paths_do_not_walk_array_indexes():
    sample = {"items": [{"id": "resource-9"}]}
    with s.resource_id_field("items.0.id"):
        assert s._item_id(sample) is None
