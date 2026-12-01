"""False-positive controls and coverage accounting for the 0.20/0.21 releases."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import api_sentinel as s  # noqa: E402


def _fp(body: str, status: int = 200) -> s.ResponseFP:
    return s.ResponseFP(status=status, elapsed_ms=1.0, size=len(body.encode()), content_type="text/html",
                        entropy=0.0, headers=[], shape=None, preview=body[:200], body=body)


def test_known_csrf_nonce_drift_is_normalized_without_masking_business_data():
    owner = ('<form><input type="hidden" name="csrf_token" value="owner-nonce"></form>'
             '<h1>Order 1001</h1><p>Keyboard paid</p>')
    accessor = owner.replace("owner-nonce", "accessor-nonce")
    result = s._judge_text("1001", owner, _fp(accessor))
    assert result.verdict == "leak", result
    assert any("request-scoped fields" in reason for reason in result.reasons)




def test_business_updated_at_timestamp_is_not_normalized_into_a_confirmed_copy():
    owner = ("Order 1001 details customer Alice product Keyboard payment complete shipping standard "
             "updated_at 2026-10-10 status fulfilled reference north warehouse receipt issued.")
    accessor = owner.replace("2026-10-10", "2026-10-11")
    result = s._judge_text("1001", owner, _fp(accessor))
    assert result.verdict == "undetermined", result
    assert s._normalize_dynamic_text(owner) != s._normalize_dynamic_text(accessor)

def test_high_similarity_with_business_content_difference_is_review_only():
    owner = ('<html><body><h1>Order 1001</h1><p>Product Keyboard</p><p>Total 59.99</p>'
             '<p>Status shipped</p><p>Customer Alice</p><p>Thank you for shopping</p></body></html>')
    accessor = owner.replace("Keyboard", "Mouse")
    result = s._judge_text("1001", owner, _fp(accessor))
    assert result.verdict == "undetermined", result
    assert any("similarity alone is not enough" in reason for reason in result.reasons)


def test_identical_list_without_owner_specific_corroboration_is_not_confirmed():
    owner = s.Identity("alice", {}, ["1001"])
    record = {"id": 1001, "item": "Keyboard", "status": "shipped"}
    result = s._judge_list("1001", owner, [record], [dict(record)], s.OWNER_FIELDS_DEFAULT, True)
    assert result.verdict == "undetermined", result
    assert any("no record that can be correlated" in reason for reason in result.reasons)


def test_list_item_with_verified_owner_field_can_still_be_confirmed():
    owner = s.Identity("alice", {}, ["1001"], owner_values={"user_id": 42})
    record = {"id": 1001, "user_id": 42, "item": "Keyboard"}
    result = s._judge_list("1001", owner, [record], [dict(record)], s.OWNER_FIELDS_DEFAULT, True)
    assert result.verdict == "leak", result


def test_list_without_the_requested_resource_is_not_evidence():
    owner = s.Identity("alice", {}, ["1001"], owner_values={"user_id": 42})
    owner_record = {"id": 1001, "user_id": 42, "item": "Keyboard"}
    unrelated = {"id": 2002, "user_id": 77, "item": "Mouse"}
    result = s._judge_list("1001", owner, [owner_record], [unrelated], s.OWNER_FIELDS_DEFAULT, True)
    assert result.verdict == "none", result


def test_coverage_reports_expected_pairs_gaps_baseline_health_and_response_buckets():
    alice = s.Identity("alice", {}, ["1001"])
    bob = s.Identity("bob", {}, ["2001"])
    carol = s.Identity("carol", {}, [])
    trail = [
        {"kind": "owner_baseline", "owner": "alice", "resource_id": "1001", "status": 200},
        {"kind": "owner_baseline", "owner": "bob", "resource_id": "2001", "status": 200},
        {"kind": "accessor", "owner": "alice", "accessed_by": "bob", "resource_id": "1001",
         "url": "/orders/1001", "status": 200},
        {"kind": "accessor", "owner": "alice", "accessed_by": "carol", "resource_id": "1001",
         "url": "/orders/1001", "status": 403},
        {"kind": "accessor", "owner": "bob", "accessed_by": "alice", "resource_id": "2001",
         "url": "/orders/2001", "status": 429},
        {"kind": "recheck", "of": "accessor", "owner": "alice", "accessed_by": "bob",
         "resource_id": "1001", "url": "/orders/1001", "status": 200},
        {"kind": "attempt", "status": 500},
    ]
    confirmed = s.Finding("authorization-boundary", "high", "high", 90, ["evidence"], "review",
                          "/orders/1001", "GET", status="confirmed",
                          details={"owner_identity": "alice", "accessing_identity": "bob", "resource_id": "1001"})
    unresolved = s.Finding("authorization-undetermined", "info", "low", 0, ["review"], "provide context",
                           "/orders/2001", "GET", status="needs_input")
    coverage = s._coverage([alice, bob, carol], [confirmed, unresolved], trail)
    assert coverage["access_pairs_expected"] == 4
    assert coverage["access_pairs_tested"] == 3
    assert coverage["access_pairs_not_run"] == 1
    assert coverage["access_pair_coverage_percent"] == 75.0
    assert coverage["owner_baselines_succeeded"] == 2
    assert coverage["owner_baselines_failed"] == 0
    assert coverage["responses_by_status"] == {"2xx": 4, "4xx": 2, "5xx": 1}
    assert coverage["requests_by_kind"] == {"accessor": 3, "attempt": 1, "owner_baseline": 2, "recheck": 1}


def test_schema_five_validates_new_coverage_metrics_and_rejects_inconsistent_counts():
    coverage = {
        "identities": 2, "owned_resources_tested": 1, "requests_sent": 3, "checks_run": 1,
        "confirmed": 0, "passed": 1, "undetermined": 0, "incomplete": 0, "residue": 0,
        "access_pairs_expected": 2, "access_pairs_tested": 1, "access_pairs_not_run": 1,
        "access_pair_coverage_percent": 50.0, "owner_baselines_attempted": 1,
        "owner_baselines_succeeded": 1, "owner_baselines_failed": 0, "owner_baselines_not_run": 0,
        "requests_by_kind": {"accessor": 1, "owner_baseline": 2}, "responses_by_status": {"2xx": 3},
    }
    report = s.seal_report(s.make_report("local-lab", None, [], coverage, "complete"))
    assert report["schema_version"] == 5
    assert s.validate_report_data(report)["valid"]
    report["coverage"]["access_pairs_tested"] = 3
    report = s.seal_report(report)
    result = s.validate_report_data(report)
    assert not result["valid"]
    assert any("cannot exceed" in error for error in result["errors"])


def test_schema_four_reports_remain_compatible():
    report = s.seal_report(s.make_report("local-lab", None, [], {}, "complete"))
    report["schema_version"] = 4
    report["version"] = "0.19.0"
    report = s.seal_report(report)
    result = s.validate_report_data(report)
    assert result["valid"], result["errors"]


def test_schema_five_rejects_inconsistent_coverage_arithmetic():
    coverage = {
        "identities": 2, "owned_resources_tested": 1, "requests_sent": 3, "checks_run": 1,
        "confirmed": 0, "passed": 1, "undetermined": 0, "incomplete": 0, "residue": 0,
        "access_pairs_expected": 4, "access_pairs_tested": 3, "access_pairs_not_run": 1,
        "access_pair_coverage_percent": 75.0, "owner_baselines_attempted": 2,
        "owner_baselines_succeeded": 1, "owner_baselines_failed": 1, "owner_baselines_not_run": 0,
        "requests_by_kind": {"accessor": 3, "owner_baseline": 2}, "responses_by_status": {"2xx": 3},
    }
    report = s.seal_report(s.make_report("local-lab", None, [], coverage, "complete"))
    assert s.validate_report_data(report)["valid"]

    for field, value, expected_error in (
        ("access_pairs_not_run", 0, "must equal access_pairs_expected"),
        ("access_pair_coverage_percent", 50.0, "does not match tested and expected"),
        ("owner_baselines_succeeded", 2, "succeeded + failed must equal attempted"),
    ):
        changed = dict(report)
        changed["coverage"] = dict(report["coverage"])
        changed["coverage"][field] = value
        changed = s.seal_report(changed)
        result = s.validate_report_data(changed)
        assert not result["valid"], (field, result)
        assert any(expected_error in error for error in result["errors"]), result["errors"]


def test_parent_scoped_list_uses_owner_field_to_correlate_item_ids():
    owner = s.Identity("alice", {}, ["42"])
    owner_rows = [{"id": 1001, "user_id": 42, "item": "Keyboard"}]
    accessor_rows = [{"id": 1001, "user_id": 42, "item": "Keyboard"}]
    result = s._judge_list("42", owner, owner_rows, accessor_rows, s.OWNER_FIELDS_DEFAULT, True)
    assert result.verdict == "leak", result


def test_parent_scoped_list_does_not_flag_a_different_users_records():
    owner = s.Identity("alice", {}, ["42"])
    owner_rows = [{"id": 1001, "user_id": 42, "item": "Keyboard"}]
    accessor_rows = [{"id": 2001, "user_id": 91, "item": "Monitor"}]
    result = s._judge_list("42", owner, owner_rows, accessor_rows, s.OWNER_FIELDS_DEFAULT, True)
    assert result.verdict == "none", result
