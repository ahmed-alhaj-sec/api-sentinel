from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from state_diff_engine import (diff_resource_state, is_consistent_diff_change,
                                is_consistent_diff_completeness, is_safe_diff_path)  # noqa: E402


def test_reports_nested_field_changes_without_values():
    result = diff_resource_state(
        {"status": "pending", "meta": {"attempts": 1}, "unchanged": True},
        {"status": "approved", "meta": {"attempts": 2}, "unchanged": True},
    )
    assert result["complete"] is True
    assert result["summary"]["changed_paths"] == 2
    assert [item["path"] for item in result["changes"]] == ["/meta/attempts", "/status"]
    assert all("before_value" not in item and "after_value" not in item for item in result["changes"])


def test_excludes_common_secret_and_personal_data_fields():
    result = diff_resource_state(
        {"status": "pending", "access_token": "old", "email": "old@example.test",
         "profile": {"phone_number": "111"}},
        {"status": "approved", "access_token": "new", "email": "new@example.test",
         "profile": {"phone_number": "222"}},
    )
    assert [item["path"] for item in result["changes"]] == ["/status", "/"]
    assert result["complete"] is False
    rendered = str(result).lower()
    assert "old@example.test" not in rendered
    assert "access_token" not in rendered
    assert "phone_number" not in rendered


def test_arrays_are_reported_as_one_changed_property():
    result = diff_resource_state({"items": [1, 2]}, {"items": [1, 2, 3]})
    assert result["changes"] == [{
        "path": "/items", "change": "modified", "before_type": "array", "after_type": "array"
    }]


def test_added_removed_and_type_changed_fields_are_distinguished():
    result = diff_resource_state(
        {"old": "x", "count": "1"},
        {"new": "y", "count": 1},
    )
    by_path = {item["path"]: item["change"] for item in result["changes"]}
    assert by_path == {"/count": "type_changed", "/new": "added", "/old": "removed"}


def test_resource_removal_is_explicit():
    result = diff_resource_state({"id": "r-1", "status": "pending"}, None)
    assert result["changes"][0]["change"] == "resource_removed"
    assert result["changes"][0]["before_type"] == "object"
    assert result["changes"][0]["after_type"] == "missing"


def test_diff_is_bounded_and_marks_truncation():
    before = {f"field_{index:03d}": 0 for index in range(200)}
    after = {f"field_{index:03d}": 1 for index in range(200)}
    result = diff_resource_state(before, after)
    assert len(result["changes"]) <= 128
    assert result["complete"] is False
    assert result["summary"]["truncated"] is True


def test_json_pointer_paths_escape_slashes_and_tildes():
    result = diff_resource_state({"a/b": {"x~y": 1}}, {"a/b": {"x~y": 2}})
    assert result["changes"][0]["path"] == "/a~1b/x~0y"


def test_very_deep_objects_are_marked_incomplete_instead_of_recursing_forever():
    before = {"value": 0}
    after = {"value": 1}
    for _ in range(40):
        before = {"nested": before}
        after = {"nested": after}
    result = diff_resource_state(before, after)
    assert result["complete"] is False
    assert result["summary"]["truncated"] is True
    assert all("before_value" not in item and "after_value" not in item for item in result["changes"])


def test_changed_sensitive_fields_make_diff_incomplete_without_disclosing_them():
    result = diff_resource_state(
        {"status": "pending", "access_token": "old-secret", "profile": {"email": "old@example.test"}},
        {"status": "pending", "access_token": "new-secret", "profile": {"email": "new@example.test"}},
    )
    assert result["complete"] is False
    assert result["summary"]["truncated"] is True
    rendered = str(result).lower()
    for secret in ("access_token", "old-secret", "new-secret", "email", "old@example.test", "new@example.test"):
        assert secret not in rendered
    assert all(change["change"] == "truncated" for change in result["changes"])


def test_unchanged_sensitive_fields_do_not_make_diff_incomplete():
    result = diff_resource_state(
        {"status": "pending", "access_token": "same-secret"},
        {"status": "approved", "access_token": "same-secret"},
    )
    assert result["complete"] is True
    assert [change["path"] for change in result["changes"]] == ["/status"]


def test_added_or_removed_sensitive_fields_make_diff_incomplete():
    added = diff_resource_state({"status": "pending"}, {"status": "pending", "email": "x@example.test"})
    removed = diff_resource_state({"status": "pending", "email": "x@example.test"}, {"status": "pending"})
    assert added["complete"] is False
    assert removed["complete"] is False
    assert "email" not in str(added).lower()
    assert "email" not in str(removed).lower()


def test_generated_diff_changes_have_consistent_kind_and_type_metadata():
    scenarios = [
        diff_resource_state({"state": "old"}, {"state": "new"}),
        diff_resource_state({"old": "x"}, {"new": "y"}),
        diff_resource_state({"count": "1"}, {"count": 1}),
        diff_resource_state({"id": "r-1"}, None),
        diff_resource_state(None, {"id": "r-1"}),
    ]
    for result in scenarios:
        assert all(is_consistent_diff_change(change) for change in result["changes"])


def test_diff_change_semantics_reject_contradictory_metadata():
    invalid_changes = [
        {"path": "/state", "change": "added", "before_type": "string", "after_type": "string"},
        {"path": "/state", "change": "removed", "before_type": "missing", "after_type": "missing"},
        {"path": "/state", "change": "modified", "before_type": "string", "after_type": "integer"},
        {"path": "/state", "change": "type_changed", "before_type": "string", "after_type": "string"},
        {"path": "/nested", "change": "resource_added", "before_type": "missing", "after_type": "object"},
        {"path": "/", "change": "resource_removed", "before_type": "object", "after_type": "array"},
        {"path": "/state", "change": [], "before_type": "string", "after_type": "string"},
    ]
    assert all(not is_consistent_diff_change(change) for change in invalid_changes)


def test_diff_paths_require_valid_json_pointer_escapes_and_hide_sensitive_segments():
    safe = ("/status", "/a~1b/x~0y", "/items/0", "/")
    unsafe = ("/password", "/profile/email", "/nested/api_key", "/a~1secret",
              "/broken~2escape", "/trailing~", "/bad\npath", "/national_id",
              "/passport_number", "/tax_id", "/date_of_birth", "/routing_number",
              "/bank_account", "/biometric_template", "/signature", "/medical_record_number",
              "/patient_id", "/driver_license_number")
    assert all(is_safe_diff_path(path) for path in safe)
    assert all(not is_safe_diff_path(path) for path in unsafe)


def test_diff_completeness_requires_truncation_marker_unless_hard_cap_is_reached():
    assert is_consistent_diff_completeness(True, [])
    assert is_consistent_diff_completeness(False, [{"change": "truncated"}])
    assert is_consistent_diff_completeness(False, [{}] * 128)
    assert not is_consistent_diff_completeness(True, [{"change": "truncated"}])
    assert not is_consistent_diff_completeness(False, [])
    assert not is_consistent_diff_completeness(False, [{}] * 127)


def test_explicit_presence_distinguishes_json_null_from_resource_absence():
    to_null = diff_resource_state(
        {"status": "active"}, None, before_present=True, after_present=True)
    from_null = diff_resource_state(
        None, {"status": "active"}, before_present=True, after_present=True)
    assert to_null["complete"] is True
    assert to_null["changes"] == [{
        "path": "/", "change": "type_changed",
        "before_type": "object", "after_type": "null",
    }]
    assert from_null["complete"] is True
    assert from_null["changes"] == [{
        "path": "/", "change": "type_changed",
        "before_type": "null", "after_type": "object",
    }]


def test_explicit_resource_absence_remains_distinct_from_json_null():
    removed = diff_resource_state(
        {"id": "r-1"}, None, before_present=True, after_present=False)
    added_null = diff_resource_state(
        None, None, before_present=False, after_present=True)
    assert removed["changes"][0]["change"] == "resource_removed"
    assert removed["changes"][0]["after_type"] == "missing"
    assert added_null["changes"][0]["change"] == "resource_added"
    assert added_null["changes"][0]["after_type"] == "null"


def test_unknown_resource_presence_is_incomplete_not_a_fabricated_removal():
    result = diff_resource_state(
        {"id": "r-1"}, None, before_present=True, after_present=None)
    assert result["complete"] is False
    assert result["summary"]["truncated"] is True
    assert result["changes"] == [{
        "path": "/", "change": "truncated",
        "before_type": "object", "after_type": "unsupported",
    }]


def test_legacy_none_presence_inference_is_backward_compatible():
    result = diff_resource_state({"id": "r-1"}, None)
    assert result["changes"][0]["change"] == "resource_removed"


def test_extended_identity_financial_biometric_and_health_paths_are_redacted():
    fields = (
        "national_id", "passport_number", "tax_id", "date_of_birth", "routing_number",
        "bank_account", "biometric_template", "signature", "medical_record_number",
        "patient_id", "driver_license_number",
    )
    before = {field: "private-before-value" for field in fields}
    after = {field: "private-after-value" for field in fields}

    result = diff_resource_state(before, after)

    assert result["complete"] is False
    assert result["summary"]["truncated"] is True
    rendered = str(result).lower()
    assert all(field not in rendered for field in fields)
    assert "private-before-value" not in rendered
    assert "private-after-value" not in rendered
    assert all(change["change"] == "truncated" for change in result["changes"])
