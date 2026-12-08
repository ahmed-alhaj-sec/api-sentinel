from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from central_intelligence import (  # noqa: E402
    _build_finding_chain,
    _central_finding_sha256,
    validate_provenance_integrity,
)


def _finding(index=0, engine="authorization", report="a" * 64, finding="b" * 64):
    item = {"engine": engine, "source_finding_index": index,
            "source_report_sha256": report, "source_finding_sha256": finding,
            "code": "sample-finding"}
    item["central_finding_sha256"] = _central_finding_sha256(item)
    return item


def test_valid_provenance_metadata_passes():
    result = validate_provenance_integrity({"findings": [_finding(), _finding(1)]})
    assert result["checked_findings"] == 2
    assert result["valid_findings"] == 2
    assert result["issue_count"] == 0
    assert result["status"] == "pass"
    assert "not_authenticity" in result["scope"]


def test_malformed_digest_and_index_are_reported_without_values():
    bad = _finding(index=-1, report="not-a-digest", finding="secret-value")
    result = validate_provenance_integrity({"findings": [bad]})
    assert result["invalid_findings"] == 1
    details = result["issues"][0]["details"]
    assert "invalid_source_report_sha256" in details
    assert "invalid_source_finding_sha256" in details
    assert "invalid_source_finding_index" in details
    assert "secret-value" not in repr(result)


def test_duplicate_source_locator_is_detected():
    result = validate_provenance_integrity({"findings": [_finding(), _finding()]})
    assert result["invalid_findings"] == 1
    assert "duplicate_source_locator" in result["issues"][0]["details"]


def test_one_engine_cannot_claim_two_source_snapshots():
    result = validate_provenance_integrity({"findings": [_finding(), _finding(1, report="c" * 64)]})
    assert result["invalid_findings"] == 1
    assert "conflicting_report_digest_for_engine" in result["issues"][0]["details"]


def test_invalid_report_shape_is_rejected():
    import pytest
    with pytest.raises(ValueError, match="findings array"):
        validate_provenance_integrity({"findings": {}})


def test_non_object_finding_counts_as_checked_and_invalid():
    result = validate_provenance_integrity({"findings": [None]})
    assert result["checked_findings"] == 1
    assert result["valid_findings"] == 0
    assert result["invalid_findings"] == 1
    assert result["issue_count"] == 1
    assert result["issues"][0]["code"] == "finding_not_object"


def test_modified_normalized_finding_is_detected():
    item = _finding()
    item["code"] = "modified-after-normalization"
    result = validate_provenance_integrity({"findings": [item]})
    assert result["status"] == "review_required"
    assert result["invalid_findings"] == 1
    assert "central_finding_digest_mismatch" in result["issues"][0]["details"]


def test_issue_records_are_bounded_but_total_count_is_preserved():
    result = validate_provenance_integrity({"findings": [None] * 125})
    assert result["issue_count"] == 125
    assert len(result["issues"]) == 100
    assert result["omitted_issue_records"] == 25


def test_untrusted_audit_version_shape_does_not_crash_legacy_validation():
    result = validate_provenance_integrity({
        "findings": [],
        "provenance_integrity": {"audit_version": [3]},
    })
    assert result["status"] == "pass"
    assert result["report_digest_status"] == "not_available"


def _version_four_report():
    findings = [_finding(), _finding(1, finding="c" * 64)]
    report = {"findings": findings, "finding_chain": _build_finding_chain(findings),
              "provenance_integrity": {"audit_version": 4}}
    # Import locally to keep the test helper focused on the public audit behavior.
    from central_intelligence import _central_report_sha256
    report["central_report_sha256"] = _central_report_sha256(report)
    return report


def test_ordered_finding_chain_passes_for_complete_report():
    report = _version_four_report()
    result = validate_provenance_integrity(report)
    assert result["status"] == "pass"
    assert result["finding_chain_status"] == "pass"
    assert result["finding_chain_record_count"] == 2
    assert result["finding_chain_head_sha256"] == report["finding_chain"]["head_sha256"]


def test_ordered_finding_chain_detects_removed_record():
    report = _version_four_report()
    report["finding_chain"]["records"].pop()
    report["finding_chain"]["record_count"] -= 1
    result = validate_provenance_integrity(report)
    assert result["status"] == "review_required"
    assert result["finding_chain_status"] == "mismatch"
    codes = {issue["code"] for issue in result["issues"]}
    assert "finding_chain_length_mismatch" in codes


def test_ordered_finding_chain_detects_reordered_findings():
    report = _version_four_report()
    report["findings"].reverse()
    result = validate_provenance_integrity(report)
    assert result["status"] == "review_required"
    assert result["finding_chain_status"] == "mismatch"
    assert any(issue["code"] == "finding_chain_record_invalid" for issue in result["issues"])


def test_ordered_finding_chain_detects_modified_chain_link():
    report = _version_four_report()
    report["finding_chain"]["records"][1]["previous_chain_sha256"] = "f" * 64
    result = validate_provenance_integrity(report)
    assert result["status"] == "review_required"
    assert result["finding_chain_status"] == "mismatch"
    assert "finding_chain_previous_digest_mismatch" in repr(result["issues"])


def test_version_four_report_requires_finding_chain():
    report = _version_four_report()
    report.pop("finding_chain")
    result = validate_provenance_integrity(report)
    assert result["status"] == "review_required"
    assert result["finding_chain_status"] == "missing"
    assert "missing_finding_chain" in {issue["code"] for issue in result["issues"]}


def test_version_three_report_remains_valid_without_ordered_chain():
    report = _version_four_report()
    report.pop("finding_chain")
    report["provenance_integrity"]["audit_version"] = 3
    from central_intelligence import _central_report_sha256
    report["central_report_sha256"] = _central_report_sha256(report)

    result = validate_provenance_integrity(report)
    assert result["status"] == "pass"
    assert result["report_digest_status"] == "pass"
    assert result["finding_chain_status"] == "not_available"


def test_empty_findings_use_a_valid_seed_only_chain():
    from central_intelligence import _central_report_sha256
    report = {"findings": [], "finding_chain": _build_finding_chain([]),
              "provenance_integrity": {"audit_version": 4}}
    report["central_report_sha256"] = _central_report_sha256(report)
    result = validate_provenance_integrity(report)
    assert result["status"] == "pass"
    assert result["checked_findings"] == 0
    assert result["finding_chain_status"] == "pass"
    assert result["finding_chain_record_count"] == 0
