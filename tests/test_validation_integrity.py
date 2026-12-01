from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import api_sentinel as s  # noqa: E402


def _finding(endpoint="/orders/1", severity="high", evidence=None):
    return s.Finding(
        check="authorization-boundary", severity=severity, confidence="high", score=90,
        evidence=evidence or ["A controlled second identity received the owner's test record."],
        recommendation="Review the authorization policy and reproduce only in an authorized test environment.",
        endpoint=endpoint, method="GET", status="confirmed",
        details={"owner_identity": "owner-a", "accessing_identity": "user-b", "resource_id": "1",
                 "http_status": 200, "response_bytes": 42},
    )


def _report(findings=()):
    report = s.make_report("http://127.0.0.1:8000", None, list(findings),
                           {"identities": 2, "owned_resources_tested": 1, "requests_sent": 4,
                            "checks_run": 2, "confirmed": len(findings), "passed": max(0, 2-len(findings)),
                            "undetermined": 0, "incomplete": 0, "residue": 0}, "complete")
    return s.seal_report(report)


def test_sealed_report_and_each_finding_validate():
    report = _report([_finding()])
    result = s.validate_report_data(report)
    assert result["valid"], result["errors"]
    assert report["integrity"]["algorithm"] == "sha256"
    assert len(report["findings"][0]["evidence_integrity"]["digest"]) == 64


def test_tampering_with_evidence_is_detected_at_both_levels():
    report = _report([_finding()])
    report["findings"][0]["evidence"][0] = "edited evidence"
    result = s.validate_report_data(report)
    assert not result["valid"]
    assert any("evidence_integrity" in error for error in result["errors"])
    assert any("report integrity digest" in error for error in result["errors"])


def test_summary_mismatch_is_rejected_even_when_hashes_are_recomputed():
    report = _report([_finding()])
    report["summary"]["confirmed"] = 0
    report = s.seal_report(report)
    result = s.validate_report_data(report)
    assert not result["valid"]
    assert any("summary.confirmed" in error for error in result["errors"])


def test_regression_comparison_reports_new_resolved_changed_and_unchanged():
    baseline = _report([_finding("/orders/1"), _finding("/orders/2"), _finding("/orders/4")])
    current = _report([_finding("/orders/1", evidence=["updated proof"]), _finding("/orders/3"), _finding("/orders/4")])
    assert s.validate_report_data(baseline)["valid"]
    assert s.validate_report_data(current)["valid"]
    result = s.compare_reports(current, baseline)
    assert result["summary"] == {"new": 1, "resolved": 1, "changed": 1, "unchanged": 1}
    assert result["new"][0]["endpoint"] == "/orders/3"
    assert result["resolved"][0]["endpoint"] == "/orders/2"


def test_validation_cli_is_offline_and_does_not_require_authorization_attestation(tmp_path):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(_report()), encoding="utf-8")
    assert s.cli(["--validate-report", str(path)]) == s.EXIT_OK


def test_validation_cli_returns_regression_exit_for_new_findings(tmp_path):
    current = tmp_path / "current.json"
    baseline = tmp_path / "baseline.json"
    current.write_text(json.dumps(_report([_finding()])), encoding="utf-8")
    baseline.write_text(json.dumps(_report()), encoding="utf-8")
    assert s.cli(["--validate-report", str(current), "--compare-report", str(baseline)]) == s.EXIT_POLICY


def test_duplicate_json_keys_are_rejected(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"tool":"api-sentinel","tool":"other"}', encoding="utf-8")
    try:
        s.load_report_file(str(path))
    except s.ConfigError as exc:
        assert "duplicate JSON key" in str(exc)
    else:
        raise AssertionError("duplicate keys must not be accepted")


def test_legacy_schema_three_report_is_accepted_with_integrity_warning():
    report = _report()
    report["schema_version"] = 3
    report["version"] = "0.17.0"
    report.pop("integrity")
    result = s.validate_report_data(report)
    assert result["valid"], result["errors"]
    assert any("legacy schema" in warning for warning in result["warnings"])


def test_emit_reports_writes_a_sealed_json_report_and_hashes_to_human_formats(tmp_path):
    import argparse

    json_path = tmp_path / "sealed.json"
    html_path = tmp_path / "sealed.html"
    markdown_path = tmp_path / "sealed.md"
    args = argparse.Namespace(report_dir=None, output=str(json_path), html_output=str(html_path),
                              sarif_output=None, markdown_output=str(markdown_path), identities=None)
    s._emit_reports(args, s.make_report("local-lab", None, [_finding()],
                                        {"identities": 2, "owned_resources_tested": 1, "requests_sent": 4,
                                         "checks_run": 2, "confirmed": 1, "passed": 1, "undetermined": 0,
                                         "incomplete": 0, "residue": 0}, "complete"))
    written = s.load_report_file(str(json_path))
    assert s.validate_report_data(written)["valid"]
    assert written["integrity"]["digest"] in html_path.read_text(encoding="utf-8")
    assert written["findings"][0]["evidence_integrity"]["digest"] in markdown_path.read_text(encoding="utf-8")


def test_unknown_integrity_scope_is_rejected():
    report = _report([_finding()])
    report["findings"][0]["evidence_integrity"]["scope"] = "untrusted-scope"
    result = s.validate_report_data(report)
    assert not result["valid"]
    assert any("evidence_integrity" in error for error in result["errors"])


def test_integrity_is_calculated_after_environment_secret_redaction(tmp_path):
    import argparse

    secret = "secret-token-value"
    finding = _finding(evidence=[f"Observed a controlled response containing {secret}."])
    report = s.make_report("local-lab", None, [finding],
                            {"identities": 2, "owned_resources_tested": 1, "requests_sent": 4,
                             "checks_run": 2, "confirmed": 1, "passed": 1, "undetermined": 0,
                             "incomplete": 0, "residue": 0}, "complete")
    path = tmp_path / "redacted.json"
    args = argparse.Namespace(report_dir=None, output=str(path), html_output=None,
                              sarif_output=None, markdown_output=None, identities=None)
    s._SECRETS[secret] = "TOKEN_A"
    try:
        s._emit_reports(args, report)
    finally:
        s._SECRETS.clear()
    raw = path.read_text(encoding="utf-8")
    assert secret not in raw and "[redacted:TOKEN_A]" in raw
    assert s.validate_report_data(s.load_report_file(str(path)))["valid"]


def test_same_report_comparison_is_clean_and_compare_without_current_is_refused(tmp_path):
    path = tmp_path / "same.json"
    path.write_text(json.dumps(_report([_finding()])), encoding="utf-8")
    assert s.cli(["--validate-report", str(path), "--compare-report", str(path)]) == s.EXIT_OK
    assert s.cli(["--compare-report", str(path)]) == s.EXIT_CONFIG


def test_validation_refuses_scan_output_options_instead_of_ignoring_them(tmp_path):
    path = tmp_path / "valid.json"
    path.write_text(json.dumps(_report()), encoding="utf-8")
    output = tmp_path / "unexpected.json"
    assert s.cli(["--validate-report", str(path), "--output", str(output)]) == s.EXIT_CONFIG
    assert not output.exists()
