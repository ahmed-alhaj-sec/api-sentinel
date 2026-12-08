from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import api_sentinel as s  # noqa: E402


def _finding(endpoint="/orders/1", severity="high", evidence=None, status="confirmed"):
    return s.Finding(
        check="authorization-boundary", severity=severity, confidence="high", score=90,
        evidence=evidence or ["A controlled second identity received the owner's test record."],
        recommendation="Review the authorization policy and reproduce only in an authorized test environment.",
        endpoint=endpoint, method="GET", status=status,
        details={"owner_identity": "owner-a", "accessing_identity": "user-b", "resource_id": "1",
                 "http_status": 200, "response_bytes": 42},
    )


def _report(findings=()):
    report = s.make_report("http://127.0.0.1:8000", None, list(findings),
                           {"identities": 2, "owned_resources_tested": 1, "requests_sent": 4,
                            "checks_run": 2, "confirmed": len(findings), "passed": max(0, 2-len(findings)),
                            "undetermined": 0, "incomplete": 0, "residue": 0}, "complete")
    return s.seal_report(report)




def _report_with_access_pair_coverage(percent):
    report = _report()
    coverage = dict(report["coverage"])
    if percent is None:
        coverage.update({"access_pairs_expected": 0, "access_pairs_tested": 0,
                         "access_pairs_not_run": 0, "access_pair_coverage_percent": None})
    else:
        expected = 1000
        tested = round(float(percent) * 10)
        coverage.update({"access_pairs_expected": expected, "access_pairs_tested": tested,
                         "access_pairs_not_run": expected - tested,
                         "access_pair_coverage_percent": round(100.0 * tested / expected, 2)})
    return s.seal_report({key: value for key, value in report.items() if key != "integrity"} | {"coverage": coverage})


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


def test_regression_comparison_pairs_duplicate_findings_independent_of_report_order():
    unchanged_a = _finding("/orders/1", evidence=["proof-a"])
    unchanged_b = _finding("/orders/1", evidence=["proof-b"])
    baseline = _report([unchanged_a, unchanged_b])
    current = _report([unchanged_b, unchanged_a])

    result = s.compare_reports(current, baseline)

    assert result["summary"] == {"new": 0, "resolved": 0, "changed": 0, "unchanged": 2}


def test_regression_comparison_matches_exact_duplicate_states_before_pairing_changes():
    baseline_a = _finding("/orders/1", evidence=["proof-a"])
    baseline_b = _finding("/orders/1", evidence=["proof-b"])
    current_b = _finding("/orders/1", evidence=["proof-b"])
    current_c = _finding("/orders/1", evidence=["proof-c"])

    result = s.compare_reports(_report([current_c, current_b]), _report([baseline_a, baseline_b]))

    assert result["summary"] == {"new": 0, "resolved": 0, "changed": 1, "unchanged": 1}


def test_regression_comparison_duplicate_change_pairing_is_deterministic():
    baseline = [_finding("/orders/1", evidence=["proof-a"]),
                _finding("/orders/1", evidence=["proof-b"])]
    current = [_finding("/orders/1", evidence=["proof-c"]),
               _finding("/orders/1", evidence=["proof-d"])]

    forward = s.compare_reports(_report(current), _report(baseline))
    reversed_order = s.compare_reports(_report(list(reversed(current))), _report(list(reversed(baseline))))

    assert forward == reversed_order


def test_comparison_refuses_different_api_targets():
    current = _report([_finding()])
    baseline = _report([_finding()])
    baseline["target"] = "http://127.0.0.1:9000"
    baseline = s.seal_report(baseline)

    try:
        s.compare_reports(current, baseline)
    except s.ConfigError as exc:
        assert "different targets" in str(exc)
    else:
        raise AssertionError("cross-target report comparison must be refused")


def test_comparison_marks_confirmed_severity_escalation_as_regression():
    baseline = _report([_finding(severity="low")])
    current = _report([_finding(severity="high")])

    result = s.compare_reports(current, baseline)

    assert result["summary"]["changed"] == 1
    assert len(result["regressions"]) == 1
    assert result["regressions"][0]["reason"] == "severity_escalated"
    assert result["regressions"][0]["baseline_severity"] == "low"
    assert result["regressions"][0]["current_severity"] == "high"


def test_comparison_marks_transition_to_confirmed_as_regression():
    baseline = _report([_finding(status="needs_manual_confirmation")])
    current = _report([_finding(status="confirmed")])

    result = s.compare_reports(current, baseline)

    assert len(result["regressions"]) == 1
    assert result["regressions"][0]["reason"] == "finding_became_confirmed"


def test_evidence_only_change_is_visible_but_does_not_fail_regression_gate():
    baseline = _report([_finding(evidence=["original proof"])])
    current = _report([_finding(evidence=["updated proof"])])

    result = s.compare_reports(current, baseline)

    assert result["summary"]["changed"] == 1
    assert result["regressions"] == []


def test_validation_cli_refuses_cross_target_comparison(tmp_path):
    current = tmp_path / "current.json"
    baseline = tmp_path / "baseline.json"
    current.write_text(json.dumps(_report([_finding()])), encoding="utf-8")
    other_target = _report([_finding()])
    other_target["target"] = "http://127.0.0.1:9000"
    baseline.write_text(json.dumps(s.seal_report(other_target)), encoding="utf-8")

    assert s.cli(["--validate-report", str(current), "--compare-report", str(baseline)]) == s.EXIT_CONFIG


def test_validation_cli_fails_on_severity_escalation(tmp_path):
    current = tmp_path / "current.json"
    baseline = tmp_path / "baseline.json"
    current.write_text(json.dumps(_report([_finding(severity="high")])), encoding="utf-8")
    baseline.write_text(json.dumps(_report([_finding(severity="low")])), encoding="utf-8")

    assert s.cli(["--validate-report", str(current), "--compare-report", str(baseline)]) == s.EXIT_POLICY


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



def test_semantically_inconsistent_calibration_is_rejected_even_when_resealed():
    report = _report([_finding()])
    finding = report["findings"][0]
    finding["confidence"] = "high"
    finding["score"] = 90
    report["confidence_summary"] = {"high": 1, "medium": 0, "low": 0}
    report = s.seal_report(report)

    result = s.validate_report_data(report)

    assert not result["valid"]
    assert any("confidence cannot be high without a reproduced second pass" in error
               for error in result["errors"])


def test_calibration_recheck_metadata_must_match_finding_source():
    report = _report([_finding()])
    report["findings"][0]["details"]["calibration"]["recheck"] = "reproduced"
    report = s.seal_report(report)

    result = s.validate_report_data(report)

    assert not result["valid"]
    assert any("calibration.recheck does not match" in error for error in result["errors"])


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


def test_sarif_preserves_only_verified_finding_and_report_integrity_references():
    report = _report([_finding()])
    sarif = s.render_sarif(report, "reports/current.json")
    run = sarif["runs"][0]
    result = run["results"][0]

    assert run["properties"]["apiSentinelReportIntegrity"]["digest"] == report["integrity"]["digest"]
    assert result["partialFingerprints"]["apiSentinelFindingIntegrity"] == (
        report["findings"][0]["evidence_integrity"]["digest"]
    )

    tampered = json.loads(json.dumps(report))
    tampered["findings"][0]["evidence"][0] = "edited after sealing"
    untrusted = s.render_sarif(tampered, "reports/current.json")["runs"][0]
    assert "properties" not in untrusted
    assert "partialFingerprints" not in untrusted["results"][0]


def test_report_renderers_name_full_finding_digest_accurately():
    report = _report([_finding()])
    html = s.render_html(report)
    markdown = s.render_markdown(report)
    assert "Finding integrity SHA-256" in html
    assert "Finding integrity SHA-256" in markdown
    assert "Evidence SHA-256" not in html + markdown


def test_report_validation_rejects_exponent_overflow_from_json(tmp_path):
    report = _report([_finding()])
    raw = json.dumps(report, separators=(",", ":"))
    marker = '"resource_id":"1"'
    assert marker in raw
    raw = raw.replace(marker, '"resource_id":"1","overflow":1e999', 1)
    path = tmp_path / "non-finite.json"
    path.write_text(raw, encoding="utf-8")

    loaded = s.load_report_file(str(path))
    result = s.validate_report_data(loaded)

    assert not result["valid"]
    assert any("non-finite numeric value" in error for error in result["errors"])


def test_report_validation_rejects_excessive_nesting_before_integrity_hashing():
    report = _report([_finding()])
    nested = "leaf"
    for _ in range(s._MAX_REPORT_JSON_DEPTH + 2):
        nested = {"nested": nested}
    report["extra_untrusted"] = nested

    result = s.validate_report_data(report)

    assert not result["valid"]
    assert any("nesting limit" in error for error in result["errors"])


def test_report_validation_rejects_non_json_in_memory_values():
    report = _report([_finding()])
    report["extra_untrusted"] = object()

    result = s.validate_report_data(report)

    assert not result["valid"]
    assert any("not representable as JSON" in error for error in result["errors"])


def test_report_validation_enforces_json_value_count_limit(monkeypatch):
    report = _report([_finding()])
    monkeypatch.setattr(s, "_MAX_REPORT_JSON_NODES", 3)

    result = s.validate_report_data(report)

    assert not result["valid"]
    assert any("value limit" in error for error in result["errors"])


def test_integrity_verification_fails_closed_for_non_finite_payload():
    payload = {"nested": {"value": float("inf")}}
    block = {
        "algorithm": s._REPORT_INTEGRITY_ALGORITHM,
        "canonicalization": s._REPORT_CANONICALIZATION,
        "scope": "report-without-integrity",
        "security_note": s._REPORT_INTEGRITY_SECURITY_NOTE,
        "digest": "0" * 64,
    }

    assert not s._verify_integrity_block(payload, block, "report-without-integrity")


def test_historical_comparison_reports_access_pair_coverage_change():
    baseline = _report_with_access_pair_coverage(96.0)
    current = _report_with_access_pair_coverage(81.5)

    result = s.compare_reports(current, baseline)

    assert result["comparison_version"] == 2
    assert result["coverage_change"] == {
        "baseline_access_pair_coverage_percent": 96.0,
        "current_access_pair_coverage_percent": 81.5,
        "drop_percentage_points": 14.5,
    }


def test_historical_comparison_marks_coverage_as_unavailable_when_either_report_lacks_it():
    baseline = _report_with_access_pair_coverage(96.0)
    current = _report_with_access_pair_coverage(None)

    result = s.compare_reports(current, baseline)

    assert result["coverage_change"] == {
        "baseline_access_pair_coverage_percent": 96.0,
        "current_access_pair_coverage_percent": None,
        "drop_percentage_points": None,
    }
