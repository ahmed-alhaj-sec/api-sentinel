"""Severity/confidence calibration and copy-ready Markdown report regressions."""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import api_sentinel as s  # noqa: E402


def make_finding(*, severity="critical", confidence="high", method="GET", recheck=None, score=90):
    details = {"owner_identity": "owner", "accessing_identity": "other", "resource_id": "r-1",
               "http_status": 200, "response_bytes": 128}
    if recheck is not None:
        details["recheck"] = recheck
    return s.Finding(
        check="authorization-boundary", severity=severity, confidence=confidence, score=score,
        evidence=["the non-owner received the owner's identified resource"],
        recommendation="verify authorization at the object boundary", endpoint="https://api.test/items/r-1",
        method=method, status="confirmed", details=details,
    )


def make_report(finding):
    return s.make_report("https://api.test", None, [finding],
                         {"checks_run": 1, "passed": 0, "requests_sent": 4, "owned_resources_tested": 1},
                         "complete")


def test_critical_is_capped_at_high_when_business_impact_was_not_assessed():
    report = make_report(make_finding())
    item = report["findings"][0]
    assessment = item["details"]["calibration"]
    assert item["severity"] == "high"
    assert item["confidence"] == "medium"
    assert item["score"] == 70
    assert assessment["critical_not_inferred"] is True
    assert assessment["impact_assessed"] is False
    assert assessment["automatic_severity_ceiling"] == "high"
    assert report["severity_summary"] == {"critical": 0, "high": 1, "medium": 0, "low": 0}
    assert report["confidence_summary"] == {"high": 0, "medium": 1, "low": 0}


def test_reproduced_finding_keeps_high_confidence_but_not_critical_severity():
    report = make_report(make_finding(recheck="reproduced"))
    item = report["findings"][0]
    assert item["severity"] == "high"
    assert item["confidence"] == "high"
    assert item["score"] == 90
    assert "second pass" in item["details"]["calibration"]["confidence_basis"]


def test_confirmed_state_change_has_separate_impact_basis():
    report = make_report(make_finding(method="PATCH", recheck="reproduced"))
    item = report["findings"][0]
    assert item["severity"] == "high"
    assert item["details"]["calibration"]["impact_basis"] == "cross_identity_state_change"
    assert "subsequent resource state" in item["details"]["calibration"]["severity_basis"]


def test_report_calibration_does_not_mutate_raw_engine_finding():
    raw = make_finding()
    report = make_report(raw)
    assert raw.severity == "critical" and raw.confidence == "high" and raw.score == 90
    assert report["findings"][0]["severity"] == "high"


def test_markdown_report_is_copy_ready_and_escapes_untrusted_values():
    raw = make_finding(recheck="reproduced")
    raw.endpoint = "https://api.test/items/<script>alert(1)</script>|r-1"
    raw.evidence = ["response included <img src=x onerror=alert(1)> and `code` plus [click](javascript:alert(1))"]
    report = make_report(raw)
    page = s.render_markdown(report)
    assert "# API Sentinel Report" in page
    assert "## Executive summary" in page
    assert "Severity basis" in page and "Recommended verification" in page
    assert "<script>" not in page and "<img" not in page
    assert "&#124;" in page and "&#96;" in page and "&#91;" in page


def test_html_and_sarif_include_calibration_context_without_promoting_undetermined_results():
    report = make_report(make_finding(recheck="reproduced"))
    html = s.render_html(report)
    sarif = s.render_sarif(report, "identities.json")
    result = sarif["runs"][0]["results"][0]
    assert "Severity basis" in html and "Business impact is not assessed" in html
    assert result["properties"]["confidence"] == "high"
    assert result["properties"]["severity_assessment"]["critical_not_inferred"] is True
    assert result["properties"]["score_semantics"] == "heuristic evidence score, not CVSS"
    assert report["calibration"]["automatic_severity_ceiling"] == "high"


def test_calibration_is_idempotent_for_a_report_finding():
    finding = make_finding(recheck="reproduced")
    once = s._calibrate_finding(finding)
    snapshot = (once.severity, once.confidence, once.score, dict(once.details or {}))
    twice = s._calibrate_finding(once)
    assert (twice.severity, twice.confidence, twice.score, twice.details) == snapshot


def test_bola_check_name_does_not_promote_unresolved_status_to_confirmed():
    for status in ("needs_manual_confirmation", "needs_input"):
        finding = make_finding()
        finding.status = status
        report = make_report(finding)
        item = report["findings"][0]
        assert item["category"] == "undetermined"
        assert report["summary"]["confirmed"] == 0
        assert report["summary"]["undetermined"] == 1
        sealed = s.seal_report(report)
        assert s.validate_report_data(sealed)["valid"]
        assert s.render_sarif(report, "identities.json")["runs"][0]["results"] == []


def test_nonreproduced_second_pass_cannot_remain_confirmed_in_a_report():
    for outcome in ("not_reproduced", "not_rechecked", "second_pass_only"):
        raw = make_finding(recheck=outcome)
        raw.details["calibration"] = {"model": s._CALIBRATION_VERSION, "confidence_basis": "stale prior assessment"}
        report = make_report(raw)
        item = report["findings"][0]
        assert item["check"] == "authorization-undetermined"
        assert item["status"] == "needs_input"
        assert item["category"] == "undetermined"
        assert item["severity"] == "info"
        assert item["confidence"] == "low"
        assert item["score"] == 0.0
        assert item["details"]["original_check"] == "authorization-boundary"
        assert item["details"]["confirmation_downgrade"]["recheck"] == outcome
        assert "calibration" not in item["details"]
        assert report["summary"]["confirmed"] == 0
        assert raw.check == "authorization-boundary" and raw.status == "confirmed"



def test_invalid_recheck_cannot_bypass_calibration_idempotency_shortcut():
    finding = make_finding(recheck="verified-by-untrusted-input")
    finding.details["calibration"] = {"model": s._CALIBRATION_VERSION,
                                      "confidence_basis": "stale prior assessment"}

    report = make_report(finding)
    item = report["findings"][0]

    assert item["check"] == "authorization-undetermined"
    assert item["status"] == "needs_input"
    assert item["category"] == "undetermined"
    assert item["severity"] == "info"
    assert item["confidence"] == "low"
    assert item["score"] == 0.0
    assert item["details"]["confirmation_downgrade"]["recheck"] == "invalid"
    assert "calibration" not in item["details"]


def test_non_string_recheck_is_downgraded_instead_of_trusted():
    finding = make_finding(recheck={"outcome": "reproduced"})
    report = make_report(finding)
    item = report["findings"][0]

    assert item["category"] == "undetermined"
    assert item["confidence"] == "low"
    assert item["details"]["confirmation_downgrade"]["recheck"] == "invalid"


def test_report_dict_category_uses_the_same_explicit_confirmation_gate():
    base = {"check": "authorization-boundary", "status": "needs_manual_confirmation"}
    assert s._report_category(base) == "undetermined"
    assert s._report_category({**base, "status": "confirmed"}) == "confirmed"
