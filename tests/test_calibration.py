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
