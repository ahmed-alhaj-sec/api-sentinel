from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from central_intelligence import (  # noqa: E402
    _central_finding_sha256,
    analyze_central_intelligence,
    render_central_html,
    render_central_sarif,
    validate_provenance_integrity,
)


def _write(path: Path, document: dict) -> None:
    path.write_text(json.dumps(document), encoding="utf-8")


def _central_report(tmp_path: Path) -> dict:
    authorization = {
        "version": 1,
        "principals": [
            {"name": "owner", "roles": ["owner"]},
            {"name": "reader", "roles": ["reader"]},
        ],
        "resources": [{"id": "document-1", "owner": "owner", "visibility": "private"}],
        "actions": ["read"],
        "policy": {"owner_actions": ["read"]},
        "observations": [
            {"principal": "reader", "resource": "document-1", "action": "read", "outcome": "allow"}
        ],
    }
    _write(tmp_path / "authorization.json", authorization)
    _write(tmp_path / "central.json", {
        "version": 1,
        "inputs": {"authorization": "authorization.json"},
    })
    return analyze_central_intelligence(str(tmp_path / "central.json"))


def test_integrity_audit_is_attached_to_generated_central_report(tmp_path):
    report = _central_report(tmp_path)
    integrity = report["provenance_integrity"]

    assert integrity["checked_findings"] == len(report["findings"])
    assert integrity["valid_findings"] == len(report["findings"])
    assert integrity["invalid_findings"] == 0
    assert integrity["issue_count"] == 0
    assert "not_authenticity" in integrity["scope"]
    assert all("source_finding_sha256" in item for item in report["findings"])
    assert all(item["central_finding_sha256"] == _central_finding_sha256(item)
               for item in report["findings"])


def test_integrity_summary_is_exposed_in_html_and_sarif(tmp_path):
    report = _central_report(tmp_path)

    html = render_central_html(report)
    assert "Provenance metadata integrity" in html
    assert "metadata consistency only" in html
    assert "Central normalized finding SHA-256" in html
    assert "Ordered finding chain status: pass" in html

    sarif = render_central_sarif(report, "0.47.64")
    properties = sarif["runs"][0]["properties"]["provenance_integrity"]
    assert properties["checked_findings"] == len(report["findings"])
    assert properties["status"] == "pass"
    assert properties["invalid_findings"] == 0
    assert "central_finding_sha256" in sarif["runs"][0]["results"][0]["properties"]
    assert properties["authenticity_verified"] is False
    assert properties["signature_verified"] is False


def test_legacy_central_reports_still_render_without_integrity_block():
    legacy = {"findings": [], "summary": {}, "correlations": [], "limitations": []}

    assert "Provenance metadata integrity" not in render_central_html(legacy)
    sarif = render_central_sarif(legacy, "0.47.64")
    assert "provenance_integrity" not in sarif["runs"][0]["properties"]


def test_tampered_central_finding_is_flagged_after_report_generation(tmp_path):
    report = _central_report(tmp_path)
    report["findings"][0]["message"] += " changed"
    audit = validate_provenance_integrity(report)
    assert audit["status"] == "review_required"
    assert audit["invalid_findings"] == 1
    assert "central_finding_digest_mismatch" in audit["issues"][0]["details"]
    html = render_central_html(report)
    assert "Status: review_required" in html
    sarif = render_central_sarif(report, "0.47.64")
    assert sarif["runs"][0]["properties"]["provenance_integrity"]["status"] == "review_required"


def test_central_cli_prints_live_provenance_status(tmp_path, capsys):
    import api_sentinel

    report = _central_report(tmp_path)
    code = api_sentinel.cli(["--central-audit", str(tmp_path / "central.json")])
    output = capsys.readouterr().out

    assert code == api_sentinel.EXIT_UNDETERMINED
    assert "Provenance metadata: status=pass" in output
    assert "finding_chain=pass" in output
    assert f"checked={len(report['findings'])}" in output
    assert "omitted_issue_records=0" in output


def test_central_report_checksum_detects_summary_tampering(tmp_path):
    report = _central_report(tmp_path)
    assert report["central_report_sha256"]
    audit = validate_provenance_integrity(report)
    assert audit["report_digest_status"] == "pass"
    assert audit["status"] == "pass"

    report["summary"]["findings"] += 1
    audit = validate_provenance_integrity(report)
    assert audit["status"] == "review_required"
    assert audit["report_digest_status"] == "mismatch"
    assert "central_report_digest_mismatch" in {
        issue["code"] for issue in audit["issues"]
    }


def test_v3_report_requires_its_top_level_checksum(tmp_path):
    report = _central_report(tmp_path)
    report.pop("central_report_sha256")
    audit = validate_provenance_integrity(report)
    assert audit["status"] == "review_required"
    assert audit["report_digest_status"] == "missing"
    assert "missing_central_report_sha256" in {
        issue["code"] for issue in audit["issues"]
    }


def test_html_and_sarif_show_live_report_checksum_status(tmp_path):
    report = _central_report(tmp_path)
    report["correlations"].append({"tampered": True})

    html = render_central_html(report)
    assert "Report checksum status: mismatch" in html

    sarif = render_central_sarif(report, "0.47.64")
    integrity = sarif["runs"][0]["properties"]["provenance_integrity"]
    assert integrity["report_digest_status"] == "mismatch"
    assert integrity["status"] == "review_required"


def test_cli_returns_undetermined_for_report_integrity_problem_without_findings(tmp_path, monkeypatch, capsys):
    import api_sentinel

    report = _central_report(tmp_path)
    report["findings"] = []
    report["summary"]["findings"] = 0
    # Keep the original checksum to simulate a report payload changed after analysis.
    monkeypatch.setattr(api_sentinel, "analyze_central_intelligence", lambda _path: report)
    config = tmp_path / "central-config.json"
    config.write_text("{}", encoding="utf-8")

    code = api_sentinel.cli(["--central-audit", str(config)])
    output = capsys.readouterr().out
    assert code == api_sentinel.EXIT_UNDETERMINED
    assert "report_digest=mismatch" in output


def test_malformed_report_checksum_is_rejected(tmp_path):
    report = _central_report(tmp_path)
    report["central_report_sha256"] = "not-a-sha256"
    audit = validate_provenance_integrity(report)
    assert audit["status"] == "review_required"
    assert audit["report_digest_status"] == "invalid"
    assert "invalid_central_report_sha256" in {issue["code"] for issue in audit["issues"]}


def test_report_finding_chain_detects_removal_and_is_reflected_in_renderers(tmp_path):
    report = _central_report(tmp_path)
    assert report["finding_chain"]["record_count"] == len(report["findings"])
    report["findings"].pop()
    audit = validate_provenance_integrity(report)
    assert audit["status"] == "review_required"
    assert audit["finding_chain_status"] == "mismatch"
    assert "finding_chain_length_mismatch" in {issue["code"] for issue in audit["issues"]}

    html = render_central_html(report)
    assert "Ordered finding chain status: mismatch" in html
    sarif = render_central_sarif(report, "0.47.65")
    props = sarif["runs"][0]["properties"]["provenance_integrity"]
    assert props["finding_chain_status"] == "mismatch"
