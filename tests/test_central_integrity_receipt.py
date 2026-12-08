from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from central_intelligence import (  # noqa: E402
    _build_finding_chain,
    _central_finding_sha256,
    _central_report_sha256,
    analyze_central_intelligence,
    create_central_integrity_receipt,
    validate_provenance_integrity,
    verify_central_integrity_receipt,
    refresh_central_provenance_integrity,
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


def test_detached_receipt_round_trip(tmp_path):
    report = _central_report(tmp_path)
    receipt = create_central_integrity_receipt(report, "0.47.66")

    result = verify_central_integrity_receipt(report, receipt)
    assert result["status"] == "pass"
    assert result["report_digest_status"] == "pass"
    assert result["finding_chain_status"] == "pass"
    assert result["finding_count_status"] == "pass"
    assert receipt["finding_count"] == len(report["findings"])
    assert "not_a_signature" in receipt["scope"]


def test_receipt_detects_report_change_even_after_internal_hashes_are_rebuilt(tmp_path):
    report = _central_report(tmp_path)
    receipt = create_central_integrity_receipt(report, "0.47.66")

    # Simulate an editor who can rewrite the report and recompute all embedded
    # unkeyed hashes. The separately retained receipt must still detect drift.
    report["findings"][0]["message"] += " altered and rehashed"
    for finding in report["findings"]:
        finding["central_finding_sha256"] = _central_finding_sha256(finding)
    report["finding_chain"] = _build_finding_chain(report["findings"])
    report["central_report_sha256"] = _central_report_sha256(report)
    report["provenance_integrity"] = validate_provenance_integrity(report)

    assert validate_provenance_integrity(report)["status"] == "pass"
    result = verify_central_integrity_receipt(report, receipt)
    assert result["status"] == "review_required"
    assert "receipt_report_digest_mismatch" in result["issue_codes"]
    assert "receipt_finding_chain_mismatch" in result["issue_codes"]


def test_receipt_rejects_unknown_fields_and_invalid_metadata(tmp_path):
    report = _central_report(tmp_path)
    receipt = create_central_integrity_receipt(report, "0.47.66")

    extra = dict(receipt, extra="not-allowed")
    assert verify_central_integrity_receipt(report, extra)["status"] == "invalid_receipt"

    malformed = dict(receipt, finding_count=True)
    result = verify_central_integrity_receipt(report, malformed)
    assert result["status"] == "invalid_receipt"
    assert result["issue_codes"] == ["receipt_metadata_invalid"]


def test_receipt_creation_refuses_report_with_failed_integrity(tmp_path):
    report = _central_report(tmp_path)
    report["summary"]["findings"] += 1
    try:
        create_central_integrity_receipt(report, "0.47.66")
    except ValueError as exc:
        assert "has not passed" in str(exc)
    else:
        raise AssertionError("receipt creation must refuse a report with failed integrity")


def test_redaction_is_applied_before_resealing_and_receipt_creation(tmp_path):
    import api_sentinel

    report = _central_report(tmp_path)
    report["findings"][0]["api_token"] = "EXAMPLE_NOT_A_REAL_SECRET_VALUE"
    refresh_central_provenance_integrity(report)

    safe_report = api_sentinel.redact(report)
    refresh_central_provenance_integrity(safe_report)
    assert safe_report["findings"][0]["api_token"] == "[REDACTED]"
    assert validate_provenance_integrity(safe_report)["status"] == "pass"

    receipt = create_central_integrity_receipt(safe_report, "0.47.67")
    assert verify_central_integrity_receipt(safe_report, receipt)["status"] == "pass"


def test_hmac_receipt_round_trip_requires_the_correct_key(tmp_path):
    report = _central_report(tmp_path)
    key = b"test-only-hmac-key-0123456789-abcdef"
    receipt = create_central_integrity_receipt(
        report, "0.47.67", hmac_key=key, key_id="test-key-slot"
    )
    assert receipt["receipt_version"] == 2
    assert "test-only-hmac-key" not in json.dumps(receipt)

    verified = verify_central_integrity_receipt(report, receipt, hmac_key=key)
    assert verified["status"] == "pass"
    assert verified["authentication_status"] == "pass"

    required = verify_central_integrity_receipt(report, receipt)
    assert required["status"] == "authentication_required"
    assert required["issue_codes"] == ["receipt_hmac_key_required"]

    wrong = verify_central_integrity_receipt(report, receipt, hmac_key=b"wrong-key-0123456789-abcdef-123456")
    assert wrong["status"] == "authentication_failed"
    assert wrong["issue_codes"] == ["receipt_hmac_mismatch"]


def test_hmac_receipt_rejects_short_keys(tmp_path):
    report = _central_report(tmp_path)
    try:
        create_central_integrity_receipt(report, "0.47.67", hmac_key=b"too-short")
    except ValueError as exc:
        assert "at least 32 bytes" in str(exc)
    else:
        raise AssertionError("short HMAC keys must be rejected")


def test_cli_exports_and_verifies_detached_receipt(tmp_path, capsys):
    import api_sentinel

    config_dir = tmp_path / "inputs"
    config_dir.mkdir()
    _central_report(config_dir)
    report_path = tmp_path / "central-report.json"
    receipt_path = tmp_path / "central-report.receipt.json"

    export_code = api_sentinel.cli([
        "--central-audit", str(config_dir / "central.json"),
        "--central-output", str(report_path),
        "--central-receipt-output", str(receipt_path),
    ])
    export_output = capsys.readouterr().out
    assert report_path.exists() and receipt_path.exists()
    assert "Detached central integrity receipt" in export_output
    # Existing review-lead exit semantics remain unchanged: findings need review.
    assert export_code == api_sentinel.EXIT_UNDETERMINED

    verify_code = api_sentinel.cli([
        "--verify-central-receipt", str(report_path),
        "--central-receipt", str(receipt_path),
    ])
    verify_output = capsys.readouterr().out
    assert verify_code == api_sentinel.EXIT_OK
    assert "Detached central receipt: pass" in verify_output

    saved = json.loads(report_path.read_text(encoding="utf-8"))
    saved["summary"]["findings"] += 1
    report_path.write_text(json.dumps(saved), encoding="utf-8")
    tampered_code = api_sentinel.cli([
        "--verify-central-receipt", str(report_path),
        "--central-receipt", str(receipt_path),
    ])
    tampered_output = capsys.readouterr().out
    assert tampered_code == api_sentinel.EXIT_UNDETERMINED
    assert "receipt_report_digest_mismatch" in tampered_output


def test_cli_exports_and_verifies_hmac_receipt_from_environment(tmp_path, capsys, monkeypatch):
    import api_sentinel

    config_dir = tmp_path / "inputs"
    config_dir.mkdir()
    synthetic_report = _central_report(config_dir)
    synthetic_report["findings"][0]["api_token"] = "EXAMPLE_NOT_A_REAL_SECRET_VALUE"
    refresh_central_provenance_integrity(synthetic_report)
    monkeypatch.setattr(api_sentinel, "analyze_central_intelligence",
                        lambda _path: synthetic_report)
    report_path = tmp_path / "central-report.json"
    receipt_path = tmp_path / "central-report.receipt.json"
    env_name = "API_SENTINEL_TEST_RECEIPT_HMAC_KEY"
    monkeypatch.setenv(env_name, "test-receipt-key-material-0123456789-abcdef")

    api_sentinel.cli([
        "--central-audit", str(config_dir / "central.json"),
        "--central-output", str(report_path),
        "--central-receipt-output", str(receipt_path),
        "--central-receipt-hmac-env", env_name,
    ])
    capsys.readouterr()
    saved_report = json.loads(report_path.read_text(encoding="utf-8"))
    assert saved_report["findings"][0]["api_token"] == "[REDACTED]"
    assert verify_central_integrity_receipt(
        saved_report, json.loads(receipt_path.read_text(encoding="utf-8")),
        hmac_key=b"test-receipt-key-material-0123456789-abcdef",
    )["status"] == "pass"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["receipt_version"] == 2
    assert receipt["authentication"]["key_id"] == env_name

    verified_code = api_sentinel.cli([
        "--verify-central-receipt", str(report_path),
        "--central-receipt", str(receipt_path),
        "--central-receipt-hmac-env", env_name,
    ])
    verified_output = capsys.readouterr().out
    assert verified_code == api_sentinel.EXIT_OK
    assert "authentication=pass" in verified_output

    monkeypatch.setenv(env_name, "wrong-receipt-key-material-0123456789-abcdef")
    wrong_code = api_sentinel.cli([
        "--verify-central-receipt", str(report_path),
        "--central-receipt", str(receipt_path),
        "--central-receipt-hmac-env", env_name,
    ])
    wrong_output = capsys.readouterr().out
    assert wrong_code == api_sentinel.EXIT_UNDETERMINED
    assert "receipt_hmac_mismatch" in wrong_output


def test_hmac_receipt_can_pin_expected_key_id(tmp_path):
    report = _central_report(tmp_path)
    key = b"test-only-hmac-key-0123456789-abcdef"
    receipt = create_central_integrity_receipt(
        report, "0.47.68", hmac_key=key, key_id="production-key-2026"
    )

    accepted = verify_central_integrity_receipt(
        report, receipt, hmac_key=key, expected_key_id="production-key-2026"
    )
    assert accepted["status"] == "pass"
    assert accepted["authentication_status"] == "pass"

    rejected = verify_central_integrity_receipt(
        report, receipt, hmac_key=key, expected_key_id="staging-key-2026"
    )
    assert rejected["status"] == "authentication_failed"
    assert rejected["issue_codes"] == ["receipt_key_id_mismatch"]


def test_expected_key_id_rejects_legacy_unkeyed_receipt(tmp_path):
    report = _central_report(tmp_path)
    receipt = create_central_integrity_receipt(report, "0.47.68")
    result = verify_central_integrity_receipt(
        report, receipt, expected_key_id="production-key-2026"
    )
    assert result["status"] == "authentication_failed"
    assert result["issue_codes"] == ["receipt_key_id_not_present"]


def test_cli_can_pin_expected_receipt_key_id(tmp_path, capsys, monkeypatch):
    import api_sentinel

    config_dir = tmp_path / "inputs"
    config_dir.mkdir()
    _central_report(config_dir)
    report_path = tmp_path / "central-report.json"
    receipt_path = tmp_path / "central-report.receipt.json"
    env_name = "API_SENTINEL_PINNED_RECEIPT_KEY"
    monkeypatch.setenv(env_name, "test-receipt-key-material-0123456789-abcdef")

    api_sentinel.cli([
        "--central-audit", str(config_dir / "central.json"),
        "--central-output", str(report_path),
        "--central-receipt-output", str(receipt_path),
        "--central-receipt-hmac-env", env_name,
    ])
    capsys.readouterr()

    good = api_sentinel.cli([
        "--verify-central-receipt", str(report_path),
        "--central-receipt", str(receipt_path),
        "--central-receipt-hmac-env", env_name,
        "--central-receipt-expected-key-id", env_name,
    ])
    assert good == api_sentinel.EXIT_OK
    capsys.readouterr()

    bad = api_sentinel.cli([
        "--verify-central-receipt", str(report_path),
        "--central-receipt", str(receipt_path),
        "--central-receipt-hmac-env", env_name,
        "--central-receipt-expected-key-id", "another-key-slot",
    ])
    output = capsys.readouterr().out
    assert bad == api_sentinel.EXIT_UNDETERMINED
    assert "receipt_key_id_mismatch" in output
