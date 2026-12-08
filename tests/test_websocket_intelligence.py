from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import websocket_intelligence as ws  # noqa: E402


def _document(**updates):
    document = {
        "schema_version": 1,
        "endpoint": "wss://api.example.test/realtime",
        "policy": {
            "allowed_origins": ["https://app.example.test"],
            "require_origin": True,
            "require_auth_header": True,
            "allowed_subprotocols": ["graphql-transport-ws"],
            "max_message_bytes": 4096,
            "event_roles": {"private.profile.read": ["admin"]},
        },
        "observations": [{
            "handshake": {"status": 101, "headers": {
                "Upgrade": "websocket", "Connection": "keep-alive, Upgrade",
                "Sec-WebSocket-Accept": "opaque-accept-value",
                "Origin": "https://app.example.test",
                "Sec-WebSocket-Protocol": "graphql-transport-ws",
                "Authorization": "Bearer TOP-SECRET-TOKEN",
            }},
            "messages": [
                {"direction": "client_to_server", "event": "private.profile.read", "role": "admin",
                 "authorization": "allowed", "size_bytes": 120},
                {"direction": "client_to_server", "event": "private.profile.read", "role": "guest",
                 "authorization": "denied", "size_bytes": 80},
            ],
        }],
    }
    document.update(updates)
    return document


def _write(path: Path, document: dict) -> str:
    path.write_text(json.dumps(document), encoding="utf-8")
    return str(path)


def test_valid_websocket_capture_matches_explicit_policy_and_redacts_credentials(tmp_path):
    doc = _document()
    result = ws.analyze_websocket_document(doc)
    assert result["feature"] == "websocket-intelligence"
    assert result["status"] == "static_checks_passed"
    assert result["summary"]["messages"] == 2
    assert result["summary"]["authorization_policy_mismatches"] == 0
    rendered = json.dumps(result)
    assert "TOP-SECRET-TOKEN" not in rendered
    assert "opaque-accept-value" not in rendered
    assert "/realtime" not in rendered
    assert result["endpoint_host"] == "api.example.test"



def test_websocket_accept_is_verified_against_the_paired_request_key():
    doc = _document()
    handshake = doc["observations"][0]["handshake"]
    handshake["request_headers"] = {"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
    handshake["headers"]["Sec-WebSocket-Accept"] = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

    result = ws.analyze_websocket_document(doc)

    codes = {item["code"] for item in result["findings"]}
    assert "websocket-accept-verified" in codes
    assert "websocket-accept-invalid" not in codes


def test_websocket_accept_mismatch_is_reported_without_echoing_handshake_values():
    doc = _document()
    handshake = doc["observations"][0]["handshake"]
    handshake["request_headers"] = {"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
    handshake["headers"]["Sec-WebSocket-Accept"] = "incorrect-accept-value"

    result = ws.analyze_websocket_document(doc)

    finding = next(item for item in result["findings"] if item["code"] == "websocket-accept-invalid")
    assert finding["confidence"] == "medium"
    rendered = json.dumps(result)
    assert "dGhlIHNhbXBsZSBub25jZQ==" not in rendered
    assert "incorrect-accept-value" not in rendered


def test_websocket_accept_invalid_client_key_is_not_used_for_derivation():
    doc = _document()
    handshake = doc["observations"][0]["handshake"]
    handshake["request_headers"] = {"Sec-WebSocket-Key": "not-a-canonical-nonce"}

    result = ws.analyze_websocket_document(doc)

    assert any(item["code"] == "websocket-key-invalid" for item in result["findings"])
    assert not any(item["code"] == "websocket-accept-verified" for item in result["findings"])


def test_websocket_accept_verification_stays_unverified_without_request_capture():
    result = ws.analyze_websocket_document(_document())
    codes = {item["code"] for item in result["findings"]}
    assert "websocket-accept-verified" not in codes
    assert "websocket-accept-invalid" not in codes


def test_websocket_accept_multiple_response_values_are_ambiguous():
    doc = _document()
    handshake = doc["observations"][0]["handshake"]
    handshake["request_headers"] = {"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
    handshake["headers"]["Sec-WebSocket-Accept"] = [
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "second-value",
    ]

    result = ws.analyze_websocket_document(doc)

    assert any(item["code"] == "websocket-accept-ambiguous" for item in result["findings"])


def test_websocket_request_headers_are_strictly_validated():
    doc = _document()
    doc["observations"][0]["handshake"]["request_headers"] = "not-an-object"
    with pytest.raises(ws.WebSocketAnalysisError, match="request_headers"):
        ws.analyze_websocket_document(doc)

def test_handshake_policy_mismatches_are_reported_without_echoing_header_values():
    doc = _document()
    headers = doc["observations"][0]["handshake"]["headers"]
    headers["Origin"] = "https://attacker.example.test"
    headers.pop("Authorization")
    headers["Sec-WebSocket-Protocol"] = "unexpected-protocol"
    result = ws.analyze_websocket_document(doc)
    codes = {item["code"] for item in result["findings"]}
    assert {"origin-not-allowed", "authentication-header-missing", "subprotocol-not-allowed"} <= codes
    rendered = json.dumps(result)
    assert "attacker.example.test" not in rendered
    assert "unexpected-protocol" not in rendered



def test_websocket_response_must_select_at_most_one_subprotocol_even_if_all_are_allowed():
    doc = _document()
    doc["policy"]["allowed_subprotocols"] = ["graphql-transport-ws", "graphql-ws"]
    doc["observations"][0]["handshake"]["headers"]["Sec-WebSocket-Protocol"] = (
        "graphql-transport-ws, graphql-ws")

    result = ws.analyze_websocket_document(doc)

    assert any(item["code"] == "subprotocol-selection-ambiguous" for item in result["findings"])


def test_websocket_multiple_protocol_header_fields_are_detected_without_allowlist():
    doc = _document()
    del doc["policy"]["allowed_subprotocols"]
    doc["observations"][0]["handshake"]["headers"]["Sec-WebSocket-Protocol"] = [
        "graphql-transport-ws", "graphql-ws",
    ]

    result = ws.analyze_websocket_document(doc)

    assert any(item["code"] == "subprotocol-selection-ambiguous" for item in result["findings"])


def test_websocket_selected_subprotocol_must_be_a_valid_token():
    doc = _document()
    doc["observations"][0]["handshake"]["headers"]["Sec-WebSocket-Protocol"] = "graphql protocol"

    result = ws.analyze_websocket_document(doc)

    assert any(item["code"] == "subprotocol-selection-invalid" for item in result["findings"])


def test_selected_subprotocol_must_match_a_client_offer():
    doc = _document()
    handshake = doc["observations"][0]["handshake"]
    handshake["request_headers"] = {
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Protocol": "graphql-transport-ws, graphql-ws",
    }
    handshake["headers"]["Sec-WebSocket-Protocol"] = "graphql-transport-ws"

    result = ws.analyze_websocket_document(doc)
    codes = {item["code"] for item in result["findings"]}

    assert "subprotocol-selection-verified" in codes
    assert "subprotocol-selected-not-offered" not in codes


def test_selected_subprotocol_not_in_client_offer_is_reported_without_echoing_values():
    doc = _document()
    handshake = doc["observations"][0]["handshake"]
    handshake["request_headers"] = {"Sec-WebSocket-Protocol": "graphql-ws"}
    handshake["headers"]["Sec-WebSocket-Protocol"] = "graphql-transport-ws"

    result = ws.analyze_websocket_document(doc)
    finding = next(item for item in result["findings"]
                   if item["code"] == "subprotocol-selected-not-offered")

    assert finding["severity"] == "warning"
    rendered = json.dumps(result)
    assert "graphql-ws" not in rendered
    assert "graphql-transport-ws" not in rendered


def test_selected_subprotocol_without_any_captured_client_offer_is_reported():
    doc = _document()
    doc["observations"][0]["handshake"]["request_headers"] = {"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}

    result = ws.analyze_websocket_document(doc)

    assert any(item["code"] == "subprotocol-selected-without-offer" for item in result["findings"])


def test_missing_request_capture_keeps_subprotocol_offer_unverified_not_failed():
    result = ws.analyze_websocket_document(_document())
    codes = {item["code"] for item in result["findings"]}

    assert "subprotocol-offer-unobserved" in codes
    assert "subprotocol-selected-not-offered" not in codes
    assert "subprotocol-selected-without-offer" not in codes


def test_invalid_client_subprotocol_offer_is_reported_without_echoing_value():
    doc = _document()
    handshake = doc["observations"][0]["handshake"]
    handshake["request_headers"] = {"Sec-WebSocket-Protocol": "graphql protocol"}

    result = ws.analyze_websocket_document(doc)
    codes = {item["code"] for item in result["findings"]}

    assert "subprotocol-offer-invalid" in codes
    assert "subprotocol-selected-not-offered" not in codes
    assert "graphql protocol" not in json.dumps(result)

def test_event_authorization_mismatch_and_unknown_observations_are_separated():
    doc = _document()
    messages = doc["observations"][0]["messages"]
    messages[1]["authorization"] = "allowed"
    messages.append({"direction": "client_to_server", "event": "private.profile.read", "role": "guest",
                     "authorization": "unknown", "size_bytes": 22})
    result = ws.analyze_websocket_document(doc)
    assert result["summary"]["authorization_policy_mismatches"] == 1
    assert result["summary"]["unassessed_protected_event_observations"] == 1
    codes = [item["code"] for item in result["findings"]]
    assert "event-authorization-policy-mismatch" in codes
    assert "event-authorization-unobserved" in codes


def test_message_size_limit_is_checked_from_metadata_only():
    doc = _document()
    doc["observations"][0]["messages"][0]["size_bytes"] = 5000
    result = ws.analyze_websocket_document(doc)
    assert result["summary"]["oversized_messages"] == 1
    assert any(item["code"] == "message-size-exceeds-policy" for item in result["findings"])


def test_payload_fields_are_rejected_so_raw_messages_cannot_leak_into_reports():
    doc = _document()
    doc["observations"][0]["messages"][0]["payload"] = "PRIVATE-CONTENT"
    with pytest.raises(ws.WebSocketAnalysisError, match="unsupported field"):
        ws.analyze_websocket_document(doc)


def test_duplicate_header_names_case_insensitively_are_rejected():
    doc = _document()
    doc["observations"][0]["handshake"]["headers"]["upgrade"] = "websocket"
    with pytest.raises(ws.WebSocketAnalysisError, match="duplicate header"):
        ws.analyze_websocket_document(doc)


@pytest.mark.parametrize("endpoint", [
    "https://api.example.test/ws", "wss://user:pass@api.example.test/ws",
    "wss://api.example.test/ws?token=secret", "wss://api.example.test/ws#fragment",
])
def test_endpoint_must_be_ws_without_embedded_credentials_or_query(endpoint):
    doc = _document(endpoint=endpoint)
    with pytest.raises(ws.WebSocketAnalysisError, match="endpoint"):
        ws.analyze_websocket_document(doc)


def test_input_loader_rejects_duplicate_json_keys(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
    with pytest.raises(ws.WebSocketAnalysisError, match="duplicate JSON key"):
        ws.analyze_websocket(str(path))


def test_file_analysis_writes_a_structured_offline_report(tmp_path):
    source = _write(tmp_path / "capture.json", _document())
    result = ws.analyze_websocket(source)
    assert result["analysis"] == "offline-observation"
    assert "No network connections" in result["limitations"][0]


def test_cli_writes_websocket_report_and_returns_policy_exit_for_observed_mismatch(tmp_path, capsys):
    import api_sentinel as sentinel

    doc = _document()
    doc["observations"][0]["messages"][1]["authorization"] = "allowed"
    source = _write(tmp_path / "capture.json", doc)
    output = tmp_path / "report.json"
    code = sentinel.cli(["--websocket-audit", source, "--websocket-output", str(output)])
    captured = capsys.readouterr()
    report = json.loads(output.read_text(encoding="utf-8"))
    assert code == sentinel.EXIT_POLICY
    assert "WebSocket Intelligence" in captured.out
    assert report["summary"]["authorization_policy_mismatches"] == 1


def test_cli_refuses_websocket_output_without_input(tmp_path, capsys):
    import api_sentinel as sentinel

    code = sentinel.cli(["--websocket-output", str(tmp_path / "report.json")])
    captured = capsys.readouterr()
    assert code == sentinel.EXIT_CONFIG
    assert "--websocket-output requires --websocket-audit" in captured.err


def test_event_role_policy_applies_only_to_client_initiated_events():
    doc = _document()
    doc["observations"][0]["messages"][1]["direction"] = "server_to_client"
    doc["observations"][0]["messages"][1]["authorization"] = "allowed"
    result = ws.analyze_websocket_document(doc)
    assert result["summary"]["protected_event_observations"] == 1
    assert result["summary"]["authorization_policy_mismatches"] == 0


def test_missing_role_is_reported_as_unassessed_not_rejected():
    doc = _document()
    del doc["observations"][0]["messages"][0]["role"]
    result = ws.analyze_websocket_document(doc)
    assert result["summary"]["unassessed_protected_event_observations"] == 1
    assert any(item["code"] == "event-role-unobserved" for item in result["findings"])


def test_event_authorization_findings_preserve_bounded_correlation_context():
    doc = _document()
    message = doc["observations"][0]["messages"][0]
    message.update({
        "principal": "alice",
        "resource": "profile-1",
        "test_run_id": "run-42",
        "operation": "read-profile",
    })

    result = ws.analyze_websocket_document(doc)

    finding = next(item for item in result["findings"]
                   if item["code"] == "event-authorization-observation")
    assert finding["principal"] == "alice"
    assert finding["resource"] == "profile-1"
    assert finding["test_run_id"] == "run-42"
    assert finding["operation"] == "read-profile"
    assert finding["role"] == "admin"
    assert finding["observed"] == "allow"
    assert "payload" not in finding


def test_message_context_rejects_conflicting_resource_aliases_and_credentials():
    doc = _document()
    message = doc["observations"][0]["messages"][0]
    message.update({"resource": "profile-1", "resource_id": "profile-2"})
    with pytest.raises(ws.WebSocketAnalysisError, match="must match"):
        ws.analyze_websocket_document(doc)

    message.pop("resource_id")
    for unsafe_principal in ("Bearer SECRET-CREDENTIAL", "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"):
        message["principal"] = unsafe_principal
        with pytest.raises(ws.WebSocketAnalysisError, match="credential-like"):
            ws.analyze_websocket_document(doc)


def test_websocket_policy_drift_detects_broadened_origin_and_event_access():
    baseline = {
        "allowed_origins": {"https://app.example.test"},
        "require_origin": True,
        "require_auth_header": True,
        "allowed_subprotocols": {"graphql-transport-ws"},
        "max_message_bytes": 4096,
        "event_roles": {"private.profile.read": {"admin"}},
    }
    current = {
        **baseline,
        "allowed_origins": {"https://app.example.test", "https://extra.example.test"},
        "event_roles": {"private.profile.read": {"admin", "guest"}},
    }
    report = ws.compare_websocket_policies(current, baseline)
    assert report["summary"] == {
        "changes": 2, "breaking_changes": 0,
        "security_regressions": 2, "non_breaking_changes": 0,
    }
    assert {item["change"] for item in report["changes"]} == {
        "allowed-origins-added", "event-role-added",
    }
    assert report["status"] == "review_required"


def test_websocket_policy_drift_distinguishes_tightening_from_relaxation():
    baseline = {
        "require_origin": False,
        "require_auth_header": False,
        "max_message_bytes": 8192,
        "event_roles": {},
    }
    current = {
        "require_origin": True,
        "require_auth_header": True,
        "max_message_bytes": 4096,
        "event_roles": {"private.profile.read": {"admin"}},
    }
    report = ws.compare_websocket_policies(current, baseline)
    assert report["summary"]["breaking_changes"] == 4
    assert report["summary"]["security_regressions"] == 0


def test_websocket_policy_drift_detects_removed_guards_and_reduced_restrictions():
    baseline = {
        "allowed_origins": {"https://app.example.test"},
        "require_origin": True,
        "require_auth_header": True,
        "allowed_subprotocols": {"graphql-transport-ws"},
        "max_message_bytes": 4096,
        "event_roles": {"private.profile.read": {"admin"}},
    }
    current = {}
    report = ws.compare_websocket_policies(current, baseline)
    assert report["summary"]["security_regressions"] == 6
    assert report["summary"]["breaking_changes"] == 0
    assert report["status"] == "review_required"


def test_websocket_policy_drift_is_empty_for_identical_policies():
    policy = ws._validate_policy(_document()["policy"])
    report = ws.compare_websocket_policies(policy, policy)
    assert report["summary"] == {
        "changes": 0, "breaking_changes": 0,
        "security_regressions": 0, "non_breaking_changes": 0,
    }
    assert report["status"] == "compatible"


def test_cli_websocket_baseline_reports_policy_expansion_and_returns_policy_exit(tmp_path):
    import api_sentinel as sentinel

    current = _document()
    current["policy"]["event_roles"]["private.profile.read"].append("guest")
    current_path = _write(tmp_path / "current.json", current)
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps({"schema_version": 1, "policy": _document()["policy"]}),
                             encoding="utf-8")
    output = tmp_path / "websocket-drift.json"
    code = sentinel.cli([
        "--websocket-audit", current_path,
        "--websocket-baseline", str(baseline_path),
        "--websocket-output", str(output),
    ])
    report = json.loads(output.read_text(encoding="utf-8"))
    assert code == sentinel.EXIT_POLICY
    assert report["policy_drift"]["summary"]["security_regressions"] == 1
    assert report["policy_drift"]["changes"][0]["change"] == "event-role-added"
    assert report["status"] == "review_required"


def test_websocket_baseline_rejects_unknown_fields_and_wrong_schema_version(tmp_path):
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"schema_version": 1, "policy": {}, "unexpected": True}),
                        encoding="utf-8")
    with pytest.raises(ws.WebSocketAnalysisError, match="unsupported field"):
        ws.analyze_websocket_document(_document(), ws._load_policy_baseline(str(baseline)))

    baseline.write_text(json.dumps({"schema_version": 2, "policy": {}}), encoding="utf-8")
    with pytest.raises(ws.WebSocketAnalysisError, match="schema_version"):
        ws._load_policy_baseline(str(baseline))


def test_cli_websocket_baseline_requires_current_observation_file(tmp_path, capsys):
    import api_sentinel as sentinel

    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"schema_version": 1, "policy": {}}), encoding="utf-8")
    code = sentinel.cli(["--websocket-baseline", str(baseline)])
    captured = capsys.readouterr()
    assert code == sentinel.EXIT_CONFIG
    assert "requires --websocket-audit" in captured.err
