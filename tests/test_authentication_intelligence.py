from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import authentication_intelligence as auth  # noqa: E402
import api_sentinel as sentinel  # noqa: E402


def write_json(tmp_path, name, doc):
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


def test_openapi_detects_sensitive_operations_without_security(tmp_path):
    path = write_json(tmp_path, "api.json", {
        "openapi": "3.1.0", "info": {"title": "Demo", "version": "1"},
        "paths": {"/admin/users": {"get": {"operationId": "listUsers"}},
                  "/health": {"get": {"operationId": "health"}}},
    })
    result = auth.analyze_authentication(path)
    codes = {item["code"] for item in result["findings"]}
    assert "sensitive-operation-without-security" in codes
    assert result["summary"]["operations"] == 2
    assert result["summary"]["sensitive_unsecured_review_signals"] == 1


def test_operation_security_overrides_global_security_and_explicit_public_is_reviewed(tmp_path):
    path = write_json(tmp_path, "api.json", {
        "openapi": "3.0.3", "info": {"title": "Demo", "version": "1"},
        "components": {"securitySchemes": {"session": {"type": "apiKey", "in": "header", "name": "X-Session"}}},
        "security": [{"session": []}],
        "paths": {"/account/profile": {"get": {"security": []}}},
    })
    result = auth.analyze_authentication(path)
    finding = next(item for item in result["findings"] if item["code"] == "explicitly-public-sensitive-operation")
    assert finding["severity"] == "warning"
    assert result["summary"]["secured_operations"] == 0


def test_openapi_reports_undefined_security_scheme_and_query_api_key(tmp_path):
    path = write_json(tmp_path, "api.json", {
        "openapi": "3.0.0", "info": {"title": "Demo", "version": "1"},
        "components": {"securitySchemes": {"key": {"type": "apiKey", "in": "query", "name": "api_key"}}},
        "security": [{"missing": []}, {"key": []}], "paths": {"/health": {"get": {"responses": {"200": {"description": "ok"}}}}},
    })
    codes = {item["code"] for item in auth.analyze_authentication(path)["findings"]}
    assert "undefined-security-scheme" in codes
    assert "api-key-in-query" in codes


def test_http_observation_detects_cookie_flags_without_leaking_values(tmp_path):
    secret_cookie = "SUPERSENSITIVE-COOKIE-VALUE"
    secret_query = "ULTRASECRETQUERYVALUE"
    path = write_json(tmp_path, "capture.json", {
        "request": {"url": f"https://api.example.test/account?access_token={secret_query}",
                    "headers": {"Authorization": "Bearer TOPSECRETBEARERTOKEN"}},
        "response": {"status": 200, "headers": {
            "Set-Cookie": f"sessionid={secret_cookie}; Path=/; SameSite=None",
            "Cache-Control": "no-cache",
        }},
    })
    result = auth.analyze_authentication(path)
    rendered = json.dumps(result)
    assert "auth-cookie-missing-secure" in {x["code"] for x in result["findings"]}
    assert "auth-cookie-missing-httponly" in {x["code"] for x in result["findings"]}
    assert "credential-like-query-parameters" in {x["code"] for x in result["findings"]}
    assert "TOPSECRETBEARERTOKEN" not in rendered
    assert secret_cookie not in rendered
    assert secret_query not in rendered
    assert result["redaction"]["credential_values_included"] is False


def test_unknown_authorization_scheme_value_is_not_echoed(tmp_path):
    path = write_json(tmp_path, "capture.json", {
        "request_headers": {"Authorization": "SENSITIVE-CUSTOM-CREDENTIAL"},
        "response_headers": {}, "url": "https://example.test/", "status": 200,
    })
    result = auth.analyze_authentication(path)
    assert result["summary"]["authorization_scheme"] == "other"
    assert "SENSITIVE-CUSTOM-CREDENTIAL" not in json.dumps(result)


def test_rejects_duplicate_json_keys(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"request": {}, "request": {}}', encoding="utf-8")
    try:
        auth.analyze_authentication(str(path))
    except ValueError as exc:
        assert "duplicate JSON key" in str(exc)
    else:
        raise AssertionError("duplicate keys must be rejected")


def test_cli_auth_mode_writes_offline_report(tmp_path, capsys):
    source = write_json(tmp_path, "api.json", {"openapi": "3.0.0", "info": {"title": "x", "version": "1"},
                                                "paths": {"/admin": {"get": {}}}})
    output = str(tmp_path / "auth-report.json")
    code = sentinel.cli(["--auth-audit", source, "--auth-output", output])
    assert code == sentinel.EXIT_OK
    assert json.loads(Path(output).read_text()) ["mode"] == "openapi"
    assert "Authentication Intelligence" in capsys.readouterr().out


def test_cli_offline_auth_refuses_target_scanning(tmp_path, capsys):
    source = write_json(tmp_path, "capture.json", {"request": {}, "response": {}})
    code = sentinel.cli(["--auth-audit", source, "--url", "http://127.0.0.1/test"])
    assert code == sentinel.EXIT_CONFIG
    assert "cannot be combined" in capsys.readouterr().err


def test_http_capture_accepts_repeated_set_cookie_values(tmp_path):
    path = write_json(tmp_path, "capture.json", {
        "request": {"headers": {"Cookie": "session=redacted"}},
        "response": {"headers": {"Set-Cookie": [
            "session=one; Path=/; Secure; HttpOnly; SameSite=Lax",
            "refresh_token=two; Path=/; Secure",
        ]}},
    })
    result = auth.analyze_authentication(path)
    assert result["summary"]["authentication_cookie_count"] == 2
    codes = {item["code"] for item in result["findings"]}
    assert "auth-cookie-missing-httponly" in codes
    assert "auth-cookie-missing-secure" not in codes


def test_userinfo_in_url_is_reported_without_echoing_credentials(tmp_path):
    path = write_json(tmp_path, "capture.json", {
        "request": {"url": "https://hidden-user:SUPERSECRET@example.test/account", "headers": {}},
        "response": {"headers": {}},
    })
    result = auth.analyze_authentication(path)
    assert "userinfo-credentials-in-url" in {item["code"] for item in result["findings"]}
    assert "hidden-user" not in json.dumps(result)
    assert "SUPERSECRET" not in json.dumps(result)


def test_cli_refuses_to_mix_report_validation_and_authentication_analysis(tmp_path, capsys):
    source = write_json(tmp_path, "capture.json", {"request": {}, "response": {}})
    report = write_json(tmp_path, "report.json", {})
    code = sentinel.cli(["--validate-report", report, "--auth-audit", source])
    assert code == sentinel.EXIT_CONFIG
    assert "cannot be combined" in capsys.readouterr().err


def test_openapi_rejects_non_object_security_schemes(tmp_path):
    path = write_json(tmp_path, "api.json", {
        "openapi": "3.0.0", "info": {"title": "Demo", "version": "1"},
        "components": {"securitySchemes": ["not-an-object"]}, "paths": {},
    })
    result = auth.analyze_authentication(path)
    assert "invalid-security-schemes" in {item["code"] for item in result["findings"]}
    assert result["summary"]["by_severity"]["error"] == 1


def _jwt_segment(value):
    raw = json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def test_jwt_metadata_checks_algorithm_and_claim_presence_without_leaking_values(tmp_path):
    header = _jwt_segment({"alg": "none", "typ": "JWT"})
    claims = _jwt_segment({"sub": "hidden-subject", "iss": "hidden-issuer"})
    token = f"{header}.{claims}."
    path = write_json(tmp_path, "capture.json", {
        "request_headers": {"Authorization": "Bearer " + token},
        "response_headers": {}, "url": "https://example.test/", "status": 200,
    })
    result = auth.analyze_authentication(path)
    codes = {item["code"] for item in result["findings"]}
    assert "jwt-algorithm-none-declared" in codes
    assert "jwt-expiry-claim-missing" in codes
    assert "jwt-audience-claim-absent" in codes
    assert result["summary"]["jwt_metadata"]["signature_verified"] is False
    rendered = json.dumps(result)
    assert token not in rendered
    assert "hidden-subject" not in rendered
    assert "hidden-issuer" not in rendered


def test_jwt_metadata_reports_presence_without_warning_for_complete_claim_shape(tmp_path):
    header = _jwt_segment({"alg": "RS256", "typ": "JWT"})
    claims = _jwt_segment({"exp": 2_000_000_000, "iss": "private-issuer", "aud": "private-audience"})
    token = f"{header}.{claims}.signature-redacted"
    path = write_json(tmp_path, "capture.json", {
        "request_headers": {"Authorization": "Bearer " + token},
        "response_headers": {}, "url": "https://example.test/", "status": 200,
    })
    result = auth.analyze_authentication(path)
    codes = {item["code"] for item in result["findings"]}
    assert "jwt-algorithm-none-declared" not in codes
    assert "jwt-expiry-claim-missing" not in codes
    metadata = result["summary"]["jwt_metadata"]
    assert metadata["format"] == "jwt"
    assert metadata["expiry_claim_present"] is True
    assert metadata["issuer_claim_present"] is True
    assert metadata["audience_claim_present"] is True
    assert token not in json.dumps(result)
    assert "private-issuer" not in json.dumps(result)
    assert "private-audience" not in json.dumps(result)


def test_bearer_value_with_three_invalid_segments_is_not_echoed(tmp_path):
    token = "not.valid-json.signature-secret"
    path = write_json(tmp_path, "capture.json", {
        "request_headers": {"Authorization": "Bearer " + token},
        "response_headers": {}, "url": "https://example.test/", "status": 200,
    })
    result = auth.analyze_authentication(path)
    assert result["summary"]["jwt_metadata"]["format"] == "unparsed-jwt-shape"
    assert token not in json.dumps(result)
    assert "signature-secret" not in json.dumps(result)


def test_cors_wildcard_with_credentials_is_flagged_as_invalid_not_as_exposure(tmp_path):
    hostile_origin = "https://untrusted-origin.example.test"
    path = write_json(tmp_path, "cors.json", {
        "request": {"url": "https://api.example.test/profile", "method": "GET",
                    "headers": {"Origin": hostile_origin, "Authorization": "Bearer hidden"}},
        "response": {"status": 200, "headers": {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        }},
    })
    result = auth.analyze_authentication(path)
    cors = result["summary"]["cors"]
    codes = {item["code"] for item in result["findings"]}
    assert "cors-wildcard-with-credentials" in codes
    assert cors["allow_origin_kind"] == "wildcard"
    assert cors["credentials_allowed"] is True
    assert cors["origin_allowed_for_request"] is None
    rendered = json.dumps(result)
    assert hostile_origin not in rendered
    assert "Bearer hidden" not in rendered


def test_cors_wildcard_without_credentials_is_reported_as_allowed_for_observed_origin(tmp_path):
    path = write_json(tmp_path, "cors.json", {
        "request": {"url": "https://api.example.test/public", "method": "GET",
                    "headers": {"Origin": "https://client.example.test"}},
        "response": {"status": 200, "headers": {"Access-Control-Allow-Origin": "*"}},
    })
    cors = auth.analyze_authentication(path)["summary"]["cors"]
    assert cors["allow_origin_kind"] == "wildcard"
    assert cors["origin_allowed_for_request"] is True
    assert cors["credentials_allowed"] is False


def test_cors_preflight_checks_method_and_requested_headers_without_echoing_names(tmp_path):
    path = write_json(tmp_path, "preflight.json", {
        "request": {"url": "https://api.example.test/profile", "method": "OPTIONS",
                    "headers": {
                        "Origin": "https://client.example.test",
                        "Access-Control-Request-Method": "PATCH",
                        "Access-Control-Request-Headers": "Authorization, X-Internal-Trace",
                    }},
        "response": {"status": 204, "headers": {
            "Access-Control-Allow-Origin": "https://client.example.test",
            "Access-Control-Allow-Credentials": "true",
            "Access-Control-Allow-Methods": "GET, POST",
            "Access-Control-Allow-Headers": "Content-Type",
            "Vary": "Origin",
        }},
    })
    result = auth.analyze_authentication(path)
    cors = result["summary"]["cors"]
    codes = {item["code"] for item in result["findings"]}
    assert cors["preflight"] is True
    assert cors["requested_method_allowed"] is False
    assert cors["requested_headers_count"] == 2
    assert cors["unapproved_requested_headers_count"] == 2
    assert "cors-preflight-method-not-allowed" in codes
    assert "cors-preflight-headers-not-allowed" in codes
    rendered = json.dumps(result)
    assert "X-Internal-Trace" not in rendered
    assert "client.example.test" not in rendered


def test_cors_preflight_accepts_explicit_case_insensitive_method_and_header_allowlists(tmp_path):
    path = write_json(tmp_path, "preflight.json", {
        "request": {"url": "https://api.example.test/items", "method": "OPTIONS",
                    "headers": {
                        "Origin": "https://client.example.test",
                        "Access-Control-Request-Method": "post",
                        "Access-Control-Request-Headers": "content-type, authorization",
                    }},
        "response": {"status": 204, "headers": {
            "Access-Control-Allow-Origin": "https://client.example.test",
            "Access-Control-Allow-Credentials": "true",
            "Access-Control-Allow-Methods": "GET, POST",
            "Access-Control-Allow-Headers": "Content-Type, Authorization",
            "Vary": "Origin",
        }},
    })
    result = auth.analyze_authentication(path)
    cors = result["summary"]["cors"]
    codes = {item["code"] for item in result["findings"]}
    assert cors["requested_method_allowed"] is True
    assert cors["unapproved_requested_headers_count"] == 0
    assert "cors-preflight-method-not-allowed" not in codes
    assert "cors-preflight-headers-not-allowed" not in codes


def test_cors_multiple_allow_origins_and_null_origin_are_reviewed_without_values(tmp_path):
    path = write_json(tmp_path, "cors.json", {
        "request": {"url": "https://api.example.test/data", "method": "GET",
                    "headers": {"Origin": "null"}},
        "response": {"status": 200, "headers": {
            "Access-Control-Allow-Origin": "null, https://client.example.test",
        }},
    })
    result = auth.analyze_authentication(path)
    codes = {item["code"] for item in result["findings"]}
    assert "cors-multiple-allow-origins" in codes
    assert "cors-null-origin-allowed" not in codes
    assert result["summary"]["cors"]["allow_origin_kind"] == "multiple-values"
    assert "client.example.test" not in json.dumps(result)


def test_cors_null_origin_is_reviewed_when_it_is_the_observed_origin(tmp_path):
    path = write_json(tmp_path, "cors.json", {
        "request": {"url": "https://api.example.test/data", "method": "GET",
                    "headers": {"Origin": "null"}},
        "response": {"status": 200, "headers": {
            "Access-Control-Allow-Origin": "null",
        }},
    })
    result = auth.analyze_authentication(path)
    assert "cors-null-origin-allowed" in {item["code"] for item in result["findings"]}
    assert result["summary"]["cors"]["origin_allowed_for_request"] is True


def test_cors_single_origin_match_without_vary_is_only_an_informational_review_signal(tmp_path):
    path = write_json(tmp_path, "cors.json", {
        "request": {"url": "https://api.example.test/data", "method": "GET",
                    "headers": {"Origin": "https://client.example.test"}},
        "response": {"status": 200, "headers": {
            "Access-Control-Allow-Origin": "https://client.example.test",
        }},
    })
    result = auth.analyze_authentication(path)
    finding = next(item for item in result["findings"] if item["code"] == "cors-origin-match-without-vary")
    assert finding["severity"] == "info"
    assert result["summary"]["cors"]["origin_allowed_for_request"] is True


def test_cors_without_origin_context_does_not_infer_an_allowed_origin(tmp_path):
    path = write_json(tmp_path, "cors.json", {
        "request": {"url": "https://api.example.test/data", "method": "GET", "headers": {}},
        "response": {"status": 200, "headers": {"Access-Control-Allow-Origin": "*"}},
    })
    cors = auth.analyze_authentication(path)["summary"]["cors"]
    assert cors["request_origin_present"] is False
    assert cors["origin_allowed_for_request"] is None
    assert cors["allow_origin_kind"] == "wildcard"


def test_cors_specific_allowed_origin_without_request_origin_is_not_classified_as_different(tmp_path):
    path = write_json(tmp_path, "cors.json", {
        "request": {"url": "https://api.example.test/data", "method": "GET", "headers": {}},
        "response": {"status": 200, "headers": {
            "Access-Control-Allow-Origin": "https://configured-client.example.test",
        }},
    })
    cors = auth.analyze_authentication(path)["summary"]["cors"]
    assert cors["allow_origin_kind"] == "specific-origin"
    assert cors["origin_allowed_for_request"] is None
