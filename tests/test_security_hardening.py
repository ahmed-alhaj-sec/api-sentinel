from __future__ import annotations

import base64
import io
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import api_sentinel as sentinel
import api_schema_intelligence as schema
import authentication_intelligence as authentication
import authorization_intelligence as authorization
import graphql_intelligence as graphql
import plugin_architecture as plugins
import ci_cd_integration as ci


def test_seal_report_redacts_url_userinfo_query_and_credential_fields():
    raw = {
        "target": "https://tester:USERPASS@example.test/orders?access_token=URLTOKEN&limit=10",
        "findings": [{
            "endpoint": "https://api.example.test/v1?api_key=QUERYKEY",
            "evidence": ["observed token=TEXTTOKEN in the response"],
            "details": {"Authorization": "Bearer HEADERSECRET", "api_key": "FIELDSECRET",
                        "x-amz-security-token": "AWSSECRET", "safe_note": "ordinary diagnostic"},
        }],
    }
    sealed = sentinel.seal_report(raw)
    rendered = json.dumps(sealed, ensure_ascii=False)
    for secret in ("tester", "USERPASS", "URLTOKEN", "QUERYKEY", "TEXTTOKEN",
                   "HEADERSECRET", "FIELDSECRET", "AWSSECRET"):
        assert secret not in rendered
    assert "api.example.test" in rendered
    assert "limit=10" in rendered
    assert sealed["findings"][0]["details"]["Authorization"] == "[REDACTED]"


def test_redaction_scrubs_credentials_inside_json_like_text():
    text = 'debug {"api_key":"EMBEDDEDSECRET", "ok":true} and refresh_token=REFRESHSECRET'
    cleaned = sentinel.redact_text(text)
    assert "EMBEDDEDSECRET" not in cleaned
    assert "REFRESHSECRET" not in cleaned


def test_ci_github_summary_rejects_markdown_injection_from_report_fields():
    result = {
        "decision": "pass",
        "report_version": "0.30.0\n\n## Forged heading",
        "report_status": "complete\n- forged: yes",
        "summary": {"confirmed": 1, "undetermined": 0, "incomplete": 0, "residue": 0},
        "coverage_percent": 100.0,
        "reasons": [{"rule": "<img src=x onerror=alert(1)>", "count": 9},
                    {"rule": ["unhashable"], "count": 3}],
    }
    markdown = ci.render_github_summary(result)
    assert "Forged heading" not in markdown
    assert "forged: yes" not in markdown
    assert "onerror" not in markdown
    assert "`unknown`" in markdown
    enormous_coverage = dict(result, report_version="0.30.1", report_status="complete",
                             coverage_percent=10**10000)
    safe_markdown = ci.render_github_summary(enormous_coverage)
    assert "not available" in safe_markdown


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@pytest.mark.parametrize("numeric", ["NaN", "Infinity", "-Infinity"])
def test_jwt_exp_rejects_non_finite_numeric_dates(numeric):
    header = _b64url(b'{"alg":"HS256"}')
    payload = _b64url(('{"exp":' + numeric + '}').encode())
    token = f"{header}.{payload}.sig"
    findings = []
    metadata = authentication._jwt_metadata("Bearer " + token, findings)
    assert metadata is not None
    assert metadata["expiry_claim_type_valid"] is False
    assert "jwt-expiry-claim-invalid" in {item["code"] for item in findings}


def test_partial_record_subset_is_undetermined_not_silent():
    owner = sentinel.Identity("alice", {}, ["1001"])
    judgement = sentinel._judge_record(
        "1001", owner,
        {"id": 1001, "user_id": 42, "item": "book", "total": 20},
        {"status": "shipped"},
        sentinel.OWNER_FIELDS_DEFAULT, True,
    )
    assert judgement.verdict == "undetermined"
    assert "status-only" in " ".join(judgement.reasons)


def test_all_untrusted_json_readers_use_limit_plus_one_reads(tmp_path, monkeypatch):
    modules = [
        (authorization, "MAX_INPUT_BYTES", lambda path: authorization._load(str(path)), ValueError),
        (authentication, "MAX_INPUT_BYTES", lambda path: authentication._load(str(path)), ValueError),
        (graphql, "MAX_SOURCE_BYTES", lambda path: graphql._load_source(str(path)), ValueError),
        (schema, "MAX_SCHEMA_BYTES", lambda path: schema.load_schema(str(path)), ValueError),
        (plugins, "MAX_PLUGIN_INPUT_BYTES", lambda path: plugins.load_plugin_input(str(path)), plugins.PluginError),
        (ci, "MAX_CI_POLICY_BYTES", lambda path: ci.load_ci_policy(str(path)), ci.CIIntegrationError),
        (sentinel, "_MAX_REPORT_FILE_BYTES", lambda path: sentinel.load_report_file(str(path)), sentinel.ConfigError),
    ]
    source = tmp_path / "too-large.json"
    source.write_bytes(b"{" + b" " * 200 + b"}")
    original_open = Path.open
    read_sizes: list[int] = []

    class TrackingHandle:
        def __init__(self, handle):
            self.handle = handle
        def __enter__(self):
            self.handle.__enter__()
            return self
        def __exit__(self, *args):
            return self.handle.__exit__(*args)
        def read(self, size=-1):
            read_sizes.append(size)
            return self.handle.read(size)

    def tracked_open(path, *args, **kwargs):
        return TrackingHandle(original_open(path, *args, **kwargs))

    monkeypatch.setattr(Path, "open", tracked_open)
    for module, constant, loader, error in modules:
        monkeypatch.setattr(module, constant, 32)
        with pytest.raises(error):
            loader(source)
        assert read_sizes[-1] == 33, (module.__name__, read_sizes[-1])


def test_public_report_renderers_redact_unlabelled_tokens_and_jwts_at_the_library_boundary():
    opaque = "ghp_" + "A" * 32
    jwt = "headersegment123.payloadsegment123.signature123456"
    report = {
        "version": sentinel.__version__,
        "target": "local-fixture",
        "status": "complete",
        "generated_at": "2026-12-04T00:00:00Z",
        "disclaimer": "synthetic report fixture",
        "summary": {"confirmed": 1, "undetermined": 0, "incomplete": 0, "residue": 0},
        "coverage": {"checks_run": 1, "passed": 1, "requests_sent": 1,
                     "owned_resources_tested": 1, "access_pairs_tested": 1,
                     "access_pairs_expected": 1, "access_pairs_not_run": 0,
                     "owner_baselines_failed": 0, "owner_baselines_not_run": 0},
        "severity_summary": {"high": 1, "medium": 0, "low": 0},
        "confidence_summary": {"high": 1, "medium": 0, "low": 0},
        "findings": [{
            "category": "confirmed", "check": "authorization-boundary", "severity": "high",
            "confidence": "high", "score": 90, "method": "GET", "endpoint": "/orders/1",
            "evidence": [f"diagnostic contains {opaque} and {jwt}"],
            "recommendation": f"review response marker {opaque}",
            "details": {"safe_note": f"nested diagnostic {jwt}"},
        }],
    }
    original_evidence = report["findings"][0]["evidence"][0]

    html = sentinel.render_html(report)
    markdown = sentinel.render_markdown(report)
    sarif = sentinel.render_sarif(report, f"reports/{opaque}/result.json")
    sarif_text = json.dumps(sarif, ensure_ascii=False)

    for rendered in (html, markdown, sarif_text):
        assert opaque not in rendered
        assert jwt not in rendered
        assert "REDACTED" in rendered
    assert opaque not in sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    # Rendering is a boundary operation and must not mutate caller-owned report objects.
    assert report["findings"][0]["evidence"][0] == original_evidence
