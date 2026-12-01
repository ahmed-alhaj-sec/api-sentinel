from __future__ import annotations

import contextlib
import io
import json
import sys
import pytest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import api_sentinel as sentinel  # noqa: E402
from ci_cd_integration import (CIIntegrationError, evaluate_ci_report, load_ci_policy,
                               render_artifact, render_gitlab_codequality)  # noqa: E402


def _report(*, severity: str = "high", category: str = "confirmed"):
    if category == "confirmed":
        check, status = "authorization-boundary", "confirmed"
    elif category == "undetermined":
        check, status = "authorization-undetermined", "needs_input"
    else:
        check, status = "authorization-incomplete", "skipped"
    finding = sentinel.Finding(check, severity, "high", 80, ["DO_NOT_EMIT_THIS_EVIDENCE"],
                               "Review manually", "https://private.example.test/users/123", "GET",
                               status=status, details={})
    report = sentinel.make_report(
        "https://private.example.test", None, [finding],
        {"access_pairs_expected": 1, "access_pairs_tested": 1, "access_pairs_not_run": 0,
         "access_pair_coverage_percent": 100.0}, "incomplete" if category == "incomplete" else "complete")
    return sentinel.seal_report(report)


def test_default_policy_fails_high_confirmed_and_summary_is_redacted():
    report = _report()
    result = evaluate_ci_report(report, load_ci_policy())
    markdown = render_artifact(result, report, "github")
    assert result["decision"] == "fail" and result["exit_code"] == sentinel.EXIT_POLICY
    assert "severity_threshold" in markdown
    assert "DO_NOT_EMIT_THIS_EVIDENCE" not in markdown
    assert "private.example.test" not in markdown


def test_low_finding_passes_critical_only_gate(tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({"version": 1, "fail_on": "critical"}), encoding="utf-8")
    result = evaluate_ci_report(_report(severity="low"), load_ci_policy(policy_path))
    assert result["decision"] == "pass" and result["exit_code"] == 0


def test_undetermined_is_human_review_exit_six():
    result = evaluate_ci_report(_report(category="undetermined"), load_ci_policy())
    assert result["exit_code"] == sentinel.EXIT_UNDETERMINED
    assert result["reasons"][0]["rule"] == "undetermined_results"


def test_minimum_coverage_fails_when_unavailable(tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({"version": 1, "fail_on": "critical", "minimum_access_pair_coverage": 90}), encoding="utf-8")
    report = _report()
    report["coverage"]["access_pair_coverage_percent"] = None
    # Re-seal so integrity validation succeeds with the altered coverage value.
    report = sentinel.seal_report({key: value for key, value in report.items() if key != "integrity"})
    result = evaluate_ci_report(report, load_ci_policy(policy_path))
    assert result["exit_code"] == sentinel.EXIT_INCOMPLETE
    assert result["reasons"][0]["rule"] == "minimum_access_pair_coverage"


def test_policy_rejects_duplicate_keys_unknown_keys_and_boolean_coverage(tmp_path):
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"version":1,"version":1}', encoding="utf-8")
    with pytest.raises(CIIntegrationError):
        load_ci_policy(duplicate)
    unknown = tmp_path / "unknown.json"
    unknown.write_text('{"version":1,"command":"sh"}', encoding="utf-8")
    with pytest.raises(CIIntegrationError):
        load_ci_policy(unknown)
    wrong_type = tmp_path / "wrong.json"
    wrong_type.write_text('{"version":1,"minimum_access_pair_coverage":true}', encoding="utf-8")
    with pytest.raises(CIIntegrationError):
        load_ci_policy(wrong_type)


def test_gitlab_artifact_excludes_endpoints_and_evidence():
    report = _report()
    artifact = render_gitlab_codequality(report)
    encoded = json.dumps(artifact)
    assert len(artifact) == 1
    assert "private.example.test" not in encoded
    assert "DO_NOT_EMIT_THIS_EVIDENCE" not in encoded
    assert artifact[0]["severity"] == "critical"
    assert artifact[0]["fingerprint"]


def test_cli_ci_mode_validates_report_writes_summary_and_returns_gate_code(tmp_path):
    report_path = tmp_path / "report.json"
    output_path = tmp_path / "summary.md"
    report_path.write_text(json.dumps(_report()), encoding="utf-8")
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = sentinel.cli(["--ci-evaluate", str(report_path), "--ci-output", str(output_path)])
    assert code == sentinel.EXIT_POLICY
    assert "CI gate: FAIL" in stdout.getvalue()
    summary = output_path.read_text(encoding="utf-8")
    assert "API Sentinel CI Gate" in summary
    assert "DO_NOT_EMIT_THIS_EVIDENCE" not in summary


def test_cli_ci_refuses_invalid_report(tmp_path, capsys):
    report_path = tmp_path / "bad.json"
    report_path.write_text('{"tool":"not-sentinel"}', encoding="utf-8")
    code = sentinel.cli(["--ci-evaluate", str(report_path)])
    assert code == sentinel.EXIT_CONFIG
    assert "validation failed" in capsys.readouterr().err


def test_cli_ci_requires_a_report_for_policy(tmp_path, capsys):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text('{"version":1}', encoding="utf-8")
    code = sentinel.cli(["--ci-policy", str(policy_path)])
    assert code == sentinel.EXIT_CONFIG
    assert "require --ci-evaluate" in capsys.readouterr().err


def test_incomplete_report_status_fails_even_without_incomplete_findings(tmp_path):
    report = _report()
    report["status"] = "incomplete"
    # This function receives an already-validated report in production; preserve the shape here
    # while testing the defensive CI gate against status-only incomplete reports.
    policy_path = tmp_path / "policy.json"
    policy_path.write_text('{"version":1,"fail_on":"critical"}', encoding="utf-8")
    result = evaluate_ci_report(report, load_ci_policy(policy_path))
    assert any(reason["rule"] == "incomplete_checks" for reason in result["reasons"])
    assert result["exit_code"] == sentinel.EXIT_INCOMPLETE


def test_github_summary_writer_appends_to_existing_job_summary(tmp_path):
    from ci_cd_integration import write_ci_artifact
    path = tmp_path / "summary.md"
    path.write_text("Earlier step summary\n", encoding="utf-8")
    write_ci_artifact(path, "API Sentinel result\n", append=True)
    assert path.read_text(encoding="utf-8") == "Earlier step summary\nAPI Sentinel result\n"


def test_ci_identity_generator_json_escapes_secrets_and_restricts_permissions(tmp_path):
    import os
    import stat
    import subprocess
    import sys
    helper = ROOT / "examples" / "ci" / "create_identities.py"
    output = tmp_path / "identities.ci.json"
    env = os.environ.copy()
    env["ALICE_TOKEN"] = 'alice-"quoted"-\\-token'
    env["BOB_TOKEN"] = "bob-token-with-special:$chars"
    completed = subprocess.run([sys.executable, str(helper), "--output", str(output)],
                               env=env, cwd=ROOT, capture_output=True, text=True)
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["identities"][0]["headers"]["Authorization"] == "Bearer " + env["ALICE_TOKEN"]
    assert payload["identities"][1]["headers"]["Authorization"] == "Bearer " + env["BOB_TOKEN"]
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert env["ALICE_TOKEN"] not in completed.stdout and env["BOB_TOKEN"] not in completed.stdout


def test_ci_identity_generator_requires_both_secrets(tmp_path):
    import os
    import subprocess
    import sys
    helper = ROOT / "examples" / "ci" / "create_identities.py"
    env = os.environ.copy()
    env.pop("ALICE_TOKEN", None)
    env.pop("BOB_TOKEN", None)
    output = tmp_path / "identities.ci.json"
    completed = subprocess.run([sys.executable, str(helper), "--output", str(output)],
                               env=env, cwd=ROOT, capture_output=True, text=True)
    assert completed.returncode != 0
    assert not output.exists()
    assert "ALICE_TOKEN" in completed.stderr and "BOB_TOKEN" in completed.stderr


def test_ci_examples_use_runtime_secret_serialization_not_quoted_heredocs():
    gitlab = (ROOT / "examples" / "ci" / "gitlab-ci.yml").read_text(encoding="utf-8")
    github = (ROOT / "examples" / "ci" / "github-actions.yml").read_text(encoding="utf-8")
    assert "create_identities.py" in gitlab and "create_identities.py" in github
    assert "<<'JSON'" not in gitlab and "<<'JSON'" not in github
    assert "CI_COMMIT_REF_PROTECTED" in gitlab
    assert "secrets.ALICE_TOKEN" in github and "secrets.BOB_TOKEN" in github
    assert "codequality: gl-code-quality-report.json" in gitlab
