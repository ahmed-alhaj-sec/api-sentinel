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


def _report(*, severity: str = "high", category: str = "confirmed", coverage_percent: float | None = 100.0):
    if category == "confirmed":
        check, status = "authorization-boundary", "confirmed"
    elif category == "undetermined":
        check, status = "authorization-undetermined", "needs_input"
    else:
        check, status = "authorization-incomplete", "skipped"
    finding = sentinel.Finding(check, severity, "high", 80, ["DO_NOT_EMIT_THIS_EVIDENCE"],
                               "Review manually", "https://private.example.test/users/123", "GET",
                               status=status, details={})
    if coverage_percent is None:
        coverage = {"access_pairs_expected": 0, "access_pairs_tested": 0, "access_pairs_not_run": 0,
                    "access_pair_coverage_percent": None}
    else:
        expected = 1000
        tested = round(float(coverage_percent) * 10)
        coverage = {"access_pairs_expected": expected, "access_pairs_tested": tested,
                    "access_pairs_not_run": expected - tested,
                    "access_pair_coverage_percent": round(100.0 * tested / expected, 2)}
    report = sentinel.make_report(
        "https://private.example.test", None, [finding], coverage,
        "incomplete" if category == "incomplete" else "complete")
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
    report["coverage"]["access_pairs_expected"] = 0
    report["coverage"]["access_pairs_tested"] = 0
    report["coverage"]["access_pairs_not_run"] = 0
    report["coverage"]["access_pair_coverage_percent"] = None
    # Re-seal a structurally consistent report with unavailable coverage.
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


def test_gitlab_fingerprints_do_not_shift_when_unrelated_findings_are_added():
    base = _report(severity="high")
    base["findings"].append({"category": "confirmed", "severity": "medium",
                             "check": "stable-check", "method": "GET"})
    base = sentinel.seal_report({key: value for key, value in base.items() if key != "integrity"})
    before = render_gitlab_codequality(base)
    stable_before = next(item["fingerprint"] for item in before
                         if item["check_name"] == "api-sentinel/stable-check")

    expanded = dict(base)
    expanded["findings"] = [
        {"category": "confirmed", "severity": "critical", "check": "new-unrelated", "method": "POST"},
        *base["findings"],
    ]
    expanded = sentinel.seal_report({key: value for key, value in expanded.items() if key != "integrity"})
    after = render_gitlab_codequality(expanded)
    stable_after = next(item["fingerprint"] for item in after
                        if item["check_name"] == "api-sentinel/stable-check")
    assert stable_after == stable_before


def test_gitlab_fingerprints_stay_with_severity_when_duplicate_rule_findings_are_reordered():
    findings = [
        {"category": "confirmed", "severity": "high", "check": "duplicate-rule", "method": "GET"},
        {"category": "confirmed", "severity": "medium", "check": "duplicate-rule", "method": "GET"},
    ]
    before = render_gitlab_codequality({"findings": findings})
    after = render_gitlab_codequality({"findings": list(reversed(findings))})

    before_by_severity = {item["severity"]: item["fingerprint"] for item in before}
    after_by_severity = {item["severity"]: item["fingerprint"] for item in after}

    assert before_by_severity == after_by_severity


def test_gitlab_artifact_cap_is_deterministic_and_bounded():
    findings = [
        {"category": "confirmed", "severity": "low", "check": f"rule-{index:05d}", "method": "GET"}
        for index in range(5002)
    ]
    before = render_gitlab_codequality({"findings": findings})
    after = render_gitlab_codequality({"findings": list(reversed(findings))})

    assert len(before) == 5000
    assert before == after
    assert before[0]["check_name"] == "api-sentinel/rule-00000"
    assert before[-1]["check_name"] == "api-sentinel/rule-04999"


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
    report = sentinel.seal_report({key: value for key, value in report.items() if key != "integrity"})
    # A valid, sealed report can be incomplete even when no individual check is marked incomplete.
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


def _workflow_report(*, outcome="applied", to_state="approved", role="customer"):
    from workflow_intelligence import analyze_workflow_document
    workflow = analyze_workflow_document({
        "version": 1,
        "states": ["draft", "approved"],
        "transitions": [
            {"operation": "approve", "from": "draft", "to": "approved", "roles": ["approver"]}
        ],
        "observations": [{
            "resource_id": "PRIVATE-RESOURCE-123",
            "principal": "PRIVATE-PRINCIPAL-456",
            "role": role,
            "operation": "approve",
            "from": "draft",
            "to": to_state,
            "outcome": outcome,
        }],
    })
    report = sentinel.make_report(
        "https://api.example.test", None, [], {}, "complete",
        extra={"workflow_intelligence": workflow},
    )
    return sentinel.seal_report(report)


def test_workflow_confirmed_violation_fails_ci_even_without_generic_findings():
    report = _workflow_report()
    assert sentinel.validate_report_data(report)["valid"]
    result = evaluate_ci_report(report, load_ci_policy())
    assert result["decision"] == "fail"
    assert result["exit_code"] == sentinel.EXIT_POLICY
    assert result["summary"]["confirmed"] == 0
    assert result["summary"]["workflow_confirmed"] == 1
    assert any(reason["rule"] == "workflow_severity_threshold" for reason in result["reasons"])
    markdown = render_artifact(result, report, "github")
    assert "Workflow confirmed: **1**" in markdown


def test_workflow_suspected_result_is_human_review_in_ci():
    report = _workflow_report(outcome="denied", to_state="approved")
    result = evaluate_ci_report(report, load_ci_policy())
    assert result["decision"] == "fail"
    assert result["exit_code"] == sentinel.EXIT_UNDETERMINED
    assert result["summary"]["workflow_undetermined"] == 1
    assert any(reason["rule"] == "undetermined_results" for reason in result["reasons"])


def test_workflow_findings_appear_in_html_markdown_sarif_and_gitlab_without_identifiers():
    from api_sentinel import render_html, render_markdown, render_sarif
    report = _workflow_report()
    html = render_html(report)
    markdown = render_markdown(report)
    sarif = render_sarif(report, "api-sentinel-report.json")
    gitlab = render_gitlab_codequality(report)
    assert "Workflow analysis" in html and "workflow-role-violation" in html
    assert "## Workflow analysis" in markdown and "workflow-role-violation" in markdown
    workflow_results = [item for item in sarif["runs"][0]["results"]
                        if item.get("properties", {}).get("workflow_finding")]
    assert len(workflow_results) == 1
    assert workflow_results[0]["ruleId"] == "workflow-role-violation"
    assert "PRIVATE-RESOURCE-123" not in json.dumps(sarif)
    assert "PRIVATE-PRINCIPAL-456" not in json.dumps(sarif)
    assert any(item["check_name"] == "api-sentinel/workflow-role-violation" for item in gitlab)


def test_ci_rejects_mismatched_workflow_confirmed_summary():
    report = _workflow_report()
    report["workflow_intelligence"]["summary"]["confirmed_violations"] = 0
    report = sentinel.seal_report({key: value for key, value in report.items() if key != "integrity"})
    with pytest.raises(CIIntegrationError, match="confirmed count"):
        evaluate_ci_report(report, load_ci_policy())


def test_direct_ci_evaluator_rejects_non_object_findings_instead_of_ignoring_them():
    report = _report(severity="low")
    report["findings"].append("malformed finding")
    with pytest.raises(CIIntegrationError, match=r"findings\[1\] must be an object"):
        evaluate_ci_report(report, load_ci_policy())


def test_direct_ci_evaluator_rejects_summary_that_disagrees_with_findings():
    report = _report(severity="low")
    report["summary"]["confirmed"] = 0
    with pytest.raises(CIIntegrationError, match="summary.confirmed does not match findings"):
        evaluate_ci_report(report, load_ci_policy())


def test_direct_ci_evaluator_rejects_invalid_in_memory_policy():
    report = _report(severity="low")
    policy = load_ci_policy()
    policy["fail_on"] = "critcal"
    with pytest.raises(CIIntegrationError, match="fail_on must be"):
        evaluate_ci_report(report, policy)


def test_direct_ci_evaluator_rejects_non_finite_coverage_even_without_threshold():
    report = _report(severity="low")
    report["coverage"]["access_pair_coverage_percent"] = float("nan")
    with pytest.raises(CIIntegrationError, match="coverage must be null or a finite percentage"):
        evaluate_ci_report(report, load_ci_policy())


def test_direct_ci_evaluator_rejects_boolean_policy_coverage():
    report = _report(severity="low")
    policy = load_ci_policy()
    policy["minimum_access_pair_coverage"] = True
    with pytest.raises(CIIntegrationError, match="minimum_access_pair_coverage"):
        evaluate_ci_report(report, policy)


def _empty_valid_report():
    report = sentinel.make_report(
        "https://private.example.test", None, [],
        {"access_pairs_expected": 0, "access_pairs_tested": 0, "access_pairs_not_run": 0,
         "access_pair_coverage_percent": None}, "complete")
    return sentinel.seal_report(report)


def test_ci_historical_new_findings_fail_gate_even_when_current_severity_passes():
    baseline = _empty_valid_report()
    current = _report(severity="low")
    assert sentinel.validate_report_data(baseline)["valid"]
    assert sentinel.validate_report_data(current)["valid"]

    comparison = sentinel.compare_reports(current, baseline)
    result = evaluate_ci_report(current, load_ci_policy(), comparison=comparison, baseline_report=baseline)

    assert comparison["summary"]["new"] == 1
    assert result["decision"] == "fail"
    assert result["exit_code"] == sentinel.EXIT_POLICY
    assert any(reason["rule"] == "historical_new_findings" for reason in result["reasons"])
    assert result["summary"]["historical_new"] == 1


def test_ci_historical_severity_regression_fails_and_is_summarized():
    baseline = _report(severity="low")
    current = _report(severity="high")
    comparison = sentinel.compare_reports(current, baseline)

    result = evaluate_ci_report(current, load_ci_policy(), comparison=comparison, baseline_report=baseline)

    assert result["decision"] == "fail"
    assert result["summary"]["historical_regressions"] == 1
    assert any(reason["rule"] == "historical_security_regressions" for reason in result["reasons"])
    from ci_cd_integration import render_github_summary
    summary = render_github_summary(result)
    assert "Historical regressions: **1**" in summary


def test_ci_historical_comparison_is_bound_to_exact_current_report():
    baseline = _report(severity="low")
    current = _report(severity="medium")
    comparison = sentinel.compare_reports(current, baseline)
    altered = dict(current)
    altered["findings"] = [dict(item) for item in current["findings"]]
    altered["findings"][0]["evidence"] = ["changed after comparison"]
    altered = sentinel.seal_report({key: value for key, value in altered.items() if key != "integrity"})

    with pytest.raises(CIIntegrationError, match="does not match the validated baseline report"):
        evaluate_ci_report(altered, load_ci_policy(), comparison=comparison, baseline_report=baseline)


def test_ci_historical_comparison_rejects_mismatched_summary():
    baseline = _report(severity="low")
    current = _report(severity="high")
    comparison = sentinel.compare_reports(current, baseline)
    comparison["summary"]["new"] += 1

    with pytest.raises(CIIntegrationError, match="does not match the validated baseline report"):
        evaluate_ci_report(current, load_ci_policy(), comparison=comparison, baseline_report=baseline)


def test_ci_rejects_unverifiable_comparison_without_baseline_report():
    baseline = _report(severity="low")
    current = _report(severity="high")
    comparison = sentinel.compare_reports(current, baseline)

    with pytest.raises(CIIntegrationError, match="baseline_report is required"):
        evaluate_ci_report(current, load_ci_policy(), comparison=comparison)


def test_ci_recomputes_history_and_rejects_forged_zero_regressions():
    baseline = _report(severity="low")
    current = _report(severity="high")
    genuine = sentinel.compare_reports(current, baseline)
    forged = dict(genuine)
    forged["new"] = []
    forged["resolved"] = []
    forged["changed"] = []
    forged["regressions"] = []
    forged["summary"] = {"new": 0, "resolved": 0, "changed": 0,
                         "unchanged": len(current["findings"])}

    with pytest.raises(CIIntegrationError, match="does not match the validated baseline report"):
        evaluate_ci_report(current, load_ci_policy(), comparison=forged, baseline_report=baseline)

    result = evaluate_ci_report(current, load_ci_policy(), baseline_report=baseline)
    assert result["decision"] == "fail"
    assert result["summary"]["historical_regressions"] == 1


def test_ci_direct_baseline_validation_rejects_invalid_baseline_report():
    current = _report(severity="high")
    baseline = _report(severity="low")
    baseline["summary"]["confirmed"] = 0

    with pytest.raises(CIIntegrationError, match="baseline report could not be verified"):
        evaluate_ci_report(current, load_ci_policy(), baseline_report=baseline)


def test_ci_historical_baseline_option_validates_both_reports_and_fails_gate(tmp_path):
    current_path = tmp_path / "current.json"
    baseline_path = tmp_path / "baseline.json"
    output_path = tmp_path / "ci.json"
    current_path.write_text(json.dumps(_report(severity="high")), encoding="utf-8")
    baseline_path.write_text(json.dumps(_report(severity="low")), encoding="utf-8")

    code = sentinel.cli(["--ci-evaluate", str(current_path), "--ci-baseline", str(baseline_path),
                         "--ci-format", "json", "--ci-output", str(output_path)])

    assert code == sentinel.EXIT_POLICY
    artifact = json.loads(output_path.read_text(encoding="utf-8"))
    assert artifact["historical_comparison"]["regressions"] == 1
    assert any(reason["rule"] == "historical_security_regressions" for reason in artifact["reasons"])


def test_ci_historical_baseline_rejects_different_targets(tmp_path, capsys):
    current = _report(severity="low")
    baseline = _report(severity="low")
    baseline["target"] = "https://other.example.test"
    baseline = sentinel.seal_report({key: value for key, value in baseline.items() if key != "integrity"})
    current_path = tmp_path / "current.json"
    baseline_path = tmp_path / "baseline.json"
    current_path.write_text(json.dumps(current), encoding="utf-8")
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")

    code = sentinel.cli(["--ci-evaluate", str(current_path), "--ci-baseline", str(baseline_path)])

    assert code == sentinel.EXIT_CONFIG
    assert "different targets" in capsys.readouterr().err


def test_direct_ci_evaluator_rejects_tampered_finding_and_report_integrity():
    report = _report(severity="low")
    report["findings"][0]["evidence"] = ["tampered after report sealing"]

    with pytest.raises(CIIntegrationError, match="report could not be verified"):
        evaluate_ci_report(report, load_ci_policy())


def test_direct_ci_evaluator_rejects_missing_report_integrity():
    report = _report(severity="low")
    report.pop("integrity", None)

    with pytest.raises(CIIntegrationError, match="report could not be verified"):
        evaluate_ci_report(report, load_ci_policy())


def test_direct_ci_evaluator_accepts_valid_sealed_report_without_mutating_it():
    report = _report(severity="low")
    before = json.dumps(report, sort_keys=True)

    result = evaluate_ci_report(report, load_ci_policy())

    assert result["decision"] == "pass"
    assert json.dumps(report, sort_keys=True) == before


def test_historical_coverage_drop_can_be_gated_and_is_reported():
    baseline = _report(severity="low", coverage_percent=96.0)
    current = _report(severity="low", coverage_percent=81.5)
    policy = load_ci_policy()
    policy["fail_on"] = "critical"
    policy["maximum_historical_coverage_drop_percentage_points"] = 10

    result = evaluate_ci_report(current, policy, baseline_report=baseline)

    assert result["decision"] == "fail"
    assert result["exit_code"] == sentinel.EXIT_INCOMPLETE
    assert result["summary"]["historical_coverage_drop_percentage_points"] == 14.5
    assert result["historical_comparison"]["coverage_change"]["baseline_access_pair_coverage_percent"] == 96.0
    assert any(reason["rule"] == "historical_coverage_drop" for reason in result["reasons"])
    summary = render_artifact(result, current, "github")
    assert "baseline **96.00%**" in summary and "current **81.50%**" in summary


def test_historical_coverage_drop_at_or_below_threshold_passes():
    baseline = _report(severity="low", coverage_percent=96.0)
    current = _report(severity="low", coverage_percent=86.0)
    policy = load_ci_policy()
    policy["fail_on"] = "critical"
    policy["maximum_historical_coverage_drop_percentage_points"] = 10

    result = evaluate_ci_report(current, policy, baseline_report=baseline)

    assert result["decision"] == "pass"
    assert not any(reason["rule"].startswith("historical_coverage_") for reason in result["reasons"])


def test_historical_coverage_gate_fails_closed_when_coverage_is_unavailable():
    baseline = _report(severity="low", coverage_percent=96.0)
    current = _report(severity="low", coverage_percent=None)
    policy = load_ci_policy()
    policy["fail_on"] = "critical"
    policy["maximum_historical_coverage_drop_percentage_points"] = 5

    result = evaluate_ci_report(current, policy, baseline_report=baseline)

    assert result["exit_code"] == sentinel.EXIT_INCOMPLETE
    assert any(reason["rule"] == "historical_coverage_unavailable" for reason in result["reasons"])


def test_historical_coverage_policy_requires_baseline_when_enabled():
    policy = load_ci_policy()
    policy["fail_on"] = "critical"
    policy["maximum_historical_coverage_drop_percentage_points"] = 5

    result = evaluate_ci_report(_report(severity="low"), policy)

    assert result["exit_code"] == sentinel.EXIT_INCOMPLETE
    assert any(reason["rule"] == "historical_coverage_unavailable" for reason in result["reasons"])


def test_historical_comparison_rejects_forged_coverage_delta():
    baseline = _report(severity="low", coverage_percent=96.0)
    current = _report(severity="low", coverage_percent=81.0)
    comparison = sentinel.compare_reports(current, baseline)
    comparison["coverage_change"]["drop_percentage_points"] = 0.0

    with pytest.raises(CIIntegrationError, match="does not match the validated baseline report"):
        evaluate_ci_report(current, load_ci_policy(), comparison=comparison, baseline_report=baseline)


def test_policy_rejects_invalid_historical_coverage_drop_threshold(tmp_path):
    path = tmp_path / "invalid-historical-coverage.json"
    path.write_text(json.dumps({"version": 1, "maximum_historical_coverage_drop_percentage_points": True}),
                    encoding="utf-8")
    with pytest.raises(CIIntegrationError, match="maximum_historical_coverage_drop_percentage_points"):
        load_ci_policy(path)


def test_ci_cli_historical_coverage_drop_gate_writes_machine_readable_artifact(tmp_path):
    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    policy_path = tmp_path / "policy.json"
    output_path = tmp_path / "gate.json"
    baseline_path.write_text(json.dumps(_report(severity="low", coverage_percent=95.0)), encoding="utf-8")
    current_path.write_text(json.dumps(_report(severity="low", coverage_percent=84.0)), encoding="utf-8")
    policy_path.write_text(json.dumps({
        "version": 1,
        "fail_on": "critical",
        "maximum_historical_coverage_drop_percentage_points": 5,
    }), encoding="utf-8")

    code = sentinel.cli([
        "--ci-evaluate", str(current_path), "--ci-baseline", str(baseline_path),
        "--ci-policy", str(policy_path), "--ci-format", "json", "--ci-output", str(output_path),
    ])

    assert code == sentinel.EXIT_INCOMPLETE
    artifact = json.loads(output_path.read_text(encoding="utf-8"))
    assert artifact["historical_comparison"]["coverage_change"]["drop_percentage_points"] == 11.0
    assert any(reason["rule"] == "historical_coverage_drop" for reason in artifact["reasons"])
