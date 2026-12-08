"""Provider-neutral CI quality gates and safe report artifacts for API Sentinel.

The evaluator consumes already-saved, validated JSON reports only. It never contacts targets,
loads credentials, executes plugins, or places endpoint/evidence data in CI summaries.
"""
from __future__ import annotations

import hashlib
import heapq
import json
import math
import os
import re
from pathlib import Path
from typing import Any, Mapping

CI_POLICY_VERSION = 1
MAX_CI_POLICY_BYTES = 64 * 1024
MAX_CI_ARTIFACT_BYTES = 8 * 1024 * 1024
_SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_ALLOWED_KEYS = {
    "version", "fail_on", "fail_on_undetermined", "fail_on_incomplete",
    "fail_on_residue", "minimum_access_pair_coverage", "maximum_historical_coverage_drop_percentage_points",
}


class CIIntegrationError(ValueError):
    """Invalid CI policy or artifact request."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CIIntegrationError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _default_ci_policy() -> dict[str, Any]:
    return {
        "version": CI_POLICY_VERSION,
        "fail_on": "high",
        "fail_on_undetermined": True,
        "fail_on_incomplete": True,
        "fail_on_residue": True,
        "minimum_access_pair_coverage": None,
        "maximum_historical_coverage_drop_percentage_points": None,
    }


def _validate_ci_policy_mapping(value: Mapping[str, Any]) -> dict[str, Any]:
    """Validate an in-memory CI policy using the same rules as the JSON loader."""
    if not isinstance(value, Mapping):
        raise CIIntegrationError("CI policy must be an object")
    unknown = sorted(str(key) for key in value if key not in _ALLOWED_KEYS)
    if unknown:
        raise CIIntegrationError("unknown CI policy key(s): " + ", ".join(unknown))
    policy = _default_ci_policy()
    policy.update(value)
    if type(policy.get("version")) is not int or policy["version"] != CI_POLICY_VERSION:
        raise CIIntegrationError(f"CI policy version must be {CI_POLICY_VERSION}")
    if policy.get("fail_on") not in ("none", "info", "low", "medium", "high", "critical"):
        raise CIIntegrationError("fail_on must be none, info, low, medium, high, or critical")
    for key in ("fail_on_undetermined", "fail_on_incomplete", "fail_on_residue"):
        if type(policy.get(key)) is not bool:
            raise CIIntegrationError(f"{key} must be a boolean")
    coverage = policy.get("minimum_access_pair_coverage")
    if coverage is not None and (type(coverage) not in (int, float)
                                 or not math.isfinite(float(coverage)) or not 0 <= coverage <= 100):
        raise CIIntegrationError("minimum_access_pair_coverage must be null or a finite number from 0 to 100")
    policy["minimum_access_pair_coverage"] = float(coverage) if coverage is not None else None
    historical_drop = policy.get("maximum_historical_coverage_drop_percentage_points")
    if (historical_drop is not None and (type(historical_drop) not in (int, float)
                                         or not math.isfinite(float(historical_drop))
                                         or not 0 <= historical_drop <= 100)):
        raise CIIntegrationError(
            "maximum_historical_coverage_drop_percentage_points must be null or a finite number from 0 to 100"
        )
    policy["maximum_historical_coverage_drop_percentage_points"] = (
        float(historical_drop) if historical_drop is not None else None
    )
    return policy


def load_ci_policy(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Load a bounded JSON policy; `None` returns conservative CI defaults."""
    loaded: dict[str, Any] = {}
    if path is not None:
        try:
            with Path(path).open("rb") as handle:
                raw = handle.read(MAX_CI_POLICY_BYTES + 1)
        except OSError:
            raise CIIntegrationError("CI policy file could not be read") from None
        if len(raw) > MAX_CI_POLICY_BYTES:
            raise CIIntegrationError(f"CI policy exceeds {MAX_CI_POLICY_BYTES} bytes")
        try:
            parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys,
                                parse_constant=lambda value: (_ for _ in ()).throw(
                                    CIIntegrationError("non-standard JSON number is not allowed")))
        except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
            raise CIIntegrationError(f"CI policy must be valid UTF-8 JSON ({type(exc).__name__})") from None
        if not isinstance(parsed, dict):
            raise CIIntegrationError("CI policy root must be a JSON object")
        loaded = parsed
    return _validate_ci_policy_mapping(loaded)


def _validate_historical_comparison(comparison: Mapping[str, Any], report: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a comparison result and bind it to the exact current report supplied to CI."""
    if not isinstance(comparison, Mapping):
        raise CIIntegrationError("historical comparison must be an object")
    if type(comparison.get("comparison_version")) is not int or comparison["comparison_version"] != 2:
        raise CIIntegrationError("historical comparison version must be 2")

    try:
        digest_payload = dict(report)
        digest_payload.pop("integrity", None)
        digest_payload.pop("generated_at", None)
        raw_findings = digest_payload.get("findings")
        if not isinstance(raw_findings, list):
            raise ValueError("findings is not an array")
        digest_payload["findings"] = sorted(
            raw_findings,
            key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":"),
                                        ensure_ascii=False, allow_nan=False),
        )
        current_digest = hashlib.sha256(json.dumps(
            digest_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")).hexdigest()
    except (TypeError, ValueError, OverflowError, RecursionError):
        raise CIIntegrationError("current report cannot be canonically fingerprinted") from None
    if comparison.get("current_report_digest") != current_digest:
        raise CIIntegrationError("historical comparison is not bound to this current report")

    target = report.get("target")
    expected_target_fingerprint = hashlib.sha256(target.encode("utf-8")).hexdigest() if isinstance(target, str) else ""
    if comparison.get("target_fingerprint") != expected_target_fingerprint:
        raise CIIntegrationError("historical comparison target does not match current report")
    baseline_digest = comparison.get("baseline_report_digest")
    if not isinstance(baseline_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", baseline_digest):
        raise CIIntegrationError("historical comparison baseline digest is invalid")

    list_fields = ("new", "resolved", "changed", "regressions")
    lists: dict[str, list[Any]] = {}
    for key in list_fields:
        value = comparison.get(key)
        if not isinstance(value, list) or any(not isinstance(item, Mapping) for item in value):
            raise CIIntegrationError(f"historical comparison {key} must be an array of objects")
        lists[key] = value
    coverage_change = comparison.get("coverage_change")
    if not isinstance(coverage_change, Mapping):
        raise CIIntegrationError("historical comparison coverage_change must be an object")
    coverage_values: dict[str, float | None] = {}
    for key in ("baseline_access_pair_coverage_percent", "current_access_pair_coverage_percent",
                "drop_percentage_points"):
        value = coverage_change.get(key)
        if value is not None and (type(value) not in (int, float) or not math.isfinite(float(value))
                                  or not 0 <= value <= 100):
            raise CIIntegrationError(f"historical comparison coverage_change.{key} is invalid")
        coverage_values[key] = float(value) if value is not None else None
    baseline_coverage = coverage_values["baseline_access_pair_coverage_percent"]
    current_coverage = coverage_values["current_access_pair_coverage_percent"]
    expected_drop = (round(max(0.0, baseline_coverage - current_coverage), 2)
                     if baseline_coverage is not None and current_coverage is not None else None)
    if coverage_values["drop_percentage_points"] != expected_drop:
        raise CIIntegrationError("historical comparison coverage drop does not match its coverage values")

    summary = comparison.get("summary")
    if not isinstance(summary, Mapping):
        raise CIIntegrationError("historical comparison summary must be an object")
    counts = {key: len(lists[key]) for key in ("new", "resolved", "changed")}
    for key, expected in counts.items():
        value = summary.get(key)
        if type(value) is not int or value != expected:
            raise CIIntegrationError(f"historical comparison summary.{key} does not match its entries")
    unchanged = summary.get("unchanged")
    if type(unchanged) is not int or unchanged < 0:
        raise CIIntegrationError("historical comparison summary.unchanged must be a non-negative integer")

    if len(lists["regressions"]) > len(lists["changed"]):
        raise CIIntegrationError("historical comparison cannot have more regressions than changed findings")
    try:
        changed_states = {json.dumps(dict(item), sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                                     allow_nan=False) for item in lists["changed"]}
        for index, item in enumerate(lists["regressions"]):
            payload = dict(item)
            reason = payload.pop("reason", None)
            if reason not in ("finding_became_confirmed", "severity_escalated"):
                raise CIIntegrationError(f"historical comparison regressions[{index}].reason is invalid")
            projection = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                                    allow_nan=False)
            if projection not in changed_states:
                raise CIIntegrationError("historical comparison regression is not present in changed findings")
    except (TypeError, ValueError, OverflowError, RecursionError, UnicodeError):
        raise CIIntegrationError("historical comparison contains values that are not valid JSON") from None
    return {**counts, "unchanged": unchanged, "regressions": len(lists["regressions"]),
            "coverage_change": coverage_values}


def evaluate_ci_report(report: Mapping[str, Any], policy: Mapping[str, Any], *,
                       comparison: Mapping[str, Any] | None = None,
                       baseline_report: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return a deterministic CI decision after checking report/policy consistency.

    The CLI validates the full report integrity before calling this function. The checks here
    also protect direct library callers from malformed in-memory reports silently weakening a gate.
    Historical comparisons are recomputed from the supplied, integrity-validated baseline report;
    a caller-provided comparison is treated only as an assertion and must exactly match the
    recomputed result. This prevents fabricated zero-regression summaries from weakening CI.
    """
    if not isinstance(report, Mapping):
        raise CIIntegrationError("report must be an object")
    policy = _validate_ci_policy_mapping(policy)
    findings = report.get("findings", [])
    summary = report.get("summary", {})
    coverage = report.get("coverage", {})
    if not isinstance(findings, list) or not isinstance(summary, dict) or not isinstance(coverage, dict):
        raise CIIntegrationError("report shape is not suitable for CI evaluation")

    category_counts = {name: 0 for name in ("confirmed", "undetermined", "incomplete", "residue", "info")}
    for index, item in enumerate(findings):
        if not isinstance(item, dict):
            raise CIIntegrationError(f"findings[{index}] must be an object")
        category = item.get("category")
        if category not in category_counts:
            raise CIIntegrationError(f"findings[{index}].category is invalid")
        if item.get("severity") not in _SEVERITY:
            raise CIIntegrationError(f"findings[{index}].severity is invalid")
        category_counts[category] += 1
    for key, observed in category_counts.items():
        value = summary.get(key)
        if type(value) is not int or value < 0 or value != observed:
            raise CIIntegrationError(f"summary.{key} does not match findings")
    for key in ("undetermined", "incomplete", "residue"):
        value = summary[key]
        if type(value) is not int or value < 0:
            raise CIIntegrationError(f"summary.{key} must be a non-negative integer")
    report_status = report.get("status")
    if report_status not in ("complete", "incomplete"):
        raise CIIntegrationError("report status must be complete or incomplete")
    actual_coverage = coverage.get("access_pair_coverage_percent")
    if actual_coverage is not None and (
        type(actual_coverage) not in (int, float) or not math.isfinite(float(actual_coverage))
        or not 0 <= actual_coverage <= 100
    ):
        raise CIIntegrationError("access-pair coverage must be null or a finite percentage from 0 to 100")

    # Direct library callers must receive the same report-integrity protection as the CLI.
    # Keep the focused shape/summary checks above so callers get actionable validation errors
    # for malformed inputs; this final full validation catches stale finding/report digests and
    # schema inconsistencies before any CI decision is made.
    try:
        from api_sentinel import validate_report_data
        report_validation = validate_report_data(dict(report))
    except (TypeError, ValueError, OverflowError, RecursionError):
        raise CIIntegrationError("report could not be verified: invalid report data") from None
    if not report_validation["valid"]:
        detail = "; ".join(report_validation["errors"][:3])
        raise CIIntegrationError(f"report could not be verified: {detail[:240]}")

    if comparison is not None and baseline_report is None:
        raise CIIntegrationError(
            "baseline_report is required to verify a supplied historical comparison"
        )
    if baseline_report is not None:
        if not isinstance(baseline_report, Mapping):
            raise CIIntegrationError("baseline_report must be an object")
        # Local import avoids a module cycle: api_sentinel imports this integration module,
        # while evaluation happens only after both modules have finished loading.
        try:
            from api_sentinel import ConfigError, compare_reports
            expected_comparison = compare_reports(dict(report), dict(baseline_report))
        except (ConfigError, TypeError, ValueError, OverflowError, RecursionError) as exc:
            detail = str(exc).splitlines()[0][:240]
            raise CIIntegrationError(f"baseline report could not be verified: {detail}") from None
        if comparison is not None:
            try:
                supplied = json.dumps(dict(comparison), sort_keys=True, separators=(",", ":"),
                                      ensure_ascii=False, allow_nan=False)
                expected = json.dumps(expected_comparison, sort_keys=True, separators=(",", ":"),
                                      ensure_ascii=False, allow_nan=False)
            except (TypeError, ValueError, OverflowError, RecursionError):
                raise CIIntegrationError("supplied historical comparison is not valid JSON") from None
            if supplied != expected:
                raise CIIntegrationError(
                    "supplied historical comparison does not match the validated baseline report"
                )
        comparison = expected_comparison
    historical = _validate_historical_comparison(comparison, report) if comparison is not None else None

    threshold = policy["fail_on"]
    threshold_rank = _SEVERITY.get(threshold, 99) if threshold != "none" else 99
    confirmed = [item for item in findings if item.get("category") == "confirmed"]
    blocking = [item for item in confirmed if _SEVERITY.get(item.get("severity"), -1) >= threshold_rank]
    workflow = report.get("workflow_intelligence")
    workflow_summary: Mapping[str, Any] = {}
    workflow_findings: list[dict[str, Any]] = []
    if workflow is not None:
        if not isinstance(workflow, dict):
            raise CIIntegrationError("workflow_intelligence must be an object when present")
        raw_workflow_summary = workflow.get("summary", {})
        raw_workflow_findings = workflow.get("findings", [])
        if not isinstance(raw_workflow_summary, dict) or not isinstance(raw_workflow_findings, list):
            raise CIIntegrationError("workflow_intelligence summary/findings have an invalid shape")
        workflow_summary = raw_workflow_summary
        if any(not isinstance(item, dict) for item in raw_workflow_findings):
            raise CIIntegrationError("workflow findings must be JSON objects")
        workflow_findings = raw_workflow_findings
        for item in workflow_findings:
            if (item.get("status") not in ("confirmed", "suspected", "review", "inconclusive")
                    or not isinstance(item.get("code"), str) or not item.get("code")
                    or not isinstance(item.get("message"), str)):
                raise CIIntegrationError("workflow finding has an invalid status, code, or message")
        for key in ("confirmed_violations", "suspected_state_changes", "inconclusive", "unexpected_denials"):
            value = workflow_summary.get(key, 0)
            if type(value) is not int or value < 0:
                raise CIIntegrationError(f"workflow_intelligence.summary.{key} must be a non-negative integer")
        workflow_confirmed = [item for item in workflow_findings if item.get("status") == "confirmed"]
        if len(workflow_confirmed) != workflow_summary.get("confirmed_violations", 0):
            raise CIIntegrationError("workflow confirmed count does not match its findings")
        if any(item.get("severity") not in _SEVERITY for item in workflow_confirmed):
            raise CIIntegrationError("workflow confirmed findings must have a supported severity")
    else:
        workflow_confirmed = []
    workflow_blocking = [item for item in workflow_confirmed
                         if _SEVERITY.get(item.get("severity"), -1) >= threshold_rank]
    reasons: list[dict[str, Any]] = []
    if blocking:
        reasons.append({"rule": "severity_threshold", "count": len(blocking),
                        "threshold": threshold, "exit_code": 1})
    if workflow_blocking:
        reasons.append({"rule": "workflow_severity_threshold", "count": len(workflow_blocking),
                        "threshold": threshold, "exit_code": 1})
    undetermined = summary["undetermined"]
    workflow_undetermined = sum(workflow_summary.get(key, 0) for key in
                                ("suspected_state_changes", "inconclusive", "unexpected_denials"))
    incomplete = summary["incomplete"]
    report_incomplete = report.get("status") == "incomplete"
    residue = summary["residue"]
    if policy["fail_on_undetermined"] and (undetermined or workflow_undetermined):
        reasons.append({"rule": "undetermined_results", "count": undetermined + workflow_undetermined,
                        "exit_code": 6})
    if policy["fail_on_incomplete"] and (incomplete or report_incomplete):
        reasons.append({"rule": "incomplete_checks", "count": incomplete,
                        "report_status_incomplete": report_incomplete, "exit_code": 3})
    if policy["fail_on_residue"] and residue:
        reasons.append({"rule": "cleanup_residue", "count": residue, "exit_code": 3})
    if historical is not None:
        if historical["new"]:
            reasons.append({"rule": "historical_new_findings", "count": historical["new"], "exit_code": 1})
        if historical["regressions"]:
            reasons.append({"rule": "historical_security_regressions", "count": historical["regressions"],
                            "exit_code": 1})
    maximum_historical_drop = policy.get("maximum_historical_coverage_drop_percentage_points")
    if maximum_historical_drop is not None:
        coverage_change = historical.get("coverage_change") if historical is not None else None
        observed_drop = coverage_change.get("drop_percentage_points") if coverage_change is not None else None
        if observed_drop is None:
            reasons.append({"rule": "historical_coverage_unavailable",
                            "maximum_drop_percentage_points": maximum_historical_drop, "exit_code": 3})
        elif observed_drop > maximum_historical_drop:
            reasons.append({"rule": "historical_coverage_drop",
                            "drop_percentage_points": observed_drop,
                            "maximum_drop_percentage_points": maximum_historical_drop, "exit_code": 3})
    minimum = policy.get("minimum_access_pair_coverage")
    actual = actual_coverage
    if minimum is not None:
        if actual is None or type(actual) not in (int, float) or actual < minimum:
            reasons.append({"rule": "minimum_access_pair_coverage", "actual": actual,
                            "minimum": minimum, "exit_code": 3})

    # Keep precedence aligned with the CLI: confirmed severity first, incomplete next, human review last.
    exit_code = 0
    if any(item["exit_code"] == 1 for item in reasons):
        exit_code = 1
    elif any(item["exit_code"] == 3 for item in reasons):
        exit_code = 3
    elif any(item["exit_code"] == 6 for item in reasons):
        exit_code = 6
    return {
        "ci_policy_version": CI_POLICY_VERSION,
        "decision": "fail" if exit_code else "pass",
        "exit_code": exit_code,
        "report_version": str(report.get("version", "unknown")),
        "report_status": str(report.get("status", "unknown")),
        "summary": {
            **{key: summary[key] for key in
               ("confirmed", "undetermined", "incomplete", "residue", "info")},
            "workflow_confirmed": len(workflow_confirmed),
            "workflow_undetermined": workflow_undetermined,
            **({f"historical_{key}": historical[key] for key in
                ("new", "resolved", "changed", "unchanged", "regressions")} if historical is not None else {}),
            **({"historical_coverage_drop_percentage_points":
                historical["coverage_change"]["drop_percentage_points"]}
               if historical is not None else {}),
        },
        "historical_comparison": historical,
        "coverage_percent": actual,
        "policy": dict(policy),
        "reasons": reasons,
        "note": "A passing gate is not proof that the API is secure; results still require human review.",
    }


_SAFE_VERSION = re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:[-+][0-9A-Za-z.-]+)?$")
_SAFE_REASON_RULES = {"severity_threshold", "workflow_severity_threshold", "undetermined_results",
                      "incomplete_checks", "cleanup_residue", "minimum_access_pair_coverage",
                      "historical_new_findings", "historical_security_regressions",
                      "historical_coverage_drop", "historical_coverage_unavailable"}


def _safe_count(value: Any) -> int:
    return value if type(value) is int and 0 <= value <= 10**9 else 0


def render_github_summary(result: Mapping[str, Any]) -> str:
    """GitHub Job Summary markdown containing counts and policy reasons, never raw evidence."""
    raw_summary = result.get("summary")
    summary = raw_summary if isinstance(raw_summary, Mapping) else {}
    decision = "PASS" if result.get("decision") == "pass" else "FAIL"
    raw_version = result.get("report_version")
    safe_version = raw_version if isinstance(raw_version, str) and _SAFE_VERSION.fullmatch(raw_version) else "unknown"
    raw_status = result.get("report_status")
    safe_status = raw_status if raw_status in ("complete", "incomplete") else "unknown"
    raw_coverage = result.get("coverage_percent")
    safe_coverage: str | float = "not available"
    if type(raw_coverage) is int and 0 <= raw_coverage <= 100:
        safe_coverage = float(raw_coverage)
    elif type(raw_coverage) is float and math.isfinite(raw_coverage) and 0 <= raw_coverage <= 100:
        safe_coverage = round(raw_coverage, 2)
    lines = [f"## API Sentinel CI Gate: {decision}", "",
             f"- API Sentinel version: `{safe_version}`",
             f"- Report status: `{safe_status}`",
             f"- Confirmed: **{_safe_count(summary.get('confirmed'))}**",
             f"- Workflow confirmed: **{_safe_count(summary.get('workflow_confirmed'))}**",
             f"- Undetermined: **{_safe_count(summary.get('undetermined'))}**",
             f"- Workflow requiring review: **{_safe_count(summary.get('workflow_undetermined'))}**",
             f"- Incomplete: **{_safe_count(summary.get('incomplete'))}**",
             f"- Cleanup residue: **{_safe_count(summary.get('residue'))}**",
             f"- Access-pair coverage: **{safe_coverage}**"]
    historical = result.get("historical_comparison")
    if isinstance(historical, Mapping):
        lines.extend([
            f"- Historical new findings: **{_safe_count(historical.get('new'))}**",
            f"- Historical regressions: **{_safe_count(historical.get('regressions'))}**",
            f"- Historical changed findings: **{_safe_count(historical.get('changed'))}**",
            f"- Historical unchanged findings: **{_safe_count(historical.get('unchanged'))}**",
        ])
        coverage_change = historical.get("coverage_change")
        if isinstance(coverage_change, Mapping):
            def _safe_percent(value: Any) -> str:
                if type(value) not in (int, float) or not math.isfinite(float(value)) or not 0 <= value <= 100:
                    return "not available"
                return f"{float(value):.2f}%"
            lines.append(
                "- Historical access-pair coverage: "
                f"baseline **{_safe_percent(coverage_change.get('baseline_access_pair_coverage_percent'))}**, "
                f"current **{_safe_percent(coverage_change.get('current_access_pair_coverage_percent'))}**, "
                f"drop **{_safe_percent(coverage_change.get('drop_percentage_points'))}** (percentage points)"
            )
    lines.append("")
    raw_reasons = result.get("reasons")
    reasons = raw_reasons if isinstance(raw_reasons, list) else []
    safe_reasons = [reason for reason in reasons if isinstance(reason, Mapping)
                    and isinstance(reason.get("rule"), str)
                    and reason.get("rule") in _SAFE_REASON_RULES]
    if safe_reasons:
        lines.extend(["### Gate reasons", ""])
        for reason in safe_reasons:
            count = _safe_count(reason.get("count")) if "count" in reason else "n/a"
            lines.append(f"- `{reason['rule']}` (count: {count})")
        lines.append("")
    lines.append("_A passing gate is not proof that the API is secure._")
    return "\n".join(lines) + "\n"


def render_gitlab_codequality(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Create a bounded GitLab Code Quality artifact without endpoints, evidence, or resource IDs."""
    raw_findings = report.get("findings", [])
    findings = raw_findings if isinstance(raw_findings, list) else []
    sev_map = {"critical": "blocker", "high": "critical", "medium": "major", "low": "minor", "info": "info"}

    def candidate_items():
        for item in findings:
            if isinstance(item, dict) and item.get("category") == "confirmed":
                yield (str(item.get("check", "confirmed-api-finding"))[:80],
                       str(item.get("method", "API"))[:12],
                       sev_map.get(item.get("severity"), "info"))
        workflow = report.get("workflow_intelligence")
        if isinstance(workflow, dict) and isinstance(workflow.get("findings"), list):
            for item in workflow["findings"]:
                if isinstance(item, dict) and item.get("status") == "confirmed":
                    yield (str(item.get("code", "confirmed-workflow-finding"))[:80],
                           "WORKFLOW", sev_map.get(item.get("severity"), "info"))

    # Select the lexicographically first 5,000 privacy-safe candidates with bounded memory.
    # Canonical ordering prevents duplicate rule/method findings with different severities
    # from exchanging occurrence-based fingerprints when the source report is reordered.
    # Exact duplicates are interchangeable in this artifact, so their output remains stable.
    candidates = heapq.nsmallest(5000, candidate_items())
    output: list[dict[str, Any]] = []
    occurrences: dict[tuple[str, str], int] = {}
    for check, method, severity in candidates:
        signature = (check, method)
        occurrence = occurrences.get(signature, 0)
        occurrences[signature] = occurrence + 1
        fingerprint = hashlib.sha256(
            f"api-sentinel\0{check}\0{method}\0{occurrence}".encode("utf-8")
        ).hexdigest()
        description = (f"API Sentinel reported a confirmed workflow signal ({check}). Review the saved report manually."
                       if method == "WORKFLOW" else
                       f"API Sentinel reported a confirmed authorization signal ({check}, {method}). Review the saved report manually.")
        output.append({
            "description": description,
            "check_name": f"api-sentinel/{check}",
            "fingerprint": fingerprint,
            "severity": severity,
            "location": {"path": "api-sentinel-report.json", "lines": {"begin": 1}},
        })
    return output


def render_artifact(result: Mapping[str, Any], report: Mapping[str, Any], fmt: str) -> str:
    if fmt == "github":
        return render_github_summary(result)
    if fmt == "gitlab":
        return json.dumps(render_gitlab_codequality(report), indent=2, ensure_ascii=False)
    if fmt == "json":
        return json.dumps(result, indent=2, ensure_ascii=False)
    raise CIIntegrationError("CI format must be github, gitlab, or json")


def write_ci_artifact(path: str | os.PathLike[str], content: str, *, append: bool = False) -> None:
    encoded = content.encode("utf-8")
    destination = Path(path)
    existing_size = destination.stat().st_size if append and destination.exists() else 0
    if existing_size + len(encoded) > MAX_CI_ARTIFACT_BYTES:
        raise CIIntegrationError(f"CI artifact exceeds {MAX_CI_ARTIFACT_BYTES} bytes")
    with destination.open("a" if append else "w", encoding="utf-8") as handle:
        handle.write(content)
