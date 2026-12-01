"""Provider-neutral CI quality gates and safe report artifacts for API Sentinel.

The evaluator consumes already-saved, validated JSON reports only. It never contacts targets,
loads credentials, executes plugins, or places endpoint/evidence data in CI summaries.
"""
from __future__ import annotations

import hashlib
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
    "fail_on_residue", "minimum_access_pair_coverage",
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


def load_ci_policy(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Load a bounded JSON policy; `None` returns conservative CI defaults."""
    policy: dict[str, Any] = {
        "version": CI_POLICY_VERSION,
        "fail_on": "high",
        "fail_on_undetermined": True,
        "fail_on_incomplete": True,
        "fail_on_residue": True,
        "minimum_access_pair_coverage": None,
    }
    if path is not None:
        try:
            with Path(path).open("rb") as handle:
                raw = handle.read(MAX_CI_POLICY_BYTES + 1)
        except OSError:
            raise CIIntegrationError("CI policy file could not be read") from None
        if len(raw) > MAX_CI_POLICY_BYTES:
            raise CIIntegrationError(f"CI policy exceeds {MAX_CI_POLICY_BYTES} bytes")
        try:
            loaded = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys,
                                parse_constant=lambda value: (_ for _ in ()).throw(
                                    CIIntegrationError("non-standard JSON number is not allowed")))
        except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
            raise CIIntegrationError(f"CI policy must be valid UTF-8 JSON ({type(exc).__name__})") from None
        if not isinstance(loaded, dict):
            raise CIIntegrationError("CI policy root must be a JSON object")
        unknown = sorted(set(loaded) - _ALLOWED_KEYS)
        if unknown:
            raise CIIntegrationError("unknown CI policy key(s): " + ", ".join(unknown))
        policy.update(loaded)

    if type(policy.get("version")) is not int or policy["version"] != CI_POLICY_VERSION:
        raise CIIntegrationError(f"CI policy version must be {CI_POLICY_VERSION}")
    if policy.get("fail_on") not in ("none", "info", "low", "medium", "high", "critical"):
        raise CIIntegrationError("fail_on must be none, info, low, medium, high, or critical")
    for key in ("fail_on_undetermined", "fail_on_incomplete", "fail_on_residue"):
        if type(policy.get(key)) is not bool:
            raise CIIntegrationError(f"{key} must be a boolean")
    coverage = policy.get("minimum_access_pair_coverage")
    if coverage is not None and (type(coverage) not in (int, float) or not 0 <= coverage <= 100):
        raise CIIntegrationError("minimum_access_pair_coverage must be null or a number from 0 to 100")
    policy["minimum_access_pair_coverage"] = float(coverage) if coverage is not None else None
    return policy


def evaluate_ci_report(report: Mapping[str, Any], policy: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deterministic CI decision from a report already validated by API Sentinel."""
    findings = report.get("findings", [])
    summary = report.get("summary", {})
    coverage = report.get("coverage", {})
    if not isinstance(findings, list) or not isinstance(summary, dict) or not isinstance(coverage, dict):
        raise CIIntegrationError("report shape is not suitable for CI evaluation")
    threshold = policy["fail_on"]
    threshold_rank = _SEVERITY.get(threshold, 99) if threshold != "none" else 99
    confirmed = [item for item in findings if isinstance(item, dict) and item.get("category") == "confirmed"]
    blocking = [item for item in confirmed if _SEVERITY.get(item.get("severity"), -1) >= threshold_rank]
    reasons: list[dict[str, Any]] = []
    if blocking:
        reasons.append({"rule": "severity_threshold", "count": len(blocking),
                        "threshold": threshold, "exit_code": 1})
    undetermined = int(summary.get("undetermined", 0))
    incomplete = int(summary.get("incomplete", 0))
    report_incomplete = report.get("status") == "incomplete"
    residue = int(summary.get("residue", 0))
    if policy["fail_on_undetermined"] and undetermined:
        reasons.append({"rule": "undetermined_results", "count": undetermined, "exit_code": 6})
    if policy["fail_on_incomplete"] and (incomplete or report_incomplete):
        reasons.append({"rule": "incomplete_checks", "count": incomplete,
                        "report_status_incomplete": report_incomplete, "exit_code": 3})
    if policy["fail_on_residue"] and residue:
        reasons.append({"rule": "cleanup_residue", "count": residue, "exit_code": 3})
    minimum = policy.get("minimum_access_pair_coverage")
    actual = coverage.get("access_pair_coverage_percent")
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
        "summary": {key: int(summary.get(key, 0)) for key in
                    ("confirmed", "undetermined", "incomplete", "residue", "info")},
        "coverage_percent": actual,
        "policy": dict(policy),
        "reasons": reasons,
        "note": "A passing gate is not proof that the API is secure; results still require human review.",
    }


_SAFE_VERSION = re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:[-+][0-9A-Za-z.-]+)?$")
_SAFE_REASON_RULES = {"severity_threshold", "undetermined_results", "incomplete_checks",
                      "cleanup_residue", "minimum_access_pair_coverage"}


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
             f"- Undetermined: **{_safe_count(summary.get('undetermined'))}**",
             f"- Incomplete: **{_safe_count(summary.get('incomplete'))}**",
             f"- Cleanup residue: **{_safe_count(summary.get('residue'))}**",
             f"- Access-pair coverage: **{safe_coverage}**", ""]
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
    findings = report.get("findings", [])
    output: list[dict[str, Any]] = []
    sev_map = {"critical": "blocker", "high": "critical", "medium": "major", "low": "minor", "info": "info"}
    for index, item in enumerate(findings):
        if not isinstance(item, dict) or item.get("category") != "confirmed":
            continue
        if len(output) >= 5000:
            break
        check = str(item.get("check", "confirmed-api-finding"))[:80]
        method = str(item.get("method", "API"))[:12]
        fingerprint = hashlib.sha256(f"{check}\0{method}\0{index}".encode("utf-8")).hexdigest()
        output.append({
            "description": f"API Sentinel reported a confirmed authorization signal ({check}, {method}). Review the saved report manually.",
            "check_name": f"api-sentinel/{check}",
            "fingerprint": fingerprint,
            "severity": sev_map.get(item.get("severity"), "info"),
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
