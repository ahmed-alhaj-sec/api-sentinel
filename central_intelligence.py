"""Central, offline orchestration for API Sentinel intelligence engines."""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import math
import re
from pathlib import Path
from typing import Any

from api_schema_intelligence import analyze_openapi
from authentication_intelligence import analyze_authentication
from authorization_intelligence import (analyze_authorization_matrix,
                                        compare_authorization_policy_files)
from field_authorization_intelligence import (analyze_field_authorization,
                                              compare_field_authorization_policy_files)
from graphql_intelligence import analyze_graphql
from state_diff_engine import (is_consistent_diff_change,
                                is_consistent_diff_completeness, is_safe_diff_path)
from websocket_intelligence import analyze_websocket
from workflow_intelligence import analyze_workflow, compare_workflow_policy_files

_ENGINE_ANALYZERS = {
    "authentication": analyze_authentication,
    "authorization": analyze_authorization_matrix,
    "field_authorization": analyze_field_authorization,
    "workflow": analyze_workflow,
    "api_schema": analyze_openapi,
    "graphql": analyze_graphql,
    "websocket": analyze_websocket,
}
_AUXILIARY_INPUTS = {"authorization_baseline", "field_authorization_baseline",
                     "api_schema_baseline", "graphql_query", "graphql_baseline",
                     "websocket_baseline", "workflow_baseline"}
_MAX_CONFIG_BYTES = 64 * 1024
_ALLOWED_RECHECK_OUTCOMES = {"reproduced", "not_reproduced", "not_rechecked", "second_pass_only"}
_ALLOWED_SENSITIVITY = {"public", "internal", "personal", "sensitive", "secret"}
# Engine adapters use both API Sentinel-native levels and workflow-style levels.
# Preserve severity instead of silently downgrading known aliases to informational.
_CENTRAL_SEVERITY = {
    "critical": "critical", "error": "error", "high": "error",
    "warning": "warning", "medium": "warning", "low": "info", "info": "info",
}
_SENSITIVE_PATH_SEGMENT = re.compile(
    r"password|passwd|secret|token|authorization|cookie|credential|api.?key|private.?key|"
    r"access.?key|email|phone|mobile|address|ssn|social.?security|birth.?date|date.?of.?birth|dob|"
    r"credit.?card|card.?number|iban|account.?number|national.?id|national.?identifier|passport|"
    r"tax.?id|taxpayer.?identification|tax.?identification|routing.?number|bank.?account|"
    r"biometric|signature|medical.?record|health.?record|patient.?id|patient.?name|"
    r"driver.?licen[cs]e|licen[cs]e.?number|swift.?code|bic.?code", re.IGNORECASE
)
# Central analysis is also a public Python entry point, so findings must remain
# safe even when callers use the returned dictionary without the CLI redactor.
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(?P<prefix>(?:[?&#;]|\b)[\"']?(?:access[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"token|api[_-]?key|x[_-]?api[_-]?key|access[_-]?key|client[_-]?secret|secret|password|"
    r"passwd|pwd|credential|credentials|auth|session(?:id)?|cookie|code|signature|sig|"
    r"x-amz-(?:security-token|credential|signature))[\"']?\s*[:=]\s*)"
    r"(?P<quote>[\"']?)(?P<value>[^&\s#;,\"'<>}]+)(?P=quote)"
)
_AUTH_HEADER_VALUE = re.compile(
    r"(?i)(\b(?:proxy-authorization|authorization)\s*[:=]\s*)"
    r"(?:(Bearer|Basic)\s+)?([^\s,;]+)"
)
_BEARER_VALUE = re.compile(r"(?i)(\bBearer\s+)[^\s,;]+")
_COOKIE_HEADER_VALUE = re.compile(r"(?im)(\b(?:cookie|set-cookie)\s*:\s*)[^\r\n]+")
_URL_USERINFO = re.compile(r"(?i)(https?://)[^/\s?#@]+@")
# Recognize common self-identifying token formats even when a diagnostic omits
# a label such as `token=` or an Authorization header prefix.
_OPAQUE_CREDENTIAL = re.compile(
    r"(?i)\b(?:sk-(?:live|test|proj)-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"sk-[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|ya29\.[A-Za-z0-9_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{30,})\b"
)
_JWT_CREDENTIAL = re.compile(
    r"\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
)


def _load_config(path: str) -> dict[str, Any]:
    config_path = Path(path)
    # Read at most one byte beyond the limit so an oversized local config cannot
    # force an unbounded allocation before the size check is applied.
    with config_path.open("rb") as config_file:
        raw = config_file.read(_MAX_CONFIG_BYTES + 1)
    if len(raw) > _MAX_CONFIG_BYTES:
        raise ValueError("central intelligence config exceeds 64 KiB")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("central intelligence config must be valid UTF-8 JSON") from exc
    if not isinstance(doc, dict) or type(doc.get("version")) is not int or doc["version"] != 1:
        raise ValueError("central intelligence config requires integer version: 1")
    if set(doc) != {"version", "inputs"} or not isinstance(doc.get("inputs"), dict):
        raise ValueError("central intelligence config allows only version and inputs")
    inputs = doc["inputs"]
    allowed_inputs = set(_ENGINE_ANALYZERS) | _AUXILIARY_INPUTS
    engine_inputs = set(inputs) & set(_ENGINE_ANALYZERS)
    if set(inputs) - allowed_inputs:
        raise ValueError("inputs must contain only supported engine names and documented auxiliary inputs")
    if any(not isinstance(value, str) or not value.strip() for value in inputs.values()):
        raise ValueError("each engine input must be a non-empty file path")
    if "api_schema_baseline" in inputs and "api_schema" not in inputs:
        raise ValueError("api_schema_baseline requires api_schema")
    if "authorization_baseline" in inputs and "authorization" not in inputs:
        raise ValueError("authorization_baseline requires authorization")
    if "field_authorization_baseline" in inputs and "field_authorization" not in inputs:
        raise ValueError("field_authorization_baseline requires field_authorization")
    if "workflow_baseline" in inputs and "workflow" not in inputs:
        raise ValueError("workflow_baseline requires workflow")
    if "graphql_query" in inputs and "graphql" not in inputs:
        raise ValueError("graphql_query requires graphql")
    if "graphql_baseline" in inputs and "graphql" not in inputs:
        raise ValueError("graphql_baseline requires graphql")
    if "websocket_baseline" in inputs and "websocket" not in inputs:
        raise ValueError("websocket_baseline requires websocket")
    if not engine_inputs:
        raise ValueError("inputs must contain one or more supported engine names")
    # Resolve relative paths against the config file, not the caller's working directory.
    return {name: str((config_path.parent / value).resolve()) if not Path(value).is_absolute()
            else value for name, value in inputs.items()}


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _canonical_json_sha256(value: Any, *, description: str) -> str:
    """Fingerprint JSON-compatible data using the central provenance encoding."""
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=True,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValueError(f"{description} cannot be fingerprinted as JSON data") from exc
    return hashlib.sha256(encoded).hexdigest()


def _source_report_sha256(report: dict[str, Any]) -> str:
    """Fingerprint the exact analyzer report snapshot using deterministic JSON encoding.

    This is a content-identity aid for report-local provenance, not a signature or
    proof of who produced the input. Python's JSON NaN/Infinity tokens are retained
    during hashing so an otherwise parseable analyzer snapshot remains fingerprintable;
    values copied into the central report are separately validated before use.
    """
    return _canonical_json_sha256(report, description="engine report")


def _source_finding_sha256(finding: dict[str, Any]) -> str:
    """Fingerprint one raw source finding independently of its report position.

    The digest identifies row content only. The source report digest and zero-based
    index remain the authoritative locator for distinguishing duplicate rows.
    """
    return _canonical_json_sha256(finding, description="engine finding")


def _central_finding_sha256(finding: dict[str, Any]) -> str:
    """Fingerprint a normalized central finding, excluding its own digest field.

    This permits downstream consumers to detect changes to a normalized finding
    after central analysis. It is an unkeyed content checksum, not a signature or
    proof of authorship; a party able to rewrite the record can recompute it.
    """
    payload = {key: value for key, value in finding.items()
               if key != "central_finding_sha256"}
    return _canonical_json_sha256(payload, description="central finding")


def _central_report_sha256(report: dict[str, Any]) -> str:
    """Fingerprint the complete central report payload, excluding integrity metadata.

    The provenance summary and this checksum are excluded to avoid a circular
    dependency. Findings, correlations, summaries, source-report metadata,
    resource-graph data, ordered finding-chain records, and limitations remain covered. This is an unkeyed
    content checksum, not a signature or proof of authorship.
    """
    payload = {key: value for key, value in report.items()
               if key not in {"central_report_sha256", "provenance_integrity"}}
    return _canonical_json_sha256(payload, description="central report")


def refresh_central_provenance_integrity(report: dict[str, Any]) -> dict[str, Any]:
    """Rebuild derived checksums after a trusted transformation such as redaction.

    This does not repair or replace source provenance metadata. Invalid source
    locators remain invalid and are reported by the final audit. The caller should
    pass a copy if the pre-transformation object must be retained.
    """
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("central report must contain a findings array")
    for finding in report["findings"]:
        if isinstance(finding, dict):
            finding["central_finding_sha256"] = _central_finding_sha256(finding)
    report["finding_chain"] = _build_finding_chain(report["findings"])
    report["central_report_sha256"] = _central_report_sha256(report)
    report["provenance_integrity"] = validate_provenance_integrity(report)
    return report

_FINDING_CHAIN_SEED = hashlib.sha256(b"api-sentinel-central-finding-chain-v1").hexdigest()


def _finding_chain_record_sha256(index: int, finding_digest: Any,
                                 previous_digest: str) -> str:
    """Hash one ordered finding-chain record using canonical JSON encoding."""
    return _canonical_json_sha256({
        "chain_version": 1,
        "index": index,
        "finding_sha256": finding_digest,
        "previous_chain_sha256": previous_digest,
    }, description="finding chain record")


def _build_finding_chain(findings: list[Any]) -> dict[str, Any]:
    """Build an ordered hash chain over central finding digests.

    The chain detects accidental removal, insertion, and reordering when its
    original records remain available. It is unkeyed and is not an authenticity
    mechanism; an editor who can rewrite the report can rebuild the chain.
    """
    previous = _FINDING_CHAIN_SEED
    records: list[dict[str, Any]] = []
    for index, finding in enumerate(findings):
        digest = finding.get("central_finding_sha256") if isinstance(finding, dict) else None
        chain_digest = _finding_chain_record_sha256(index, digest, previous)
        records.append({
            "index": index,
            "finding_sha256": digest,
            "previous_chain_sha256": previous,
            "chain_sha256": chain_digest,
        })
        previous = chain_digest
    return {
        "chain_version": 1,
        "algorithm": "sha256-linked-records-v1",
        "record_count": len(records),
        "head_sha256": previous,
        "records": records,
    }


def _resolve_context_alias(primary: Any, alternate: Any) -> tuple[str | None, bool]:
    """Resolve equivalent context field names, rejecting invalid or contradictory labels."""
    primary_value = _safe_context_value(primary)
    alternate_value = _safe_context_value(alternate)
    # A supplied but invalid alias is not equivalent to a missing alias. Falling
    # back to the other field could silently attach a finding to an unverified ID.
    if ((primary is not None and primary_value is None)
            or (alternate is not None and alternate_value is None)):
        return None, True
    if primary_value is not None and alternate_value is not None:
        if primary_value != alternate_value:
            return None, True
        return primary_value, False
    return primary_value if primary_value is not None else alternate_value, False


def _context(finding: dict[str, Any]) -> tuple[str | None, str | None]:
    principal = _safe_context_value(finding.get("principal"))
    resource, _ = _resolve_context_alias(finding.get("resource"), finding.get("resource_id"))
    return principal, resource


def _redact_embedded_credentials(value: str) -> str:
    """Scrub common credential forms from report text without exposing raw values."""
    value = _URL_USERINFO.sub(r"\1[REDACTED]@", value)
    value = _AUTH_HEADER_VALUE.sub(
        lambda match: match.group(1)
        + ((match.group(2) + " ") if match.group(2) else "")
        + "[REDACTED]",
        value,
    )
    value = _COOKIE_HEADER_VALUE.sub(r"\1[REDACTED]", value)
    value = _BEARER_VALUE.sub(r"\1[REDACTED]", value)
    value = _OPAQUE_CREDENTIAL.sub("[REDACTED]", value)
    value = _JWT_CREDENTIAL.sub("[REDACTED]", value)
    return _SECRET_ASSIGNMENT.sub(
        lambda match: match.group("prefix") + match.group("quote")
        + "[REDACTED]" + match.group("quote"),
        value,
    )


def _safe_finding_text(value: Any, *, limit: int, fallback: str | None) -> str | None:
    """Bound and redact text copied from engine reports into the public central report."""
    if not isinstance(value, str) or any(ord(char) < 32 and char != "\t" for char in value):
        return fallback
    normalized = " ".join(_redact_embedded_credentials(value).split())
    if not normalized or len(normalized) > limit:
        return fallback
    return normalized


def _is_decision_observation(value: Any) -> bool:
    """Accept only the two documented decision labels from untrusted reports."""
    return isinstance(value, str) and value in {"allow", "deny"}


def _safe_context_value(value: Any) -> str | None:
    """Return a bounded printable context label, never an arbitrary object."""
    if not isinstance(value, str):
        return None
    if any(ord(char) < 32 for char in value):
        return None
    value = " ".join(value.split())
    if not value or len(value) > 256:
        return None
    # Context labels are correlation keys. Rather than changing a credential-like
    # label into a different identifier, omit it so it cannot cause false linkage.
    if _redact_embedded_credentials(value) != value:
        return None
    return value


def _safe_engine_summary(value: Any) -> dict[str, Any]:
    """Keep only small, non-sensitive scalar summary metrics from engine reports."""
    if not isinstance(value, dict):
        return {}

    def safe_scalar(item: Any) -> Any:
        if isinstance(item, bool):
            return item
        if isinstance(item, int) and not isinstance(item, bool):
            return item if abs(item) <= 2**53 else None
        if isinstance(item, float):
            return item if math.isfinite(item) else None
        if isinstance(item, str):
            return _safe_finding_text(item, limit=128, fallback=None)
        return None

    result: dict[str, Any] = {}
    # JSON reports use string object keys, but keep this public adapter defensive
    # when called with an in-memory mapping containing mixed key types.
    safe_keys = sorted(key for key in value if isinstance(key, str))
    for key in safe_keys[:64]:
        if (len(key) > 64
                or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", key)
                or _SENSITIVE_PATH_SEGMENT.search(key)):
            continue
        item = value[key]
        scalar = safe_scalar(item)
        if scalar is not None:
            result[key] = scalar
            continue
        if isinstance(item, dict):
            nested: dict[str, Any] = {}
            safe_child_keys = sorted(child_key for child_key in item
                                     if isinstance(child_key, str))
            for child_key in safe_child_keys[:32]:
                if (len(child_key) > 64
                        or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", child_key)
                        or _SENSITIVE_PATH_SEGMENT.search(child_key)):
                    continue
                child_value = safe_scalar(item[child_key])
                if child_value is not None:
                    nested[child_key] = child_value
            if nested:
                result[key] = nested
    return result


def _valid_json_pointer(path: Any) -> bool:
    """Check a bounded RFC 6901 pointer without interpreting its field semantics."""
    return (isinstance(path, str) and path.startswith("/") and len(path) <= 512
            and not any(ord(char) < 32 for char in path)
            and not re.search(r"~(?![01])", path))


def _policy_sensitive_path_match(path: Any, sensitive_paths: set[str]) -> bool:
    """Match equal, ancestor, or descendant pointers that overlap a protected field."""
    if not _valid_json_pointer(path):
        return False
    path_segments = tuple(segment.replace("~1", "/").replace("~0", "~")
                          for segment in path.split("/")[1:])
    for sensitive in sensitive_paths:
        sensitive_segments = tuple(segment.replace("~1", "/").replace("~0", "~")
                                   for segment in sensitive.split("/")[1:])
        common = min(len(path_segments), len(sensitive_segments))
        if path_segments[:common] == sensitive_segments[:common]:
            return True
    return False


def _collect_policy_sensitive_paths(report: Any) -> set[str]:
    """Collect custom JSON Pointer names explicitly configured for redaction."""
    if not isinstance(report, dict):
        return set()
    inventory = report.get("field_inventory")
    if not isinstance(inventory, list):
        return set()
    result: set[str] = set()
    for item in inventory:
        if not isinstance(item, dict) or item.get("redact_path") is not True:
            continue
        path = item.get("path")
        if _valid_json_pointer(path):
            result.add(path)
    return result


def _state_diff_contains_policy_sensitive_path(value: Any, sensitive_paths: set[str]) -> bool:
    """Identify valid evidence withheld by path policy, not malformed input."""
    if not sensitive_paths or _safe_state_diff(value) is None:
        return False
    if not isinstance(value, dict) or not isinstance(value.get("changes"), list):
        return False
    for change in value["changes"][:128]:
        if isinstance(change, dict) and _policy_sensitive_path_match(
                change.get("path"), sensitive_paths):
            return True
    return False


def _safe_state_diff(value: Any, policy_sensitive_paths: set[str] | None = None
                     ) -> dict[str, Any] | None:
    """Retain only bounded value-free diffs that respect declared field sensitivity."""
    policy_sensitive_paths = policy_sensitive_paths or set()
    if not isinstance(value, dict) or set(value) != {"complete", "summary", "changes"}:
        return None
    if not isinstance(value.get("complete"), bool) or not isinstance(value.get("summary"), dict):
        return None
    summary = value["summary"]
    count_keys = ("changed_paths", "added", "removed", "modified", "type_changed")
    if any(isinstance(summary.get(key), bool) or not isinstance(summary.get(key), int)
           or summary[key] < 0 for key in count_keys):
        return None
    if not isinstance(summary.get("truncated"), bool):
        return None
    changes = value.get("changes")
    if not isinstance(changes, list) or len(changes) > 128:
        return None
    safe_changes: list[dict[str, str]] = []
    allowed_kinds = {"added", "removed", "modified", "type_changed", "truncated",
                     "resource_added", "resource_removed"}
    allowed_types = {"missing", "null", "boolean", "integer", "number", "string",
                     "object", "array", "unsupported"}
    for change in changes:
        if not isinstance(change, dict) or set(change) != {"path", "change", "before_type", "after_type"}:
            return None
        path, kind = change.get("path"), change.get("change")
        before_type, after_type = change.get("before_type"), change.get("after_type")
        if (not is_safe_diff_path(path)
                or _policy_sensitive_path_match(path, policy_sensitive_paths)
                or _redact_embedded_credentials(path) != path
                or not isinstance(kind, str) or kind not in allowed_kinds
                or not isinstance(before_type, str) or before_type not in allowed_types
                or not isinstance(after_type, str) or after_type not in allowed_types):
            return None
        if not is_consistent_diff_change(change):
            return None
        if value["complete"] and kind == "truncated":
            return None
        safe_changes.append({"path": path, "change": kind,
                             "before_type": before_type, "after_type": after_type})
    if not is_consistent_diff_completeness(value["complete"], safe_changes):
        return None
    if summary["changed_paths"] != len(safe_changes):
        return None
    observed_counts = {kind: sum(change["change"] == kind for change in safe_changes)
                       for kind in count_keys[1:]}
    if any(summary[kind] != observed_counts[kind] for kind in count_keys[1:]):
        return None
    if summary["truncated"] is not (not value["complete"]):
        return None
    return {"complete": value["complete"],
            "summary": {key: summary[key] for key in (*count_keys, "truncated")},
            "changes": safe_changes}



def _redact_policy_sensitive_text(value: Any, sensitive_paths: set[str]) -> Any:
    """Remove declared sensitive JSON pointers from free-form analyzer text."""
    if not isinstance(value, str) or not sensitive_paths:
        return value
    result = value
    for path in sorted(sensitive_paths, key=lambda item: (-len(item), item)):
        result = result.replace(path, "[REDACTED_FIELD_PATH]")
    return result


def _render_text(value: Any, *, limit: int = 1024, fallback: str = "") -> str:
    """Return bounded, credential-redacted text safe for HTML and SARIF output."""
    if isinstance(value, bool):
        raw = "true" if value else "false"
    elif isinstance(value, (str, int, float)) and not isinstance(value, complex):
        raw = str(value)
    else:
        raw = fallback
    safe = _safe_finding_text(raw, limit=limit, fallback=fallback)
    return safe if safe is not None else fallback


def _render_count(value: Any) -> int:
    return value if type(value) is int and 0 <= value <= 2**53 else 0


def render_central_html(report: dict[str, Any]) -> str:
    """Render an offline Central Intelligence report as a redacted, escaped HTML document."""
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("central report must contain a findings array")
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    by_severity = summary.get("by_severity") if isinstance(summary.get("by_severity"), dict) else {}

    def esc(value: Any, limit: int = 1024, fallback: str = "") -> str:
        return html.escape(_render_text(value, limit=limit, fallback=fallback), quote=True)

    finding_rows = []
    for item in report["findings"]:
        if not isinstance(item, dict):
            continue
        engine = esc(item.get("engine", "unknown"), 64, "unknown")
        severity = esc(item.get("severity", "info"), 16, "info")
        status = esc(item.get("status", "review"), 64, "review")
        code = esc(item.get("code", "unspecified"), 128, "unspecified")
        message = esc(item.get("message", ""), 1024)
        source_index = _render_count(item.get("source_finding_index"))
        source_digest = item.get("source_report_sha256")
        if not isinstance(source_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", source_digest):
            source_digest = "not available"
        else:
            source_digest = esc(source_digest, 64)
        finding_digest = item.get("source_finding_sha256")
        if not isinstance(finding_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", finding_digest):
            finding_digest = "not available"
        else:
            finding_digest = esc(finding_digest, 64)
        central_digest = item.get("central_finding_sha256")
        if not isinstance(central_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", central_digest):
            central_digest = "not available"
        else:
            central_digest = esc(central_digest, 64)
        context_parts = []
        for key, label in (("principal", "Principal"), ("resource", "Resource"),
                           ("test_run_id", "Test run"), ("operation", "Operation"),
                           ("field", "Field"), ("role", "Role")):
            value = item.get(key)
            if isinstance(value, str):
                safe_value = _safe_context_value(value)
                if safe_value is not None:
                    context_parts.append(f"<span><b>{label}:</b> {html.escape(safe_value, quote=True)}</span>")
        location = item.get("location")
        if isinstance(location, str):
            safe_location = _render_text(location, limit=1024)
        else:
            safe_location = ""
        if not safe_location and isinstance(item.get("api_path"), str):
            method = item.get("http_method") if isinstance(item.get("http_method"), str) else ""
            safe_location = _render_text(f"{method} {item['api_path']}", limit=1024)
        location_html = (f'<p class="meta"><b>Source location:</b> {html.escape(safe_location, quote=True)}</p>'
                         if safe_location else "")
        api_path = item.get("api_path")
        api_operation_html = ""
        if isinstance(api_path, str) and api_path.startswith("/"):
            method = item.get("http_method") if isinstance(item.get("http_method"), str) else ""
            api_operation_html = (f'<p class="meta"><b>API operation:</b> '
                                  f'{html.escape(_render_text((method + " " + api_path).strip(), limit=1024), quote=True)}</p>')
        recommendation = esc(item.get("recommendation", "Review the source analyzer evidence."), 1024,
                             "Review the source analyzer evidence.")
        context_html = (f'<p class="meta">{" · ".join(context_parts)}</p>' if context_parts else "")
        finding_rows.append(
            '<article class="finding">'
            f'<h2><span class="badge {severity}">{severity.upper()}</span>{code}</h2>'
            f'<p class="meta">Engine: {engine} · Status: {status} · Source row: {source_index}</p>'
            f'<p>{message}</p>{api_operation_html}{location_html}{context_html}'
            f'<p class="rec"><b>Recommended review:</b> {recommendation}</p>'
            f'<p class="meta">Source report SHA-256: {source_digest}</p>'
            f'<p class="meta">Source finding SHA-256: {finding_digest}</p>'
            f'<p class="meta">Central normalized finding SHA-256: {central_digest}</p>'
            '</article>'
        )
    correlations = []
    raw_correlations = report.get("correlations")
    if isinstance(raw_correlations, list):
        for item in raw_correlations:
            if not isinstance(item, dict):
                continue
            engine_names = item.get("engines") if isinstance(item.get("engines"), list) else []
            engines = ", ".join(_render_text(v, limit=64, fallback="") for v in engine_names
                                 if isinstance(v, str))
            consistency = item.get("observation_consistency")
            consistency_status = (consistency.get("status") if isinstance(consistency, dict)
                                  else "not evaluated")
            correlations.append(
                '<li>'
                f'<b>{esc(item.get("principal", "unknown"), 256, "unknown")}</b> / '
                f'{esc(item.get("resource", "unknown"), 256, "unknown")} — '
                f'{esc(engines, 512)}; {esc(consistency_status, 64, "not evaluated")} '
                f'({ _render_count(item.get("finding_count")) } findings)'
                + ("; " + str(_render_count(item.get("field_state_change_link_count")))
                   + " field/state path links" if _render_count(item.get("field_state_change_link_count")) else "")
                + ("<ul>" + "".join(
                    "<li>" + esc(link.get("field", ""), 256) + " — "
                    + esc(link.get("change", ""), 32) + " · "
                    + esc(link.get("field_finding_code", ""), 128) + " ↔ "
                    + esc(link.get("state_diff_finding_id", ""), 16)
                    + (" (incomplete diff)" if link.get("state_diff_complete") is False else "")
                    + "</li>"
                    for link in (item.get("field_state_change_links", [])
                                 if isinstance(item.get("field_state_change_links"), list) else [])
                    if isinstance(link, dict)
                ) + "</ul>" if isinstance(item.get("field_state_change_links"), list)
                   and item.get("field_state_change_links") else "")
                + '</li>'
            )
    sources = report.get("source_reports") if isinstance(report.get("source_reports"), dict) else {}
    source_rows = []
    for name in sorted(k for k in sources if isinstance(k, str)):
        source = sources[name]
        if not isinstance(source, dict):
            continue
        digest = source.get("sha256")
        digest = digest if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) else "not available"
        source_rows.append(f"<tr><td>{esc(name, 64)}</td><td>{_render_count(source.get('finding_count'))}</td>"
                           f"<td><code>{esc(digest, 64)}</code></td></tr>")
    summary_html = " ".join(
        f'<div class="stat"><b>{_render_count(by_severity.get(level))}</b><span>{level.title()}</span></div>'
        for level in ("critical", "error", "warning", "info")
    )
    engines_run = summary.get("engines_run") if isinstance(summary.get("engines_run"), list) else []
    engines_label = ", ".join(_render_text(name, limit=64) for name in engines_run if isinstance(name, str))
    empty_findings = '<p class="meta">No findings were produced by the configured engines.</p>'
    empty_correlations = '<li>No cross-engine correlations were produced.</li>'
    graph = _safe_resource_graph(report.get("resource_graph"))
    resource_graph_html = ""
    if graph is not None:
        graph_resources = []
        for name, details in sorted(graph["resources"].items()):
            owner_fields = ", ".join(details["owner_fields"]) or "none identified"
            ids = ", ".join(details["id_params"]) or "none identified"
            paths = ", ".join(details["paths"])
            graph_resources.append(
                "<li><b>" + html.escape(name, quote=True) + "</b> — IDs: "
                + html.escape(ids, quote=True) + "; field candidates: "
                + html.escape(owner_fields, quote=True)
                + ("; paths: " + html.escape(paths, quote=True) if paths else "")
                + "</li>"
            )
        graph_edges = []
        for edge in graph["relationships"]:
            evidence = edge.get("path_evidence", [])
            matched = [item for item in evidence
                       if isinstance(item, dict) and item.get("response_field_match") is True]
            if evidence:
                evidence_label = (
                    f"matching response field on {len(matched)} of {len(evidence)} path(s); "
                    "ownership remains unverified"
                    if matched else "nested-path context only; ownership not established"
                )
            else:
                evidence_label = "legacy graph metadata; ownership not established"
            graph_edges.append(
                "<li>" + html.escape(edge["from"], quote=True) + " —"
                + html.escape(edge["relation"], quote=True) + "→ "
                + html.escape(edge["to"], quote=True) + " (via "
                + html.escape(edge["via"], quote=True) + "; "
                + html.escape(evidence_label, quote=True) + ")</li>"
            )
        resource_graph_html = (
            '<h2>Heuristic resource graph</h2><p class="meta">'
            + html.escape(graph["disclaimer"], quote=True)
            + '</p><ul>' + ("".join(graph_resources) if graph_resources else '<li>No safe resource entries.</li>')
            + '</ul><h3>Inferred relationships (review only)</h3><ul>'
            + ("".join(graph_edges) if graph_edges else '<li>No safe relationships.</li>')
            + '</ul>'
        )
    provenance = report.get("provenance_integrity")
    if ((isinstance(provenance, dict) and provenance.get("audit_version") in (2, 3, 4))
            or "central_report_sha256" in report):
        provenance = validate_provenance_integrity(report)
    provenance_html = ""
    if isinstance(provenance, dict):
        checked = _render_count(provenance.get("checked_findings"))
        valid = _render_count(provenance.get("valid_findings"))
        invalid = _render_count(provenance.get("invalid_findings"))
        issue_count = _render_count(provenance.get("issue_count"))
        status = _render_text(provenance.get("status"), limit=32, fallback="unknown")
        omitted = _render_count(provenance.get("omitted_issue_records"))
        scope = _render_text(provenance.get("scope"), limit=200,
                             fallback="metadata_consistency_only")
        report_digest_status = _render_text(provenance.get("report_digest_status"),
                                            limit=32, fallback="not_available")
        report_digest = provenance.get("central_report_sha256")
        if not isinstance(report_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", report_digest):
            report_digest = "not available"
        chain_status = _render_text(provenance.get("finding_chain_status"),
                                    limit=32, fallback="not_available")
        chain_count = _render_count(provenance.get("finding_chain_record_count"))
        provenance_html = (
            '<h2>Provenance metadata integrity</h2>'
            f'<p class="meta">Status: {html.escape(status, quote=True)} · Checked: {checked} · Valid: {valid} · '
            f'Invalid: {invalid} · Issues: {issue_count} · Omitted issue records: {omitted}</p>'
            f'<p class="meta">Central report SHA-256: {html.escape(report_digest, quote=True)} · '
            f'Report checksum status: {html.escape(report_digest_status, quote=True)}</p>'
            f'<p class="meta">Ordered finding chain status: {html.escape(chain_status, quote=True)} · '
            f'Chain records: {chain_count}</p>'
            f'<p class="meta">Scope: {html.escape(scope, quote=True)}. '
            'This check recomputes normalized-finding and report-payload checksums, validates the ordered finding chain, '
            'and checks source metadata; the checksums are unkeyed and do not recompute raw source-row hashes, '
            'authenticate authorship, verify signatures, or prove evidence custody.</p>'
        )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>API Sentinel — Central Intelligence</title><style>'
        'body{font-family:system-ui,sans-serif;background:#0b1020;color:#e2e8f0;margin:0;padding:2rem;}'
        'h1{margin-bottom:.2rem}.meta{color:#94a3b8;font-size:.88rem}.finding{background:#111827;'
        'border:1px solid #334155;border-radius:10px;padding:1rem;margin:1rem 0}.badge{padding:.15rem .5rem;'
        'border-radius:1rem;margin-right:.5rem;font-size:.7rem;background:#475569}.error,.critical{background:#991b1b}'
        '.warning{background:#92400e}.info{background:#334155}.stats{display:flex;gap:.7rem;flex-wrap:wrap}'
        '.stat{background:#111827;border:1px solid #334155;border-radius:8px;padding:.7rem 1rem;min-width:5rem}'
        '.stat b,.stat span{display:block}table{border-collapse:collapse;width:100%}td,th{text-align:left;'
        'padding:.5rem;border-bottom:1px solid #334155}code{overflow-wrap:anywhere}.rec{color:#cbd5e1}'
        '</style></head><body>'
        '<h1>API Sentinel — Central Intelligence</h1>'
        '<p class="meta">Offline analysis · No API requests are sent by this report mode.</p>'
        f'<div class="stats">{summary_html}</div>'
        f'<p class="meta">Engines: {esc(engines_label, 512)} · '
        f'Findings: {_render_count(summary.get("findings"))} · Correlations: {_render_count(summary.get("cross_engine_correlations"))}</p>'
        + provenance_html
        + '<h2>Findings</h2>' + ("".join(finding_rows) if finding_rows else empty_findings) +
        '<h2>Cross-engine correlations</h2><ul>' + ("".join(correlations) if correlations else empty_correlations) + '</ul>'
        + resource_graph_html
        + '<h2>Source reports</h2><table><thead><tr><th>Engine</th><th>Source rows</th><th>SHA-256</th></tr></thead><tbody>'
        + ("".join(source_rows) if source_rows else '<tr><td colspan="3">No source report metadata.</td></tr>')
        + '</tbody></table><p class="meta">Source SHA-256 values identify report content; they are not digital signatures or proof of authorship.</p>'
        '<h2>Limitations</h2><ul>'
        + "".join(f'<li>{html.escape(_render_text(item, limit=1024), quote=True)}</li>'
                 for item in report.get("limitations", []) if isinstance(item, str))
        + '</ul></body></html>'
    )


def render_central_sarif(report: dict[str, Any], tool_version: str) -> dict[str, Any]:
    """Render Central Intelligence review leads as SARIF without promoting them to verified vulnerabilities."""
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("central report must contain a findings array")
    results = []
    rules: dict[str, dict[str, Any]] = {}
    for item in report["findings"]:
        if not isinstance(item, dict):
            continue
        engine = _render_text(item.get("engine", "unknown"), limit=64, fallback="unknown")
        code = _render_text(item.get("code", "unspecified"), limit=128, fallback="unspecified")
        status = _render_text(item.get("status", "review"), limit=64, fallback="review")
        severity = item.get("severity")
        severity = severity if isinstance(severity, str) else "info"
        level = {"critical": "error", "error": "error", "warning": "warning", "info": "note"}.get(severity, "note")
        rule_id = f"{engine}/{code}"
        rules[rule_id] = {"id": rule_id, "shortDescription": {"text": f"{engine} analysis: {code}"}}
        message = _render_text(item.get("message", ""), limit=1024)
        message_text = f"Review lead from {engine} ({status}): {message or code}"
        properties: dict[str, Any] = {
            "engine": engine, "source_code": code, "validation_status": status,
            "requires_human_review": True,
            "severity": severity if isinstance(severity, str) else "info",
        }
        for key in ("source_finding_index", "source_report_sha256", "source_finding_sha256",
                    "central_finding_sha256", "operation", "field", "role",
                    "location", "api_path", "http_method", "graphql_operation_type",
                    "graphql_operation_name", "protocol_scope", "impact", "recommendation",
                    "test_run_id", "observation_index"):
            value = item.get(key)
            if key == "source_finding_index" or key == "observation_index":
                if type(value) is int and 0 <= value <= 2**53:
                    properties[key] = value
            elif key in {"source_report_sha256", "source_finding_sha256", "central_finding_sha256"}:
                if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value):
                    properties[key] = value
            elif isinstance(value, str):
                safe_value = (_safe_context_value(value) if key in {"operation", "field", "role", "test_run_id"}
                              else _render_text(value, limit=1024))
                if safe_value:
                    properties[key] = safe_value
        logical_name = properties.get("location")
        if not logical_name and properties.get("api_path"):
            logical_name = f"{properties.get('http_method', '')} {properties['api_path']}".strip()
        if not logical_name and properties.get("graphql_operation_name"):
            logical_name = properties["graphql_operation_name"]
        sarif_result: dict[str, Any] = {
            "ruleId": rule_id, "level": level, "message": {"text": message_text},
            "properties": properties,
        }
        if logical_name:
            sarif_result["locations"] = [{
                "logicalLocations": [{"name": _render_text(logical_name, limit=1024),
                                      "fullyQualifiedName": f"{engine}::{_render_text(logical_name, limit=1024)}"}]
            }]
        source_digest = properties.get("source_report_sha256")
        source_index = properties.get("source_finding_index")
        if source_digest and source_index is not None:
            fingerprint_payload = f"{engine}\0{source_digest}\0{source_index}".encode("utf-8")
            sarif_result["partialFingerprints"] = {
                "apiSentinelSourceFinding": hashlib.sha256(fingerprint_payload).hexdigest()
            }
        results.append(sarif_result)
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    run_properties = {
        "report_type": "central-intelligence-review-leads",
        "finding_count": len(results),
        "correlation_count": _render_count(summary.get("cross_engine_correlations")),
        "severity_summary": {level: _render_count((summary.get("by_severity") or {}).get(level))
                             for level in ("critical", "error", "warning", "info")}
            if isinstance(summary.get("by_severity"), dict) else {},
        "human_review_required": True,
    }
    provenance = report.get("provenance_integrity")
    if ((isinstance(provenance, dict) and provenance.get("audit_version") in (2, 3, 4))
            or "central_report_sha256" in report):
        provenance = validate_provenance_integrity(report)
    if isinstance(provenance, dict):
        run_properties["provenance_integrity"] = {
            "audit_version": (provenance.get("audit_version")
                              if type(provenance.get("audit_version")) is int
                              and 1 <= provenance.get("audit_version") <= 4 else 1),
            "status": _render_text(provenance.get("status"), limit=32, fallback="unknown"),
            "checked_findings": _render_count(provenance.get("checked_findings")),
            "valid_findings": _render_count(provenance.get("valid_findings")),
            "invalid_findings": _render_count(provenance.get("invalid_findings")),
            "issue_count": _render_count(provenance.get("issue_count")),
            "omitted_issue_records": _render_count(provenance.get("omitted_issue_records")),
            "report_digest_status": _render_text(provenance.get("report_digest_status"),
                                                  limit=32, fallback="not_available"),
            "finding_chain_status": _render_text(provenance.get("finding_chain_status"),
                                                  limit=32, fallback="not_available"),
            "finding_chain_record_count": _render_count(provenance.get("finding_chain_record_count")),
            "central_report_sha256": provenance.get("central_report_sha256")
                if isinstance(provenance.get("central_report_sha256"), str)
                and re.fullmatch(r"[0-9a-f]{64}", provenance["central_report_sha256"]) else None,
            "scope": _render_text(provenance.get("scope"), limit=200,
                                  fallback="metadata_consistency_only"),
            "authenticity_verified": False,
            "signature_verified": False,
        }
    graph = _safe_resource_graph(report.get("resource_graph"))
    if graph is not None:
        run_properties["resource_graph_metadata"] = {
            "inference": graph["inference"],
            "authorization_effect": graph["authorization_effect"],
            "resource_count": len(graph["resources"]),
            "relationship_count": len(graph["relationships"]),
            "relationships_with_response_field_match": sum(
                1 for edge in graph["relationships"]
                if any(item.get("response_field_match") is True
                       for item in edge.get("path_evidence", []))
            ),
            "ownership_candidates": sum(
                1 for edge in graph["relationships"] if edge.get("ownership_candidate") is True
            ),
            "ownership_verified": 0,
            "disclaimer": graph["disclaimer"],
        }
    run = {
        "tool": {"driver": {"name": "api-sentinel", "version": _render_text(tool_version, limit=32, fallback="unknown"),
                             "rules": [rules[key] for key in sorted(rules)]}},
        "results": results,
        "properties": run_properties,
    }
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0", "runs": [run],
    }


def _safe_resource_graph(value: Any) -> dict[str, Any] | None:
    """Validate and bound heuristic OpenAPI graph metadata for central output.

    This is intentionally metadata-only: inferred parent/child edges are never
    converted into authorization decisions or synthetic security findings.
    """
    if not isinstance(value, dict):
        return None
    raw_resources = value.get("resources")
    raw_relationships = value.get("relationships")
    if not isinstance(raw_resources, dict) or not isinstance(raw_relationships, list):
        return None

    def safe_identifier(item: Any) -> str | None:
        if (not isinstance(item, str) or len(item) > 64
                or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", item)
                or _SENSITIVE_PATH_SEGMENT.search(item)
                or _redact_embedded_credentials(item) != item):
            return None
        return item

    resources: dict[str, dict[str, list[str]]] = {}
    for raw_name in sorted(key for key in raw_resources if isinstance(key, str))[:256]:
        name = safe_identifier(raw_name)
        raw_info = raw_resources[raw_name]
        if name is None or not isinstance(raw_info, dict):
            continue
        paths: list[str] = []
        raw_paths = raw_info.get("paths", [])
        if isinstance(raw_paths, list):
            for path in raw_paths[:128]:
                if (isinstance(path, str) and len(path) <= 512 and path.startswith("/")
                        and not any(ord(char) < 32 for char in path)
                        and _SENSITIVE_PATH_SEGMENT.search(path) is None
                        and _redact_embedded_credentials(path) == path):
                    paths.append(path)

        def identifier_list(key: str) -> list[str]:
            raw = raw_info.get(key, [])
            if not isinstance(raw, list):
                return []
            values = {safe_identifier(item) for item in raw[:128]}
            return sorted(item for item in values if item is not None)

        resources[name] = {
            "paths": sorted(set(paths)),
            "id_params": identifier_list("id_params"),
            "owner_fields": identifier_list("owner_fields"),
        }

    def safe_path(item: Any) -> str | None:
        if (isinstance(item, str) and len(item) <= 512 and item.startswith("/")
                and not any(ord(char) < 32 for char in item)
                and _SENSITIVE_PATH_SEGMENT.search(item) is None
                and _redact_embedded_credentials(item) == item):
            return item
        return None

    relationships: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for edge in raw_relationships[:512]:
        if not isinstance(edge, dict):
            continue
        parent = safe_identifier(edge.get("from"))
        child = safe_identifier(edge.get("to"))
        via = safe_identifier(edge.get("via"))
        relation = edge.get("relation")
        # A parent type may be inferred from a nested route even when the
        # document has no standalone collection path for that parent.
        if (parent is None or child not in resources or via is None
                or relation not in {"owns", "scoped_by"}):
            continue
        key = (parent, child, via, relation)
        output_edge = relationships.setdefault(key, {
            "from": parent, "to": child, "via": via, "relation": relation,
            "_path_evidence": {},
        })
        raw_path_evidence = edge.get("path_evidence", [])
        if not isinstance(raw_path_evidence, list):
            continue
        for evidence in raw_path_evidence[:128]:
            if not isinstance(evidence, dict):
                continue
            path = safe_path(evidence.get("path"))
            matched = evidence.get("response_field_match")
            if path is None or not isinstance(matched, bool):
                continue
            matched_field = None
            if matched:
                matched_field = safe_identifier(evidence.get("matched_field"))
                # A claimed field match is accepted only when the field name
                # exactly equals the path parameter that formed this edge.
                if matched_field != via:
                    continue
            output_edge["_path_evidence"][path] = {
                "path": path,
                "response_field_match": matched,
                **({"matched_field": matched_field} if matched else {}),
            }

    safe_relationships = []
    for key in sorted(relationships):
        edge = relationships[key]
        path_evidence = [edge["_path_evidence"][path]
                         for path in sorted(edge["_path_evidence"])]
        output_edge = {name: edge[name] for name in ("from", "to", "via", "relation")}
        if path_evidence:
            matching_paths = any(item["response_field_match"] for item in path_evidence)
            output_edge["path_evidence"] = path_evidence
            output_edge["ownership_candidate"] = edge["relation"] == "owns" and matching_paths
            # OpenAPI path/field metadata cannot verify runtime ownership.
            output_edge["ownership_verified"] = False
        safe_relationships.append(output_edge)

    return {
        "inference": "openapi-path-and-schema-heuristic",
        "authorization_effect": "metadata_only",
        "disclaimer": (
            "Legacy owns/scoped_by labels describe nested path context only. An exact matching "
            "response field is an ownership candidate, not verification. This graph does not establish "
            "ownership, access rights, or a vulnerability and does not alter authorization decisions."
        ),
        "resources": resources,
        "relationships": safe_relationships,
    }


def validate_provenance_integrity(report: dict[str, Any]) -> dict[str, Any]:
    """Audit source metadata and normalized/report checksums without claiming authenticity.

    Source-row hashes cannot be recomputed because raw source rows are intentionally
    excluded from central output. Normalized-finding and report-payload checksums can
    detect later content changes, but both are unkeyed and do not authenticate
    authorship or establish evidence custody. The report checksum intentionally
    excludes this audit summary to avoid a circular digest dependency.
    """
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("central report must contain a findings array")
    issues: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    engine_digests: dict[str, str] = {}
    checked = 0
    valid = 0
    issue_count = 0
    max_issue_records = 100

    def record_issue(issue: dict[str, Any]) -> None:
        nonlocal issue_count
        issue_count += 1
        if len(issues) < max_issue_records:
            issues.append(issue)

    for position, item in enumerate(report["findings"]):
        checked += 1
        if not isinstance(item, dict):
            record_issue({"index": position, "code": "finding_not_object"})
            continue
        engine = item.get("engine")
        report_digest = item.get("source_report_sha256")
        finding_digest = item.get("source_finding_sha256")
        central_digest = item.get("central_finding_sha256")
        source_index = item.get("source_finding_index")
        row_issues = []
        if not isinstance(engine, str) or not engine.strip():
            row_issues.append("invalid_engine")
        if not isinstance(report_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", report_digest):
            row_issues.append("invalid_source_report_sha256")
        if not isinstance(finding_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", finding_digest):
            row_issues.append("invalid_source_finding_sha256")
        if type(source_index) is not int or source_index < 0:
            row_issues.append("invalid_source_finding_index")
        if not isinstance(central_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", central_digest):
            row_issues.append("invalid_central_finding_sha256")
        else:
            try:
                expected_central_digest = _central_finding_sha256(item)
            except (ValueError, RecursionError):
                row_issues.append("central_finding_not_fingerprintable")
            else:
                if central_digest != expected_central_digest:
                    row_issues.append("central_finding_digest_mismatch")
        locator_fields_valid = (
            isinstance(engine, str) and bool(engine.strip())
            and isinstance(report_digest, str)
            and re.fullmatch(r"[0-9a-f]{64}", report_digest) is not None
            and type(source_index) is int and source_index >= 0
        )
        if locator_fields_valid:
            prior_digest = engine_digests.setdefault(engine, report_digest)
            if prior_digest != report_digest:
                row_issues.append("conflicting_report_digest_for_engine")
            locator = (engine, report_digest, source_index)
            if locator in seen:
                row_issues.append("duplicate_source_locator")
            seen.add(locator)
        if row_issues:
            record_issue({"index": position, "code": "provenance_metadata_invalid",
                          "details": row_issues})
        else:
            valid += 1

    # Version-3 reports require the whole-report checksum. Older reports without
    # this field remain readable and are explicitly marked not_available.
    provenance_meta = report.get("provenance_integrity")
    report_digest_required = (
        isinstance(provenance_meta, dict)
        and type(provenance_meta.get("audit_version")) is int
        and provenance_meta.get("audit_version") >= 3
    )
    supplied_report_digest = report.get("central_report_sha256")
    report_digest_status = "not_available"
    verified_report_digest = None
    if supplied_report_digest is None:
        if report_digest_required:
            report_digest_status = "missing"
            record_issue({"index": None, "code": "missing_central_report_sha256"})
    elif not isinstance(supplied_report_digest, str) or not re.fullmatch(
            r"[0-9a-f]{64}", supplied_report_digest):
        report_digest_status = "invalid"
        record_issue({"index": None, "code": "invalid_central_report_sha256"})
    else:
        verified_report_digest = supplied_report_digest
        try:
            expected_report_digest = _central_report_sha256(report)
        except (ValueError, RecursionError):
            report_digest_status = "not_fingerprintable"
            record_issue({"index": None, "code": "central_report_not_fingerprintable"})
        else:
            if supplied_report_digest != expected_report_digest:
                report_digest_status = "mismatch"
                record_issue({"index": None, "code": "central_report_digest_mismatch"})
            else:
                report_digest_status = "pass"

    # Version-4 reports carry an ordered hash chain over normalized finding digests.
    # The chain is independently checked so deletion/reordering is visible even
    # when per-finding checksums remain internally valid.
    chain_meta = report.get("provenance_integrity")
    chain_required = (
        isinstance(chain_meta, dict)
        and type(chain_meta.get("audit_version")) is int
        and chain_meta.get("audit_version") >= 4
    )
    supplied_chain = report.get("finding_chain")
    finding_chain_status = "not_available"
    finding_chain_record_count = 0
    finding_chain_head = None
    if supplied_chain is None:
        if chain_required:
            finding_chain_status = "missing"
            record_issue({"index": None, "code": "missing_finding_chain"})
    elif not isinstance(supplied_chain, dict):
        finding_chain_status = "invalid"
        record_issue({"index": None, "code": "invalid_finding_chain_shape"})
    else:
        records = supplied_chain.get("records")
        supplied_count = supplied_chain.get("record_count")
        supplied_head = supplied_chain.get("head_sha256")
        chain_shape_valid = (
            type(supplied_chain.get("chain_version")) is int
            and supplied_chain.get("chain_version") == 1
            and supplied_chain.get("algorithm") == "sha256-linked-records-v1"
            and isinstance(records, list)
            and type(supplied_count) is int
            and supplied_count >= 0
            and isinstance(supplied_head, str)
            and re.fullmatch(r"[0-9a-f]{64}", supplied_head) is not None
        )
        if not chain_shape_valid:
            finding_chain_status = "invalid"
            record_issue({"index": None, "code": "invalid_finding_chain_metadata"})
        else:
            finding_chain_record_count = len(records)
            finding_chain_head = supplied_head
            chain_issue_count_before = issue_count
            expected_previous = _FINDING_CHAIN_SEED
            if supplied_count != len(report["findings"]):
                record_issue({"index": None, "code": "finding_chain_record_count_mismatch"})
            if len(records) != len(report["findings"]):
                record_issue({"index": None, "code": "finding_chain_length_mismatch"})
            for position, finding in enumerate(report["findings"]):
                finding_digest = (finding.get("central_finding_sha256")
                                  if isinstance(finding, dict) else None)
                expected_record_digest = _finding_chain_record_sha256(
                    position, finding_digest, expected_previous
                )
                if position >= len(records):
                    record_issue({"index": position, "code": "finding_chain_record_missing"})
                    expected_previous = expected_record_digest
                    continue
                record = records[position]
                row_issues = []
                if not isinstance(record, dict):
                    row_issues.append("finding_chain_record_not_object")
                else:
                    if type(record.get("index")) is not int or record.get("index") != position:
                        row_issues.append("finding_chain_index_mismatch")
                    if record.get("finding_sha256") != finding_digest:
                        row_issues.append("finding_chain_finding_digest_mismatch")
                    if record.get("previous_chain_sha256") != expected_previous:
                        row_issues.append("finding_chain_previous_digest_mismatch")
                    if record.get("chain_sha256") != expected_record_digest:
                        row_issues.append("finding_chain_record_digest_mismatch")
                if row_issues:
                    record_issue({"index": position, "code": "finding_chain_record_invalid",
                                  "details": row_issues})
                expected_previous = expected_record_digest
            if len(records) > len(report["findings"]):
                record_issue({"index": None, "code": "finding_chain_has_extra_records"})
            if supplied_head != expected_previous:
                record_issue({"index": None, "code": "finding_chain_head_mismatch"})
            finding_chain_status = "pass" if issue_count == chain_issue_count_before else "mismatch"

    invalid = checked - valid
    status = "pass" if (invalid == 0
                         and report_digest_status in {"pass", "not_available"}
                         and finding_chain_status in {"pass", "not_available"}) else "review_required"
    return {
        "audit_version": 4,
        "status": status,
        "checked_findings": checked,
        "valid_findings": valid,
        "invalid_findings": invalid,
        "issue_count": issue_count,
        "omitted_issue_records": max(0, issue_count - len(issues)),
        "issue_record_limit": max_issue_records,
        "issues": issues,
        "report_digest_status": report_digest_status,
        "central_report_sha256": verified_report_digest,
        "finding_chain_status": finding_chain_status,
        "finding_chain_record_count": finding_chain_record_count,
        "finding_chain_head_sha256": finding_chain_head,
        "scope": "source_metadata_normalized_finding_ordered_chain_and_central_report_payload_checksums_only_not_authenticity_or_signature_verification",
    }


_CENTRAL_RECEIPT_FORMAT = "api-sentinel-central-integrity-receipt"
_CENTRAL_RECEIPT_SCOPE = (
    "detached_unkeyed_integrity_anchor_for_report_digest_and_finding_chain; "
    "not_a_signature_or_authenticity_proof"
)

_CENTRAL_RECEIPT_HMAC_ALGORITHM = "hmac-sha256"
_CENTRAL_RECEIPT_MIN_KEY_BYTES = 32


def _central_receipt_hmac(receipt_payload: dict[str, Any], key: bytes) -> str:
    if not isinstance(key, bytes) or len(key) < _CENTRAL_RECEIPT_MIN_KEY_BYTES:
        raise ValueError("HMAC key must contain at least 32 bytes")
    try:
        encoded = json.dumps(
            receipt_payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValueError("receipt cannot be encoded for HMAC verification") from exc
    return hmac.new(key, encoded, hashlib.sha256).hexdigest()


def create_central_integrity_receipt(report: dict[str, Any],
                                     tool_version: str = "unknown", *,
                                     hmac_key: bytes | None = None,
                                     key_id: str | None = None) -> dict[str, Any]:
    """Create a small detached integrity anchor for a verified central report.

    The receipt should be stored separately from the report. It is deliberately
    unkeyed: it detects report changes relative to a separately retained copy,
    but does not authenticate who created either file.
    """
    audit = validate_provenance_integrity(report)
    if (audit.get("status") != "pass"
            or audit.get("report_digest_status") != "pass"
            or audit.get("finding_chain_status") != "pass"):
        raise ValueError("cannot create an integrity receipt for a report that has not passed its integrity audit")
    report_digest = audit.get("central_report_sha256")
    chain_head = audit.get("finding_chain_head_sha256")
    if (not isinstance(report_digest, str) or re.fullmatch(r"[0-9a-f]{64}", report_digest) is None
            or not isinstance(chain_head, str) or re.fullmatch(r"[0-9a-f]{64}", chain_head) is None):
        raise ValueError("central report is missing a valid report digest or finding-chain head")
    if not isinstance(tool_version, str) or not tool_version or len(tool_version) > 64 \
            or any(ord(char) < 32 for char in tool_version):
        raise ValueError("tool_version must be a non-empty printable string of at most 64 characters")
    if key_id is not None and (
            not isinstance(key_id, str) or not key_id or len(key_id) > 64
            or any(ord(char) < 32 or ord(char) == 127 for char in key_id)):
        raise ValueError("key_id must be a printable string of at most 64 characters")
    receipt = {
        "format": _CENTRAL_RECEIPT_FORMAT,
        "receipt_version": 1 if hmac_key is None else 2,
        "algorithm": "sha256",
        "report_sha256": report_digest,
        "finding_chain_head_sha256": chain_head,
        "finding_count": len(report["findings"]),
        "tool_version": tool_version,
        "scope": _CENTRAL_RECEIPT_SCOPE,
    }
    if hmac_key is not None:
        authentication = {
            "algorithm": _CENTRAL_RECEIPT_HMAC_ALGORITHM,
            "key_id": key_id,
        }
        receipt["authentication"] = {
            **authentication,
            "mac": _central_receipt_hmac(receipt, hmac_key),
        }
    elif key_id is not None:
        raise ValueError("key_id cannot be supplied without an HMAC key")
    return receipt


def verify_central_integrity_receipt(report: dict[str, Any],
                                     receipt: dict[str, Any], *,
                                     hmac_key: bytes | None = None,
                                     expected_key_id: str | None = None) -> dict[str, Any]:
    """Compare a central report with a separately retained integrity receipt.

    ``expected_key_id`` optionally pins verification to the operator's expected
    HMAC key slot, preventing a valid but unexpected key identifier from being
    silently accepted during key rotation or multi-key operations.
    """
    if expected_key_id is not None and (
            not isinstance(expected_key_id, str) or not expected_key_id
            or len(expected_key_id) > 64
            or any(ord(char) < 32 or ord(char) == 127 for char in expected_key_id)):
        raise ValueError("expected_key_id must be a printable string of at most 64 characters")
    expected_keys = {
        "format", "receipt_version", "algorithm", "report_sha256",
        "finding_chain_head_sha256", "finding_count", "tool_version", "scope",
    }
    issues: list[str] = []
    if not isinstance(receipt, dict):
        return {
            "status": "invalid_receipt", "issue_codes": ["receipt_shape_invalid"],
            "report_digest_status": "not_checked", "finding_chain_status": "not_checked",
            "finding_count_status": "not_checked", "authentication_status": "not_checked",
            "scope": _CENTRAL_RECEIPT_SCOPE,
        }
    receipt_version = receipt.get("receipt_version")
    expected_receipt_keys = (expected_keys if receipt_version == 1 else
                             expected_keys | {"authentication"} if receipt_version == 2 else set())
    if not expected_receipt_keys or set(receipt) != expected_receipt_keys:
        return {
            "status": "invalid_receipt", "issue_codes": ["receipt_shape_invalid"],
            "report_digest_status": "not_checked", "finding_chain_status": "not_checked",
            "finding_count_status": "not_checked", "authentication_status": "not_checked",
            "scope": _CENTRAL_RECEIPT_SCOPE,
        }
    digest_pattern = re.compile(r"[0-9a-f]{64}")
    receipt_valid = (
        receipt.get("format") == _CENTRAL_RECEIPT_FORMAT
        and type(receipt.get("receipt_version")) is int and receipt.get("receipt_version") in {1, 2}
        and receipt.get("algorithm") == "sha256"
        and isinstance(receipt.get("report_sha256"), str)
        and digest_pattern.fullmatch(receipt["report_sha256"]) is not None
        and isinstance(receipt.get("finding_chain_head_sha256"), str)
        and digest_pattern.fullmatch(receipt["finding_chain_head_sha256"]) is not None
        and type(receipt.get("finding_count")) is int and receipt.get("finding_count") >= 0
        and isinstance(receipt.get("tool_version"), str)
        and 0 < len(receipt["tool_version"]) <= 64
        and not any(ord(char) < 32 for char in receipt["tool_version"])
        and receipt.get("scope") == _CENTRAL_RECEIPT_SCOPE
    )
    if not receipt_valid:
        return {
            "status": "invalid_receipt", "issue_codes": ["receipt_metadata_invalid"],
            "report_digest_status": "not_checked", "finding_chain_status": "not_checked",
            "finding_count_status": "not_checked", "authentication_status": "not_checked",
            "scope": _CENTRAL_RECEIPT_SCOPE,
        }

    authentication_status = "not_provided"
    if receipt_version == 2:
        authentication = receipt.get("authentication")
        if (not isinstance(authentication, dict)
                or set(authentication) != {"algorithm", "key_id", "mac"}
                or authentication.get("algorithm") != _CENTRAL_RECEIPT_HMAC_ALGORITHM
                or (authentication.get("key_id") is not None and (
                    not isinstance(authentication.get("key_id"), str)
                    or not authentication["key_id"] or len(authentication["key_id"]) > 64
                    or any(ord(char) < 32 or ord(char) == 127
                           for char in authentication["key_id"])))
                or not isinstance(authentication.get("mac"), str)
                or re.fullmatch(r"[0-9a-f]{64}", authentication["mac"]) is None):
            return {
                "status": "invalid_receipt", "issue_codes": ["receipt_authentication_metadata_invalid"],
                "report_digest_status": "not_checked", "finding_chain_status": "not_checked",
                "finding_count_status": "not_checked", "authentication_status": "invalid",
                "scope": _CENTRAL_RECEIPT_SCOPE,
            }
        receipt_key_id = authentication.get("key_id")
        if expected_key_id is not None and receipt_key_id != expected_key_id:
            return {
                "status": "authentication_failed", "issue_codes": ["receipt_key_id_mismatch"],
                "report_digest_status": "not_checked", "finding_chain_status": "not_checked",
                "finding_count_status": "not_checked", "authentication_status": "failed",
                "key_id": receipt_key_id, "scope": _CENTRAL_RECEIPT_SCOPE,
            }
        if hmac_key is None:
            return {
                "status": "authentication_required", "issue_codes": ["receipt_hmac_key_required"],
                "report_digest_status": "not_checked", "finding_chain_status": "not_checked",
                "finding_count_status": "not_checked", "authentication_status": "required",
                "key_id": authentication.get("key_id"), "scope": _CENTRAL_RECEIPT_SCOPE,
            }
        if not isinstance(hmac_key, bytes) or len(hmac_key) < _CENTRAL_RECEIPT_MIN_KEY_BYTES:
            return {
                "status": "invalid_key", "issue_codes": ["receipt_hmac_key_invalid"],
                "report_digest_status": "not_checked", "finding_chain_status": "not_checked",
                "finding_count_status": "not_checked", "authentication_status": "invalid_key",
                "scope": _CENTRAL_RECEIPT_SCOPE,
            }
        payload = {key: value for key, value in receipt.items() if key != "authentication"}
        try:
            expected_mac = _central_receipt_hmac(payload, hmac_key)
        except ValueError:
            return {
                "status": "invalid_receipt", "issue_codes": ["receipt_hmac_payload_invalid"],
                "report_digest_status": "not_checked", "finding_chain_status": "not_checked",
                "finding_count_status": "not_checked", "authentication_status": "invalid",
                "scope": _CENTRAL_RECEIPT_SCOPE,
            }
        if not hmac.compare_digest(expected_mac, authentication["mac"]):
            return {
                "status": "authentication_failed", "issue_codes": ["receipt_hmac_mismatch"],
                "report_digest_status": "not_checked", "finding_chain_status": "not_checked",
                "finding_count_status": "not_checked", "authentication_status": "failed",
                "key_id": authentication.get("key_id"), "scope": _CENTRAL_RECEIPT_SCOPE,
            }
        authentication_status = "pass"
    elif expected_key_id is not None:
        return {
            "status": "authentication_failed", "issue_codes": ["receipt_key_id_not_present"],
            "report_digest_status": "not_checked", "finding_chain_status": "not_checked",
            "finding_count_status": "not_checked", "authentication_status": "failed",
            "scope": _CENTRAL_RECEIPT_SCOPE,
        }
    elif hmac_key is not None:
        # A legacy v1 receipt remains verifiable, but the supplied key does not
        # retroactively turn an unkeyed receipt into an authenticated one.
        authentication_status = "not_applicable_legacy_receipt"

    try:
        audit = validate_provenance_integrity(report)
    except (TypeError, ValueError, RecursionError):
        return {
            "status": "review_required", "issue_codes": ["central_report_invalid"],
            "report_digest_status": "invalid", "finding_chain_status": "invalid",
            "finding_count_status": "not_checked", "scope": _CENTRAL_RECEIPT_SCOPE,
        }

    report_digest_status = "pass"
    if (audit.get("report_digest_status") != "pass"
            or audit.get("central_report_sha256") != receipt["report_sha256"]):
        report_digest_status = "mismatch"
        issues.append("receipt_report_digest_mismatch")
    chain_status = "pass"
    if (audit.get("finding_chain_status") != "pass"
            or audit.get("finding_chain_head_sha256") != receipt["finding_chain_head_sha256"]):
        chain_status = "mismatch"
        issues.append("receipt_finding_chain_mismatch")
    count_status = "pass"
    if (not isinstance(report, dict) or not isinstance(report.get("findings"), list)
            or len(report["findings"]) != receipt["finding_count"]):
        count_status = "mismatch"
        issues.append("receipt_finding_count_mismatch")

    if audit.get("status") != "pass" and not issues:
        issues.append("central_report_integrity_audit_failed")
    status = "pass" if not issues and audit.get("status") == "pass" else "review_required"
    return {
        "status": status,
        "issue_codes": issues,
        "report_digest_status": report_digest_status,
        "finding_chain_status": chain_status,
        "finding_count_status": count_status,
        "authentication_status": authentication_status,
        "finding_count": len(report["findings"]) if isinstance(report, dict)
            and isinstance(report.get("findings"), list) else None,
        "tool_version": receipt["tool_version"],
        "scope": _CENTRAL_RECEIPT_SCOPE,
    }


def analyze_central_intelligence(config_path: str) -> dict[str, Any]:
    """Run configured offline engines and correlate findings by principal/resource."""
    inputs = _load_config(config_path)
    reports: dict[str, dict[str, Any]] = {}
    for engine, source_path in inputs.items():
        if engine not in _ENGINE_ANALYZERS:
            continue
        if engine == "api_schema":
            report = analyze_openapi(source_path, inputs.get("api_schema_baseline"))
            baseline = inputs.get("api_schema_baseline")
            if baseline is not None:
                # Compatibility diffs live beside, not inside, the schema analyzer's
                # structural findings. Normalize them into the same central stream so
                # a contract regression cannot disappear from unified reporting.
                impact_severity = {
                    "breaking": "error", "security-regression": "error",
                    "review": "warning", "non-breaking": "info", "info": "info",
                }
                compatibility = report.get("compatibility", {})
                changes = compatibility.get("changes", []) if isinstance(compatibility, dict) else []
                normalized_changes = []
                for change in changes if isinstance(changes, list) else []:
                    if not isinstance(change, dict):
                        continue
                    impact = change.get("impact")
                    severity = impact_severity.get(impact)
                    code_part = change.get("change")
                    if severity is None or not isinstance(code_part, str):
                        continue
                    normalized_change = {
                        "severity": severity,
                        "code": f"openapi-compatibility-{code_part}",
                        "pointer": change.get("path", "/"),
                        "message": change.get("message", "OpenAPI compatibility change requires review."),
                        "recommendation": "Review this contract change against compatibility and access-control requirements.",
                        "impact": impact,
                        "status": "review_required" if severity != "info" else "informational",
                    }
                    # Preserve the method/path dimensions carried by schema-diff
                    # records. The old normalization retained only `path`, which
                    # made a GET removal indistinguishable from a POST removal in
                    # downstream central reports.
                    api_path = change.get("path")
                    if isinstance(api_path, str) and api_path.startswith("/"):
                        normalized_change["api_path"] = api_path
                    method = change.get("method")
                    if isinstance(method, str) and method in {
                            "GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE"}:
                        normalized_change["http_method"] = method
                    elif method in {"SCHEMA", "INFO"}:
                        normalized_change["protocol_scope"] = method.lower()
                    normalized_changes.append(normalized_change)
                report["findings"] = list(report.get("findings", [])) + normalized_changes
                report["finding_summary"] = {
                    level: sum(1 for item in report["findings"] if item.get("severity") == level)
                    for level in ("error", "warning", "info")
                }
            reports[engine] = report
        elif engine == "graphql":
            graphql_report = analyze_graphql(
                source_path, inputs.get("graphql_query"), inputs.get("graphql_baseline"))
            compatibility = graphql_report.get("compatibility")
            changes = compatibility.get("changes", []) if isinstance(compatibility, dict) else []
            severity_by_impact = {"breaking": "error", "review": "warning", "non-breaking": "info"}
            for change in changes if isinstance(changes, list) else []:
                if not isinstance(change, dict):
                    continue
                impact = change.get("impact")
                severity = severity_by_impact.get(impact)
                code_part = change.get("change")
                path = change.get("path")
                message = change.get("message")
                if (severity is None or not isinstance(code_part, str)
                        or not isinstance(path, str) or not path.startswith("/")
                        or not isinstance(message, str)):
                    continue
                graphql_report["findings"].append({
                    "severity": severity,
                    "code": f"graphql-compatibility-{code_part}",
                    "field_path": path,
                    "message": message,
                    "impact": impact,
                    "protocol_scope": "schema",
                    "status": "review_required" if severity != "info" else "informational",
                    "recommendation": "Review the GraphQL schema change against client compatibility and authorization requirements.",
                    **({"graphql_directive": change["graphql_directive"]}
                       if isinstance(change.get("graphql_directive"), str) else {}),
                    **({"graphql_argument": change["graphql_argument"]}
                       if isinstance(change.get("graphql_argument"), str) else {}),
                    **({"graphql_location": change["graphql_location"]}
                       if isinstance(change.get("graphql_location"), str) else {}),
                })
            graphql_report["finding_summary"] = {
                level: sum(1 for item in graphql_report["findings"] if item.get("severity") == level)
                for level in ("error", "warning", "info")
            }
            reports[engine] = graphql_report
        elif engine == "websocket":
            websocket_report = analyze_websocket(source_path, inputs.get("websocket_baseline"))
            drift = websocket_report.get("policy_drift")
            changes = drift.get("changes", []) if isinstance(drift, dict) else []
            severity_by_impact = {
                "breaking": "error", "security-regression": "error", "non-breaking": "info",
            }
            for change in changes if isinstance(changes, list) else []:
                if not isinstance(change, dict):
                    continue
                impact = change.get("impact")
                severity = severity_by_impact.get(impact)
                code_part = change.get("change")
                location = change.get("location")
                message = change.get("message")
                if (severity is None or not isinstance(code_part, str)
                        or not isinstance(location, str) or not location.startswith("/policy/")
                        or not isinstance(message, str)):
                    continue
                websocket_report["findings"].append({
                    "severity": severity,
                    "code": f"websocket-policy-{code_part}",
                    "location": location,
                    "message": message,
                    "impact": impact,
                    "protocol_scope": "websocket-policy",
                    "status": "review_required" if severity != "info" else "informational",
                    "recommendation": "Review the WebSocket policy change against expected client behavior and access-control requirements.",
                })
            websocket_report["summary"]["findings"] = len(websocket_report["findings"])
            websocket_report["summary"]["by_severity"] = {
                level: sum(1 for item in websocket_report["findings"] if item.get("severity") == level)
                for level in ("error", "warning", "info")
            }
            reports[engine] = websocket_report
        elif engine == "workflow":
            workflow_report = _ENGINE_ANALYZERS[engine](source_path)
            baseline = inputs.get("workflow_baseline")
            if baseline is not None:
                drift = compare_workflow_policy_files(source_path, baseline)
                severity_by_impact = {
                    "security-regression": "error", "breaking": "error",
                    "review": "warning", "non-breaking": "info",
                }
                for change in drift.get("changes", []):
                    if not isinstance(change, dict):
                        continue
                    impact = change.get("impact")
                    severity = severity_by_impact.get(impact)
                    code_part = change.get("change")
                    location = change.get("path")
                    message = change.get("message")
                    if (severity is None or not isinstance(code_part, str)
                            or not isinstance(location, str) or not location.startswith("/")
                            or not isinstance(message, str)):
                        continue
                    finding = {
                        "severity": severity,
                        "code": f"workflow-policy-{code_part}",
                        "location": location,
                        "message": message,
                        "impact": impact,
                        "protocol_scope": "workflow-policy",
                        "status": "review_required" if severity != "info" else "informational",
                        "recommendation": (
                            "Review the workflow policy delta against intended state transitions and role grants, "
                            "then validate the deployed behavior with authorized observations."
                        ),
                    }
                    for source_key in ("operation", "from", "to", "role", "state"):
                        value = change.get(source_key)
                        if isinstance(value, str):
                            finding[source_key] = value
                    workflow_report["findings"].append(finding)
                workflow_report["policy_drift_summary"] = drift.get("summary", {})
                workflow_report["policy_drift"] = {
                    "baseline_summary": drift.get("baseline_summary", {}),
                    "current_summary": drift.get("current_summary", {}),
                }
            reports[engine] = workflow_report
        elif engine == "field_authorization":
            # Keep the registered analyzer adapter as the single orchestration seam.
            # Policy drift is computed from validated current/baseline snapshots and
            # normalized into the same findings stream used by every other engine.
            field_report = _ENGINE_ANALYZERS[engine](source_path)
            baseline = inputs.get("field_authorization_baseline")
            if baseline is not None:
                drift = compare_field_authorization_policy_files(source_path, baseline)
                severity_by_impact = {"security-regression": "error", "review": "warning"}
                for change in drift.get("changes", []):
                    if not isinstance(change, dict):
                        continue
                    impact = change.get("impact")
                    severity = severity_by_impact.get(impact)
                    code_part = change.get("change")
                    location = change.get("path")
                    message = change.get("message")
                    if (severity is None or not isinstance(code_part, str)
                            or not isinstance(location, str) or not location.startswith("/")
                            or not isinstance(message, str)):
                        continue
                    finding = {
                        "severity": severity,
                        "code": f"field-authorization-policy-{code_part}",
                        "field_path": location,
                        "location": location,
                        "message": message,
                        "impact": impact,
                        "protocol_scope": "field-authorization-policy",
                        "status": "review_required",
                        "recommendation": (
                            "Review the field-authorization policy delta against the intended "
                            "sensitivity and role grants, then validate deployed behavior with "
                            "authoritative observations."
                        ),
                    }
                    # Only field catalog deltas represent an actual field dimension.
                    # Principal/resource inventory paths remain locations, not fields.
                    if code_part.startswith("field-"):
                        finding["field"] = location
                    field_report["findings"].append(finding)
                drift_summary = drift.get("summary", {})
                field_report["policy_drift_summary"] = drift_summary
                if isinstance(field_report.get("summary"), dict):
                    field_report["summary"]["findings"] = len(field_report["findings"])
                    for key in ("changes", "security_regressions", "review"):
                        value = drift_summary.get(key)
                        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                            field_report["summary"][f"policy_drift_{key}"] = value
            reports[engine] = field_report
        elif engine == "authorization":
            # Keep the registered engine adapter as the single orchestration seam.
            # This preserves test/plugin replacement behavior while the baseline
            # comparator independently validates both policy snapshots.
            authorization_report = _ENGINE_ANALYZERS[engine](source_path)
            baseline = inputs.get("authorization_baseline")
            if baseline is not None:
                drift = compare_authorization_policy_files(source_path, baseline)
                severity_by_impact = {"security-regression": "error", "review": "warning"}
                for change in drift.get("changes", []):
                    if not isinstance(change, dict):
                        continue
                    impact = change.get("impact")
                    severity = severity_by_impact.get(impact)
                    code_part = change.get("change")
                    location = change.get("path")
                    message = change.get("message")
                    if (severity is None or not isinstance(code_part, str)
                            or not isinstance(location, str) or not location.startswith("/")
                            or not isinstance(message, str)):
                        continue
                    authorization_report["findings"].append({
                        "severity": severity,
                        "code": f"authorization-policy-{code_part}",
                        "location": location,
                        "message": message,
                        "impact": impact,
                        "status": "review_required",
                        "recommendation": "Review the authorization-policy delta against the intended resource grants and validate it in an authorized environment.",
                    })
                authorization_report["summary"]["findings"] = len(authorization_report["findings"])
                authorization_report["policy_drift_summary"] = drift.get("summary", {})
            reports[engine] = authorization_report
        else:
            reports[engine] = _ENGINE_ANALYZERS[engine](source_path)

    # Treat the field catalog as the authoritative source for custom sensitive names.
    # Include both current and baseline classifications so a downgrade cannot expose
    # a path that was classified as personal/sensitive/secret in the previous policy.
    policy_sensitive_paths = _collect_policy_sensitive_paths(reports.get("field_authorization"))
    field_baseline_path = inputs.get("field_authorization_baseline")
    if field_baseline_path is not None:
        baseline_field_report = analyze_field_authorization(field_baseline_path)
        policy_sensitive_paths.update(_collect_policy_sensitive_paths(baseline_field_report))

    resource_graph = None
    api_schema_report = reports.get("api_schema")
    if isinstance(api_schema_report, dict):
        resource_graph = _safe_resource_graph(api_schema_report.get("resource_graph"))

    unified: list[dict[str, Any]] = []
    source_reports: dict[str, dict[str, Any]] = {}
    evidence_summary = {"state_diffs": 0, "complete_state_diffs": 0,
                        "incomplete_state_diffs": 0, "invalid_state_diffs": 0,
                        "policy_sensitive_state_diffs_omitted": 0,
                        "invalid_recheck_outcomes": 0, "recheck_outcomes": {}}
    # Keep evidence from separate test runs isolated. A run identifier is
    # optional for backward compatibility, but when present it is part of
    # the correlation identity rather than display-only metadata.
    correlations: dict[tuple[str, str, str | None], list[dict[str, Any]]] = {}
    for engine, report in reports.items():
        findings = report.get("findings", [])
        if not isinstance(findings, list):
            raise ValueError(f"{engine} report has an invalid findings collection")
        source_sha256 = _source_report_sha256(report)
        source_reports[engine] = {
            "sha256": source_sha256,
            # Count raw source rows, including malformed rows skipped below, so
            # source_finding_index remains a valid zero-based array position.
            "finding_count": len(findings),
        }
        for source_finding_index, item in enumerate(findings):
            if not isinstance(item, dict):
                continue
            principal, resource = _context(item)
            _, resource_alias_mismatch = _resolve_context_alias(
                item.get("resource"), item.get("resource_id"))
            operation, operation_alias_mismatch = _resolve_context_alias(
                item.get("operation"), item.get("action"))
            raw_field_path = item.get("field")
            field_path_is_policy_sensitive = _policy_sensitive_path_match(
                raw_field_path, policy_sensitive_paths)
            field = (None if field_path_is_policy_sensitive
                     else _safe_context_value(raw_field_path))
            raw_role = item.get("role")
            role = _safe_context_value(raw_role)
            role_invalid = raw_role is not None and role is None
            safe_roles: list[str] | None = None
            if isinstance(item.get("roles"), list):
                candidate_roles = [_safe_context_value(value) for value in item["roles"]]
                if len(candidate_roles) <= 64 and all(value is not None for value in candidate_roles):
                    safe_roles = sorted(set(candidate_roles))
            roles_invalid = (
                item.get("roles") is not None
                and (not isinstance(item.get("roles"), list) or safe_roles is None)
            )
            role_roles_mismatch = bool(
                role is not None and safe_roles is not None and role not in safe_roles
            )
            raw_sensitivity = item.get("sensitivity")
            sensitivity_invalid = (
                "sensitivity" in item
                and (not isinstance(raw_sensitivity, str)
                     or raw_sensitivity not in _ALLOWED_SENSITIVITY)
            )
            raw_test_run_id = item.get("test_run_id")
            safe_test_run_id = (_safe_context_value(raw_test_run_id)
                                if isinstance(raw_test_run_id, str) else None)
            test_run_id_invalid = (
                "test_run_id" in item and raw_test_run_id is not None
                and safe_test_run_id is None
            )
            if role_invalid or roles_invalid or role_roles_mismatch:
                # Invalid or contradictory singular/plural role metadata is not
                # a safe basis for comparison or evidence attribution.
                role = None
                safe_roles = None
            elif role is None and safe_roles is not None and len(safe_roles) == 1:
                role = safe_roles[0]
            context_warnings = []
            if field_path_is_policy_sensitive:
                context_warnings.append("policy_sensitive_field_path_omitted")
            if resource_alias_mismatch:
                context_warnings.append("resource_alias_mismatch")
            if operation_alias_mismatch:
                context_warnings.append("operation_alias_mismatch")
            if role_invalid:
                context_warnings.append("role_invalid")
            if roles_invalid:
                context_warnings.append("roles_invalid")
            if role_roles_mismatch:
                context_warnings.append("role_roles_mismatch")
            if sensitivity_invalid:
                context_warnings.append("sensitivity_invalid")
            if test_run_id_invalid:
                context_warnings.append("test_run_id_invalid")
            raw_severity = item.get("severity", "info")
            severity = (_CENTRAL_SEVERITY.get(raw_severity)
                        if isinstance(raw_severity, str) else None)
            if severity is None:
                severity = "info"
            entry = {
                "finding_id": f"F{len(unified) + 1:06d}",
                "engine": engine,
                # Stable only within the exact source-engine report supplied to this
                # run. This zero-based position lets consumers trace a unified finding
                # back to its original analyzer output without exposing local paths.
                "source_finding_index": source_finding_index,
                "source_report_sha256": source_sha256,
                "source_finding_sha256": _source_finding_sha256(item),
                "code": _safe_finding_text(item.get("code", "unspecified"),
                                           limit=128, fallback="unspecified"),
                "severity": severity,
                **({"engine_severity": raw_severity}
                   if isinstance(raw_severity, str) and severity != raw_severity
                   and raw_severity in _CENTRAL_SEVERITY else {}),
                "status": _safe_finding_text(item.get("status", "review"),
                                             limit=64, fallback="review"),
                "principal": principal,
                "resource": resource,
                "message": _safe_finding_text(
                    _redact_policy_sensitive_text(item.get("message", ""), policy_sensitive_paths),
                    limit=1024, fallback=""),
            }
            if operation is not None:
                entry["operation"] = operation
            graphql_operation_type = item.get("graphql_operation_type")
            if isinstance(graphql_operation_type, str) and graphql_operation_type in {
                    "query", "mutation", "subscription"}:
                entry["graphql_operation_type"] = graphql_operation_type
            graphql_operation_name = _safe_finding_text(
                item.get("graphql_operation_name"), limit=128, fallback=None)
            if graphql_operation_name is not None:
                entry["graphql_operation_name"] = graphql_operation_name
            for source_key, target_key in (("graphql_directive", "graphql_directive"),
                                           ("graphql_argument", "graphql_argument"),
                                           ("graphql_location", "graphql_location")):
                safe_label = _safe_context_value(item.get(source_key))
                if safe_label is not None:
                    entry[target_key] = safe_label
            http_method = item.get("http_method")
            if isinstance(http_method, str) and http_method in {
                    "GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE"}:
                entry["http_method"] = http_method
            raw_api_path = item.get("api_path")
            api_path = (None if _policy_sensitive_path_match(raw_api_path, policy_sensitive_paths)
                        else _safe_finding_text(raw_api_path, limit=1024, fallback=None))
            if api_path is not None and api_path.startswith("/"):
                entry["api_path"] = api_path
            protocol_scope = item.get("protocol_scope")
            if isinstance(protocol_scope, str) and protocol_scope in {
                    "schema", "info", "websocket-policy", "field-authorization-policy",
                    "workflow-policy"}:
                entry["protocol_scope"] = protocol_scope
            if field is not None:
                entry["field"] = field
            if role is not None:
                entry["role"] = role
            # Keep useful source-engine details that the individual analyzers already
            # established. Text is bounded/redacted; enums and indices are allowlisted
            # or type-checked so the central report never copies arbitrary source data.
            raw_location = item.get("location")
            if raw_location is None:
                # Protocol analyzers historically name their source reference
                # differently. Preserve the native OpenAPI pointer and GraphQL
                # field path in the shared report's bounded `location` field.
                for location_key in ("pointer", "field_path"):
                    if item.get(location_key) is not None:
                        raw_location = item.get(location_key)
                        break
            source_location = (None if _policy_sensitive_path_match(
                raw_location, policy_sensitive_paths) else _safe_finding_text(
                    raw_location, limit=1024, fallback=None))
            if source_location:
                entry["location"] = source_location
            impact = item.get("impact")
            if isinstance(impact, str) and impact in {
                    "breaking", "security-regression", "review", "non-breaking", "info"}:
                entry["impact"] = impact
            recommendation = _safe_finding_text(
                _redact_policy_sensitive_text(item.get("recommendation"), policy_sensitive_paths),
                limit=1024, fallback=None)
            if recommendation:
                entry["recommendation"] = recommendation
            if not sensitivity_invalid and isinstance(raw_sensitivity, str):
                entry["sensitivity"] = raw_sensitivity
            for source_key, target_key in (("from", "from_state"), ("to", "to_state")):
                state_value = _safe_context_value(item.get(source_key))
                if state_value is not None:
                    entry[target_key] = state_value
            observation_index = item.get("observation")
            if (type(observation_index) is int and 0 <= observation_index <= 2**53):
                entry["observation_index"] = observation_index
            # Preserve only bounded scalar metadata; never copy arbitrary raw observations.
            for key in ("expected", "observed", "confidence"):
                value = item.get(key)
                if isinstance(value, str):
                    safe_value = _safe_context_value(value)
                    if safe_value is not None:
                        entry[key] = safe_value
                elif isinstance(value, bool):
                    entry[key] = value
                elif isinstance(value, int) and not isinstance(value, bool) and abs(value) <= 2**53:
                    entry[key] = value
                elif isinstance(value, float) and math.isfinite(value):
                    entry[key] = value
            if safe_test_run_id is not None:
                entry["test_run_id"] = safe_test_run_id
            if "recheck" in item:
                recheck_value = item.get("recheck")
                if isinstance(recheck_value, str) and recheck_value in _ALLOWED_RECHECK_OUTCOMES:
                    entry["recheck"] = recheck_value
                else:
                    # Engine reports are an untrusted boundary: arbitrary labels must
                    # not be presented as authoritative verification outcomes.
                    evidence_summary["invalid_recheck_outcomes"] += 1
            if "state_diff" in item:
                policy_redacted_diff = _state_diff_contains_policy_sensitive_path(
                    item["state_diff"], policy_sensitive_paths)
                safe_diff = _safe_state_diff(item["state_diff"], policy_sensitive_paths)
                if policy_redacted_diff:
                    evidence_summary["policy_sensitive_state_diffs_omitted"] += 1
                    context_warnings.append("policy_sensitive_state_diff_omitted")
                elif safe_diff is None:
                    evidence_summary["invalid_state_diffs"] += 1
                else:
                    entry["state_diff"] = safe_diff
                    evidence_summary["state_diffs"] += 1
                    evidence_key = "complete_state_diffs" if safe_diff["complete"] else "incomplete_state_diffs"
                    evidence_summary[evidence_key] += 1
            if context_warnings:
                entry["context_warnings"] = context_warnings
            recheck = entry.get("recheck")
            if isinstance(recheck, str) and len(recheck) <= 64:
                outcomes = evidence_summary["recheck_outcomes"]
                outcomes[recheck] = outcomes.get(recheck, 0) + 1
            if safe_roles is not None:
                entry["roles"] = safe_roles
            # This second digest covers the exact normalized finding handed to
            # downstream consumers, including safe context/evidence enrichments.
            entry["central_finding_sha256"] = _central_finding_sha256(entry)
            unified.append(entry)
            test_run_id = entry.get("test_run_id")
            if not isinstance(test_run_id, str):
                test_run_id = None
            if principal and resource and not test_run_id_invalid:
                correlations.setdefault((principal, resource, test_run_id), []).append(entry)

    linked = []
    for (principal, resource, test_run_id), items in sorted(
            correlations.items(), key=lambda pair: (pair[0][0], pair[0][1], pair[0][2] or "")):
        engines = sorted({item["engine"] for item in items})
        if len(engines) > 1:
            # Keep engine-specific operation/field/role context visible. Different
            # operations or fields are not automatically contradictions: engines
            # may legitimately analyze different dimensions of the same resource.
            engine_context = {}
            for engine in engines:
                engine_items = [item for item in items if item["engine"] == engine]
                context = {}
                for source_key, target_key in (("operation", "operations"),
                                               ("field", "fields"),
                                               ("role", "roles")):
                    values = {item[source_key] for item in engine_items
                              if isinstance(item.get(source_key), str)}
                    for item in engine_items:
                        if source_key == "role" and isinstance(item.get("roles"), list):
                            values.update(item["roles"])
                    if values:
                        context[target_key] = sorted(values)
                if context:
                    engine_context[engine] = context
            # Compare observations only when all explicit semantic dimensions match.
            # Missing dimensions are not wildcards: this avoids treating a resource-level
            # permission result as contradictory to a field-specific policy result.
            observation_groups: dict[tuple[str, str | None, str], dict[str, set[str]]] = {}
            for item in items:
                observed = item.get("observed")
                operation = item.get("operation")
                field = item.get("field")
                role = item.get("role")
                if role is None and isinstance(item.get("roles"), list):
                    # A single declared role is unambiguous. Multiple roles are
                    # deliberately not expanded into synthetic observations.
                    role_values = item["roles"]
                    role = role_values[0] if len(role_values) == 1 else None
                if (not _is_decision_observation(observed) or not operation or not role):
                    continue
                # WebSocket event observations can be compared with resource-level
                # authorization observations when both explicitly identify the same
                # operation and role and neither supplies a field dimension. Do not
                # generalize this to other field-less engines: missing dimensions
                # remain non-wildcards and cannot bridge unrelated engine types.
                if field is None and item["engine"] not in {"authorization", "websocket"}:
                    continue
                key = (operation, field, role)
                observation_groups.setdefault(key, {}).setdefault(item["engine"], set()).add(observed)
            context_conflicts = []
            compared_contexts = 0
            compared_finding_ids: set[str] = set()
            for (operation, field, role), by_engine in sorted(
                    observation_groups.items(),
                    key=lambda pair: (pair[0][0], pair[0][1] or "", pair[0][2])):
                if len(by_engine) < 2:
                    continue
                if field is None and not {"authorization", "websocket"}.issubset(by_engine):
                    continue
                compared_contexts += 1
                # A disagreement inside one engine is not a cross-engine conflict.
                # Keep it visible as an engine-local inconsistency and only report a
                # cross-engine conflict when two engines each provide one clear,
                # opposing decision for this exact semantic context.
                internally_inconsistent = sorted(
                    engine for engine, values in by_engine.items() if len(values) > 1
                )
                clear_engine_outcomes = {
                    engine: next(iter(values)) for engine, values in by_engine.items()
                    if len(values) == 1
                }
                cross_engine_disagreement = (
                    len(set(clear_engine_outcomes.values())) > 1
                )
                matching_findings = [item for item in items
                                     if item["engine"] in by_engine
                                     and item.get("operation") == operation
                                     and item.get("field") == field
                                     and (item.get("role") == role
                                          or (item.get("role") is None
                                              and item.get("roles") == [role]))
                                     and _is_decision_observation(item.get("observed"))]
                compared_finding_ids.update(item["finding_id"] for item in matching_findings)
                if not cross_engine_disagreement:
                    continue
                outcomes = {outcome for values in by_engine.values() for outcome in values}
                context_conflicts.append({
                    "operation": operation, "field": field, "role": role,
                    "engines": sorted(by_engine),
                    "engine_outcomes": {engine: sorted(values)
                                        for engine, values in sorted(by_engine.items())},
                    "finding_ids": sorted(item["finding_id"] for item in matching_findings),
                    "observed_outcomes": sorted(outcomes),
                    "status": "conflicting_observations",
                })
            explicit_observations = [item for item in items
                                     if _is_decision_observation(item.get("observed"))]
            insufficient_observation_ids = sorted(
                item["finding_id"] for item in explicit_observations
                if item["finding_id"] not in compared_finding_ids)
            insufficient_observation_count = len(insufficient_observation_ids)
            internally_inconsistent_engines = sorted({
                engine for by_engine in observation_groups.values()
                for engine, values in by_engine.items() if len(values) > 1
            })
            if context_conflicts:
                consistency_status = "conflicting_observations"
            elif (compared_contexts and not internally_inconsistent_engines
                  and not insufficient_observation_count):
                # A successful comparison of only a subset must not be presented
                # as overall consistency for the correlation. Keep the existing
                # status vocabulary and let coverage_status distinguish partial
                # from absent comparison coverage.
                consistency_status = "consistent_observations"
            else:
                consistency_status = "insufficient_comparable_evidence"
            related_evidence = [item for item in items if "state_diff" in item or "recheck" in item]
            evidence_link = {
                "state_diffs": sum("state_diff" in item for item in related_evidence),
                "complete_state_diffs": sum(item.get("state_diff", {}).get("complete") is True
                                             for item in related_evidence),
                "incomplete_state_diffs": sum(item.get("state_diff", {}).get("complete") is False
                                               for item in related_evidence),
                "recheck_outcomes": sorted({item["recheck"] for item in related_evidence
                                             if isinstance(item.get("recheck"), str)}),
            }
            # Keep the legacy correlation-wide evidence totals, but also expose
            # provenance at the narrowest context actually supplied by each finding.
            # Missing dimensions are explicit nulls, never wildcards. This prevents
            # evidence for one operation/field/role being attributed to another.
            evidence_groups: dict[tuple[str | None, str | None, str | None], list[dict[str, Any]]] = {}
            for item in related_evidence:
                evidence_role = item.get("role")
                if evidence_role is None and isinstance(item.get("roles"), list):
                    # Match observation comparison semantics: one validated role is
                    # unambiguous and belongs in the evidence context; multiple roles
                    # remain unset rather than being expanded or guessed.
                    role_values = item["roles"]
                    if len(role_values) == 1:
                        evidence_role = role_values[0]
                evidence_context = (item.get("operation"), item.get("field"), evidence_role)
                evidence_groups.setdefault(evidence_context, []).append(item)
            evidence_contexts = []
            for (evidence_operation, evidence_field, evidence_role), evidence_items in sorted(
                    evidence_groups.items(), key=lambda pair: tuple(value or "" for value in pair[0])):
                context_record = {
                    # Preserve the origin of every evidence group explicitly; finding
                    # IDs remain the precise report-local links to individual records.
                    "source_engines": sorted({item["engine"] for item in evidence_items}),
                    "finding_ids": sorted(item["finding_id"] for item in evidence_items),
                    "state_diffs": sum("state_diff" in item for item in evidence_items),
                    "complete_state_diffs": sum(item.get("state_diff", {}).get("complete") is True
                                                 for item in evidence_items),
                    "incomplete_state_diffs": sum(item.get("state_diff", {}).get("complete") is False
                                                   for item in evidence_items),
                    "recheck_outcomes": sorted({item["recheck"] for item in evidence_items
                                                 if isinstance(item.get("recheck"), str)}),
                }
                if evidence_operation is not None:
                    context_record["operation"] = evidence_operation
                if evidence_field is not None:
                    context_record["field"] = evidence_field
                if evidence_role is not None:
                    context_record["role"] = evidence_role
                evidence_contexts.append(context_record)

            # Join field-policy findings to value-free state-diff evidence only
            # when the same validated principal/resource/run correlation contains
            # an exact JSON-Pointer match. This is a provenance link, not a claim
            # that the field changed because of this operation or that a policy
            # violation has been independently reproduced.
            field_state_change_links = []
            field_findings = [item for item in items
                              if item.get("engine") == "field_authorization"
                              and isinstance(item.get("field"), str)
                              and is_safe_diff_path(item["field"])]
            diff_findings = [item for item in items
                             if isinstance(item.get("state_diff"), dict)]
            for field_finding in field_findings:
                field_path = field_finding["field"]
                field_operation = field_finding.get("operation")
                field_role = field_finding.get("role")
                if field_role is None and isinstance(field_finding.get("roles"), list):
                    field_roles = field_finding["roles"]
                    if len(field_roles) == 1:
                        field_role = field_roles[0]
                # Operation and role are attribution dimensions, not optional
                # wildcards. Without both, a path match could join an unrelated
                # workflow action or another principal role in the same run.
                if not isinstance(field_operation, str) or not isinstance(field_role, str):
                    continue
                for diff_finding in diff_findings:
                    diff_operation = diff_finding.get("operation")
                    diff_role = diff_finding.get("role")
                    if diff_role is None and isinstance(diff_finding.get("roles"), list):
                        diff_roles = diff_finding["roles"]
                        if len(diff_roles) == 1:
                            diff_role = diff_roles[0]
                    if (diff_operation != field_operation or diff_role != field_role):
                        continue
                    state_diff = diff_finding["state_diff"]
                    for change in state_diff["changes"]:
                        if change["change"] == "truncated" or change["path"] != field_path:
                            continue
                        field_state_change_links.append({
                            "field_finding_id": field_finding["finding_id"],
                            "state_diff_finding_id": diff_finding["finding_id"],
                            "field": field_path,
                            "path": change["path"],
                            "change": change["change"],
                            "field_action": field_operation,
                            "role": field_role,
                            "sensitivity": field_finding.get("sensitivity"),
                            "field_finding_code": field_finding["code"],
                            "field_severity": field_finding["severity"],
                            "state_diff_engine": diff_finding["engine"],
                            "state_diff_complete": state_diff["complete"],
                            "status": "same_principal_resource_run_operation_role_path_match",
                        })
            field_state_change_links.sort(
                key=lambda link: (link["field_finding_id"], link["state_diff_finding_id"], link["path"]))

            linked.append({"principal": principal, "resource": resource,
                           **({"test_run_id": test_run_id} if test_run_id is not None else {}),
                           "engines": engines, "finding_count": len(items),
                           "finding_ids": sorted(item["finding_id"] for item in items),
                           "finding_codes": sorted({str(item["code"]) for item in items}),
                           "engine_context": engine_context,
                           "observation_consistency": {
                               "status": consistency_status,
                               "comparable_contexts": compared_contexts,
                               "explicit_observations": len(explicit_observations),
                               "compared_observations": len(compared_finding_ids),
                               "insufficient_context_observations": insufficient_observation_count,
                               "insufficient_observation_ids": insufficient_observation_ids,
                               "coverage_status": ("complete" if explicit_observations
                                                   and not insufficient_observation_count
                                                   else "partial" if compared_finding_ids
                                                   else "none"),
                               "conflict_count": len(context_conflicts),
                               "conflicts": context_conflicts,
                               **({"internally_inconsistent_engines": internally_inconsistent_engines}
                                  if internally_inconsistent_engines else {}),
                           },
                           "evidence": evidence_link,
                           "evidence_contexts": evidence_contexts,
                           "field_state_change_link_count": len(field_state_change_links),
                           "field_state_change_links": field_state_change_links})

    severity_counts = {name: sum(1 for item in unified if item["severity"] == name)
                       for name in ("critical", "error", "warning", "info")}
    result = {
        "tool": "api-sentinel-central-intelligence",
        "version": 1,
        "summary": {"engines_run": sorted(reports), "engine_count": len(reports),
                    "findings": len(unified), "cross_engine_correlations": len(linked),
                    "field_state_change_links": sum(
                        _render_count(item.get("field_state_change_link_count")) for item in linked),
                    "by_severity": severity_counts},
        "findings": unified,
        "correlations": linked,
        **({"resource_graph": resource_graph} if resource_graph is not None else {}),
        "source_reports": source_reports,
        "evidence_summary": evidence_summary,
        "engine_summaries": {
            name: _safe_engine_summary(
                report.get("summary") if isinstance(report.get("summary"), dict)
                else report.get("finding_summary") if isinstance(report.get("finding_summary"), dict)
                else report.get("schema_summary")
            )
            for name, report in reports.items()
        },
        "limitations": [
            "This is offline correlation of supplied engine inputs; it does not collect traffic or contact an API.",
            "The optional resource_graph is bounded OpenAPI path/schema metadata only; inferred owns/scoped_by edges never grant permissions, establish ownership, or create authorization findings.",
            "OpenAPI schema, GraphQL schema/operation-document, and WebSocket observation analyzers can be included directly. Authorization, field-authorization, OpenAPI, GraphQL, and WebSocket baseline changes can be normalized into central findings when the matching auxiliary input is supplied. These policy/protocol findings are not correlated with principal/resource findings unless the source analyzer explicitly supplies matching validated identifiers.",
            "Field-authorization baseline findings compare declared field sensitivity, role grants, read-only rules, principal lifecycle, and resource inventory; they do not compare observations or field values and remain policy-drift review leads rather than runtime proof.",
            "GraphQL operation validation in Central Intelligence is performed only when the optional graphql_query path is supplied alongside graphql; flattened GraphQL findings retain their query/mutation/subscription type and named-operation label when supplied.",
            "GraphQL baseline compatibility compares schema types, roots, fields, wrapped field/argument types, argument requirements, union membership, and directive definitions (locations, repeatability, and arguments) offline. It does not evaluate applied directive behavior or runtime resolver behavior; breaking changes are review leads, not proof that a deployed client is affected.",
            "OpenAPI compatibility findings retain the HTTP method and API path when the source diff provides them; these labels preserve provenance and do not create principal/resource correlation keys.",
            "A correlation means findings share validated principal and resource labels; it does not prove causation or a vulnerability.",
            "Finding labels, messages, source locations, and recommendations are bounded before inclusion; credential-like text is redacted, and unknown severity labels are downgraded to info.",
            "Safe source details are retained when supplied: authentication locations and recommendations, workflow transition states and observation indices, and allowlisted field-sensitivity labels. Missing or invalid source details are omitted rather than inferred.",
            "Operation, field, and role context is grouped by originating engine; observation conflicts are reported only when explicit operation, field, and role dimensions match across engines.",
            "Observation consistency is evaluated only for explicit allow/deny observations with matching principal, resource, run, operation, field, and role. A field-less comparison is supported only between Authorization Deep Analysis and WebSocket event observations; missing dimensions in other engine pairs remain non-wildcards.",
            "A single role in a roles list can supply the role dimension; multiple roles remain ambiguous and are not expanded into synthetic observations. Coverage is reported as complete, partial, or none, with report-local IDs for observations lacking a cross-engine comparison.",
            "Field/state-change links require an exact match on validated principal, resource, test run, operation, role, and JSON-Pointer field path. Missing operation or role dimensions are not treated as wildcards; matching paths alone do not connect unrelated actions or roles.",
            "Finding IDs are report-local references that link correlation summaries and conflict records back to their originating unified findings; they are not persistent identifiers across report runs.",
            "Each unified finding includes source_finding_index, a zero-based position in its originating engine findings array, source_report_sha256 for the complete analyzer snapshot, and source_finding_sha256 for the individual raw finding row. The row digest is content-based and does not distinguish identical duplicate rows; the engine, report digest, and zero-based index remain the exact report-local locator.",
            "Source report SHA-256 values are content-identity checks, not digital signatures, provenance authentication, or proof of authorship; anyone holding the report can recompute them. They do not replace independent integrity sealing or trusted evidence custody.",
            "Observation conflicts are review signals only; they do not establish which engine is correct or prove a vulnerability.",
            "Mixed allow/deny observations within one engine are reported as internally inconsistent evidence, not as cross-engine conflicts; cross-engine conflicts require clear opposing decisions from separate engines.",
            "Evidence summaries inside correlations count only validated state diffs and explicitly supplied recheck outcomes from that same correlation group.",
            "Evidence contexts group evidence by the exact available operation, field, and role labels; missing dimensions are not wildcards. Field-less decision comparison is narrowly limited to exact Authorization/WebSocket operation-and-role pairs, and finding IDs identify the source findings.",
            "Field-to-state-change links require an exact safe JSON-Pointer match inside the same validated principal/resource/test-run correlation. They identify shared evidence paths only; they do not establish causation, prove that a field was modified by a particular operation, or independently confirm a policy violation.",
            "Missing identifiers prevent cross-engine correlation and are not inferred.",
            "Findings with different valid test_run_id values are kept in separate correlations; a malformed supplied run identifier is marked and excluded from correlation rather than treated as absent.",
            "Authentication findings are included in the unified report but are not correlated unless they expose matching principal and resource identifiers.",
            "State-diff evidence is retained only when it matches the bounded value-free schema; invalid evidence is counted and omitted.",
            "When a field-authorization catalog explicitly sets redact_path=true, that custom field path and any overlapping ancestor/descendant state-diff paths are omitted from central field/location metadata and state-diff evidence. Both current and baseline settings are honored; sensitivity classification alone does not imply that the field name itself must be hidden.",
            "Recheck outcomes are summarized only when supplied by an engine; absence is not treated as a successful recheck.",
            "Provenance integrity checks validate normalized metadata consistency only; they do not recompute raw-row hashes, verify signatures, authenticate authorship, or prove evidence custody.",
        ],
    }
    # Audit the exact unified finding stream before returning it. Legacy reports
    # remain readable by the renderers; newly generated central reports always
    # carry this summary, including a clear warning when an analyzer supplied
    # incomplete provenance metadata.
    result["finding_chain"] = _build_finding_chain(result.get("findings", []))
    result["provenance_integrity"] = {"audit_version": 4}
    result["provenance_integrity"] = validate_provenance_integrity(result)
    result["central_report_sha256"] = _central_report_sha256(result)
    result["provenance_integrity"] = validate_provenance_integrity(result)
    return result
