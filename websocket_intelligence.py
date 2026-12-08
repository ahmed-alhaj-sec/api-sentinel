"""Offline WebSocket handshake and event-authorization observation analysis.

The adapter consumes bounded metadata exported by an authorized test or capture process.
It never opens a socket, sends frames, stores message payloads, or verifies credentials.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_OBSERVATIONS = 1_000
MAX_MESSAGES = 10_000
MAX_HEADERS = 100
MAX_HEADER_VALUE = 4_096
MAX_MESSAGE_SIZE = 64 * 1024 * 1024
_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_EVENT = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_ROLE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_CONTEXT_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$")
_CREDENTIAL_LIKE = re.compile(
    r"(?i)(?:bearer\s|basic\s|token=|secret=|password=|access[_-]?key=|"
    r"sk-(?:live|test|proj)-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"sk-[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)


class WebSocketAnalysisError(ValueError):
    """Invalid or unsafe WebSocket observation input."""


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise WebSocketAnalysisError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _keys(value: dict[str, Any], allowed: set[str], label: str) -> None:
    extra = sorted(set(value) - allowed)
    if extra:
        raise WebSocketAnalysisError(f"{label} contains unsupported field(s): {', '.join(extra)}")


def _text(value: Any, label: str, maximum: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise WebSocketAnalysisError(f"{label} must be a non-empty string of at most {maximum} characters")
    return value.strip()


def _bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise WebSocketAnalysisError(f"{label} must be a boolean")
    return value


def _string_list(value: Any, label: str, *, pattern: re.Pattern[str] | None = None,
                 maximum: int = 100) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum:
        raise WebSocketAnalysisError(f"{label} must be an array with at most {maximum} entries")
    result: list[str] = []
    for item in value:
        item = _text(item, label, 256)
        if pattern and not pattern.fullmatch(item):
            raise WebSocketAnalysisError(f"{label} contains an invalid value")
        if item in result:
            raise WebSocketAnalysisError(f"{label} contains duplicate values")
        result.append(item)
    return result


def _origin(value: Any, label: str) -> str:
    raw = _text(value, label, 512)
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise WebSocketAnalysisError(f"{label} is not a valid origin") from exc
    if (parsed.scheme.lower() not in ("http", "https") or not parsed.hostname or parsed.username
            or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise WebSocketAnalysisError(f"{label} must be an http(s) origin without credentials, path, query, or fragment")
    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 80 if parsed.scheme.lower() == "http" else 443
    suffix = f":{port}" if port is not None and port != default_port else ""
    return f"{parsed.scheme.lower()}://{host}{suffix}"


def _endpoint_host(value: Any) -> str:
    raw = _text(value, "endpoint", 2_048)
    try:
        parsed = urlsplit(raw)
        _ = parsed.port
    except ValueError as exc:
        raise WebSocketAnalysisError("endpoint must be a valid ws:// or wss:// URL") from exc
    if parsed.scheme.lower() not in ("ws", "wss") or not parsed.hostname or parsed.username or parsed.password:
        raise WebSocketAnalysisError("endpoint must be a ws:// or wss:// URL without embedded credentials")
    if parsed.query or parsed.fragment:
        raise WebSocketAnalysisError("endpoint must not contain a query string or fragment; use a sanitized endpoint")
    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return host


def _load(path: str) -> dict[str, Any]:
    try:
        with Path(path).open("rb") as handle:
            raw = handle.read(MAX_INPUT_BYTES + 1)
    except OSError:
        raise
    if len(raw) > MAX_INPUT_BYTES:
        raise WebSocketAnalysisError(f"input exceeds the {MAX_INPUT_BYTES}-byte analysis limit")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WebSocketAnalysisError(f"input must be valid UTF-8 JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise WebSocketAnalysisError("input root must be a JSON object")
    return document


def _validate_policy(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise WebSocketAnalysisError("policy must be a JSON object")
    allowed = {"allowed_origins", "require_origin", "require_auth_header", "allowed_subprotocols",
               "max_message_bytes", "event_roles"}
    _keys(value, allowed, "policy")
    policy: dict[str, Any] = {}
    if "allowed_origins" in value:
        origins = _string_list(value["allowed_origins"], "policy.allowed_origins", maximum=100)
        normalized = [_origin(item, "policy.allowed_origins entry") for item in origins]
        if len(set(normalized)) != len(normalized):
            raise WebSocketAnalysisError("policy.allowed_origins contains duplicate normalized origins")
        policy["allowed_origins"] = set(normalized)
    for key in ("require_origin", "require_auth_header"):
        if key in value:
            policy[key] = _bool(value[key], f"policy.{key}")
    if "allowed_subprotocols" in value:
        protocols = _string_list(value["allowed_subprotocols"], "policy.allowed_subprotocols", maximum=50)
        if any(not _TOKEN.fullmatch(item) for item in protocols):
            raise WebSocketAnalysisError("policy.allowed_subprotocols contains an invalid protocol token")
        policy["allowed_subprotocols"] = set(protocols)
    if "max_message_bytes" in value:
        maximum = value["max_message_bytes"]
        if isinstance(maximum, bool) or not isinstance(maximum, int) or not 1 <= maximum <= MAX_MESSAGE_SIZE:
            raise WebSocketAnalysisError(f"policy.max_message_bytes must be between 1 and {MAX_MESSAGE_SIZE}")
        policy["max_message_bytes"] = maximum
    if "event_roles" in value:
        mapping = value["event_roles"]
        if not isinstance(mapping, dict) or len(mapping) > 500:
            raise WebSocketAnalysisError("policy.event_roles must be an object with at most 500 event entries")
        clean: dict[str, set[str]] = {}
        for event, roles in mapping.items():
            if not isinstance(event, str) or not _EVENT.fullmatch(event):
                raise WebSocketAnalysisError("policy.event_roles contains an invalid event name")
            role_list = _string_list(roles, f"policy.event_roles.{event}", pattern=_ROLE, maximum=100)
            if not role_list:
                raise WebSocketAnalysisError(f"policy.event_roles.{event} must allow at least one role")
            clean[event] = set(role_list)
        policy["event_roles"] = clean
    return policy


def compare_websocket_policies(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """Compare two validated WebSocket policies without exposing capture data."""
    changes: list[dict[str, Any]] = []

    def add(change: str, impact: str, location: str, message: str,
            old_value: Any = None, new_value: Any = None) -> None:
        item: dict[str, Any] = {
            "change": change, "impact": impact, "location": location,
            "message": message,
        }
        if old_value is not None:
            item["baseline_value"] = old_value
        if new_value is not None:
            item["current_value"] = new_value
        changes.append(item)

    # Adding restrictions can affect existing clients; removing restrictions can
    # broaden trust. Keep compatibility breaks distinct from security regressions.
    for field, label in (("allowed_origins", "allowed Origin"),
                         ("allowed_subprotocols", "allowed subprotocol")):
        old = baseline.get(field)
        new = current.get(field)
        location = f"/policy/{field}"
        if old is None and new is not None:
            add(f"{field.replace('_', '-')}-allowlist-added", "breaking", location,
                f"A {label} allowlist was introduced and may reject previously accepted clients.",
                None, sorted(new))
            continue
        if old is not None and new is None:
            add(f"{field.replace('_', '-')}-allowlist-removed", "security-regression", location,
                f"The {label} allowlist was removed, broadening the configured trust boundary.",
                sorted(old), None)
            continue
        if old is None or new is None:
            continue
        added = sorted(new - old)
        removed = sorted(old - new)
        if removed:
            add(f"{field.replace('_', '-')}-removed", "breaking", location,
                f"{len(removed)} previously accepted {label} value(s) were removed.", removed, None)
        if added:
            impact = "security-regression" if field == "allowed_origins" else "non-breaking"
            note = ("The Origin allowlist now trusts additional origins." if field == "allowed_origins"
                    else "Additional WebSocket subprotocols are now accepted.")
            add(f"{field.replace('_', '-')}-added", impact, location, note, None, added)

    for field, label in (("require_origin", "Origin requirement"),
                         ("require_auth_header", "handshake authentication requirement")):
        old = bool(baseline.get(field, False))
        new = bool(current.get(field, False))
        if old != new:
            impact = "breaking" if new else "security-regression"
            verb = "enabled" if new else "disabled"
            add(f"{field.replace('_', '-')}-changed", impact, f"/policy/{field}",
                f"The {label} was {verb}.", old, new)

    old_max = baseline.get("max_message_bytes")
    new_max = current.get("max_message_bytes")
    if old_max != new_max:
        if old_max is None:
            impact = "breaking"
            message = "A maximum WebSocket message size was introduced; larger existing messages may be rejected."
        elif new_max is None:
            impact = "security-regression"
            message = "The configured maximum WebSocket message size was removed."
        elif new_max < old_max:
            impact = "breaking"
            message = "The maximum WebSocket message size was reduced."
        else:
            impact = "security-regression"
            message = "The maximum WebSocket message size was increased."
        add("max-message-bytes-changed", impact, "/policy/max_message_bytes", message,
            old_max, new_max)

    old_events = baseline.get("event_roles", {})
    new_events = current.get("event_roles", {})
    for event in sorted(set(old_events) | set(new_events)):
        old_roles = old_events.get(event)
        new_roles = new_events.get(event)
        location = f"/policy/event_roles/{event}"
        if old_roles is None and new_roles is not None:
            add("event-role-policy-added", "breaking", location,
                "A role allowlist was introduced for a previously unrestricted event.", None, sorted(new_roles))
            continue
        if old_roles is not None and new_roles is None:
            add("event-role-policy-removed", "security-regression", location,
                "A role allowlist was removed from an event, broadening access.", sorted(old_roles), None)
            continue
        if old_roles is None or new_roles is None:
            continue
        removed = sorted(old_roles - new_roles)
        added = sorted(new_roles - old_roles)
        if removed:
            add("event-role-removed", "breaking", location,
                f"{len(removed)} previously permitted role(s) were removed from the event.", removed, None)
        if added:
            add("event-role-added", "security-regression", location,
                f"{len(added)} additional role(s) are now permitted for the event.", None, added)

    changes.sort(key=lambda item: (item["location"], item["change"], item["impact"]))
    breaking = sum(item["impact"] == "breaking" for item in changes)
    regressions = sum(item["impact"] == "security-regression" for item in changes)
    non_breaking = sum(item["impact"] == "non-breaking" for item in changes)
    return {
        "status": "compatible" if not breaking and not regressions else "review_required",
        "summary": {
            "changes": len(changes), "breaking_changes": breaking,
            "security_regressions": regressions, "non_breaking_changes": non_breaking,
        },
        "changes": changes,
        "limitations": [
            "Comparison evaluates declared policy configuration only; it does not inspect deployed server behavior.",
            "Breaking changes describe possible client compatibility impact, not confirmed outages.",
            "Security regressions identify broadened or removed policy constraints and require human review.",
        ],
    }


def _load_policy_baseline(path: str) -> dict[str, Any]:
    document = _load(path)
    _keys(document, {"schema_version", "policy"}, "baseline")
    if document.get("schema_version") != 1:
        raise WebSocketAnalysisError("baseline.schema_version must be 1")
    return _validate_policy(document.get("policy", {}))


def _header_map(value: Any, label: str) -> dict[str, list[str]]:
    if not isinstance(value, dict) or len(value) > MAX_HEADERS:
        raise WebSocketAnalysisError(f"{label} must be an object with at most {MAX_HEADERS} headers")
    result: dict[str, list[str]] = {}
    for name, raw_values in value.items():
        if not isinstance(name, str) or len(name) > 128 or not _TOKEN.fullmatch(name):
            raise WebSocketAnalysisError(f"{label} contains an invalid header name")
        key = name.lower()
        if key in result:
            raise WebSocketAnalysisError(f"{label} contains duplicate header names with different casing")
        values = raw_values if isinstance(raw_values, list) else [raw_values]
        if not values or len(values) > 16 or any(not isinstance(item, str) or len(item) > MAX_HEADER_VALUE for item in values):
            raise WebSocketAnalysisError(f"{label}.{name} must contain one or more bounded string values")
        result[key] = values
    return result


def _tokens(headers: dict[str, list[str]], name: str) -> set[str]:
    return {token.strip().lower() for value in headers.get(name, []) for token in value.split(",") if token.strip()}


def _finding(findings: list[dict[str, Any]], severity: str, code: str, location: str,
             message: str, recommendation: str, confidence: str = "medium",
             context: dict[str, Any] | None = None) -> None:
    finding = {"severity": severity, "code": code, "location": location, "message": message,
               "recommendation": recommendation, "confidence": confidence,
               "status": "observation_requires_validation"}
    if context:
        # Only the small, validated context contract may cross into the report.
        for key in ("principal", "resource", "test_run_id", "operation", "role", "observed"):
            if key in context and context[key] is not None:
                finding[key] = context[key]
    findings.append(finding)


def _context_label(value: Any, label: str, maximum: int = 256) -> str | None:
    if value is None:
        return None
    if (not isinstance(value, str) or len(value) > maximum
            or not _CONTEXT_LABEL.fullmatch(value)
            or _CREDENTIAL_LIKE.search(value)):
        raise WebSocketAnalysisError(
            f"{label} must be a bounded identifier without whitespace or credential-like content"
        )
    return value


def _message_context(message: dict[str, Any], label: str, event: str,
                     role: Any, authorization: Any) -> dict[str, Any]:
    principal = _context_label(message.get("principal"), f"{label}.principal")
    raw_resource = message.get("resource")
    raw_resource_id = message.get("resource_id")
    if raw_resource is not None and raw_resource_id is not None and raw_resource != raw_resource_id:
        raise WebSocketAnalysisError(f"{label}.resource and resource_id must match when both are supplied")
    resource = _context_label(raw_resource if raw_resource is not None else raw_resource_id,
                              f"{label}.resource")
    run_id = _context_label(message.get("test_run_id"), f"{label}.test_run_id", 128)
    operation = _context_label(message.get("operation"), f"{label}.operation", 128) or event
    context: dict[str, Any] = {"operation": operation}
    if principal is not None:
        context["principal"] = principal
    if resource is not None:
        context["resource"] = resource
    if run_id is not None:
        context["test_run_id"] = run_id
    if isinstance(role, str) and _ROLE.fullmatch(role):
        context["role"] = role
    if authorization in ("allowed", "denied"):
        context["observed"] = "allow" if authorization == "allowed" else "deny"
    return context


def analyze_websocket_document(document: dict[str, Any], baseline_policy: dict[str, Any] | None = None) -> dict[str, Any]:
    _keys(document, {"schema_version", "endpoint", "policy", "observations"}, "input")
    if document.get("schema_version") != 1:
        raise WebSocketAnalysisError("schema_version must be 1")
    endpoint_host = _endpoint_host(document.get("endpoint"))
    policy = _validate_policy(document.get("policy", {}))
    observations = document.get("observations")
    if not isinstance(observations, list) or not observations or len(observations) > MAX_OBSERVATIONS:
        raise WebSocketAnalysisError(f"observations must contain between 1 and {MAX_OBSERVATIONS} entries")

    findings: list[dict[str, Any]] = []
    total_messages = 0
    protected_events = 0
    assessed_protected_events = 0
    authorization_mismatches = 0
    oversized_messages = 0
    handshake_count = 0
    for obs_index, observation in enumerate(observations):
        label = f"observations[{obs_index}]"
        if not isinstance(observation, dict):
            raise WebSocketAnalysisError(f"{label} must be an object")
        _keys(observation, {"handshake", "messages"}, label)
        handshake = observation.get("handshake")
        if not isinstance(handshake, dict):
            raise WebSocketAnalysisError(f"{label}.handshake must be an object")
        _keys(handshake, {"status", "headers", "request_headers"}, f"{label}.handshake")
        status = handshake.get("status")
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise WebSocketAnalysisError(f"{label}.handshake.status must be an HTTP status code")
        headers = _header_map(handshake.get("headers", {}), f"{label}.handshake.headers")
        request_headers = None
        if "request_headers" in handshake:
            request_headers = _header_map(
                handshake["request_headers"], f"{label}.handshake.request_headers")
        handshake_count += 1
        prefix = f"observations[{obs_index}].handshake"
        if status != 101:
            _finding(findings, "warning", "handshake-not-upgraded", prefix,
                     f"Observed handshake status was {status}, not 101 Switching Protocols.",
                     "Confirm that this capture represents a successful WebSocket upgrade.", "low")
        if "websocket" not in _tokens(headers, "upgrade"):
            _finding(findings, "warning", "upgrade-header-missing", prefix,
                     "The observed response did not contain an Upgrade: websocket token.",
                     "Verify the server's WebSocket upgrade response.", "medium")
        if "upgrade" not in _tokens(headers, "connection"):
            _finding(findings, "warning", "connection-upgrade-missing", prefix,
                     "The observed response did not contain a Connection: Upgrade token.",
                     "Verify the connection upgrade response headers.", "medium")
        accept_values = [value.strip() for value in headers.get("sec-websocket-accept", [])]
        if not any(accept_values):
            _finding(findings, "warning", "websocket-accept-missing", prefix,
                     "The observed response did not include Sec-WebSocket-Accept.",
                     "Verify the server's WebSocket handshake response.", "medium")
        elif request_headers is not None and status == 101:
            # RFC 6455 derives the response accept value from the client's nonce.
            # Keep both raw header values out of findings and reports.
            key_values = request_headers.get("sec-websocket-key", [])
            if len(key_values) != 1:
                _finding(findings, "info", "websocket-accept-unverified", prefix,
                         "The request capture did not contain exactly one Sec-WebSocket-Key value, so the accept value could not be verified.",
                         "Capture one unmodified Sec-WebSocket-Key request header to enable offline handshake verification.", "low")
            elif len(accept_values) != 1:
                _finding(findings, "warning", "websocket-accept-ambiguous", prefix,
                         "The response capture contained multiple Sec-WebSocket-Accept values.",
                         "Ensure the upgrade response contains exactly one Sec-WebSocket-Accept value.", "medium")
            else:
                raw_key = key_values[0].strip()
                try:
                    decoded_key = base64.b64decode(raw_key.encode("ascii"), validate=True)
                    canonical_key = base64.b64encode(decoded_key).decode("ascii") == raw_key
                except (UnicodeEncodeError, ValueError):
                    decoded_key = b""
                    canonical_key = False
                if len(decoded_key) != 16 or not canonical_key:
                    _finding(findings, "warning", "websocket-key-invalid", prefix,
                             "The captured Sec-WebSocket-Key was not a canonical base64 encoding of a 16-byte nonce.",
                             "Capture a valid client-generated WebSocket nonce and verify the corresponding upgrade response.", "medium")
                else:
                    expected_accept = base64.b64encode(hashlib.sha1(
                        (raw_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
                    ).digest()).decode("ascii")
                    if not hmac.compare_digest(accept_values[0], expected_accept):
                        _finding(findings, "warning", "websocket-accept-invalid", prefix,
                                 "The captured Sec-WebSocket-Accept value did not match the RFC 6455 derivation for the captured request key.",
                                 "Re-capture the request and response headers from the same authorized handshake before concluding that the server response is invalid.", "medium")
                    else:
                        _finding(findings, "info", "websocket-accept-verified", prefix,
                                 "The captured Sec-WebSocket-Accept value matches the RFC 6455 derivation for the captured request key.",
                                 "Retain the paired request and response metadata as supporting handshake evidence.", "medium")

        origin_values = headers.get("origin", [])
        origin = None
        if len(origin_values) > 1:
            _finding(findings, "warning", "origin-ambiguous", prefix,
                     "More than one Origin header value was observed.",
                     "Normalize the capture and ensure the server applies one unambiguous Origin decision.", "low")
        elif origin_values:
            try:
                origin = _origin(origin_values[0], f"{prefix}.headers.Origin")
            except WebSocketAnalysisError:
                _finding(findings, "warning", "origin-invalid", prefix,
                         "The observed Origin header was not a valid origin value.",
                         "Validate Origin syntax and apply an explicit allowlist.", "medium")
        if policy.get("require_origin") and not origin_values:
            _finding(findings, "warning", "origin-missing", prefix,
                     "The policy requires an Origin header, but none was observed.",
                     "Apply the configured Origin policy and test browser-based connection behavior.", "medium")
        allowed_origins = policy.get("allowed_origins")
        if allowed_origins is not None and origin is not None and origin not in allowed_origins:
            _finding(findings, "warning", "origin-not-allowed", prefix,
                     "The observed Origin is outside the configured allowlist.",
                     "Reject untrusted origins at the WebSocket handshake and validate with an authorized test.", "medium")

        if policy.get("require_auth_header") and not (headers.get("authorization") or headers.get("cookie")):
            _finding(findings, "warning", "authentication-header-missing", prefix,
                     "The policy requires handshake authentication, but no Authorization or Cookie header was observed.",
                     "Confirm the intended authentication mechanism; this check only detects handshake headers and does not validate credentials.", "low")

        selected_protocols = [item.strip() for value in headers.get("sec-websocket-protocol", [])
                              for item in value.split(",") if item.strip()]
        allowed_protocols = policy.get("allowed_subprotocols")
        selected_protocol_valid = len(selected_protocols) == 1 and bool(_TOKEN.fullmatch(selected_protocols[0]))
        if len(selected_protocols) > 1:
            _finding(findings, "warning", "subprotocol-selection-ambiguous", prefix,
                     "The upgrade response selected more than one WebSocket subprotocol.",
                     "Verify that the server selects at most one subprotocol from the client's offered values.", "medium")
        elif selected_protocols and not selected_protocol_valid:
            _finding(findings, "warning", "subprotocol-selection-invalid", prefix,
                     "The selected WebSocket subprotocol is not a valid protocol token.",
                     "Return at most one valid Sec-WebSocket-Protocol token in the upgrade response.", "medium")

        # RFC 6455 requires the server's selected subprotocol to be one that the
        # client offered. Do not treat an absent capture as proof of a violation:
        # older inputs often contain response-only metadata. When request headers
        # are available, however, an absent or invalid offer is materially different.
        if selected_protocol_valid:
            if request_headers is None:
                _finding(findings, "info", "subprotocol-offer-unobserved", prefix,
                         "The selected subprotocol could not be checked because request headers were not captured.",
                         "Include the client's Sec-WebSocket-Protocol request header to verify protocol negotiation.", "low")
            else:
                offered_values = request_headers.get("sec-websocket-protocol")
                if not offered_values:
                    _finding(findings, "warning", "subprotocol-selected-without-offer", prefix,
                             "The response selected a WebSocket subprotocol, but the captured request did not offer one.",
                             "Select a subprotocol only when it appears in the client's Sec-WebSocket-Protocol offer.", "medium")
                else:
                    offered_protocols = [part.strip() for value in offered_values for part in value.split(",")]
                    if (not offered_protocols
                            or any(not _TOKEN.fullmatch(item) for item in offered_protocols)):
                        _finding(findings, "warning", "subprotocol-offer-invalid", prefix,
                                 "The captured request contains an invalid Sec-WebSocket-Protocol offer.",
                                 "Send a comma-separated list of valid protocol tokens in the request header.", "medium")
                    elif selected_protocols[0] not in offered_protocols:
                        _finding(findings, "warning", "subprotocol-selected-not-offered", prefix,
                                 "The server selected a WebSocket subprotocol that was not present in the captured client offer.",
                                 "Ensure the selected subprotocol exactly matches one of the client's offered protocol tokens.", "medium")
                    else:
                        _finding(findings, "info", "subprotocol-selection-verified", prefix,
                                 "The selected WebSocket subprotocol matches one of the captured client-offered values.",
                                 "Retain the paired request and response handshake metadata as negotiation evidence.", "medium")
        if allowed_protocols is not None:
            if not selected_protocols:
                _finding(findings, "warning", "subprotocol-missing", prefix,
                         "No WebSocket subprotocol was selected although the policy defines an allowlist.",
                         "Negotiate only a documented subprotocol required by the client and server.", "low")
            elif any(item not in allowed_protocols for item in selected_protocols):
                _finding(findings, "warning", "subprotocol-not-allowed", prefix,
                         "The observed selected subprotocol is outside the configured allowlist.",
                         "Restrict negotiation to the documented allowlist.", "medium")

        messages = observation.get("messages", [])
        if not isinstance(messages, list):
            raise WebSocketAnalysisError(f"{label}.messages must be an array")
        total_messages += len(messages)
        if total_messages > MAX_MESSAGES:
            raise WebSocketAnalysisError(f"total messages exceed the {MAX_MESSAGES}-entry analysis limit")
        for msg_index, message in enumerate(messages):
            msg_label = f"observations[{obs_index}].messages[{msg_index}]"
            if not isinstance(message, dict):
                raise WebSocketAnalysisError(f"{msg_label} must be an object")
            _keys(message, {"direction", "event", "role", "authorization", "size_bytes",
                            "principal", "resource", "resource_id", "test_run_id", "operation"}, msg_label)
            direction = message.get("direction")
            if direction not in ("client_to_server", "server_to_client"):
                raise WebSocketAnalysisError(f"{msg_label}.direction must be client_to_server or server_to_client")
            event = _text(message.get("event"), f"{msg_label}.event", 128)
            if not _EVENT.fullmatch(event):
                raise WebSocketAnalysisError(f"{msg_label}.event contains unsupported characters")
            size = message.get("size_bytes")
            if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_MESSAGE_SIZE:
                raise WebSocketAnalysisError(f"{msg_label}.size_bytes must be between 0 and {MAX_MESSAGE_SIZE}")
            maximum = policy.get("max_message_bytes")
            if maximum is not None and size > maximum:
                oversized_messages += 1
                _finding(findings, "warning", "message-size-exceeds-policy", msg_label,
                         f"Observed message metadata reports {size} bytes, exceeding the configured {maximum}-byte limit.",
                         "Enforce message-size limits server-side and verify behavior with bounded authorized tests.", "medium")

            event_roles = policy.get("event_roles", {})
            # Role allowlists describe client-initiated events. A server-to-client frame is
            # not evaluated against the requesting client's role, avoiding direction-based false positives.
            if direction == "client_to_server" and event in event_roles:
                protected_events += 1
                raw_role = message.get("role")
                authorization = message.get("authorization", "unknown")
                correlation_context = _message_context(
                    message, msg_label, event, raw_role, authorization)
                if authorization not in ("allowed", "denied", "unknown"):
                    raise WebSocketAnalysisError(f"{msg_label}.authorization must be allowed, denied, or unknown")
                if not isinstance(raw_role, str) or not _ROLE.fullmatch(raw_role):
                    _finding(findings, "info", "event-role-unobserved", msg_label,
                             "The role associated with this protected client event was not recorded or was invalid.",
                             "Record the tested role before comparing the event outcome with the allowlist.", "low")
                elif authorization == "unknown":
                    _finding(findings, "info", "event-authorization-unobserved", msg_label,
                             "No usable authorization outcome was recorded for a policy-protected event.",
                             "Record an explicit allow/deny observation for each role and protected event.", "low")
                else:
                    assessed_protected_events += 1
                    role_allowed = raw_role in event_roles[event]
                    mismatch = (authorization == "allowed" and not role_allowed) or (authorization == "denied" and role_allowed)
                    if mismatch:
                        authorization_mismatches += 1
                        _finding(findings, "warning", "event-authorization-policy-mismatch", msg_label,
                                 "The recorded event authorization outcome conflicts with the configured role allowlist.",
                                 "Re-test the role/event pair and inspect server-side authorization enforcement.", "medium",
                                 correlation_context)
                    else:
                        _finding(findings, "info", "event-authorization-observation", msg_label,
                                 "A bounded allow/deny observation was recorded for this protected client event; it is not independent proof.",
                                 "Compare this observation with the same principal, resource, operation, role, and test run in the authorization analysis.",
                                 "low", correlation_context)
            elif "authorization" in message and message["authorization"] not in ("allowed", "denied", "unknown"):
                raise WebSocketAnalysisError(f"{msg_label}.authorization must be allowed, denied, or unknown")

    severity_counts = {level: sum(1 for item in findings if item["severity"] == level)
                       for level in ("error", "warning", "info")}
    summary = {
        "observations": len(observations), "handshakes": handshake_count, "messages": total_messages,
        "protected_event_observations": protected_events,
        "assessed_protected_event_observations": assessed_protected_events,
        "unassessed_protected_event_observations": protected_events - assessed_protected_events,
        "authorization_policy_mismatches": authorization_mismatches,
        "oversized_messages": oversized_messages, "findings": len(findings),
        "by_severity": severity_counts,
    }
    result = {
        "tool": "api-sentinel", "feature": "websocket-intelligence", "analysis": "offline-observation",
        "schema_version": 1, "endpoint_host": endpoint_host, "summary": summary, "findings": findings,
        "status": "review_required" if severity_counts["error"] or severity_counts["warning"] else "static_checks_passed",
        "limitations": [
            "No network connections or WebSocket frames are sent by this analyzer.",
            "Message payloads are not accepted or analyzed; only bounded metadata is supported.",
            "Authentication headers are checked for presence only; credentials are never validated or returned.",
            "Recorded allow/deny outcomes for client-to-server events are observations, not independently reproduced proof of authorization behavior.",
            "Sec-WebSocket-Accept is cryptographically checked only when a paired request_headers capture with one valid Sec-WebSocket-Key is supplied; otherwise it remains an unverified observation.",
        ],
    }
    if baseline_policy is not None:
        drift = compare_websocket_policies(policy, baseline_policy)
        result["policy_drift"] = drift
        drift_summary = drift["summary"]
        if drift_summary["breaking_changes"] or drift_summary["security_regressions"]:
            result["status"] = "review_required"
    return result


def analyze_websocket(path: str, baseline_path: str | None = None) -> dict[str, Any]:
    document = _load(path)
    baseline_policy = _load_policy_baseline(baseline_path) if baseline_path else None
    return analyze_websocket_document(document, baseline_policy)
