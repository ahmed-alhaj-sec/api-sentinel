#!/usr/bin/env python3
"""
API Sentinel - API security research for authorized environments.

Active checks compare API behavior across controlled identities. Offline intelligence
modes analyze local schemas, authentication observations, and authorization matrices.
Findings are evidence-oriented review leads, not proof of a vulnerability.
"""

from __future__ import annotations
import argparse, contextlib, copy, hashlib, hmac, json, math, os, secrets, statistics, sys, time, zlib
import http.client, re, socket, tempfile, threading, traceback
import urllib.error, urllib.request
from dataclasses import dataclass, asdict, field, replace
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit

from graphql_intelligence import analyze_graphql
from api_schema_intelligence import analyze_openapi
from resource_graph import infer_resource_graph, format_graph
from authentication_intelligence import analyze_authentication
from authorization_intelligence import (analyze_authorization_matrix,
                                         compare_authorization_policy_files)
from workflow_intelligence import (analyze_workflow, analyze_workflow_document,
                                   extract_workflow_state, load_workflow_document,
                                   validate_live_workflow_policy)
from state_diff_engine import diff_resource_state
from field_authorization_intelligence import (analyze_field_authorization,
                                               compare_field_authorization_policy_files)
from websocket_intelligence import analyze_websocket, WebSocketAnalysisError
from central_intelligence import (analyze_central_intelligence, render_central_html,
                                   render_central_sarif, validate_provenance_integrity,
                                   create_central_integrity_receipt,
                                   verify_central_integrity_receipt,
                                   refresh_central_provenance_integrity)
from plugin_architecture import PluginError, PluginManager, load_plugin_input
from dashboard import serve_dashboard
from ci_cd_integration import (CIIntegrationError, evaluate_ci_report, load_ci_policy, render_artifact,
                               write_ci_artifact)
from performance_scalability import (PerformanceClock, estimate_matrix_work, enforce_matrix_budget, MAX_MATRIX_CHECKS_LIMIT)
from binary_intelligence import inspect_binary_payload


__version__ = "0.47.68"
OWNER_FIELDS_DEFAULT = ["user_id", "owner_id", "account_id", "customer_id", "created_by", "author_id", "tenant_id"]


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())


def json_shape(value: Any, _depth: int = 0, _max_depth: int = 32) -> Any:
    """Return a bounded structural summary; never recurse through an untrusted JSON tree indefinitely."""
    if _depth >= _max_depth and isinstance(value, (dict, list)):
        return "max-depth"
    if isinstance(value, dict):
        return {k: json_shape(value[k], _depth + 1, _max_depth) for k in sorted(value)}
    if isinstance(value, list):
        return ["list", json_shape(value[0], _depth + 1, _max_depth)] if value else ["list", "empty"]
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    return type(value).__name__


@dataclass
class ResponseFP:
    status: int
    elapsed_ms: float
    size: int
    content_type: str
    entropy: float
    headers: list[str]
    shape: Any
    preview: str
    body: str = ""
    truncated: bool = False
    # Header values needed for safe resource discovery (Location and Link). The plain `headers` list
    # remains the stable, value-free shape used by baseline summaries and reports.
    header_values: dict[str, str] = field(default_factory=dict)
    # Content-inspection metadata only; raw payload bytes are deliberately not retained in reports.
    body_sha256: str = ""
    decoded_size: int = 0
    detected_format: str = ""
    image_dimensions: tuple[int, int] | None = None
    decoded_content_encoding: str = "identity"
    decode_error: str = ""
    # HTTP range responses are valid transport responses but not complete representations.
    # Keep this separate from byte-limit truncation to avoid treating a 206 as a full record.
    partial_response: bool = False
    binary_analysis: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    check: str
    severity: str
    confidence: str
    score: float
    evidence: list[str]
    recommendation: str
    endpoint: str
    method: str
    status: str = "needs_manual_confirmation"
    details: dict[str, Any] | None = None


# --- Exit codes and errors ----------------------------------------------------
#
#   0  clean: nothing confirmed, nothing undetermined, nothing incomplete
#   1  confirmed: a finding at or above --fail-on (default: high)
#   2  configuration problem, or a refused operation (for example a write without --allow-destructive)
#   3  incomplete: setup or an owner's baseline failed, so checks could not run
#   4  transport failure: the target could not be reached, or a connection failed
#   5  internal error (a bug in this tool)
#   6  undetermined: nothing confirmed or incomplete, but some results need human review.
#      The tool declined to decide rather than guess.

EXIT_OK, EXIT_POLICY, EXIT_CONFIG, EXIT_INCOMPLETE = 0, 1, 2, 3
EXIT_TRANSPORT, EXIT_INTERNAL, EXIT_UNDETERMINED = 4, 5, 6


class ScanError(Exception):
    exit_code = EXIT_INTERNAL


class ConfigError(ScanError):
    """Invalid input or configuration. Nothing is sent to the target for this reason."""
    exit_code = EXIT_CONFIG


class DestructiveOperationRefused(ConfigError):
    """A write-capable request was asked for without --allow-destructive. Raised before anything is sent."""


class TransportError(ScanError):
    """The target could not be reached, or a connection failed while a request was in flight."""
    exit_code = EXIT_TRANSPORT


class IdentityVerificationError(ScanError):
    """The configured identity endpoint could not establish distinct authenticated principals."""
    exit_code = EXIT_INCOMPLETE


# Local configuration files are untrusted input. Each loader reads no more than
# limit + 1 bytes, rejecting oversized data before the JSON parser allocates it.
MAX_OPENAPI_CONFIG_BYTES = 16 * 1024 * 1024
MAX_IDENTITIES_FILE_BYTES = 8 * 1024 * 1024
MAX_AUTHORIZATION_POLICY_BYTES = 1 * 1024 * 1024
MAX_POST_ACTIONS_FILE_BYTES = 1 * 1024 * 1024


def _load_bounded_json_object(path: str, max_bytes: int, label: str) -> dict[str, Any]:
    try:
        with Path(path).open("rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError as exc:
        raise ValueError(f"{label} file could not be read ({type(exc).__name__})") from None
    if len(raw) > max_bytes:
        raise ValueError(f"{label} file exceeds the {max_bytes}-byte limit")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=lambda token: (_ for _ in ()).throw(ValueError("non-standard JSON number")),
        )
    except (UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"{label} file is not readable JSON ({type(exc).__name__})") from None
    if not isinstance(value, dict):
        raise ValueError(f"{label} file must contain a JSON object")
    return value


# --- Scope: where requests may go, and where a redirect may lead -----------------------------------------------
#
# Every HTTP request goes through request(), which checks the URL before anything is sent: only http and https are
# used, and with --allow-host only the listed host names are used. A redirect is followed only within the origin
# (scheme, host and port) of the request that was sent, because urllib would otherwise copy the Authorization header
# to whatever host a redirect names. Values read from the environment are redacted from everything the tool prints
# or writes.

_ALLOWED_HOSTS: frozenset[str] | None = None  # from --allow-host, for one cli() run; None means no allowlist
_SECRETS: dict[str, str] = {}  # value read from the environment -> the variable it came from
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _origin(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname:
        return None
    return scheme, parts.hostname, port if port is not None else _DEFAULT_PORTS[scheme]


def same_origin(first: str, second: str) -> bool:
    origin = _origin(first)
    return origin is not None and origin == _origin(second)


def _check_scheme_and_host(url: str) -> None:
    """Refuse a URL before anything is sent: only http and https, and only --allow-host names when it is given."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        raise ConfigError("invalid URL: it cannot be parsed") from None
    if parts.scheme.lower() not in _DEFAULT_PORTS:
        raise ConfigError(f"unsupported URL scheme {parts.scheme!r}: only http:// and https:// URLs are used")
    if not host:
        raise ConfigError("invalid URL: it has no host name")
    if _ALLOWED_HOSTS is not None and host not in _ALLOWED_HOSTS:
        raise ConfigError(f"host {host!r} is not in --allow-host. Nothing was sent to it.")


def _host_name(raw: str) -> str:
    """The host name in one --allow-host value. A scheme, port, path, credentials, a space or an unbracketed IPv6
    address are refused, because the match is on the host name alone."""
    text = raw.strip()
    try:
        parts = urlsplit("//" + text)
        has_port = parts.port is not None
    except ValueError:
        parts, has_port = None, True
    if (parts is None or not parts.hostname or has_port or parts.path or parts.query or parts.fragment
            or parts.username or parts.password or any(ch.isspace() for ch in text)
            or (":" in text and not text.startswith("["))):
        raise ConfigError(f"--allow-host {raw!r}: give a host name only, for example 127.0.0.1 or api.internal "
                          "(no scheme, port, path or credentials; an IPv6 address goes in brackets)")
    return parts.hostname.lower()


def _allowed_hosts(values: list[str] | None) -> frozenset[str] | None:
    """The --allow-host values as a set of host names, or None when no allowlist was given."""
    if not values:
        return None
    return frozenset(_host_name(value) for value in values)

class RequestSafetyStop(ScanError):
    """The configured request budget or scan deadline stopped the run safely."""
    exit_code = EXIT_INCOMPLETE


class RequestBudget:
    """Run-wide request cap, pacing and deadline shared by every HTTP request.

    In stateful mode, ordinary requests stop before the hard cap so cleanup can use the
    reserved tail. Cleanup requests still count against the same hard cap.
    """

    def __init__(self, max_requests: int, rate_limit: float, total_timeout: float,
                 cleanup_reserve: int = 0) -> None:
        self.max_requests = max_requests
        self.rate_limit = rate_limit
        self.total_timeout = total_timeout
        self.cleanup_reserve = cleanup_reserve
        self.started = time.monotonic()
        self.deadline = self.started + total_timeout
        self.next_request_at = self.started
        self.requests_sent = 0
        self.normal_requests = 0
        self.cleanup_requests = 0
        self.stop_reason: str | None = None
        self._lock = threading.Lock()

    def _stop(self, reason: str) -> None:
        self.stop_reason = self.stop_reason or reason
        raise RequestSafetyStop(reason)

    def acquire(self, request_timeout: float, *, cleanup: bool = False) -> float:
        """Reserve one request slot and return its timeout, capped by remaining scan time."""
        with self._lock:
            now = time.monotonic()
            remaining = self.deadline - now
            if remaining <= 0:
                self._stop(f"total scan timeout of {self.total_timeout:g}s reached; stopping before another request")

            normal_limit = self.max_requests - self.cleanup_reserve
            if cleanup:
                if self.requests_sent >= self.max_requests:
                    self._stop("hard request limit reached; cleanup could not send another verification request")
            elif self.requests_sent >= normal_limit:
                if self.cleanup_reserve:
                    self._stop(f"normal request budget reached ({normal_limit}); "
                               f"{self.cleanup_reserve} request slot(s) were reserved for cleanup")
                self._stop(f"maximum request limit reached ({self.max_requests})")

            # Pacing is applied across the whole run, not independently per identity or endpoint.
            wait_for = max(0.0, self.next_request_at - now)
            if wait_for:
                if wait_for >= remaining:
                    self._stop(f"total scan timeout of {self.total_timeout:g}s would expire while rate limiting")
                time.sleep(wait_for)
                now = time.monotonic()
                remaining = self.deadline - now
                if remaining <= 0:
                    self._stop(f"total scan timeout of {self.total_timeout:g}s reached while rate limiting")

            self.requests_sent += 1
            if cleanup:
                self.cleanup_requests += 1
            else:
                self.normal_requests += 1
            self.next_request_at = time.monotonic() + (1.0 / self.rate_limit)
            return min(float(request_timeout), max(0.001, remaining))

    def check_deadline(self) -> None:
        if time.monotonic() >= self.deadline:
            self._stop(f"total scan timeout of {self.total_timeout:g}s reached; partial results must be reviewed")

    def summary(self) -> dict[str, Any]:
        elapsed = max(0.0, time.monotonic() - self.started)
        return {
            "requests_sent": self.requests_sent,
            "max_requests": self.max_requests,
            "remaining_requests": max(0, self.max_requests - self.requests_sent),
            "normal_requests": self.normal_requests,
            "cleanup_requests": self.cleanup_requests,
            "cleanup_reserve": self.cleanup_reserve,
            "rate_limit_per_second": self.rate_limit,
            "total_timeout_seconds": self.total_timeout,
            "elapsed_seconds": round(elapsed, 3),
            "deadline_reached": elapsed >= self.total_timeout,
            "stop_reason": self.stop_reason,
        }



class _SameOriginRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to the origin of the request that was sent. Any other redirect is not followed: the 3xx
    response is returned as the response, and nothing is sent to the location it names."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not same_origin(req.full_url, newurl):
            return None
        # A redirect causes a second HTTP request. Count and pace it independently so the
        # global request budget reflects actual outbound traffic, not only logical calls.
        cleanup = bool(getattr(req, "_api_sentinel_cleanup", False))
        if _REQUEST_BUDGET is not None:
            # urllib reuses req.timeout when it opens the redirected request. Update it to
            # the *remaining* deadline so a redirect cannot inherit a stale longer timeout.
            prior_timeout = float(getattr(req, "timeout", 15.0))
            req.timeout = _REQUEST_BUDGET.acquire(prior_timeout, cleanup=cleanup)
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            setattr(redirected, "_api_sentinel_cleanup", cleanup)
        return redirected


_OPENER = urllib.request.build_opener(_SameOriginRedirects)
_REQUEST_BUDGET: RequestBudget | None = None  # installed for one CLI run; direct library calls remain unmetered
_RUN_PERFORMANCE_CLOCK: PerformanceClock | None = None
_MATRIX_WORK_ESTIMATE: dict[str, int] = {}
_REQUEST_CLEANUP_FINDINGS: list[Finding] = []  # retained if a safety stop interrupts the stateful flow


_SENSITIVE_FIELD_NAMES = {
    "authorization", "proxyauthorization", "cookie", "setcookie", "password", "passwd", "pwd",
    "secret", "clientsecret", "clientidsecret", "token", "accesstoken", "refreshtoken", "idtoken",
    "apikey", "accesskey", "credential", "credentials", "session", "sessionid", "privatekey",
    "authorizationheader", "requestauthorization", "responseauthorization", "cookieheader",
    "requestcookie", "sessioncookie", "bearertoken", "tokenvalue", "tokentext", "passwordhash",
}
_SENSITIVE_QUERY_NAME = re.compile(
    r"^(?:access[_-]?token|refresh[_-]?token|id[_-]?token|private[_-]?token|bearer|jwt|token|"
    r"api[_-]?key|x[_-]?api[_-]?key|access[_-]?key|client[_-]?secret|secret|password|passwd|pwd|"
    r"credential|credentials|authorization|auth|session|sessionid|cookie|code|signature|sig|"
    r"x-amz-(?:security-token|credential|signature))$", re.I)
_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"']+", re.I)
_QUERY_ASSIGNMENT = re.compile(
    r"(?i)(?P<prefix>(?:[?&#;]|\b)[\"']?(?:access[_-]?token|refresh[_-]?token|id[_-]?token|token|"
    r"api[_-]?key|access[_-]?key|client[_-]?secret|secret|password|passwd|pwd|credential|"
    r"authorization|auth|session(?:id)?|cookie)[\"']?\s*[:=]\s*)"
    r"(?P<quote>[\"']?)(?P<value>[^&\s#;,\"'<>}]+)(?P=quote)")
# Keep output-boundary redaction aligned with Central Intelligence. These patterns
# catch common opaque key families and compact JWTs even when diagnostics omit labels.
_OPAQUE_CREDENTIAL = re.compile(
    r"(?i)\b(?:sk-(?:live|test|proj)-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"sk-[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|ya29\.[A-Za-z0-9_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{30,})\b")
_JWT_CREDENTIAL = re.compile(r"\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")


def _masker() -> re.Pattern[str] | None:
    if not _SECRETS:
        return None
    return re.compile("|".join(re.escape(value) for value in sorted(_SECRETS, key=len, reverse=True)))


def _mask(text: str, pattern: re.Pattern[str]) -> str:
    return pattern.sub(lambda match: f"[redacted:{_SECRETS[match.group(0)]}]", text)


def _sensitive_field(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    compact = re.sub(r"[^a-z0-9]", "", name.lower())
    return (compact in _SENSITIVE_FIELD_NAMES or compact.endswith(("password", "passwd", "secret",
            "token", "apikey", "accesskey", "credential", "cookie")))


def _redact_url(raw_url: str) -> str:
    try:
        split = urlsplit(raw_url)
        if not split.scheme or not split.netloc:
            return raw_url
        changed = False
        netloc = split.netloc
        if split.username is not None or split.password is not None:
            netloc = split.netloc.rsplit("@", 1)[-1]
            changed = True
        query = split.query
        if query:
            pairs = parse_qsl(query, keep_blank_values=True)
            sanitized = [(key, "[REDACTED]" if _SENSITIVE_QUERY_NAME.fullmatch(key) else value)
                         for key, value in pairs]
            if any(original != cleaned for original, cleaned in zip(pairs, sanitized)):
                query = urlencode(sanitized, doseq=True)
                changed = True
        fragment = split.fragment
        if "=" in fragment:
            pairs = parse_qsl(fragment.lstrip("?"), keep_blank_values=True)
            sanitized = [(key, "[REDACTED]" if _SENSITIVE_QUERY_NAME.fullmatch(key) else value)
                         for key, value in pairs]
            if any(original != cleaned for original, cleaned in zip(pairs, sanitized)):
                fragment = urlencode(sanitized, doseq=True)
                changed = True
        return urlunsplit((split.scheme, netloc, split.path, query, fragment)) if changed else raw_url
    except (ValueError, UnicodeError):
        return raw_url


def _sanitize_sensitive_text(text: str) -> str:
    # Parse URLs first to remove URL user-info and credential-like query values.
    def replace_url(match: re.Match[str]) -> str:
        raw = match.group(0)
        suffix = ""
        while raw and raw[-1] in ".,);]":
            suffix = raw[-1] + suffix
            raw = raw[:-1]
        return _redact_url(raw) + suffix
    text = _URL_IN_TEXT.sub(replace_url, text)
    # Also cover query-style key=value material embedded in evidence or diagnostics.
    text = _QUERY_ASSIGNMENT.sub(lambda match: match.group("prefix") + match.group("quote") + "[REDACTED]" + match.group("quote"), text)
    text = _OPAQUE_CREDENTIAL.sub("[REDACTED]", text)
    text = _JWT_CREDENTIAL.sub("[REDACTED]", text)
    return text


def redact_text(text: str) -> str:
    """Redact URL credentials, sensitive query assignments, and environment-backed values."""
    text = _sanitize_sensitive_text(str(text))
    pattern = _masker()
    return text if pattern is None else _mask(text, pattern)


def redact(value: Any) -> Any:
    """Return a recursively scrubbed copy suitable for reports and other serialized output.

    Credential-named fields are removed regardless of whether their values came from the environment.
    URL user-info and credential-like query values are scrubbed inside arbitrary text fields as well.
    """
    pattern = _masker()

    def walk(node: Any, parent_key: str | None = None) -> Any:
        if isinstance(node, str):
            cleaned = _sanitize_sensitive_text(node)
            return cleaned if pattern is None else _mask(cleaned, pattern)
        if isinstance(node, dict):
            result = {}
            engine_label_containers = {
                "engine_context", "engine_outcomes", "engine_summaries", "source_reports"
            }
            engine_names = {
                "authentication", "authorization", "field_authorization", "workflow",
                "api_schema", "graphql", "websocket",
            }
            aggregate_label_containers = {
                "finding_categories", "finding_severities", "finding_statuses",
            }
            for key, item in node.items():
                # These four Central Intelligence mappings use analyzer names as
                # dictionary keys. `authorization` is an engine label here, not an
                # Authorization header or credential field. Keep the label while
                # continuing to redact actual `authorization` fields everywhere else.
                is_engine_label = (parent_key in engine_label_containers
                                   and isinstance(key, str) and key in engine_names)
                is_aggregate_label = (parent_key in aggregate_label_containers
                                      and type(item) in (int, float))
                if _sensitive_field(key) and not (is_engine_label or is_aggregate_label):
                    result[walk(key)] = "[REDACTED]"
                else:
                    result[walk(key)] = walk(item, key if isinstance(key, str) else None)
            return result
        if isinstance(node, list):
            return [walk(item) for item in node]
        if isinstance(node, tuple):
            return tuple(walk(item) for item in node)
        return node
    return walk(value)


class _RedactingStream:
    """Passes everything written through redact_text. cli() puts it in front of stdout and stderr for one run, so no
    console line shows an environment value, whichever message it comes from."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream

    def write(self, text: str) -> int:
        return self._stream.write(redact_text(text))

    def write_pre_redacted(self, text: str) -> int:
        """Write structured output that has already passed through ``redact``."""
        return self._stream.write(text)

    def flush(self) -> None:
        self._stream.flush()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB; wire and decoded response caps.
MAX_RESPONSE_BYTES_LIMIT = 16 * 1024 * 1024  # hard upper bound, even when configured by the operator.
MAX_REQUEST_BODY_BYTES = 16 * 1024 * 1024  # hard outbound body cap for CLI and library callers.
_MAX_RESPONSE_BYTES = MAX_RESPONSE_BYTES


def _read_bounded(stream: Any, limit: int, deadline: float | None = None) -> tuple[bytes, bool]:
    """Read at most limit + 1 bytes in deadline-aware chunks, without buffering an unbounded response."""
    chunks: list[bytes] = []
    total = 0
    # Chunked reads let us check the wall-clock deadline between portions of a response.
    while total < limit + 1:
        if deadline is not None and time.monotonic() >= deadline:
            raise RequestSafetyStop("total scan timeout reached while reading a response")
        try:
            chunk = stream.read(min(64 * 1024, limit + 1 - total))
        except (TimeoutError, socket.timeout):
            if deadline is not None and time.monotonic() >= deadline:
                raise RequestSafetyStop("total scan timeout reached while reading a response") from None
            raise
        if not chunk:
            break
        if not isinstance(chunk, bytes):
            chunk = bytes(chunk)
        chunks.append(chunk)
        total += len(chunk)
    raw = b"".join(chunks)
    return raw[:limit], total > limit


def _decompress_bounded(raw: bytes, encoding: str, limit: int) -> tuple[bytes, bool, str]:
    """Decode one supported HTTP content-encoding without allowing an expansion bomb."""
    encodings = [part.strip().lower() for part in (encoding or "identity").split(",") if part.strip()]
    if not encodings or encodings == ["identity"]:
        return raw[:limit], len(raw) > limit, ""
    if len(encodings) != 1 or encodings[0] not in ("gzip", "x-gzip", "deflate"):
        return b"", False, "unsupported content-encoding: " + ", ".join(encodings)
    coding = encodings[0]
    window = (zlib.MAX_WBITS | 16) if coding in ("gzip", "x-gzip") else zlib.MAX_WBITS

    def decode(wbits: int) -> tuple[bytes, bool, str]:
        decoder = zlib.decompressobj(wbits)
        output = decoder.decompress(raw, limit + 1)
        if len(output) > limit or decoder.unconsumed_tail:
            return output[:limit], True, "decompressed response exceeded the configured body limit"
        tail = decoder.flush(max(1, limit + 1 - len(output)))
        if len(output) + len(tail) > limit:
            return (output + tail)[:limit], True, "decompressed response exceeded the configured body limit"
        output += tail
        if not decoder.eof:
            return output, True, "compressed response ended before the encoding stream was complete"
        return output, False, ""

    try:
        return decode(window)
    except zlib.error as exc:
        # Some servers still send raw DEFLATE despite the HTTP specification's zlib wrapper.
        if coding == "deflate":
            try:
                return decode(-zlib.MAX_WBITS)
            except zlib.error as raw_exc:
                return b"", False, f"invalid deflate response: {raw_exc}"
        return b"", False, f"invalid {coding} response: {exc}"


def _sniff_binary_format(raw: bytes) -> tuple[str, tuple[int, int] | None]:
    """Recognise common file signatures using a small prefix; never decompress or parse file contents."""
    if raw.startswith(b"%PDF-"):
        return "pdf", None
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        dims = None
        if len(raw) >= 24 and raw[12:16] == b"IHDR":
            width, height = int.from_bytes(raw[16:20], "big"), int.from_bytes(raw[20:24], "big")
            if width and height and width <= 100000 and height <= 100000:
                dims = (width, height)
        return "png", dims
    if raw.startswith((b"GIF87a", b"GIF89a")):
        width = int.from_bytes(raw[6:8], "little") if len(raw) >= 10 else 0
        height = int.from_bytes(raw[8:10], "little") if len(raw) >= 10 else 0
        dims = (width, height) if 0 < width <= 100000 and 0 < height <= 100000 else None
        return "gif", dims
    if raw.startswith(b"\xff\xd8\xff"):
        return "jpeg", None
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        dims = None
        if len(raw) >= 30 and raw[12:16] == b"VP8X":
            width = 1 + int.from_bytes(raw[24:27], "little")
            height = 1 + int.from_bytes(raw[27:30], "little")
            if width <= 100000 and height <= 100000:
                dims = (width, height)
        return "webp", dims
    if raw.startswith(b"BM"):
        dims = None
        if len(raw) >= 26:
            width = int.from_bytes(raw[18:22], "little", signed=True)
            height = abs(int.from_bytes(raw[22:26], "little", signed=True))
            if 0 < width <= 100000 and 0 < height <= 100000:
                dims = (width, height)
        return "bmp", dims
    if raw.startswith((b"II*\x00", b"MM\x00*")):
        return "tiff", None
    if raw.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip", None
    if raw.startswith(b"\x1f\x8b"):
        return "gzip", None
    if raw.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z", None
    if raw.startswith(b"Rar!\x1a\x07"):
        return "rar", None
    if raw.startswith(b"BZh"):
        return "bzip2", None
    if raw.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd", None
    if len(raw) >= 262 and raw[257:262] == b"ustar":
        return "tar", None
    if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole", None
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] in (b"WAVE", b"AVI "):
        return ("wav" if raw[8:12] == b"WAVE" else "avi"), None
    if raw.startswith(b"fLaC"):
        return "flac", None
    if raw.startswith(b"OggS"):
        return "ogg", None
    if raw.startswith(b"\x1a\x45\xdf\xa3"):
        return "webm", None
    if len(raw) >= 12 and raw[4:8] == b"ftyp":
        return "mp4", None
    if raw.startswith(b"ID3") or (len(raw) >= 2 and raw[0] == 0xFF and (raw[1] & 0xE0) == 0xE0):
        return "mp3", None
    return "", None


def _mime_format(content_type: str) -> str:
    ctype = (content_type or "").lower().split(";", 1)[0].strip()
    if ctype == "application/pdf": return "pdf"
    if ctype in ("image/jpeg", "image/jpg"): return "jpeg"
    if ctype in ("image/png", "image/gif", "image/webp", "image/bmp", "image/tiff", "image/svg+xml"):
        return ctype.split("/", 1)[1].replace("svg+xml", "svg")
    if ctype in ("application/zip", "application/x-zip-compressed"): return "zip"
    if ctype in ("application/gzip", "application/x-gzip"): return "gzip"
    if ctype in ("application/x-7z-compressed",): return "7z"
    if ctype in ("application/vnd.rar", "application/x-rar-compressed"): return "rar"
    if ctype in ("application/x-tar",): return "tar"
    if ctype in ("application/x-bzip2", "application/bzip2"): return "bzip2"
    if ctype in ("application/zstd", "application/x-zstd"): return "zstd"
    if ctype.startswith("audio/"): return ctype.split("/", 1)[1]
    if ctype.startswith("video/"): return ctype.split("/", 1)[1]
    if ctype in ("application/msword", "application/vnd.ms-excel", "application/vnd.ms-powerpoint",
                 "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                 "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                 "application/vnd.openxmlformats-officedocument.presentationml.presentation"):
        return "office"
    return ""


def request(method: str, url: str, headers: dict[str, str] | None = None,
            data: bytes | None = None, timeout: float = 15,
            max_response_bytes: int | None = None, *, _cleanup: bool = False) -> ResponseFP:
    headers = headers or {}
    if data is not None and not isinstance(data, bytes):
        raise ConfigError("request data must be bytes or None")
    if data is not None and len(data) > MAX_REQUEST_BODY_BYTES:
        raise ConfigError(
            f"request body exceeds the hard limit of {MAX_REQUEST_BODY_BYTES} bytes"
        )
    if max_response_bytes is None:
        max_response_bytes = _MAX_RESPONSE_BYTES
    method = method.upper()
    if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ConfigError("timeout must be a finite number greater than zero")
    if (not isinstance(max_response_bytes, int) or isinstance(max_response_bytes, bool)
            or not 1 <= max_response_bytes <= MAX_RESPONSE_BYTES_LIMIT):
        raise ConfigError(f"max_response_bytes must be between 1 and {MAX_RESPONSE_BYTES_LIMIT}")
    _check_scheme_and_host(url)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    setattr(req, "_api_sentinel_cleanup", _cleanup)
    effective_timeout = (_REQUEST_BUDGET.acquire(timeout, cleanup=_cleanup)
                         if _REQUEST_BUDGET is not None else float(timeout))
    started = time.perf_counter()
    try:
        deadline = _REQUEST_BUDGET.deadline if _REQUEST_BUDGET is not None else None
        with _OPENER.open(req, timeout=effective_timeout) as r:
            body, truncated = _read_bounded(r, max_response_bytes, deadline=deadline)
            status = r.status
            response_headers = [k.lower() for k in r.headers.keys()]
            header_values = {k.lower(): v for k, v in r.headers.items()}
            link_values = r.headers.get_all("Link") if hasattr(r.headers, "get_all") else None
            if link_values:
                header_values["link"] = ", ".join(link_values)
            content_type = r.headers.get("Content-Type", "")
            content_encoding = r.headers.get("Content-Encoding", "identity")
    except urllib.error.HTTPError as e:
        try:
            deadline = _REQUEST_BUDGET.deadline if _REQUEST_BUDGET is not None else None
            body, truncated = _read_bounded(e, max_response_bytes, deadline=deadline)
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError(f"{method} {url}: connection failed while reading the error response: {exc}") from None
        status = e.code
        response_headers = [k.lower() for k in e.headers.keys()]
        header_values = {k.lower(): v for k, v in e.headers.items()}
        link_values = e.headers.get_all("Link") if hasattr(e.headers, "get_all") else None
        if link_values:
            header_values["link"] = ", ".join(link_values)
        content_type = e.headers.get("Content-Type", "")
        content_encoding = e.headers.get("Content-Encoding", "identity")
    except ValueError as exc:  # e.g. "unknown url type": the URL itself is wrong
        raise ConfigError(f"invalid URL {url!r}: {exc}") from None
    except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        if _REQUEST_BUDGET is not None and time.monotonic() >= _REQUEST_BUDGET.deadline:
            _REQUEST_BUDGET._stop("total scan timeout reached while waiting for an HTTP response")
        raise TransportError(f"{method} {url} failed: {exc}") from None
    if _REQUEST_BUDGET is not None:
        _REQUEST_BUDGET.check_deadline()
    elapsed = (time.perf_counter() - started) * 1000
    wire_size = len(body)
    decoded, decoded_truncated, decode_error = _decompress_bounded(body, content_encoding, max_response_bytes)
    truncated = truncated or decoded_truncated
    # For unsupported or malformed encodings, retain only a replacement-decoded preview of the bounded wire body;
    # do not parse or compare it as if it were the decoded representation.
    inspected = decoded if not decode_error else body[:max_response_bytes]
    text = inspected.decode("utf-8", errors="replace")
    parsed = None
    if not truncated and not decode_error and "json" in content_type.lower():
        try:
            parsed = json.loads(text)
        except (json.JSONDecodeError, RecursionError):
            parsed = None
    signature, image_dimensions = _sniff_binary_format(inspected)
    detected_format = signature or _mime_format(content_type)
    media_type = (content_type or "").lower().split(";", 1)[0].strip()
    partial_response = (
        status == 206
        or "content-range" in header_values
        or media_type == "multipart/byteranges"
    )
    binary_analysis = inspect_binary_payload(
        inspected, detected_format, complete=not truncated and not partial_response and not decode_error,
        truncated=truncated, partial=partial_response,
    )
    if image_dimensions is None and binary_analysis.get("image_dimensions"):
        dimensions = binary_analysis["image_dimensions"]
        image_dimensions = (int(dimensions[0]), int(dimensions[1]))
    return ResponseFP(
        status=status,
        elapsed_ms=elapsed,
        size=wire_size,
        content_type=content_type,
        entropy=entropy(inspected),
        headers=response_headers,
        shape=json_shape(parsed) if parsed is not None else None,
        preview=text[:240] + (" [truncated]" if truncated else ""),
        body=text,
        truncated=truncated,
        header_values=header_values,
        body_sha256=hashlib.sha256(inspected).hexdigest() if inspected and not decode_error else "",
        decoded_size=len(inspected),
        detected_format=detected_format,
        image_dimensions=image_dimensions,
        decoded_content_encoding=content_encoding or "identity",
        decode_error=decode_error,
        partial_response=partial_response,
        binary_analysis=binary_analysis,
    )


def summarize(samples: list[ResponseFP]) -> dict[str, Any]:
    times = [x.elapsed_ms for x in samples]
    sizes = [x.size for x in samples]
    ents = [x.entropy for x in samples]
    return {
        "samples": len(samples),
        "time_ms": {"mean": statistics.mean(times), "stdev": statistics.stdev(times) if len(times) > 1 else 0},
        "size": {"mean": statistics.mean(sizes), "stdev": statistics.stdev(sizes) if len(sizes) > 1 else 0},
        "entropy": {"mean": statistics.mean(ents), "stdev": statistics.stdev(ents) if len(ents) > 1 else 0},
        "statuses": sorted(set(x.status for x in samples)),
        "headers": sorted(set(h for x in samples for h in x.headers)),
        "shapes": [x.shape for x in samples],
    }


def z(value: float, mean: float, stdev: float) -> float:
    return abs(value - mean) / stdev if stdev > 1e-9 else 0.0


def anomaly_score(base: dict[str, Any], fp: ResponseFP) -> tuple[float, list[str]]:
    score = 0.0
    evidence = []
    tz = z(fp.elapsed_ms, base["time_ms"]["mean"], base["time_ms"]["stdev"])
    sz = z(fp.size, base["size"]["mean"], base["size"]["stdev"])
    ez = z(fp.entropy, base["entropy"]["mean"], base["entropy"]["stdev"])
    if tz >= 3:
        score += 25; evidence.append(f"latency is {tz:.1f}σ from baseline")
    if sz >= 3 or (base["size"]["mean"] and abs(fp.size-base["size"]["mean"])/base["size"]["mean"] >= .75):
        score += 25; evidence.append(f"response size changed sharply ({fp.size} bytes)")
    if ez >= 3:
        score += 15; evidence.append(f"body entropy is {ez:.1f}σ from baseline")
    if fp.status not in base["statuses"]:
        score += 20; evidence.append(f"unexpected HTTP status {fp.status}")
    extra = sorted(set(fp.headers) - set(base["headers"]))
    missing = sorted(set(base["headers"]) - set(fp.headers))
    if extra:
        score += 10; evidence.append("new response headers: " + ", ".join(extra[:8]))
    if missing:
        score += 5; evidence.append("missing common headers: " + ", ".join(missing[:8]))
    if fp.shape is not None and base["shapes"] and fp.shape not in base["shapes"]:
        score += 20; evidence.append("JSON response shape differs from baseline")
    return min(score, 100), evidence


def load_openapi(path: str) -> dict[str, Any]:
    # JSON is dependency-free. YAML can be added later without changing the
    # scanning engine. Bound untrusted input before parsing it.
    doc = _load_bounded_json_object(path, MAX_OPENAPI_CONFIG_BYTES, "OpenAPI")
    if doc.get("openapi") or doc.get("swagger"):
        return doc
    raise ValueError("Input is not a valid OpenAPI/Swagger JSON document")


def discover_paths(doc: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for path, item in doc.get("paths", {}).items():
        if not isinstance(item, dict):
            continue
        for method, operation in item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"}:
                continue
            op = operation if isinstance(operation, dict) else {}
            out.append({
                "path": path,
                "method": method.upper(),
                "operation_id": op.get("operationId", ""),
                "summary": op.get("summary", ""),
            })
    return out


@dataclass
class Identity:
    name: str
    headers: dict[str, str]
    owns: list[str]
    # Values for {name} placeholders in the URL template, e.g. {"user_id": "42"} for /users/{user_id}/orders/{id}.
    params: dict[str, str] = field(default_factory=dict)
    # Optional declared ownership values, e.g. {"user_id": 42}. A record that contradicts them is undetermined.
    owner_values: dict[str, Any] = field(default_factory=dict)
    # Expected authenticated subject returned by the optional identity-verification endpoint.
    principal_id: str | int | None = None
    principal_owner_field: str | None = None
    # Optional application roles used by the explicit authorization policy.
    roles: list[str] = field(default_factory=list)
    # Explicit resource-scope values, keyed by the corresponding resource JSON field name.
    scope_values: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AuthorizationPolicy:
    """Explicit, read-only access rules for one resource representation.

    The policy deliberately supports only rules that can be checked against the owner's own JSON record and
    identity metadata. Anything that needs hidden application context remains undetermined.
    """

    owner_field: str
    public_field: str | None = None
    public_values: tuple[Any, ...] = ()
    shared_with_field: str | None = None
    read_any_roles: tuple[str, ...] = ()
    scope_field: str | None = None
    version: int = 1

    def summary(self) -> dict[str, Any]:
        return {
            "status": "loaded",
            "version": self.version,
            "owner_field": self.owner_field,
            "public_field": self.public_field,
            "public_values": list(self.public_values),
            "shared_with_field": self.shared_with_field,
            "read_any_roles": list(self.read_any_roles),
            "scope_field": self.scope_field,
            "scope": "read-only authorization matrix; stateful write checks are not governed by this policy",
        }


_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env(value: str, where: str) -> str:
    """Replace each ${NAME} with the environment's value. An unset or empty variable is a configuration error that
    names the variable and never prints a value."""

    def substitute(match: re.Match[str]) -> str:
        name = match.group(1)
        from_env = os.environ.get(name, "")
        if not from_env:
            raise ConfigError(f"{where} refers to ${{{name}}}, which is not set (or is empty) in the environment")
        _SECRETS.setdefault(from_env, name)
        return from_env

    return _ENV_REF.sub(substitute, value)


def load_identities(path: str) -> list[Identity]:
    try:
        doc = _load_bounded_json_object(path, MAX_IDENTITIES_FILE_BYTES, "identities")
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    items = doc.get("identities") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        raise ConfigError("identities file must contain an 'identities' list")
    out: list[Identity] = []
    seen_names: set[str] = set()
    seen_header_fingerprints: dict[bytes, str] = {}
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise ConfigError(f"identity #{index + 1} must be a JSON object")
        name_value = item.get("name")
        raw_headers = item.get("headers", {})
        params = item.get("params", {})
        owner_values = item.get("owner_values", {})
        scope_values = item.get("scope_values", {})
        owns = item.get("owns", [])
        principal_value = item.get("principal_id")
        raw_roles = item.get("roles", [])
        if not isinstance(name_value, str) or not name_value.strip():
            raise ConfigError(f"identity #{index + 1} needs a non-empty string 'name'")
        name = name_value.strip()
        if name in seen_names:
            raise ConfigError(f"duplicate identity name {name!r}")
        if (not isinstance(raw_headers, dict) or not isinstance(params, dict) or
                not isinstance(owner_values, dict) or not isinstance(scope_values, dict)):
            raise ConfigError(f"identity {name!r}: 'headers', 'params', 'owner_values' and 'scope_values' "
                              "must be JSON objects")
        if not isinstance(owns, list) or any(not isinstance(x, (str, int)) or isinstance(x, bool) for x in owns):
            raise ConfigError(f"identity {name!r}: 'owns' must be a list of string or integer resource ids")
        if (not isinstance(raw_roles, list) or
                any(not isinstance(role, str) or not role.strip() for role in raw_roles)):
            raise ConfigError(f"identity {name!r}: 'roles' must be a list of non-empty strings")
        roles = [role.strip().lower() for role in raw_roles]
        if len(set(roles)) != len(roles):
            raise ConfigError(f"identity {name!r}: 'roles' must not contain duplicates")
        normalized_scope_values: dict[str, Any] = {}
        for scope_name, scope_value in scope_values.items():
            if (not isinstance(scope_name, str) or not scope_name.strip() or
                    scope_value is None or isinstance(scope_value, (dict, list, bool)) or
                    not isinstance(scope_value, (str, int, float)) or
                    (isinstance(scope_value, str) and not scope_value.strip())):
                raise ConfigError(f"identity {name!r}: scope_values must map non-empty field names to "
                                  "non-empty string or numeric scalar values")
            normalized_scope_name = scope_name.strip()
            if normalized_scope_name in normalized_scope_values:
                raise ConfigError(f"identity {name!r}: scope_values contains duplicate field names after trimming")
            normalized_scope_values[normalized_scope_name] = (
                _expand_env(scope_value, f"identity {name!r} scope_values.{scope_name}")
                if isinstance(scope_value, str) else scope_value
            )
        headers: dict[str, str] = {}
        for key, value in raw_headers.items():
            if not isinstance(key, str) or not key.strip() or not isinstance(value, (str, int, float)):
                raise ConfigError(f"identity {name!r}: header names must be non-empty strings and values must be scalar")
            headers[key.strip()] = _expand_env(str(value), f"identity {name!r} header {key!r}")
        normalized_headers = {k.lower(): v for k, v in headers.items()}
        # Keep only a digest in the index so credential values are not duplicated in
        # an auxiliary set. This replaces repeated pairwise scans with O(1) lookups.
        header_material = json.dumps(sorted(normalized_headers.items()), ensure_ascii=True,
                                     separators=(",", ":")).encode("utf-8")
        header_fingerprint = hashlib.sha256(header_material).digest()
        previous_name = seen_header_fingerprints.get(header_fingerprint)
        if previous_name is not None:
            raise ConfigError(f"identities {previous_name!r} and {name!r} have identical headers; "
                              "cross-identity checks require distinct credentials")
        if principal_value is not None and (not isinstance(principal_value, (str, int))
                                            or isinstance(principal_value, bool)
                                            or not str(principal_value).strip()):
            raise ConfigError(f"identity {name!r}: 'principal_id' must be a non-empty string or integer")
        principal_id = (_expand_env(principal_value, f"identity {name!r} principal_id")
                        if isinstance(principal_value, str) else principal_value)
        seen_names.add(name)
        seen_header_fingerprints[header_fingerprint] = name
        out.append(Identity(
            name=name,
            headers=headers,
            owns=[str(x) for x in owns],
            params={str(k): _expand_env(str(v), f"identity {name!r} param {k!r}") for k, v in params.items()},
            owner_values={k: (_expand_env(v, f"identity {name!r} owner_values {k!r}") if isinstance(v, str) else v)
                          for k, v in owner_values.items()},
            principal_id=principal_id,
            roles=roles,
            scope_values=normalized_scope_values,
        ))
    if len(out) < 2:
        raise ConfigError("identities file needs at least two identities to run cross-account checks")
    return out


def load_authorization_policy(path: str, identities: list[Identity]) -> AuthorizationPolicy:
    """Load and strictly validate an explicit policy for read authorization checks."""
    try:
        doc = _load_bounded_json_object(path, MAX_AUTHORIZATION_POLICY_BYTES, "authorization policy")
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    if not isinstance(doc, dict) or type(doc.get("version")) is not int or doc.get("version") != 1:
        raise ConfigError("authorization policy must be a JSON object with version: 1")
    resource = doc.get("resource")
    if not isinstance(resource, dict):
        raise ConfigError("authorization policy needs a 'resource' object")

    def field_name(key: str, required: bool = False) -> str | None:
        value = resource.get(key)
        if value is None and not required:
            return None
        if not isinstance(value, str) or not value.strip() or "." in value:
            raise ConfigError(f"authorization policy resource.{key} must be a single non-empty JSON field name")
        return value.strip()

    owner_field = field_name("owner_field", required=True)
    public_field = field_name("public_field")
    shared_with_field = field_name("shared_with_field")
    scope_field = field_name("scope_field")
    public_values = resource.get("public_values", [])
    read_any_roles = resource.get("read_any_roles", [])
    if not isinstance(public_values, list) or any(
            value is None or isinstance(value, (dict, list)) for value in public_values):
        raise ConfigError("authorization policy resource.public_values must be a list of scalar JSON values")
    if public_values and not public_field:
        raise ConfigError("authorization policy public_values requires resource.public_field")
    if not isinstance(read_any_roles, list) or any(not isinstance(role, str) or not role.strip()
                                                   for role in read_any_roles):
        raise ConfigError("authorization policy resource.read_any_roles must be a list of non-empty role names")
    normalized_roles = [role.strip().lower() for role in read_any_roles]
    if len(set(normalized_roles)) != len(normalized_roles):
        raise ConfigError("authorization policy resource.read_any_roles must not contain duplicates")
    if shared_with_field:
        # A shared-with field is expected to contain authenticated principal IDs, not display names.
        missing = [identity.name for identity in identities if identity.principal_id is None]
        if missing:
            raise ConfigError("authorization policy shared_with_field needs principal_id for every identity: "
                              + ", ".join(missing))
    if scope_field:
        missing_scope = [identity.name for identity in identities
                         if scope_field not in identity.scope_values]
        if missing_scope:
            raise ConfigError(f"authorization policy scope_field {scope_field!r} needs a matching "
                              "scope_values entry for every identity: " + ", ".join(missing_scope))
    missing_principals = [identity.name for identity in identities if identity.principal_id is None]
    if missing_principals:
        raise ConfigError("authorization policy needs principal_id for every identity: "
                          + ", ".join(missing_principals))
    return AuthorizationPolicy(
        owner_field=owner_field,
        public_field=public_field,
        public_values=tuple(public_values),
        shared_with_field=shared_with_field,
        read_any_roles=tuple(normalized_roles),
        scope_field=scope_field,
    )


# --- POST sub-actions (0.11.0) ---------------------------------------------------------------------------------
#
# A POST sub-action is an operation on the resource itself, such as /orders/{id}/cancel, declared by the operator in an
# actions file. The stateful flow sends each declared action once, as a non-owner, on a resource that the first identity
# created. Its effect is judged by the owner's own record: the values in 'expect' must show there after the request, and
# must not have shown there before it. The status code of the request is never the evidence.

_ACTION_KEYS = ("name", "url", "body", "expect", "protected_response_fields", "async_operation")
_ACTION_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_ACTION_FIELD_PATH = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")


@dataclass(frozen=True)
class AsyncOperationPolicy:
    """Bounded polling policy for a 202 operation resource advertised by Location."""
    status_field: str
    pending_values: tuple[str, ...]
    success_values: tuple[str, ...]
    failure_values: tuple[str, ...]
    max_polls: int = 5
    interval_seconds: float = 0.2


@dataclass
class PostAction:
    name: str
    url: str                # a template with {id}; other {names} are filled from identity params, as for --url
    body: dict[str, Any]    # the JSON object sent with the POST
    expect: dict[str, Any]  # the owner's record shows these values once the action has taken effect
    protected_response_fields: tuple[str, ...] = ()  # dotted fields compared with the owner's pre-action snapshot
    async_operation: AsyncOperationPolicy | None = None


def _load_async_operation_policy(value: Any, action_name: str) -> AsyncOperationPolicy:
    label = f"action {action_name!r}: async_operation"
    allowed = {"status_field", "pending_values", "success_values", "failure_values",
               "max_polls", "interval_seconds"}
    if not isinstance(value, dict):
        raise ConfigError(f"{label} must be a JSON object")
    unknown = sorted(set(value) - allowed)
    missing = sorted(allowed - set(value))
    if unknown or missing:
        pieces = []
        if unknown:
            pieces.append("unknown key(s): " + ", ".join(unknown))
        if missing:
            pieces.append("missing key(s): " + ", ".join(missing))
        raise ConfigError(f"{label} " + "; ".join(pieces))
    status_field = value.get("status_field")
    if (not isinstance(status_field, str) or len(status_field) > 256
            or len(status_field.split(".")) > 8 or not _ACTION_FIELD_PATH.fullmatch(status_field)):
        raise ConfigError(f"{label}.status_field must be a dotted JSON field path of at most 8 segments, "
                          "e.g. operation.status")

    parsed: dict[str, tuple[str, ...]] = {}
    for key in ("pending_values", "success_values", "failure_values"):
        raw = value.get(key)
        if not isinstance(raw, list) or not 1 <= len(raw) <= 8:
            raise ConfigError(f"{label}.{key} must contain 1 to 8 unique status strings")
        items = []
        for item in raw:
            if not isinstance(item, str) or not item.strip() or len(item.strip()) > 32:
                raise ConfigError(f"{label}.{key} entries must be non-empty strings of at most 32 characters")
            items.append(item.strip().casefold())
        if len(set(items)) != len(items):
            raise ConfigError(f"{label}.{key} must not contain duplicates")
        parsed[key] = tuple(items)
    overlaps = (set(parsed["pending_values"]) & set(parsed["success_values"])
                | set(parsed["pending_values"]) & set(parsed["failure_values"])
                | set(parsed["success_values"]) & set(parsed["failure_values"]))
    if overlaps:
        raise ConfigError(f"{label} status values must be disjoint")

    max_polls = value.get("max_polls")
    if type(max_polls) is not int or not 1 <= max_polls <= 10:
        raise ConfigError(f"{label}.max_polls must be an integer from 1 to 10")
    interval = value.get("interval_seconds")
    if (isinstance(interval, bool) or not isinstance(interval, (int, float))
            or not math.isfinite(float(interval)) or not 0 <= float(interval) <= 2.0):
        raise ConfigError(f"{label}.interval_seconds must be a finite number from 0 to 2")
    return AsyncOperationPolicy(
        status_field=status_field,
        pending_values=parsed["pending_values"],
        success_values=parsed["success_values"],
        failure_values=parsed["failure_values"],
        max_polls=max_polls,
        interval_seconds=float(interval),
    )


def load_post_actions(path: str) -> list[PostAction]:
    try:
        doc = _load_bounded_json_object(path, MAX_POST_ACTIONS_FILE_BYTES, "actions")
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    items = doc.get("actions") if isinstance(doc, dict) else None
    if not isinstance(items, list) or not items:
        raise ConfigError("actions file must contain a non-empty 'actions' list")
    out: list[PostAction] = []
    seen_action_names: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            raise ConfigError(f"each action must be a JSON object: {item!r}")
        name = item.get("name")
        if not isinstance(name, str) or not _ACTION_NAME.fullmatch(name):
            raise ConfigError(f"action name {name!r} must start with a letter and use only letters, digits, '_' or '-'")
        if name.upper() in (*_STATEFUL_VERBS, "POST"):
            raise ConfigError(f"action name {name!r} is an HTTP method: choose another name")
        if name in seen_action_names:
            raise ConfigError(f"duplicate action name {name!r}")
        seen_action_names.add(name)
        unknown = sorted(set(item) - set(_ACTION_KEYS))
        if unknown:
            raise ConfigError(
                f"action {name!r} has unknown key(s) {unknown}: allowed are name, url, body, expect, "
                "protected_response_fields and async_operation"
            )
        url = item.get("url")
        if not isinstance(url, str) or "{id}" not in url:
            raise ConfigError(f"action {name!r} needs a 'url' that contains {{id}}, for example "
                              "https://localhost:8000/orders/{id}/cancel")
        _check_scheme_and_host(url)
        body = item.get("body", {})
        if not isinstance(body, dict):
            raise ConfigError(f"action {name!r}: 'body' must be a JSON object")
        expect = item.get("expect", {})
        if not isinstance(expect, dict):
            raise ConfigError(f"action {name!r}: 'expect' must be a JSON object")
        if any(value is None for value in expect.values()):
            raise ConfigError(f"action {name!r}: 'expect' values must not be null: the record must show a concrete value")
        protected_fields = item.get("protected_response_fields", [])
        if (not isinstance(protected_fields, list) or len(protected_fields) > 32
                or any(not isinstance(path, str) or not _ACTION_FIELD_PATH.fullmatch(path)
                       for path in protected_fields)
                or len(set(protected_fields)) != len(protected_fields)):
            raise ConfigError(f"action {name!r}: 'protected_response_fields' must be a list of up to 32 unique "
                              "dotted JSON paths, for example ['profile.email']")
        async_policy = None
        if "async_operation" in item:
            if not expect:
                raise ConfigError(f"action {name!r}: async_operation requires a non-empty 'expect' object so the "
                                  "completed operation can be verified against the owner's resource")
            async_policy = _load_async_operation_policy(item["async_operation"], name)
        if not expect and not protected_fields:
            raise ConfigError(f"action {name!r} needs either a non-empty 'expect' object or "
                              "'protected_response_fields' for a response-only check")
        out.append(PostAction(name, url, body, expect, tuple(protected_fields), async_policy))
    return out


# --- Resource graph ----------------------------------------------------
#
# Heuristic ownership inference from an OpenAPI document: who owns what,
# guessed from path nesting and response schema field names. This is a
# starting point for the checks below, not a verified data model.

# --- Authorization engine -------------------------------------------------------
#
# Rules:
#  * A 2xx status is not evidence, and neither is a matching response shape.
#  * A leak needs identity evidence: the body must identify the requested resource (an id field equal to
#    the requested id) AND corroborate the owner's data (an ownership field equal to the owner's own record,
#    a declared owner value, or a body identical to the owner's own record).
#  * The status code is not a filter: a 403 whose body carries the owner's record is still a leak.
#  * Data that cannot be attributed, or whose owner is contradicted, is reported as undetermined
#    (status needs_input, check authorization-undetermined). It is never a critical finding.
#  * A write counts only when the owner's own read shows its effect, whatever status the write returned.

BOLA_CHECKS = {"authorization-boundary", "stateful-authorization-boundary"}
_RESOURCE_ID_KEYS = ("id", "orderId", "order_id", "resource_id", "uuid")
_active_id_keys: tuple[str, ...] = _RESOURCE_ID_KEYS


def _identifier_path_parts(path: str) -> tuple[str, ...]:
    """Parse a top-level field name, dotted object path, or RFC 6901 JSON Pointer.

    Array traversal is intentionally unsupported: an identifier must be a stable field in an object, not an
    index whose meaning can change when a collection is reordered.
    """
    if not isinstance(path, str) or not path or len(path) > 512:
        raise ConfigError("--id-field must be a non-empty field name, dotted path, or JSON Pointer (max 512 chars)")
    if path.startswith("/"):
        raw_parts = path[1:].split("/")
        parts: list[str] = []
        for part in raw_parts:
            # RFC 6901 permits only ~0 and ~1 escapes.
            if re.search(r"~(?![01])", part):
                raise ConfigError("--id-field contains an invalid JSON Pointer escape")
            parts.append(part.replace("~1", "/").replace("~0", "~"))
    else:
        parts = path.split(".")
    if not parts or len(parts) > 16 or any(not part for part in parts):
        raise ConfigError("--id-field must contain 1 to 16 non-empty object-field segments")
    return tuple(parts)


def _identifier_value(body: Any, field_path: str) -> Any:
    """Read a scalar resource identifier from a bounded object path; do not traverse arrays."""
    try:
        parts = _identifier_path_parts(field_path)
    except ConfigError:
        return None
    current = body
    for part in parts:
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    if current is None or isinstance(current, (dict, list, bool)):
        return None
    if isinstance(current, str) and not current.strip():
        return None
    return current


@contextlib.contextmanager
def resource_id_field(name: str | None):
    """For one run, select the response identifier field/path instead of the default top-level names.

    ``name`` accepts a top-level key (``book_title``), dotted object path (``metadata.resource.key``), or
    RFC 6901 JSON Pointer (``/metadata/resource/key``). Array indexes are deliberately not supported.
    The setting is process-wide while the run lasts, and is restored afterwards.
    """
    global _active_id_keys
    previous = _active_id_keys
    if name is not None:
        _identifier_path_parts(name)  # validate before any request can be sent
        _active_id_keys = (name,)
    else:
        _active_id_keys = _RESOURCE_ID_KEYS
    try:
        yield
    finally:
        _active_id_keys = previous
_ENVELOPE_KEYS = ("data", "result", "item", "order", "resource")
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_STATEFUL_VERBS = ("GET", "PATCH", "PUT", "DELETE")


def _safe_json_result(fp: ResponseFP) -> tuple[Any, bool]:
    """Parse a complete bounded JSON response; partial ranges are never parsed as whole documents."""
    if not fp.partial_response and not fp.truncated and not fp.decode_error and fp.body and "json" in fp.content_type.lower():
        try:
            return json.loads(fp.body), True
        except (json.JSONDecodeError, RecursionError):
            return None, False
    return None, False


def _safe_json(fp: ResponseFP) -> Any:
    # Compatibility wrapper for call sites that only need the parsed value.
    return _safe_json_result(fp)[0]


def _ok(fp: ResponseFP) -> bool:
    return 200 <= fp.status < 300


def fill_url(template: str, identity: Identity, resource_id: str | None = None, keep_id: bool = False) -> str:
    """Fill {id} with the resource id (unless keep_id) and every other {name} from the identity's params."""
    url = template if resource_id is None else template.replace("{id}", quote(str(resource_id), safe=""))

    def substitute(match: re.Match) -> str:
        key = match.group(1)
        if key == "id" and keep_id:
            return match.group(0)
        if key not in identity.params:
            raise ConfigError(f"URL template {template!r} needs {{{key}}}, but identity {identity.name!r} "
                              f"has no params.{key} in the identities file")
        return quote(identity.params[key], safe="")

    return _PLACEHOLDER.sub(substitute, url)


def _with_id(template: str, resource_id: str | None) -> str:
    return template if resource_id is None else template.replace("{id}", quote(str(resource_id), safe=""))


def _json_field(value: Any, dotted_path: str) -> Any:
    """Read a simple dotted path from JSON without guessing through arrays or missing keys."""
    found, result = _json_field_present(value, dotted_path)
    return result if found else None


def _json_field_present(value: Any, dotted_path: str) -> tuple[bool, Any]:
    """Resolve a dotted object path and preserve the difference between a missing key and JSON null."""
    current = value
    for part in dotted_path.split("."):
        if not part or not isinstance(current, dict) or part not in current:
            return False, None
        current = current[part]
    return True, current


def bind_principal_owner_field(identities: list[Identity], field_name: str) -> list[Identity]:
    """Use each verified principal ID as an explicit owner value on a resource response field."""
    if not isinstance(field_name, str) or not field_name.strip() or "." in field_name:
        raise ConfigError("--principal-owner-field must be one non-empty resource JSON field name, e.g. user_id")
    bound: list[Identity] = []
    for ident in identities:
        if ident.principal_id is None:
            raise ConfigError(f"identity {ident.name!r} needs 'principal_id' for --principal-owner-field")
        values = dict(ident.owner_values)
        current = values.get(field_name)
        if current is not None and str(current) != str(ident.principal_id):
            raise ConfigError(f"identity {ident.name!r}: owner_values.{field_name} conflicts with principal_id")
        values[field_name] = ident.principal_id
        bound.append(replace(ident, owner_values=values, principal_owner_field=field_name))
    return bound


def verify_identity_independence(identities: list[Identity], url_template: str, field_path: str,
                                 timeout: float, trail: list[dict[str, Any]]) -> dict[str, Any]:
    """Verify each credential set resolves to its declared, unique authenticated principal.

    The endpoint must be a read-only identity/profile endpoint controlled by the operator. Only the fact that
    each expected subject matched is written to the request trail; subject values and credentials are not logged.
    """
    if len(identities) < 2:
        raise ConfigError("identity verification needs at least two configured identities")
    if not isinstance(field_path, str) or not field_path.strip() or any(not x for x in field_path.split(".")):
        raise ConfigError("--identity-check-field must be a non-empty dotted JSON field path, e.g. data.user.id")
    expected: list[str] = []
    for ident in identities:
        if ident.principal_id is None or not str(ident.principal_id).strip():
            raise ConfigError(f"identity {ident.name!r} needs 'principal_id' when identity verification is enabled")
        expected.append(str(ident.principal_id))
    if len(set(expected)) != len(expected):
        raise ConfigError("identity 'principal_id' values must be unique; the configured identities would not be independent")

    urls = [(ident, fill_url(url_template, ident)) for ident in identities]
    # Validate every expanded URL before the first request, so a bad parameter or disallowed host cannot produce a
    # partially executed verification sequence.
    for _, url in urls:
        _check_scheme_and_host(url)

    for ident, url in urls:
        fp = request("GET", url, ident.headers, timeout=timeout)
        data = _safe_json(fp)
        observed = _json_field(data, field_path) if data is not None else None
        valid_scalar = isinstance(observed, (str, int, float)) and not isinstance(observed, bool)
        matched = _ok(fp) and not fp.truncated and valid_scalar and str(observed) == str(ident.principal_id)
        trail.append({"kind": "identity_check", "identity": ident.name, "url": url,
                      "status": fp.status, "truncated": fp.truncated, "matched_expected": bool(matched)})
        if not matched:
            if not _ok(fp):
                reason = f"identity endpoint returned HTTP {fp.status}"
            elif fp.truncated:
                reason = "identity endpoint response was truncated"
            elif not valid_scalar:
                reason = f"JSON field {field_path!r} was missing or not a scalar value"
            else:
                reason = "the returned principal did not match the configured principal_id"
            raise IdentityVerificationError(f"identity verification failed for {ident.name!r}: {reason}; "
                                            "no authorization tests were run")

    return {"status": "verified", "identities": len(identities), "field": field_path,
            "requests": len(identities), "subject_values_logged": False}


def _url_variant_templates(template: str, owner: Identity, accessor: Identity) -> list[str]:
    """The owner's own URL (replay), plus the accessor's own parent segment when the template has parameters.

    Substituting the accessor's parent is what exposes servers that check the URL's user id but not the
    resource's owner (/users/{user_id}/orders/{id}).
    """
    out: list[str] = []
    for ident in (owner, accessor):
        candidate = fill_url(template, ident, None, keep_id=True)
        if candidate not in out:
            out.append(candidate)
    return out


def _unwrap(body: Any) -> Any:
    """Look through a single envelope when the top level carries no configured identifier."""
    if isinstance(body, dict) and not any(_identifier_value(body, key) is not None for key in _active_id_keys):
        for key in _ENVELOPE_KEYS:
            if isinstance(body.get(key), dict):
                return body[key]
    return body


def _identifies(body: Any, resource_id: str) -> bool:
    if not isinstance(body, dict):
        return False
    return any(str(value) == str(resource_id) for key in _active_id_keys
               if (value := _identifier_value(body, key)) is not None)


def _informative(value: Any) -> bool:
    """Can this value identify an owner? Null, empty, zero and booleans cannot."""
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in ("", "0", "null", "none", "unknown")
    return False


@dataclass
class Judgement:
    verdict: str                     # "leak" | "undetermined" | "none"
    severity: str = "info"
    confidence: str = "low"
    reasons: list[str] = field(default_factory=list)
    # Safe attribution metadata describes why a response could (or could not) be linked to the requested
    # resource. It contains counts/booleans, never response values or raw identifiers.
    attribution: dict[str, Any] = field(default_factory=dict)


def _owner_value_matches(owner: Identity, field_name: str, actual: Any, expected: Any) -> bool:
    """Compare the verified principal field as an identifier across JSON string/number encodings.

    Other owner_values retain strict JSON type equality; this normalization is limited to the explicitly mapped
    principal owner field and never treats booleans as identifiers.
    """
    if field_name == owner.principal_owner_field:
        if isinstance(actual, bool) or isinstance(expected, bool):
            return False
        if isinstance(actual, (str, int, float)) and isinstance(expected, (str, int, float)):
            return str(actual) == str(expected)
    return actual == expected


def _policy_id_equal(left: Any, right: Any) -> bool:
    """Compare principal IDs across string/number JSON encodings without accepting booleans."""
    if isinstance(left, bool) or isinstance(right, bool):
        return False
    if not isinstance(left, (str, int, float)) or not isinstance(right, (str, int, float)):
        return False
    if isinstance(left, str) and not left.strip():
        return False
    if isinstance(right, str) and not right.strip():
        return False
    return str(left) == str(right)


def evaluate_authorization_policy(policy: AuthorizationPolicy, owner: Identity, accessor: Identity,
                                  owner_body: Any) -> tuple[str, str]:
    """Return (allow|deny|unknown, reason) for accessor's read of owner's resource.

    Explicit allow rules are evaluated first: application roles, public visibility, and a shared-with principal.
    If a scope field is configured, the resource must agree with the owner's declared scope; a matching accessor
    scope allows the read and a different scope denies it. Otherwise the owner's record must identify its owner and
    agree with the verified principal_id. Missing or contradictory evidence is unknown, never an inferred denial.
    """
    body = _unwrap(owner_body)
    if not isinstance(body, dict):
        return "unknown", "the owner's baseline is not a JSON object"

    accessor_roles = {role.strip().lower() for role in accessor.roles if isinstance(role, str)}
    allowed_roles = set(policy.read_any_roles)
    if accessor_roles & allowed_roles:
        matched = sorted(accessor_roles & allowed_roles)
        return "allow", "access is allowed by role: " + ", ".join(matched)

    if policy.public_field and policy.public_field in body:
        if any(type(body[policy.public_field]) is type(value) and body[policy.public_field] == value
               for value in policy.public_values):
            return "allow", f"resource is public ({policy.public_field})"

    if policy.shared_with_field and policy.shared_with_field in body:
        shared = body[policy.shared_with_field]
        if not isinstance(shared, list):
            return "unknown", f"{policy.shared_with_field} is not a list of principal IDs"
        if any(_policy_id_equal(value, accessor.principal_id) for value in shared):
            return "allow", f"accessor principal is listed in {policy.shared_with_field}"

    if policy.scope_field:
        field_name = policy.scope_field
        resource_scope = body.get(field_name)
        owner_scope = owner.scope_values.get(field_name)
        accessor_scope = accessor.scope_values.get(field_name)
        def valid_scope(value: Any) -> bool:
            return (not isinstance(value, bool) and isinstance(value, (str, int, float)) and
                    (not isinstance(value, str) or bool(value.strip())))

        if not all(valid_scope(value) for value in (resource_scope, owner_scope, accessor_scope)):
            return "unknown", f"resource or identity scope value for {field_name!r} is missing or invalid"
        if not (_policy_id_equal(resource_scope, owner_scope)):
            return "unknown", (f"resource {field_name!r} does not match the declared scope of owner identity "
                                f"{owner.name!r}")
        if _policy_id_equal(resource_scope, accessor_scope):
            return "allow", f"accessor and resource share the declared scope in {field_name!r}"
        return "deny", f"resource is outside the accessor's declared scope in {field_name!r}"

    if policy.owner_field not in body:
        return "unknown", f"owner field {policy.owner_field!r} is absent from the owner's baseline"
    actual_owner = body[policy.owner_field]
    if not _policy_id_equal(actual_owner, owner.principal_id):
        return "unknown", (f"owner field {policy.owner_field!r} does not match the verified principal of "
                            f"owner identity {owner.name!r}")
    if _policy_id_equal(actual_owner, accessor.principal_id):
        return "allow", "accessor is the resource owner according to the owner field"
    return "deny", f"owner field {policy.owner_field!r} belongs to another verified principal"


def _judge_record(resource_id: str, owner: Identity, owner_body: Any, body: Any,
                  owner_fields: list[str], served: bool) -> Judgement:
    o, b = _unwrap(owner_body), _unwrap(body)
    if not (isinstance(o, dict) and isinstance(b, dict) and o):
        return Judgement("none")
    identifies = _identifies(b, resource_id)
    field_hits = [f for f in owner_fields if f in o and f in b and _informative(o[f]) and o[f] == b[f]]
    declared_hits = [f for f, v in owner.owner_values.items() if f in b and _owner_value_matches(owner, f, b[f], v)]
    conflicts = [f for f, v in owner.owner_values.items() if f in o and not _owner_value_matches(owner, f, o[f], v)]
    empty = [f for f in owner_fields if f in o and not _informative(o[f])]
    identical = b == o
    corroborated = bool(field_hits or declared_hits or identical)

    reasons: list[str] = []
    if field_hits:
        reasons.append("ownership field " + ", ".join(f"{f}={o[f]!r}" for f in field_hits)
                       + " equals the owner's own record")
    if declared_hits:
        reasons.append("declared owner value matches on " + ", ".join(declared_hits))
    if identical:
        reasons.append("the body is identical to the owner's own record")

    if conflicts and (identifies or corroborated):
        return Judgement("undetermined", reasons=[
            "the owner's own record contradicts the declared owner: "
            + ", ".join(f"{f} is {o[f]!r} in the record but {owner.owner_values[f]!r} was declared"
                        for f in conflicts)])
    # A status-only 2xx response can be a deliberately reduced view of a resource. Its value may
    # not exist in the owner's baseline (for example a computed workflow state), so do not require
    # an exact baseline-field match before surfacing it for human review. It remains undetermined.
    partial_state_fields = {"status", "state", "stage", "approvalstatus", "accountstatus",
                             "paymentstatus", "shippingstatus", "orderstatus"}
    if served and not identifies and b and set(str(key).lower().replace("_", "").replace("-", "")
                                                for key in b).issubset(partial_state_fields):
        meaningful_values = [value for value in b.values() if _informative(value)]
        if meaningful_values:
            return Judgement("undetermined", reasons=[
                "the accessor received a status-only or state-only representation without a resource identifier; "
                "the field may be harmless metadata or a partial disclosure and requires manual review"],
                attribution={"status": "path_bound_partial_candidate", "resource_reference": "requested_path",
                             "response_identifier_present": False, "owner_field_matches": len(field_hits),
                             "declared_owner_matches": len(declared_hits), "exact_representation_match": identical,
                             "ownership_established": False})
    # A successful response that contains only a subset of the owner's fields can still disclose
    # a fragment of the record even when it omits the resource ID and ownership fields. A single
    # common field (for example status="shipped") is deliberately only an undetermined review lead.
    if not identifies and b and b != o and set(b).issubset(o):
        matching_fields = [key for key, value in b.items()
                           if _informative(value) and type(value) is type(o.get(key)) and value == o.get(key)]
        if matching_fields:
            return Judgement("undetermined", reasons=[
                "the response is a partial field subset of the owner's record (matching fields: "
                + ", ".join(sorted(matching_fields))
                + "); the disclosed fragment may be intentional or sensitive and needs manual review"],
                attribution={"status": "path_bound_partial_candidate", "resource_reference": "requested_path",
                             "response_identifier_present": False, "owner_field_matches": len(field_hits),
                             "declared_owner_matches": len(declared_hits), "exact_representation_match": False,
                             "matching_field_count": len(matching_fields), "ownership_established": False})
    if identifies:
        if empty and identical and not owner.owner_values:
            return Judgement("undetermined", reasons=[
                "the owner's record has an empty ownership field (" + ", ".join(empty) + "), so ownership cannot "
                "be established, and an identical copy is not proof"])
        if not corroborated:
            return Judgement("none")
        if served and (field_hits or declared_hits):
            return Judgement("leak", "high", "high", reasons)
        return Judgement("leak", "high", "medium", reasons)
    if field_hits and identical:
        return Judgement("leak", "high", "medium", [
            "the body has no id for the requested resource, but an owner-field match and an identical representation "
            "corroborate the record"] + reasons,
            attribution={"status": "corroborated_without_response_identifier", "resource_reference": "requested_path",
                         "response_identifier_present": False, "owner_field_matches": len(field_hits),
                         "declared_owner_matches": len(declared_hits), "exact_representation_match": True,
                         "ownership_established": True})
    if corroborated:
        exact_without_owner_metadata = identical and not field_hits and not declared_hits
        reason = ("the accessor returned an exact copy for the explicitly requested path resource, but neither the "
                  "response identifier nor an owner field is available; this is a resource-match candidate only and "
                  "could represent a public/shared record" if exact_without_owner_metadata else
                  "owner data has no response identifier for the requested resource; available context is not enough "
                  "to establish ownership")
        return Judgement("undetermined", reasons=[reason] + reasons,
            attribution={"status": "path_bound_exact_candidate" if exact_without_owner_metadata else
                         "unresolved_without_response_identifier", "resource_reference": "requested_path",
                         "response_identifier_present": False, "owner_field_matches": len(field_hits),
                         "declared_owner_matches": len(declared_hits), "exact_representation_match": identical,
                         "ownership_established": False})
    return Judgement("none")


def _judge_list(resource_id: str, owner: Identity, owner_body: Any, body: Any,
                owner_fields: list[str], served: bool) -> Judgement:
    """Compare the requested record in two lists; never treat whole-list equality as proof.

    A route may identify either a record (``/orders/{id}``) or the owner of a collection
    (``/users/{user_id}/orders``). In the latter case, select records whose verified owner field
    matches the requested principal id, then correlate each record by its own resource id.
    """
    if not isinstance(owner_body, list) or not isinstance(body, list):
        return Judgement("none")

    def selected(items: list[Any]) -> list[Any]:
        by_resource = [item for item in items if _identifies(item, resource_id)]
        if by_resource:
            return by_resource
        # Collection routes sometimes put a principal id in the path/query, not an item id.
        return [item for item in items if isinstance(item, dict) and any(
            field in item and _informative(item[field]) and str(item[field]) == str(resource_id)
            for field in owner_fields)]

    owner_items = selected(owner_body)
    accessor_items = selected(body)
    if not owner_items or not accessor_items:
        return Judgement("none")

    accessor_by_id = {_item_id(item): item for item in accessor_items if _item_id(item) is not None}
    judgements: list[Judgement] = []
    for owner_item in owner_items:
        item_id = _item_id(owner_item)
        if item_id is None:
            continue
        accessor_item = accessor_by_id.get(item_id)
        if accessor_item is None:
            continue
        field_hits = [field for field in owner_fields if field in owner_item and field in accessor_item
                      and _informative(owner_item[field]) and owner_item[field] == accessor_item[field]]
        declared_hits = [field for field, value in owner.owner_values.items()
                         if field in accessor_item and _owner_value_matches(owner, field, accessor_item[field], value)]
        if not (field_hits or declared_hits):
            continue
        judgement = _judge_record(item_id, owner, owner_item, accessor_item, owner_fields, served)
        if judgement.verdict == "leak":
            judgements.append(judgement)
        elif judgement.verdict == "undetermined":
            judgements.append(judgement)

    if any(j.verdict == "leak" for j in judgements):
        strongest = next(j for j in judgements if j.verdict == "leak")
        return strongest
    if judgements:
        return judgements[0]
    # The same-looking data may be public/shared. Similarity without a verified owner relationship is not enough.
    return Judgement("undetermined", reasons=[
        "the list contains no record that can be correlated by item id and corroborated by an owner-specific field; "
        "a shared or public listing cannot be ruled out"])


def _judge_collection_item(resource_id: str, owner: Identity, owner_items: Any, body: Any,
                           owner_fields: list[str], served: bool) -> Judgement:
    """A collection URL (no {id}): the resource is one item in the list, identified by its id."""
    if not isinstance(owner_items, list) or not isinstance(body, list):
        return Judgement("none")
    owner_item = next((i for i in owner_items if _identifies(i, resource_id)), None)
    item = next((i for i in body if _identifies(i, resource_id)), None)
    if owner_item is None or item is None:
        return Judgement("none")  # the resource id is not in this response, so there is nothing to attribute
    return _judge_record(resource_id, owner, owner_item, item, owner_fields, served)


# --- Text bodies: HTML, XML and plain text ---------------------------------------------------------------------
#
# A text response has no fields to compare, so it is compared as text. The owner's own page must mention the requested
# resource id, or the tool cannot tell which resource the page is about. An accessor's page is a leak when it is an
# identical or near-identical copy of the owner's page and still mentions that id, even under an error status (a 403
# that carries the record). A similar page that is not a copy is undetermined when it was served with 2xx: the tool
# cannot tell whether it discloses the record. Similarity is the Jaccard index of the two word sets. It needs enough
# words to mean something, so a short owner page is compared for identity only. An accessor's response in another
# representation than the owner's cannot be compared: see _judge_unevaluated.

LEAK_SIMILARITY = 0.9      # an accessor's page at or above this word similarity is a copy of the owner's
REVIEW_SIMILARITY = 0.5    # from this similarity a 2xx page is undetermined
MIN_SIMILARITY_WORDS = 8   # the owner's page needs this many distinct words for a similarity verdict


BINARY_KINDS = {"pdf", "image", "archive", "office", "audio", "video", "other"}


def _body_kind(fp: ResponseFP) -> str:
    """Classify a response by MIME type and bounded file-signature inspection."""
    if fp.decode_error:
        return "other"
    ctype = (fp.content_type or "").lower().split(";", 1)[0].strip()
    if "json" in ctype or ctype.endswith("+json"):
        return "json"
    if ctype.startswith("text/") or ctype in ("application/xml", "application/xhtml+xml") or ctype.endswith("+xml"):
        return "text"
    fmt = fp.detected_format or _mime_format(fp.content_type)
    if fmt == "pdf":
        return "pdf"
    if fmt == "office" or ctype in ("application/msword", "application/vnd.ms-excel",
                                     "application/vnd.ms-powerpoint") or ctype.startswith(
                                         "application/vnd.openxmlformats-officedocument."):
        return "office"
    if fmt in {"png", "jpeg", "gif", "webp", "bmp", "tiff", "svg"} or ctype.startswith("image/"):
        return "image"
    if fmt in {"zip", "gzip", "7z", "rar", "tar", "bzip2", "zstd"} or ctype in ("application/zip", "application/gzip"):
        return "archive"
    if ctype.startswith("audio/") or fmt in {"mp3", "wav", "ogg", "flac", "aac"}:
        return "audio"
    if ctype.startswith("video/") or fmt in {"avi", "mp4", "webm", "mov"}:
        return "video"
    return "other"


def _response_intelligence(fp: ResponseFP) -> dict[str, Any]:
    """Small, non-content metadata suitable for safe reports and request trails."""
    kind = _body_kind(fp)
    info: dict[str, Any] = {"media_kind": kind}
    if fp.partial_response:
        info["response_completeness"] = "partial"
        info["partial_response"] = True
    if fp.detected_format:
        info["detected_format"] = fp.detected_format
    if kind in BINARY_KINDS and fp.body_sha256 and not fp.truncated and not fp.partial_response:
        info["sha256_prefix"] = fp.body_sha256[:16]
        info["decoded_bytes"] = fp.decoded_size
    if fp.image_dimensions:
        info["image_dimensions"] = list(fp.image_dimensions)
    if fp.binary_analysis:
        info["binary_analysis"] = dict(fp.binary_analysis)
    if fp.decoded_content_encoding and fp.decoded_content_encoding.lower() not in ("identity",):
        info["content_encoding"] = fp.decoded_content_encoding
    if fp.decode_error:
        info["decode_status"] = "unsupported_or_invalid"
    elif fp.truncated:
        info["decode_status"] = "truncated"
    return info


def _mentions(text: str, resource_id: str) -> bool:
    """The id as a whole token, so that 1001 does not match inside 10010."""
    return re.search(r"(?<!\w)" + re.escape(resource_id) + r"(?!\w)", text) is not None


def _words(text: str) -> set[str]:
    return set(re.findall(r"\w+", text.lower()))


def _similarity(a: str, b: str) -> float:
    """Jaccard index of the two word sets: 1.0 when they hold the same words, 0.0 when they share none."""
    wa, wb = _words(a), _words(b)
    return len(wa & wb) / len(wa | wb) if wa | wb else 0.0


def _owner_text_ok(fp: ResponseFP, resource_id: str) -> bool:
    return (_ok(fp) and not fp.partial_response and not fp.truncated
            and bool(fp.body.strip()) and _mentions(fp.body, resource_id))


_DYNAMIC_FIELD_NAMES = {
    "csrf", "csrftoken", "csrfmiddlewaretoken", "xcsrftoken",
    "xsrf", "xsrftoken", "xxsrftoken", "nonce",
    "requestid", "traceid", "correlationid", "requesttimestamp", "responsetimestamp",
}


def _is_dynamic_field_name(value: str) -> bool:
    compact = re.sub(r"[^a-z0-9]", "", value.lower())
    return compact in _DYNAMIC_FIELD_NAMES


def _normalize_dynamic_text(value: str) -> str:
    """Normalize only well-known request-scoped markup fields before comparing text responses.

    This deliberately does not strip arbitrary numbers, IDs, names or business values. It reduces noise from
    per-request CSRF/nonce/trace/timestamp values without making unrelated records look alike.
    """
    def normalize_tag(match: re.Match[str]) -> str:
        tag = match.group(0)
        names = re.findall(r"\b(?:name|id)\s*=\s*([\"'])(.*?)\1", tag, re.I | re.S)
        if not any(_is_dynamic_field_name(name) for _, name in names):
            return tag
        def replace_attr(attr_match: re.Match[str]) -> str:
            return f"{attr_match.group(1)}{attr_match.group(2)}{attr_match.group(3)}__DYNAMIC__{attr_match.group(3)}"
        return re.sub(r"\b(value|content)(\s*=\s*)([\"'])(.*?)\3", replace_attr, tag, flags=re.I | re.S)

    normalized = re.sub(r"<[a-zA-Z][^<>]*>", normalize_tag, value)
    # Also cover JSON-like serialized metadata and URL query parameters embedded in text.
    key_pattern = (r"(?:x?_?csrf(?:_?token|middlewaretoken)?|x?_?xsrf(?:_?token)?|nonce|"
                   r"request_?id|trace_?id|correlation_?id|request_?timestamp|response_?timestamp)")
    normalized = re.sub(
        rf"([\"']?{key_pattern}[\"']?\s*[:=]\s*[\"])[^\"]*([\"])" ,
        r"\1__DYNAMIC__\2", normalized, flags=re.I)
    normalized = re.sub(
        rf"([?&]{key_pattern}=)[^&\s\"'<>]+", r"\1__DYNAMIC__", normalized, flags=re.I)
    return " ".join(normalized.split())


def _judge_text(resource_id: str, owner_text: str, fp: ResponseFP) -> Judgement:
    if fp.partial_response:
        return Judgement("undetermined", reasons=[
            "the server returned a partial HTTP representation, so the received text cannot be compared as a complete page"])
    if fp.truncated:
        return Judgement("undetermined", reasons=[
            "the response exceeded the configured body limit and was truncated, so its full contents could not be compared"] )
    text = fp.body
    if not _mentions(text, resource_id):
        return Judgement("none")
    raw_owner = " ".join(owner_text.split())
    raw_accessor = " ".join(text.split())
    if raw_accessor == raw_owner:
        return Judgement("leak", "high", "medium",
                         [f"the body is identical to the owner's own page and still names resource_id={resource_id}"])
    normalized_owner = _normalize_dynamic_text(owner_text)
    normalized_accessor = _normalize_dynamic_text(text)
    if normalized_accessor == normalized_owner:
        return Judgement("leak", "high", "medium", [
            f"the body is a near-identical copy of the owner's own page after normalizing known request-scoped "
            f"fields (resource_id={resource_id})"])
    if len(_words(owner_text)) < MIN_SIMILARITY_WORDS:
        return Judgement("none")
    similarity = _similarity(owner_text, text)
    if similarity >= LEAK_SIMILARITY:
        return Judgement("undetermined", reasons=[
            f"the response is very similar to the owner's page (word similarity {similarity:.0%}), but differs "
            "outside known request-scoped fields; similarity alone is not enough to confirm a disclosure"])
    if similarity >= REVIEW_SIMILARITY and _ok(fp):
        return Judgement("undetermined", reasons=[
            f"the body resembles the owner's own page (word similarity {similarity:.0%}) but is not a verified "
            "copy, so the tool cannot tell whether it discloses the record"])
    return Judgement("none")


def _judge_binary(resource_id: str, owner_fp: ResponseFP, fp: ResponseFP) -> Judgement:
    """Compare complete binary representations conservatively; equality is a review signal, not proof."""
    if not fp.size:
        return Judgement("none")
    owner_kind, accessor_kind = _body_kind(owner_fp), _body_kind(fp)
    complete = (not fp.partial_response and not owner_fp.partial_response
                and not fp.truncated and not owner_fp.truncated
                and not fp.decode_error and not owner_fp.decode_error
                and bool(owner_fp.body_sha256) and bool(fp.body_sha256)
                and bool(owner_fp.decoded_size) and bool(fp.decoded_size))
    byte_identical = (complete and owner_kind == accessor_kind
                      and owner_fp.decoded_size == fp.decoded_size
                      and owner_fp.body_sha256 == fp.body_sha256)
    if byte_identical:
        format_label = fp.detected_format or accessor_kind
        return Judgement("undetermined", reasons=[
            f"the accessor received a byte-identical {format_label} response to the owner's response "
            f"(SHA-256 prefix {fp.body_sha256[:16]}); this is a strong comparison signal, but public/shared "
            "content and application policy must be reviewed before calling it an authorization leak"])
    # A denial with different or incomplete bytes is not treated as a disclosure. A denial carrying the exact
    # owner payload above is still surfaced for human review, just as a text response carrying a record would be.
    if not _ok(fp):
        return Judgement("none")
    if fp.partial_response or owner_fp.partial_response:
        return Judgement("undetermined", reasons=[
            "one or both binary responses are partial HTTP representations, so a complete file comparison is unavailable"])
    if fp.truncated or owner_fp.truncated:
        return Judgement("undetermined", reasons=[
            "one or both binary responses were truncated, so a complete content comparison is unavailable"])
    if fp.decode_error or owner_fp.decode_error:
        return Judgement("undetermined", reasons=[
            "one or both responses use an unsupported or invalid content encoding, so the decoded file bytes cannot be compared"])
    if owner_kind != accessor_kind:
        return _judge_unevaluated(resource_id, owner_kind, fp)
    if not complete:
        return Judgement("undetermined", reasons=[
            "the response format was recognised but a complete content fingerprint was unavailable"])
    return Judgement("undetermined", reasons=[
        f"the accessor received a {accessor_kind} response, but its bounded content fingerprint differs from the "
        "owner's response; the tool cannot determine whether it is a masked, transformed, or unrelated representation"])


def _judge_unevaluated(resource_id: str, owner_kind: str, fp: ResponseFP) -> Judgement:
    """An accessor's response in another representation than the owner's, so it cannot be compared with the record.

    An error status is a refusal, and an empty body is nothing: neither is evidence. A 2xx body the tool cannot read
    (binary or untyped) is undetermined, because it may hold the owner's record in that format. A 2xx text or JSON body
    is undetermined only when it names the requested resource: a page that does not name it is not about it.
    """
    if not _ok(fp) or not fp.size:
        return Judgement("none")
    if fp.partial_response:
        return Judgement("undetermined", reasons=[
            "the server returned a partial HTTP representation, so the response cannot be evaluated as a complete resource"])
    if fp.decode_error:
        return Judgement("undetermined", reasons=[
            f"the response could not be decoded safely ({fp.decode_error}); the tool will not interpret its bytes as a record"])
    if fp.truncated:
        return Judgement("undetermined", reasons=[
            "the response exceeded the configured body limit and was truncated, so its full contents could not be evaluated"] )
    kind = _body_kind(fp)
    if kind in BINARY_KINDS:
        label = fp.detected_format or fp.content_type or kind
        return Judgement("undetermined", reasons=[
            f"the response is a {label} representation; its file type and bounded fingerprint are recognised, "
            "but it cannot be compared to the owner's structured record"])
    if not _mentions(fp.body, resource_id):
        return Judgement("none")
    if kind == owner_kind:
        return Judgement("undetermined", reasons=[
            f"the response is declared {kind} but does not parse, so the tool cannot read the record in it"])
    return Judgement("undetermined", reasons=[
        f"the response is {kind} and names resource_id={resource_id}, but the owner's own response is {owner_kind}, "
        "so the two cannot be compared"])


def _owner_baseline_ok(fp: ResponseFP, body: Any, resource_id: str, collection: bool) -> bool:
    if not _ok(fp) or fp.partial_response or fp.truncated or fp.decode_error:
        return False
    if collection:
        return body is not None and isinstance(body, list) and any(_identifies(i, resource_id) for i in body)
    if _body_kind(fp) in BINARY_KINDS:
        return fp.size > 0 and bool(fp.body_sha256)
    if body is None:
        return False
    if isinstance(body, list):
        return bool(body)
    return isinstance(body, dict)


def _incomplete(owner: Identity, resource_id: str, url: str, method: str, fp: ResponseFP,
                collection: bool) -> Finding:
    kind = _body_kind(fp)
    if not _ok(fp):
        why = f"the owner's own request returned HTTP {fp.status}"
    elif fp.partial_response:
        why = "the owner's server returned a partial HTTP representation, so a complete resource baseline is unavailable"
    elif fp.truncated:
        why = "the owner's response exceeded the configured response-size limit and was truncated"
    elif fp.decode_error:
        why = f"the owner's response could not be decoded safely: {fp.decode_error}"
    elif kind in BINARY_KINDS:
        label = fp.detected_format or fp.content_type or kind
        why = (f"the owner's response is a recognised {label} representation; its bounded fingerprint can be "
               "compared, but document/image contents are not extracted or interpreted as structured records")
    elif kind == "other":
        why = (f"the owner's response is {fp.content_type or 'untyped'}, which the tool does not evaluate "
               "(it reads JSON and text)")
    elif kind == "text" and collection:
        why = "a collection is evaluated only as JSON, and the owner's listing is text"
    elif kind == "text":
        why = f"the owner's text response does not contain resource_id={resource_id}"
    elif collection:
        why = f"the owner's list does not contain resource_id={resource_id}"
    else:
        why = "the owner's response carries no record that can be evaluated"
    return Finding(
        check="authorization-incomplete", severity="info", confidence="low", score=0.0,
        evidence=[f"owner '{owner.name}' could not establish its own resource_id={resource_id}: {why}. "
                  "No other identity was tested against it."],
        recommendation="Fix the identities file (headers, owns, params) so that the owner can read the "
                       "resource it claims, then re-run.",
        endpoint=url, method=method, status="skipped",
        details={"owner_identity": owner.name, "resource_id": resource_id, "http_status": fp.status,
                 "reason": why},
    )


def _judgement_findings(j: Judgement, owner: Identity, accessor: Identity, resource_id: str, fp: ResponseFP,
                        url: str, method: str, owner_status: int,
                        leak_check: str = "authorization-boundary") -> list[Finding]:
    details = {"class": "BOLA / Broken Object Level Authorization", "owner_identity": owner.name,
               "accessing_identity": accessor.name, "resource_id": resource_id,
               "http_status": fp.status, "response_bytes": fp.size,
               "response_intelligence": _response_intelligence(fp)}
    if j.attribution:
        details["resource_attribution"] = dict(j.attribution)
    if j.verdict == "leak":
        what = "a successful response" if _ok(fp) else f"HTTP {fp.status}, and the body still carries the record"
        return [Finding(
            check=leak_check, severity=j.severity, confidence=j.confidence,
            score=90.0 if j.confidence == "high" else 70.0,
            evidence=[f"'{accessor.name}' received the record for resource_id={resource_id} ({what}); "
                      f"owner '{owner.name}' reads it with HTTP {owner_status}",
                      f"expected: '{accessor.name}' must not receive '{owner.name}'s resource_id={resource_id}"]
                     + j.reasons,
            recommendation="Verify server-side that this endpoint checks the authenticated identity against the "
                           "resource owner before returning data, whatever the HTTP status.",
            endpoint=url, method=method, status="confirmed", details=details)]
    if j.verdict == "undetermined":
        return [Finding(
            check="authorization-undetermined", severity="info", confidence="low", score=0.0,
            evidence=[f"'{accessor.name}' received a response for requested resource_id={resource_id} "
                      f"(HTTP {fp.status}); the response could not be safely classified"] + j.reasons,
            recommendation="Review the returned fields and the application's access policy. Provide additional "
                           "ownership or policy context where available, then re-run.",
            endpoint=url, method=method, status="needs_input", details=details)]
    return []


def run_authorization_matrix(url_template: str, identities: list[Identity], method: str,
                             owner_fields: list[str], timeout: float,
                             log: list[dict[str, Any]] | None = None,
                             policy: AuthorizationPolicy | None = None
                             ) -> tuple[list[Finding], list[dict[str, Any]]]:
    """For every resource an identity owns, request it as every other identity and judge what comes back.

    The matrix is read-only: it only ever sends GET. Write verbs are covered by run_stateful_flow, which creates
    its own resources and needs an explicit opt-in. Returns (findings, log), where log has one entry per request.
    Requests are appended to the list passed as log, so a caller keeps them even when the pass fails part way.
    """
    if method.upper() != "GET":
        raise ConfigError(f"the authorization matrix is read-only and only sends GET (got {method.upper()}). "
                          "Write verbs are tested by --stateful, which creates its own resources and needs "
                          "--allow-destructive.")
    collection = "{id}" not in url_template
    findings: list[Finding] = []
    log = [] if log is None else log
    for owner in identities:
        # Duplicate IDs in an identity file should not multiply requests or findings.
        for resource_id in dict.fromkeys(owner.owns):
            rid = None if collection else resource_id
            owner_url = fill_url(url_template, owner, rid)
            owner_fp = request("GET", owner_url, owner.headers, timeout=timeout)
            owner_body = _safe_json(owner_fp)
            log.append({"kind": "owner_baseline", "owner": owner.name, "resource_id": resource_id,
                        "url": owner_url, "status": owner_fp.status, "size": owner_fp.size,
                        "truncated": owner_fp.truncated, **_response_intelligence(owner_fp)})
            owner_kind = _body_kind(owner_fp)
            as_text = not collection and owner_kind == "text"
            as_binary = not collection and owner_kind in BINARY_KINDS
            owner_ok = (_owner_text_ok(owner_fp, resource_id) if as_text
                        else _owner_baseline_ok(owner_fp, owner_body, resource_id, collection))
            if not owner_ok:
                findings.append(_incomplete(owner, resource_id, owner_url, "GET", owner_fp, collection))
                continue
            for accessor in identities:
                if accessor.name == owner.name:
                    continue
                for template in _url_variant_templates(url_template, owner, accessor):
                    url = _with_id(template, rid)
                    fp = request("GET", url, accessor.headers, timeout=timeout)
                    body = _safe_json(fp)
                    log.append({"kind": "accessor", "owner": owner.name, "accessed_by": accessor.name,
                                "resource_id": resource_id, "url": url, "status": fp.status, "size": fp.size,
                                "truncated": fp.truncated, **_response_intelligence(fp)})
                    accessor_kind = _body_kind(fp)
                    if as_binary:
                        judgement = _judge_binary(resource_id, owner_fp, fp)
                    elif accessor_kind != owner_kind or (owner_kind == "json" and body is None):
                        judgement = _judge_unevaluated(resource_id, owner_kind, fp)
                    elif as_text:
                        judgement = _judge_text(resource_id, owner_fp.body, fp)
                    elif collection:
                        judgement = _judge_collection_item(resource_id, owner, owner_body, body, owner_fields,
                                                           _ok(fp))
                    elif isinstance(owner_body, list) or isinstance(body, list):
                        judgement = _judge_list(resource_id, owner, owner_body, body, owner_fields, _ok(fp))
                    else:
                        judgement = _judge_record(resource_id, owner, owner_body, body, owner_fields, _ok(fp))
                    if policy is not None and judgement.verdict != "none":
                        policy_owner_body = owner_body
                        if collection and isinstance(owner_body, list):
                            policy_owner_body = next((item for item in owner_body
                                                      if _identifies(item, resource_id)), None)
                        policy_decision, policy_reason = evaluate_authorization_policy(
                            policy, owner, accessor, policy_owner_body)
                        log[-1]["policy_decision"] = policy_decision
                        log[-1]["policy_reason"] = policy_reason
                        if policy_decision == "allow":
                            # This response is consistent with the operator's explicit access policy.
                            judgement = Judgement("none")
                        elif policy_decision == "unknown":
                            judgement = Judgement(
                                "undetermined",
                                reasons=["authorization policy could not determine whether this read is allowed: "
                                         + policy_reason] + judgement.reasons,
                            )
                        else:
                            judgement.reasons.append("authorization policy expects this read to be denied: "
                                                     + policy_reason)
                    findings.extend(_judgement_findings(judgement, owner, accessor, resource_id, fp, url,
                                                        "GET", owner_fp.status))
    return findings, log


# --- Second pass: a confirmed finding must reproduce ----------------------------------------------------------
#
# One response can differ from the next for reasons unrelated to authorization: a cache, a race, a rate limit that
# briefly opened. So every BOLA finding from the first matrix pass is confirmed only if a second, identical matrix
# pass reproduces it: same owner, accessing identity, resource and URL. A finding that does not reproduce becomes
# undetermined and says why. A leak seen only on the second pass is undetermined too, because it was seen once and
# not confirmed. The second pass runs only when the first pass has something to confirm, and it never runs for
# --stateful, which creates and deletes resources.

_RECHECK_OUTCOMES = ("reproduced", "not_reproduced", "not_rechecked", "second_pass_only")
_RECHECK_NOTES = {
    "not_reproduced": ("The second pass did not reproduce this leak: the same request returned a different result, "
                       "so one response is not enough to confirm it."),
    "not_rechecked": ("The second pass could not check this: the owner's own baseline failed on the second pass, "
                      "so the request was not repeated."),
    "second_pass_only": ("The leak appeared on the second pass only, so the first pass did not reproduce it and it is "
                         "not confirmed."),
}


def _pair_key(f: Finding) -> tuple[str, str, str, str]:
    d = f.details or {}
    return (str(d.get("owner_identity")), str(d.get("accessing_identity")), str(d.get("resource_id")), f.endpoint)


def _owner_resource(f: Finding) -> tuple[str, str]:
    d = f.details or {}
    return (str(d.get("owner_identity")), str(d.get("resource_id")))


def _is_pair(f: Finding) -> bool:
    """A judgement about one request (owner, accessing identity, resource, URL), not an owner-level result."""
    return "accessing_identity" in (f.details or {})


def _downgraded(f: Finding, outcome: str, note: str | None = None, prior: Finding | None = None) -> Finding:
    """The observation as undetermined, with its reason. A first-pass judgement it replaces stays as evidence."""
    evidence = [note or _RECHECK_NOTES[outcome], *f.evidence]
    if prior is not None:
        evidence += [f"first pass: {line}" for line in prior.evidence]
    return Finding(
        check="authorization-undetermined", severity="info", confidence="low", score=0.0,
        evidence=evidence,
        recommendation=("Re-run and compare the two responses. If the result changes between identical requests, look "
                        "for caching, race conditions or rate limiting. Only a result that reproduces is confirmed."),
        endpoint=f.endpoint, method=f.method, status="needs_input",
        details={**(f.details or {}), "recheck": outcome})


def apply_recheck(first: list[Finding], second: list[Finding],
                  interrupted: str | None = None) -> tuple[list[Finding], dict[str, Any]]:
    """Keep a first-pass BOLA finding only if the second pass reproduces it; other findings pass through.

    interrupted is the error that stopped the second pass. Nothing was reproduced then, so every candidate is reported
    as not rechecked, with the error as its reason."""
    second_leaks = {} if interrupted else {_pair_key(f): f for f in second if f.check in BOLA_CHECKS}
    second_blocked = set() if interrupted else {_owner_resource(f) for f in second
                                                if f.check == "authorization-incomplete"}
    interrupted_note = None
    if interrupted:
        interrupted_note = f"The second pass could not complete ({interrupted}), so this request was not repeated."
    counts = dict.fromkeys(_RECHECK_OUTCOMES, 0)
    out: list[Finding] = []
    seen: set[tuple[str, str, str, str]] = set()
    for f in first:
        if f.check not in BOLA_CHECKS and not _is_pair(f):
            out.append(f)
            continue
        key = _pair_key(f)
        seen.add(key)
        leak = second_leaks.get(key)
        if f.check not in BOLA_CHECKS:  # the first pass judged this request undetermined
            if leak is None:
                out.append(f)
            else:
                counts["second_pass_only"] += 1
                out.append(_downgraded(leak, "second_pass_only", prior=f))
            continue
        if leak is not None:
            counts["reproduced"] += 1
            f.details = {**(f.details or {}), "recheck": "reproduced"}
            out.append(f)
            continue
        outcome = "not_rechecked" if interrupted or _owner_resource(f) in second_blocked else "not_reproduced"
        counts[outcome] += 1
        out.append(_downgraded(f, outcome, note=interrupted_note))
    for key, leak in second_leaks.items():
        if key not in seen:
            counts["second_pass_only"] += 1
            out.append(_downgraded(leak, "second_pass_only"))
    candidates = counts["reproduced"] + counts["not_reproduced"] + counts["not_rechecked"]
    return out, {"enabled": True, "ran": True, "candidates": candidates, "interrupted": interrupted, **counts}


def run_matrix_with_recheck(url_template: str, identities: list[Identity], owner_fields: list[str], timeout: float,
                            trail: list[dict[str, Any]], *, scope: str, recheck: bool = True,
                            policy: AuthorizationPolicy | None = None
                            ) -> tuple[list[Finding], dict[str, Any]]:
    """The read-only matrix, then the second pass if there is something to confirm. Every request of both passes goes
    to trail. The second pass is tagged kind 'recheck', so coverage counts its requests and not its checks."""
    first, log = run_authorization_matrix(url_template, identities, "GET", owner_fields, timeout,
                                          policy=policy)
    trail.extend(log)
    candidates = sum(1 for f in first if f.check in BOLA_CHECKS)
    if not recheck or candidates == 0:
        return first, {"scope": scope, "enabled": recheck, "ran": False, "candidates": 0, "interrupted": None,
                       **dict.fromkeys(_RECHECK_OUTCOMES, 0)}
    second_log: list[dict[str, Any]] = []
    second: list[Finding] = []
    interrupted = None
    try:
        second, _ = run_authorization_matrix(url_template, identities, "GET", owner_fields, timeout,
                                             log=second_log, policy=policy)
    except TransportError as exc:
        interrupted = str(exc)
    finally:
        trail.extend({**entry, "kind": "recheck", "of": entry["kind"]} for entry in second_log)
    findings, summary = apply_recheck(first, second, interrupted)
    return findings, {"scope": scope, **summary}


def _stateful_recheck_run(findings: list[Finding], enabled: bool) -> dict[str, Any]:
    """The stateful flow's second-pass summary, counted from the findings that went through it (details['recheck']).
    Its second pass only re-reads what the first pass saw, so it never reports a result seen only on the second pass."""
    counts = {outcome: sum((f.details or {}).get("recheck") == outcome for f in findings)
              for outcome in ("reproduced", "not_reproduced", "not_rechecked")}
    candidates = sum(counts.values())
    return {"scope": "stateful", "enabled": enabled, "ran": enabled and candidates > 0, "candidates": candidates,
            "interrupted": None, "second_pass_only": 0, **counts}


def recheck_report(enabled: bool, runs: list[dict[str, Any]]) -> dict[str, Any]:
    totals = {key: sum(run[key] for run in runs) for key in ("candidates", *_RECHECK_OUTCOMES)}
    return {"enabled": enabled, "totals": totals, "runs": runs}


def _recheck_enabled(args: argparse.Namespace) -> bool:
    if args.no_recheck:
        print("[!] --no-recheck: each finding is confirmed on one response, without a second pass", file=sys.stderr)
        return False
    return True


def _print_recheck(run: dict[str, Any]) -> None:
    if not run["ran"]:
        return
    if run["interrupted"]:
        print(f"    recheck: the second pass stopped ({run['interrupted']}); {run['not_rechecked']} result(s) "
              "could not be rechecked")
        return
    print(f"    recheck: {run['reproduced']} reproduced on a second pass, {run['not_reproduced']} did not "
          f"reproduce, {run['not_rechecked']} could not be rechecked, "
          f"{run['second_pass_only']} seen only on the second pass")


def _entry(kind: str, verb: str, url: str, fp: ResponseFP, rid: str | None, owner: Identity,
           actor: Identity | None) -> dict[str, Any]:
    return {"kind": kind, "verb": verb, "url": url, "status": fp.status, "size": fp.size,
            "truncated": fp.truncated, "partial_response": fp.partial_response, "owner": owner.name,
            "accessed_by": actor.name if actor else None, "resource_id": rid}


def _resource_id_from_location(location: str | None, collection_url: str) -> str | None:
    """Extract one child id from a same-origin Location header; never follow it or accept another origin."""
    if not isinstance(location, str) or not location.strip() or len(location) > 4096:
        return None
    try:
        target = urljoin(collection_url, location.strip())
        base_parts = urlsplit(collection_url)
        target_parts = urlsplit(target)
    except ValueError:
        return None
    if (not same_origin(collection_url, target) or target_parts.username or target_parts.password
            or target_parts.fragment):
        return None
    base_path = base_parts.path.rstrip("/")
    target_path = target_parts.path.rstrip("/")
    prefix = base_path + "/" if base_path else "/"
    if not target_path.startswith(prefix):
        return None
    encoded_id = target_path[len(prefix):]
    try:
        resource_id = unquote(encoded_id, errors="strict")
    except (UnicodeDecodeError, ValueError):
        return None
    # A Location for a nested action or a path containing an encoded slash is not a single resource id.
    if (not resource_id or "/" in resource_id or "\\" in resource_id or resource_id in (".", "..")
            or len(resource_id) > 256 or any(ord(ch) < 32 for ch in resource_id)):
        return None
    return resource_id


def _create_resource(creator: Identity, collection_url: str, body: dict[str, Any],
                     timeout: float) -> tuple[str | None, ResponseFP, str]:
    url = fill_url(collection_url, creator)
    fp = request("POST", url, {**creator.headers, "Content-Type": "application/json"},
                 data=json.dumps(body).encode(), timeout=timeout)
    if fp.status not in (200, 201):
        return None, fp, url
    created = _safe_json(fp)
    rid = _item_id(created)
    if rid is None:
        rid = _resource_id_from_location(fp.header_values.get("location"), url)
    return rid, fp, url


def _setup_failed(url: str, fp: ResponseFP) -> Finding:
    why = ("the response contains no recognised resource id and no usable same-origin Location header"
           if fp.status in (200, 201) else f"HTTP {fp.status}")
    return Finding(
        check="stateful-flow-setup", severity="info", confidence="high", score=0.0,
        evidence=[f"POST {url} as the first identity did not create a resource: {why}. "
                  "The stateful checks did not run."],
        recommendation="Return a recognised resource id in the JSON body or a same-origin Location header that "
                       "points to the newly created child resource; otherwise check the creator's headers and "
                       "--create-body, or use read-only matrix mode.",
        endpoint=url, method="POST", status="setup_failed",
        details={"reason": why, "http_status": fp.status},
    )


def _probe_payload(pre: Any) -> dict[str, Any] | None:
    """A change the owner's record can show: a total, or an item name. None if the record has neither."""
    if isinstance(pre, dict) and "total" in pre:
        return {"total": 0.02 if pre["total"] == 0.01 else 0.01}
    if isinstance(pre, dict) and "item" in pre:
        return {"item": "api-sentinel-probe" if pre["item"] != "api-sentinel-probe" else "api-sentinel-probe-2"}
    return None


def _applied(pre: Any, after: Any, payload: dict[str, Any]) -> bool:
    return (isinstance(pre, dict) and isinstance(after, dict)
            and all(after.get(k) == v for k, v in payload.items())
            and any(pre.get(k) != v for k, v in payload.items()))


def _effect_visible(verb: str, pre: Any, expected: dict[str, Any] | None, read: ResponseFP) -> bool:
    """Whether a read of the owner's record shows the write: the probed values for PATCH and PUT, a gone record for
    DELETE. Judged from the record, never from the status code of the write."""
    if verb == "DELETE":
        return read.status in (404, 410)
    return _applied(pre, _unwrap(_safe_json(read)), expected or {})


def _already(pre: Any, expect: dict[str, Any]) -> bool:
    """The owner's record already shows every expected value before the request, so no effect could be seen."""
    return isinstance(pre, dict) and all(pre.get(k) == v for k, v in expect.items())


def _owner_read(owner: Identity, owner_url: str, rid: str, accessor: Identity, timeout: float,
                trail: list[dict[str, Any]]) -> ResponseFP:
    """The owner's own read of the record after a write. It is the only evidence a write is judged by."""
    fp = request("GET", owner_url, owner.headers, timeout=timeout)
    trail.append(_entry("verify", "GET", owner_url, fp, rid, owner, accessor))
    return fp


def _write_undetermined(verb: str, url: str, owner: Identity, accessor: Identity, rid: str,
                        reason: str, action: str | None = None) -> Finding:
    subject = f"action '{action}' (POST)" if action else verb
    if action:
        recommendation = ("Check the action's 'expect' values: they must be what the record shows after the action, "
                          "and not what it already shows. Then re-run.")
    else:
        recommendation = ("Re-read the resource once the operation completes, or declare a probe field in the record, "
                          "then re-run.")
    return Finding(
        check="authorization-undetermined", severity="info", confidence="low", score=0.0,
        evidence=[f"'{accessor.name}' tried {subject} on resource_id={rid} of '{owner.name}': {reason}"],
        recommendation=recommendation,
        endpoint=url, method=verb, status="needs_input",
        details={"class": "BOLA / Broken Object Level Authorization", "owner_identity": owner.name,
                 "accessing_identity": accessor.name, "resource_id": rid, **({"action": action} if action else {})},
    )


def _cleanup(creator: Identity, rid: str, creator_url: str, timeout: float,
             trail: list[dict[str, Any]]) -> list[Finding]:
    """Best-effort cleanup with explicit uncertainty and a post-delete verification read."""
    def residue(message: str, status: int | None = None) -> list[Finding]:
        evidence = [f"resource_id={rid} created by '{creator.name}': {message}"]
        details: dict[str, Any] = {"owner_identity": creator.name, "resource_id": rid,
                                   "cleanup_verified": False}
        if status is not None:
            evidence[0] += f" (HTTP {status})"
            details["http_status"] = status
        finding = Finding(
            check="stateful-cleanup", severity="info", confidence="low", score=0.0,
            evidence=evidence,
            recommendation="Inspect the disposable test environment and remove the resource manually if it remains. "
                           "A failed or ambiguous cleanup check is not proof that the resource was deleted.",
            endpoint=creator_url, method="DELETE", status="residue_or_unknown", details=details,
        )
        if _REQUEST_BUDGET is not None:
            _REQUEST_CLEANUP_FINDINGS.append(finding)
        return [finding]

    try:
        still = request("GET", creator_url, creator.headers, timeout=timeout, _cleanup=True)
    except (TransportError, RequestSafetyStop) as exc:
        return residue(f"cleanup pre-check could not complete: {exc}")
    trail.append(_entry("cleanup_check", "GET", creator_url, still, rid, creator, None))
    if still.status in (404, 410):
        return []
    if not _ok(still):
        return residue("cleanup pre-check returned a status that does not establish whether the resource exists",
                       still.status)
    try:
        deleted = request("DELETE", creator_url, creator.headers, timeout=timeout, _cleanup=True)
    except (TransportError, RequestSafetyStop) as exc:
        return residue(f"cleanup DELETE could not be confirmed: {exc}")
    trail.append(_entry("cleanup", "DELETE", creator_url, deleted, rid, creator, None))
    try:
        verify = request("GET", creator_url, creator.headers, timeout=timeout, _cleanup=True)
    except (TransportError, RequestSafetyStop) as exc:
        return residue(f"post-delete verification could not complete: {exc}", deleted.status)
    trail.append(_entry("cleanup_verify", "GET", creator_url, verify, rid, creator, None))
    if verify.status in (404, 410):
        return []
    if _ok(verify):
        return residue("resource still responds to the creator after cleanup DELETE", deleted.status)
    return residue("post-delete verification returned an inconclusive status", verify.status)


_REREAD_NOTES = {
    "read": "The second read did not reproduce the leak, so one response is not enough to confirm it.",
    "write": "The owner's record was read again and did not show the write's effect, so one read is not enough to "
             "confirm it.",
}


def _confirm_on_reread(finding: Finding, reproduced: bool, *, kind: str, error: str | None = None) -> Finding:
    """The second pass for one attempt. A finding is kept only if the second read shows its effect again. If that
    read could not be made (error), the finding is not rechecked, and says why. kind is 'read' or 'write'."""
    if error is not None:
        return _downgraded(finding, "not_rechecked",
                           note=f"The second pass could not complete ({error}), so this result was not rechecked.")
    if reproduced:
        finding.details = {**(finding.details or {}), "recheck": "reproduced"}  # as apply_recheck does
        return finding
    return _downgraded(finding, "not_reproduced", note=_REREAD_NOTES[kind])


@dataclass
class _Attempt:
    """One attempt's context: the resource, its owner, the accessor, the owner's record URL and the run's settings."""
    rid: str
    creator: Identity
    attacker: Identity
    creator_url: str
    timeout: float
    trail: list[dict[str, Any]]
    recheck: bool
    workflow_state_field: str | None = None
    workflow_observations: list[dict[str, Any]] | None = None


def _capture_workflow_observation(resource_id: str, actor: Identity, operation: str,
                                  before_resource: Any, operation_response: ResponseFP,
                                  after_response: ResponseFP, state_field: str | None,
                                  observations: list[dict[str, Any]] | None) -> None:
    """Record only the state field seen in owner-side reads; never infer state from HTTP status alone."""
    if not state_field or observations is None:
        return
    before_body = _unwrap(before_resource)
    after_raw, after_json_valid = _safe_json_result(after_response)
    after_is_absent = after_response.status in (404, 410)
    after_is_present = _ok(after_response) and not after_response.partial_response and after_json_valid
    after_body = _unwrap(after_raw) if after_is_present else None
    before_state = extract_workflow_state(before_body, state_field)
    after_state = extract_workflow_state(after_body, state_field)
    after_presence: bool | None = (False if after_is_absent else
                                   True if after_is_present else None)
    state_diff = diff_resource_state(
        before_body, after_body, before_present=True, after_present=after_presence)

    if before_state is None or after_state is None:
        outcome = "unknown"
        before_state = before_state or "unknown"
        after_state = after_state or "unknown"
    elif operation_response.status in (401, 403):
        outcome = "denied"
    elif before_state != after_state:
        # The authoritative owner read shows the state changed, even if the write response was unusual.
        outcome = "applied"
    else:
        # A 2xx with no state change can be a no-op or an operation on another property.
        outcome = "unknown"

    observations.append({
        "resource_id": resource_id,
        "principal": actor.name,
        "roles": list(actor.roles),
        "operation": operation,
        "from": before_state,
        "to": after_state,
        "outcome": outcome,
        "state_diff": state_diff,
    })


def _judge_write(att: _Attempt, verb: str, url: str, fp: ResponseFP, after_fp: ResponseFP,
                 visible: Callable[[ResponseFP], bool], *, what: str, action: str | None = None) -> list[Finding]:
    """The verdict for one write. It comes from the owner's own read afterwards (after_fp), judged by visible(), and
    never from the status of the write alone. A visible effect is confirmed, and the second pass must see it again on a
    second read of the owner's record. The write itself is never sent twice. A success status without an effect is
    no_effect; 202, 400 and 422 are undetermined."""
    subject = f"action '{action}' (POST)" if action else verb
    details = {"class": "BOLA / Broken Object Level Authorization", "owner_identity": att.creator.name,
               "accessing_identity": att.attacker.name, "resource_id": att.rid, "http_status": fp.status,
               "response_bytes": fp.size,
               "workflow": "create-then-action" if action else "create-then-cross-access",
               **({"action": action} if action else {})}
    if after_fp.partial_response:
        return [_write_undetermined(
            verb, url, att.creator, att.attacker, att.rid,
            "the owner's verification read returned a partial HTTP representation, so the operation's effect "
            "cannot be confirmed from a complete resource state", action=action)]
    if visible(after_fp):
        effect = "the resource is gone" if verb == "DELETE" else "the change is visible in the owner's record"
        target = "this action" if action else "this verb"
        sent = "request" if action else "write"
        finding = Finding(
            check="stateful-authorization-boundary", severity="high", confidence="high", score=90.0,
            evidence=[f"'{att.attacker.name}' sent {what} for resource_id={att.rid} (HTTP {fp.status})",
                      f"the owner's own read afterwards shows the effect: {effect}",
                      "judged from the owner's record, not from the status code",
                      f"expected: a non-owner's {subject} must be rejected before it takes effect"],
            recommendation=f"Verify server-side ownership checks on {target}: a non-owner {sent} must be rejected "
                           "before it takes effect.",
            endpoint=url, method=verb, status="confirmed", details=details)
        if not att.recheck:
            return [finding]
        # The write is not sent again: a second write would be a second destructive action. The owner's record is read
        # once more instead, and the effect must still be there for the finding to stand.
        try:
            again = request("GET", att.creator_url, att.creator.headers, timeout=att.timeout)
        except TransportError as exc:
            return [_confirm_on_reread(finding, False, kind="write", error=str(exc))]
        att.trail.append({**_entry("recheck", "GET", att.creator_url, again, att.rid, att.creator, att.attacker),
                          "of": "verify"})
        return [_confirm_on_reread(finding, visible(again), kind="write")]
    if fp.status == 202:
        return [_write_undetermined(verb, url, att.creator, att.attacker, att.rid,
                                    "HTTP 202 was accepted but the owner's record has not changed yet; the effect "
                                    "may be asynchronous", action=action)]
    if _ok(fp):
        no_effect = "No action: a success status without an effect is not reported as a finding."
        if action:
            no_effect += (" If this action should change the record, check that its 'expect' names the field and value "
                          "the record shows afterwards.")
        return [Finding(
            check="stateful-no-effect", severity="info", confidence="high", score=0.0,
            evidence=[f"{what} by '{att.attacker.name}' returned HTTP {fp.status}, but the owner's record did not "
                      "change: no unauthorized modification was observed"],
            recommendation=no_effect, endpoint=url, method=verb, status="no_effect", details=details)]
    if fp.status in (400, 422):
        return [_write_undetermined(verb, url, att.creator, att.attacker, att.rid,
                                    f"HTTP {fp.status}: the target rejected the request and changed nothing, so the "
                                    "response does not show whether authorization was checked", action=action)]
    return []


def _action_response_disclosure(action: PostAction, url: str, pre: Any, fp: ResponseFP,
                                att: _Attempt) -> tuple[Finding | None, str | None]:
    """Compare explicitly protected owner fields with one accessor POST response, without retaining field values.

    A POST can return private data while leaving the resource unchanged. This check is opt-in per field path and
    never repeats the POST. Missing, partial, truncated, malformed or non-scalar evidence remains undetermined.
    """
    if not action.protected_response_fields:
        return None, None

    baseline_values: dict[str, Any] = {}
    unavailable = 0
    for path in action.protected_response_fields:
        present, value = _json_field_present(pre, path)
        # Nulls and compound values are intentionally not used as equality tokens: they are too weak or ambiguous.
        if not present or value is None or not isinstance(value, (str, int, float, bool)):
            unavailable += 1
            continue
        baseline_values[path] = value

    if not fp.body and fp.size == 0 and not fp.partial_response and not fp.truncated and not fp.decode_error:
        # A complete empty response (for example HTTP 204) contains no JSON field values to disclose.
        return None, None
    response_value, response_valid = _safe_json_result(fp)
    if fp.partial_response or fp.truncated or fp.decode_error or not response_valid:
        return None, "the action response was not a complete, valid JSON representation"
    response_value = _unwrap(response_value)

    matches = 0
    compared = 0
    for path, expected in baseline_values.items():
        present, observed = _json_field_present(response_value, path)
        if not present or observed is None or not isinstance(observed, (str, int, float, bool)):
            continue
        compared += 1
        if type(observed) is type(expected) and observed == expected:
            matches += 1

    if matches:
        finding = Finding(
            check="stateful-authorization-boundary", severity="high", confidence="high", score=90.0,
            evidence=[
                f"'{att.attacker.name}' invoked POST action '{action.name}' for a resource owned by "
                f"'{att.creator.name}' (HTTP {fp.status})",
                f"the response contained {matches} explicitly protected field value(s) matching the owner's "
                "pre-action resource snapshot",
                "field names and values are omitted; the POST was sent once and was not replayed",
                "expected: a non-owner action response must not disclose protected values from another identity's "
                "resource",
            ],
            recommendation=("Enforce object-level authorization before constructing the action response. Review the "
                            "explicit protected_response_fields configuration and verify the endpoint with a "
                            "separate read-only check; do not replay a potentially state-changing POST."),
            endpoint=url, method="POST", status="confirmed",
            details={
                "class": "BOLA / Broken Object Level Authorization",
                "owner_identity": att.creator.name,
                "accessing_identity": att.attacker.name,
                "resource_id": att.rid,
                "action": action.name,
                "http_status": fp.status,
                "response_bytes": fp.size,
                "evidence_kind": "response_data_disclosure",
                "protected_response_fields_configured": len(action.protected_response_fields),
                "protected_response_fields_matched": matches,
                "protected_response_fields_unavailable": unavailable,
                "post_replayed": False,
            },
        )
        return finding, None

    if unavailable or compared < len(baseline_values):
        return None, ("one or more configured protected fields were absent from the owner baseline or the action "
                      "response, so the response-only comparison was incomplete")
    return None, None


def _safe_operation_log_url(url: str) -> str:
    """Log only the same-origin host; operation paths and queries can be opaque bearer capabilities."""
    try:
        parts = urlsplit(url)
        return urlunsplit((parts.scheme, parts.netloc, "/<redacted-operation-resource>", "", ""))
    except ValueError:
        return "<redacted-operation-url>"


def _async_operation_location(post_url: str, fp: ResponseFP) -> tuple[str | None, str | None]:
    location = fp.header_values.get("location")
    if not isinstance(location, str) or not location.strip() or len(location) > 4096:
        return None, "the HTTP 202 response did not include a usable Location header"
    if any(ord(ch) < 32 for ch in location):
        return None, "the HTTP 202 Location header contained control characters"
    try:
        target = urljoin(post_url, location.strip())
        parts = urlsplit(target)
    except ValueError:
        return None, "the HTTP 202 Location header was not a valid URL"
    if (not same_origin(post_url, target) or parts.username or parts.password or parts.fragment
            or not parts.path.startswith("/")):
        return None, "the HTTP 202 Location target was not a safe same-origin operation URL"
    try:
        _check_scheme_and_host(target)
    except ConfigError:
        return None, "the HTTP 202 Location target was outside the configured host scope"
    return target, None


def _poll_async_operation(action: PostAction, post_url: str, post_response: ResponseFP,
                          att: _Attempt) -> tuple[str, int, str]:
    """Poll a same-origin Location resource using bounded GETs; never replay the triggering POST."""
    policy = action.async_operation
    if policy is None:
        return "not_configured", 0, ""
    operation_url, location_error = _async_operation_location(post_url, post_response)
    if operation_url is None:
        return "incomplete", 0, location_error or "operation Location was unavailable"

    for poll_number in range(1, policy.max_polls + 1):
        if poll_number > 1 and policy.interval_seconds:
            if _REQUEST_BUDGET is not None:
                _REQUEST_BUDGET.check_deadline()
                remaining = _REQUEST_BUDGET.deadline - time.monotonic()
                if policy.interval_seconds >= remaining:
                    return "pending_timeout", poll_number - 1, "the scan deadline would expire before the next poll"
            time.sleep(policy.interval_seconds)
        try:
            poll_fp = request("GET", operation_url, att.attacker.headers, timeout=att.timeout)
        except TransportError:
            return "incomplete", poll_number - 1, "the operation status endpoint could not be read"
        att.trail.append(_entry("async_poll", "GET", _safe_operation_log_url(operation_url), poll_fp,
                                att.rid, att.creator, att.attacker))
        if poll_fp.status not in (200, 202) or poll_fp.partial_response or poll_fp.truncated or poll_fp.decode_error:
            return "incomplete", poll_number, "the operation status response was not a complete HTTP 200/202 response"
        status_document, valid = _safe_json_result(poll_fp)
        if not valid or not isinstance(status_document, dict):
            return "incomplete", poll_number, "the operation status response was not a complete JSON object"
        found, raw_state = _json_field_present(status_document, policy.status_field)
        if not found or not isinstance(raw_state, str) or not raw_state.strip():
            return "incomplete", poll_number, "the configured operation status field was missing or invalid"
        state = raw_state.strip().casefold()
        if state in policy.success_values:
            return "completed", poll_number, ""
        if state in policy.failure_values:
            return "failed", poll_number, ""
        if state not in policy.pending_values:
            return "unknown", poll_number, "the operation returned a status not declared in the policy"
    return "pending_timeout", policy.max_polls, "the operation remained pending after the configured poll limit"


def _action_attempt(action: PostAction, url: str, pre: Any, att: _Attempt,
                    pre_raw: Any | None = None) -> list[Finding]:
    """One POST sub-action, sent once as the accessor. It has taken effect when the owner's record shows action.expect
    after the request and did not show it before. A record that already shows it cannot show the effect: then no request
    is sent and the result is undetermined."""
    if action.expect and _already(pre, action.expect):
        return [_write_undetermined("POST", url, att.creator, att.attacker, att.rid,
                                    f"the owner's record already shows the result of '{action.name}' before any "
                                    "request, so its effect cannot be seen. No request was sent", action=action.name)]
    body = action.body
    fp = request("POST", url, {**att.attacker.headers, "Content-Type": "application/json"},
                 data=json.dumps(body).encode(), timeout=att.timeout)
    att.trail.append({**_entry("attempt", "POST", url, fp, att.rid, att.creator, att.attacker), "action": action.name})
    response_finding, response_uncertainty = _action_response_disclosure(action, url, pre, fp, att)
    findings: list[Finding] = [response_finding] if response_finding is not None else []
    async_outcome = "not_used"
    async_polls = 0
    async_note = ""
    if action.expect and fp.status == 202 and action.async_operation is not None:
        async_outcome, async_polls, async_note = _poll_async_operation(action, url, fp, att)
        async_details = {"outcome": async_outcome, "polls": async_polls, "post_replayed": False}
        for finding in findings:
            details = dict(finding.details or {})
            details["async_operation"] = async_details
            finding.details = details
        if async_outcome not in ("completed", "failed"):
            uncertain = _write_undetermined(
                "POST", url, att.creator, att.attacker, att.rid,
                f"HTTP 202 was accepted, but the asynchronous operation could not be verified ({async_outcome}): "
                f"{async_note or 'operation state is not terminal'}; the POST was not repeated",
                action=action.name,
            )
            uncertain.details = {**(uncertain.details or {}), "async_operation": async_details}
            findings.append(uncertain)
            return findings
    if action.expect:
        # An asynchronous action is checked only after its status resource reaches a declared terminal state.
        # The original POST is never replayed; the owner-side read verifies the resulting resource state.
        after_fp = _owner_read(att.creator, att.creator_url, att.rid, att.attacker, att.timeout, att.trail)
        _capture_workflow_observation(att.rid, att.attacker, action.name,
                                      pre if pre_raw is None else pre_raw, fp, after_fp,
                                      att.workflow_state_field, att.workflow_observations)
        judged = _judge_write(att, "POST", url, fp, after_fp,
                              lambda read: _applied(pre, _unwrap(_safe_json(read)), action.expect),
                              what=f"action '{action.name}' (POST, body {json.dumps(body)})",
                              action=action.name)
        if action.async_operation is not None and fp.status == 202:
            async_details = {"outcome": async_outcome, "polls": async_polls, "post_replayed": False}
            for finding in judged:
                details = dict(finding.details or {})
                details["async_operation"] = async_details
                finding.details = details
        findings.extend(judged)
    elif response_finding is None:
        if response_uncertainty:
            findings.append(_write_undetermined("POST", url, att.creator, att.attacker, att.rid,
                                                response_uncertainty, action=action.name))
        else:
            findings.append(Finding(
                check="stateful-no-effect", severity="info", confidence="medium", score=0.0,
                evidence=[f"'{att.attacker.name}' invoked response-only POST action '{action.name}' (HTTP {fp.status}); "
                          "none of the explicitly protected values matched the owner's pre-action snapshot"],
                recommendation=("No response disclosure was observed for the configured fields. This response-only "
                                "check does not assess whether the action changed server state."),
                endpoint=url, method="POST", status="no_effect",
                details={"action": action.name, "evidence_kind": "response_only_check",
                         "protected_response_fields_configured": len(action.protected_response_fields),
                         "post_replayed": False},
            ))
    return findings


def _stateful_attempt(verb: str, url: str, rid: str, creator: Identity, attacker: Identity, creator_url: str,
                      owner_status: int, pre_raw: Any, pre: Any, fields: list[str], timeout: float,
                      trail: list[dict[str, Any]], recheck: bool = True,
                      workflow_state_field: str | None = None,
                      workflow_observations: list[dict[str, Any]] | None = None) -> list[Finding]:
    if verb == "GET":
        fp = request("GET", url, attacker.headers, timeout=timeout)
        trail.append(_entry("attempt", "GET", url, fp, rid, creator, attacker))
        judgement = _judge_record(rid, creator, pre_raw, _safe_json(fp), fields, _ok(fp))
        first = _judgement_findings(judgement, creator, attacker, rid, fp, url, "GET", owner_status,
                                    leak_check="stateful-authorization-boundary")
        if not recheck or not any(f.check in BOLA_CHECKS for f in first):
            return first
        # The second pass repeats the read: a read is safe to repeat, so a leak is confirmed only if it reproduces.
        try:
            again = request("GET", url, attacker.headers, timeout=timeout)
        except TransportError as exc:
            return [_confirm_on_reread(f, False, kind="read", error=str(exc)) if f.check in BOLA_CHECKS else f
                    for f in first]
        trail.append({**_entry("recheck", "GET", url, again, rid, creator, attacker), "of": "attempt"})
        second = _judge_record(rid, creator, pre_raw, _safe_json(again), fields, _ok(again))
        reproduced = any(f.check in BOLA_CHECKS for f in _judgement_findings(
            second, creator, attacker, rid, again, url, "GET", owner_status,
            leak_check="stateful-authorization-boundary"))
        return [_confirm_on_reread(f, reproduced, kind="read") if f.check in BOLA_CHECKS else f for f in first]
    att = _Attempt(rid, creator, attacker, creator_url, timeout, trail, recheck,
                   workflow_state_field, workflow_observations)
    if verb in ("PATCH", "PUT"):
        payload = _probe_payload(pre)
        if payload is None:
            return [_write_undetermined(verb, url, creator, attacker, rid,
                                        "the record has neither a 'total' nor an 'item' field to probe, so no write "
                                        "was sent")]
        # PATCH sends only the probed field. PUT replaces the whole record, so it sends the owner's record with
        # that field changed; a PUT with only the probed field is a different request, often a rejected one.
        body = payload if verb == "PATCH" else {**pre, **payload}
        fp = request(verb, url, {**attacker.headers, "Content-Type": "application/json"},
                     data=json.dumps(body).encode(), timeout=timeout)
        trail.append(_entry("attempt", verb, url, fp, rid, creator, attacker))
        after_fp = _owner_read(creator, creator_url, rid, attacker, timeout, trail)
        _capture_workflow_observation(rid, attacker, verb, pre_raw, fp, after_fp,
                                      workflow_state_field, workflow_observations)
        return _judge_write(att, verb, url, fp, after_fp, lambda read: _effect_visible(verb, pre, payload, read),
                            what=f"{verb} {json.dumps(body)}")
    fp = request("DELETE", url, attacker.headers, timeout=timeout)
    trail.append(_entry("attempt", "DELETE", url, fp, rid, creator, attacker))
    after_fp = _owner_read(creator, creator_url, rid, attacker, timeout, trail)
    _capture_workflow_observation(rid, attacker, "DELETE", pre_raw, fp, after_fp,
                                  workflow_state_field, workflow_observations)
    return _judge_write(att, "DELETE", url, fp, after_fp, lambda read: _effect_visible("DELETE", pre, None, read),
                        what="DELETE")


def _attempts(item_url_template: str, actions: list[PostAction], owner: Identity, accessor: Identity
              ) -> list[tuple[str | PostAction, str]]:
    """Every attempt against one accessor, in order: each verb, then each POST action. Each one is tried on every URL
    variant of its template (see _url_variant_templates)."""
    out: list[tuple[str | PostAction, str]] = []
    for verb in _STATEFUL_VERBS:
        out += [(verb, template) for template in _url_variant_templates(item_url_template, owner, accessor)]
    for action in actions:
        out += [(action, template) for template in _url_variant_templates(action.url, owner, accessor)]
    return out


def run_stateful_flow(collection_url: str, item_url_template: str, identities: list[Identity],
                      create_body: dict[str, Any], timeout: float, allow_destructive: bool = False,
                      owner_fields: list[str] | None = None,
                      log: list[dict[str, Any]] | None = None, recheck: bool = True,
                      actions: list[PostAction] | None = None,
                      workflow_state_field: str | None = None,
                      workflow_observations: list[dict[str, Any]] | None = None) -> list[Finding]:
    """Create a resource as the first identity. For every other identity and every verb, create a fresh copy
    and try the verb on it. Reads are judged like matrix reads. Writes are judged by the owner's own read
    afterwards, so neither a 2xx nor a 403 on a write is evidence on its own. Each created resource is removed
    afterwards if it still exists. Every request is appended to `log` when a list is given. With `recheck`, a leak is
    confirmed only if a second read (for reads) or a second read of the owner's record (for writes) shows it again.
    With `actions`, each declared POST sub-action is also tried, after the verbs, and is judged like a write.
    """
    if not allow_destructive:
        raise DestructiveOperationRefused(
            "the stateful flow creates, modifies and deletes resources on the target. "
            "Re-run with --allow-destructive only against a disposable environment.")
    if len(identities) < 2:
        raise ConfigError("the stateful flow needs at least two identities")
    fields = owner_fields or OWNER_FIELDS_DEFAULT
    trail = log if log is not None else []
    creator, *others = identities
    findings: list[Finding] = []
    for attacker in others:
        for attempt, template in _attempts(item_url_template, actions or [], creator, attacker):
            rid, create_fp, create_url = _create_resource(creator, collection_url, create_body, timeout)
            trail.append(_entry("create", "POST", create_url, create_fp, None, creator, attacker))
            if rid is None:
                findings.append(_setup_failed(create_url, create_fp))
                return findings
            url = _with_id(template, rid)
            creator_url = fill_url(item_url_template, creator, rid)
            try:
                pre_fp = request("GET", creator_url, creator.headers, timeout=timeout)
                trail.append(_entry("baseline", "GET", creator_url, pre_fp, rid, creator, attacker))
                pre_raw = _safe_json(pre_fp)
                pre = _unwrap(pre_raw)
                if _ok(pre_fp) and _identifies(pre, rid):
                    if isinstance(attempt, PostAction):
                        att = _Attempt(rid, creator, attacker, creator_url, timeout, trail, recheck,
                                       workflow_state_field, workflow_observations)
                        findings.extend(_action_attempt(attempt, url, pre, att, pre_raw))
                    else:
                        findings.extend(_stateful_attempt(attempt, url, rid, creator, attacker, creator_url,
                                                          pre_fp.status, pre_raw, pre, fields, timeout, trail, recheck,
                                                          workflow_state_field, workflow_observations))
                else:
                    findings.append(_incomplete(creator, rid, creator_url, "GET", pre_fp, False))
            finally:
                # Even a failed baseline or interrupted attempt must try to remove the resource we just created.
                findings.extend(_cleanup(creator, rid, creator_url, timeout, trail))
    return findings


def explain_finding(f: Finding) -> str:
    """Evidence-engine formatter: turn a Finding into the human-readable
    'why was this flagged' block shown in the console and the HTML report."""
    d = f.details or {}
    lines = [f"WHY THIS WAS FLAGGED  [{f.check}]", ""]
    if d.get("owner_identity"):
        lines.append(f"  Owner identity:      {d['owner_identity']}")
    if d.get("accessing_identity"):
        lines.append(f"  Accessing identity:  {d['accessing_identity']}")
    if d.get("resource_id") is not None:
        lines.append(f"  Resource:            {d['resource_id']}")
    if d.get("action"):
        lines.append(f"  Action:              {d['action']}")
    lines.append(f"  Request:             {f.method} {f.endpoint}")
    if d.get("http_status") is not None:
        lines.append(f"  Response:            HTTP {d['http_status']}, {d.get('response_bytes', '?')} bytes")
    lines.append("")
    lines.append("  Evidence:")
    lines.extend(f"    - {e}" for e in f.evidence)
    lines.append("")
    lines.append(f"  Confidence: {f.confidence.upper()}   Severity: {f.severity.upper()}   Score: {f.score:.0f}/100")
    lines.append("")
    lines.append("  Why it matters: an identity other than the resource owner received data for that resource.")
    lines.append(f"  Recommended verification: {f.recommendation}")
    return "\n".join(lines)


def categorize(f: Finding) -> str:
    """The one category a result belongs to. A BOLA check name alone is not confirmation."""
    if f.check in BOLA_CHECKS and f.status == "confirmed":
        return "confirmed"
    if f.status == "needs_input" or (f.check in BOLA_CHECKS and f.status in (
            "needs_manual_confirmation", "not_reproduced", "not_rechecked", "second_pass_only")):
        return "undetermined"
    if f.status in ("setup_failed", "skipped"):
        return "incomplete"
    if f.status in ("residue", "residue_or_unknown"):
        return "residue"
    return "info"


_CALIBRATION_VERSION = "bola-impact-v1"
_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_CRITICAL_CONTEXT_REQUIREMENTS = [
    "verified sensitivity and business value of the affected data or action",
    "measured breadth (number of users, tenants, or resources affected)",
    "verified privilege boundary and realistic attacker preconditions",
    "reproducible business impact beyond a single test resource",
]


def _calibrate_finding(finding: Finding) -> Finding:
    """Conservatively calibrate a confirmed BOLA lead without pretending to calculate CVSS.

    Severity expresses provisional impact, confidence expresses evidence strength. A single-resource
    authorization test cannot establish Critical business impact, even when the response is repeatable.
    """
    if categorize(finding) != "confirmed":
        return finding
    details = dict(finding.details or {})
    existing = details.get("calibration")
    recheck = details.get("recheck")
    allowed_rechecks = set(_RECHECK_OUTCOMES)

    # A current-looking calibration block must never bypass validation of its source
    # outcome. Reports and Finding objects can be assembled by library callers, so
    # malformed or unsupported recheck labels are not evidence of reproduction.
    if "recheck" in details and (not isinstance(recheck, str) or recheck not in allowed_rechecks):
        details["original_check"] = finding.check
        details.pop("calibration", None)
        details["confirmation_downgrade"] = {
            "reason": "the supplied second-pass outcome is missing or unrecognized",
            "recheck": "invalid",
        }
        details["recheck"] = "invalid"
        finding.check = "authorization-undetermined"
        finding.severity = "info"
        finding.confidence = "low"
        finding.score = 0.0
        finding.status = "needs_input"
        finding.evidence = [
            "The second-pass metadata was invalid; this behavior is not confirmed.",
            *finding.evidence,
        ]
        finding.recommendation = (
            "Review the first and second observations, discard the invalid second-pass metadata, "
            "then repeat the same authorized check before treating this as a finding."
        )
        finding.details = details
        return finding

    if (isinstance(existing, dict) and existing.get("model") == _CALIBRATION_VERSION
            and recheck not in ("not_reproduced", "not_rechecked", "second_pass_only")):
        # The idempotency shortcut is safe only for a structurally consistent
        # assessment. In particular, no-recheck outcomes cannot retain high
        # confidence, and the recorded recheck must match the source observation.
        expected_recheck = recheck or "not_recorded"
        expected_basis = (
            "the same owner/accessor/resource result reproduced on the second pass"
            if recheck == "reproduced" else
            "no second-pass reproduction is recorded; confidence is capped at medium"
        )
        score_is_finite = (isinstance(finding.score, (int, float)) and not isinstance(finding.score, bool)
                           and math.isfinite(float(finding.score)))
        impact_basis = ("cross_identity_response_data_disclosure"
                        if details.get("evidence_kind") == "response_data_disclosure" else
                        "cross_identity_read" if (finding.method or "").upper() in {"GET", "HEAD"} else
                        "cross_identity_state_change")
        consistent = (
            existing.get("recheck") == expected_recheck
            and existing.get("confidence_basis") == expected_basis
            and existing.get("impact_basis") == impact_basis
            and existing.get("automatic_severity_ceiling") == "high"
            and existing.get("score_semantics") == "heuristic evidence score, not CVSS and not a business-impact score"
            and existing.get("impact_assessed") is False
            and existing.get("critical_not_inferred") is True
            and _SEVERITY_RANK.get(finding.severity, 99) <= _SEVERITY_RANK["high"]
            and (recheck == "reproduced" or finding.confidence != "high")
            and score_is_finite
            and (finding.confidence == "high" or float(finding.score) <= 70.0)
        )
        if consistent:
            finding.details = details
            return finding

    original_severity = (existing.get("original_automated_severity", finding.severity)
                         if isinstance(existing, dict) else finding.severity)
    if _SEVERITY_RANK.get(finding.severity, 0) > _SEVERITY_RANK["high"]:
        finding.severity = "high"

    if recheck in ("not_reproduced", "not_rechecked", "second_pass_only"):
        # Do not let a stale or malformed Finding retain confirmed status when its own
        # second-pass metadata says that the behavior was not reproduced or not checked.
        details["original_check"] = finding.check
        details.pop("calibration", None)
        details["confirmation_downgrade"] = {
            "reason": "the second-pass outcome does not support a confirmed result",
            "recheck": recheck,
        }
        finding.check = "authorization-undetermined"
        finding.severity = "info"
        finding.confidence = "low"
        finding.score = 0.0
        finding.status = "needs_input"
        finding.evidence = [
            f"The second-pass result was {recheck}; this behavior is not confirmed.",
            *finding.evidence,
        ]
        finding.recommendation = (
            "Review the first and second observations, investigate caching, timing, rate limits, or baseline "
            "instability, then repeat the same authorized check before treating it as a finding."
        )
        finding.details = details
        return finding

    if recheck == "reproduced":
        confidence_basis = "the same owner/accessor/resource result reproduced on the second pass"
    else:
        confidence_basis = "no second-pass reproduction is recorded; confidence is capped at medium"
        if _CONFIDENCE_RANK.get(finding.confidence, 0) > _CONFIDENCE_RANK["medium"]:
            finding.confidence = "medium"

    if finding.confidence != "high":
        finding.score = min(float(finding.score), 70.0)
    else:
        finding.score = min(max(float(finding.score), 0.0), 100.0)

    method = (finding.method or "").upper()
    if details.get("evidence_kind") == "response_data_disclosure":
        impact_basis = "cross_identity_response_data_disclosure"
        severity_basis = (
            "A non-owner POST response contained explicitly protected values matching the owner's pre-action "
            "resource snapshot. The tool did not determine the data's sensitivity, affected population, or "
            "business impact, and did not replay the POST."
        )
    elif method in {"GET", "HEAD"}:
        impact_basis = "cross_identity_read"
        severity_basis = (
            "A non-owner identity received data attributed to another identity's resource. The tool verified the "
            "authorization-boundary behavior, but did not determine the data's sensitivity, affected population, "
            "or business impact."
        )
    else:
        impact_basis = "cross_identity_state_change"
        severity_basis = (
            "A non-owner action was observed in the owner's subsequent resource state. The tool verified a "
            "cross-identity state change, but did not determine the business criticality or blast radius."
        )

    details["calibration"] = {
        "model": _CALIBRATION_VERSION,
        "severity_basis": severity_basis,
        "impact_basis": impact_basis,
        "impact_assessed": False,
        "critical_not_inferred": True,
        "critical_requires_manual_validation": list(_CRITICAL_CONTEXT_REQUIREMENTS),
        "original_automated_severity": original_severity,
        "automatic_severity_ceiling": "high",
        "confidence_basis": confidence_basis,
        "recheck": recheck or "not_recorded",
        "score_semantics": "heuristic evidence score, not CVSS and not a business-impact score",
    }
    finding.details = details
    return finding


def _calibration_summary(findings: list[dict[str, Any]]) -> tuple[dict[str, int], dict[str, int]]:
    confirmed = [f for f in findings if f.get("category") == "confirmed"]
    severity = {name: sum(f.get("severity") == name for f in confirmed)
                for name in ("critical", "high", "medium", "low")}
    confidence = {name: sum(f.get("confidence") == name for f in confirmed)
                  for name in ("high", "medium", "low")}
    return severity, confidence


_REPORT_CSS = """
  body { font-family: -apple-system, Segoe UI, Helvetica, Arial, sans-serif; background: #0b1020; color: #e2e8f0;
         margin: 0; padding: 2rem; }
  h1 { color: #f8fafc; margin-bottom: .25rem; }
  .meta-top { color: #94a3b8; margin: .25rem 0; }
  .finding { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 1.25rem 1.5rem;
             margin-bottom: 1rem; }
  .badge { color: white; font-size: .7rem; padding: .15rem .5rem; border-radius: 999px; margin-right: .5rem;
           letter-spacing: .03em; }
  .meta { color: #94a3b8; font-size: .85rem; margin: .25rem 0; }
  ul { margin: .5rem 0; padding-left: 1.25rem; }
  li { margin: .2rem 0; }
  .rec { color: #cbd5e1; margin-top: .75rem; }
  .disclaimer { margin-top: 2rem; color: #64748b; font-size: .8rem; border-top: 1px solid #1f2937;
                padding-top: 1rem; }
"""


def render_html(report: dict[str, Any]) -> str:
    # Public library callers may render raw dictionaries without passing through the CLI.
    report = redact(report)

    def esc(s: Any) -> str:
        return (str(s).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#x27;"))

    sev_color = {"critical": "#b91c1c", "high": "#c2410c", "medium": "#a16207",
                 "low": "#4d7c0f", "info": "#475569"}
    cat_color = {"undetermined": "#475569", "incomplete": "#a16207", "residue": "#7c3aed"}
    rows = []
    for f in report["findings"]:
        if f["category"] == "info":
            continue  # bookkeeping (for example a write that had no effect) stays in the JSON report
        if f["category"] == "confirmed":
            color = sev_color.get(f["severity"], "#475569")
            label = f"CONFIRMED &middot; {esc(f['severity'].upper())}"
        else:
            color = cat_color.get(f["category"], "#475569")
            label = esc(f["category"].upper())
        details = f.get("details") or {}
        detail_bits = " &middot; ".join(f"{esc(k)}: {esc(v)}" for k, v in details.items()
                                       if k not in ("class", "calibration"))
        evidence_html = "".join(f"<li>{esc(e)}</li>" for e in f["evidence"])
        finding_integrity_digest = (f.get("evidence_integrity") or {}).get("digest", "")
        finding_integrity_html = (
            f'<p class="meta">Finding integrity SHA-256: {esc(finding_integrity_digest)}</p>'
            if finding_integrity_digest else ""
        )
        assessment = details.get("calibration") or {}
        assessment_html = ""
        if assessment:
            assessment_html = (
                f'<p class="assessment"><strong>Severity basis:</strong> {esc(assessment.get("severity_basis", ""))}</p>'
                f'<p class="meta"><strong>Confidence basis:</strong> {esc(assessment.get("confidence_basis", ""))}</p>'
                '<p class="meta">Business impact is not assessed automatically. Critical impact requires analyst validation.</p>'
            )
        rows.append(f"""
        <section class="finding">
          <h3><span class="badge" style="background:{color}">{label}</span>{esc(f['check'])}</h3>
          <p class="meta">{esc(f['method'])} {esc(f['endpoint'])} &middot; confidence: {esc(f['confidence'])}
             &middot; evidence score: {esc(f['score'])}/100 (not CVSS)</p>
          {f'<p class="meta">{detail_bits}</p>' if detail_bits else ''}
          {assessment_html}
          {finding_integrity_html}
          <ul>{evidence_html}</ul>
          <p class="rec"><strong>Recommended verification:</strong> {esc(f['recommendation'])}</p>
        </section>""")
    summary, cov = report["summary"], report["coverage"]
    sev = report.get("severity_summary", {})
    conf = report.get("confidence_summary", {})
    empty = "<p>No confirmed findings, undetermined results or incomplete checks.</p>"
    findings_html = "\n".join(rows) if rows else empty
    workflow = report.get("workflow_intelligence")
    workflow_html = ""
    if isinstance(workflow, dict):
        workflow_summary = workflow.get("summary") if isinstance(workflow.get("summary"), dict) else {}
        workflow_items = workflow.get("findings") if isinstance(workflow.get("findings"), list) else []
        workflow_rows = []
        workflow_colors = {"confirmed": "#b91c1c", "suspected": "#a16207", "review": "#475569",
                           "inconclusive": "#475569"}
        for item in workflow_items:
            if not isinstance(item, dict):
                continue
            item_status = str(item.get("status", "review"))
            workflow_rows.append(
                '<section class="finding">'
                f'<h3><span class="badge" style="background:{workflow_colors.get(item_status, "#475569")}">'
                f'{esc(item_status.upper())}</span>{esc(item.get("code", "workflow-result"))}</h3>'
                f'<p>{esc(item.get("message", "Workflow observation requires review."))}</p>'
                f'<p class="meta">Severity: {esc(item.get("severity", "info"))} '
                f'&middot; Observation: {esc(item.get("observation", "not recorded"))}</p>'
                f'<p class="rec"><strong>Recommended verification:</strong> '
                f'{esc(item.get("recommendation", "Review the workflow policy and observation."))}</p>'
                '</section>'
            )
        if workflow_rows or workflow_summary:
            idempotency_summary = workflow_summary.get("idempotency", {})
            idempotency_html = ""
            if isinstance(idempotency_summary, dict) and idempotency_summary.get("configured_operations"):
                idempotency_html = (
                    f'<p class="meta-top">Idempotency replays: '
                    f'{esc(idempotency_summary.get("verified_replays", 0))} with no observed change / '
                    f'{esc(idempotency_summary.get("replays", 0))} observed; '
                    f'violations: {esc(idempotency_summary.get("violations", 0))}; '
                    f'inconclusive: {esc(idempotency_summary.get("inconclusive_replays", 0))}; '
                    f'missing keys: {esc(idempotency_summary.get("missing_keys", 0))}; '
                    f'operations without replay: {esc(idempotency_summary.get("operations_without_replays", 0))}</p>'
                )
            workflow_html = (
                '<h2>Workflow analysis</h2>'
                f'<p class="meta-top">Confirmed violations: {esc(workflow_summary.get("confirmed_violations", 0))}'
                f' &middot; Suspected changes: {esc(workflow_summary.get("suspected_state_changes", 0))}'
                f' &middot; Inconclusive: {esc(workflow_summary.get("inconclusive", 0))}'
                f' &middot; Unexpected denials: {esc(workflow_summary.get("unexpected_denials", 0))}</p>'
                + idempotency_html
                + ("\n".join(workflow_rows) if workflow_rows else "<p>No workflow findings.</p>")
            )
    totals = report.get("recheck", {}).get("totals", {})
    second_pass = ""
    report_digest = (report.get("integrity") or {}).get("digest", "")
    integrity_html = (f'<p class="meta-top">Report SHA-256: {report_digest}</p>' if report_digest else "")
    if totals.get("candidates"):
        second_pass = (f'<p class="meta-top">Second pass: {totals["reproduced"]} reproduced, '
                       f'{totals["not_reproduced"]} did not reproduce, '
                       f'{totals["not_rechecked"]} could not be rechecked, '
                       f'{totals["second_pass_only"]} seen only on the second pass</p>')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>API Sentinel Report - {esc(report['target'])}</title>
<style>{_REPORT_CSS}
  .assessment {{ color: #cbd5e1; border-left: 3px solid #64748b; padding-left: .75rem; }}
</style></head>
<body>
  <h1>API Sentinel Report</h1>
  <p class="meta-top">Target: {esc(report['target'])} &middot; Status: {esc(report['status'])}
     &middot; Generated: {esc(report['generated_at'])}</p>
  <p class="meta-top">Confirmed: {summary['confirmed']} &middot; Undetermined: {summary['undetermined']}
     &middot; Incomplete: {summary['incomplete']} &middot; Residue: {summary['residue']}</p>
  <p class="meta-top">Severity: High {sev.get('high', 0)} / Medium {sev.get('medium', 0)} / Low {sev.get('low', 0)}
     &middot; Confidence: High {conf.get('high', 0)} / Medium {conf.get('medium', 0)} / Low {conf.get('low', 0)}</p>
  <p class="meta-top">Checks run: {cov['checks_run']} &middot; Passed: {cov['passed']}
     &middot; Requests sent: {cov['requests_sent']} &middot; Owned resources tested: {cov['owned_resources_tested']}</p>
  <p class="meta-top">Access-pair coverage: {cov.get('access_pairs_tested', 0)}/{cov.get('access_pairs_expected', 0)}
     &middot; Not run: {cov.get('access_pairs_not_run', 0)}
     &middot; Owner baselines failed: {cov.get('owner_baselines_failed', 0)}</p>
  {integrity_html}
  {second_pass}
  {findings_html}
  {workflow_html}
  <p class="disclaimer">{esc(report['disclaimer'])}</p>
</body></html>"""


def _md(value: Any) -> str:
    """Escape untrusted values for a plain Markdown report."""
    return (str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace("`", "&#96;").replace("[", "&#91;").replace("]", "&#93;")
            .replace("|", "&#124;").replace("\r", " ").replace("\n", " "))


def render_markdown(report: dict[str, Any]) -> str:
    """Create a copy-ready, redacted report while escaping untrusted API values."""
    report = redact(report)
    summary, coverage = report["summary"], report["coverage"]
    sev = report.get("severity_summary", {})
    conf = report.get("confidence_summary", {})
    lines = [
        "# API Sentinel Report", "",
        f"- **Target:** `{_md(report.get('target', 'not recorded'))}`",
        f"- **Generated:** {_md(report.get('generated_at', 'not recorded'))}",
        f"- **Status:** {_md(report.get('status', 'unknown'))}",
        f"- **API Sentinel:** {_md(report.get('version', 'unknown'))}",
        f"- **Report SHA-256:** `{_md((report.get('integrity') or {}).get('digest', 'not sealed'))}`", "",
        "## Executive summary", "",
        f"- Confirmed: **{summary.get('confirmed', 0)}**",
        f"- Undetermined: **{summary.get('undetermined', 0)}**",
        f"- Incomplete: **{summary.get('incomplete', 0)}**",
        f"- Cleanup residue: **{summary.get('residue', 0)}**",
        f"- Checks run / passed: **{coverage.get('checks_run', 0)} / {coverage.get('passed', 0)}**",
        f"- Requests sent: **{coverage.get('requests_sent', 0)}**",
        f"- Owned resources tested: **{coverage.get('owned_resources_tested', 0)}**",
        f"- Access-pair coverage: **{coverage.get('access_pairs_tested', 0)} / {coverage.get('access_pairs_expected', 0)}** "
        f"({coverage.get('access_pair_coverage_percent') if coverage.get('access_pair_coverage_percent') is not None else 'n/a'}%)",
        f"- Access pairs not run: **{coverage.get('access_pairs_not_run', 0)}**",
        f"- Owner baselines failed / not run: **{coverage.get('owner_baselines_failed', 0)} / "
        f"{coverage.get('owner_baselines_not_run', 0)}**", "",
        "### Severity and confidence", "",
        f"- Severity — High: {sev.get('high', 0)}, Medium: {sev.get('medium', 0)}, Low: {sev.get('low', 0)}",
        f"- Confidence — High: {conf.get('high', 0)}, Medium: {conf.get('medium', 0)}, Low: {conf.get('low', 0)}", "",
        "> Severity is provisional. The automated score is an evidence heuristic, not CVSS. Business impact and blast radius are not inferred.", "",
    ]
    categories = [
        ("confirmed", "Confirmed findings"),
        ("undetermined", "Undetermined results"),
        ("incomplete", "Incomplete checks"),
        ("residue", "Cleanup residue"),
        ("info", "Informational results"),
    ]
    for category, heading in categories:
        selected = [f for f in report["findings"] if f.get("category") == category]
        if not selected:
            continue
        lines.extend([f"## {heading} ({len(selected)})", ""])
        for index, finding in enumerate(selected, 1):
            lines.extend([
                f"### {index}. {_md(finding.get('check', 'result'))}", "",
                f"- **Classification:** {_md(finding.get('severity', 'info')).upper()} / "
                f"{_md(finding.get('confidence', 'low')).upper()} confidence / "
                f"evidence score {_md(finding.get('score', 0))}/100 (not CVSS)",
                f"- **Request:** `{_md(finding.get('method', ''))} {_md(finding.get('endpoint', ''))}`",
                f"- **Status:** {_md(finding.get('status', 'unknown'))}",
            ])
            evidence_integrity = finding.get("evidence_integrity") or {}
            if evidence_integrity.get("digest"):
                lines.append(f"- **Finding integrity SHA-256:** `{_md(evidence_integrity['digest'])}`")
            details = finding.get("details") or {}
            for key in ("owner_identity", "accessing_identity", "resource_id", "http_status", "response_bytes"):
                if details.get(key) is not None:
                    lines.append(f"- **{_md(key.replace('_', ' ').title())}:** {_md(details[key])}")
            assessment = details.get("calibration") or {}
            if assessment:
                lines.extend([
                    f"- **Severity basis:** {_md(assessment.get('severity_basis', 'not recorded'))}",
                    f"- **Confidence basis:** {_md(assessment.get('confidence_basis', 'not recorded'))}",
                    "- **Business impact:** Not assessed by the scanner; validate data sensitivity, breadth, privilege and business impact manually.",
                ])
            lines.extend(["", "**Evidence**", ""])
            lines.extend(f"- {_md(item)}" for item in finding.get("evidence", []))
            lines.extend(["", f"**Recommended verification:** {_md(finding.get('recommendation', 'Review manually.'))}", ""])
    workflow = report.get("workflow_intelligence")
    if isinstance(workflow, dict):
        workflow_summary = workflow.get("summary") if isinstance(workflow.get("summary"), dict) else {}
        workflow_items = workflow.get("findings") if isinstance(workflow.get("findings"), list) else []
        lines.extend([
            "## Workflow analysis", "",
            f"- Confirmed violations: **{_md(workflow_summary.get('confirmed_violations', 0))}**",
            f"- Suspected state changes: **{_md(workflow_summary.get('suspected_state_changes', 0))}**",
            f"- Inconclusive observations: **{_md(workflow_summary.get('inconclusive', 0))}**",
            f"- Unexpected denials: **{_md(workflow_summary.get('unexpected_denials', 0))}**", "",
        ])
        idempotency_summary = workflow_summary.get("idempotency", {})
        if isinstance(idempotency_summary, dict) and idempotency_summary.get("configured_operations"):
            lines.extend([
                "### Idempotency replay analysis", "",
                f"- Configured operations: **{_md(idempotency_summary.get('configured_operations', 0))}**",
                f"- Replays observed: **{_md(idempotency_summary.get('replays', 0))}**",
                f"- Replays with no observed change: **{_md(idempotency_summary.get('verified_replays', 0))}**",
                f"- Confirmed replay violations: **{_md(idempotency_summary.get('violations', 0))}**",
                f"- Inconclusive replays: **{_md(idempotency_summary.get('inconclusive_replays', 0))}**",
                f"- Missing keys: **{_md(idempotency_summary.get('missing_keys', 0))}**",
                f"- Operations without a replay: **{_md(idempotency_summary.get('operations_without_replays', 0))}**", "",
            ])
        for item in workflow_items:
            if not isinstance(item, dict):
                continue
            lines.extend([
                f"### {_md(item.get('code', 'workflow-result'))}", "",
                f"- **Status:** {_md(item.get('status', 'review'))}",
                f"- **Severity:** {_md(item.get('severity', 'info'))}",
                f"- **Observation:** {_md(item.get('observation', 'not recorded'))}",
                _md(item.get('message', 'Workflow observation requires review.')), "",
                f"**Recommended verification:** {_md(item.get('recommendation', 'Review the workflow policy and observation.'))}", "",
            ])
    lines.extend(["## Limitations", "",
                  _md(report.get("disclaimer", "A scan result requires human validation.")), "",
                  "The score is not a CVSS vector or a measure of business impact. Critical severity is not assigned automatically; it requires validated impact context.", ""])
    return "\n".join(lines)

def render_sarif(report: dict[str, Any], artifact_uri: str) -> dict[str, Any]:
    """SARIF 2.1.0 with confirmed findings only and redaction at the library boundary."""
    report = redact(report)
    artifact_uri = redact_text(str(artifact_uri))
    results = []
    for f in report["findings"]:
        if f["category"] != "confirmed":
            continue
        details = f.get("details") or {}
        assessment = details.get("calibration") or {}
        sarif_result = {
            "ruleId": f["check"],
            "level": "error" if f["severity"] in ("critical", "high") else "warning",
            "message": {"text": f"{f['check']} ({f['severity']} severity, {f['confidence']} confidence): "
                               + "; ".join(f["evidence"])},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": artifact_uri}},
                "logicalLocations": [{"name": f["endpoint"]}],
            }],
            "properties": {
                "category": f["category"], "method": f["method"],
                "recommendation": f["recommendation"],
                "confidence": f["confidence"], "evidence_score": f["score"],
                "score_semantics": "heuristic evidence score, not CVSS",
                "severity_assessment": assessment,
                **{k: v for k, v in details.items() if k != "calibration"},
            },
        }
        # Only propagate a fingerprint when it validates against the redacted finding.
        # A tampered or stale digest must never be presented as trustworthy SARIF provenance.
        finding_integrity = f.get("evidence_integrity")
        finding_payload = dict(f)
        finding_payload.pop("evidence_integrity", None)
        if _verify_integrity_block(finding_payload, finding_integrity,
                                   "finding-without-evidence_integrity"):
            sarif_result["partialFingerprints"] = {
                "apiSentinelFindingIntegrity": finding_integrity["digest"]
            }
        results.append(sarif_result)
    workflow = report.get("workflow_intelligence")
    if isinstance(workflow, dict):
        workflow_items = workflow.get("findings") if isinstance(workflow.get("findings"), list) else []
        for item in workflow_items:
            if not isinstance(item, dict) or item.get("status") != "confirmed":
                continue
            code = item.get("code") if isinstance(item.get("code"), str) else "workflow-policy-violation"
            severity = item.get("severity") if item.get("severity") in ("high", "critical", "medium", "low") else "high"
            results.append({
                "ruleId": code,
                "level": "error" if severity in ("critical", "high") else "warning",
                "message": {"text": str(item.get("message", "Confirmed workflow policy violation."))},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}],
                "properties": {
                    "category": "confirmed",
                    "workflow_finding": True,
                    "severity": severity,
                    "observation": item.get("observation"),
                    "recommendation": str(item.get("recommendation", "Review the workflow policy.")),
                },
            })
    rule_ids = sorted({r["ruleId"] for r in results})
    run = {
        "tool": {"driver": {"name": "api-sentinel", "version": report["version"],
                            "rules": [{"id": rid} for rid in rule_ids]}},
        "results": results,
    }
    # Bind the SARIF run to its source JSON report only when its report digest validates.
    report_integrity = report.get("integrity")
    report_payload = dict(report)
    report_payload.pop("integrity", None)
    if _verify_integrity_block(report_payload, report_integrity, "report-without-integrity"):
        run["properties"] = {
            "apiSentinelReportIntegrity": {
                "algorithm": report_integrity["algorithm"],
                "canonicalization": report_integrity["canonicalization"],
                "scope": report_integrity["scope"],
                "digest": report_integrity["digest"],
            }
        }
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


def _make_report_core(target: str, baseline: dict[str, Any] | None, findings: list[Finding],
                coverage: dict[str, Any], status: str) -> dict[str, Any]:
    items = []
    for original in findings:
        # Report calibration operates on a copy: callers can continue inspecting their raw engine observations.
        f = replace(original, evidence=list(original.evidence),
                    details=dict(original.details or {}) if original.details is not None else None)
        _calibrate_finding(f)
        d = asdict(f)
        d["category"] = categorize(f)
        items.append(d)
    counts = Counter(d["category"] for d in items)
    severity_summary, confidence_summary = _calibration_summary(items)
    coverage_defaults: dict[str, Any] = {
        "identities": 0, "owned_resources_tested": 0, "requests_sent": 0, "checks_run": 0,
        "confirmed": 0, "passed": 0, "undetermined": 0, "incomplete": 0, "residue": 0,
        "access_pairs_expected": 0, "access_pairs_tested": 0, "access_pairs_not_run": 0,
        "access_pair_coverage_percent": None, "owner_baselines_attempted": 0,
        "owner_baselines_succeeded": 0, "owner_baselines_failed": 0,
        "owner_baselines_not_run": 0, "requests_by_kind": {}, "responses_by_status": {},
    }
    coverage_data = {**coverage_defaults, **(coverage if isinstance(coverage, dict) else {})}
    return {
        "tool": "api-sentinel",
        "version": __version__,
        "schema_version": 5,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "operator_attested_authorization": True,  # set by --yes-i-am-authorized: an attestation, not a security control
        "status": status,
        "summary": {k: counts.get(k, 0) for k in ("confirmed", "undetermined", "incomplete", "residue", "info")},
        "severity_summary": severity_summary,
        "confidence_summary": confidence_summary,
        "calibration": {
            "model": _CALIBRATION_VERSION,
            "severity_and_confidence_are_separate": True,
            "automatic_severity_ceiling": "high",
            "critical_policy": "Critical is never inferred from one-resource API behavior; analyst must validate business impact and blast radius.",
            "score_semantics": "heuristic evidence score, not CVSS and not a business-impact score",
        },
        "coverage": coverage_data,
        "baseline": baseline,
        "findings": items,
        "disclaimer": ("Confirmed means the behavioral evidence rules were met. It is a lead for human validation, "
                       "not proof of a vulnerability. Severity is provisional and business impact is not inferred. "
                       "Undetermined results were not decided and need review. A clean run does not prove an API is secure."),
    }


# --- Ownership discovery, OpenAPI plan and report output (0.3.0) -----------------------------------------
#
# --discover reads each identity's own collection listing and tests the ids it shows. Those ids go through the
# same matrix and evidence rules as declared ids. Ownership is attributed conservatively:
#   * a declared id stays with the identity that declared it;
#   * an item whose ownership field equals an identity's declared owner_values belongs to that identity
#     ("owner-field"), even when a leaky listing shows it to everybody;
#   * an id that exactly one identity can see belongs to that identity ("listing");
#   * anything else is ambiguous and is not tested.
# Discovery reads the first page of each listing only. A finding on a discovered id is capped at medium
# confidence and says how its ownership was inferred.

_LIST_ENVELOPE_KEYS = ("data", "items", "results", "records", "value", "values", "collection", "entries")
_LIST_WRAPPER_KEYS = ("data", "result", "response", "payload")
_NEXT_LINK_KEYS = ("next", "next_url", "nextUrl", "next_link", "nextLink", "@odata.nextLink")
_NEXT_CURSOR_KEYS = ("next_cursor", "nextCursor", "next_page_token", "nextPageToken")
_HOW_INFERRED = {"listing": "the owner's own listing", "owner-field": "the ownership field of the owner's listed item"}
MAX_DISCOVERY_PAGES = 5
MAX_DISCOVERY_PAGES_LIMIT = 25


@dataclass
class Discovery:
    owns: dict[str, list[str]]           # identity name -> ids attributed to it (declared ids are not repeated)
    sources: dict[tuple[str, str], str]  # (identity name, id) -> "owner-field" | "listing"
    per_identity: list[dict[str, Any]]   # what each listing gave
    ambiguous: list[str]                 # ids that could not be attributed to one identity
    listed_for_other: int                # (attributed id, other identity) pairs where a listing shows the id
    incomplete: list[dict[str, Any]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "identities": self.per_identity,
            "attributed": {name: len(ids) for name, ids in self.owns.items()},
            "ambiguous_ids": self.ambiguous,
            "listed_for_other_identity": self.listed_for_other,
            "incomplete_listings": len(self.incomplete),
            "scope": "paginated listings; pages read per identity are shown in identities",
        }


def _list_items(body: Any) -> list[Any] | None:
    """Find one unambiguous collection array under common API envelopes; refuse competing arrays."""
    if isinstance(body, list):
        return body
    if not isinstance(body, dict):
        return None
    candidates: list[list[Any]] = []
    queue: list[tuple[dict[str, Any], int]] = [(body, 0)]
    visited: set[int] = set()
    while queue:
        current, depth = queue.pop(0)
        if id(current) in visited:
            continue
        visited.add(id(current))
        for key in _LIST_ENVELOPE_KEYS:
            value = current.get(key)
            if isinstance(value, list):
                candidates.append(value)
            elif isinstance(value, dict) and depth < 3:
                queue.append((value, depth + 1))
        for key in _LIST_WRAPPER_KEYS:
            value = current.get(key)
            if isinstance(value, dict) and depth < 3:
                queue.append((value, depth + 1))
    # Keep the original single-root-list fallback, but never choose between multiple possible collections.
    if not candidates:
        root_lists = [value for value in body.values() if isinstance(value, list)]
        if len(root_lists) == 1:
            return root_lists[0]
        return None
    return candidates[0] if len(candidates) == 1 else None


def _item_id(item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    for key in _active_id_keys:
        value = _identifier_value(item, key)
        if value is not None:
            return str(value)
    return None


def _next_page_reference(fp: ResponseFP, body: Any) -> tuple[str | None, str | None]:
    """Return a URL reference for the next page, or a reason why pagination cannot safely continue."""
    link_header = fp.header_values.get("link", "")
    if link_header:
        # RFC 8288 Link entries. rel may contain multiple relation tokens.
        for match in re.finditer(r"<([^<>]+)>\s*((?:;\s*[^,]*)*)", link_header):
            params = match.group(2)
            rel = re.search(r"(?:^|;)\s*rel\s*=\s*\"?([^;\"\s]+)", params, re.I)
            if rel and "next" in rel.group(1).lower().split():
                return match.group(1), None

    queue: list[tuple[dict[str, Any], int]] = [(body, 0)] if isinstance(body, dict) else []
    visited: set[int] = set()
    while queue:
        current, depth = queue.pop(0)
        if id(current) in visited:
            continue
        visited.add(id(current))
        for key in _NEXT_LINK_KEYS:
            if key not in current:
                continue
            value = current.get(key)
            if value is None or value == "":
                continue
            if isinstance(value, dict):
                value = value.get("href") or value.get("url")
            if not isinstance(value, str) or not value.strip():
                return None, f"pagination field {key!r} is not a URL reference"
            value = value.strip()
            try:
                parts = urlsplit(value)
            except ValueError:
                return None, f"pagination field {key!r} contains a malformed URL reference"
            if parts.scheme in ("http", "https") or value.startswith(("/", "?", "./", "../")):
                return value, None
            return None, f"pagination field {key!r} is an opaque cursor, not a URL; cursor-based pagination is not followed"
        for key in _NEXT_CURSOR_KEYS:
            value = current.get(key)
            if value not in (None, "", [], {}):
                return None, f"pagination uses {key!r}; opaque cursor pagination is not followed"
        for key in ("links", "_links", "pagination", "meta", "page", "paging", "pageInfo"):
            value = current.get(key)
            if isinstance(value, dict) and depth < 3:
                queue.append((value, depth + 1))
    return None, None


def _same_origin_next_url(current_url: str, reference: str) -> str | None:
    try:
        candidate = urljoin(current_url, reference)
        parts = urlsplit(candidate)
    except ValueError:
        return None
    if parts.username or parts.password or parts.fragment or not same_origin(current_url, candidate):
        return None
    return candidate


def discover_owned_ids(identities: list[Identity], list_url: str, owner_fields: list[str], timeout: float,
                       trail: list[dict[str, Any]], max_pages: int = MAX_DISCOVERY_PAGES) -> Discovery:
    """Read bounded pages from each identity's own collection, then attribute ids conservatively.

    Only same-origin next links are followed. Opaque cursor pagination is reported as incomplete rather than guessed.
    """
    if "{id}" in list_url:
        raise ConfigError("the listing URL for discovery is a collection, for example https://host/orders: "
                          "it must not contain {id}")
    if not isinstance(max_pages, int) or isinstance(max_pages, bool) or not 1 <= max_pages <= MAX_DISCOVERY_PAGES_LIMIT:
        raise ConfigError(f"discovery max pages must be between 1 and {MAX_DISCOVERY_PAGES_LIMIT}")
    listed: dict[str, dict[str, Any]] = {}  # identity -> {id: the item as that identity saw it}
    per_identity: list[dict[str, Any]] = []
    incomplete: list[dict[str, Any]] = []
    for ident in identities:
        url = fill_url(list_url, ident)
        visited_urls: set[str] = set()
        seen: dict[str, Any] = {}
        pages = 0
        usable_pages = 0
        without_id = 0
        reason: str | None = None
        while url:
            if url in visited_urls:
                reason = "pagination link repeated a page URL; stopped to avoid a loop"
                break
            if pages >= max_pages:
                reason = f"discovery page limit ({max_pages}) reached while another page was available"
                break
            visited_urls.add(url)
            try:
                fp = request("GET", url, ident.headers, timeout=timeout)
            except TransportError as exc:
                # Preserve the normal transport exit when the first page cannot be reached at all. A later-page
                # failure is a partial discovery because earlier pages still contain usable evidence.
                if usable_pages == 0:
                    raise
                reason = f"page {pages + 1} could not be retrieved: {exc}"
                break
            pages += 1
            trail.append({"kind": "discover", "owner": ident.name, "url": url, "status": fp.status,
                          "size": fp.size, "page": pages})
            if not _ok(fp):
                reason = f"page {pages} returned HTTP {fp.status}"
                break
            if fp.truncated:
                reason = f"page {pages} exceeded the response size limit and was not parsed"
                break
            body = _safe_json(fp)
            items = _list_items(body)
            if items is None:
                reason = f"page {pages} is not an unambiguous JSON collection"
                break
            usable_pages += 1
            for item in items:
                rid = _item_id(item)
                if rid is None:
                    without_id += 1
                else:
                    seen.setdefault(rid, item)
            reference, pagination_problem = _next_page_reference(fp, body)
            if pagination_problem:
                reason = pagination_problem
                break
            if not reference:
                url = ""
                continue
            next_url = _same_origin_next_url(url, reference)
            if next_url is None:
                reason = "next-page link was rejected because it was malformed, cross-origin, or contained credentials"
                break
            try:
                _check_scheme_and_host(next_url)
            except ConfigError:
                reason = "next-page link was rejected by the configured host allowlist"
                break
            url = next_url
        if without_id:
            missing_reason = f"{without_id} listed item(s) had no recognised resource id and were not attributed"
            reason = f"{reason}; {missing_reason}" if reason else missing_reason
        status = "listed" if reason is None else ("partial" if usable_pages or seen else "not_listed")
        listed[ident.name] = seen
        row = {"identity": ident.name, "status": status, "reason": reason, "ids": len(seen),
               "items_without_id": without_id, "pages": pages}
        per_identity.append(row)
        if status != "listed":
            incomplete.append(row)

    membership: dict[str, list[str]] = {}
    for name, seen in listed.items():
        for rid in seen:
            membership.setdefault(rid, []).append(name)
    declared_owner = {rid: ident.name for ident in identities for rid in ident.owns}
    owner_values = [(ident.name, field_name, value) for ident in identities
                    for field_name, value in ident.owner_values.items() if _informative(value)]

    owns: dict[str, list[str]] = {ident.name: [] for ident in identities}
    sources: dict[tuple[str, str], str] = {}
    ambiguous: list[str] = []
    listed_for_other = 0
    for rid in sorted(membership):
        if rid in declared_owner:
            owner, how = declared_owner[rid], "declared"
        else:
            matches: set[str] = set()
            for seen in listed.values():
                if rid not in seen:
                    continue
                item = seen[rid]
                for name, field_name, value in owner_values:
                    if field_name in item and item[field_name] == value:
                        matches.add(name)
            if len(matches) == 1:
                owner, how = matches.pop(), "owner-field"
            elif not matches and len(membership[rid]) == 1:
                owner, how = membership[rid][0], "listing"
            else:
                ambiguous.append(rid)
                continue
        listed_for_other += sum(1 for name in membership[rid] if name != owner)
        if how != "declared":
            owns[owner].append(rid)
            sources[(owner, rid)] = how
    return Discovery(owns, sources, per_identity, ambiguous, listed_for_other, incomplete)


def _discovery_incomplete_findings(disc: Discovery, endpoint: str) -> list[Finding]:
    findings: list[Finding] = []
    for row in disc.incomplete:
        ident_name = row["identity"]
        findings.append(Finding(
            check="resource-discovery-incomplete", severity="info", confidence="high", score=0.0,
            evidence=[f"resource listing for identity '{ident_name}' was only partially read: {row['reason']}"],
            recommendation="Review the listing response and pagination format, or increase --discovery-max-pages "
                           "within the safety limit. Cursor-based pagination must be mapped explicitly before it "
                           "can be followed.", endpoint=endpoint, method="GET", status="setup_failed",
            details={"identity": ident_name, "pages_read": row["pages"], "attributed_ids": row["ids"]},
        ))
    return findings


def _with_discovered(identities: list[Identity], disc: Discovery) -> list[Identity]:
    out = []
    for ident in identities:
        new = [rid for rid in disc.owns.get(ident.name, []) if rid not in ident.owns]
        out.append(replace(ident, owns=[*ident.owns, *new]))
    return out


def annotate_discovered(findings: list[Finding], sources: dict[tuple[str, str], str]) -> None:
    """Findings on ids whose ownership was inferred say how it was inferred, and are capped at medium confidence."""
    for f in findings:
        d = f.details or {}
        key = (d.get("owner_identity"), str(d.get("resource_id")))
        how = sources.get(key)
        if how is None or not (f.check in BOLA_CHECKS or f.check == "authorization-undetermined"):
            continue
        d["ownership_source"] = how
        f.details = d
        if f.confidence == "high":
            f.confidence = "medium"
        f.evidence.append(f"ownership of resource_id={key[1]} was inferred from {_HOW_INFERRED[how]}, "
                          "not declared in the identities file")


# --- OpenAPI test plan ----------------------------------------------------------------------------------

def _has_get(node: Any) -> bool:
    return isinstance(node, dict) and any(str(key).lower() == "get" for key in node)


def build_plan(doc: dict[str, Any], base_url: str) -> list[dict[str, Any]]:
    """One entry per route whose last segment is an identity parameter, e.g. /orders/{orderId} or
    /users/{uid}/orders/{id}. The item template uses {id}. Any other parameter (uid) is filled from each identity's
    params, and the entry lists it in params_needed. Ownership is discovered from the GET collection of the parent
    path (/orders, or /users/{uid}/orders). Every other route is listed with the reason it is not tested, so the
    scope is visible before anything is sent."""
    base = base_url.rstrip("/")
    if not re.match(r"^https?://[^/\s]+", base):
        raise ConfigError(f"--base-url must be an http(s) URL such as http://127.0.0.1:8000, got {base_url!r}")
    paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
    plan: list[dict[str, Any]] = []
    seen_items: set[str] = set()
    for path, node in paths.items():
        segments = [seg for seg in path.split("/") if seg]
        params = [seg for seg in segments if seg.startswith("{") and seg.endswith("}")]
        inline = [seg for seg in segments if "{" in seg and seg not in params]
        if not params and not inline:
            continue  # fixed routes such as /orders are collections, not items
        entry: dict[str, Any] = {"path": path, "item_url": None, "collection_url": None,
                                 "params_needed": [], "status": "skipped", "reason": None}
        plan.append(entry)
        if inline:
            entry["reason"] = "a placeholder inside a path segment, such as {id}.json, is not supported"
            continue
        if not segments[-1].startswith("{"):
            entry["reason"] = ("a collection under a parameter: not an item route, so it is not tested itself; "
                               "discovery uses it as the listing for its item route")
            continue
        if not _has_get(node):
            entry["reason"] = "no GET on this route; the matrix is read-only"
            continue
        entry["params_needed"] = [seg[1:-1] for seg in segments[:-1] if seg.startswith("{") and seg.endswith("}")]
        if "id" in entry["params_needed"]:
            entry["reason"] = "a parent parameter named id collides with the item placeholder {id}"
            continue
        item_url = f"{base}/" + "/".join(segments[:-1] + ["{id}"])
        if item_url in seen_items:
            entry["reason"] = "same route as an earlier entry"
            continue
        seen_items.add(item_url)
        entry["item_url"] = item_url
        parent = "/" + "/".join(segments[:-1])
        if len(segments) == 1 or not _has_get(paths.get(parent)):
            entry["reason"] = "no GET collection endpoint in the document, so ownership cannot be discovered"
            continue
        entry.update(status="planned", collection_url=f"{base}{parent}")
    return plan


def _run_plan(args: argparse.Namespace, doc: dict[str, Any]) -> int:
    _check_scheme_and_host(args.base_url)  # before anything else: a refused host sends nothing, not even a plan
    plan = build_plan(doc, args.base_url)
    base = args.base_url.rstrip("/")
    runnable = [p for p in plan if p["status"] == "planned"]
    print(f"[+] Plan against {base}: {len(runnable)} resource(s) to test, {len(plan) - len(runnable)} not tested")
    for p in plan:
        mark = "RUN " if p["status"] == "planned" else "skip"
        line = f"    [{mark}] {p['item_url'] or p['path']}"
        if p["collection_url"]:
            line += f"   listing: {p['collection_url']}"
        if p["params_needed"]:
            line += f"   needs params.{', params.'.join(p['params_needed'])} for every identity"
        if p["reason"]:
            line += f"   ({p['reason']})"
        print(line)
    if args.plan_only:
        plan_doc = json.dumps({"tool": "api-sentinel", "version": __version__, "base_url": base, "plan": plan},
                              indent=2, ensure_ascii=False)
        if args.report_dir:
            path = _unique_stem(args.report_dir, "api-sentinel") + "-plan.json"
            _write(path, plan_doc, exclusive=True)
        else:
            path = args.output or "api-sentinel-plan.json"
            _write(path, plan_doc, exclusive=False)
        print(f"[+] Plan written: {path}. No requests were sent.")
        return EXIT_OK
    if not args.identities:
        raise ConfigError("plan mode needs --identities: the identities send the requests")
    if not runnable:
        raise ConfigError("nothing to test: no single-id GET route in this document has a GET collection to "
                          "discover ownership from")
    identities = load_identities(args.identities)
    base_ids = [replace(ident, owns=[]) for ident in identities]  # plan mode takes ownership from discovery only
    policy = load_authorization_policy(args.authorization_policy, base_ids) if args.authorization_policy else None
    if policy is not None and (not args.identity_check_url or not args.identity_check_field):
        raise ConfigError("--authorization-policy requires --identity-check-url and --identity-check-field")
    if args.principal_owner_field:
        if not args.identity_check_url or not args.identity_check_field:
            raise ConfigError("--principal-owner-field needs identity verification options")
        base_ids = bind_principal_owner_field(base_ids, args.principal_owner_field)
    owner_fields = [x.strip() for x in args.ownership_fields.split(",") if x.strip()]
    findings: list[Finding] = []
    trail: list[dict[str, Any]] = []
    identity_verification = {"status": "not_configured"}
    if args.identity_check_url:
        identity_verification = verify_identity_independence(base_ids, args.identity_check_url,
                                                              args.identity_check_field, args.timeout, trail)
        if args.principal_owner_field:
            identity_verification["principal_owner_field"] = args.principal_owner_field
    results: list[dict[str, Any]] = []
    runs: list[dict[str, Any]] = []  # one recheck summary per route
    recheck = _recheck_enabled(args)
    for p in plan:
        if p["status"] != "planned":
            results.append(p)
            continue
        lacking = [f"'{ident.name}' has no params.{key}" for ident in base_ids for key in p["params_needed"]
                   if key not in ident.params]
        if lacking:
            reason = "these identities have no value for a parent parameter this route needs: " + "; ".join(lacking)
            findings.append(Finding(
                "plan-item-skipped", "info", "high", 0.0, [f"{p['item_url']}: {reason}"],
                "Add a params entry for each parent parameter to every identity, then re-run.",
                p["item_url"], "GET", status="skipped", details={"reason": reason}))
            results.append({**p, "status": "skipped", "reason": reason})
            continue
        disc = discover_owned_ids(base_ids, p["collection_url"], owner_fields, args.timeout, trail,
                                  max_pages=args.discovery_max_pages)
        findings.extend(_discovery_incomplete_findings(disc, p["collection_url"]))
        attributed = sum(len(ids) for ids in disc.owns.values())
        if attributed == 0:
            reason = "discovery attributed no id to any identity, so this route was not tested"
            findings.append(Finding(
                "plan-item-skipped", "info", "high", 0.0, [f"{p['item_url']}: {reason}"],
                "Make each identity's listing show its own resources, or declare owner_values so that ownership "
                "can be attributed, then re-run.", p["item_url"], "GET", status="skipped", details={"reason": reason}))
            results.append({**p, "status": "skipped", "reason": reason, "discovery": disc.summary()})
            continue
        print(f"[+] {p['item_url']}: {attributed} resource(s) attributed by discovery")
        found, run = run_matrix_with_recheck(p["item_url"], _with_discovered(base_ids, disc), owner_fields,
                                             args.timeout, trail, scope=p["item_url"], recheck=recheck,
                                             policy=policy)
        annotate_discovered(found, disc.sources)
        findings.extend(found)
        runs.append(run)
        _print_recheck(run)
        results.append({**p, "status": "ran", "reason": None, "discovery": disc.summary(),
                        "discovery_complete": not bool(disc.incomplete), "recheck": run,
                        "confirmed": sum(1 for f in found if f.check in BOLA_CHECKS)})
    extra = {"mode": "openapi-plan", "plan": results, "recheck": recheck_report(recheck, runs),
             "identity_verification": identity_verification,
             "request_safety": _REQUEST_BUDGET.summary() if _REQUEST_BUDGET else None}
    if policy is not None:
        extra["authorization_policy"] = policy.summary()
    return _conclude(args, identities, findings, trail, base, None, extra)


# --- Report output and the common ending of a run ---------------------------------------------------------

def make_report(target: str, baseline: dict[str, Any] | None, findings: list[Finding],
                coverage: dict[str, Any], status: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    report = _make_report_core(target, baseline, findings, coverage, status)
    report.update(extra or {})
    return report


def _unique_stem(directory: str, label: str) -> str:
    folder = Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for _ in range(20):
        stem = f"{label}-{stamp}-{secrets.token_hex(3)}"
        if not any((folder / (stem + ext)).exists() for ext in (".json", ".html", ".sarif", ".md")):
            return str(folder / stem)
    raise ConfigError(f"could not find a free report name in {directory!r}")


_REPORT_SCHEMA_VERSION = 5
_REPORT_CANONICALIZATION = "json-sort-keys-utf8-v1"
_REPORT_INTEGRITY_ALGORITHM = "sha256"
_REPORT_INTEGRITY_SECURITY_NOTE = "Unkeyed SHA-256 integrity check; not a digital signature or proof of origin."
_MAX_REPORT_FILE_BYTES = 32 * 1024 * 1024
_MAX_REPORT_JSON_DEPTH = 64
_MAX_REPORT_JSON_NODES = 1_000_000
_REPORT_CATEGORIES = ("confirmed", "undetermined", "incomplete", "residue", "info")


def _canonical_json_bytes(value: Any) -> bytes:
    """Stable, bounded-format JSON bytes used only for local integrity fingerprints."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def seal_report(report: dict[str, Any]) -> dict[str, Any]:
    """Return a redacted report with per-finding and whole-report tamper-evident digests.

    These unkeyed hashes detect accidental edits and unsophisticated tampering. They are not
    digital signatures and do not prove who created a report: a party able to edit a report can
    also recompute its hashes.
    """
    sealed = copy.deepcopy(redact(report))
    findings = sealed.get("findings")
    if not isinstance(findings, list):
        raise ValueError("report findings must be a list before integrity metadata can be added")
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("each report finding must be an object")
        finding.pop("evidence_integrity", None)
        finding["evidence_integrity"] = {
            "algorithm": _REPORT_INTEGRITY_ALGORITHM,
            "canonicalization": _REPORT_CANONICALIZATION,
            "scope": "finding-without-evidence_integrity",
            "digest": _sha256_json(finding),
        }
    sealed.pop("integrity", None)
    sealed["integrity"] = {
        "algorithm": _REPORT_INTEGRITY_ALGORITHM,
        "canonicalization": _REPORT_CANONICALIZATION,
        "scope": "report-without-integrity",
        "digest": _sha256_json(sealed),
        "security_note": _REPORT_INTEGRITY_SECURITY_NOTE,
    }
    return sealed


def _report_category(item: dict[str, Any]) -> str:
    check = item.get("check")
    status = item.get("status")
    if check in BOLA_CHECKS and status == "confirmed":
        return "confirmed"
    if status == "needs_input" or (check in BOLA_CHECKS and status in (
            "needs_manual_confirmation", "not_reproduced", "not_rechecked", "second_pass_only")):
        return "undetermined"
    if status in ("setup_failed", "skipped"):
        return "incomplete"
    if status in ("residue", "residue_or_unknown"):
        return "residue"
    return "info"


def _verify_integrity_block(payload: dict[str, Any], block: Any, expected_scope: str) -> bool:
    if not isinstance(block, dict):
        return False
    if (block.get("algorithm") != _REPORT_INTEGRITY_ALGORITHM
            or block.get("canonicalization") != _REPORT_CANONICALIZATION
            or block.get("scope") != expected_scope
            or (expected_scope == "report-without-integrity"
                and block.get("security_note") != _REPORT_INTEGRITY_SECURITY_NOTE)
            or not isinstance(block.get("digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", block["digest"])):
        return False
    try:
        digest = _sha256_json(payload)
    except (TypeError, ValueError, OverflowError, RecursionError):
        return False
    return hmac.compare_digest(digest, block["digest"])


def _report_json_tree_error(value: Any) -> str | None:
    """Reject non-JSON values, non-finite numbers and pathological trees before hashing."""
    stack = [(iter((value,)), 0)]
    visited = 0
    while stack:
        iterator, depth = stack[-1]
        try:
            item = next(iterator)
        except StopIteration:
            stack.pop()
            continue
        visited += 1
        if visited > _MAX_REPORT_JSON_NODES:
            return f"report JSON tree exceeds the {_MAX_REPORT_JSON_NODES}-value limit"
        if depth > _MAX_REPORT_JSON_DEPTH:
            return f"report JSON tree exceeds the {_MAX_REPORT_JSON_DEPTH}-level nesting limit"
        item_type = type(item)
        if item_type is dict:
            if any(type(key) is not str for key in item):
                return "report JSON object keys must be strings"
            stack.append((iter(item.values()), depth + 1))
        elif item_type is list:
            stack.append((iter(item), depth + 1))
        elif item_type is float:
            if not math.isfinite(item):
                return "report JSON contains a non-finite numeric value"
        elif item_type not in (str, int, bool, type(None)):
            return "report contains a value that is not representable as JSON"
    return None


def validate_report_data(report: Any) -> dict[str, Any]:
    """Validate a saved report without making network requests or trusting its own summary."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(report, dict):
        return {"valid": False, "errors": ["report root must be a JSON object"], "warnings": []}
    tree_error = _report_json_tree_error(report)
    if tree_error:
        return {"valid": False, "errors": [tree_error], "warnings": []}
    if report.get("tool") != "api-sentinel":
        errors.append("tool must be 'api-sentinel'")
    schema = report.get("schema_version")
    if isinstance(schema, bool) or not isinstance(schema, int) or schema not in (3, 4, _REPORT_SCHEMA_VERSION):
        errors.append(f"unsupported schema_version: {schema!r}")
    if not isinstance(report.get("version"), str) or not report.get("version"):
        errors.append("version must be a non-empty string")
    elif schema == 3 and report.get("version") != "0.17.0":
        errors.append("schema_version 3 is supported only for API Sentinel 0.17.0 reports")
    elif schema == 4 and report.get("version") != "0.19.0":
        errors.append("schema_version 4 is supported only for API Sentinel 0.19.0 reports")
    if report.get("status") not in ("complete", "incomplete"):
        errors.append("status must be 'complete' or 'incomplete'")
    if not isinstance(report.get("generated_at"), str) or not report.get("generated_at"):
        errors.append("generated_at must be a non-empty string")
    if not isinstance(report.get("target"), str) or not report.get("target"):
        errors.append("target must be a non-empty string")
    coverage = report.get("coverage")
    if not isinstance(coverage, dict):
        errors.append("coverage must be an object")
    else:
        for field_name in ("identities", "owned_resources_tested", "requests_sent", "checks_run", "passed",
                           "confirmed", "undetermined", "incomplete", "residue"):
            value = coverage.get(field_name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                errors.append(f"coverage.{field_name} must be a non-negative integer")
        if schema == _REPORT_SCHEMA_VERSION:
            for field_name in ("access_pairs_expected", "access_pairs_tested", "access_pairs_not_run",
                               "owner_baselines_attempted", "owner_baselines_succeeded",
                               "owner_baselines_failed", "owner_baselines_not_run"):
                value = coverage.get(field_name)
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    errors.append(f"coverage.{field_name} must be a non-negative integer")
            percent = coverage.get("access_pair_coverage_percent")
            if (percent is not None and (isinstance(percent, bool) or not isinstance(percent, (int, float))
                                         or not math.isfinite(float(percent)) or not 0 <= float(percent) <= 100)):
                errors.append("coverage.access_pair_coverage_percent must be null or a finite percentage from 0 to 100")
            pair_fields = ("access_pairs_expected", "access_pairs_tested", "access_pairs_not_run")
            if all(isinstance(coverage.get(name), int) and not isinstance(coverage.get(name), bool)
                   and coverage[name] >= 0 for name in pair_fields):
                expected, tested, not_run = (coverage[name] for name in pair_fields)
                if tested > expected:
                    errors.append("coverage.access_pairs_tested cannot exceed access_pairs_expected")
                if tested + not_run != expected:
                    errors.append("coverage.access_pairs_tested + access_pairs_not_run must equal access_pairs_expected")
                expected_percent = round(100.0 * tested / expected, 2) if expected else None
                actual_percent = coverage.get("access_pair_coverage_percent")
                if actual_percent != expected_percent:
                    errors.append("coverage.access_pair_coverage_percent does not match tested and expected access pairs")
            baseline_fields = ("owner_baselines_attempted", "owner_baselines_succeeded",
                               "owner_baselines_failed", "owner_baselines_not_run")
            if all(isinstance(coverage.get(name), int) and not isinstance(coverage.get(name), bool)
                   and coverage[name] >= 0 for name in baseline_fields):
                attempted, succeeded, failed, not_run = (coverage[name] for name in baseline_fields)
                if succeeded + failed != attempted:
                    errors.append("owner baseline succeeded + failed must equal attempted")
            for field_name in ("requests_by_kind", "responses_by_status"):
                mapping = coverage.get(field_name)
                if not isinstance(mapping, dict) or any(
                    not isinstance(key, str) or not key or isinstance(value, bool)
                    or not isinstance(value, int) or value < 0 for key, value in mapping.items()
                ):
                    errors.append(f"coverage.{field_name} must map names to non-negative integers")

    findings = report.get("findings")
    if not isinstance(findings, list):
        errors.append("findings must be an array")
        findings = []
    counts = Counter()
    severity = Counter()
    confidence = Counter()
    for index, finding in enumerate(findings):
        prefix = f"findings[{index}]"
        if not isinstance(finding, dict):
            errors.append(f"{prefix} must be an object")
            continue
        required = ("check", "severity", "confidence", "score", "evidence", "recommendation",
                    "endpoint", "method", "status", "details", "category")
        missing = [field for field in required if field not in finding]
        if missing:
            errors.append(f"{prefix} is missing fields: {', '.join(missing)}")
            continue
        if not isinstance(finding["check"], str) or not finding["check"]:
            errors.append(f"{prefix}.check must be a non-empty string")
        if finding["severity"] not in ("critical", "high", "medium", "low", "info"):
            errors.append(f"{prefix}.severity is invalid")
        if finding["confidence"] not in ("high", "medium", "low"):
            errors.append(f"{prefix}.confidence is invalid")
        score = finding["score"]
        if (isinstance(score, bool) or not isinstance(score, (int, float))
                or not math.isfinite(float(score)) or not 0 <= float(score) <= 100):
            errors.append(f"{prefix}.score must be a finite number from 0 to 100")
        if not isinstance(finding["evidence"], list) or not all(isinstance(x, str) for x in finding["evidence"]):
            errors.append(f"{prefix}.evidence must be an array of strings")
        for field_name in ("recommendation", "endpoint", "method", "status"):
            if not isinstance(finding[field_name], str) or not finding[field_name]:
                errors.append(f"{prefix}.{field_name} must be a non-empty string")
        if not isinstance(finding["details"], (dict, type(None))):
            errors.append(f"{prefix}.details must be an object or null")
        expected_category = _report_category(finding)
        if finding["category"] != expected_category:
            errors.append(f"{prefix}.category is {finding['category']!r}; expected {expected_category!r}")
        counts[expected_category] += 1
        if expected_category == "confirmed":
            severity[finding["severity"]] += 1
            confidence[finding["confidence"]] += 1

        if schema == _REPORT_SCHEMA_VERSION and finding.get("check") in BOLA_CHECKS \
                and finding.get("status") == "confirmed":
            details = finding.get("details")
            calibration = details.get("calibration") if isinstance(details, dict) else None
            recheck_value = details.get("recheck") if isinstance(details, dict) else None
            if not isinstance(calibration, dict) or calibration.get("model") != _CALIBRATION_VERSION:
                errors.append(f"{prefix}.details.calibration is missing or unsupported")
            else:
                expected_recheck = recheck_value or "not_recorded"
                if recheck_value is not None and (not isinstance(recheck_value, str)
                                                  or recheck_value not in _RECHECK_OUTCOMES):
                    errors.append(f"{prefix}.details.recheck is invalid for a confirmed finding")
                if calibration.get("recheck") != expected_recheck:
                    errors.append(f"{prefix}.details.calibration.recheck does not match the finding recheck")
                if calibration.get("impact_assessed") is not False:
                    errors.append(f"{prefix}.details.calibration.impact_assessed must be false")
                if calibration.get("critical_not_inferred") is not True:
                    errors.append(f"{prefix}.details.calibration.critical_not_inferred must be true")
                expected_basis = (
                    "the same owner/accessor/resource result reproduced on the second pass"
                    if recheck_value == "reproduced" else
                    "no second-pass reproduction is recorded; confidence is capped at medium"
                )
                if calibration.get("confidence_basis") != expected_basis:
                    errors.append(f"{prefix}.details.calibration.confidence_basis is inconsistent")
                if finding.get("severity") == "critical":
                    errors.append(f"{prefix}.severity cannot be critical under the automatic calibration policy")
                if recheck_value != "reproduced" and finding.get("confidence") == "high":
                    errors.append(f"{prefix}.confidence cannot be high without a reproduced second pass")
                if finding.get("confidence") != "high" and isinstance(finding.get("score"), (int, float)) \
                        and not isinstance(finding.get("score"), bool) and finding["score"] > 70:
                    errors.append(f"{prefix}.score cannot exceed 70 when confidence is not high")

        if schema in (4, _REPORT_SCHEMA_VERSION):
            metadata = finding.get("evidence_integrity")
            payload = dict(finding)
            payload.pop("evidence_integrity", None)
            if not _verify_integrity_block(payload, metadata, "finding-without-evidence_integrity"):
                errors.append(f"{prefix}.evidence_integrity is missing, malformed, or does not match")
        elif finding.get("evidence_integrity") is not None:
            payload = dict(finding)
            metadata = payload.pop("evidence_integrity", None)
            if not _verify_integrity_block(payload, metadata, "finding-without-evidence_integrity"):
                errors.append(f"{prefix}.evidence_integrity does not match")

    summary = report.get("summary")
    if not isinstance(summary, dict):
        errors.append("summary must be an object")
    else:
        for category in _REPORT_CATEGORIES:
            reported = summary.get(category)
            if isinstance(reported, bool) or not isinstance(reported, int) or reported != counts[category]:
                errors.append(f"summary.{category} does not match the findings ({counts[category]})")

    if counts["incomplete"] and report.get("status") != "incomplete":
        errors.append("status must be 'incomplete' when one or more findings are incomplete")

    for key, observed in (("severity_summary", severity), ("confidence_summary", confidence)):
        value = report.get(key)
        if not isinstance(value, dict):
            errors.append(f"{key} must be an object")
            continue
        categories = ("critical", "high", "medium", "low") if key == "severity_summary" else ("high", "medium", "low")
        for category in categories:
            count = value.get(category)
            if isinstance(count, bool) or not isinstance(count, int) or count != observed[category]:
                errors.append(f"{key}.{category} does not match confirmed findings ({observed[category]})")

    integrity = report.get("integrity")
    if schema in (4, _REPORT_SCHEMA_VERSION):
        payload = dict(report)
        payload.pop("integrity", None)
        if not _verify_integrity_block(payload, integrity, "report-without-integrity"):
            errors.append("report integrity digest is missing, malformed, or does not match")
    elif integrity is None:
        warnings.append("legacy schema: no report-level integrity digest is present")
    else:
        payload = dict(report)
        payload.pop("integrity", None)
        if not _verify_integrity_block(payload, integrity, "report-without-integrity"):
            errors.append("report integrity digest does not match")

    return {"valid": not errors, "errors": errors, "warnings": warnings,
            "findings": len(findings), "categories": {name: counts[name] for name in _REPORT_CATEGORIES}}


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_report_file(path: str) -> dict[str, Any]:
    """Read a bounded local JSON report; duplicate keys and non-standard numbers are rejected."""
    file_path = Path(path)
    try:
        with file_path.open("rb") as handle:
            raw = handle.read(_MAX_REPORT_FILE_BYTES + 1)
        if len(raw) > _MAX_REPORT_FILE_BYTES:
            raise ConfigError(f"report file exceeds the {_MAX_REPORT_FILE_BYTES}-byte validation limit")
        report = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys,
                            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(
                                f"non-standard JSON number: {value}")))
    except ConfigError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ConfigError(f"cannot read report {path!r}: {exc}") from None
    if not isinstance(report, dict):
        raise ConfigError(f"report {path!r} must contain a JSON object")
    return report


def _run_central_receipt_verification(args: argparse.Namespace) -> int:
    if not args.verify_central_receipt or not args.central_receipt:
        raise ConfigError("--verify-central-receipt REPORT and --central-receipt FILE must be supplied together")
    try:
        report = load_report_file(args.verify_central_receipt)
        receipt = load_report_file(args.central_receipt)
        receipt_key = _load_central_receipt_hmac_key(args.central_receipt_hmac_env)
        result = verify_central_integrity_receipt(
            report, receipt, hmac_key=receipt_key,
            expected_key_id=args.central_receipt_expected_key_id,
        )
    except (OSError, ValueError, ConfigError) as exc:
        raise ConfigError(f"Central receipt verification error: {exc}") from None
    receipt_status = result.get("status", "unknown")
    status_marker = "[+]" if receipt_status == "pass" else "[!]"
    print(f"{status_marker} Detached central receipt: {receipt_status}")
    print("[+] Checks: "
          f"report_digest={result.get('report_digest_status', 'unknown')}; "
          f"finding_chain={result.get('finding_chain_status', 'unknown')}; "
          f"finding_count={result.get('finding_count_status', 'unknown')}; "
          f"authentication={result.get('authentication_status', 'not_available')}")
    for code in result.get("issue_codes", []):
        print(f"[!] {code}")
    if result.get("authentication_status") == "pass":
        print("[i] Receipt HMAC verified. This proves possession of the configured shared key, not personal identity or non-repudiation.")
    elif result.get("authentication_status") in {"failed", "required", "invalid_key", "invalid"}:
        print("[!] Receipt authentication was not verified; report integrity checks were not accepted.")
    else:
        print("[i] A legacy or unkeyed receipt is only a detached integrity anchor, not a digital signature or proof of authorship.")
    return EXIT_OK if result.get("status") == "pass" else EXIT_UNDETERMINED


def _load_central_receipt_hmac_key(environment_name: str | None) -> bytes | None:
    """Load a receipt HMAC key from an environment variable without displaying it."""
    if environment_name is None:
        return None
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", environment_name):
        raise ConfigError("--central-receipt-hmac-env must be a valid environment-variable name")
    value = os.environ.get(environment_name)
    if value is None:
        raise ConfigError(f"environment variable {environment_name} is not set")
    key = value.encode("utf-8")
    if len(key) < 32:
        raise ConfigError("central receipt HMAC key must contain at least 32 UTF-8 bytes")
    return key


def _finding_identity(finding: dict[str, Any]) -> str:
    details = finding.get("details") or {}
    identity = {
        "check": finding.get("check"), "method": finding.get("method"),
        "endpoint": finding.get("endpoint"), "owner_identity": details.get("owner_identity"),
        "accessing_identity": details.get("accessing_identity"), "resource_id": details.get("resource_id"),
        "action": details.get("action"),
    }
    return _canonical_json_bytes(identity).decode("utf-8")


def _finding_state(finding: dict[str, Any]) -> str:
    state = {key: finding.get(key) for key in
             ("check", "category", "severity", "confidence", "score", "status", "evidence", "recommendation", "details")}
    state.pop("evidence_integrity", None)
    return _canonical_json_bytes(state).decode("utf-8")


def _comparison_report_digest(report: dict[str, Any]) -> str:
    """Fingerprint a report independent of finding-list order, matching comparison semantics."""
    payload = copy.deepcopy(report)
    payload.pop("integrity", None)  # Semantic binding, not the report's integrity seal.
    payload.pop("generated_at", None)  # Wall-clock creation time does not affect comparison or CI outcome.
    payload["findings"] = sorted(payload["findings"], key=_canonical_json_bytes)
    return _sha256_json(payload)


def compare_reports(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """Compare integrity-validated reports for the same target and identify regressions."""
    for label, report in (("current", current), ("baseline", baseline)):
        validation = validate_report_data(report)
        if not validation["valid"]:
            detail = "; ".join(validation["errors"][:3])
            raise ConfigError(f"cannot compare invalid {label} report: {detail}")
    if current.get("target") != baseline.get("target"):
        raise ConfigError("cannot compare reports for different targets; validate reports from the same API target")

    current_groups: dict[str, list[dict[str, Any]]] = {}
    baseline_groups: dict[str, list[dict[str, Any]]] = {}
    for item in current["findings"]:
        current_groups.setdefault(_finding_identity(item), []).append(item)
    for item in baseline["findings"]:
        baseline_groups.setdefault(_finding_identity(item), []).append(item)
    current_coverage = current.get("coverage", {}).get("access_pair_coverage_percent")
    baseline_coverage = baseline.get("coverage", {}).get("access_pair_coverage_percent")
    coverage_drop = (round(max(0.0, float(baseline_coverage) - float(current_coverage)), 2)
                     if baseline_coverage is not None and current_coverage is not None else None)
    result = {
        "comparison_version": 2,
        "target_fingerprint": hashlib.sha256(current["target"].encode("utf-8")).hexdigest(),
        "current_report_digest": _comparison_report_digest(current),
        "baseline_report_digest": _comparison_report_digest(baseline),
        "coverage_change": {
            "baseline_access_pair_coverage_percent": baseline_coverage,
            "current_access_pair_coverage_percent": current_coverage,
            "drop_percentage_points": coverage_drop,
        },
        "new": [], "resolved": [], "changed": [], "regressions": [], "unchanged": 0,
    }
    for key in sorted(set(current_groups) | set(baseline_groups)):
        # Findings that share an identity are not necessarily unique. Pair exact states first
        # so a reordered report cannot turn unchanged duplicates into false regressions.
        now_by_state: dict[str, list[dict[str, Any]]] = {}
        before_by_state: dict[str, list[dict[str, Any]]] = {}
        for item in current_groups.get(key, []):
            now_by_state.setdefault(_finding_state(item), []).append(item)
        for item in baseline_groups.get(key, []):
            before_by_state.setdefault(_finding_state(item), []).append(item)

        for state in sorted(set(now_by_state) & set(before_by_state)):
            now_matches = now_by_state[state]
            before_matches = before_by_state[state]
            common = min(len(now_matches), len(before_matches))
            result["unchanged"] += common
            del now_matches[:common]
            del before_matches[:common]

        # Any unmatched items with the same identity represent state changes. Sorting by
        # canonical state makes the pairing/output deterministic regardless of report order.
        remaining_now = [item for state in sorted(now_by_state) for item in now_by_state[state]]
        remaining_before = [item for state in sorted(before_by_state) for item in before_by_state[state]]
        changed_count = min(len(remaining_now), len(remaining_before))
        for now_item, before_item in zip(remaining_now[:changed_count], remaining_before[:changed_count]):
            changed_item = {
                "check": now_item.get("check"),
                "method": now_item.get("method"),
                "endpoint": now_item.get("endpoint"),
                "current_category": now_item.get("category"),
                "baseline_category": before_item.get("category"),
                "current_severity": now_item.get("severity"),
                "baseline_severity": before_item.get("severity"),
                "current_status": now_item.get("status"),
                "baseline_status": before_item.get("status"),
            }
            result["changed"].append(changed_item)
            newly_confirmed = (now_item.get("category") == "confirmed"
                               and before_item.get("category") != "confirmed")
            severity_escalated = (
                now_item.get("category") == "confirmed"
                and now_item.get("severity") in _SEVERITY_RANK
                and before_item.get("severity") in _SEVERITY_RANK
                and _SEVERITY_RANK[now_item["severity"]] > _SEVERITY_RANK[before_item["severity"]]
            )
            if newly_confirmed or severity_escalated:
                regression = dict(changed_item)
                regression["reason"] = ("finding_became_confirmed" if newly_confirmed
                                        else "severity_escalated")
                result["regressions"].append(regression)
        result["new"].extend({"check": x.get("check"), "method": x.get("method"),
                              "endpoint": x.get("endpoint"), "category": x.get("category")}
                             for x in remaining_now[changed_count:])
        result["resolved"].extend({"check": x.get("check"), "method": x.get("method"),
                                  "endpoint": x.get("endpoint"), "category": x.get("category")}
                                 for x in remaining_before[changed_count:])
    result["summary"] = {"new": len(result["new"]), "resolved": len(result["resolved"]),
                         "changed": len(result["changed"]), "unchanged": result["unchanged"]}
    return result


def _run_report_validation(args: argparse.Namespace) -> int:
    if not args.validate_report and args.compare_report:
        raise ConfigError("--compare-report requires --validate-report")
    if not args.validate_report:
        return EXIT_OK
    scan_options = (args.url, args.openapi, args.base_url, args.identities, args.token_a, args.token_b,
                    args.test_id, args.collection_url, args.baseline_ids, args.authorization_policy,
                    args.identity_check_url, args.actions, args.discover, args.stateful, args.graph, args.plan_only,
                    args.fuzz, args.allow_destructive, args.allow_host, args.report_dir, args.output,
                    args.html_output, args.sarif_output, args.markdown_output, args.plugin_list, args.plugin_run,
                    args.plugin_input, args.plugin_output, args.allow_sandboxed_plugins, args.allow_unsafe_plugins,
                    args.dashboard,
                    args.ci_evaluate, args.ci_policy, args.ci_output, args.performance_output)
    if any(scan_options):
        raise ConfigError("--validate-report is offline; do not combine it with scan, discovery, OpenAPI or identity options")
    current = load_report_file(args.validate_report)
    current_result = validate_report_data(current)
    print(f"[+] Report validation: {'VALID' if current_result['valid'] else 'INVALID'} "
          f"({current_result['findings']} finding(s), schema {current.get('schema_version', 'unknown')})")
    for warning in current_result["warnings"]:
        print(f"[!] {warning}")
    for error in current_result["errors"]:
        print(f"[x] {error}", file=sys.stderr)
    if not current_result["valid"]:
        return EXIT_CONFIG
    if args.compare_report:
        baseline = load_report_file(args.compare_report)
        baseline_result = validate_report_data(baseline)
        if not baseline_result["valid"]:
            for error in baseline_result["errors"]:
                print(f"[x] baseline: {error}", file=sys.stderr)
            return EXIT_CONFIG
        comparison = compare_reports(current, baseline)
        print("[+] Regression comparison: " + ", ".join(
            f"{key}={value}" for key, value in comparison["summary"].items()))
        print(f"[+] Security regressions: {len(comparison['regressions'])}")
        for item in comparison["regressions"]:
            safe = lambda value: re.sub(r"[\x00-\x1f\x7f]", "?", str(value))[:200]
            print(f"[!] REGRESSION {safe(item['reason'])}: {safe(item['check'])} ({safe(item['method'])})")
        for item in comparison["new"]:
            safe = lambda value: re.sub(r"[\x00-\x1f\x7f]", "?", str(value))[:200]
            # Do not echo endpoints: reports can contain tenant IDs or sensitive query parameters.
            print(f"[!] NEW {safe(item['category'])}: {safe(item['check'])} ({safe(item['method'])})")
        return EXIT_POLICY if comparison["summary"]["new"] or comparison["regressions"] else EXIT_OK
    return EXIT_OK


def _write_atomic(path: str, text: str) -> None:
    """Replace one report atomically so an interrupted write cannot leave partial JSON."""
    destination = Path(path)
    parent = destination.parent
    temporary_path = None
    try:
        fd, temporary_path = tempfile.mkstemp(
            prefix=f".{destination.name}.", suffix=".tmp", dir=str(parent)
        )
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, destination)
        temporary_path = None
    finally:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass


def _write(path: str, text: str, exclusive: bool, *, already_redacted: bool = False) -> None:
    if not already_redacted:
        text = redact_text(text)  # defence in depth for callers that have not redacted their data
    if not exclusive:
        Path(path).write_text(text, encoding="utf-8")
        return
    try:
        with open(path, "x", encoding="utf-8") as handle:
            handle.write(text)
    except FileExistsError:
        raise ConfigError(f"refusing to overwrite {path!r}") from None


def _emit_reports(args: argparse.Namespace, report: dict[str, Any]) -> None:
    report = seal_report(redact(report))
    if args.report_dir:
        stem = _unique_stem(args.report_dir, "api-sentinel")
        json_path, html_path, sarif_path, markdown_path = (
            stem + ".json", stem + ".html", stem + ".sarif", stem + ".md")
        exclusive = True
    else:
        json_path = args.output or "api-sentinel-report.json"
        html_path, sarif_path, markdown_path = args.html_output, args.sarif_output, args.markdown_output
        exclusive = False
    _write(json_path, json.dumps(report, indent=2, ensure_ascii=False), exclusive, already_redacted=True)
    print(f"[+] Report: {json_path}")
    if html_path:
        _write(html_path, render_html(report), exclusive, already_redacted=True)
        print(f"[+] HTML report: {html_path}")
    if sarif_path:
        # SARIF locations refer to the generated report artifact, never the secret-bearing identities file.
        _write(sarif_path, json.dumps(render_sarif(report, redact_text(Path(json_path).name)), indent=2), exclusive, already_redacted=True)
        print(f"[+] SARIF report: {sarif_path}")
    if markdown_path:
        _write(markdown_path, render_markdown(report), exclusive, already_redacted=True)
        print(f"[+] Markdown report: {markdown_path}")


def _conclude(args: argparse.Namespace, identities: list[Identity], findings: list[Finding],
              trail: list[dict[str, Any]], target: str, base: dict[str, Any] | None,
              extra: dict[str, Any] | None) -> int:
    # Apply the same calibration to console output, exit-code gates and all report formats.
    findings = [_calibrate_finding(replace(f, evidence=list(f.evidence),
                                            details=dict(f.details or {}) if f.details is not None else None))
                for f in findings]
    coverage = _coverage(identities, findings, trail)
    incomplete = [f for f in findings if f.status in ("setup_failed", "skipped")]
    residue = [f for f in findings if f.status in ("residue", "residue_or_unknown")]
    undetermined = [f for f in findings if f.status == "needs_input"]
    confirmed = [f for f in findings if f.check in BOLA_CHECKS]
    status = "incomplete" if incomplete else "complete"
    report = make_report(target, base, findings, coverage, status, extra=extra)
    _emit_reports(args, report)
    if args.performance_output:
        try:
            budget_data = _REQUEST_BUDGET.summary() if _REQUEST_BUDGET is not None else {}
            workload_data = {**_MATRIX_WORK_ESTIMATE, "max_matrix_checks": args.max_matrix_checks}
            perf_data = (_RUN_PERFORMANCE_CLOCK.report(workload=workload_data,
                         request_budget=budget_data, checks_run=coverage.get("checks_run"))
                         if _RUN_PERFORMANCE_CLOCK is not None else {})
            _write(args.performance_output, json.dumps(perf_data, indent=2, ensure_ascii=False), exclusive=False)
            print(f"[+] Performance metrics: {args.performance_output}")
        except (OSError, ValueError) as exc:
            print(f"[x] could not write performance metrics: {type(exc).__name__}", file=sys.stderr)
            return EXIT_INCOMPLETE

    s = report["summary"]
    print(f"\n[+] Result: {status}")
    print(f"    confirmed={s['confirmed']}  undetermined={s['undetermined']}  incomplete={s['incomplete']}  "
          f"residue={s['residue']}")
    print(f"    checks run={coverage['checks_run']}  passed={coverage['passed']}  "
          f"requests sent={coverage['requests_sent']}  owned resources tested={coverage['owned_resources_tested']}")
    if coverage.get("access_pairs_expected"):
        print(f"    access-pair coverage={coverage['access_pairs_tested']}/{coverage['access_pairs_expected']} "
              f"({coverage.get('access_pair_coverage_percent')}%)  not run={coverage['access_pairs_not_run']}")
    workflow_result = (extra or {}).get("workflow_intelligence")
    if isinstance(workflow_result, dict) and isinstance(workflow_result.get("summary"), dict):
        workflow_summary = workflow_result["summary"]
        print("    workflow: "
              f"observations={workflow_summary.get('observations', 0)}  "
              f"valid={workflow_summary.get('valid_transitions', 0)}  "
              f"confirmed violations={workflow_summary.get('confirmed_violations', 0)}  "
              f"suspected={workflow_summary.get('suspected_state_changes', 0)}  "
              f"inconclusive={workflow_summary.get('inconclusive', 0)}")
        for item in workflow_result.get("findings", []):
            print(f"  [WORKFLOW {str(item.get('severity', 'info')).upper()}] "
                  f"{item.get('code', 'finding')}: {item.get('message', '')}")
    if confirmed:
        print()
        print("\n\n".join(explain_finding(f) for f in confirmed))
    for f in incomplete:
        print(f"[!] incomplete: {f.evidence[0]}", file=sys.stderr)
    for f in residue:
        print(f"[!] residue: {f.evidence[0]}", file=sys.stderr)

    threshold = {"none": 99, "high": 3, "critical": 4}[args.fail_on]
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    if any(rank.get(f.severity, 0) >= threshold for f in confirmed):
        return EXIT_POLICY
    if (isinstance(workflow_result, dict) and
            workflow_result.get("summary", {}).get("confirmed_violations", 0) and
            rank.get("high", 0) >= threshold):
        return EXIT_POLICY
    if incomplete:
        print(f"[x] {len(incomplete)} check(s) did not run to completion; the result is not a clean pass",
              file=sys.stderr)
        return EXIT_INCOMPLETE
    if undetermined:
        print(f"[!] {len(undetermined)} result(s) are undetermined and need human review", file=sys.stderr)
        return EXIT_UNDETERMINED
    workflow_review = 0
    if isinstance(workflow_result, dict) and isinstance(workflow_result.get("summary"), dict):
        workflow_summary = workflow_result["summary"]
        workflow_review = sum(
            value for key in ("suspected_state_changes", "inconclusive", "unexpected_denials")
            if isinstance((value := workflow_summary.get(key, 0)), int) and not isinstance(value, bool) and value > 0
        )
    if workflow_review:
        print(f"[!] {workflow_review} workflow observation(s) need human review", file=sys.stderr)
        return EXIT_UNDETERMINED
    return EXIT_OK


def cli(argv: list[str] | None = None) -> int:
    global _ALLOWED_HOSTS, _REQUEST_BUDGET, _REQUEST_CLEANUP_FINDINGS, _MAX_RESPONSE_BYTES
    p = argparse.ArgumentParser(
        prog="api-sentinel",
        description="API security research toolkit for authorized environments: BOLA regression testing and offline "
                    "GraphQL, schema, authentication, authorization, field-authorization, and WebSocket intelligence.",
        epilog="exit codes: 0 clean; 1 confirmed finding at/above --fail-on; 2 configuration problem or refused "
               "operation; 3 incomplete (setup or baseline failed, checks not run); 4 transport failure; "
               "5 internal error; 6 undetermined (results need human review)",
    )
    p.add_argument("--version", action="version", version=f"api-sentinel {__version__}")
    p.add_argument("--plugin-list", action="store_true",
                   help="List built-in and installed API Sentinel plugins without importing external plugin code")
    p.add_argument("--plugin-run", metavar="NAME",
                   help="Explicitly load and run one installed plugin against a local JSON input file")
    p.add_argument("--allow-sandboxed-plugins", action="store_true",
                   help="Explicitly allow third-party plugins only inside a supported OS sandbox (bubblewrap on Linux or Seatbelt on macOS)")
    p.add_argument("--allow-unsafe-plugins", action="store_true", help=argparse.SUPPRESS,
                   dest="allow_unsafe_plugins")  # Legacy spelling; now also requires the OS sandbox.
    p.add_argument("--plugin-input", metavar="FILE", help="JSON object supplied to --plugin-run (max 4 MiB)")
    p.add_argument("--plugin-output", metavar="FILE", help="Optional JSON result path for --plugin-run")
    p.add_argument("--dashboard", nargs="?", const=".", metavar="REPORT_DIR",
                   help="Serve a read-only dashboard for validated JSON reports in REPORT_DIR (default: current directory)")
    p.add_argument("--dashboard-port", type=int, default=8765,
                   help="Loopback-only dashboard port (default: 8765)")
    p.add_argument("--ci-evaluate", metavar="REPORT",
                   help="Evaluate a previously saved JSON report against a CI quality gate (offline)")
    p.add_argument("--ci-baseline", metavar="REPORT",
                   help="Optional prior report for historical regression checks inside --ci-evaluate")
    p.add_argument("--ci-policy", metavar="FILE", help="Optional version-1 JSON CI policy for --ci-evaluate")
    p.add_argument("--ci-format", choices=("github", "gitlab", "json"), default="github",
                   help="Artifact format for --ci-output (default: github job summary Markdown)")
    p.add_argument("--ci-output", metavar="FILE", help="Write the CI summary or Code Quality artifact")
    p.add_argument("--max-matrix-checks", type=int, default=10000,
                   help="Maximum distinct owner/resource/accessor comparisons before an authorization matrix starts (default: 10000; hard max: 1000000)")
    p.add_argument("--performance-output", metavar="FILE",
                   help="Write privacy-preserving runtime and workload metrics as JSON after an active scan")
    p.add_argument("--validate-report", metavar="FILE", help="Validate a saved JSON report offline, including schema consistency and SHA-256 integrity checks")
    p.add_argument("--compare-report", metavar="BASELINE", help="Compare --validate-report against a prior validated JSON report for the same target; fail on new findings or security regressions")
    p.add_argument("--yes-i-am-authorized", action="store_true",
                   help="Required. Attests that you are authorized to test the target. A guard against accidental "
                        "runs, not a security control.")
    p.add_argument("--url", help="URL template containing {id}, e.g. https://localhost:8000/orders/{id}. Other "
                                 "{names} are filled from identity 'params', e.g. /users/{user_id}/orders/{id}.")
    p.add_argument("--allow-host", action="append", default=None, metavar="HOST",
                   help="Host name the tool may contact, for example 127.0.0.1 or api.internal (no scheme, port or "
                        "path). Repeatable. When given, every URL is checked before the first request, and a request "
                        "to any other host is refused. Recommended in CI.")
    p.add_argument("--method", default="GET",
                   help="Must be GET. Baseline, fuzz and authorization checks are read-only. Write verbs are tested "
                        "only by --stateful.")
    p.add_argument("--allow-destructive", action="store_true",
                   help="Opt-in for --stateful, which creates, modifies and deletes resources on the target. "
                        "Use only on disposable environments.")
    p.add_argument("--baseline-ids", help="Comma-separated known-good values (3+)")
    p.add_argument("--fuzz", action="store_true",
                   help="Send edge-case values and report deviations from the baseline as undetermined anomalies")
    p.add_argument("--token-a")
    p.add_argument("--token-b")
    p.add_argument("--auth-header", default="Authorization")
    p.add_argument("--test-id", help="Two-identity shorthand: token A owns this id, token B must not read it "
                                     "(needs --token-a and --token-b)")
    p.add_argument("--openapi", help="OpenAPI/Swagger JSON file; discovery or graph mode only")
    p.add_argument("--graphql-schema", metavar="FILE",
                   help="Offline GraphQL schema analysis (SDL or introspection JSON); does not contact a server")
    p.add_argument("--graphql-query", metavar="FILE",
                   help="Optional GraphQL operation document to validate against --graphql-schema")
    p.add_argument("--graphql-baseline", metavar="FILE",
                   help="Optional prior GraphQL SDL/introspection JSON schema for offline compatibility comparison")
    p.add_argument("--graphql-output", metavar="FILE", help="Optional JSON output for GraphQL Intelligence")
    p.add_argument("--schema-audit", metavar="FILE",
                   help="Offline OpenAPI/Swagger structural and security-posture analysis (JSON only)")
    p.add_argument("--schema-baseline", metavar="FILE",
                   help="Optional prior OpenAPI/Swagger JSON document for compatibility-diff analysis")
    p.add_argument("--schema-output", metavar="FILE", help="Optional JSON output for API Schema Intelligence")
    p.add_argument("--auth-audit", metavar="FILE",
                   help="Offline Authentication Intelligence: audit an OpenAPI document or saved HTTP observation JSON")
    p.add_argument("--auth-output", metavar="FILE", help="Optional JSON output for Authentication Intelligence")
    p.add_argument("--authz-audit", metavar="FILE",
                   help="Offline Authorization Deep Analysis: compare explicit policy with a principal/resource/action matrix JSON")
    p.add_argument("--authz-output", metavar="FILE", help="Optional JSON output for Authorization Deep Analysis")
    p.add_argument("--authz-baseline", metavar="FILE",
                   help="Optional previous authorization-matrix JSON policy to compare grants offline")
    p.add_argument("--field-authz-audit", metavar="FILE",
                   help="Offline field authorization analysis: compare per-field read/update role policy with recorded observations")
    p.add_argument("--field-authz-output", metavar="FILE", help="Optional JSON output for Field Authorization Intelligence")
    p.add_argument("--field-authz-baseline", metavar="FILE",
                   help="Optional previous field-authorization JSON policy to compare sensitive-field grants offline")
    p.add_argument("--websocket-audit", metavar="FILE",
                   help="Offline WebSocket analysis from bounded handshake and event metadata; does not connect to a server")
    p.add_argument("--websocket-output", metavar="FILE", help="Optional JSON output for WebSocket Intelligence")
    p.add_argument("--websocket-baseline", metavar="FILE",
                   help="Optional version-1 JSON policy snapshot for offline WebSocket policy-drift comparison")
    p.add_argument("--central-audit", metavar="FILE",
                   help="Run configured offline intelligence engines together and correlate their findings")
    p.add_argument("--central-output", metavar="FILE", help="Optional JSON output for Central Intelligence")
    p.add_argument("--central-html-output", metavar="FILE", help="Optional escaped HTML report for Central Intelligence")
    p.add_argument("--central-sarif-output", metavar="FILE", help="Optional SARIF 2.1.0 review-lead report for Central Intelligence")
    p.add_argument("--central-receipt-output", metavar="FILE",
                   help="Write a detached SHA-256 integrity receipt for --central-output; store it separately from the report")
    p.add_argument("--central-receipt-hmac-env", metavar="ENV",
                   help="Authenticate receipt v2 with a key read from this environment variable (minimum 32 UTF-8 bytes)")
    p.add_argument("--verify-central-receipt", metavar="REPORT",
                   help="Verify a saved Central Intelligence JSON report against a detached receipt (offline)")
    p.add_argument("--central-receipt", metavar="FILE",
                   help="Detached receipt file required by --verify-central-receipt")
    p.add_argument("--central-receipt-expected-key-id", metavar="ID",
                   help="Require an HMAC receipt to identify this expected key slot during verification")
    p.add_argument("--workflow-audit", metavar="FILE",
                   help="Offline workflow policy analysis using recorded before/after state observations")
    p.add_argument("--workflow-output", metavar="FILE", help="Optional JSON output for Workflow Intelligence")
    p.add_argument("--workflow-policy", metavar="FILE",
                   help="Apply a workflow policy to owner-side state changes observed during --stateful; requires roles in identities")
    p.add_argument("--graph", action="store_true",
                   help="With --openapi, infer and print the resource/ownership graph instead of listing operations")
    p.add_argument("--identities", help="JSON file describing 2+ identities (headers, owns, optional params and "
                                        "owner_values). A value written as ${NAME} is read from the environment, so "
                                        "tokens need not be stored in the file.")
    p.add_argument("--ownership-fields", default=",".join(OWNER_FIELDS_DEFAULT),
                   help="Comma-separated response field names treated as ownership signals")
    p.add_argument("--identity-check-url", help="Optional read-only endpoint that returns the authenticated principal "
                   "for each identity, e.g. https://api.example.test/v1/me")
    p.add_argument("--identity-check-field", help="Dotted JSON field containing that principal, e.g. data.user.id; "
                   "requires --identity-check-url and principal_id for every identity")
    p.add_argument("--principal-owner-field", help="Optional resource response field that must equal each verified "
                   "principal_id, e.g. user_id; strengthens ownership evidence")
    p.add_argument("--authorization-policy", metavar="FILE",
                   help="Optional version-1 JSON read-access policy (owner, public, shared and role rules). "
                        "Requires --identities with principal_id and identity verification.")
    p.add_argument("--stateful", action="store_true",
                   help="Also run the create-then-cross-access flow (needs --identities, --collection-url and "
                        "--allow-destructive)")
    p.add_argument("--collection-url", help="Collection URL for POST in the stateful flow, e.g. "
                                            "https://localhost:8000/orders")
    p.add_argument("--create-body", default='{"item": "API Sentinel test item", "total": 9.99}',
                   help="JSON object used to create a resource in the stateful flow")
    p.add_argument("--actions", metavar="FILE",
                   help="JSON file of POST sub-actions to try in the stateful flow after the verbs, for example "
                        "cancelling an order. Each action is sent once per non-owner and judged by the owner's record: "
                        "its 'expect' values must show there afterwards. Needs --stateful. See POST sub-actions in the "
                        "README.")
    p.add_argument("--output", default=None,
                   help="JSON report path (default api-sentinel-report.json; api-sentinel-plan.json with --plan-only). "
                        "Not allowed with --report-dir.")
    p.add_argument("--html-output", help="Optional path to also write an HTML report")
    p.add_argument("--sarif-output", help="Optional path to also write a SARIF 2.1.0 report (confirmed findings only)")
    p.add_argument("--markdown-output", help="Optional path to write a copy-ready Markdown report")
    p.add_argument("--fail-on", choices=["none", "high", "critical"], default="high",
                   help="Exit 1 when a confirmed finding is at or above this severity (default: high). 'none' reports "
                        "without failing: confirmed findings then do not change the exit code")
    p.add_argument("--discover", action="store_true",
                   help="Read each identity's own listing (--collection-url, GET) and test the ids it shows. Ids that "
                        "cannot be attributed to one identity are not tested. Findings on discovered ids are capped at "
                        "medium confidence.")
    p.add_argument("--discovery-max-pages", type=int, default=MAX_DISCOVERY_PAGES, metavar="N",
                   help=f"Maximum same-origin listing pages per identity during --discover (default {MAX_DISCOVERY_PAGES}; "
                        f"allowed range 1-{MAX_DISCOVERY_PAGES_LIMIT}). Opaque cursors are not followed.")
    p.add_argument("--report-dir",
                   help="Write JSON, HTML, SARIF and Markdown reports into this directory under one unique, "
                        "timestamped name. Existing reports are never overwritten. Not allowed with individual "
                        "output flags.")
    p.add_argument("--base-url",
                   help="With --openapi: build a test plan against this server (for example http://127.0.0.1:8000) and "
                        "run it. Every single-id GET route with a GET collection is tested; ownership comes from "
                        "discovery only, declared owns are ignored in this mode.")
    p.add_argument("--plan-only", action="store_true",
                   help="With --openapi and --base-url: print the plan and write it as JSON. Sends no requests.")
    p.add_argument("--id-field",
                   help="Response field carrying the resource id. Accepts a field name (book_title), dotted object "
                        "path (metadata.resource.key), or JSON Pointer (/metadata/resource/key). Replaces the default "
                        "names (id, orderId, order_id, resource_id, uuid) for matching and discovery; array indexes "
                        "are not supported.")
    p.add_argument("--no-recheck", action="store_true",
                   help="Skip the second pass that must reproduce each confirmed finding. Without it, one response "
                        "is enough to report a confirmed finding.")
    p.add_argument("--timeout", type=float, default=15,
                   help="Per-request socket timeout in seconds (default: 15)")
    p.add_argument("--max-response-bytes", type=int, default=MAX_RESPONSE_BYTES, metavar="BYTES",
                   help="Maximum wire bytes and decompressed body bytes per response "
                        f"(default: {MAX_RESPONSE_BYTES}; hard maximum: {MAX_RESPONSE_BYTES_LIMIT})")
    p.add_argument("--max-requests", type=int, default=500, metavar="N",
                   help="Hard cap for all HTTP requests in one run, including cleanup (default: 500)")
    p.add_argument("--rate-limit", type=float, default=5.0, metavar="RPS",
                   help="Global maximum request rate across the run, in requests/second (default: 5)")
    p.add_argument("--total-timeout", type=float, default=900.0, metavar="SECONDS",
                   help="Maximum wall-clock scan duration in seconds (default: 900)")
    p.add_argument("--cleanup-reserve", type=int, default=20, metavar="N",
                   help="In --stateful mode, keep this many request slots for cleanup checks (default: 20; "
                        "part of --max-requests)")
    p.add_argument("--debug", action="store_true", help="Show tracebacks for errors")
    args = p.parse_args(argv)
    if args.central_receipt_hmac_env and not (
            args.central_receipt_output or args.verify_central_receipt):
        raise ConfigError("--central-receipt-hmac-env requires receipt creation or verification")
    if args.central_receipt_expected_key_id is not None and not (
            args.verify_central_receipt and args.central_receipt_hmac_env):
        raise ConfigError(
            "--central-receipt-expected-key-id requires --verify-central-receipt and --central-receipt-hmac-env"
        )
    if args.central_receipt_expected_key_id is not None and (
            not args.central_receipt_expected_key_id
            or len(args.central_receipt_expected_key_id) > 64
            or any(ord(char) < 32 or ord(char) == 127
                   for char in args.central_receipt_expected_key_id)):
        raise ConfigError("--central-receipt-expected-key-id must be a printable value of at most 64 characters")
    global _RUN_PERFORMANCE_CLOCK, _MATRIX_WORK_ESTIMATE
    _RUN_PERFORMANCE_CLOCK = PerformanceClock()
    _MATRIX_WORK_ESTIMATE = {}
    stdout, stderr = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = _RedactingStream(stdout), _RedactingStream(stderr)
    _SECRETS.clear()
    try:
        _ALLOWED_HOSTS = _allowed_hosts(args.allow_host)
        if not isinstance(args.timeout, (int, float)) or not math.isfinite(args.timeout) or args.timeout <= 0:
            raise ConfigError("--timeout must be a finite number greater than zero")
        if (not isinstance(args.max_response_bytes, int) or isinstance(args.max_response_bytes, bool)
                or not 1024 <= args.max_response_bytes <= MAX_RESPONSE_BYTES_LIMIT):
            raise ConfigError(f"--max-response-bytes must be between 1024 and {MAX_RESPONSE_BYTES_LIMIT}")
        _MAX_RESPONSE_BYTES = args.max_response_bytes
        if not isinstance(args.max_requests, int) or isinstance(args.max_requests, bool) or not 1 <= args.max_requests <= 100000:
            raise ConfigError("--max-requests must be an integer between 1 and 100000")
        if (not isinstance(args.max_matrix_checks, int) or isinstance(args.max_matrix_checks, bool)
                or not 1 <= args.max_matrix_checks <= MAX_MATRIX_CHECKS_LIMIT):
            raise ConfigError(f"--max-matrix-checks must be an integer between 1 and {MAX_MATRIX_CHECKS_LIMIT}")
        if not isinstance(args.rate_limit, (int, float)) or not math.isfinite(args.rate_limit) or not 0.1 <= args.rate_limit <= 20:
            raise ConfigError("--rate-limit must be between 0.1 and 20 requests per second")
        if not isinstance(args.total_timeout, (int, float)) or not math.isfinite(args.total_timeout) or not 1 <= args.total_timeout <= 86400:
            raise ConfigError("--total-timeout must be between 1 and 86400 seconds")
        if (not isinstance(args.cleanup_reserve, int) or isinstance(args.cleanup_reserve, bool)
                or args.cleanup_reserve < 0):
            raise ConfigError("--cleanup-reserve must be zero or more")
        reserve = args.cleanup_reserve if args.stateful else 0
        if args.stateful and reserve < 3:
            raise ConfigError("--stateful needs --cleanup-reserve of at least 3 so a created resource can be checked, "
                              "deleted and verified")
        if args.stateful and args.max_requests - reserve < 2:
            raise ConfigError("--stateful needs at least two normal request slots before the cleanup reserve, "
                              "and the reserve must be less than --max-requests")
        _REQUEST_CLEANUP_FINDINGS = []
        _REQUEST_BUDGET = RequestBudget(args.max_requests, args.rate_limit, args.total_timeout, reserve)
        with resource_id_field(args.id_field):
            return _run(args)
    except RequestSafetyStop as exc:
        print(f"[x] {exc}", file=sys.stderr)
        stats = _REQUEST_BUDGET.summary() if _REQUEST_BUDGET is not None else {}
        print(f"[!] Request safety stopped the scan after {stats.get('requests_sent', 0)} of "
              f"{stats.get('max_requests', args.max_requests)} allowed requests; "
              f"{stats.get('remaining_requests', 0)} slot(s) remain.", file=sys.stderr)
        stop_finding = Finding(
            check="request-safety-stop", severity="info", confidence="high", score=0.0,
            evidence=[str(exc)],
            recommendation="Review the partial coverage and request_safety section. Increase the configured budget "
                           "only when the authorized test environment can safely handle it, then re-run.",
            endpoint=args.url or args.base_url or args.collection_url or "not-recorded",
            method="REQUEST", status="skipped", details={"request_safety": stats},
        )
        safety_trail = [{"kind": "request_safety", "counted": True} for _ in range(stats.get("requests_sent", 0))]
        findings = [stop_finding, *_REQUEST_CLEANUP_FINDINGS]
        try:
            return _conclude(args, [], findings, safety_trail,
                             args.url or args.base_url or args.collection_url or "not-recorded", None,
                             {"request_safety": stats, "scan_aborted": True})
        except Exception as report_exc:
            print(f"[!] Could not write the partial safety report: {report_exc}", file=sys.stderr)
            return EXIT_INCOMPLETE
    except ScanError as exc:
        print(f"[x] {exc}", file=sys.stderr)
        if args.debug:
            traceback.print_exc()
        return exc.exit_code
    except KeyboardInterrupt:
        print("[x] interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # a bug in this tool, not a finding: report it in a controlled way
        print(f"[x] internal error: {type(exc).__name__}: {exc}. Re-run with --debug for the traceback.",
              file=sys.stderr)
        if args.debug:
            traceback.print_exc()
        return EXIT_INTERNAL
    finally:
        _ALLOWED_HOSTS = None
        _REQUEST_BUDGET = None
        _REQUEST_CLEANUP_FINDINGS = []
        _MAX_RESPONSE_BYTES = MAX_RESPONSE_BYTES
        _SECRETS.clear()
        sys.stdout, sys.stderr = stdout, stderr


def _check_key(entry: dict[str, Any]) -> tuple[str, str, str, str]:
    return (str(entry["owner"]), str(entry["accessed_by"]), str(entry["resource_id"]), str(entry["url"]))


def _coverage(identities: list[Identity], findings: list[Finding], trail: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize exercised checks and disclose planned access pairs that never ran.

    An access pair is one owner/resource/accessor combination, counted once even when a second pass or
    multiple URL variants are recorded. Request counts remain separate and include every logged attempt.
    """
    accessor = [e for e in trail if e.get("kind") == "accessor"]
    attempts = [e for e in trail if e.get("kind") == "attempt"]
    first_checks = {_check_key(e) for e in accessor}
    repeated = {_check_key(e) for e in trail if e.get("kind") == "recheck" and e.get("of") == "accessor"}
    baseline_entries = [e for e in trail if e.get("kind") == "owner_baseline"
                        or (e.get("kind") == "recheck" and e.get("of") == "owner_baseline")]
    successful_baselines = {(e.get("owner"), e.get("resource_id")) for e in baseline_entries
                            if isinstance(e.get("status"), int) and 200 <= e["status"] < 300
                            and not e.get("truncated")}
    attempted_baselines = {(e.get("owner"), e.get("resource_id")) for e in baseline_entries}

    expected_pairs = {
        (owner.name, accessor_id.name, str(resource_id))
        for owner in identities for resource_id in set(owner.owns)
        for accessor_id in identities if accessor_id.name != owner.name
    }
    actual_pairs = {
        (str(e.get("owner")), str(e.get("accessed_by")), str(e.get("resource_id")))
        for e in [*accessor, *(x for x in trail if x.get("kind") == "recheck" and x.get("of") == "accessor")]
    }
    tested_pairs = expected_pairs & actual_pairs
    access_pairs_expected = len(expected_pairs)
    access_pairs_tested = len(tested_pairs)
    access_pairs_not_run = max(0, access_pairs_expected - access_pairs_tested)
    pair_coverage = (round(100.0 * access_pairs_tested / access_pairs_expected, 2)
                     if access_pairs_expected else None)

    configured_resources = {(identity.name, str(resource_id))
                            for identity in identities for resource_id in set(identity.owns)}
    confirmed = sum(1 for f in findings if f.check in BOLA_CHECKS)
    undetermined_checks = sum(1 for f in findings if f.check == "authorization-undetermined")
    requests_by_kind = dict(sorted(Counter(str(e.get("kind", "unknown")) for e in trail).items()))
    status_buckets = Counter()
    for entry in trail:
        status = entry.get("status")
        if isinstance(status, bool) or not isinstance(status, int):
            bucket = "unknown"
        elif 200 <= status < 300:
            bucket = "2xx"
        elif 300 <= status < 400:
            bucket = "3xx"
        elif 400 <= status < 500:
            bucket = "4xx"
        elif 500 <= status < 600:
            bucket = "5xx"
        else:
            bucket = "other"
        status_buckets[bucket] += 1
    responses_by_status = {key: status_buckets[key] for key in ("2xx", "3xx", "4xx", "5xx", "other", "unknown")
                           if status_buckets[key]}

    return {
        "identities": len(identities),
        "owned_resources_tested": len(successful_baselines),
        "requests_sent": (_REQUEST_BUDGET.requests_sent if _REQUEST_BUDGET is not None else len(trail)),
        "checks_run": len(accessor) + len(repeated - first_checks) + len(attempts),
        "confirmed": confirmed,
        "passed": max(0, len(accessor) + len(repeated - first_checks) + len(attempts)
                       - confirmed - undetermined_checks),
        "undetermined": sum(1 for f in findings if f.status == "needs_input"),
        "incomplete": sum(1 for f in findings if f.status in ("setup_failed", "skipped")),
        "residue": sum(1 for f in findings if f.status in ("residue", "residue_or_unknown")),
        "access_pairs_expected": access_pairs_expected,
        "access_pairs_tested": access_pairs_tested,
        "access_pairs_not_run": access_pairs_not_run,
        "access_pair_coverage_percent": pair_coverage,
        "owner_baselines_attempted": len(attempted_baselines),
        "owner_baselines_succeeded": len(successful_baselines),
        "owner_baselines_failed": len(attempted_baselines - successful_baselines),
        "owner_baselines_not_run": len(configured_resources - attempted_baselines),
        "requests_by_kind": requests_by_kind,
        "responses_by_status": responses_by_status,
    }


def _run(args: argparse.Namespace) -> int:
    global _MATRIX_WORK_ESTIMATE
    ci_requested = bool(args.ci_evaluate or args.ci_baseline or args.ci_policy or args.ci_output)
    if ci_requested:
        if not args.ci_evaluate:
            raise ConfigError("--ci-baseline, --ci-policy and --ci-output require --ci-evaluate REPORT")
        incompatible = any((args.plugin_list, args.plugin_run, args.plugin_input, args.plugin_output,
                            args.allow_sandboxed_plugins, args.allow_unsafe_plugins,
                            args.dashboard is not None, args.validate_report, args.compare_report,
                            args.url, args.openapi, args.base_url, args.identities, args.token_a, args.token_b,
                            args.test_id, args.collection_url, args.graph, args.plan_only, args.stateful,
                            args.discover, args.authorization_policy, args.actions, args.baseline_ids, args.fuzz,
                            args.allow_destructive, args.identity_check_url, args.identity_check_field,
                            args.principal_owner_field, args.allow_host, args.workflow_audit, args.workflow_output,
                            args.workflow_policy,
                            args.output, args.html_output,
                            args.sarif_output, args.markdown_output, args.report_dir, args.performance_output,
                            args.method.upper() != "GET"))
        if incompatible:
            raise ConfigError("CI report evaluation is offline and cannot be combined with scan, plugin, dashboard, or other report options")
        try:
            report = load_report_file(args.ci_evaluate)
            validation = validate_report_data(report)
            if not validation.get("valid"):
                raise CIIntegrationError("report validation failed: " + "; ".join(validation.get("errors", [])[:5]))
            baseline = load_report_file(args.ci_baseline) if args.ci_baseline else None
            policy = load_ci_policy(args.ci_policy)
            result = evaluate_ci_report(report, policy, baseline_report=baseline)
            if args.ci_output:
                artifact = render_artifact(result, report, args.ci_format)
                write_ci_artifact(args.ci_output, artifact, append=(args.ci_format == "github"))
                print(f"[+] CI artifact: {args.ci_output} ({args.ci_format})")
        except (OSError, ConfigError, CIIntegrationError, ValueError) as exc:
            raise ConfigError(f"CI evaluation error: {exc}") from None
        print(f"[+] API Sentinel CI gate: {result['decision'].upper()} (exit {result['exit_code']})")
        for reason in result["reasons"]:
            print(f"  [!] {reason['rule']}: {reason.get('count', 'threshold not met')}")
        print("[i] A passing gate is not proof that the API is secure.")
        return int(result["exit_code"])

    plugin_opt_in = bool(args.allow_sandboxed_plugins or args.allow_unsafe_plugins)
    plugin_requested = bool(args.plugin_list or args.plugin_run or args.plugin_input or args.plugin_output
                            or plugin_opt_in)
    dashboard_requested = args.dashboard is not None
    if not dashboard_requested and args.dashboard_port != 8765:
        raise ConfigError("--dashboard-port requires --dashboard")
    if plugin_requested or dashboard_requested:
        # Plugin and dashboard modes stay isolated from network scanning, credentials,
        # other offline analyzers, and the report-validation tool.
        other_offline = any((args.graphql_schema, args.graphql_query, args.graphql_baseline, args.graphql_output,
                             args.schema_audit, args.schema_baseline, args.schema_output,
                             args.auth_audit, args.auth_output, args.authz_audit, args.authz_output,
                             args.workflow_audit, args.workflow_output,
                             args.field_authz_audit, args.field_authz_output, args.field_authz_baseline,
                             args.authz_baseline,
                             args.websocket_audit, args.websocket_output, args.websocket_baseline,
                             args.validate_report, args.compare_report, args.ci_evaluate, args.ci_policy,
                             args.ci_output, args.performance_output, args.central_receipt_output,
                             args.verify_central_receipt, args.central_receipt,
                             args.central_receipt_hmac_env))
        active_options = any((args.openapi, args.graph, args.base_url, args.plan_only, args.url,
                              args.collection_url, args.identities, args.token_a, args.token_b,
                              args.test_id, args.stateful, args.discover, args.authorization_policy,
                              args.actions, args.baseline_ids, args.fuzz, args.allow_destructive,
                              args.identity_check_url, args.identity_check_field,
                              args.principal_owner_field, args.allow_host,
                              args.workflow_policy,
                              args.method.upper() != "GET"))
        report_options = any((args.output, args.html_output, args.sarif_output,
                              args.markdown_output, args.report_dir))
        if other_offline or active_options or report_options:
            raise ConfigError("plugin/dashboard modes cannot be combined with scan, credential, report-validation, or other offline options")
        if plugin_requested and dashboard_requested:
            raise ConfigError("choose either a plugin mode or --dashboard, not both")
        if plugin_requested:
            if args.plugin_list:
                if args.plugin_run or args.plugin_input or args.plugin_output or plugin_opt_in:
                    raise ConfigError("--plugin-list cannot be combined with plugin execution options")
                print("Installed API Sentinel plugins:")
                for item in PluginManager().list_plugins():
                    print(f"  {item['name']} {item['version']} [{item['source']}] - {item['description']}")
                print("[+] External plugin code was not imported.")
                return EXIT_OK
            if not args.plugin_run:
                if plugin_opt_in:
                    raise ConfigError("--allow-sandboxed-plugins requires --plugin-run NAME")
                raise ConfigError("--plugin-input and --plugin-output require --plugin-run")
            if not args.plugin_input:
                raise ConfigError("--plugin-run requires --plugin-input FILE")
            try:
                payload = load_plugin_input(args.plugin_input)
                result = PluginManager().run(args.plugin_run, payload,
                                             allow_external=plugin_opt_in)
            except (OSError, PluginError) as exc:
                raise ConfigError(f"Plugin error: {exc}") from None
            safe_result = redact(result)
            serialized_result = json.dumps(safe_result, indent=2, ensure_ascii=False, allow_nan=False)
            if args.plugin_output:
                _write_atomic(args.plugin_output, serialized_result)
                print(f"[+] Plugin output: {args.plugin_output}")
            if plugin_opt_in and safe_result["plugin"]["name"] != "report-overview":
                print("[+] External plugin completed inside an OS sandbox with bounded time and resources.")
            print(f"[+] Plugin {safe_result['plugin']['name']} {safe_result['plugin']['version']} completed.")
            display_json = json.dumps(safe_result["result"], indent=2, ensure_ascii=False, allow_nan=False)
            if isinstance(sys.stdout, _RedactingStream):
                sys.stdout.write_pre_redacted(display_json + "\n")
            else:
                print(display_json)
            return EXIT_OK
        if args.dashboard_port < 1 or args.dashboard_port > 65535:
            raise ConfigError("--dashboard-port must be between 1 and 65535")
        try:
            serve_dashboard(args.dashboard, args.dashboard_port)
        except (OSError, ValueError) as exc:
            raise ConfigError(f"Dashboard error: {type(exc).__name__}: {exc}") from None
        return EXIT_OK
    if args.verify_central_receipt or args.central_receipt:
        incompatible = any((
            args.validate_report, args.compare_report, args.central_audit, args.central_output,
            args.central_html_output, args.central_sarif_output, args.central_receipt_output,
            args.graphql_schema, args.graphql_query, args.graphql_baseline, args.graphql_output,
            args.schema_audit, args.schema_baseline, args.schema_output,
            args.auth_audit, args.auth_output, args.authz_audit, args.authz_output, args.authz_baseline,
            args.workflow_audit, args.workflow_output, args.workflow_policy,
            args.field_authz_audit, args.field_authz_output, args.field_authz_baseline,
            args.websocket_audit, args.websocket_output, args.websocket_baseline,
            args.output, args.html_output, args.sarif_output, args.markdown_output,
            args.report_dir, args.performance_output, args.ci_evaluate, args.ci_baseline,
            args.ci_policy, args.ci_output, args.plugin_list, args.plugin_run, args.plugin_input,
            args.plugin_output, args.dashboard is not None, args.openapi, args.graph, args.base_url,
            args.plan_only, args.url, args.collection_url, args.identities, args.token_a, args.token_b,
            args.stateful, args.discover, args.authorization_policy, args.actions, args.test_id,
            args.baseline_ids, args.fuzz, args.allow_destructive, args.identity_check_url,
            args.identity_check_field, args.principal_owner_field, args.allow_host,
            args.method.upper() != "GET"))
        if incompatible:
            raise ConfigError("detached receipt verification is an offline standalone mode and cannot be combined with other options")
        return _run_central_receipt_verification(args)
    if (args.validate_report or args.compare_report) and any((
            args.graphql_schema, args.graphql_query, args.graphql_baseline, args.graphql_output,
            args.schema_audit, args.schema_baseline, args.schema_output,
            args.auth_audit, args.auth_output, args.authz_audit, args.authz_output,
            args.workflow_audit, args.workflow_output, args.workflow_policy,
            args.field_authz_audit, args.field_authz_output, args.field_authz_baseline,
            args.authz_baseline,
            args.websocket_audit, args.websocket_output, args.websocket_baseline,
            args.central_audit, args.central_output,
            args.central_html_output, args.central_sarif_output, args.central_receipt_output,
            args.central_receipt_hmac_env,
            args.verify_central_receipt, args.central_receipt)):
        raise ConfigError("report validation/comparison cannot be combined with an intelligence analysis mode")
    if args.validate_report or args.compare_report:
        return _run_report_validation(args)

    # Offline intelligence modes are deliberately separated from the network scanner.
    central_mode = bool(args.central_audit or args.central_output or args.central_html_output
                        or args.central_sarif_output or args.central_receipt_output)
    graphql_mode = bool(args.graphql_schema or args.graphql_query or args.graphql_baseline or args.graphql_output)
    schema_mode = bool(args.schema_audit or args.schema_baseline or args.schema_output)
    auth_mode = bool(args.auth_audit or args.auth_output)
    authz_mode = bool(args.authz_audit or args.authz_output or args.authz_baseline)
    workflow_mode = bool(args.workflow_audit or args.workflow_output)
    field_authz_mode = bool(args.field_authz_audit or args.field_authz_output or args.field_authz_baseline)
    websocket_mode = bool(args.websocket_audit or args.websocket_output or args.websocket_baseline)
    selected_modes = [name for name, enabled in (("Central Intelligence", central_mode), ("GraphQL Intelligence", graphql_mode),
                     ("API Schema Intelligence", schema_mode), ("Authentication Intelligence", auth_mode),
                     ("Authorization Deep Analysis", authz_mode),
                     ("Workflow Intelligence", workflow_mode),
                     ("Field Authorization Intelligence", field_authz_mode),
                     ("WebSocket Intelligence", websocket_mode)) if enabled]
    if selected_modes:
        if central_mode and len(selected_modes) == 1:
            if not args.central_audit:
                raise ConfigError("Central Intelligence report outputs require --central-audit")
            if args.central_receipt_output and not args.central_output:
                raise ConfigError("--central-receipt-output requires --central-output so the receipt has a saved report to anchor")
            if (args.central_receipt_output and args.central_output
                    and Path(args.central_receipt_output).resolve() == Path(args.central_output).resolve()):
                raise ConfigError("--central-receipt-output and --central-output must use different paths")
            if (args.openapi or args.graph or args.base_url or args.plan_only or args.url or args.collection_url
                    or args.identities or args.token_a or args.token_b or args.stateful or args.discover
                    or args.authorization_policy or args.actions or args.test_id or args.baseline_ids or args.fuzz
                    or args.allow_destructive or args.identity_check_url or args.identity_check_field
                    or args.principal_owner_field or args.allow_host or args.workflow_policy
                    or args.output or args.html_output or args.sarif_output or args.markdown_output
                    or args.report_dir or args.performance_output):
                raise ConfigError("Central Intelligence is offline and cannot be combined with target scanning, credentials, or active-scan options")
            try:
                result = analyze_central_intelligence(args.central_audit)
            except (OSError, ValueError) as exc:
                raise ConfigError(f"Central Intelligence error: {exc}") from None
            # Redaction changes report payload bytes and may change normalized
            # findings. Rebuild derived provenance only after redaction, so the
            # saved JSON and detached receipt describe the exact same safe report.
            # Never use redaction as an excuse to repair an already-invalid report.
            try:
                original_provenance = validate_provenance_integrity(result)
            except (TypeError, ValueError, RecursionError):
                original_provenance = None
            safe_result = redact(result)
            if isinstance(original_provenance, dict) and original_provenance.get("status") == "pass":
                try:
                    refresh_central_provenance_integrity(safe_result)
                except (TypeError, ValueError, RecursionError):
                    raise ConfigError("Central report integrity could not be refreshed after redaction") from None
            if args.central_output:
                try:
                    central_json = json.dumps(
                        safe_result, indent=2, ensure_ascii=False, allow_nan=False
                    )
                except (TypeError, ValueError):
                    raise RuntimeError(
                        "Central Intelligence produced data that cannot be encoded as strict JSON"
                    ) from None
                _write_atomic(args.central_output, central_json)
                print(f"[+] Central Intelligence JSON report: {args.central_output}")
            if args.central_receipt_output:
                try:
                    receipt_key = _load_central_receipt_hmac_key(args.central_receipt_hmac_env)
                    receipt = create_central_integrity_receipt(
                        safe_result, __version__, hmac_key=receipt_key,
                        key_id=args.central_receipt_hmac_env if receipt_key is not None else None,
                    )
                    receipt_json = json.dumps(receipt, indent=2, ensure_ascii=False, allow_nan=False)
                except (TypeError, ValueError):
                    raise ConfigError("Central integrity receipt could not be created from a report that passes integrity checks") from None
                _write_atomic(args.central_receipt_output, receipt_json)
                print(f"[+] Detached central integrity receipt: {args.central_receipt_output}")
            if args.central_html_output:
                try:
                    central_html = render_central_html(safe_result)
                except (TypeError, ValueError):
                    raise RuntimeError("Central Intelligence HTML report could not be rendered safely") from None
                _write_atomic(args.central_html_output, central_html)
                print(f"[+] Central Intelligence HTML report: {args.central_html_output}")
            if args.central_sarif_output:
                try:
                    central_sarif = json.dumps(
                        render_central_sarif(safe_result, __version__),
                        indent=2, ensure_ascii=False, allow_nan=False
                    )
                except (TypeError, ValueError):
                    raise RuntimeError("Central Intelligence SARIF report could not be encoded safely") from None
                _write_atomic(args.central_sarif_output, central_sarif)
                print(f"[+] Central Intelligence SARIF report: {args.central_sarif_output}")
            summary = safe_result["summary"]
            print(f"[+] Central Intelligence: engines={summary['engine_count']}; findings={summary['findings']}; "
                  f"cross-engine correlations={summary['cross_engine_correlations']}")
            # Recompute the audit immediately before choosing the process exit code;
            # never trust a potentially stale embedded PASS summary.
            provenance = validate_provenance_integrity(safe_result)
            if isinstance(provenance, dict):
                print("[+] Provenance metadata: "
                      f"status={provenance.get('status', 'unknown')}; "
                      f"checked={provenance.get('checked_findings', 0)}; "
                      f"valid={provenance.get('valid_findings', 0)}; "
                      f"invalid={provenance.get('invalid_findings', 0)}; "
                      f"issues={provenance.get('issue_count', 0)}; "
                      f"report_digest={provenance.get('report_digest_status', 'not_available')}; "
                      f"finding_chain={provenance.get('finding_chain_status', 'not_available')} "
                      f"({provenance.get('finding_chain_record_count', 0)} records); "
                      f"omitted_issue_records={provenance.get('omitted_issue_records', 0)}")
                if provenance.get("issue_count", 0):
                    print("[!] Provenance integrity needs review; hashes and chains are unkeyed, not signature or authenticity verification.")
            provenance_needs_review = (
                isinstance(provenance, dict) and provenance.get("status") != "pass"
            )
            return EXIT_UNDETERMINED if summary["findings"] or provenance_needs_review else EXIT_OK
        if len(selected_modes) != 1:
            raise ConfigError("choose one offline intelligence mode per invocation: " + ", ".join(selected_modes))
        if args.openapi or args.graph or args.base_url or args.plan_only or args.url or args.collection_url:
            raise ConfigError("offline intelligence modes cannot be combined with target scanning or the legacy --openapi modes")
        if args.output or args.html_output or args.sarif_output or args.markdown_output or args.report_dir or args.performance_output:
            raise ConfigError("offline intelligence modes use their dedicated --*-output option")
        if (args.identities or args.token_a or args.token_b or args.stateful or args.discover or args.authorization_policy
                or args.actions or args.test_id or args.baseline_ids or args.fuzz or args.allow_destructive
                or args.identity_check_url or args.identity_check_field or args.principal_owner_field or args.allow_host
                or args.workflow_policy
                or args.method.upper() != "GET"):
            raise ConfigError("offline intelligence modes do not accept credentials or active-scan options")
        if websocket_mode:
            if not args.websocket_audit:
                if args.websocket_baseline:
                    raise ConfigError("--websocket-baseline requires --websocket-audit")
                raise ConfigError("--websocket-output requires --websocket-audit")
            try:
                result = analyze_websocket(args.websocket_audit, args.websocket_baseline)
            except (OSError, ValueError, WebSocketAnalysisError) as exc:
                raise ConfigError(f"WebSocket Intelligence error: {exc}") from None
            if args.websocket_output:
                _write(args.websocket_output, json.dumps(result, indent=2, ensure_ascii=False), exclusive=False)
                print(f"[+] WebSocket report: {args.websocket_output}")
            summary = result["summary"]
            print(f"[+] WebSocket Intelligence: handshakes={summary['handshakes']}, "
                  f"messages={summary['messages']}, findings={summary['findings']}, "
                  f"authorization mismatches={summary['authorization_policy_mismatches']}, "
                  f"oversized messages={summary['oversized_messages']}")
            for item in result["findings"]:
                print(f"  [{item['severity'].upper()}] {item['code']}: {item['message']}")
            drift = result.get("policy_drift")
            if isinstance(drift, dict):
                drift_summary = drift["summary"]
                print(f"[+] WebSocket policy drift: changes={drift_summary['changes']}, "
                      f"breaking={drift_summary['breaking_changes']}, "
                      f"security regressions={drift_summary['security_regressions']}, "
                      f"non-breaking={drift_summary['non_breaking_changes']}")
                for change in drift["changes"]:
                    print(f"  [{change['impact'].upper()}] {change['change']}: {change['message']}")
            return EXIT_POLICY if (
                summary["by_severity"].get("warning", 0) or summary["by_severity"].get("error", 0)
                or (isinstance(drift, dict) and (
                    drift["summary"]["breaking_changes"] or drift["summary"]["security_regressions"]
                ))
            ) else EXIT_OK
        if field_authz_mode:
            if not args.field_authz_audit:
                raise ConfigError("--field-authz-baseline/--field-authz-output requires --field-authz-audit")
            try:
                result = analyze_field_authorization(args.field_authz_audit)
                if args.field_authz_baseline:
                    result["policy_drift"] = compare_field_authorization_policy_files(
                        args.field_authz_audit, args.field_authz_baseline)
            except (OSError, ValueError) as exc:
                raise ConfigError(f"Field Authorization Intelligence error: {exc}") from None
            if args.field_authz_output:
                _write(args.field_authz_output, json.dumps(result, indent=2, ensure_ascii=False), exclusive=False)
                print(f"[+] Field authorization report: {args.field_authz_output}")
            summary = result["summary"]
            print(f"[+] Field Authorization Intelligence: {summary['observations']}/{summary['expected_checks']} "
                  f"observations ({summary['coverage_percent']}% coverage); "
                  f"sensitive fields={summary['sensitive_fields']}, read-only fields={summary['read_only_fields']}, "
                  f"unexpected allows={summary['unexpected_allows']}, "
                  f"unexpected denies={summary['unexpected_denies']}, "
                  f"undetermined={summary['undetermined_observations']}")
            drift = result.get("policy_drift")
            if drift:
                print(f"[+] Field policy drift: changes={drift['summary']['changes']}, "
                      f"security regressions={drift['summary']['security_regressions']}, "
                      f"review={drift['summary']['review']}")
                for item in drift["changes"]:
                    print(f"  [{item['impact'].upper()}] {item['change']}: {item['message']}")
            for item in result["findings"]:
                print(f"  [{item['severity'].upper()}] {item['code']}: {item['message']}")
            return EXIT_POLICY if (summary["unexpected_allows"] or
                                   (drift and drift["summary"]["security_regressions"])) else EXIT_OK
        if workflow_mode:
            if not args.workflow_audit:
                raise ConfigError("--workflow-output requires --workflow-audit")
            try:
                result = analyze_workflow(args.workflow_audit)
            except (OSError, ValueError) as exc:
                raise ConfigError(f"Workflow Intelligence error: {exc}") from None
            if args.workflow_output:
                _write(args.workflow_output, json.dumps(result, indent=2, ensure_ascii=False), exclusive=False)
                print(f"[+] Workflow report: {args.workflow_output}")
            summary = result["summary"]
            print(f"[+] Workflow Intelligence: observations={summary['observations']}; "
                  f"valid={summary['valid_transitions']}, "
                  f"confirmed violations={summary['confirmed_violations']}, "
                  f"suspected={summary['suspected_state_changes']}, "
                  f"inconclusive={summary['inconclusive']}")
            idempotency_summary = summary.get("idempotency", {})
            if idempotency_summary.get("configured_operations"):
                print("[+] Idempotency: "
                      f"replays={idempotency_summary['replays']}, "
                      f"verified={idempotency_summary['verified_replays']}, "
                      f"violations={idempotency_summary['violations']}, "
                      f"inconclusive={idempotency_summary['inconclusive_replays']}, "
                      f"missing-keys={idempotency_summary['missing_keys']}, "
                      f"operations-without-replays={idempotency_summary['operations_without_replays']}")
            for item in result["findings"]:
                print(f"  [{item['severity'].upper()}] {item['code']}: {item['message']}")
            if summary["confirmed_violations"]:
                return EXIT_POLICY
            if (summary["suspected_state_changes"] or summary["inconclusive"]
                    or summary["unexpected_denials"]
                    or idempotency_summary.get("missing_keys", 0)
                    or idempotency_summary.get("inconclusive_replays", 0)
                    or idempotency_summary.get("operations_without_replays", 0)):
                return EXIT_UNDETERMINED
            return EXIT_OK
        if auth_mode:
            if not args.auth_audit:
                raise ConfigError("--auth-output requires --auth-audit")
            try:
                result = analyze_authentication(args.auth_audit)
            except (OSError, ValueError) as exc:
                raise ConfigError(f"Authentication Intelligence error: {exc}") from None
            if args.auth_output:
                _write(args.auth_output, json.dumps(result, indent=2, ensure_ascii=False), exclusive=False)
                print(f"[+] Authentication report: {args.auth_output}")
            summary = result["summary"]
            print(f"[+] Authentication Intelligence ({result['mode']}): findings={summary['findings']}; "
                  f"errors={summary.get('by_severity', {}).get('error', 0)}, "
                  f"warnings={summary.get('by_severity', {}).get('warning', 0)}, "
                  f"info={summary.get('by_severity', {}).get('info', 0)}")
            for item in result["findings"]:
                print(f"  [{item['severity'].upper()}] {item['code']}: {item['message']}")
            return EXIT_CONFIG if summary.get("by_severity", {}).get("error", 0) else EXIT_OK
        if authz_mode:
            if not args.authz_audit:
                raise ConfigError("--authz-baseline/--authz-output requires --authz-audit")
            try:
                result = analyze_authorization_matrix(args.authz_audit)
                if args.authz_baseline:
                    result["policy_drift"] = compare_authorization_policy_files(
                        args.authz_audit, args.authz_baseline)
            except (OSError, ValueError) as exc:
                raise ConfigError(f"Authorization Deep Analysis error: {exc}") from None
            if args.authz_output:
                _write(args.authz_output, json.dumps(result, indent=2, ensure_ascii=False), exclusive=False)
                print(f"[+] Authorization analysis report: {args.authz_output}")
            summary = result["summary"]
            print(f"[+] Authorization Deep Analysis: {summary['observations']}/{summary['expected_checks']} "
                  f"observations ({summary['coverage_percent']}% coverage); "
                  f"unexpected allows={summary['unexpected_allows']}, "
                  f"unexpected denies={summary['unexpected_denies']}, "
                  f"undetermined={summary['undetermined_observations']}")
            drift = result.get("policy_drift")
            if drift:
                print(f"[+] Authorization policy drift: changes={drift['summary']['changes']}, "
                      f"security regressions={drift['summary']['security_regressions']}, "
                      f"review={drift['summary']['review']}")
                for item in drift["changes"]:
                    print(f"  [{item['impact'].upper()}] {item['change']}: {item['message']}")
            for item in result["findings"]:
                print(f"  [{item['severity'].upper()}] {item['code']}: {item['message']}")
            return EXIT_POLICY if (summary["unexpected_allows"] or
                                   (drift and drift["summary"]["security_regressions"])) else EXIT_OK
        if graphql_mode:
            if not args.graphql_schema:
                raise ConfigError("--graphql-query, --graphql-baseline and --graphql-output require --graphql-schema")
            try:
                result = analyze_graphql(args.graphql_schema, args.graphql_query, args.graphql_baseline)
            except (OSError, ValueError) as exc:
                raise ConfigError(f"GraphQL analysis error: {exc}") from None
            destination = args.graphql_output
            if destination:
                _write(destination, json.dumps(result, indent=2, ensure_ascii=False), exclusive=False)
                print(f"[+] GraphQL report: {destination}")
            summary = result["finding_summary"]
            compatibility = result.get("compatibility")
            if isinstance(compatibility, dict):
                print(f"[+] GraphQL compatibility: changes={len(compatibility['changes'])}, "
                      f"breaking={compatibility['breaking']}, review={compatibility['review']}, "
                      f"non-breaking={compatibility['non_breaking']}")
                for change in compatibility["changes"]:
                    print(f"  [{change['impact'].upper()}] {change['change']}: {change['message']}")
            print(f"[+] GraphQL Intelligence ({result['schema_format']}): {result['schema_summary']['types']} type(s); "
                  f"{len(result['operations'])} operation(s); errors={summary['error']}, "
                  f"warnings={summary['warning']}, info={summary['info']}")
            for item in result["findings"]:
                print(f"  [{item['severity'].upper()}] {item['code']}: {item['message']}")
            if isinstance(compatibility, dict) and compatibility["breaking"]:
                return EXIT_POLICY
            return EXIT_CONFIG if summary["error"] else EXIT_OK
        if not args.schema_audit:
            raise ConfigError("--schema-baseline and --schema-output require --schema-audit")
        try:
            result = analyze_openapi(args.schema_audit, args.schema_baseline)
        except (OSError, ValueError) as exc:
            raise ConfigError(f"API schema analysis error: {exc}") from None
        destination = args.schema_output
        if destination:
            _write(destination, json.dumps(result, indent=2, ensure_ascii=False), exclusive=False)
            print(f"[+] API schema report: {destination}")
        summary = result["finding_summary"]
        print(f"[+] API Schema Intelligence: {result['path_count']} path(s), {result['operation_count']} operation(s); "
              f"errors={summary['error']}, warnings={summary['warning']}, info={summary['info']}")
        for item in result["findings"]:
            print(f"  [{item['severity'].upper()}] {item['code']}: {item['message']}")
        compatibility = result.get("compatibility", {})
        if compatibility:
            print(f"[+] Compatibility: breaking={compatibility['breaking']}, "
                  f"security regressions={compatibility.get('security_regressions', 0)}, "
                  f"review={compatibility['review']}, non-breaking={compatibility['non_breaking']}")
            for change in compatibility["changes"]:
                print(f"  [{change['impact'].upper()}] {change['change']}: {change['message']}")
            if compatibility["breaking"] or compatibility.get("security_regressions", 0):
                return EXIT_POLICY
        return EXIT_CONFIG if summary["error"] else EXIT_OK
    if not 1 <= args.discovery_max_pages <= MAX_DISCOVERY_PAGES_LIMIT:
        raise ConfigError(f"--discovery-max-pages must be between 1 and {MAX_DISCOVERY_PAGES_LIMIT}")
    if bool(args.identity_check_url) != bool(args.identity_check_field):
        raise ConfigError("--identity-check-url and --identity-check-field must be used together")
    if args.principal_owner_field and not args.identity_check_url:
        raise ConfigError("--principal-owner-field needs --identity-check-url and --identity-check-field")
    if args.plan_only and (args.identity_check_url or args.principal_owner_field or args.authorization_policy):
        raise ConfigError("--plan-only sends no requests and cannot verify identities or apply an authorization policy")
    if args.openapi and not args.base_url and (args.identity_check_url or args.principal_owner_field
                                               or args.authorization_policy):
        raise ConfigError("identity verification needs an actual scan; use --openapi with --base-url")
    if not args.yes_i_am_authorized:
        raise ConfigError("refusing to run: pass --yes-i-am-authorized for an authorized target")

    if args.report_dir and (args.output or args.html_output or args.sarif_output or args.markdown_output):
        raise ConfigError("--report-dir writes all four reports itself: do not combine it with --output, "
                          "--html-output, --sarif-output or --markdown-output")
    if args.plan_only and (args.report_dir or args.html_output or args.sarif_output or args.markdown_output):
        raise ConfigError("--plan-only writes a JSON plan only; omit --report-dir and report-format output flags")

    if args.workflow_policy and not args.stateful:
        raise ConfigError("--workflow-policy requires --stateful and --allow-destructive")
    if args.workflow_policy and (args.workflow_audit or args.workflow_output):
        raise ConfigError("--workflow-policy live analysis cannot be combined with --workflow-audit or --workflow-output")

    if args.openapi:
        try:
            doc = load_openapi(args.openapi)
        except (OSError, ValueError) as e:
            raise ConfigError(f"OpenAPI error: {e}") from None
        if args.base_url:
            if args.url or args.graph or args.test_id or args.stateful or args.discover:
                raise ConfigError("--base-url runs the plan by itself: do not combine it with --url, --graph, "
                                  "--test-id, --stateful or --discover")
            return _run_plan(args, doc)
        if args.plan_only:
            raise ConfigError("--plan-only needs --base-url")
        if args.graph:
            print(format_graph(infer_resource_graph(doc)))
        else:
            paths = discover_paths(doc)
            print(f"Discovered {len(paths)} operations:")
            for x in paths:
                print(f"  {x['method']:6} {x['path']}  {x['operation_id']}")
        return EXIT_OK

    if args.base_url or args.plan_only:
        raise ConfigError("--base-url and --plan-only need --openapi")

    if not args.url:
        raise ConfigError("--url is required unless --openapi is used")
    workflow_policy: dict[str, Any] | None = None
    if args.workflow_policy:
        try:
            workflow_policy = validate_live_workflow_policy(
                load_workflow_document(args.workflow_policy))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"Live Workflow Intelligence policy error: {exc}") from None
    if args.method.upper() != "GET":
        raise ConfigError(f"--method {args.method.upper()} is not supported: baseline, fuzz and authorization checks "
                          "are read-only. Write verbs are tested only by --stateful, which needs --allow-destructive.")
    for configured in (args.url, args.collection_url):
        if configured:
            _check_scheme_and_host(configured)  # before any request: the scheme, and --allow-host when it is given
    if args.stateful and not args.allow_destructive:
        raise DestructiveOperationRefused("--stateful creates, modifies and deletes resources on the target. "
                                          "Re-run with --allow-destructive only against a disposable environment.")
    if args.actions and not args.stateful:
        raise ConfigError("--actions sends POST requests inside the stateful flow: add --stateful, with "
                          "--allow-destructive, --collection-url and --identities")
    if args.allow_destructive and not args.stateful:
        print("[!] --allow-destructive has no effect without --stateful", file=sys.stderr)
    if args.stateful:
        sent = "create, PATCH, PUT and DELETE requests" + (" and the POST actions of --actions" if args.actions else "")
        print(f"[!] --stateful: {sent} will be sent to the target", file=sys.stderr)

    values = [x.strip() for x in args.baseline_ids.split(",") if x.strip()] if args.baseline_ids else []
    if args.baseline_ids and len(values) < 3:
        raise ConfigError("--baseline-ids needs at least 3 values")
    if args.fuzz and not values:
        raise ConfigError("--fuzz needs --baseline-ids: fuzz results are compared against the baseline")
    if args.test_id and not (args.token_a and args.token_b):
        raise ConfigError("--test-id needs both --token-a and --token-b")
    if args.discover:
        if not args.identities:
            raise ConfigError("--discover needs --identities")
        if not args.collection_url:
            raise ConfigError("--discover needs --collection-url: the listing that each identity reads its own "
                              "resources from")
        if "{id}" in args.collection_url:
            raise ConfigError("--collection-url for --discover is a collection, for example https://host/orders: "
                              "it must not contain {id}")
    if args.stateful:
        if not args.identities:
            raise ConfigError("--stateful needs --identities")
        if not args.collection_url:
            raise ConfigError("--stateful needs --collection-url")
        if "{id}" not in args.url:
            raise ConfigError("--stateful needs --url with {id} for the item endpoint")
    if (values or args.test_id) and _PLACEHOLDER.search(args.url.replace("{id}", "")):
        raise ConfigError("baseline, fuzz and two-identity checks support --url with {id} only; parent placeholders "
                          "are supported by the identities matrix and stateful checks")
    identities = load_identities(args.identities) if args.identities else []
    if workflow_policy is not None:
        missing_roles = [identity.name for identity in identities[1:] if not identity.roles]
        if missing_roles:
            raise ConfigError("--workflow-policy needs at least one declared role for every non-owner identity; "
                              "missing roles for: " + ", ".join(missing_roles))
    _MATRIX_WORK_ESTIMATE = estimate_matrix_work(identities)
    if not args.discover:
        try:
            enforce_matrix_budget(_MATRIX_WORK_ESTIMATE, args.max_matrix_checks)
        except ValueError as exc:
            raise ConfigError(str(exc)) from None
    if args.authorization_policy and (not identities or args.test_id):
        raise ConfigError("--authorization-policy needs --identities and cannot be combined with --test-id")
    if args.authorization_policy and (not args.identity_check_url or not args.identity_check_field):
        raise ConfigError("--authorization-policy requires --identity-check-url and --identity-check-field")
    policy = load_authorization_policy(args.authorization_policy, identities) if args.authorization_policy else None
    if bool(args.identity_check_url) != bool(args.identity_check_field):
        raise ConfigError("--identity-check-url and --identity-check-field must be used together")
    if args.identity_check_url and (not identities or args.test_id):
        raise ConfigError("identity verification needs --identities and cannot be combined with --test-id")
    if args.principal_owner_field and not args.identity_check_url:
        raise ConfigError("--principal-owner-field needs --identity-check-url and --identity-check-field")
    if args.principal_owner_field:
        identities = bind_principal_owner_field(identities, args.principal_owner_field)
    actions = load_post_actions(args.actions) if args.actions else []
    if identities and not args.stateful and not args.discover and not any(i.owns for i in identities):
        raise ConfigError("the identities file declares no 'owns' resources, so there is nothing to test; list the "
                          "resource ids each identity owns, or use --stateful")
    if policy is not None and not args.discover and not any(i.owns for i in identities):
        raise ConfigError("--authorization-policy applies to the read-only authorization matrix; declare owned ids "
                          "or use --discover")
    if not (args.test_id or args.stateful or args.discover or any(i.owns for i in identities)):
        raise ConfigError("nothing to test: no authorization check is configured. Give two identities with 'owns' "
                          "(matrix), --test-id with both tokens, or --stateful with --allow-destructive. "
                          "--baseline-ids and --fuzz measure behaviour only and never show authorization.")
    try:
        create_body = json.loads(args.create_body)
    except json.JSONDecodeError as e:
        raise ConfigError(f"--create-body is not valid JSON: {e}") from None
    if not isinstance(create_body, dict):
        raise ConfigError("--create-body must be a JSON object")

    def build(v: str) -> str:
        return args.url.replace("{id}", quote(v, safe=""))

    headers = {args.auth_header: args.token_a} if args.token_a else {}
    owner_fields = [x.strip() for x in args.ownership_fields.split(",") if x.strip()]
    findings: list[Finding] = []
    trail: list[dict[str, Any]] = []  # every request sent, for the coverage section
    identity_verification = {"status": "not_configured"}
    if args.identity_check_url:
        identity_verification = verify_identity_independence(identities, args.identity_check_url,
                                                              args.identity_check_field, args.timeout, trail)
        if args.principal_owner_field:
            identity_verification["principal_owner_field"] = args.principal_owner_field
        print(f"[+] Identity verification: {identity_verification['identities']} distinct principals verified")
    elif identities:
        print("[!] Identity independence is unverified: distinct credential strings do not prove distinct accounts. "
              "Configure --identity-check-url and --identity-check-field for a preflight check.", file=sys.stderr)
    runs: list[dict[str, Any]] = []  # one recheck summary per matrix pass
    workflow_observations: list[dict[str, Any]] = []
    recheck = _recheck_enabled(args)
    base = None
    if values:
        print(f"[+] Building baseline from {len(values)} authorized requests...")
        samples = []
        for v in values:
            fp = request("GET", build(v), headers, timeout=args.timeout)
            samples.append(fp)
            trail.append({"kind": "sample", "url": build(v), "status": fp.status, "size": fp.size})
        base = summarize(samples)
        print(f"[+] Baseline: {base['samples']} samples; statuses={base['statuses']}")
        if args.fuzz:
            for value in ["", "0", "-1", "null", "999999999", "x" * 128]:
                fp = request("GET", build(value), headers, timeout=args.timeout)
                trail.append({"kind": "fuzz", "url": build(value), "status": fp.status, "size": fp.size})
                score, evidence = anomaly_score(base, fp)
                if score >= 50:
                    findings.append(Finding(
                        "behavioral-anomaly", "info", "low", score,
                        evidence + ["unverified: a deviation from the baseline is not evidence of an authorization "
                                    "violation"],
                        "Inspect this response manually. It is an undetermined anomaly, not a confirmed finding.",
                        build(value), "GET", status="needs_input",
                    ))
                print(f"  fuzz={value[:16]!r:18} HTTP {fp.status} score={score:.1f}")
    disc = None
    if args.discover:
        print(f"[+] Discovering owned ids from the listing {args.collection_url} "
              f"(up to {args.discovery_max_pages} same-origin pages per identity)...")
        disc = discover_owned_ids(identities, args.collection_url, owner_fields, args.timeout, trail,
                                  max_pages=args.discovery_max_pages)
        findings.extend(_discovery_incomplete_findings(disc, args.collection_url))
        identities = _with_discovered(identities, disc)
        _MATRIX_WORK_ESTIMATE = estimate_matrix_work(identities)
        try:
            enforce_matrix_budget(_MATRIX_WORK_ESTIMATE, args.max_matrix_checks)
        except ValueError as exc:
            raise ConfigError(str(exc)) from None
        for row in disc.per_identity:
            print(f"    {row['identity']}: {row['reason'] or str(row['ids']) + ' id(s) listed'}")
        print(f"    attributed: {sum(len(ids) for ids in disc.owns.values())} id(s); "
              f"ambiguous and not tested: {len(disc.ambiguous)}")
    if args.test_id:
        pair = [Identity("token-a", {args.auth_header: args.token_a}, [args.test_id]),
                Identity("token-b", {args.auth_header: args.token_b}, [])]
        found, run = run_matrix_with_recheck(args.url, pair, owner_fields, args.timeout, trail,
                                             scope="test-id", recheck=recheck)
        findings.extend(found)
        runs.append(run)
        _print_recheck(run)
    if identities and any(i.owns for i in identities):
        print(f"[+] Running authorization matrix across {len(identities)} identities (read-only)...")
        found, run = run_matrix_with_recheck(args.url, identities, owner_fields, args.timeout, trail,
                                             scope="matrix", recheck=recheck, policy=policy)
        if disc is not None:
            annotate_discovered(found, disc.sources)
        findings.extend(found)
        runs.append(run)
        _print_recheck(run)
        print(f"    {sum(f.check == 'authorization-boundary' for f in found)} confirmed, "
              f"{sum(f.check == 'authorization-undetermined' for f in found)} undetermined, "
              f"{sum(f.check == 'authorization-incomplete' for f in found)} incomplete")
    if args.stateful:
        note = f" and {len(actions)} POST action(s)" if actions else ""
        print(f"[+] Running stateful create-then-cross-access flow (writes to the target){note}...")
        slog: list[dict[str, Any]] = []
        stateful = run_stateful_flow(args.collection_url, args.url, identities, create_body, args.timeout,
                                     allow_destructive=True, owner_fields=owner_fields, log=slog, recheck=recheck,
                                     actions=actions,
                                     workflow_state_field=(workflow_policy or {}).get("state_field"),
                                     workflow_observations=(workflow_observations
                                                            if workflow_policy is not None else None))
        findings.extend(stateful)
        trail.extend(slog)
        runs.append(_stateful_recheck_run(stateful, recheck))
        _print_recheck(runs[-1])
        print(f"    {len(slog)} request(s), {len(stateful)} result(s)")

    extra: dict[str, Any] = {"recheck": recheck_report(recheck, runs),
                             "identity_verification": identity_verification,
                             "request_safety": _REQUEST_BUDGET.summary() if _REQUEST_BUDGET else None}
    if policy is not None:
        extra["authorization_policy"] = policy.summary()
    if disc is not None:
        extra["discovery"] = disc.summary()
    if workflow_policy is not None:
        live_document = {**workflow_policy, "observations": workflow_observations}
        try:
            workflow_result = analyze_workflow_document(
                live_document, allow_unlisted_observation_states=True)
        except ValueError as exc:
            # A mismatch here is an internal integration/configuration defect, not a target finding.
            raise ConfigError(f"Live Workflow Intelligence analysis error: {exc}") from None
        workflow_result["collection"] = {
            "source": "stateful owner-side before/after reads",
            "state_field": workflow_policy["state_field"],
            "observations_collected": len(workflow_observations),
        }
        workflow_result["limitations"] = [
            "Only the configured state field is evaluated; the workflow policy must describe the application's real rules.",
            "Observations come from owner-side reads already performed by --stateful; Workflow Intelligence adds no requests.",
            "Workflow role rules do not replace object ownership or resource-specific assignment checks.",
            "Missing or unchanged state evidence remains inconclusive unless the owner-side state change is observed.",
        ]
        extra["workflow_intelligence"] = workflow_result
    return _conclude(args, identities, findings, trail, args.url, base, extra)


if __name__ == "__main__":
    raise SystemExit(cli())
