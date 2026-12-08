"""Offline authentication posture analysis for OpenAPI documents and saved HTTP observations.

The analyzer deliberately reports review signals, not proof of exploitable authentication flaws.
It never prints or returns credential values, cookie values, tokens, or query-string values.
"""
from __future__ import annotations

import base64
import binascii
import json
import math
import re
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

MAX_INPUT_BYTES = 8 * 1024 * 1024
_SENSITIVE_PATH = re.compile(
    r"(?:admin|account|profile|user|order|payment|billing|invoice|session|token|private|internal|upload|export)", re.I
)
_AUTH_COOKIE = re.compile(r"(?:session|auth|token|jwt|sid|identity|refresh)", re.I)
_SECRET_QUERY = re.compile(r"(?:token|secret|api[_-]?key|access[_-]?key|auth|session|password|credential)", re.I)


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _load(path: str) -> dict[str, Any]:
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"input exceeds the {MAX_INPUT_BYTES}-byte analysis limit")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs,
                           parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid JSON constant {value}")))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"input must be valid UTF-8 JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError("input root must be a JSON object")
    return value


def _finding(items: list[dict[str, Any]], severity: str, code: str, location: str,
             message: str, recommendation: str) -> None:
    items.append({"severity": severity, "confidence": "low", "code": code,
                  "location": location, "message": message, "recommendation": recommendation})


def _is_openapi(doc: dict[str, Any]) -> bool:
    return isinstance(doc.get("openapi"), str) or isinstance(doc.get("swagger"), str)


def _analyze_openapi(doc: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    version = str(doc.get("openapi") or doc.get("swagger") or "")
    is_v2 = version.startswith("2.")
    components = doc.get("components") if isinstance(doc.get("components"), dict) else {}
    scheme_key = "securityDefinitions" if is_v2 else "securitySchemes"
    scheme_parent = doc if is_v2 else components
    schemes = scheme_parent.get(scheme_key) if isinstance(scheme_parent, dict) else None
    if schemes is None:
        schemes = {}
    elif not isinstance(schemes, dict):
        _finding(findings, "error", "invalid-security-schemes",
                 "/securityDefinitions" if is_v2 else "/components/securitySchemes",
                 "Security scheme definitions must be an object keyed by scheme name.",
                 "Replace this value with an object of valid OpenAPI security scheme definitions.")
        schemes = {}
    used: set[str] = set()
    global_security_present = "security" in doc
    global_security = doc.get("security") if isinstance(doc.get("security"), list) else None
    if global_security_present and global_security is None:
        _finding(findings, "error", "invalid-global-security", "/security",
                 "The document-level security value is not an array.",
                 "Use an array of Security Requirement Objects or remove the invalid field.")

    for name, scheme in schemes.items():
        loc = ("/securityDefinitions/" if is_v2 else "/components/securitySchemes/") + str(name)
        if not isinstance(scheme, dict):
            _finding(findings, "error", "invalid-security-scheme", loc,
                     "The security scheme definition must be an object.", "Replace it with a valid OpenAPI security scheme.")
            continue
        kind = str(scheme.get("type", "")).lower()
        scheme_name = str(scheme.get("scheme", "")).lower()
        if kind == "basic" or (kind == "http" and scheme_name == "basic"):
            _finding(findings, "warning", "basic-auth-scheme", loc,
                     "HTTP Basic authentication is documented; credentials require transport protection and careful handling.",
                     "Prefer a modern token or federation flow where appropriate, and require HTTPS end to end.")
        if kind == "http" and scheme_name == "bearer" and not scheme.get("bearerFormat"):
            _finding(findings, "info", "bearer-format-unspecified", loc,
                     "A bearer scheme is declared without a bearerFormat hint; the actual token format is not established.",
                     "Document the token format for client interoperability; this does not validate token security.")
        if kind == "apikey":
            where = str(scheme.get("in", "")).lower()
            if where == "query":
                _finding(findings, "warning", "api-key-in-query", loc,
                         "An API key is configured in a query parameter, which can be copied into URLs, logs and referrers.",
                         "Prefer an authorization header and redact credentials from logs and telemetry.")
            elif where == "cookie":
                _finding(findings, "info", "api-key-in-cookie", loc,
                         "An API key is configured in a cookie; cookie protections and CSRF behavior need separate review.",
                         "Review Secure, HttpOnly, SameSite, CSRF controls and cookie scope in the deployed application.")
            elif where != "header":
                _finding(findings, "error", "invalid-api-key-location", loc,
                         "The API-key scheme has an unsupported or missing location.",
                         "Use header, query, or cookie as allowed by the OpenAPI version.")
        if kind == "oauth2":
            flows = scheme.get("flows") if not is_v2 else scheme.get("flow")
            if is_v2 and str(flows).lower() == "implicit":
                _finding(findings, "warning", "oauth-implicit-flow", loc,
                         "The legacy OAuth implicit flow is documented.",
                         "Prefer Authorization Code with PKCE for public clients.")
            elif isinstance(flows, dict):
                if "implicit" in flows:
                    _finding(findings, "warning", "oauth-implicit-flow", loc + "/flows/implicit",
                             "The legacy OAuth implicit flow is documented.",
                             "Prefer Authorization Code with PKCE for public clients.")
                if "password" in flows:
                    _finding(findings, "warning", "oauth-password-flow", loc + "/flows/password",
                             "The OAuth Resource Owner Password Credentials flow is documented.",
                             "Use a modern redirect-based flow; do not collect user passwords in API clients.")

    def security_refs(requirement: Any, location: str) -> bool:
        valid = True
        if not isinstance(requirement, list):
            _finding(findings, "error", "invalid-security-requirement", location,
                     "Security requirements must be an array.", "Use an array of named security requirement objects.")
            return False
        for index, item in enumerate(requirement):
            if not isinstance(item, dict):
                valid = False
                _finding(findings, "error", "invalid-security-requirement-item", f"{location}/{index}",
                         "Each security requirement must be an object.", "Use an object mapping scheme names to scope arrays.")
                continue
            for name, scopes in item.items():
                used.add(str(name))
                if name not in schemes:
                    valid = False
                    _finding(findings, "error", "undefined-security-scheme", f"{location}/{index}/{name}",
                             f"Security requirement references undefined scheme {name!r}.",
                             "Define the scheme or correct the reference.")
                if not isinstance(scopes, list) or any(not isinstance(scope, str) for scope in scopes):
                    valid = False
                    _finding(findings, "error", "invalid-security-scopes", f"{location}/{index}/{name}",
                             "The scope list must contain strings.", "Use a string array for OAuth scopes.")
        return valid

    global_security_valid = security_refs(global_security, "/security") if global_security is not None else None

    paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
    operation_count = 0
    secured_count = 0
    public_count = 0
    sensitive_unsecured = 0
    methods = {"get", "put", "post", "patch", "delete", "options", "head", "trace"}
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            method_l = str(method).lower()
            if method_l not in methods or not isinstance(operation, dict):
                continue
            operation_count += 1
            loc = f"/paths/{path}/{method_l}"
            if "security" in operation:
                requirement = operation.get("security")
                security_valid = security_refs(requirement, loc + "/security")
                secured = security_valid and isinstance(requirement, list) and bool(requirement)
                explicitly_public = requirement == []
            else:
                secured = global_security_valid is True and bool(global_security)
                explicitly_public = False
            if secured:
                secured_count += 1
            else:
                public_count += 1
                operation_label = str(operation.get("operationId", ""))
                sensitive = bool(_SENSITIVE_PATH.search(str(path) + " " + operation_label))
                if sensitive:
                    sensitive_unsecured += 1
                    code = "explicitly-public-sensitive-operation" if explicitly_public else "sensitive-operation-without-security"
                    _finding(findings, "warning", code, loc,
                             "A path or operation name suggests sensitive functionality, but this operation has no effective security requirement. This is a review signal, not proof of intended exposure.",
                             "Confirm whether the operation is intentionally public; otherwise apply an appropriate authentication requirement and test authorization separately.")

    for name in sorted(set(schemes) - used):
        _finding(findings, "info", "unused-security-scheme", f"/security-schemes/{name}",
                 f"Security scheme {name!r} is declared but not referenced by a security requirement.",
                 "Remove it if obsolete or apply it to the intended operations.")

    server_urls: list[str] = []
    raw_servers = doc.get("servers", []) if not is_v2 else []
    if isinstance(raw_servers, list):
        server_urls.extend(s.get("url", "") for s in raw_servers if isinstance(s, dict) and isinstance(s.get("url"), str))
    if is_v2 and isinstance(doc.get("schemes"), list):
        if "http" in [str(x).lower() for x in doc["schemes"]]:
            server_urls.append("http://")
    if schemes and any(url.lower().startswith("http://") for url in server_urls):
        _finding(findings, "warning", "http-server-with-auth", "/servers",
                 "The API description includes an HTTP server while authentication schemes are declared.",
                 "Use HTTPS for authenticated traffic and verify deployment redirects and TLS configuration.")

    return {
        "tool": "api-sentinel-authentication-intelligence", "version": "0.24.0", "mode": "openapi",
        "input_format": "swagger-2.0" if is_v2 else f"openapi-{version}",
        "summary": {"schemes": len(schemes), "operations": operation_count, "secured_operations": secured_count,
                    "operations_without_effective_security": public_count,
                    "sensitive_unsecured_review_signals": sensitive_unsecured,
                    "findings": len(findings),
                    "by_severity": {level: sum(1 for f in findings if f["severity"] == level)
                                    for level in ("error", "warning", "info")}},
        "findings": findings,
        "limitations": ["Static OpenAPI review only; it does not prove deployed behavior.",
                        "An operation without a security requirement may be intentionally public.",
                        "No credentials, tokens, or live endpoints are contacted or validated."],
    }


def _header_map(value: Any, field_name: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{field_name} must be a JSON object of header names and values")
    result = {}
    for key, item in value.items():
        if not isinstance(key, str) or not key.strip():
            raise ValueError(f"{field_name} contains an invalid header name")
        if isinstance(item, list):
            result[key.lower()] = "\n".join(str(v) for v in item)
        elif isinstance(item, (str, int, float)):
            result[key.lower()] = str(item)
        else:
            raise ValueError(f"{field_name} values must be strings, numbers, or arrays")
    return result


def _cookie_parts(raw: str) -> tuple[str, set[str], dict[str, str]]:
    parsed = SimpleCookie()
    try:
        parsed.load(raw)
    except Exception:
        parsed = SimpleCookie()
    if parsed:
        name = next(iter(parsed.keys()))
        morsel = parsed[name]
        flags = set()
        attrs = {}
        if morsel["secure"]:
            flags.add("secure")
        if morsel["httponly"]:
            flags.add("httponly")
        if morsel["samesite"]:
            attrs["samesite"] = morsel["samesite"].lower()
        if morsel["path"]:
            attrs["path"] = morsel["path"]
        if morsel["domain"]:
            attrs["domain"] = "present"
        return name, flags, attrs
    pieces = [piece.strip() for piece in raw.split(";") if piece.strip()]
    name = pieces[0].split("=", 1)[0].strip() if pieces else "unknown-cookie"
    flags: set[str] = set()
    attrs: dict[str, str] = {}
    for piece in pieces[1:]:
        key, sep, value = piece.partition("=")
        key = key.strip().lower()
        if key in {"secure", "httponly"}:
            flags.add(key)
        elif key in {"samesite", "path", "domain"}:
            attrs[key] = (value.strip().lower() if key == "samesite" else "present") if sep else "present"
    return name or "unknown-cookie", flags, attrs


def _cors_tokens(value: str) -> set[str]:
    """Return bounded-by-input, normalized comma/newline-delimited HTTP tokens."""
    return {item.strip().lower() for item in re.split(r"[,\n]", value) if item.strip()}


def _analyze_cors(request_headers: dict[str, str], response_headers: dict[str, str],
                  request_method: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Review one saved CORS observation without treating it as proof of exposure."""
    origin = request_headers.get("origin", "").strip()
    allow_origin = response_headers.get("access-control-allow-origin", "").strip()
    # Fetch's credential flag is the literal lowercase token "true".
    credentials_raw = response_headers.get("access-control-allow-credentials", "").strip()
    credentials_allowed = credentials_raw == "true"
    vary_tokens = _cors_tokens(response_headers.get("vary", ""))
    vary_origin = "*" in vary_tokens or "origin" in vary_tokens

    if credentials_raw and credentials_raw != "true":
        _finding(findings, "info", "cors-invalid-allow-credentials-value",
                 "/response/headers/access-control-allow-credentials",
                 "Access-Control-Allow-Credentials is present but is not the required literal value 'true'.",
                 "Use the exact value 'true' when credentialed cross-origin access is intentionally supported; otherwise omit the header.")

    allow_origin_kind = "absent"
    origin_allowed: bool | None = None if not origin else False
    if allow_origin:
        if "," in allow_origin or "\n" in allow_origin:
            allow_origin_kind = "multiple-values"
            _finding(findings, "warning", "cors-multiple-allow-origins",
                     "/response/headers/access-control-allow-origin",
                     "Access-Control-Allow-Origin contains multiple values; browsers expect one serialized origin or a wildcard.",
                     "Return exactly one allowed origin value, or '*' only when credentialed access is not required.")
        elif allow_origin == "*":
            allow_origin_kind = "wildcard"
            origin_allowed = (None if (not origin or credentials_allowed) else True)
            if credentials_allowed:
                _finding(findings, "warning", "cors-wildcard-with-credentials",
                         "/response/headers/access-control-allow-origin",
                         "A wildcard allowed origin is combined with credential support; browsers reject this combination for credentialed CORS responses, so this is not proof of credentialed data exposure.",
                         "For credentialed cross-origin access, return an explicitly approved origin and the exact Access-Control-Allow-Credentials value 'true'.")
        elif allow_origin == "null":
            allow_origin_kind = "null"
            origin_allowed = (None if not origin else origin == "null")
            if origin == "null":
                _finding(findings, "warning", "cors-null-origin-allowed",
                         "/response/headers/access-control-allow-origin",
                         "The captured response allows the opaque 'null' origin; review whether sandboxed or local-file contexts should receive this access.",
                         "Avoid allowing the 'null' origin unless the use case is explicit and separately constrained.")
        elif origin and allow_origin == origin:
            allow_origin_kind = "exact-match"
            origin_allowed = True
            if not vary_origin:
                _finding(findings, "info", "cors-origin-match-without-vary",
                         "/response/headers/vary",
                         "The response allows the captured request origin but does not declare Vary: Origin; a single observation cannot determine whether the origin policy is dynamic.",
                         "When the allowed-origin response varies by request Origin, include Vary: Origin to prevent shared-cache confusion.")
        else:
            allow_origin_kind = "different-origin" if origin else "specific-origin"
            origin_allowed = False if origin else None

    request_method = request_method.strip().upper()
    requested_method = request_headers.get("access-control-request-method", "").strip().upper()
    preflight = request_method == "OPTIONS" and bool(requested_method)
    requested_method_allowed: bool | None = None
    requested_headers = _cors_tokens(request_headers.get("access-control-request-headers", ""))
    unapproved_headers = 0

    if preflight:
        allowed_methods = {item.upper() for item in _cors_tokens(
            response_headers.get("access-control-allow-methods", ""))}
        requested_method_allowed = (
            requested_method in allowed_methods
            or ("*" in allowed_methods and not credentials_allowed)
        )
        if not requested_method_allowed:
            _finding(findings, "info", "cors-preflight-method-not-allowed",
                     "/response/headers/access-control-allow-methods",
                     "The preflight response does not explicitly allow the requested method under the observed credential policy.",
                     "Add the required method to Access-Control-Allow-Methods only when the cross-origin operation is intended.")

        allowed_headers = _cors_tokens(response_headers.get("access-control-allow-headers", ""))
        for header_name in requested_headers:
            explicitly_allowed = header_name in allowed_headers
            wildcard_allowed = ("*" in allowed_headers and not credentials_allowed
                                and header_name != "authorization")
            if not (explicitly_allowed or wildcard_allowed):
                unapproved_headers += 1
        if unapproved_headers:
            _finding(findings, "info", "cors-preflight-headers-not-allowed",
                     "/response/headers/access-control-allow-headers",
                     f"The preflight response does not allow {unapproved_headers} of the requested header name(s).",
                     "Allow only the required request headers; list Authorization explicitly when it is needed.")

    return {
        "request_origin_present": bool(origin),
        "allow_origin_present": bool(allow_origin),
        "allow_origin_kind": allow_origin_kind,
        "origin_allowed_for_request": origin_allowed,
        "credentials_allowed": credentials_allowed,
        "preflight": preflight,
        "requested_method_allowed": requested_method_allowed,
        "requested_headers_count": len(requested_headers) if preflight else 0,
        "unapproved_requested_headers_count": unapproved_headers,
        "vary_origin": vary_origin,
    }


def _valid_numeric_date(value: Any) -> bool:
    """Accept finite JSON numeric timestamps; booleans and NaN/Infinity are not NumericDate values."""
    if type(value) is int:
        return True
    return type(value) is float and math.isfinite(value)


def _jwt_metadata(auth_value: str, findings: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Inspect bounded JWT header/claim presence only; never expose values or verify signatures."""
    if not auth_value:
        return None
    parts = auth_value.split(None, 1)
    if not parts or parts[0].lower() != "bearer" or len(parts) != 2:
        return None
    token = parts[1].strip()
    segments = token.split(".")
    if len(segments) != 3:
        return {"format": "opaque-bearer", "signature_verified": False}
    if any(len(segment) > 32_768 for segment in segments):
        _finding(findings, "info", "jwt-metadata-size-limit", "/request/headers/authorization",
                 "The bearer token is too large for bounded local metadata parsing; no token content was retained.",
                 "Review token size and inspect it with your trusted identity-provider tooling if necessary.")
        return {"format": "uninspected", "signature_verified": False}

    def decode_object(segment: str) -> dict[str, Any]:
        if not segment or not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
            raise ValueError("invalid base64url segment")
        padded = segment + ("=" * ((4 - len(segment) % 4) % 4))
        decoded = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        value = json.loads(decoded.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs)
        if not isinstance(value, dict):
            raise ValueError("JWT JSON segment must be an object")
        return value

    try:
        header = decode_object(segments[0])
        claims = decode_object(segments[1])
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, binascii.Error):
        _finding(findings, "info", "jwt-metadata-unavailable", "/request/headers/authorization",
                 "The bearer value has three dot-separated parts but its header or claims could not be safely parsed.",
                 "Use a trusted identity-provider tool for token inspection; parsing failure is not proof of a malformed or accepted token.")
        return {"format": "unparsed-jwt-shape", "signature_verified": False}

    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or not algorithm.strip():
        _finding(findings, "warning", "jwt-algorithm-missing", "/request/headers/authorization/header/alg",
                 "The parsed JWT header has no non-empty algorithm identifier.",
                 "Require an explicit allowlisted signing algorithm in the resource server; this offline parser cannot verify acceptance.")
    elif algorithm.strip().lower() == "none":
        _finding(findings, "warning", "jwt-algorithm-none-declared", "/request/headers/authorization/header/alg",
                 "The JWT header declares alg=none. This does not prove the server accepts unsigned tokens.",
                 "Confirm that the server rejects unsigned tokens and pins an explicit signing-algorithm allowlist.")

    if "exp" not in claims:
        _finding(findings, "warning", "jwt-expiry-claim-missing", "/request/headers/authorization/claims/exp",
                 "The parsed JWT claims do not contain an exp claim.",
                 "Review the token lifetime policy and require expiry where appropriate.")
    elif not _valid_numeric_date(claims.get("exp")):
        _finding(findings, "warning", "jwt-expiry-claim-invalid", "/request/headers/authorization/claims/exp",
                 "The parsed JWT exp claim is not a numeric timestamp.",
                 "Use a numeric expiry timestamp and validate it on every request.")

    if "iss" not in claims:
        _finding(findings, "info", "jwt-issuer-claim-absent", "/request/headers/authorization/claims/iss",
                 "The parsed JWT claims do not include an issuer claim.",
                 "Review whether the resource server requires an expected issuer for this token type.")
    if "aud" not in claims:
        _finding(findings, "info", "jwt-audience-claim-absent", "/request/headers/authorization/claims/aud",
                 "The parsed JWT claims do not include an audience claim.",
                 "Review whether the resource server validates an expected audience.")
    return {"format": "jwt", "signature_verified": False,
            "algorithm_present": isinstance(algorithm, str) and bool(algorithm.strip()),
            "algorithm_none_declared": isinstance(algorithm, str) and algorithm.strip().lower() == "none",
            "expiry_claim_present": "exp" in claims,
            "expiry_claim_type_valid": ("exp" not in claims or _valid_numeric_date(claims.get("exp"))),
            "issuer_claim_present": "iss" in claims,
            "audience_claim_present": "aud" in claims}


def _analyze_observation(doc: dict[str, Any]) -> dict[str, Any]:
    request = doc.get("request", {})
    response = doc.get("response", {})
    if not isinstance(request, dict) or not isinstance(response, dict):
        raise ValueError("capture input must contain request and response JSON objects")
    req_headers = _header_map(request.get("headers", doc.get("request_headers")), "request.headers")
    res_headers = _header_map(response.get("headers", doc.get("response_headers")), "response.headers")
    url = request.get("url", doc.get("url", ""))
    if not isinstance(url, str):
        raise ValueError("request.url must be a string")
    request_method = request.get("method", doc.get("method", ""))
    if not isinstance(request_method, str):
        raise ValueError("request.method must be a string when supplied")
    findings: list[dict[str, Any]] = []
    cors_summary = _analyze_cors(req_headers, res_headers, request_method, findings)
    auth_value = req_headers.get("authorization", "").strip()
    observed_scheme = auth_value.split(None, 1)[0].lower() if auth_value else ""
    known_schemes = {"bearer", "basic", "digest", "negotiate", "signature", "dpop", "hawk"}
    auth_scheme = observed_scheme if observed_scheme in known_schemes else ("other" if observed_scheme else "")
    has_cookie = bool(req_headers.get("cookie"))
    jwt_metadata = _jwt_metadata(auth_value, findings)
    if auth_scheme:
        _finding(findings, "info", "authorization-scheme-observed", "/request/headers/authorization",
                 f"An Authorization header using the {auth_scheme} scheme was observed; its value was not retained.",
                 "Validate token issuance, signature, audience, expiry, revocation and authorization behavior in a controlled environment.")
    elif has_cookie:
        _finding(findings, "info", "cookie-auth-observed", "/request/headers/cookie",
                 "A Cookie header was observed; cookie names and values are not included in this report.",
                 "Review session rotation, expiry, CSRF defenses and cookie attributes.")

    cookie_values = [v for v in res_headers.get("set-cookie", "").split("\n") if v.strip()]
    auth_cookie_count = 0
    for index, raw_cookie in enumerate(cookie_values):
        name, flags, attrs = _cookie_parts(raw_cookie)
        if not _AUTH_COOKIE.search(name):
            continue
        auth_cookie_count += 1
        base = f"/response/headers/set-cookie/{index}/{name}"
        if "secure" not in flags:
            _finding(findings, "warning", "auth-cookie-missing-secure", base,
                     f"Authentication-related cookie {name!r} lacks the Secure attribute.",
                     "Set Secure and serve the application exclusively over HTTPS.")
        if "httponly" not in flags:
            _finding(findings, "warning", "auth-cookie-missing-httponly", base,
                     f"Authentication-related cookie {name!r} lacks the HttpOnly attribute.",
                     "Set HttpOnly unless client-side access is explicitly required and separately justified.")
        same_site = attrs.get("samesite")
        if not same_site:
            _finding(findings, "info", "auth-cookie-samesite-unspecified", base,
                     f"Authentication-related cookie {name!r} has no SameSite attribute.",
                     "Choose an appropriate SameSite policy and retain explicit CSRF defenses where needed.")
        elif same_site == "none" and "secure" not in flags:
            _finding(findings, "warning", "samesite-none-without-secure", base,
                     f"Authentication-related cookie {name!r} uses SameSite=None without Secure.",
                     "Set Secure and review cross-site cookie requirements.")

    split = urlsplit(url)
    if split.username is not None or split.password is not None:
        _finding(findings, "warning", "userinfo-credentials-in-url", "/request/url",
                 "The request URL contains user-info credentials; the values were not retained.",
                 "Remove credentials from URLs and use an authorization header or a secure credential mechanism.")
    sensitive_query_names = sorted({key for key, _ in parse_qsl(split.query, keep_blank_values=True)
                                    if _SECRET_QUERY.search(key)})
    if sensitive_query_names:
        _finding(findings, "warning", "credential-like-query-parameters", "/request/url/query",
                 "The request URL contains credential-like query parameter names: " + ", ".join(sensitive_query_names) +
                 ". Parameter values were not retained.",
                 "Move credentials out of URLs and redact query strings in logs, traces and referrers.")

    status = response.get("status", doc.get("status"))
    if status is not None and (isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599):
        raise ValueError("response.status must be an HTTP status integer from 100 to 599")
    cache_control = res_headers.get("cache-control", "").lower()
    is_authenticated = bool(auth_scheme or has_cookie)
    if is_authenticated and not any(token in cache_control for token in ("no-store", "private")):
        _finding(findings, "info", "authenticated-response-cache-policy-review", "/response/headers/cache-control",
                 "The authenticated response does not declare no-store or private in Cache-Control.",
                 "Review whether the response contains user-specific data and set an appropriate cache policy.")
    if status == 401 and not res_headers.get("www-authenticate"):
        _finding(findings, "info", "unauthorized-challenge-absent", "/response/headers/www-authenticate",
                 "A 401 response was captured without a WWW-Authenticate challenge header.",
                 "Confirm protocol requirements and whether the API intentionally omits an authentication challenge.")
    if split.scheme.lower() == "https" and "strict-transport-security" not in res_headers:
        _finding(findings, "info", "hsts-header-absent", "/response/headers/strict-transport-security",
                 "The HTTPS response does not include Strict-Transport-Security.",
                 "Review whether HSTS is appropriate for the host and deployment model.")

    return {
        "tool": "api-sentinel-authentication-intelligence", "version": "0.24.0", "mode": "http-observation",
        "summary": {"authorization_scheme": auth_scheme or None, "jwt_metadata": jwt_metadata,
                    "authentication_cookie_count": auth_cookie_count,
                    "credential_like_query_names": len(sensitive_query_names), "cors": cors_summary,
                    "findings": len(findings),
                    "by_severity": {level: sum(1 for f in findings if f["severity"] == level)
                                    for level in ("error", "warning", "info")}},
        "findings": findings,
        "redaction": {"credential_values_included": False, "cookie_values_included": False,
                      "query_parameter_values_included": False},
        "limitations": ["A single saved HTTP observation cannot establish a complete authentication weakness.",
                        "Cookie names are used only to identify likely session/authentication cookies.",
                        "CORS results describe one saved request/response pair; they cannot prove arbitrary-origin reflection, the complete allowlist, browser behavior, or data exposure.",
                        "JWT parsing checks only bounded header/claim metadata; it never verifies the signature, acceptance, expiry state, or authorization and never exposes claims or token values."],
    }


def analyze_authentication(path: str) -> dict[str, Any]:
    """Analyze an OpenAPI JSON document or a saved request/response observation."""
    doc = _load(path)
    if _is_openapi(doc):
        return _analyze_openapi(doc)
    return _analyze_observation(doc)
