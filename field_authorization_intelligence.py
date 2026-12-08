"""Offline, policy-driven API field authorization analysis.

The analyzer compares an explicit field catalog and role policy with explicit observations.
It does not contact an API, execute updates, or include field values in its output.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_FIELD_CHECKS = 100_000
MAX_OBSERVATIONS = 100_000
_ALLOWED_SENSITIVITY = {"public", "internal", "personal", "sensitive", "secret"}
_ALLOWED_ACTIONS = {"read", "update"}
_ALLOWED_OUTCOMES = {"allow", "deny", "unknown"}
_TOP_KEYS = {"version", "principals", "resources", "fields", "observations"}


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r} in field authorization document")
        result[key] = value
    return result


def load_field_authorization_document(path: str) -> dict[str, Any]:
    """Load a bounded UTF-8 JSON document, rejecting duplicate keys."""
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"field authorization document exceeds the {MAX_INPUT_BYTES}-byte limit")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"field authorization document must be valid UTF-8 JSON: {exc}") from exc
    except RecursionError as exc:
        raise ValueError("field authorization document nesting exceeds parser limits") from exc
    if not isinstance(document, dict):
        raise ValueError("field authorization document root must be a JSON object")
    return document


def _text(value: Any, label: str, maximum: int = 128) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise ValueError(f"{label} must be a non-empty string of at most {maximum} characters")
    return value.strip()


def _test_run_id(value: Any, label: str) -> str | None:
    """Validate an optional execution scope; None remains distinct from any label."""
    if value is None:
        return None
    if (not isinstance(value, str) or not value.strip() or len(value) > 128
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise ValueError(f"{label} must be a non-empty string of at most 128 printable characters")
    return value.strip()


def _string_list(value: Any, label: str) -> list[str]:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be an array of strings")
    result = [_text(item, f"{label}[{index}]") for index, item in enumerate(value)]
    if len(set(result)) != len(result):
        raise ValueError(f"{label} must not contain duplicates")
    return result


def _check_keys(item: dict[str, Any], allowed: set[str], label: str) -> None:
    unknown = sorted(set(item) - allowed)
    if unknown:
        raise ValueError(f"{label} has unknown key(s): {', '.join(unknown)}")


def _field_path(value: Any, label: str) -> str:
    path = _text(value, label, maximum=512)
    if not path.startswith("/"):
        raise ValueError(f"{label} must be a JSON Pointer beginning with '/' (for example /profile/email)")
    # RFC 6901 reserves '~' for the ~0 and ~1 escape sequences.
    index = 0
    while index < len(path):
        if path[index] == "~":
            if index + 1 >= len(path) or path[index + 1] not in "01":
                raise ValueError(f"{label} contains an invalid JSON Pointer escape")
            index += 2
        else:
            index += 1
    return path


def analyze_field_authorization_document(document: dict[str, Any]) -> dict[str, Any]:
    """Compare per-field read/update rules with recorded allow/deny/unknown observations."""
    if not isinstance(document, dict):
        raise ValueError("field authorization document root must be an object")
    _check_keys(document, _TOP_KEYS, "field authorization document")
    if isinstance(document.get("version"), bool) or document.get("version") != 1 or not isinstance(document.get("version"), int):
        raise ValueError("field authorization document requires integer version: 1")

    raw_principals = document.get("principals")
    raw_resources = document.get("resources")
    raw_fields = document.get("fields")
    raw_observations = document.get("observations", [])
    if not isinstance(raw_principals, list) or not raw_principals:
        raise ValueError("principals must be a non-empty array")
    if not isinstance(raw_resources, list) or not raw_resources:
        raise ValueError("resources must be a non-empty array")
    if not isinstance(raw_fields, list) or not raw_fields:
        raise ValueError("fields must be a non-empty array")
    if not isinstance(raw_observations, list):
        raise ValueError("observations must be an array")
    if len(raw_observations) > MAX_OBSERVATIONS:
        raise ValueError(f"observations exceed the {MAX_OBSERVATIONS}-item limit")

    principals: dict[str, set[str]] = {}
    for index, item in enumerate(raw_principals):
        label = f"principals[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{label} must be an object")
        _check_keys(item, {"name", "roles"}, label)
        name = _text(item.get("name"), f"{label}.name")
        roles = set(_string_list(item.get("roles", []), f"{label}.roles"))
        if name in principals:
            raise ValueError(f"duplicate principal name {name!r}")
        principals[name] = roles

    resources: set[str] = set()
    for index, item in enumerate(raw_resources):
        label = f"resources[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{label} must be an object")
        _check_keys(item, {"id"}, label)
        resource_id = _text(item.get("id"), f"{label}.id")
        if resource_id in resources:
            raise ValueError(f"duplicate resource id {resource_id!r}")
        resources.add(resource_id)

    declared_roles = set().union(*principals.values()) if principals else set()
    fields: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(raw_fields):
        label = f"fields[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{label} must be an object")
        _check_keys(item, {"path", "sensitivity", "read_roles", "update_roles", "read_only",
                           "redact_path"}, label)
        path = _field_path(item.get("path"), f"{label}.path")
        if path in fields:
            raise ValueError(f"duplicate field path {path!r}")
        sensitivity = item.get("sensitivity")
        if not isinstance(sensitivity, str) or sensitivity not in _ALLOWED_SENSITIVITY:
            raise ValueError(f"{label}.sensitivity must be one of: {', '.join(sorted(_ALLOWED_SENSITIVITY))}")
        read_roles = _string_list(item.get("read_roles", []), f"{label}.read_roles")
        update_roles = _string_list(item.get("update_roles", []), f"{label}.update_roles")
        unknown_roles = sorted((set(read_roles) | set(update_roles)) - declared_roles)
        if unknown_roles:
            raise ValueError(f"{label} references undeclared role(s): {', '.join(unknown_roles)}")
        read_only = item.get("read_only", False)
        if type(read_only) is not bool:
            raise ValueError(f"{label}.read_only must be a boolean")
        if read_only and update_roles:
            raise ValueError(f"{label}.read_only fields must not declare update_roles")
        redact_path = item.get("redact_path", False)
        if type(redact_path) is not bool:
            raise ValueError(f"{label}.redact_path must be a boolean")
        fields[path] = {
            "path": path,
            "sensitivity": sensitivity,
            "read_roles": sorted(read_roles),
            "update_roles": sorted(update_roles),
            "read_only": read_only,
            **({"redact_path": True} if redact_path else {}),
        }

    expected_total = len(principals) * len(resources) * len(fields) * len(_ALLOWED_ACTIONS)
    if expected_total > MAX_FIELD_CHECKS:
        raise ValueError(f"field authorization matrix expands to {expected_total} checks; limit is {MAX_FIELD_CHECKS}")

    observations: dict[tuple[str | None, str, str, str, str], str] = {}
    for index, item in enumerate(raw_observations):
        label = f"observations[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{label} must be an object")
        _check_keys(item, {"principal", "resource", "action", "field", "outcome", "test_run_id"}, label)
        principal = _text(item.get("principal"), f"{label}.principal")
        resource = _text(item.get("resource"), f"{label}.resource")
        action = _text(item.get("action"), f"{label}.action")
        path = _field_path(item.get("field"), f"{label}.field")
        outcome = _text(item.get("outcome"), f"{label}.outcome").lower()
        test_run_id = _test_run_id(item.get("test_run_id"), f"{label}.test_run_id")
        if principal not in principals:
            raise ValueError(f"{label} references unknown principal {principal!r}")
        if resource not in resources:
            raise ValueError(f"{label} references unknown resource {resource!r}")
        if action not in _ALLOWED_ACTIONS:
            raise ValueError(f"{label}.action must be one of: {', '.join(sorted(_ALLOWED_ACTIONS))}")
        if path not in fields:
            raise ValueError(f"{label} references undeclared field {path!r}")
        if outcome not in _ALLOWED_OUTCOMES:
            raise ValueError(f"{label}.outcome must be one of: {', '.join(sorted(_ALLOWED_OUTCOMES))}")
        key = (test_run_id, principal, resource, action, path)
        if key in observations:
            raise ValueError("duplicate observation for "
                             f"test_run_id={test_run_id!r}, principal={principal!r}, "
                             f"resource={resource!r}, action={action!r}, field={path!r}")
        observations[key] = outcome

    run_ids = sorted({key[0] for key in observations}, key=lambda value: (value is not None, value or "")) or [None]
    expected_total *= len(run_ids)
    if expected_total > MAX_FIELD_CHECKS:
        raise ValueError(f"field authorization matrix expands to {expected_total} checks; limit is {MAX_FIELD_CHECKS}")
    matrix: list[dict[str, str]] = []
    findings: list[dict[str, Any]] = []
    unexpected_allows = unexpected_denies = undetermined = 0
    for run_id in run_ids:
        for principal, roles in principals.items():
            for resource in sorted(resources):
                for path, field in fields.items():
                    for action in ("read", "update"):
                        allowed_roles = field["read_roles"] if action == "read" else field["update_roles"]
                        expected = "allow" if (not (action == "update" and field["read_only"])
                                                and bool(roles.intersection(allowed_roles))) else "deny"
                        key = (run_id, principal, resource, action, path)
                        observed = observations.get(key)
                        matrix_item = {
                            "principal": principal, "resource": resource, "action": action,
                            "field": path, "sensitivity": field["sensitivity"],
                            "read_only": "true" if field["read_only"] else "false",
                            "expected": expected, "observed": observed or "not-tested",
                        }
                        if run_id is not None:
                            matrix_item["test_run_id"] = run_id
                        matrix.append(matrix_item)
                        finding_context = {"principal": principal, "resource": resource,
                                           "action": action, "field": path,
                                           "roles": sorted(roles),
                                           "sensitivity": field["sensitivity"],
                                           "expected": expected, "observed": observed,
                                           "status": "needs_manual_confirmation",
                                           **({"test_run_id": run_id} if run_id is not None else {})}
                        if observed is None:
                            continue
                        if observed == "unknown":
                            undetermined += 1
                            findings.append({
                                "severity": "info", "confidence": "low", "code": "field-observation-undetermined",
                                **finding_context,
                                "message": "The recorded field-level result is unknown and cannot be compared with policy.",
                            })
                        elif observed == "allow" and expected == "deny":
                            unexpected_allows += 1
                            if action == "read":
                                code = "unauthorized-field-disclosure"
                                message = "The observation indicates that a field was disclosed to a role not allowed to read it."
                                severity = "warning" if field["sensitivity"] in {"personal", "sensitive", "secret"} else "info"
                            elif field["read_only"]:
                                code = "read-only-field-modified"
                                message = "The observation indicates that a field declared read-only was modified."
                                severity = "warning"
                            else:
                                code = "unauthorized-field-update"
                                message = "The observation indicates that a field was modified by a role not allowed to update it."
                                severity = "warning"
                            findings.append({
                                "severity": severity, "confidence": "medium", "code": code,
                                **finding_context, "message": message,
                            })
                        elif observed == "deny" and expected == "allow":
                            unexpected_denies += 1
                            findings.append({
                                "severity": "info", "confidence": "low", "code": "unexpected-field-denial",
                                **finding_context,
                                "message": "The observation denies field access that the supplied policy allows; review for a policy or application regression.",
                            })

    tested = len(observations)
    sensitive_count = sum(field["sensitivity"] in {"personal", "sensitive", "secret"}
                          for field in fields.values())
    read_only_count = sum(field["read_only"] for field in fields.values())
    return {
        "tool": "api-sentinel-field-authorization-intelligence",
        "version": "1.0.0",
        "mode": "offline-field-authorization",
        "summary": {
            "principals": len(principals), "resources": len(resources), "fields": len(fields),
            "test_runs": len(run_ids),
            "sensitive_fields": sensitive_count, "read_only_fields": read_only_count,
            "expected_checks": expected_total, "observations": tested,
            "not_tested": expected_total - tested,
            "coverage_percent": round(100.0 * tested / expected_total, 2) if expected_total else 100.0,
            "unexpected_allows": unexpected_allows, "unexpected_denies": unexpected_denies,
            "undetermined_observations": undetermined, "findings": len(findings),
        },
        "field_inventory": list(fields.values()),
        "matrix": matrix,
        "findings": findings,
        "limitations": [
            "No network requests are sent; observations must come from an authorized test.",
            "Field sensitivity and read-only status are taken from the supplied field catalog; the analyzer does not infer them from names or values.",
            "For read, allow means the field was actually disclosed and deny requires an evaluated non-disclosure; for update, allow means a change was confirmed by an authoritative re-read and deny requires an evaluated rejection or unchanged state.",
            "HTTP status codes alone are not field-level authorization outcomes.",
            "A policy mismatch is a review lead, not proof of an exploitable vulnerability; confirm the identity, resource, endpoint and evidence.",
            "Field values are never included in this report.",
        ],
    }


def analyze_field_authorization(path: str) -> dict[str, Any]:
    """Load and analyze a field authorization policy/observation JSON file."""
    return analyze_field_authorization_document(load_field_authorization_document(path))


def compare_field_authorization_policy_files(current_path: str, baseline_path: str) -> dict[str, Any]:
    """Compare validated field policy and inventory snapshots, excluding runtime observations."""
    current_doc = load_field_authorization_document(current_path)
    baseline_doc = load_field_authorization_document(baseline_path)
    current_report = analyze_field_authorization_document(current_doc)
    baseline_report = analyze_field_authorization_document(baseline_doc)
    current_fields = {item["path"]: item for item in current_report["field_inventory"]}
    baseline_fields = {item["path"]: item for item in baseline_report["field_inventory"]}
    changes: list[dict[str, str]] = []

    def add(change: str, impact: str, path: str, message: str) -> None:
        changes.append({"change": change, "impact": impact, "path": path, "message": message})

    rank = {"public": 0, "internal": 1, "personal": 2, "sensitive": 3, "secret": 4}
    for path in sorted(baseline_fields.keys() - current_fields.keys()):
        add("field-policy-entry-removed", "review", path,
            "A field previously covered by the authorization catalog is no longer declared; verify whether the API field was removed or policy coverage was lost.")
    for path in sorted(current_fields.keys() - baseline_fields.keys()):
        add("field-policy-entry-added", "review", path,
            "A new field is now declared; verify that its sensitivity and permissions are appropriate.")
    for path in sorted(current_fields.keys() & baseline_fields.keys()):
        before, after = baseline_fields[path], current_fields[path]
        if before["sensitivity"] != after["sensitivity"]:
            impact = "security-regression" if rank[after["sensitivity"]] < rank[before["sensitivity"]] else "review"
            add("field-sensitivity-changed", impact, path,
                f"Field classification changed from {before['sensitivity']!r} to {after['sensitivity']!r}.")
        old_redact_path = before.get("redact_path", False)
        new_redact_path = after.get("redact_path", False)
        if old_redact_path and not new_redact_path:
            add("field-path-redaction-disabled", "security-regression", path,
                "A field path previously marked for redaction is now eligible for display in central evidence.")
        elif not old_redact_path and new_redact_path:
            add("field-path-redaction-enabled", "review", path,
                "A field path is now explicitly marked for redaction in central evidence.")
        for key, label in (("read_roles", "read"), ("update_roles", "update")):
            old_set, new_set = set(before[key]), set(after[key])
            for role in sorted(new_set - old_set):
                add("field-role-grant-added", "security-regression", path,
                    f"Role {role!r} was newly allowed to {label} this field.")
            for role in sorted(old_set - new_set):
                add("field-role-grant-removed", "review", path,
                    f"Role {role!r} is no longer allowed to {label} this field.")
        if before["read_only"] and not after["read_only"]:
            add("field-read-only-removed", "security-regression", path,
                "A field previously marked read-only is now writable by policy.")
        elif not before["read_only"] and after["read_only"]:
            add("field-read-only-added", "review", path,
                "A field is now marked read-only by policy.")

    # Resource and principal lifecycle changes were previously omitted from this
    # comparison. Include them so field-policy coverage changes are visible even
    # when the field catalog itself is unchanged.
    old_resources = {item["id"] for item in baseline_doc.get("resources", [])}
    new_resources = {item["id"] for item in current_doc.get("resources", [])}

    def pointer_segment(value: str) -> str:
        return value.replace("~", "~0").replace("/", "~1")

    for resource_id in sorted(new_resources - old_resources):
        add("resource-added", "review", f"/resources/{pointer_segment(resource_id)}",
            "A resource is newly included in the field-authorization inventory; verify that its field catalog and runtime policy are covered.")
    for resource_id in sorted(old_resources - new_resources):
        add("resource-removed", "review", f"/resources/{pointer_segment(resource_id)}",
            "A resource is no longer included in the field-authorization inventory; verify whether it was retired or policy coverage was lost.")

    old_principals = {item["name"]: set(item["roles"]) for item in baseline_doc.get("principals", [])}
    new_principals = {item["name"]: set(item["roles"]) for item in current_doc.get("principals", [])}
    # A role assignment is a field-authorization regression only when the current
    # field catalog actually grants that role access. Otherwise it is a policy
    # change worth reviewing, but it does not expand access in this model.
    current_field_grant_roles = {
        role
        for field in current_fields.values()
        for role in field["read_roles"] + field["update_roles"]
    }

    for name in sorted(new_principals.keys() - old_principals.keys()):
        impact = "security-regression" if new_principals[name] & current_field_grant_roles else "review"
        add("principal-added", impact, f"/principals/{pointer_segment(name)}",
            "A principal is newly present in the field-authorization inventory; its assigned roles may grant field access.")
    for name in sorted(old_principals.keys() - new_principals.keys()):
        add("principal-removed", "review", f"/principals/{pointer_segment(name)}",
            "A principal is no longer present in the field-authorization inventory; verify that its access was intentionally retired.")

    for name in sorted(old_principals.keys() & new_principals.keys()):
        for role in sorted(new_principals[name] - old_principals[name]):
            impact = "security-regression" if role in current_field_grant_roles else "review"
            role_path = f"/principals/{pointer_segment(name)}/roles"
            add("principal-role-added", impact, role_path,
                f"Principal {name!r} was assigned an additional role {role!r}.")
        for role in sorted(old_principals[name] - new_principals[name]):
            add("principal-role-removed", "review", f"/principals/{pointer_segment(name)}/roles",
                f"Principal {name!r} no longer has role {role!r}.")

    summary = {
        "changes": len(changes),
        "security_regressions": sum(item["impact"] == "security-regression" for item in changes),
        "review": sum(item["impact"] == "review" for item in changes),
    }
    return {"mode": "offline-field-authorization-policy-drift", "summary": summary, "changes": changes,
            "limitations": [
                "Field catalog, sensitivity, role grants, principal lifecycle, and resource inventory changes are compared; recorded observations are excluded.",
            "Resource additions/removals are review items because this document format applies one field policy across the listed resources and does not express resource-specific field grants.",
                "A policy delta is not proof of runtime exposure or modification; validate deployed behavior with authoritative observations.",
                "No field values are read or included in this comparison.",
            ]}
