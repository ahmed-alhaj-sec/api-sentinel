"""Offline role/resource/action authorization matrix analysis.

This module compares explicitly supplied expected policy with explicit observations. It does not
send requests and never treats an HTTP status alone as proof of an authorization decision.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_MATRIX_CHECKS = 100_000
_ALLOWED_OUTCOMES = {"allow", "deny", "unknown"}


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
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"input must be valid UTF-8 JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError("authorization matrix root must be a JSON object")
    return doc


def _string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value.strip()


def _string_list(value: Any, label: str, *, allow_empty: bool = True) -> list[str]:
    if not isinstance(value, list) or (not allow_empty and not value):
        raise ValueError(f"{label} must be a {'non-empty ' if not allow_empty else ''}array of strings")
    result = [_string(item, f"{label} item") for item in value]
    if len(set(result)) != len(result):
        raise ValueError(f"{label} must not contain duplicates")
    return result


def _finding(findings: list[dict[str, Any]], severity: str, code: str, principal: str,
             resource: str, action: str, expected: str, observed: str, message: str) -> None:
    findings.append({"severity": severity, "confidence": "medium" if code == "unexpected-allow" else "low",
                     "code": code, "principal": principal, "resource": resource, "action": action,
                     "expected": expected, "observed": observed, "message": message,
                     "status": "needs_manual_confirmation"})


def analyze_authorization_matrix(path: str) -> dict[str, Any]:
    doc = _load(path)
    if isinstance(doc.get("version"), bool) or not isinstance(doc.get("version"), int) or doc.get("version") != 1:
        raise ValueError("authorization matrix requires integer version: 1")
    raw_principals = doc.get("principals")
    raw_resources = doc.get("resources")
    actions = _string_list(doc.get("actions"), "actions", allow_empty=False)
    if not isinstance(raw_principals, list) or not raw_principals:
        raise ValueError("principals must be a non-empty array")
    if not isinstance(raw_resources, list) or not raw_resources:
        raise ValueError("resources must be a non-empty array")

    principals: dict[str, set[str]] = {}
    for index, item in enumerate(raw_principals):
        if not isinstance(item, dict):
            raise ValueError(f"principals[{index}] must be an object")
        name = _string(item.get("name"), f"principals[{index}].name")
        roles = set(_string_list(item.get("roles", []), f"principals[{index}].roles"))
        if name in principals:
            raise ValueError(f"duplicate principal name {name!r}")
        principals[name] = roles

    resources: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(raw_resources):
        if not isinstance(item, dict):
            raise ValueError(f"resources[{index}] must be an object")
        resource_id = _string(item.get("id"), f"resources[{index}].id")
        owner = _string(item.get("owner"), f"resources[{index}].owner")
        if owner not in principals:
            raise ValueError(f"resource {resource_id!r} references unknown owner {owner!r}")
        visibility = item.get("visibility", "private")
        if not isinstance(visibility, str) or visibility not in {"private", "public"}:
            raise ValueError(f"resource {resource_id!r} visibility must be 'private' or 'public'")
        shared_with = _string_list(item.get("shared_with", []), f"resource {resource_id!r}.shared_with")
        unknown = sorted(set(shared_with) - set(principals))
        if unknown:
            raise ValueError(f"resource {resource_id!r} shares with unknown principal(s): {', '.join(unknown)}")
        if resource_id in resources:
            raise ValueError(f"duplicate resource id {resource_id!r}")
        resources[resource_id] = {"owner": owner, "visibility": visibility, "shared_with": set(shared_with)}

    policy = doc.get("policy", {})
    if not isinstance(policy, dict):
        raise ValueError("policy must be an object")
    owner_actions = set(_string_list(policy.get("owner_actions", ["read"]), "policy.owner_actions"))
    public_actions = set(_string_list(policy.get("public_actions", ["read"]), "policy.public_actions"))
    shared_actions = set(_string_list(policy.get("shared_actions", ["read"]), "policy.shared_actions"))
    for label, values in (("owner_actions", owner_actions), ("public_actions", public_actions), ("shared_actions", shared_actions)):
        unknown = sorted(values - set(actions))
        if unknown:
            raise ValueError(f"policy.{label} references undeclared action(s): {', '.join(unknown)}")

    role_permissions = policy.get("role_permissions", {})
    if not isinstance(role_permissions, dict):
        raise ValueError("policy.role_permissions must be an object mapping role names to action arrays")
    normalized_permissions: dict[str, set[str]] = {}
    declared_roles = set().union(*principals.values()) if principals else set()
    for role, values in role_permissions.items():
        role_name = _string(role, "policy.role_permissions key")
        if role_name not in declared_roles:
            raise ValueError(f"policy.role_permissions references undeclared role {role_name!r}")
        role_actions = set(_string_list(values, f"policy.role_permissions.{role_name}"))
        unknown = sorted(role_actions - set(actions))
        if unknown:
            raise ValueError(f"policy.role_permissions.{role_name} references undeclared action(s): {', '.join(unknown)}")
        normalized_permissions[role_name] = role_actions

    def expected(principal: str, resource_id: str, action: str) -> str:
        resource = resources[resource_id]
        if principal == resource["owner"] and action in owner_actions:
            return "allow"
        if any(action in normalized_permissions.get(role, set()) for role in principals[principal]):
            return "allow"
        if resource["visibility"] == "public" and action in public_actions:
            return "allow"
        if principal in resource["shared_with"] and action in shared_actions:
            return "allow"
        return "deny"

    raw_observations = doc.get("observations", [])
    if not isinstance(raw_observations, list):
        raise ValueError("observations must be an array")
    observations: dict[tuple[str, str, str], str] = {}
    for index, item in enumerate(raw_observations):
        if not isinstance(item, dict):
            raise ValueError(f"observations[{index}] must be an object")
        principal = _string(item.get("principal"), f"observations[{index}].principal")
        resource = _string(item.get("resource"), f"observations[{index}].resource")
        action = _string(item.get("action"), f"observations[{index}].action")
        outcome = _string(item.get("outcome"), f"observations[{index}].outcome").lower()
        if principal not in principals:
            raise ValueError(f"observation references unknown principal {principal!r}")
        if resource not in resources:
            raise ValueError(f"observation references unknown resource {resource!r}")
        if action not in actions:
            raise ValueError(f"observation references undeclared action {action!r}")
        if outcome not in _ALLOWED_OUTCOMES:
            raise ValueError(f"observation outcome must be one of: {', '.join(sorted(_ALLOWED_OUTCOMES))}")
        key = (principal, resource, action)
        if key in observations:
            raise ValueError(f"duplicate observation for principal={principal!r}, resource={resource!r}, action={action!r}")
        observations[key] = outcome

    expected_total = len(principals) * len(resources) * len(actions)
    if expected_total > MAX_MATRIX_CHECKS:
        raise ValueError(f"authorization matrix expands to {expected_total} checks; limit is {MAX_MATRIX_CHECKS}")
    expected_observations: list[dict[str, str]] = []
    findings: list[dict[str, Any]] = []
    unexpected_allows = unexpected_denies = undetermined = 0
    for principal in principals:
        for resource in resources:
            for action in actions:
                key = (principal, resource, action)
                expected_outcome = expected(*key)
                observed = observations.get(key)
                entry = {"principal": principal, "resource": resource, "action": action,
                         "expected": expected_outcome, "observed": observed or "not-tested"}
                expected_observations.append(entry)
                if observed is None:
                    continue
                if observed == "unknown":
                    undetermined += 1
                    _finding(findings, "info", "observation-undetermined", *key, expected_outcome, observed,
                             "The recorded observation is explicitly unknown and cannot be compared to policy.")
                elif observed == "allow" and expected_outcome == "deny":
                    unexpected_allows += 1
                    _finding(findings, "warning", "unexpected-allow", *key, expected_outcome, observed,
                             "The observation allows an action that the supplied policy denies. Verify the identity, resource, and action evidence before treating this as an authorization flaw.")
                elif observed == "deny" and expected_outcome == "allow":
                    unexpected_denies += 1
                    _finding(findings, "info", "unexpected-deny", *key, expected_outcome, observed,
                             "The observation denies an action that the supplied policy allows; check for a policy or application regression.")

    tested = len(observations)
    coverage = round(100.0 * tested / expected_total, 2) if expected_total else 100.0
    return {
        "tool": "api-sentinel-authorization-deep-analysis", "version": "0.25.0", "mode": "offline-matrix",
        "summary": {"principals": len(principals), "resources": len(resources), "actions": len(actions),
                    "expected_checks": expected_total, "observations": tested,
                    "not_tested": expected_total - tested, "coverage_percent": coverage,
                    "unexpected_allows": unexpected_allows, "unexpected_denies": unexpected_denies,
                    "undetermined_observations": undetermined, "findings": len(findings)},
        "matrix": expected_observations,
        "findings": findings,
        "limitations": ["No network requests are sent; observations must come from an authorized test.",
                        "HTTP status codes alone are not authorization outcomes; provide explicit allow, deny, or unknown observations.",
                        "A policy mismatch is a review lead, not proof of an exploitable vulnerability.",
                        "The policy model supports owner, public, shared-principal and role-based action grants; application-specific rules may need extension."],
    }
