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
MAX_OBSERVATIONS = 100_000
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


def _test_run_id(value: Any, label: str) -> str | None:
    """Validate an optional run scope without conflating it with an absent scope."""
    if value is None:
        return None
    if (not isinstance(value, str) or not value.strip() or len(value) > 128
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise ValueError(f"{label} must be a non-empty string of at most 128 printable characters")
    return value.strip()


def _string_list(value: Any, label: str, *, allow_empty: bool = True) -> list[str]:
    if not isinstance(value, list) or (not allow_empty and not value):
        raise ValueError(f"{label} must be a {'non-empty ' if not allow_empty else ''}array of strings")
    result = [_string(item, f"{label} item") for item in value]
    if len(set(result)) != len(result):
        raise ValueError(f"{label} must not contain duplicates")
    return result


def _finding(findings: list[dict[str, Any]], severity: str, code: str, principal: str,
             resource: str, action: str, expected: str, observed: str, message: str,
             roles: list[str], test_run_id: str | None = None) -> None:
    findings.append({"severity": severity, "confidence": "medium" if code == "unexpected-allow" else "low",
                     "code": code, "principal": principal, "resource": resource, "action": action,
                     "roles": roles, "expected": expected, "observed": observed, "message": message,
                     "status": "needs_manual_confirmation",
                     **({"test_run_id": test_run_id} if test_run_id is not None else {})})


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

    principals: dict[str, dict[str, set[str]]] = {}
    for index, item in enumerate(raw_principals):
        if not isinstance(item, dict):
            raise ValueError(f"principals[{index}] must be an object")
        name = _string(item.get("name"), f"principals[{index}].name")
        roles = set(_string_list(item.get("roles", []), f"principals[{index}].roles"))
        organizations = set(_string_list(item.get("organizations", []),
                                         f"principals[{index}].organizations"))
        if name in principals:
            raise ValueError(f"duplicate principal name {name!r}")
        principals[name] = {"roles": roles, "organizations": organizations}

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
        organization = item.get("organization")
        if organization is not None:
            organization = _string(organization, f"resource {resource_id!r}.organization")
        resources[resource_id] = {"owner": owner, "visibility": visibility,
                                  "shared_with": set(shared_with), "organization": organization}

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
    declared_roles = set().union(*(item["roles"] for item in principals.values())) if principals else set()
    for role, values in role_permissions.items():
        role_name = _string(role, "policy.role_permissions key")
        if role_name not in declared_roles:
            raise ValueError(f"policy.role_permissions references undeclared role {role_name!r}")
        role_actions = set(_string_list(values, f"policy.role_permissions.{role_name}"))
        unknown = sorted(role_actions - set(actions))
        if unknown:
            raise ValueError(f"policy.role_permissions.{role_name} references undeclared action(s): {', '.join(unknown)}")
        normalized_permissions[role_name] = role_actions

    organization_admin_roles = set(_string_list(
        policy.get("organization_admin_roles", []), "policy.organization_admin_roles"))
    unknown_org_roles = sorted(organization_admin_roles - declared_roles)
    if unknown_org_roles:
        raise ValueError("policy.organization_admin_roles references undeclared role(s): "
                         + ", ".join(unknown_org_roles))
    organization_admin_actions = set(_string_list(
        policy.get("organization_admin_actions", ["read"]), "policy.organization_admin_actions"))
    unknown_org_actions = sorted(organization_admin_actions - set(actions))
    if unknown_org_actions:
        raise ValueError("policy.organization_admin_actions references undeclared action(s): "
                         + ", ".join(unknown_org_actions))

    def expected(principal: str, resource_id: str, action: str) -> tuple[str, str]:
        resource = resources[resource_id]
        principal_data = principals[principal]
        if principal == resource["owner"] and action in owner_actions:
            return "allow", "owner"
        # Organization administrators are scoped to organizations explicitly listed
        # on the principal and the matching resource organization. A role name alone
        # must never confer cross-organization access.
        if (resource["organization"] is not None
                and resource["organization"] in principal_data["organizations"]
                and principal_data["roles"].intersection(organization_admin_roles)
                and action in organization_admin_actions):
            return "allow", "organization_admin"
        if any(action in normalized_permissions.get(role, set())
               for role in principal_data["roles"]):
            return "allow", "role"
        if resource["visibility"] == "public" and action in public_actions:
            return "allow", "public"
        if principal in resource["shared_with"] and action in shared_actions:
            return "allow", "shared"
        return "deny", "none"

    raw_observations = doc.get("observations", [])
    if not isinstance(raw_observations, list):
        raise ValueError("observations must be an array")
    if len(raw_observations) > MAX_OBSERVATIONS:
        raise ValueError(f"observations exceed the {MAX_OBSERVATIONS}-item limit")
    observations: dict[tuple[str | None, str, str, str], str] = {}
    for index, item in enumerate(raw_observations):
        if not isinstance(item, dict):
            raise ValueError(f"observations[{index}] must be an object")
        principal = _string(item.get("principal"), f"observations[{index}].principal")
        resource = _string(item.get("resource"), f"observations[{index}].resource")
        action = _string(item.get("action"), f"observations[{index}].action")
        outcome = _string(item.get("outcome"), f"observations[{index}].outcome").lower()
        test_run_id = _test_run_id(item.get("test_run_id"), f"observations[{index}].test_run_id")
        if principal not in principals:
            raise ValueError(f"observation references unknown principal {principal!r}")
        if resource not in resources:
            raise ValueError(f"observation references unknown resource {resource!r}")
        if action not in actions:
            raise ValueError(f"observation references undeclared action {action!r}")
        if outcome not in _ALLOWED_OUTCOMES:
            raise ValueError(f"observation outcome must be one of: {', '.join(sorted(_ALLOWED_OUTCOMES))}")
        key = (test_run_id, principal, resource, action)
        if key in observations:
            raise ValueError("duplicate observation for "
                             f"test_run_id={test_run_id!r}, principal={principal!r}, "
                             f"resource={resource!r}, action={action!r}")
        observations[key] = outcome

    run_ids = sorted({key[0] for key in observations}, key=lambda value: (value is not None, value or "")) or [None]
    expected_total = len(principals) * len(resources) * len(actions) * len(run_ids)
    if expected_total > MAX_MATRIX_CHECKS:
        raise ValueError(f"authorization matrix expands to {expected_total} checks; limit is {MAX_MATRIX_CHECKS}")
    expected_observations: list[dict[str, str]] = []
    findings: list[dict[str, Any]] = []
    unexpected_allows = unexpected_denies = undetermined = 0
    for run_id in run_ids:
        for principal in principals:
            for resource in resources:
                for action in actions:
                    key = (principal, resource, action)
                    observed = observations.get((run_id, *key))
                    expected_outcome, grant_source = expected(*key)
                    entry = {"principal": principal, "resource": resource, "action": action,
                             "expected": expected_outcome, "grant_source": grant_source,
                             "observed": observed or "not-tested",
                             **({"test_run_id": run_id} if run_id is not None else {})}
                    expected_observations.append(entry)
                    if observed is None:
                        continue
                    if observed == "unknown":
                        undetermined += 1
                        _finding(findings, "info", "observation-undetermined", *key, expected_outcome, observed,
                                 "The recorded observation is explicitly unknown and cannot be compared to policy.",
                                 sorted(principals[key[0]]["roles"]), run_id)
                    elif observed == "allow" and expected_outcome == "deny":
                        unexpected_allows += 1
                        _finding(findings, "warning", "unexpected-allow", *key, expected_outcome, observed,
                                 "The observation allows an action that the supplied policy denies. Verify the identity, resource, and action evidence before treating this as an authorization flaw.",
                                 sorted(principals[key[0]]["roles"]), run_id)
                    elif observed == "deny" and expected_outcome == "allow":
                        unexpected_denies += 1
                        _finding(findings, "info", "unexpected-deny", *key, expected_outcome, observed,
                                 "The observation denies an action that the supplied policy allows; check for a policy or application regression.",
                                 sorted(principals[key[0]]["roles"]), run_id)

    tested = len(observations)
    coverage = round(100.0 * tested / expected_total, 2) if expected_total else 100.0
    return {
        "tool": "api-sentinel-authorization-deep-analysis", "version": "0.25.0", "mode": "offline-matrix",
        "summary": {"principals": len(principals), "resources": len(resources), "actions": len(actions),
                    "test_runs": len(run_ids),
                    "expected_checks": expected_total, "observations": tested,
                    "not_tested": expected_total - tested, "coverage_percent": coverage,
                    "unexpected_allows": unexpected_allows, "unexpected_denies": unexpected_denies,
                    "undetermined_observations": undetermined, "findings": len(findings)},
        "matrix": expected_observations,
        "findings": findings,
        "limitations": ["No network requests are sent; observations must come from an authorized test.",
                        "HTTP status codes alone are not authorization outcomes; provide explicit allow, deny, or unknown observations.",
                        "A policy mismatch is a review lead, not proof of an exploitable vulnerability.",
                        "The policy model supports owner, public, shared-principal, global role and explicitly organization-scoped administrator grants; application-specific rules may need extension.",
                        "Organization administrator grants require both a configured organization_admin_roles entry and a matching resource.organization / principal.organizations membership; role names alone do not cross organization boundaries."],
    }


def compare_authorization_policy_files(current_path: str, baseline_path: str) -> dict[str, Any]:
    """Compare policy rules from two validated authorization-matrix JSON files.

    Configured grants, principal assignments/memberships, resource identities, and
    grant-bearing resource attributes are compared. Runtime observations are excluded.
    """
    current = _load(current_path)
    baseline = _load(baseline_path)
    # Reuse the full validator before comparing policy content.
    analyze_authorization_matrix(current_path)
    analyze_authorization_matrix(baseline_path)
    current_policy = current.get("policy", {})
    baseline_policy = baseline.get("policy", {})
    changes: list[dict[str, str]] = []

    def compare_set(label: str, before: Any, after: Any, pointer: str) -> None:
        before_set = set(before if isinstance(before, list) else [])
        after_set = set(after if isinstance(after, list) else [])
        for item in sorted(after_set - before_set):
            changes.append({"change": "authorization-grant-added", "impact": "security-regression",
                            "path": pointer, "message": f"Policy now grants {label} for {item!r}."})
        for item in sorted(before_set - after_set):
            changes.append({"change": "authorization-grant-removed", "impact": "review",
                            "path": pointer, "message": f"Policy no longer grants {label} for {item!r}."})

    # Keep comparison defaults identical to the policy evaluator. In particular,
    # organization_admin_roles defaults to an empty set, not ["read"].
    policy_defaults = {
        "owner_actions": ["read"],
        "public_actions": ["read"],
        "shared_actions": ["read"],
        "organization_admin_roles": [],
        "organization_admin_actions": ["read"],
    }
    for key, default in policy_defaults.items():
        compare_set(key, baseline_policy.get(key, default),
                    current_policy.get(key, default), f"/policy/{key}")

    old_roles = baseline_policy.get("role_permissions", {})
    new_roles = current_policy.get("role_permissions", {})
    if not isinstance(old_roles, dict): old_roles = {}
    if not isinstance(new_roles, dict): new_roles = {}
    for role in sorted(set(old_roles) | set(new_roles)):
        compare_set(f"actions for role {role!r}", old_roles.get(role, []), new_roles.get(role, []),
                    "/policy/role_permissions/" + role.replace("~", "~0").replace("/", "~1"))

    # Principal-to-role assignments are part of the effective authorization policy:
    # adding a role that currently has grants can expand a principal's access even
    # when the role-permission table itself did not change.
    old_principals = {
        item["name"]: set(item.get("roles", []))
        for item in baseline.get("principals", [])
    }
    new_principals = {
        item["name"]: set(item.get("roles", []))
        for item in current.get("principals", [])
    }
    new_org_admin_roles = set(current_policy.get("organization_admin_roles", []))
    new_org_admin_actions = set(current_policy.get("organization_admin_actions", ["read"]))
    current_resource_organizations = {
        item.get("organization") for item in current.get("resources", [])
        if isinstance(item, dict) and isinstance(item.get("organization"), str)
    }
    old_principal_orgs = {
        item["name"]: set(item.get("organizations", []))
        for item in baseline.get("principals", [])
    }
    new_principal_orgs = {
        item["name"]: set(item.get("organizations", []))
        for item in current.get("principals", [])
    }
    current_owner_actions = set(current_policy.get("owner_actions", ["read"]))
    current_shared_actions = set(current_policy.get("shared_actions", ["read"]))
    for principal in sorted(new_principals.keys() - old_principals.keys()):
        escaped_principal = principal.replace("~", "~0").replace("/", "~1")
        principal_roles = new_principals[principal]
        role_grants = any(
            isinstance(new_roles.get(role), list) and bool(new_roles.get(role))
            for role in principal_roles
        )
        organization_admin_grant = bool(
            principal_roles.intersection(new_org_admin_roles)
            and new_principal_orgs.get(principal, set()).intersection(current_resource_organizations)
            and new_org_admin_actions
        )
        owner_grant = bool(current_owner_actions and any(
            isinstance(resource, dict) and resource.get("owner") == principal
            for resource in current.get("resources", [])
        ))
        shared_grant = bool(current_shared_actions and any(
            isinstance(resource, dict)
            and principal in resource.get("shared_with", [])
            for resource in current.get("resources", [])
        ))
        grant_sources = [name for name, granted in (
            ("role", role_grants), ("organization_admin", organization_admin_grant),
            ("owner", owner_grant), ("shared", shared_grant),
        ) if granted]
        impact = "security-regression" if grant_sources else "review"
        message = f"Principal {principal!r} was added to the model."
        if grant_sources:
            message += " The current model assigns access through: " + ", ".join(grant_sources) + "."
        else:
            message += " No modeled role, organization-admin, owner or shared grant was identified; review the identity addition."
        changes.append({
            "change": "principal-added", "impact": impact,
            "path": f"/principals/{escaped_principal}", "message": message,
        })
    for principal in sorted(old_principals.keys() - new_principals.keys()):
        escaped_principal = principal.replace("~", "~0").replace("/", "~1")
        changes.append({
            "change": "principal-removed", "impact": "review",
            "path": f"/principals/{escaped_principal}",
            "message": f"Principal {principal!r} was removed; review dependent assignments and expected access changes.",
        })

    for principal in sorted(old_principals.keys() & new_principals.keys()):
        escaped_principal = principal.replace("~", "~0").replace("/", "~1")
        for role in sorted(new_principals[principal] - old_principals[principal]):
            granted_actions = new_roles.get(role, [])
            expands_access = (isinstance(granted_actions, list) and bool(granted_actions)) or (
                role in new_org_admin_roles
                and bool(new_principal_orgs.get(principal, set())
                         & current_resource_organizations)
                and bool(new_org_admin_actions))
            changes.append({
                "change": "principal-role-added",
                "impact": "security-regression" if expands_access else "review",
                "path": f"/principals/{escaped_principal}/roles",
                "message": (f"Principal {principal!r} was assigned role {role!r}; "
                            + ("the role has declared action grants that may expand access."
                               if expands_access else
                               "the role has no declared action grants in this policy.")),
            })
        for role in sorted(old_principals[principal] - new_principals[principal]):
            changes.append({
                "change": "principal-role-removed", "impact": "review",
                "path": f"/principals/{escaped_principal}/roles",
                "message": f"Principal {principal!r} no longer has role {role!r}; review the intended access change.",
            })
        for organization in sorted(new_principal_orgs.get(principal, set())
                                   - old_principal_orgs.get(principal, set())):
            expands_access = bool(
                organization in current_resource_organizations
                and new_principals[principal].intersection(new_org_admin_roles)
                and new_org_admin_actions
            )
            changes.append({
                "change": "principal-organization-added",
                "impact": "security-regression" if expands_access else "review",
                "path": f"/principals/{escaped_principal}/organizations",
                "message": (f"Principal {principal!r} was added to organization {organization!r}; "
                            + ("the principal has an organization-administrator role that may expand access."
                               if expands_access else "review whether this membership is intended.")),
            })
        for organization in sorted(old_principal_orgs.get(principal, set())
                                   - new_principal_orgs.get(principal, set())):
            changes.append({
                "change": "principal-organization-removed", "impact": "review",
                "path": f"/principals/{escaped_principal}/organizations",
                "message": f"Principal {principal!r} was removed from organization {organization!r}; review the intended access change.",
            })

    old_resources = {item["id"]: item for item in baseline.get("resources", [])}
    new_resources = {item["id"]: item for item in current.get("resources", [])}

    def resource_path(resource_id: str, suffix: str = "") -> str:
        escaped = resource_id.replace("~", "~0").replace("/", "~1")
        return f"/resources/{escaped}{suffix}"

    current_owner_actions = set(current_policy.get("owner_actions", ["read"]))
    current_public_actions = set(current_policy.get("public_actions", ["read"]))
    current_shared_actions = set(current_policy.get("shared_actions", ["read"]))
    current_org_admin_roles = set(current_policy.get("organization_admin_roles", []))
    current_org_admin_actions = set(current_policy.get("organization_admin_actions", ["read"]))
    current_principal_roles = {
        item["name"]: set(item.get("roles", [])) for item in current.get("principals", [])
    }
    current_principal_orgs = {
        item["name"]: set(item.get("organizations", [])) for item in current.get("principals", [])
    }

    def organization_admin_access(organization: Any) -> bool:
        if not isinstance(organization, str) or not current_org_admin_roles or not current_org_admin_actions:
            return False
        return any(
            bool(current_principal_roles.get(principal, set()) & current_org_admin_roles)
            and organization in current_principal_orgs.get(principal, set())
            for principal in current_principal_roles
        )

    # Resource identity and the grant-bearing attributes are part of effective
    # authorization policy, not merely inventory metadata. Added/removed resources
    # remain review items; changes that can broaden a principal set are elevated.
    for resource_id in sorted(new_resources.keys() - old_resources.keys()):
        resource = new_resources[resource_id]
        access_surfaces = []
        if current_owner_actions:
            access_surfaces.append("owner")
        if resource.get("visibility", "private") == "public" and current_public_actions:
            access_surfaces.append("public")
        if resource.get("shared_with") and current_shared_actions:
            access_surfaces.append("shared")
        if organization_admin_access(resource.get("organization")):
            access_surfaces.append("organization-admin")
        changes.append({
            "change": "resource-added", "impact": "review",
            "path": resource_path(resource_id),
            "message": (f"Resource {resource_id!r} was added to the authorization model"
                        + (" with modeled access through " + ", ".join(access_surfaces) + "."
                           if access_surfaces else " without a currently modeled grant source.")),
        })

    for resource_id in sorted(old_resources.keys() - new_resources.keys()):
        changes.append({
            "change": "resource-removed", "impact": "review",
            "path": resource_path(resource_id),
            "message": f"Resource {resource_id!r} was removed from the authorization model; review dependent observations and expected access coverage.",
        })

    for resource_id in sorted(old_resources.keys() & new_resources.keys()):
        before = old_resources[resource_id]
        after = new_resources[resource_id]
        escaped_resource = resource_path(resource_id)

        before_owner, after_owner = before.get("owner"), after.get("owner")
        if before_owner != after_owner:
            expands_owner_access = bool(current_owner_actions)
            changes.append({
                "change": "resource-owner-changed",
                "impact": "security-regression" if expands_owner_access else "review",
                "path": escaped_resource + "/owner",
                "message": (f"Resource {resource_id!r} ownership changed; the new owner"
                            + (" receives the configured owner actions." if expands_owner_access
                               else " has no configured owner actions.")),
            })

        before_visibility = before.get("visibility", "private")
        after_visibility = after.get("visibility", "private")
        if before_visibility != after_visibility:
            makes_public = before_visibility != "public" and after_visibility == "public"
            broadens_public_access = makes_public and bool(current_public_actions)
            changes.append({
                "change": "resource-visibility-changed",
                "impact": "security-regression" if broadens_public_access else "review",
                "path": escaped_resource + "/visibility",
                "message": (f"Resource {resource_id!r} visibility changed from {before_visibility!r} to {after_visibility!r}."
                            + (" Public actions now apply to this resource." if broadens_public_access
                               else " Review the intended visibility and effective grants.")),
            })

        before_shared = set(before.get("shared_with", []))
        after_shared = set(after.get("shared_with", []))
        for principal in sorted(after_shared - before_shared):
            expands_shared_access = bool(current_shared_actions)
            changes.append({
                "change": "resource-shared-principal-added",
                "impact": "security-regression" if expands_shared_access else "review",
                "path": escaped_resource + "/shared_with",
                "message": (f"Principal {principal!r} was added to resource {resource_id!r} sharing."
                            + (" Configured shared actions may expand access." if expands_shared_access
                               else " No shared actions are currently configured.")),
            })
        for principal in sorted(before_shared - after_shared):
            changes.append({
                "change": "resource-shared-principal-removed", "impact": "review",
                "path": escaped_resource + "/shared_with",
                "message": f"Principal {principal!r} was removed from resource {resource_id!r} sharing; review the intended access reduction.",
            })

        before_org = before.get("organization")
        after_org = after.get("organization")
        if before_org != after_org:
            opens_org_admin_access = (after_org != before_org
                                      and organization_admin_access(after_org))
            changes.append({
                "change": "resource-organization-changed",
                "impact": "security-regression" if opens_org_admin_access else "review",
                "path": escaped_resource + "/organization",
                "message": (f"Resource {resource_id!r} changed organization scope;"
                            + (" organization administrators in the destination organization may gain access."
                               if opens_org_admin_access else
                               " review which organization administrators should retain access.")),
            })
    summary = {
        "changes": len(changes),
        "security_regressions": sum(item["impact"] == "security-regression" for item in changes),
        "review": sum(item["impact"] == "review" for item in changes),
    }
    return {"mode": "offline-authorization-policy-drift", "summary": summary, "changes": changes,
            "limitations": [
                "Policy action grants, principal lifecycle/role/membership changes, resource additions/removals, ownership transfers, visibility, sharing and organization-scope changes are compared. Access-expanding resource changes are potential regressions under the supplied model, not proof of runtime exposure. Recorded observations are excluded.",
                "A policy delta is not proof of runtime access; validate deployed behavior in an authorized environment.",
            ]}
