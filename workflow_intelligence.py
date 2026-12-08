"""Offline, policy-driven API workflow transition analysis.

The analyzer evaluates recorded before/after state observations against an explicit
workflow policy. It does not contact an API or execute operations.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from state_diff_engine import (is_consistent_diff_change,
                                is_consistent_diff_completeness, is_safe_diff_path)

MAX_WORKFLOW_FILE_BYTES = 4 * 1024 * 1024
MAX_STATES = 256
MAX_TRANSITIONS = 2048
MAX_OBSERVATIONS = 10000
_ALLOWED_OUTCOMES = {"applied", "denied", "unknown"}
_TOP_KEYS = {"version", "states", "transitions", "observations", "state_field",
             "idempotent_operations"}
_TRANSITION_KEYS = {"operation", "from", "to", "roles"}
_OBSERVATION_KEYS = {
    "resource_id", "principal", "role", "roles", "operation", "from", "to", "outcome", "state_diff",
    "idempotency_key", "test_run_id",
}


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r} in workflow document")
        result[key] = value
    return result


def _text(value: Any, label: str, *, max_length: int = 128) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        raise ValueError(f"{label} must be a non-empty string of at most {max_length} characters")
    return value.strip()


def _string_list(value: Any, label: str, *, minimum: int = 1) -> list[str]:
    if not isinstance(value, list) or len(value) < minimum:
        raise ValueError(f"{label} must be a list containing at least {minimum} item(s)")
    result = [_text(item, f"{label}[{index}]") for index, item in enumerate(value)]
    if len(set(result)) != len(result):
        raise ValueError(f"{label} must not contain duplicates")
    return result


def load_workflow_document(path: str) -> dict[str, Any]:
    """Load a bounded UTF-8 JSON workflow policy, rejecting duplicate keys."""
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_WORKFLOW_FILE_BYTES + 1)
    if len(raw) > MAX_WORKFLOW_FILE_BYTES:
        raise ValueError(f"workflow document exceeds the {MAX_WORKFLOW_FILE_BYTES}-byte limit")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"workflow document must be valid UTF-8 JSON: {exc}") from exc
    except RecursionError as exc:
        raise ValueError("workflow document nesting exceeds parser limits") from exc
    if not isinstance(document, dict):
        raise ValueError("workflow document root must be a JSON object")
    return document


def _validate_state_diff(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"complete", "summary", "changes"}:
        raise ValueError(f"{label} must contain exactly complete, summary, and changes")
    if type(value.get("complete")) is not bool:
        raise ValueError(f"{label}.complete must be a boolean")
    summary = value.get("summary")
    if not isinstance(summary, dict):
        raise ValueError(f"{label}.summary must be an object")
    required_counts = ("changed_paths", "added", "removed", "modified", "type_changed")
    if set(summary) != set(required_counts) | {"truncated"}:
        raise ValueError(f"{label}.summary has unexpected or missing fields")
    for key in required_counts:
        if type(summary.get(key)) is not int or summary[key] < 0:
            raise ValueError(f"{label}.summary.{key} must be a non-negative integer")
    if type(summary.get("truncated")) is not bool or summary["truncated"] == value["complete"]:
        raise ValueError(f"{label}.summary.truncated must be the inverse of complete")
    changes = value.get("changes")
    if not isinstance(changes, list) or len(changes) > 128:
        raise ValueError(f"{label}.changes must be a list of at most 128 items")
    allowed_kinds = {"added", "removed", "modified", "type_changed", "resource_added",
                     "resource_removed", "truncated"}
    allowed_types = {"missing", "null", "boolean", "integer", "number", "string", "object", "array", "unsupported"}
    normalized = []
    observed_counts = {key: 0 for key in required_counts[1:]}
    for index, change in enumerate(changes):
        item_label = f"{label}.changes[{index}]"
        if not isinstance(change, dict) or set(change) != {"path", "change", "before_type", "after_type"}:
            raise ValueError(f"{item_label} has invalid fields")
        path = change.get("path")
        if not is_safe_diff_path(path):
            raise ValueError(
                f"{item_label}.path must be a bounded, valid, privacy-preserving JSON pointer"
            )
        kind = change.get("change")
        if not isinstance(kind, str) or kind not in allowed_kinds:
            raise ValueError(f"{item_label}.change is invalid")
        if (not isinstance(change.get("before_type"), str) or change["before_type"] not in allowed_types
                or not isinstance(change.get("after_type"), str) or change["after_type"] not in allowed_types):
            raise ValueError(f"{item_label} has an invalid value type")
        if not is_consistent_diff_change(change):
            raise ValueError(f"{item_label} has inconsistent change and before/after types")
        if kind in observed_counts:
            observed_counts[kind] += 1
        if value["complete"] and kind == "truncated":
            raise ValueError(f"{item_label} cannot be truncated when {label}.complete is true")
        normalized.append(dict(change))
    if not is_consistent_diff_completeness(value["complete"], normalized):
        raise ValueError(f"{label} completeness flag contradicts its truncation markers")
    if summary["changed_paths"] != len(normalized):
        raise ValueError(f"{label}.summary.changed_paths must match changes length")
    for key, observed in observed_counts.items():
        if summary[key] != observed:
            raise ValueError(f"{label}.summary.{key} does not match the change entries ({observed})")
    return {"complete": value["complete"], "summary": dict(summary), "changes": normalized}


def _validate(document: dict[str, Any], *, allow_unlisted_observation_states: bool = False
              ) -> tuple[list[str], list[dict[str, Any]], list[dict[str, Any]], set[str]]:
    unknown_top = sorted(set(document) - _TOP_KEYS)
    if unknown_top:
        raise ValueError(f"unknown workflow document key(s): {', '.join(unknown_top)}")
    if type(document.get("version")) is not int or document.get("version") != 1:
        raise ValueError("workflow document version must be the integer 1")

    states = _string_list(document.get("states"), "states")
    if len(states) > MAX_STATES:
        raise ValueError(f"states exceeds the limit of {MAX_STATES}")
    state_set = set(states)

    if "state_field" in document:
        state_field = _text(document.get("state_field"), "state_field")
        parts = state_field.split(".")
        if len(parts) > 8 or any(not part or len(part) > 128 for part in parts):
            raise ValueError("state_field must be a dotted object path with at most 8 non-empty parts")

    raw_transitions = document.get("transitions")
    if not isinstance(raw_transitions, list) or not raw_transitions:
        raise ValueError("transitions must be a non-empty list")
    if len(raw_transitions) > MAX_TRANSITIONS:
        raise ValueError(f"transitions exceeds the limit of {MAX_TRANSITIONS}")

    transitions: list[dict[str, Any]] = []
    transition_keys: set[tuple[str, str, str]] = set()
    for index, item in enumerate(raw_transitions):
        label = f"transitions[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{label} must be an object")
        unknown = sorted(set(item) - _TRANSITION_KEYS)
        if unknown:
            raise ValueError(f"{label} has unknown key(s): {', '.join(unknown)}")
        operation = _text(item.get("operation"), f"{label}.operation")
        source = _text(item.get("from"), f"{label}.from")
        target = _text(item.get("to"), f"{label}.to")
        roles = _string_list(item.get("roles"), f"{label}.roles")
        if source not in state_set or target not in state_set:
            raise ValueError(f"{label} references an undeclared state")
        key = (operation, source, target)
        if key in transition_keys:
            raise ValueError(f"duplicate transition for operation={operation!r}, from={source!r}, to={target!r}")
        transition_keys.add(key)
        transitions.append({"operation": operation, "from": source, "to": target,
                            "roles": {role.lower() for role in roles}})

    idempotent_operations: set[str] = set()
    if "idempotent_operations" in document:
        configured = document["idempotent_operations"]
        if not isinstance(configured, list):
            raise ValueError("idempotent_operations must be a list of declared operation names")
        names = _string_list(configured, "idempotent_operations", minimum=0)
        operation_names = {entry["operation"] for entry in transitions}
        unknown_operations = set(names) - operation_names
        if unknown_operations:
            raise ValueError("idempotent_operations references undeclared operation(s): "
                             + ", ".join(sorted(unknown_operations)))
        idempotent_operations = set(names)

    raw_observations = document.get("observations", [])
    if not isinstance(raw_observations, list):
        raise ValueError("observations must be a list")
    if len(raw_observations) > MAX_OBSERVATIONS:
        raise ValueError(f"observations exceeds the limit of {MAX_OBSERVATIONS}")

    observations: list[dict[str, Any]] = []
    for index, item in enumerate(raw_observations):
        label = f"observations[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{label} must be an object")
        unknown = sorted(set(item) - _OBSERVATION_KEYS)
        if unknown:
            raise ValueError(f"{label} has unknown key(s): {', '.join(unknown)}")
        if "role" in item and "roles" in item:
            raise ValueError(f"{label} must use either 'role' or 'roles', not both")
        roles = ([ _text(item.get("role"), f"{label}.role") ] if "role" in item
                 else _string_list(item.get("roles"), f"{label}.roles"))
        roles = [role.lower() for role in roles]
        observation = {
            "resource_id": _text(item.get("resource_id"), f"{label}.resource_id"),
            "principal": _text(item.get("principal"), f"{label}.principal"),
            "roles": roles,
            "operation": _text(item.get("operation"), f"{label}.operation"),
            "from": _text(item.get("from"), f"{label}.from"),
            "to": _text(item.get("to"), f"{label}.to"),
            "outcome": _text(item.get("outcome"), f"{label}.outcome").lower(),
        }
        if "test_run_id" in item:
            observation["test_run_id"] = _text(item["test_run_id"],
                                                   f"{label}.test_run_id", max_length=128)
        else:
            # None is the unscoped legacy value. It must remain distinct from an
            # explicitly supplied identifier whose literal value is "default".
            observation["test_run_id"] = None
        if "idempotency_key" in item:
            if observation["operation"] not in idempotent_operations:
                raise ValueError(f"{label}.idempotency_key requires the operation to be listed in "
                                 "idempotent_operations")
            observation["idempotency_key"] = _text(item["idempotency_key"],
                                                       f"{label}.idempotency_key", max_length=256)
        if "state_diff" in item:
            observation["state_diff"] = _validate_state_diff(item["state_diff"], f"{label}.state_diff")
        unknown_states = {observation["from"], observation["to"]} - state_set
        if (unknown_states and not (allow_unlisted_observation_states and
                                    observation["outcome"] == "applied")):
            if observation["outcome"] == "unknown" and unknown_states <= {"unknown"}:
                pass
            else:
                raise ValueError(f"{label} references an undeclared state")
        if observation["outcome"] == "unknown" and unknown_states - {"unknown"}:
            raise ValueError(f"{label} references an undeclared state")
        if observation["outcome"] not in _ALLOWED_OUTCOMES:
            raise ValueError(f"{label}.outcome must be one of: {', '.join(sorted(_ALLOWED_OUTCOMES))}")
        observations.append(observation)
    return states, transitions, observations, idempotent_operations


def analyze_workflow_document(document: dict[str, Any], *, allow_unlisted_observation_states: bool = False
                              ) -> dict[str, Any]:
    """Evaluate observed transitions against declared operations and role permissions."""
    states, transitions, observations, idempotent_operations = _validate(
        document, allow_unlisted_observation_states=allow_unlisted_observation_states)
    findings: list[dict[str, Any]] = []
    event_results: list[dict[str, Any]] = []
    # Observations from separate test runs must not be stitched into one state
    # sequence or mistaken for retries of one another. None is an unscoped legacy
    # context and remains distinct from any explicitly supplied run label.
    previous_by_resource: dict[tuple[str | None, str], tuple[str, int]] = {}
    idempotency_first_use: set[tuple[str | None, str, str, str, str]] = set()
    replayed_idempotent_operations: set[str] = set()
    idempotency_counts = {
        "configured_operations": len(idempotent_operations),
        "observations": 0,
        "replays": 0,
        "verified_replays": 0,
        "violations": 0,
        "inconclusive_replays": 0,
        "missing_keys": 0,
    }
    valid = confirmed = suspected = unexpected_denials = inconclusive = 0

    def add_finding(severity: str, status: str, code: str, message: str,
                    recommendation: str, observation: dict[str, Any], index: int) -> None:
        roles = observation["roles"]
        findings.append({
            "severity": severity,
            "status": status,
            "code": code,
            "observation": index,
            "resource_id": observation["resource_id"],
            "principal": observation["principal"],
            **({"test_run_id": observation["test_run_id"]} if observation["test_run_id"] is not None else {}),
            **({"role": roles[0]} if len(roles) == 1 else {}),
            "roles": observation["roles"],
            "operation": observation["operation"],
            "from": observation["from"],
            "to": observation["to"],
            "message": message,
            "recommendation": recommendation,
            **({"state_diff": observation["state_diff"]} if "state_diff" in observation else {}),
        })

    for index, observation in enumerate(observations):
        resource_id = observation["resource_id"]
        run_resource = (observation["test_run_id"], resource_id)
        prior = previous_by_resource.get(run_resource)
        if prior and prior[0] != observation["from"]:
            add_finding(
                "info", "inconclusive", "workflow-observation-gap",
                f"The observed sequence for resource {resource_id!r} jumps from the previous recorded state "
                f"{prior[0]!r} to {observation['from']!r}.",
                "Collect the missing state-changing events or split the observations into separate test runs.",
                observation, index,
            )
            inconclusive += 1

        matching_path = [entry for entry in transitions
                         if entry["operation"] == observation["operation"]
                         and entry["from"] == observation["from"]
                         and entry["to"] == observation["to"]]
        observed_roles = set(observation["roles"])
        matching_role = any(observed_roles & entry["roles"] for entry in matching_path)
        matching_source_role = any(
            observed_roles & entry["roles"]
            for entry in transitions
            if entry["operation"] == observation["operation"]
            and entry["from"] == observation["from"]
        )
        matching_operation_source = [entry for entry in transitions
                                      if entry["operation"] == observation["operation"]
                                      and entry["from"] == observation["from"]]

        idempotency_status: str | None = None
        verified_idempotent_replay = False
        inconclusive_idempotent_replay = False
        if observation["operation"] in idempotent_operations:
            idempotency_counts["observations"] += 1
            idempotency_key = observation.get("idempotency_key")
            if idempotency_key is None:
                idempotency_status = "missing-key"
                idempotency_counts["missing_keys"] += 1
                inconclusive += 1
                add_finding(
                    "info", "inconclusive", "workflow-idempotency-key-missing",
                    "An observation for an operation declared idempotent does not include an idempotency key.",
                    "Capture the idempotency key for both the original request and its retry; the key itself is "
                    "not included in the report.",
                    observation, index,
                )
            else:
                # Scope the key to this principal/resource/operation. The raw key is
                # used only in memory and is never copied into findings or reports.
                key = (observation["test_run_id"], resource_id, observation["principal"],
                       observation["operation"], idempotency_key)
                if key not in idempotency_first_use:
                    idempotency_first_use.add(key)
                    idempotency_status = "first-use"
                else:
                    idempotency_counts["replays"] += 1
                    replayed_idempotent_operations.add(observation["operation"])
                    state_diff = observation.get("state_diff")
                    diff_complete = bool(state_diff and state_diff["complete"])
                    changed_paths = state_diff["summary"]["changed_paths"] if state_diff else None
                    # A truncation marker means evidence is incomplete, not that a
                    # resource change was observed. Count only concrete visible diff
                    # entries; otherwise a hidden sensitive-field change could be
                    # misclassified as a confirmed idempotency violation.
                    visible_change = bool(state_diff and any(
                        change["change"] != "truncated" for change in state_diff["changes"]
                    ))
                    observed_change = observation["from"] != observation["to"] or visible_change
                    if observation["outcome"] == "applied" and observed_change:
                        idempotency_status = "violation"
                        idempotency_counts["violations"] += 1
                        confirmed += 1
                        add_finding(
                            "high", "confirmed", "workflow-idempotency-violation",
                            "A repeated operation with the same idempotency key produced another observed "
                            "resource-state change.",
                            "Enforce idempotency for this operation and verify that retries with the same key "
                            "cannot apply an additional state change.",
                            observation, index,
                        )
                    elif (observation["outcome"] in {"applied", "denied"}
                          and observation["from"] == observation["to"]
                          and diff_complete and changed_paths == 0):
                        idempotency_status = "replay-no-observed-change"
                        idempotency_counts["verified_replays"] += 1
                        verified_idempotent_replay = True
                    else:
                        idempotency_status = "inconclusive"
                        idempotency_counts["inconclusive_replays"] += 1
                        inconclusive_idempotent_replay = True

        result_status = "inconclusive"
        if observation["outcome"] == "unknown":
            inconclusive += 1
        elif verified_idempotent_replay:
            # A repeated request that produced no observable state change is not a
            # second workflow transition, even when the original transition is no
            # longer legal from the resource's current state.
            result_status = "idempotent-replay-no-state-change"
        elif inconclusive_idempotent_replay and observation["from"] == observation["to"]:
            result_status = "idempotency-replay-inconclusive"
            inconclusive += 1
            add_finding(
                "info", "inconclusive", "workflow-idempotency-inconclusive",
                "A repeated idempotency key was observed, but complete before/after evidence is unavailable "
                "to determine whether the replay produced another side effect.",
                "Capture a complete privacy-preserving state diff for the resource before and after the replay.",
                observation, index,
            )
        elif observation["outcome"] == "denied":
            if observation["from"] != observation["to"]:
                result_status = "suspected"
                suspected += 1
                add_finding(
                    "warning", "suspected", "denied-operation-changed-state",
                    "The operation was recorded as denied, but the observed resource state changed.",
                    "Verify the resource state from an authoritative read and inspect asynchronous processing or "
                    "inconsistent response handling before treating this as a security issue.",
                    observation, index,
                )
            elif matching_source_role:
                result_status = "unexpected-denial"
                unexpected_denials += 1
                add_finding(
                    "info", "review", "unexpected-workflow-denial",
                    "The policy permits this role and transition, but the observation records a denial.",
                    "Review the API policy and application behavior; this may indicate an incorrect policy or "
                    "an application availability/authorization defect.",
                    observation, index,
                )
            else:
                result_status = "denied-as-expected"
        elif observation["outcome"] == "applied":
            if matching_role:
                result_status = "allowed-transition"
                valid += 1
            else:
                result_status = "confirmed-policy-violation"
                confirmed += 1
                if matching_path:
                    code = "workflow-role-violation"
                    message = "The state transition occurred, but the observed role is not authorized for it."
                elif matching_operation_source:
                    code = "unexpected-workflow-state"
                    message = "The operation changed the resource to a state not permitted by the workflow policy."
                else:
                    code = "workflow-transition-not-allowed"
                    message = "The operation applied a state transition that is not declared in the workflow policy."
                add_finding(
                    "high", "confirmed", code, message,
                    "Enforce the declared workflow transition and role authorization on the server before applying "
                    "the state change.", observation, index,
                )
        event = {
            "observation": index,
            "resource_id": resource_id,
            "principal": observation["principal"],
            **({"test_run_id": observation["test_run_id"]} if observation["test_run_id"] is not None else {}),
            **({"role": observation["roles"][0]} if len(observation["roles"]) == 1 else {}),
            "roles": observation["roles"],
            "operation": observation["operation"],
            "from": observation["from"],
            "to": observation["to"],
            "outcome": observation["outcome"],
            "result": result_status,
            **({"state_diff": observation["state_diff"]} if "state_diff" in observation else {}),
            **({"idempotency_status": idempotency_status} if idempotency_status else {}),
        }
        event_results.append(event)
        previous_by_resource[run_resource] = (observation["to"], index)

    total = len(observations)
    idempotency_counts["operations_without_replays"] = len(
        idempotent_operations - replayed_idempotent_operations)
    return {
        "tool": "API Sentinel Workflow Intelligence",
        "version": 1,
        "policy_summary": {"states": len(states), "transitions": len(transitions)},
        "summary": {
            "observations": total,
            "valid_transitions": valid,
            "confirmed_violations": confirmed,
            "suspected_state_changes": suspected,
            "unexpected_denials": unexpected_denials,
            "inconclusive": inconclusive,
            "idempotency": idempotency_counts,
        },
        "findings": findings,
        "observations": event_results,
        "limitations": [
            "This analysis evaluates only the supplied policy and recorded observations.",
            "It does not contact an API, collect traffic, or prove that the policy itself is complete or correct.",
            "Idempotency replay checks use the supplied key and visible state diff; filtered sensitive fields, "
            "external side effects, and response equivalence are not verified.",
            "Live workflow mode never repeats a write to test idempotency; replay checks require offline observations.",
        ],
    }


def _pointer_segment(value: str) -> str:
    """Escape one JSON Pointer segment (RFC 6901)."""
    return value.replace("~", "~0").replace("/", "~1")


def compare_workflow_policy_documents(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """Compare two validated workflow policy snapshots without using observations.

    Adding a state transition or role grant broadens the declared workflow surface and is
    therefore flagged as a potential security regression. Removing a transition or grant
    is classified as a compatibility break. State and analysis-metadata changes are kept
    distinct so they are not mistaken for access-control findings.
    """
    if not isinstance(current, dict) or not isinstance(baseline, dict):
        raise ValueError("workflow current and baseline snapshots must be objects")

    def policy_snapshot(document: dict[str, Any], label: str):
        # Observations are deliberately excluded: this comparator is about declared
        # policy drift, not historical runtime outcomes. The normal validator still
        # validates every policy field and rejects unknown top-level/transition keys.
        policy = dict(document)
        policy["observations"] = []
        try:
            states, transitions, _observations, idempotent = _validate(policy)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{label} workflow policy is invalid: {exc}") from exc
        state_field = policy.get("state_field")
        return set(states), {
            (item["operation"], item["from"], item["to"]): set(item["roles"])
            for item in transitions
        }, set(idempotent), state_field

    current_states, current_transitions, current_idempotent, current_state_field = policy_snapshot(
        current, "current")
    baseline_states, baseline_transitions, baseline_idempotent, baseline_state_field = policy_snapshot(
        baseline, "baseline")

    changes: list[dict[str, Any]] = []

    def add(change: str, path: str, impact: str, message: str, **context: str) -> None:
        record = {"change": change, "path": path, "impact": impact, "message": message}
        record.update(context)
        changes.append(record)

    for state in sorted(current_states - baseline_states):
        add("state-added", f"/states/{_pointer_segment(state)}", "non-breaking",
            f"Workflow state {state!r} was added to the declared state catalog.", state=state)
    for state in sorted(baseline_states - current_states):
        add("state-removed", f"/states/{_pointer_segment(state)}", "breaking",
            f"Workflow state {state!r} was removed from the declared state catalog.", state=state)

    for transition in sorted(current_transitions.keys() - baseline_transitions.keys()):
        operation, source, target = transition
        base_path = "/transitions/" + "/".join(_pointer_segment(part) for part in transition)
        add("transition-added", base_path, "security-regression",
            "A new workflow state transition is now declared as permitted.",
            operation=operation, **{"from": source, "to": target})
    for transition in sorted(baseline_transitions.keys() - current_transitions.keys()):
        operation, source, target = transition
        base_path = "/transitions/" + "/".join(_pointer_segment(part) for part in transition)
        add("transition-removed", base_path, "breaking",
            "A previously declared workflow state transition was removed.",
            operation=operation, **{"from": source, "to": target})

    for transition in sorted(current_transitions.keys() & baseline_transitions.keys()):
        operation, source, target = transition
        base_path = "/transitions/" + "/".join(_pointer_segment(part) for part in transition)
        current_roles = current_transitions[transition]
        baseline_roles = baseline_transitions[transition]
        for role in sorted(current_roles - baseline_roles):
            add("transition-role-added", f"{base_path}/roles/{_pointer_segment(role)}",
                "security-regression", "A role was newly granted permission for this workflow transition.",
                operation=operation, **{"from": source, "to": target}, role=role)
        for role in sorted(baseline_roles - current_roles):
            add("transition-role-removed", f"{base_path}/roles/{_pointer_segment(role)}",
                "breaking", "A role previously permitted for this workflow transition was removed.",
                operation=operation, **{"from": source, "to": target}, role=role)

    if current_state_field != baseline_state_field:
        add("state-field-changed", "/state_field", "review",
            "The workflow state-field mapping changed and requires integration review.",
            current_state_field=current_state_field or "<unset>",
            baseline_state_field=baseline_state_field or "<unset>")

    for operation in sorted(current_idempotent - baseline_idempotent):
        add("idempotent-operation-added", f"/idempotent_operations/{_pointer_segment(operation)}",
            "review", "An operation was newly declared idempotent; replay-analysis semantics changed.",
            operation=operation)
    for operation in sorted(baseline_idempotent - current_idempotent):
        add("idempotent-operation-removed", f"/idempotent_operations/{_pointer_segment(operation)}",
            "review", "An operation is no longer declared idempotent; replay-analysis semantics changed.",
            operation=operation)

    impact_order = {"security-regression": 0, "breaking": 1, "review": 2, "non-breaking": 3}
    changes.sort(key=lambda item: (impact_order[item["impact"]], item["path"], item["change"]))
    summary = {
        "changes": len(changes),
        "security_regressions": sum(item["impact"] == "security-regression" for item in changes),
        "breaking": sum(item["impact"] == "breaking" for item in changes),
        "review": sum(item["impact"] == "review" for item in changes),
        "non_breaking": sum(item["impact"] == "non-breaking" for item in changes),
    }
    return {
        "tool": "API Sentinel Workflow Policy Drift",
        "version": 1,
        "baseline_summary": {"states": len(baseline_states), "transitions": len(baseline_transitions),
                             "idempotent_operations": len(baseline_idempotent)},
        "current_summary": {"states": len(current_states), "transitions": len(current_transitions),
                            "idempotent_operations": len(current_idempotent)},
        "summary": summary,
        "changes": changes,
        "limitations": [
            "This is an offline comparison of declared workflow policies, not proof of deployed behavior.",
            "New transitions and role grants are potential authorization-surface expansions requiring review.",
            "Observation history and external side effects are not compared by this policy-drift function.",
        ],
    }


def compare_workflow_policy_files(current_path: str, baseline_path: str) -> dict[str, Any]:
    """Load and compare current/baseline workflow policy snapshots from local files."""
    return compare_workflow_policy_documents(
        load_workflow_document(current_path), load_workflow_document(baseline_path))


def analyze_workflow(path: str) -> dict[str, Any]:
    """Load and analyze a workflow policy/observation JSON file."""
    return analyze_workflow_document(load_workflow_document(path))


def validate_live_workflow_policy(document: dict[str, Any]) -> dict[str, Any]:
    """Validate a transition policy for use with stateful scanner observations.

    Live observations are collected only from the stateful scanner's owner-side reads.
    Existing hand-entered observations are rejected so they cannot be mixed with live data.
    Idempotency replay analysis is available only for offline observations that include
    an explicit idempotency key; this live mode never repeats a write to test retries.
    """
    if document.get("observations") not in (None, []):
        raise ValueError("a live workflow policy must not contain pre-recorded observations")
    if document.get("idempotent_operations") not in (None, []):
        raise ValueError("live workflow mode does not replay writes; use --workflow-audit for idempotency observations")
    if "state_field" not in document:
        raise ValueError("a live workflow policy must declare state_field, for example 'status'")
    _validate({**document, "observations": []})
    return {**document, "observations": []}


def extract_workflow_state(resource: Any, state_field: str) -> str | None:
    """Read one scalar state value using a dotted path from an authoritative resource object."""
    current = resource
    for part in state_field.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    if isinstance(current, bool) or current is None or not isinstance(current, (str, int)):
        return None
    value = str(current).strip()
    if not value or len(value) > 128:
        return None
    return value
