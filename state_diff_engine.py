"""Privacy-preserving, bounded before/after resource state comparison.

Only changed JSON paths and value types are emitted. Raw values are never copied into
state-diff evidence, and common credential/PII fields are excluded by field name.
"""
from __future__ import annotations

import re
from typing import Any

MAX_DIFF_DEPTH = 8
MAX_DIFF_NODES = 4096
MAX_DIFF_CHANGES = 128
MAX_PATH_LENGTH = 512

_SENSITIVE_FIELD = re.compile(
    r"password|passwd|secret|token|authorization|cookie|credential|api.?key|private.?key|"
    r"access.?key|email|phone|mobile|address|ssn|social.?security|birth.?date|date.?of.?birth|dob|"
    r"credit.?card|card.?number|iban|account.?number|national.?id|national.?identifier|passport|"
    r"tax.?id|taxpayer.?identification|tax.?identification|routing.?number|bank.?account|"
    r"biometric|signature|medical.?record|health.?record|patient.?id|patient.?name|"
    r"driver.?licen[cs]e|licen[cs]e.?number|swift.?code|bic.?code",
    re.IGNORECASE,
)


_DIFF_VALUE_TYPES = {
    "missing", "null", "boolean", "integer", "number", "string",
    "object", "array", "unsupported",
}
_DIFF_CHANGE_KINDS = {
    "added", "removed", "modified", "type_changed", "resource_added",
    "resource_removed", "truncated",
}


def is_safe_diff_path(path: Any) -> bool:
    """Validate a bounded JSON Pointer and exclude secret/PII-like path segments.

    Workflow documents and imported analyzer reports are untrusted inputs. They
    must pass the same path privacy rules as diffs generated in-process, otherwise
    a caller could inject sensitive field names into an otherwise value-free report.
    """
    if (not isinstance(path, str) or not path.startswith("/")
            or len(path) > MAX_PATH_LENGTH
            or any(ord(char) < 32 for char in path)):
        return False
    # RFC 6901 permits only ~0 and ~1 escapes. Reject malformed escapes instead
    # of interpreting ambiguous or deliberately disguised path segments.
    if re.search(r"~(?![01])", path):
        return False
    segments = path.split("/")[1:]
    decoded = [segment.replace("~1", "/").replace("~0", "~") for segment in segments]
    return not any(_SENSITIVE_FIELD.search(segment) for segment in decoded)


def is_consistent_diff_completeness(complete: Any, changes: Any) -> bool:
    """Require truncation markers to agree with the collection completeness flag.

    The generator emits an explicit marker for incomplete diffs whenever there is
    room. At the hard change cap (128), the marker may be omitted because no slot
    remains. A complete diff must never contain a truncation marker.
    """
    if not isinstance(complete, bool) or not isinstance(changes, list):
        return False
    has_marker = any(
        isinstance(item, dict) and item.get("change") == "truncated"
        for item in changes
    )
    if complete:
        return not has_marker
    return has_marker or len(changes) >= MAX_DIFF_CHANGES


def is_consistent_diff_change(change: Any) -> bool:
    """Validate the relationship between a diff kind and its before/after types.

    This check is shared by the workflow input validator and the central report
    boundary. Shape/count validation alone is insufficient: an untrusted report
    could otherwise label a type change as a same-type modification or claim a
    resource was added while the before type is present.
    """
    if not isinstance(change, dict):
        return False
    kind = change.get("change")
    before_type = change.get("before_type")
    after_type = change.get("after_type")
    path = change.get("path")
    if (not isinstance(kind, str) or kind not in _DIFF_CHANGE_KINDS
            or not isinstance(before_type, str) or before_type not in _DIFF_VALUE_TYPES
            or not isinstance(after_type, str) or after_type not in _DIFF_VALUE_TYPES
            or not isinstance(path, str)):
        return False
    if kind == "added":
        return before_type == "missing" and after_type != "missing"
    if kind == "removed":
        return before_type != "missing" and after_type == "missing"
    if kind == "modified":
        return before_type == after_type and before_type != "missing"
    if kind == "type_changed":
        return (before_type != "missing" and after_type != "missing"
                and before_type != after_type)
    if kind == "resource_added":
        return path == "/" and before_type == "missing" and after_type != "missing"
    if kind == "resource_removed":
        return path == "/" and before_type != "missing" and after_type == "missing"
    # Truncation is a completeness marker, not a semantic change classification.
    return True


def _kind(value: Any) -> str:
    if value is _MISSING:
        return "missing"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    return "unsupported"


class _Missing:
    pass


_MISSING = _Missing()
_UNKNOWN = object()
_INFER_PRESENCE = object()


def _pointer(path: tuple[str, ...]) -> str:
    if not path:
        return "/"
    return "/" + "/".join(part.replace("~", "~0").replace("/", "~1") for part in path)


def _bounded_equal(left: Any, right: Any, depth: int = 0, budget: list[int] | None = None) -> tuple[bool, bool]:
    """Compare JSON values without allowing unbounded recursive equality checks."""
    if budget is None:
        budget = [0]
    budget[0] += 1
    if budget[0] > MAX_DIFF_NODES or depth >= MAX_DIFF_DEPTH:
        return False, False
    if type(left) is not type(right):
        return False, True
    if isinstance(left, dict):
        if left.keys() != right.keys():
            return False, True
        for key in left:
            equal, complete = _bounded_equal(left[key], right[key], depth + 1, budget)
            if not complete or not equal:
                return equal, complete
        return True, True
    if isinstance(left, list):
        if len(left) != len(right):
            return False, True
        for old_item, new_item in zip(left, right):
            equal, complete = _bounded_equal(old_item, new_item, depth + 1, budget)
            if not complete or not equal:
                return equal, complete
        return True, True
    return left == right, True


def diff_resource_state(
    before: Any,
    after: Any,
    *,
    before_present: bool | None | object = _INFER_PRESENCE,
    after_present: bool | None | object = _INFER_PRESENCE,
) -> dict[str, Any]:
    """Return a bounded summary of changed paths without exposing field values.

    ``before_present`` and ``after_present`` distinguish a JSON ``null`` value from a
    resource that is absent. Pass ``None`` when the corresponding read could not
    establish presence; the result is then incomplete instead of inventing an add or
    removal. The omitted defaults preserve the legacy convention that Python ``None``
    means an absent resource.

    Objects are compared recursively. Arrays are treated as one value to avoid unstable
    index-based evidence when list ordering changes. Secret/PII-like field names are skipped.
    """
    if before_present is _INFER_PRESENCE:
        before_present = before is not None
    if after_present is _INFER_PRESENCE:
        after_present = after is not None
    if before_present is not None and not isinstance(before_present, bool):
        raise ValueError("before_present must be true, false, or None for unknown")
    if after_present is not None and not isinstance(after_present, bool):
        raise ValueError("after_present must be true, false, or None for unknown")

    changes: list[dict[str, str]] = []
    counts = {"added": 0, "removed": 0, "modified": 0, "type_changed": 0}
    visited = 0
    complete = True
    hidden_change = False

    def add(path: tuple[str, ...], kind: str, old: Any, new: Any) -> None:
        nonlocal complete
        if len(changes) >= MAX_DIFF_CHANGES:
            complete = False
            return
        rendered = _pointer(path)
        if len(rendered) > MAX_PATH_LENGTH:
            complete = False
            return
        change = {
            "path": rendered,
            "change": kind,
            "before_type": _kind(old),
            "after_type": _kind(new),
        }
        changes.append(change)
        if kind in counts:
            counts[kind] += 1

    def walk(old: Any, new: Any, path: tuple[str, ...], depth: int) -> None:
        nonlocal visited, complete, hidden_change
        if not complete:
            return
        visited += 1
        if visited > MAX_DIFF_NODES:
            complete = False
            return
        if old is new:
            return
        if isinstance(old, dict) and isinstance(new, dict):
            if depth >= MAX_DIFF_DEPTH:
                add(path, "truncated", old, new)
                complete = False
                return
            keys = sorted(set(old) | set(new), key=lambda item: str(item))
            for key in keys:
                if not isinstance(key, str):
                    complete = False
                    break
                if _SENSITIVE_FIELD.search(key):
                    # Sensitive values and paths must stay out of evidence. However,
                    # silently skipping a changed field must not make the overall
                    # comparison look complete (for example, during idempotency
                    # replay verification). Compare only to determine completeness.
                    if key not in old or key not in new:
                        hidden_change = True
                    else:
                        equal, comparable = _bounded_equal(old[key], new[key])
                        if not comparable or not equal:
                            hidden_change = True
                    continue
                child_path = path + (key,)
                if key not in old:
                    add(child_path, "added", _MISSING, new[key])
                elif key not in new:
                    add(child_path, "removed", old[key], _MISSING)
                else:
                    walk(old[key], new[key], child_path, depth + 1)
                if not complete:
                    break
            return
        old_kind, new_kind = _kind(old), _kind(new)
        if isinstance(old, list) and isinstance(new, list):
            equal, comparable = _bounded_equal(old, new)
            if equal:
                return
            if not comparable:
                add(path, "truncated", old, new)
                complete = False
                return
        elif old_kind == new_kind and old_kind not in {"object", "array"} and old == new:
            return
        if depth >= MAX_DIFF_DEPTH:
            add(path, "truncated", old, new)
            complete = False
            return
        add(path, "type_changed" if old_kind != new_kind else "modified", old, new)

    if before_present is None or after_present is None:
        # An unavailable/failed read is not evidence that the resource was added or
        # removed. Preserve only the known side's JSON type and mark the comparison
        # incomplete; never copy an error response body into the state diff.
        old_value = before if before_present is True else _MISSING if before_present is False else _UNKNOWN
        new_value = after if after_present is True else _MISSING if after_present is False else _UNKNOWN
        add((), "truncated", old_value, new_value)
        complete = False
    elif not before_present and not after_present:
        # Both snapshots establish that the resource is absent.
        pass
    elif not before_present:
        add((), "resource_added", _MISSING, after)
    elif not after_present:
        add((), "resource_removed", before, _MISSING)
    else:
        # Both snapshots establish resource presence. JSON null is now compared as
        # a real value rather than being confused with absence.
        walk(before, after, (), 0)

    if visited > MAX_DIFF_NODES or hidden_change:
        complete = False
    if (not complete and len(changes) < MAX_DIFF_CHANGES
            and not any(change["change"] == "truncated" for change in changes)):
        changes.append({
            "path": "/",
            "change": "truncated",
            "before_type": _kind(before) if before_present is not None else "unsupported",
            "after_type": _kind(after) if after_present is not None else "unsupported",
        })

    return {
        "complete": complete,
        "summary": {
            "changed_paths": len(changes),
            "added": counts["added"],
            "removed": counts["removed"],
            "modified": counts["modified"],
            "type_changed": counts["type_changed"],
            "truncated": not complete,
        },
        "changes": changes,
    }
