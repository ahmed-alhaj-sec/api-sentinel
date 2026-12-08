"""Heuristic OpenAPI resource and ownership-context graph inference.

The graph is metadata for review only. Path nesting and property names do not
establish application ownership or authorization policy.
"""
from __future__ import annotations

from typing import Any

DEFAULT_OWNERSHIP_FIELD_HINTS = frozenset({
    "user_id", "owner_id", "account_id", "customer_id", "created_by",
    "author_id", "tenant_id",
})


def _json_pointer(root: Any, pointer: str) -> Any:
    current = root
    if not isinstance(pointer, str) or not pointer.startswith("#/"):
        return None
    for raw_part in pointer[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current


def _resolve_local_ref(doc: dict[str, Any], node: Any) -> Any:
    current = node
    seen: set[str] = set()
    for _ in range(32):
        if not isinstance(current, dict) or not isinstance(current.get("$ref"), str):
            return current
        ref = current["$ref"]
        if not ref.startswith("#/") or ref in seen:
            return current
        seen.add(ref)
        resolved = _json_pointer(doc, ref)
        if resolved is None:
            return current
        current = resolved
    return current


def _singular(word: str) -> str:
    if word.endswith("ies") and len(word) > 3:
        return word[:-3] + "y"
    if word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


def _response_schemas(doc: dict[str, Any], operation: dict[str, Any]) -> list[dict[str, Any]]:
    responses = operation.get("responses", {}) if isinstance(operation, dict) else {}
    if not isinstance(responses, dict):
        return []

    # Prefer concrete successful responses in numeric order, then the 2XX range,
    # and finally default. This avoids missing ownership fields documented only
    # on 202/206/etc. while still choosing a deterministic representative schema.
    ordered: list[tuple[int, str, Any]] = []
    for code, response in responses.items():
        code_text = str(code)
        if code_text.isdigit() and 200 <= int(code_text) <= 299:
            ordered.append((int(code_text), code_text, response))
    ordered.sort(key=lambda item: (item[0], item[1]))
    candidates = [entry[2] for entry in ordered]
    for special in ("2XX", "2xx", "default"):
        if special in responses:
            candidates.append(responses[special])

    schemas: list[dict[str, Any]] = []
    seen: set[int] = set()
    for raw_response in candidates:
        response = _resolve_local_ref(doc, raw_response)
        if not isinstance(response, dict):
            continue
        content = response.get("content", {})
        if not isinstance(content, dict):
            continue
        for media in content.values():
            if not isinstance(media, dict) or "schema" not in media:
                continue
            schema = _resolve_local_ref(doc, media["schema"])
            if isinstance(schema, dict) and id(schema) not in seen:
                seen.add(id(schema))
                schemas.append(schema)
    return schemas


def _top_level_properties(doc: dict[str, Any], schema: Any) -> set[str]:
    """Collect top-level property names through refs and schema composition."""
    found: set[str] = set()
    visited: set[int] = set()

    def visit(node: Any, depth: int = 0) -> None:
        if depth > 32 or not isinstance(node, dict):
            return
        resolved = _resolve_local_ref(doc, node)
        if not isinstance(resolved, dict):
            return
        marker = id(resolved)
        if marker in visited:
            return
        visited.add(marker)
        props = resolved.get("properties")
        if isinstance(props, dict):
            found.update(name for name in props if isinstance(name, str))
        # Composition describes the same schema level. Nested property schemas
        # are deliberately not traversed, so child fields aren't misattributed
        # as direct resource ownership fields.
        for key in ("allOf", "oneOf", "anyOf"):
            alternatives = resolved.get(key)
            if isinstance(alternatives, list):
                for child in alternatives:
                    visit(child, depth + 1)

    visit(schema)
    return found


def infer_resource_graph(doc: dict[str, Any]) -> dict[str, Any]:
    """Infer resource types and ownership relationships from an OpenAPI document.

    Only an identifier parameter immediately following the final collection
    segment is recorded as this resource's own ID parameter. Earlier path
    parameters describe parent/tenant context. The nearest distinct parent is
    marked ``owns`` for legacy output compatibility; more distant ancestors
    are ``scoped_by``. Each edge also carries path-local response-field
    corroboration. Even a matching field is only an ownership candidate, never
    verified ownership or authorization policy.
    """
    if not isinstance(doc, dict):
        raise ValueError("OpenAPI document must be an object")
    paths = doc.get("paths", {})
    if not isinstance(paths, dict):
        return {"resources": {}, "relationships": []}

    resources: dict[str, dict[str, Any]] = {}
    edge_evidence: dict[tuple[str, str, str, str], dict[str, bool]] = {}

    for path, item in paths.items():
        if not isinstance(path, str) or not isinstance(item, dict):
            continue
        segments = [segment for segment in path.split("/") if segment]
        collection_indices = [index for index, segment in enumerate(segments)
                              if not (segment.startswith("{") and segment.endswith("}"))]
        if not collection_indices:
            continue
        resource_index = collection_indices[-1]
        name = _singular(segments[resource_index]).capitalize()
        res = resources.setdefault(name, {"paths": [], "id_params": set(), "owner_fields": set()})
        res["paths"].append(path)

        if resource_index + 1 < len(segments):
            candidate = segments[resource_index + 1]
            if (candidate.startswith("{") and candidate.endswith("}")
                    and len(candidate) > 2 and "{" not in candidate[1:-1]
                    and "}" not in candidate[1:-1]):
                res["id_params"].add(candidate[1:-1])

        parent_candidates: list[tuple[str, str]] = []
        for index, segment in enumerate(segments):
            if not (segment.startswith("{") and segment.endswith("}")
                    and len(segment) > 2 and "{" not in segment[1:-1]
                    and "}" not in segment[1:-1]):
                continue
            prior_collections = [segments[j] for j in range(index)
                                 if not (segments[j].startswith("{") and segments[j].endswith("}"))]
            if not prior_collections:
                continue
            parent = _singular(prior_collections[-1]).capitalize()
            if parent != name:
                parent_candidates.append((parent, segment[1:-1]))

        unique_parents: list[tuple[str, str]] = []
        seen_parents: set[str] = set()
        for parent, via in reversed(parent_candidates):
            if parent not in seen_parents:
                unique_parents.append((parent, via))
                seen_parents.add(parent)
        path_response_properties: set[str] = set()
        for method, operation in item.items():
            if str(method).lower() not in {"get", "post", "put", "patch", "delete"}:
                continue
            schemas = _response_schemas(doc, operation if isinstance(operation, dict) else {})
            own_id_params_lower = {param.lower() for param in res["id_params"]}
            for schema in schemas:
                response_properties = _top_level_properties(doc, schema)
                path_response_properties.update(response_properties)
                for prop in response_properties:
                    normalized = prop.lower()
                    if (normalized in DEFAULT_OWNERSHIP_FIELD_HINTS
                            or (normalized.endswith("_id") and normalized not in own_id_params_lower)):
                        res["owner_fields"].add(prop)

        # Keep corroboration per path. Resource-level owner_fields are an
        # aggregate across operations/routes and must never corroborate a
        # different nested route merely because the resource type is shared.
        for index, (parent, via) in enumerate(unique_parents):
            relation = "owns" if index == 0 else "scoped_by"
            key = (parent, name, via, relation)
            evidence = edge_evidence.setdefault(key, {})
            evidence[path] = via in path_response_properties

    for res in resources.values():
        res["paths"] = sorted(set(res["paths"]))
        res["id_params"] = sorted(res["id_params"])
        res["owner_fields"] = sorted(res["owner_fields"])

    edges = []
    for (parent, child, via, relation), path_matches in sorted(edge_evidence.items()):
        path_evidence = [
            {
                "path": route,
                "response_field_match": matched,
                **({"matched_field": via} if matched else {}),
            }
            for route, matched in sorted(path_matches.items())
        ]
        edges.append({
            "from": parent,
            "to": child,
            "via": via,
            "relation": relation,
            "path_evidence": path_evidence,
            "ownership_candidate": relation == "owns" and any(path_matches.values()),
            "ownership_verified": False,
        })
    return {"resources": resources, "relationships": edges}


def format_graph(graph: dict[str, Any]) -> str:
    lines = ["Resource graph (heuristic, derived from OpenAPI -- verify before relying on it):", ""]
    resources = graph.get("resources", {}) if isinstance(graph, dict) else {}
    for name, info in sorted(resources.items()):
        owner_fields = info.get("owner_fields", [])
        owner_bit = f"  owner fields: {', '.join(owner_fields)}" if owner_fields else ""
        id_bit = ", ".join(info.get("id_params", [])) or "-"
        lines.append(f"  {name:12} paths={len(info.get('paths', [])):<3} id_params={id_bit}{owner_bit}")
    relationships = graph.get("relationships", []) if isinstance(graph, dict) else []
    if relationships:
        lines.extend(["", "Relationships:"])
        for edge in relationships:
            matches = [item for item in edge.get("path_evidence", [])
                       if isinstance(item, dict) and item.get("response_field_match") is True]
            evidence = (f"response-field match on {len(matches)} path(s); ownership unverified"
                        if matches else "nested-path context only; ownership not established")
            lines.append(f"  {edge['from']} --{edge['relation']}--> {edge['to']}  "
                         f"(via {edge['via']}; {evidence})")
    return "\n".join(lines)
