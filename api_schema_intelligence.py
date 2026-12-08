"""Offline OpenAPI/Swagger structural, security-posture and compatibility analysis."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from resource_graph import infer_resource_graph

MAX_SCHEMA_BYTES = 16 * 1024 * 1024
_HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
_PATH_PARAM = re.compile(r"\{([^{}]+)\}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r} in API schema")
        result[key] = value
    return result


def load_schema(path: str) -> dict[str, Any]:
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_SCHEMA_BYTES + 1)
    if len(raw) > MAX_SCHEMA_BYTES:
        raise ValueError(f"schema exceeds the {MAX_SCHEMA_BYTES}-byte analysis limit")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"schema must be valid UTF-8 JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError("schema root must be a JSON object")
    if not (isinstance(doc.get("openapi"), str) or isinstance(doc.get("swagger"), str)):
        raise ValueError("input is not an OpenAPI or Swagger JSON document")
    return doc


def _json_pointer(root: Any, pointer: str) -> Any:
    current = root
    for part in pointer.lstrip("#/").split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current


def _operations(doc: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    result = {}
    paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
    for path, item in paths.items():
        item = _resolve_local_ref(item, doc)
        if not isinstance(item, dict):
            continue
        for method, operation in item.items():
            if str(method).lower() in _HTTP_METHODS and isinstance(operation, dict):
                result[(str(path), str(method).lower())] = operation
    return result


def _resolve_local_ref(node: Any, root: dict[str, Any]) -> Any:
    current = node
    seen: set[str] = set()
    for _ in range(16):
        if not isinstance(current, dict) or not isinstance(current.get("$ref"), str):
            return current
        ref = current["$ref"]
        if not ref.startswith("#/") or ref in seen:
            return current
        seen.add(ref)
        current = _json_pointer(root, ref)
        if current is None:
            return node
    return current


def _parameter_map(item: Any, operation: Any, root: dict[str, Any] | None = None) -> dict[tuple[str, str], dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for source in (item, operation):
        for param in source.get("parameters", []) if isinstance(source, dict) else []:
            if root is not None:
                param = _resolve_local_ref(param, root)
            if isinstance(param, dict) and isinstance(param.get("name"), str) and isinstance(param.get("in"), str):
                merged[(param["in"], param["name"])] = param
    return merged


def _schema_findings(doc: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def add(severity: str, code: str, pointer: str, message: str, recommendation: str) -> None:
        findings.append({"severity": severity, "code": code, "pointer": pointer,
                         "message": message, "recommendation": recommendation})

    version = doc.get("openapi") or doc.get("swagger")
    is_v2 = str(version).startswith("2.")
    if is_v2 and version != "2.0":
        add("warning", "swagger-version", "/swagger", f"Swagger version {version!r} is not the commonly supported 2.0 value.", "Confirm the document version and validator compatibility.")
    elif not is_v2 and not str(version).startswith("3."):
        add("error", "unsupported-openapi-version", "/openapi", f"Unsupported OpenAPI version {version!r}.", "Use a supported OpenAPI 3.x or Swagger 2.0 document.")
    info = doc.get("info")
    if not isinstance(info, dict) or not info.get("title") or not info.get("version"):
        add("warning", "incomplete-api-metadata", "/info", "API info should include both title and version.", "Add info.title and info.version for traceable API releases.")
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        add("error", "invalid-paths", "/paths", "OpenAPI paths must be an object.", "Provide a paths object, even when it is empty.")
        paths = {}
    global_security = doc.get("security")
    if "security" in doc and not isinstance(global_security, list):
        add("error", "invalid-security-requirement", "/security", "Top-level security must be an array of Security Requirement Objects.", "Use an array of named security requirements or remove the invalid field.")
    schemes = (doc.get("securityDefinitions") if is_v2 else
               (doc.get("components", {}).get("securitySchemes", {}) if isinstance(doc.get("components"), dict) else {}))
    schemes = schemes if isinstance(schemes, dict) else {}
    seen_operation_ids: dict[str, str] = {}
    all_refs: list[tuple[str, str]] = []

    def collect_refs(node: Any, pointer: str = "") -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                all_refs.append((pointer + "/$ref", ref))
            for key, value in node.items():
                collect_refs(value, pointer + "/" + str(key).replace("~", "~0").replace("/", "~1"))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                collect_refs(value, pointer + f"/{index}")

    collect_refs(doc)
    for pointer, ref in all_refs:
        if ref.startswith("#/"):
            if _json_pointer(doc, ref) is None:
                add("error", "unresolved-local-reference", pointer, f"Local reference {ref!r} does not resolve.", "Fix the JSON Pointer or define the referenced component.")
        elif ref.startswith("#"):
            add("warning", "unsupported-reference-form", pointer, f"Reference form {ref!r} is not a supported local JSON Pointer.", "Use a valid local JSON Pointer or validate external references in a controlled build step.")
        else:
            add("info", "external-reference-not-fetched", pointer, "External $ref was not fetched; this analysis is offline.", "Resolve and validate external references in your trusted build pipeline.")

    for path, item in paths.items():
        item = _resolve_local_ref(item, doc)
        path_pointer = "/paths/" + str(path).replace("~", "~0").replace("/", "~1")
        if not isinstance(path, str) or not path.startswith("/"):
            add("error", "invalid-path-template", path_pointer, "Path keys must begin with '/'.", "Correct the OpenAPI path key.")
        if not isinstance(item, dict):
            add("error", "invalid-path-item", path_pointer, "Path item must be an object.", "Provide an object containing path-level parameters and operations.")
            continue
        for method, operation in item.items():
            method_l = str(method).lower()
            if method_l not in _HTTP_METHODS:
                continue
            op_pointer = path_pointer + "/" + method_l
            if not isinstance(operation, dict):
                add("error", "invalid-operation", op_pointer, "Operation must be an object.", "Replace this value with an OpenAPI operation object.")
                continue
            operation_id = operation.get("operationId")
            if operation_id is not None and not isinstance(operation_id, str):
                add("error", "invalid-operation-id", op_pointer + "/operationId", "operationId must be a string.", "Provide a stable, unique string operationId.")
            elif operation_id:
                if operation_id in seen_operation_ids:
                    add("error", "duplicate-operation-id", op_pointer + "/operationId", f"operationId {operation_id!r} is also used at {seen_operation_ids[operation_id]}.", "Make operationId values unique across the API.")
                else:
                    seen_operation_ids[operation_id] = op_pointer
            path_params = set(_PATH_PARAM.findall(str(path)))
            params = _parameter_map(item, operation, doc)
            declared_path_params = {name for (where, name) in params if where == "path"}
            for missing in sorted(path_params - declared_path_params):
                add("error", "undeclared-path-parameter", op_pointer, f"Path parameter {missing!r} is not declared by the path item or operation.", "Declare every template parameter with in='path' and required=true.")
            for (where, name), param in params.items():
                if where == "path" and param.get("required") is not True:
                    add("error", "optional-path-parameter", op_pointer + "/parameters", f"Path parameter {name!r} must set required=true.", "Set required=true for every path parameter.")
            response_map = operation.get("responses")
            if not isinstance(response_map, dict) or not response_map:
                add("error", "missing-responses", op_pointer + "/responses", "Operation must define at least one response.", "Document at least one expected response status and its meaning.")
            else:
                for response_code, response in response_map.items():
                    if not isinstance(response, dict):
                        add("error", "invalid-response-object", op_pointer + "/responses/" + str(response_code),
                            f"Response {response_code!r} must be an object or a valid Response Object reference.",
                            "Provide a response object with at least a description or a valid $ref.")
            if not isinstance(global_security, list) and not isinstance(operation.get("security"), list):
                add("info", "security-not-declared", op_pointer, "No security requirement is declared globally or for this operation; the endpoint may intentionally be public.", "Confirm that public access is intentional; otherwise define an appropriate security requirement.")
            effective_security = operation.get("security", global_security)
            if "security" in operation and not isinstance(operation.get("security"), list):
                add("error", "invalid-security-requirement", op_pointer + "/security", "Operation security must be an array of Security Requirement Objects.", "Use an array of named security requirements or remove the invalid field.")
            if isinstance(effective_security, list):
                if not effective_security:
                    add("info", "explicitly-public-operation", op_pointer + "/security",
                        "An empty security requirement explicitly makes this operation public, overriding inherited security.",
                        "Confirm that public access is intentional.")
                for requirement in effective_security:
                    if not isinstance(requirement, dict):
                        add("error", "invalid-security-requirement", op_pointer + "/security", "Each security requirement must be an object.", "Provide objects whose keys are defined security scheme names.")
                        continue
                    for scheme_name in requirement:
                        if scheme_name not in schemes:
                            add("error", "unknown-security-scheme", op_pointer + "/security", f"Security requirement references undefined scheme {scheme_name!r}.", "Define the security scheme or correct the requirement name.")
            if operation.get("deprecated") is True:
                add("info", "deprecated-operation", op_pointer, "Operation is marked deprecated.", "Document a replacement and retirement timeline.")
    if not paths:
        add("warning", "empty-api-paths", "/paths", "No API paths were found.", "Confirm that this is an intentional component-only or schema fragment.")

    # Flag weakly constrained user-controlled values as review items, never as vulnerabilities.
    schema_roots = []
    if is_v2:
        definitions = doc.get("definitions", {})
        schema_roots = [("/definitions/" + str(name), schema) for name, schema in definitions.items()] if isinstance(definitions, dict) else []
    else:
        components = doc.get("components", {})
        definitions = components.get("schemas", {}) if isinstance(components, dict) else {}
        schema_roots = [("/components/schemas/" + str(name), schema) for name, schema in definitions.items()] if isinstance(definitions, dict) else []

    def inspect_schema(node: Any, pointer: str) -> None:
        if not isinstance(node, dict):
            return
        props = node.get("properties")
        if isinstance(props, dict):
            for name, child in props.items():
                child_pointer = pointer + "/properties/" + str(name)
                if re.search(r"(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|ssn)", str(name), re.I):
                    add("info", "potential-sensitive-property", child_pointer, f"Property {name!r} has a potentially sensitive name; schema declaration alone does not prove that it is exposed.", "Check response usage, field-level authorization, masking and data-minimization requirements.")
                inspect_schema(child, child_pointer)
        if node.get("type") == "string" and "maxLength" not in node and "enum" not in node:
            add("info", "unbounded-string", pointer, "String schema has no maxLength or enum constraint.", "Add a suitable maximum length where the API contract permits it.")
        if node.get("type") == "array" and "maxItems" not in node:
            add("info", "unbounded-array", pointer, "Array schema has no maxItems constraint.", "Add a suitable maximum item count where the API contract permits it.")
        for key in ("items", "allOf", "oneOf", "anyOf", "not", "additionalProperties"):
            value = node.get(key)
            if isinstance(value, dict):
                inspect_schema(value, pointer + "/" + key)
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    inspect_schema(child, pointer + f"/{key}/{index}")

    for pointer, schema in schema_roots:
        inspect_schema(schema, pointer)
    return findings


def _operation_signature(op: dict[str, Any], path_item: dict[str, Any], root: dict[str, Any] | None = None) -> dict[str, Any]:
    params = _parameter_map(path_item, op, root)
    body_parameter_present = any(where == "body" for (where, _name) in params)
    body_parameter_required = any(where == "body" and param.get("required") is True
                                   for (where, _name), param in params.items())
    request_body = _resolve_local_ref(op.get("requestBody"), root) if root is not None else op.get("requestBody")
    request_body_required = (request_body.get("required") is True
                             if isinstance(request_body, dict) else body_parameter_required)
    return {
        "parameters": {f"{where}:{name}": {
                            "required": bool(p.get("required")),
                            "schema": (p.get("schema") if isinstance(p.get("schema"), dict) else
                                       {key: p[key] for key in ("type", "format", "enum", "minimum", "maximum",
                                                                "minLength", "maxLength") if key in p})}
                       for (where, name), p in sorted(params.items())},
        "responses": sorted(str(x) for x in (op.get("responses", {}) or {})),
        "request_body_present": isinstance(op.get("requestBody"), dict) or body_parameter_present,
        "request_body_required": request_body_required,
    }


def _component_schemas(doc: dict[str, Any]) -> tuple[dict[str, Any], str]:
    if isinstance(doc.get("components"), dict):
        schemas = doc["components"].get("schemas", {})
        base = "#/components/schemas"
    else:
        schemas = doc.get("definitions", {})
        base = "#/definitions"
    return (schemas if isinstance(schemas, dict) else {}), base


def _security_requirements(doc: dict[str, Any], operation: dict[str, Any]) -> list[dict[str, tuple[str, ...]]] | None:
    raw = operation.get("security", doc.get("security"))
    if not isinstance(raw, list):
        return None
    normalized: list[dict[str, tuple[str, ...]]] = []
    for item in raw:
        if not isinstance(item, dict):
            return None
        normalized.append({str(name): tuple(sorted(scopes))
                           for name, scopes in item.items()
                           if isinstance(scopes, list) and all(isinstance(scope, str) for scope in scopes)})
        if len(normalized[-1]) != len(item):
            return None
    return normalized


def _requirement_is_subset(candidate: dict[str, tuple[str, ...]],
                           reference: dict[str, tuple[str, ...]]) -> bool:
    """Whether candidate requires no more schemes/scopes than reference."""
    for scheme, scopes in candidate.items():
        if scheme not in reference or not set(scopes).issubset(reference[scheme]):
            return False
    return True


def _security_weakened(old: list[dict[str, tuple[str, ...]]] | None,
                        new: list[dict[str, tuple[str, ...]]] | None) -> bool:
    # An undeclared security requirement in the new contract means no requirement is applied.
    # An undeclared baseline remains ambiguous, so it is not treated as a regression.
    if old is None or not old or any(not requirement for requirement in old):
        return False
    if new is None or not new or any(not requirement for requirement in new):
        return True  # missing, explicit [] or an empty alternative means no security requirement
    return any(_requirement_is_subset(candidate, reference) and candidate != reference
               for candidate in new for reference in old)


def _security_strengthened(old: list[dict[str, tuple[str, ...]]] | None,
                           new: list[dict[str, tuple[str, ...]]] | None) -> bool:
    if old is None or new is None or not new:
        return False
    if not old:
        return True
    return any(_requirement_is_subset(candidate, reference) and candidate != reference
               for candidate in old for reference in new)


def _schema_type(node: Any) -> Any:
    return node.get("type") if isinstance(node, dict) else None


def _pointer_escape(value: Any) -> str:
    return str(value).replace("~", "~0").replace("/", "~1")


def _compare_schema_node(old: Any, new: Any, pointer: str, changes: list[dict[str, Any]],
                         old_root: dict[str, Any], new_root: dict[str, Any], depth: int = 0) -> None:
    """Compare schema contracts recursively; never include schema sample/property values in reports."""
    if depth > 32 or not isinstance(old, dict) or not isinstance(new, dict):
        return
    old = _resolve_local_ref(old, old_root)
    new = _resolve_local_ref(new, new_root)
    if not isinstance(old, dict) or not isinstance(new, dict):
        return

    def add(change: str, impact: str, message: str) -> None:
        changes.append({"change": change, "impact": impact, "path": pointer,
                        "method": "SCHEMA", "message": message})

    old_type, new_type = _schema_type(old), _schema_type(new)
    if old_type != new_type and old_type is not None and new_type is not None:
        add("schema-type-changed", "breaking",
            f"Schema type changed from {old_type!r} to {new_type!r}.")

    for flag, change, message in (
        ("readOnly", "schema-read-only-removed", "A read-only property is no longer marked read-only."),
        ("writeOnly", "schema-write-only-removed", "A write-only property is no longer marked write-only."),
    ):
        if old.get(flag) is True and new.get(flag) is not True:
            add(change, "security-regression", message)
        elif old.get(flag) is not True and new.get(flag) is True:
            add("schema-access-restriction-added", "review", f"Schema property is newly marked {flag}.")

    if old.get("x-sensitive") is True and new.get("x-sensitive") is not True:
        add("schema-sensitive-marker-removed", "security-regression",
            "A property marked x-sensitive is no longer marked sensitive.")
    elif old.get("x-sensitive") is not True and new.get("x-sensitive") is True:
        add("schema-sensitive-marker-added", "review", "A property is newly marked x-sensitive.")

    classification_rank = {"public": 0, "internal": 1, "personal": 2, "sensitive": 3, "secret": 4}
    old_class, new_class = old.get("x-data-classification"), new.get("x-data-classification")
    if old_class in classification_rank and new_class in classification_rank and old_class != new_class:
        impact = "security-regression" if classification_rank[new_class] < classification_rank[old_class] else "review"
        add("schema-data-classification-changed", impact,
            f"Data classification changed from {old_class!r} to {new_class!r}.")

    if old.get("format") != new.get("format") and old.get("format") is not None and new.get("format") is not None:
        add("schema-format-changed", "review", "Schema format changed; verify client and server compatibility.")

    old_enum, new_enum = old.get("enum"), new.get("enum")
    if isinstance(old_enum, list) and isinstance(new_enum, list):
        try:
            removed = any(value not in new_enum for value in old_enum)
            added = any(value not in old_enum for value in new_enum)
        except Exception:
            removed = added = False
        if removed:
            add("schema-enum-values-removed", "breaking", "One or more previously allowed enum values were removed.")
        if added:
            add("schema-enum-values-added", "non-breaking", "One or more allowed enum values were added.")

    # Constraints becoming stricter can reject requests or responses that were previously valid.
    tighter_when_increases = {"minimum", "minLength", "minItems", "minProperties"}
    tighter_when_decreases = {"maximum", "maxLength", "maxItems", "maxProperties"}
    for key in sorted(tighter_when_increases | tighter_when_decreases):
        before, after = old.get(key), new.get(key)
        if (isinstance(before, (int, float)) and not isinstance(before, bool)
                and isinstance(after, (int, float)) and not isinstance(after, bool) and before != after):
            tighter = after > before if key in tighter_when_increases else after < before
            add("schema-constraint-tightened" if tighter else "schema-constraint-relaxed",
                "breaking" if tighter else "non-breaking",
                f"Schema constraint {key} changed from {before} to {after}.")

    old_props = old.get("properties", {}) if isinstance(old.get("properties"), dict) else {}
    new_props = new.get("properties", {}) if isinstance(new.get("properties"), dict) else {}
    for prop in sorted(old_props.keys() - new_props.keys()):
        changes.append({"change": "schema-property-removed", "impact": "breaking",
                        "path": pointer + "/properties/" + _pointer_escape(prop), "method": "SCHEMA",
                        "message": "A property was removed from the schema."})
    for prop in sorted(new_props.keys() - old_props.keys()):
        changes.append({"change": "schema-property-added", "impact": "non-breaking",
                        "path": pointer + "/properties/" + _pointer_escape(prop), "method": "SCHEMA",
                        "message": "A property was added to the schema."})
    old_required = set(old.get("required", [])) if isinstance(old.get("required", []), list) else set()
    new_required = set(new.get("required", [])) if isinstance(new.get("required", []), list) else set()
    for prop in sorted(new_required - old_required):
        changes.append({"change": "schema-property-now-required", "impact": "breaking",
                        "path": pointer + "/required", "method": "SCHEMA",
                        "message": f"Property {prop!r} became required."})
    for prop in sorted(old_required - new_required):
        changes.append({"change": "schema-property-no-longer-required", "impact": "non-breaking",
                        "path": pointer + "/required", "method": "SCHEMA",
                        "message": f"Property {prop!r} is no longer required."})
    for prop in sorted(old_props.keys() & new_props.keys()):
        _compare_schema_node(old_props[prop], new_props[prop],
                             pointer + "/properties/" + _pointer_escape(prop),
                             changes, old_root, new_root, depth + 1)
    for child_key in ("items", "additionalProperties"):
        if isinstance(old.get(child_key), dict) and isinstance(new.get(child_key), dict):
            _compare_schema_node(old[child_key], new[child_key], pointer + "/" + child_key,
                                 changes, old_root, new_root, depth + 1)
    for child_key in ("allOf", "oneOf", "anyOf"):
        old_children, new_children = old.get(child_key), new.get(child_key)
        if isinstance(old_children, list) and isinstance(new_children, list):
            for index, (old_child, new_child) in enumerate(zip(old_children, new_children)):
                if isinstance(old_child, dict) and isinstance(new_child, dict):
                    _compare_schema_node(old_child, new_child, pointer + f"/{child_key}/{index}",
                                         changes, old_root, new_root, depth + 1)


def _security_schemes(doc: dict[str, Any]) -> dict[str, Any]:
    if str(doc.get("swagger", "")).startswith("2."):
        value = doc.get("securityDefinitions", {})
    else:
        components = doc.get("components", {})
        value = components.get("securitySchemes", {}) if isinstance(components, dict) else {}
    return value if isinstance(value, dict) else {}


def compare_schemas(current: dict[str, Any], baseline: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    now_ops = _operations(current)
    old_ops = _operations(baseline)
    for key in sorted(old_ops.keys() - now_ops.keys()):
        changes.append({"change": "operation-removed", "impact": "breaking", "path": key[0], "method": key[1].upper(),
                        "message": "An operation present in the baseline is missing from the current schema."})
    for key in sorted(now_ops.keys() - old_ops.keys()):
        changes.append({"change": "operation-added", "impact": "non-breaking", "path": key[0], "method": key[1].upper(),
                        "message": "A new operation was added."})

    old_schemes, new_schemes = _security_schemes(baseline), _security_schemes(current)
    for name in sorted(old_schemes.keys() - new_schemes.keys()):
        used = any(name in requirement
                   for operation in old_ops.values()
                   for requirement in (_security_requirements(baseline, operation) or []))
        changes.append({"change": "security-scheme-removed", "impact": "review",
                        "path": "/securitySchemes/" + _pointer_escape(name), "method": "SECURITY",
                        "message": ("A previously declared authentication scheme was removed; verify whether an equivalent scheme replaced it."
                                    if used else "An unused authentication scheme was removed; verify intended configuration.")})
    for name in sorted(new_schemes.keys() - old_schemes.keys()):
        changes.append({"change": "security-scheme-added", "impact": "non-breaking",
                        "path": "/securitySchemes/" + _pointer_escape(name), "method": "SECURITY",
                        "message": "A new authentication scheme was declared."})
    for name in sorted(old_schemes.keys() & new_schemes.keys()):
        if old_schemes[name] != new_schemes[name]:
            changes.append({"change": "security-scheme-changed", "impact": "review",
                            "path": "/securitySchemes/" + _pointer_escape(name), "method": "SECURITY",
                            "message": "Authentication scheme configuration changed; verify whether protection was weakened."})

    old_paths = baseline.get("paths", {}) if isinstance(baseline.get("paths"), dict) else {}
    new_paths = current.get("paths", {}) if isinstance(current.get("paths"), dict) else {}
    for key in sorted(now_ops.keys() & old_ops.keys()):
        path, method = key
        old_item = _resolve_local_ref(old_paths.get(path, {}), baseline)
        new_item = _resolve_local_ref(new_paths.get(path, {}), current)
        old = _operation_signature(old_ops[key], old_item if isinstance(old_item, dict) else {}, baseline)
        new = _operation_signature(now_ops[key], new_item if isinstance(new_item, dict) else {}, current)
        old_operation, new_operation = old_ops[key], now_ops[key]
        for param_key in sorted(old["parameters"].keys() - new["parameters"].keys()):
            changes.append({"change": "parameter-removed", "impact": "breaking", "path": path, "method": method.upper(),
                            "message": f"Parameter {param_key} was removed."})
        for param_key in sorted(new["parameters"].keys() - old["parameters"].keys()):
            required = new["parameters"][param_key]["required"]
            changes.append({"change": "required-parameter-added" if required else "parameter-added",
                            "impact": "breaking" if required else "non-breaking", "path": path, "method": method.upper(),
                            "message": f"{'Required ' if required else ''}parameter {param_key} was added."})
        for param_key in sorted(old["parameters"].keys() & new["parameters"].keys()):
            before, after = old["parameters"][param_key], new["parameters"][param_key]
            if not before["required"] and after["required"]:
                changes.append({"change": "parameter-now-required", "impact": "breaking", "path": path,
                                "method": method.upper(), "message": f"Parameter {param_key} became required."})
            if before.get("schema") != after.get("schema"):
                param_name = param_key.split(":", 1)[-1]
                param_location = param_key.split(":", 1)[0]
                _compare_schema_node(before.get("schema", {}), after.get("schema", {}),
                                     f"/paths/{_pointer_escape(path)}/{method}/parameters/{param_location}/{_pointer_escape(param_name)}/schema",
                                     changes, baseline, current)
        for code in sorted(set(old["responses"]) - set(new["responses"])):
            changes.append({"change": "response-removed", "impact": "breaking", "path": path, "method": method.upper(),
                            "message": f"Response {code} was removed."})
        for code in sorted(set(new["responses"]) - set(old["responses"])):
            changes.append({"change": "response-added", "impact": "non-breaking", "path": path, "method": method.upper(),
                            "message": f"Response {code} was added."})
        if not old["request_body_present"] and new["request_body_present"]:
            changes.append({"change": "request-body-added", "impact": "non-breaking", "path": path,
                            "method": method.upper(), "message": "An optional or required request body was added."})
        elif old["request_body_present"] and not new["request_body_present"]:
            changes.append({"change": "request-body-removed", "impact": "breaking", "path": path,
                            "method": method.upper(), "message": "A previously declared request body was removed."})
        if not old["request_body_required"] and new["request_body_required"]:
            changes.append({"change": "request-body-now-required", "impact": "breaking", "path": path,
                            "method": method.upper(), "message": "Request body changed from optional to required."})
        if old_operation.get("operationId") != new_operation.get("operationId"):
            if old_operation.get("operationId") is not None and new_operation.get("operationId") is not None:
                changes.append({"change": "operation-id-changed", "impact": "review", "path": path,
                                "method": method.upper(), "message": "operationId changed; generated clients may need updates."})
        old_security = _security_requirements(baseline, old_operation)
        new_security = _security_requirements(current, new_operation)
        if old_security != new_security and old_security is not None:
            if _security_weakened(old_security, new_security):
                impact, change = "security-regression", "operation-security-weakened"
                message = "The operation now accepts a less restrictive or explicitly public security requirement."
            elif _security_strengthened(old_security, new_security):
                impact, change = "review", "operation-security-strengthened"
                message = "The operation now requires stronger authentication or authorization scopes."
            else:
                impact, change = "review", "operation-security-changed"
                message = "The operation security requirement changed; verify intended access behavior."
            changes.append({"change": change, "impact": impact, "path": path, "method": method.upper(),
                            "message": message})

        # Compare inline request/response schemas as well as reusable components.
        for operation_section in ("requestBody", "responses"):
            before_section = old_operation.get(operation_section, {})
            after_section = new_operation.get(operation_section, {})
            if operation_section == "requestBody":
                before_section = _resolve_local_ref(before_section, baseline)
                after_section = _resolve_local_ref(after_section, current)
                before_media = before_section.get("content", {}) if isinstance(before_section, dict) else {}
                after_media = after_section.get("content", {}) if isinstance(after_section, dict) else {}
                sections = [("requestBody", before_media, after_media)]
            else:
                sections = []
                for code in sorted(set(before_section if isinstance(before_section, dict) else {}) &
                                   set(after_section if isinstance(after_section, dict) else {})):
                    before_resp = _resolve_local_ref(before_section[code], baseline)
                    after_resp = _resolve_local_ref(after_section[code], current)
                    before_media = before_resp.get("content", {}) if isinstance(before_resp, dict) else {}
                    after_media = after_resp.get("content", {}) if isinstance(after_resp, dict) else {}
                    sections.append((f"responses/{code}", before_media, after_media))
            for section, before_media, after_media in sections:
                if not isinstance(before_media, dict) or not isinstance(after_media, dict):
                    continue
                for media in sorted(set(before_media) & set(after_media)):
                    old_media = before_media[media]
                    new_media = after_media[media]
                    old_schema = old_media.get("schema") if isinstance(old_media, dict) else None
                    new_schema = new_media.get("schema") if isinstance(new_media, dict) else None
                    if isinstance(old_schema, dict) and isinstance(new_schema, dict):
                        _compare_schema_node(old_schema, new_schema,
                                             f"/paths/{_pointer_escape(path)}/{method}/{section}/{media}/schema",
                                             changes, baseline, current)

    old_schemas, old_base = _component_schemas(baseline)
    new_schemas, new_base = _component_schemas(current)
    for name in sorted(old_schemas.keys() - new_schemas.keys()):
        changes.append({"change": "schema-component-removed", "impact": "breaking", "path": f"{old_base}/{_pointer_escape(name)}",
                        "method": "SCHEMA", "message": f"Schema component {name!r} was removed."})
    for name in sorted(new_schemas.keys() - old_schemas.keys()):
        changes.append({"change": "schema-component-added", "impact": "non-breaking", "path": f"{new_base}/{_pointer_escape(name)}",
                        "method": "SCHEMA", "message": f"Schema component {name!r} was added."})
    for name in sorted(old_schemas.keys() & new_schemas.keys()):
        _compare_schema_node(old_schemas[name], new_schemas[name],
                             f"{new_base}/{_pointer_escape(name)}", changes, baseline, current)

    old_version = (baseline.get("info") or {}).get("version") if isinstance(baseline.get("info"), dict) else None
    new_version = (current.get("info") or {}).get("version") if isinstance(current.get("info"), dict) else None
    if old_version != new_version:
        changes.append({"change": "api-version-changed", "impact": "info", "path": "/info/version", "method": "INFO",
                        "message": f"API version changed from {old_version!r} to {new_version!r}."})
    return changes

def analyze_openapi(path: str, baseline_path: str | None = None) -> dict[str, Any]:
    current = load_schema(path)
    findings = _schema_findings(current)
    version = current.get("openapi") or current.get("swagger")
    result: dict[str, Any] = {"tool": "api-sentinel", "feature": "api-schema-intelligence", "analysis": "offline-static",
                              "schema_version": version, "operation_count": len(_operations(current)),
                              "path_count": len(current.get("paths", {})) if isinstance(current.get("paths"), dict) else 0,
                              "resource_graph": infer_resource_graph(current),
                              "findings": findings,
                              "disclaimer": "Static contract analysis only. It does not send requests or prove runtime security behavior."}
    if baseline_path:
        baseline = load_schema(baseline_path)
        changes = compare_schemas(current, baseline)
        result["compatibility"] = {"baseline_version": (baseline.get("openapi") or baseline.get("swagger")),
                                   "current_version": version, "changes": changes,
                                   "breaking": sum(1 for item in changes if item["impact"] == "breaking"),
                                   "security_regressions": sum(1 for item in changes if item["impact"] == "security-regression"),
                                   "review": sum(1 for item in changes if item["impact"] == "review"),
                                   "non_breaking": sum(1 for item in changes if item["impact"] == "non-breaking")}
    result["finding_summary"] = {level: sum(1 for item in findings if item["severity"] == level)
                                  for level in ("error", "warning", "info")}
    result["status"] = "review_required" if result["finding_summary"]["error"] or result["finding_summary"]["warning"] else "static_checks_passed"
    return result
