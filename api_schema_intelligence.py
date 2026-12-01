"""Offline OpenAPI/Swagger structural, security-posture and compatibility analysis."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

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
    body_parameter_required = any(where == "body" and param.get("required") is True
                                   for (where, _name), param in params.items())
    request_body_required = (bool((op.get("requestBody") or {}).get("required"))
                             if isinstance(op.get("requestBody"), dict) else body_parameter_required)
    return {
        "parameters": {f"{where}:{name}": {"required": bool(p.get("required")),
                                                   "type": (p.get("schema", {}) or {}).get("type") if isinstance(p.get("schema"), dict) else p.get("type")}
                       for (where, name), p in sorted(params.items())},
        "responses": sorted(str(x) for x in (op.get("responses", {}) or {})),
        "request_body_required": request_body_required,
    }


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
    old_paths = baseline.get("paths", {}) if isinstance(baseline.get("paths"), dict) else {}
    new_paths = current.get("paths", {}) if isinstance(current.get("paths"), dict) else {}
    for key in sorted(now_ops.keys() & old_ops.keys()):
        path, method = key
        old = _operation_signature(old_ops[key], old_paths.get(path, {}), baseline)
        new = _operation_signature(now_ops[key], new_paths.get(path, {}), current)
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
            if before.get("type") != after.get("type"):
                changes.append({"change": "parameter-type-changed", "impact": "review", "path": path,
                                "method": method.upper(), "message": f"Parameter {param_key} changed type from {before.get('type')} to {after.get('type')}."})
        for code in sorted(set(old["responses"]) - set(new["responses"])):
            changes.append({"change": "response-removed", "impact": "breaking", "path": path, "method": method.upper(),
                            "message": f"Response {code} was removed."})
        if not old["request_body_required"] and new["request_body_required"]:
            changes.append({"change": "request-body-now-required", "impact": "breaking", "path": path,
                            "method": method.upper(), "message": "Request body changed from optional to required."})
    def component_schemas(doc: dict[str, Any]) -> dict[str, Any]:
        if isinstance(doc.get("components"), dict):
            schemas = doc["components"].get("schemas", {})
        else:
            schemas = doc.get("definitions", {})
        return schemas if isinstance(schemas, dict) else {}

    old_schemas = component_schemas(baseline)
    new_schemas = component_schemas(current)
    component_base = "#/definitions" if (baseline.get("swagger") or "").startswith("2.") else "#/components/schemas"
    current_component_base = "#/definitions" if (current.get("swagger") or "").startswith("2.") else "#/components/schemas"
    for name in sorted(old_schemas.keys() - new_schemas.keys()):
        changes.append({"change": "schema-component-removed", "impact": "breaking", "path": f"{component_base}/{name}",
                        "method": "SCHEMA", "message": f"Schema component {name!r} was removed."})
    for name in sorted(new_schemas.keys() - old_schemas.keys()):
        changes.append({"change": "schema-component-added", "impact": "non-breaking", "path": f"{current_component_base}/{name}",
                        "method": "SCHEMA", "message": f"Schema component {name!r} was added."})
    for name in sorted(old_schemas.keys() & new_schemas.keys()):
        old_props = old_schemas[name].get("properties", {}) if isinstance(old_schemas[name], dict) else {}
        new_props = new_schemas[name].get("properties", {}) if isinstance(new_schemas[name], dict) else {}
        if not isinstance(old_props, dict): old_props = {}
        if not isinstance(new_props, dict): new_props = {}
        for prop in sorted(old_props.keys() - new_props.keys()):
            changes.append({"change": "schema-property-removed", "impact": "breaking", "path": f"{component_base}/{name}/properties/{prop}",
                            "method": "SCHEMA", "message": f"Property {prop!r} was removed from schema {name!r}."})
        for prop in sorted(new_props.keys() - old_props.keys()):
            changes.append({"change": "schema-property-added", "impact": "non-breaking", "path": f"{current_component_base}/{name}/properties/{prop}",
                            "method": "SCHEMA", "message": f"Property {prop!r} was added to schema {name!r}."})
        old_required = set(old_schemas[name].get("required", [])) if isinstance(old_schemas[name], dict) else set()
        new_required = set(new_schemas[name].get("required", [])) if isinstance(new_schemas[name], dict) else set()
        for prop in sorted(new_required - old_required):
            changes.append({"change": "schema-property-now-required", "impact": "breaking",
                            "path": f"{current_component_base}/{name}/required", "method": "SCHEMA",
                            "message": f"Property {prop!r} became required in schema {name!r}."})
        for prop in sorted(old_required - new_required):
            changes.append({"change": "schema-property-no-longer-required", "impact": "non-breaking",
                            "path": f"{component_base}/{name}/required", "method": "SCHEMA",
                            "message": f"Property {prop!r} is no longer required in schema {name!r}."})
        for prop in sorted(old_props.keys() & new_props.keys()):
            old_type = old_props[prop].get("type") if isinstance(old_props[prop], dict) else None
            new_type = new_props[prop].get("type") if isinstance(new_props[prop], dict) else None
            if old_type != new_type:
                changes.append({"change": "schema-property-type-changed", "impact": "breaking",
                                "path": f"{current_component_base}/{name}/properties/{prop}", "method": "SCHEMA",
                                "message": f"Property {prop!r} changed type from {old_type!r} to {new_type!r}."})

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
                              "findings": findings,
                              "disclaimer": "Static contract analysis only. It does not send requests or prove runtime security behavior."}
    if baseline_path:
        baseline = load_schema(baseline_path)
        changes = compare_schemas(current, baseline)
        result["compatibility"] = {"baseline_version": (baseline.get("openapi") or baseline.get("swagger")),
                                   "current_version": version, "changes": changes,
                                   "breaking": sum(1 for item in changes if item["impact"] == "breaking"),
                                   "review": sum(1 for item in changes if item["impact"] == "review"),
                                   "non_breaking": sum(1 for item in changes if item["impact"] == "non-breaking")}
    result["finding_summary"] = {level: sum(1 for item in findings if item["severity"] == level)
                                  for level in ("error", "warning", "info")}
    result["status"] = "review_required" if result["finding_summary"]["error"] or result["finding_summary"]["warning"] else "static_checks_passed"
    return result
