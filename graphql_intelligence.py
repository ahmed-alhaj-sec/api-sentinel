"""Offline GraphQL schema and operation intelligence for API Sentinel.

This module deliberately performs static analysis only. It never opens sockets,
executes a GraphQL operation, or sends introspection requests to a target.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

MAX_SOURCE_BYTES = 8 * 1024 * 1024
_TOKEN_RE = re.compile(
    r'(?P<WS>[\s,]+)|(?P<COMMENT>\#[^\r\n]*)|(?P<SPREAD>\.\.\.)|'
    r'(?P<STRING>"""[\s\S]*?"""|"(?:\\.|[^"\\])*")|'
    r'(?P<NUMBER>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)|'
    r'(?P<NAME>[_A-Za-z][_0-9A-Za-z]*)|(?P<PUNCT>[!$():=@\[\]{|}&])'
)
_SENSITIVE = re.compile(r"(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|ssn|social[_-]?security)", re.I)


class GraphQLParseError(ValueError):
    pass


def _tokens(source: str) -> list[str]:
    out: list[str] = []
    pos = 0
    while pos < len(source):
        match = _TOKEN_RE.match(source, pos)
        if not match:
            raise GraphQLParseError(f"unsupported GraphQL character at offset {pos}")
        pos = match.end()
        if match.lastgroup not in ("WS", "COMMENT"):
            out.append(match.group())
    return out


def _load_source(path: str) -> str:
    p = Path(path)
    with p.open("rb") as handle:
        raw = handle.read(MAX_SOURCE_BYTES + 1)
    if len(raw) > MAX_SOURCE_BYTES:
        raise ValueError(f"file exceeds the {MAX_SOURCE_BYTES}-byte analysis limit")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("file must be UTF-8 text") from exc


def _named_type_ref(node: Any) -> str | None:
    current = node
    for _ in range(32):
        if not isinstance(current, dict):
            return None
        if current.get("name"):
            return str(current["name"])
        current = current.get("ofType")
    return None


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r} in GraphQL introspection document")
        result[key] = value
    return result


def _introspection_schema(doc: Any) -> dict[str, Any] | None:
    root = doc
    if isinstance(root, dict) and isinstance(root.get("data"), dict):
        root = root["data"]
    schema = root.get("__schema") if isinstance(root, dict) else None
    if not isinstance(schema, dict):
        return None
    types: dict[str, Any] = {}
    raw_types = schema.get("types", [])
    if not isinstance(raw_types, list):
        raise ValueError("GraphQL introspection __schema.types must be an array")
    for raw in raw_types:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str):
            continue
        name = raw["name"]
        fields: dict[str, Any] = {}
        for field in raw.get("fields") or []:
            if not isinstance(field, dict) or not isinstance(field.get("name"), str):
                continue
            args: dict[str, Any] = {}
            for arg in field.get("args") or []:
                if isinstance(arg, dict) and isinstance(arg.get("name"), str):
                    arg_type = _named_type_ref(arg.get("type"))
                    args[arg["name"]] = {
                        "type": arg_type,
                        "required": bool(isinstance(arg.get("type"), dict) and arg["type"].get("kind") == "NON_NULL" and arg.get("defaultValue") is None),
                    }
            type_ref = _named_type_ref(field.get("type"))
            fields[field["name"]] = {"type": type_ref, "args": args}
        types[name] = {"kind": str(raw.get("kind", "UNKNOWN")).upper(), "fields": fields}
    roots = {}
    for key, target in (("query", "queryType"), ("mutation", "mutationType"), ("subscription", "subscriptionType")):
        value = schema.get(target)
        if isinstance(value, dict) and value.get("name"):
            roots[key] = str(value["name"])
    if not roots:
        raise ValueError("GraphQL introspection document has no query root type")
    return {"types": types, "roots": roots, "format": "introspection-json"}


class _SDLParser:
    def __init__(self, source: str):
        self.t = _tokens(source)
        self.i = 0
        self.types: dict[str, Any] = {}
        self.roots = {"query": "Query", "mutation": "Mutation", "subscription": "Subscription"}

    def peek(self, value: str | None = None) -> bool:
        return self.i < len(self.t) and (value is None or self.t[self.i] == value)

    def take(self) -> str:
        if self.i >= len(self.t):
            raise GraphQLParseError("unexpected end of GraphQL SDL")
        value = self.t[self.i]
        self.i += 1
        return value

    def expect(self, value: str) -> None:
        got = self.take()
        if got != value:
            raise GraphQLParseError(f"expected {value!r}, got {got!r}")

    def skip_balanced(self, opening: str, closing: str) -> None:
        self.expect(opening)
        depth = 1
        while self.i < len(self.t) and depth:
            token = self.take()
            if token == opening:
                depth += 1
            elif token == closing:
                depth -= 1
        if depth:
            raise GraphQLParseError(f"unterminated {opening}{closing} block")

    def skip_directives(self) -> None:
        while self.peek("@"):
            self.take()
            if self.i < len(self.t):
                self.take()
            if self.peek("("):
                self.skip_balanced("(", ")")

    def parse_type_ref(self, depth: int = 0) -> tuple[str | None, bool]:
        if depth > 64:
            raise GraphQLParseError("GraphQL type reference nesting exceeds 64 levels")
        required = False
        if self.peek("["):
            self.take()
            name, _ = self.parse_type_ref(depth + 1)
            self.expect("]")
        else:
            name = self.take()
            if not re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", name):
                raise GraphQLParseError(f"expected a named type, got {name!r}")
        if self.peek("!"):
            self.take()
            required = True
        return name, required

    def parse_arguments(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        self.expect("(")
        while self.i < len(self.t) and not self.peek(")"):
            if self.t[self.i].startswith('"'):
                self.take()
                continue
            name = self.take()
            if name == ",":
                continue
            if not re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", name):
                raise GraphQLParseError(f"invalid argument name {name!r}")
            self.expect(":")
            type_name, required = self.parse_type_ref()
            has_default = False
            if self.peek("="):
                has_default = True
                self.take()
                depth = 0
                while self.i < len(self.t):
                    tok = self.t[self.i]
                    if depth == 0 and (tok == "@" or tok == ")" or
                                       (self.i + 1 < len(self.t) and re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", tok)
                                        and self.t[self.i + 1] == ":")):
                        break
                    self.i += 1
                    if tok in ("[", "{"):
                        depth += 1
                    elif tok in ("]", "}"):
                        depth = max(0, depth - 1)
            self.skip_directives()
            result[name] = {"type": type_name, "required": required and not has_default}
        self.expect(")")
        return result

    def parse(self) -> dict[str, Any]:
        while self.i < len(self.t):
            token = self.take()
            is_extension = token == "extend"
            if is_extension:
                if self.i >= len(self.t):
                    break
                token = self.take()
            if token == "schema":
                self.skip_directives()
                if self.peek("{"):
                    self.take()
                    while self.i < len(self.t) and not self.peek("}"):
                        root_kind = self.take()
                        self.expect(":")
                        root_type = self.take()
                        self.roots[root_kind] = root_type
                    self.expect("}")
                continue
            if token not in {"type", "interface", "input", "enum", "scalar", "union"}:
                continue
            name = self.take()
            kind = {"TYPE": "OBJECT"}.get(token.upper(), token.upper())
            if kind == "SCALAR":
                self.skip_directives()
                existing = self.types.get(name)
                if existing and not is_extension:
                    raise GraphQLParseError(f"duplicate type definition {name!r}")
                self.types[name] = existing or {"kind": kind, "fields": {}}
                continue
            if kind == "UNION":
                # Union members are names separated by `|`; they do not form a field block.
                while self.i < len(self.t) and self.t[self.i] not in {"type", "interface", "input", "enum", "scalar", "union", "schema", "extend"}:
                    self.i += 1
                existing = self.types.get(name)
                if existing and not is_extension:
                    raise GraphQLParseError(f"duplicate type definition {name!r}")
                self.types[name] = existing or {"kind": kind, "fields": {}}
                continue
            # Skip implements clauses and directives until the type body or next definition.
            while self.i < len(self.t) and not self.peek("{"):
                if self.peek("@"):
                    self.skip_directives()
                else:
                    self.take()
            fields: dict[str, Any] = {}
            if self.peek("{"):
                self.take()
                while self.i < len(self.t) and not self.peek("}"):
                    if self.t[self.i].startswith('"'):
                        self.take()  # field/value description
                        continue
                    if self.peek("@"):
                        self.skip_directives()
                        continue
                    field_name = self.take()
                    if field_name in ("|", "&"):
                        continue
                    if not re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", field_name):
                        raise GraphQLParseError(f"invalid field name {field_name!r} in type {name}")
                    if kind == "ENUM":
                        fields[field_name] = {"type": name, "args": {}}
                        self.skip_directives()
                        continue
                    args = self.parse_arguments() if self.peek("(") else {}
                    self.expect(":")
                    field_type, _required = self.parse_type_ref()
                    if self.peek("="):
                        self.take()
                        depth = 0
                        while self.i < len(self.t):
                            tok = self.t[self.i]
                            if depth == 0 and (tok in ("@", "}") or
                                               (self.i + 1 < len(self.t) and
                                                re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", tok) and self.t[self.i + 1] == ":")):
                                break
                            self.i += 1
                            if tok in ("[", "{"):
                                depth += 1
                            elif tok in ("]", "}"):
                                depth = max(0, depth - 1)
                    self.skip_directives()
                    fields[field_name] = {"type": field_type, "args": args}
                self.expect("}")
            else:
                self.skip_directives()
            existing = self.types.get(name)
            if existing and not is_extension:
                raise GraphQLParseError(f"duplicate type definition {name!r}")
            if existing and is_extension:
                if existing.get("kind") != kind:
                    raise GraphQLParseError(f"type extension for {name!r} does not match its original kind")
                combined = dict(existing.get("fields", {}))
                combined.update(fields)
                fields = combined
            self.types[name] = {"kind": kind, "fields": fields}
        if not self.types:
            raise GraphQLParseError("no GraphQL type definitions found in SDL")
        if self.roots.get("query") not in self.types:
            raise GraphQLParseError("SDL query root type is missing; declare `type Query` or `schema { query: ... }`")
        return {"types": self.types, "roots": self.roots, "format": "schema-sdl"}


def load_graphql_schema(path: str) -> dict[str, Any]:
    source = _load_source(path)
    try:
        document = json.loads(source, object_pairs_hook=_reject_duplicate_json_keys)
    except json.JSONDecodeError:
        document = None
    if document is not None:
        parsed = _introspection_schema(document)
        if parsed is None:
            raise ValueError("JSON input is not a GraphQL introspection result with __schema")
        return parsed
    return _SDLParser(source).parse()


class _OperationParser:
    def __init__(self, source: str):
        self.t = _tokens(source)
        self.i = 0
        self.fragments: dict[str, dict[str, Any]] = {}
        self.operations: list[dict[str, Any]] = []
        self.selection_depth = 0

    def peek(self, value: str | None = None) -> bool:
        return self.i < len(self.t) and (value is None or self.t[self.i] == value)

    def take(self) -> str:
        if self.i >= len(self.t):
            raise GraphQLParseError("unexpected end of GraphQL document")
        value = self.t[self.i]
        self.i += 1
        return value

    def skip_balanced(self, opening: str, closing: str) -> list[str]:
        self.take()
        depth = 1
        content = []
        while self.i < len(self.t) and depth:
            token = self.take()
            if token == opening:
                depth += 1
            elif token == closing:
                depth -= 1
                if depth == 0:
                    break
            content.append(token)
        if depth:
            raise GraphQLParseError(f"unterminated {opening}{closing} block")
        return content

    def skip_directives(self) -> None:
        while self.peek("@"):
            self.take()
            self.take()
            if self.peek("("):
                self.skip_balanced("(", ")")

    def selection_set(self) -> list[dict[str, Any]]:
        self.selection_depth += 1
        if self.selection_depth > 128:
            self.selection_depth -= 1
            raise GraphQLParseError("GraphQL selection nesting exceeds 128 levels")
        self.take()  # {
        selections = []
        while self.i < len(self.t) and not self.peek("}"):
            if self.peek("..."):
                self.take()
                if self.peek("on"):
                    self.take()
                    condition = self.take()
                    self.skip_directives()
                    selections.append({"kind": "inline", "type": condition, "selections": self.selection_set()})
                elif self.peek("@") or self.peek("{"):
                    self.skip_directives()
                    selections.append({"kind": "inline", "type": None, "selections": self.selection_set()})
                else:
                    selections.append({"kind": "spread", "name": self.take()})
                    self.skip_directives()
                continue
            first = self.take()
            if not re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", first):
                raise GraphQLParseError(f"expected a field name, got {first!r}")
            alias = None
            name = first
            if self.peek(":"):
                self.take()
                alias, name = first, self.take()
            args: list[str] = []
            if self.peek("("):
                raw_args = self.skip_balanced("(", ")")
                # Only argument identifiers are retained; values are intentionally not copied into reports.
                nested = 0
                for j in range(len(raw_args) - 1):
                    token = raw_args[j]
                    if token in ("{", "[", "("):
                        nested += 1
                    elif token in ("}", "]", ")"):
                        nested = max(0, nested - 1)
                    elif nested == 0 and re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", token) and raw_args[j + 1] == ":":
                        args.append(token)
            self.skip_directives()
            child = self.selection_set() if self.peek("{") else []
            selections.append({"kind": "field", "name": name, "alias": alias, "args": args, "selections": child})
        if not self.peek("}"):
            self.selection_depth -= 1
            raise GraphQLParseError("unterminated selection set")
        self.take()
        self.selection_depth -= 1
        return selections

    def parse(self) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
        while self.i < len(self.t):
            if self.peek("fragment"):
                self.take()
                name = self.take()
                if self.take() != "on":
                    raise GraphQLParseError("fragment must include an `on Type` condition")
                condition = self.take()
                self.skip_directives()
                self.fragments[name] = {"type": condition, "selections": self.selection_set()}
            elif self.peek("{"):
                self.operations.append({"type": "query", "name": None, "selections": self.selection_set()})
            elif self.peek("query") or self.peek("mutation") or self.peek("subscription"):
                operation_type = self.take()
                name = None
                if self.peek() and re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", self.t[self.i]):
                    name = self.take()
                if self.peek("("):
                    self.skip_balanced("(", ")")
                self.skip_directives()
                self.operations.append({"type": operation_type, "name": name, "selections": self.selection_set()})
            else:
                raise GraphQLParseError(f"unexpected token {self.t[self.i]!r} at document level")
        if not self.operations:
            raise GraphQLParseError("GraphQL document contains no operation")
        return self.operations, self.fragments


def _analyze_operation(op: dict[str, Any], schema: dict[str, Any], fragments: dict[str, Any]) -> dict[str, Any]:
    types = schema["types"]
    roots = schema["roots"]
    findings: list[dict[str, str]] = []
    metrics = {"field_count": 0, "max_depth": 0, "alias_count": 0, "fragment_spreads": 0,
               "introspection_fields": 0, "sensitive_name_fields": 0}
    visiting: set[str] = set()

    def issue(severity: str, code: str, message: str, field_path: str) -> None:
        findings.append({"severity": severity, "code": code, "message": message, "field_path": field_path})

    def walk(selections: list[dict[str, Any]], type_name: str | None, depth: int, path: str) -> None:
        metrics["max_depth"] = max(metrics["max_depth"], depth)
        type_info = types.get(type_name or "", {})
        field_defs = type_info.get("fields", {}) if isinstance(type_info, dict) else {}
        for selection in selections:
            kind = selection["kind"]
            if kind == "spread":
                name = selection["name"]
                metrics["fragment_spreads"] += 1
                if name not in fragments:
                    issue("error", "graphql-unknown-fragment", f"Fragment {name!r} is not defined.", path or "<root>")
                elif name in visiting:
                    issue("error", "graphql-fragment-cycle", f"Fragment cycle detected at {name!r}.", path or "<root>")
                elif fragments[name]["type"] not in types:
                    issue("error", "graphql-unknown-fragment-type", f"Fragment {name!r} refers to unknown type {fragments[name]['type']!r}.", path or "<root>")
                else:
                    visiting.add(name)
                    fragment = fragments[name]
                    walk(fragment["selections"], fragment["type"], depth, path + f"...{name}.")
                    visiting.remove(name)
                continue
            if kind == "inline":
                condition = selection.get("type") or type_name
                if condition not in types:
                    issue("error", "graphql-unknown-fragment-type", f"Inline fragment refers to unknown type {condition!r}.", path or "<root>")
                else:
                    walk(selection["selections"], condition, depth, path + "...on.")
                continue
            name = selection["name"]
            current_path = f"{path}.{name}" if path else name
            metrics["field_count"] += 1
            if selection.get("alias"):
                metrics["alias_count"] += 1
            if name in ("__schema", "__type", "__typename"):
                metrics["introspection_fields"] += 1
                if name in ("__schema", "__type"):
                    if type_name != roots.get("query"):
                        issue("error", "graphql-introspection-location", f"{name} is only valid on the query root type.", current_path)
                    issue("info", "graphql-introspection-reference", f"Operation references {name}; this does not prove introspection is enabled on a server.", current_path)
                if name == "__typename" and selection["selections"]:
                    issue("error", "graphql-selection-not-allowed", "Field '__typename' is scalar and cannot have a selection set.", current_path)
                continue
            definition = field_defs.get(name)
            if not isinstance(definition, dict):
                issue("error", "graphql-unknown-field", f"Field {name!r} is not defined on type {type_name or '<unknown>'}.", current_path)
                continue
            declared_args = definition.get("args", {})
            for arg in selection.get("args", []):
                if arg not in declared_args:
                    issue("error", "graphql-unknown-argument", f"Argument {arg!r} is not defined for field {name!r}.", current_path)
            for arg_name, arg_def in declared_args.items():
                if isinstance(arg_def, dict) and arg_def.get("required") and arg_name not in selection.get("args", []):
                    issue("error", "graphql-missing-required-argument", f"Required argument {arg_name!r} is missing from field {name!r}.", current_path)
            if _SENSITIVE.search(name):
                metrics["sensitive_name_fields"] += 1
                issue("info", "graphql-sensitive-name", f"Field name {name!r} looks sensitive; inspect its authorization and data-minimization requirements manually.", current_path)
            next_type = definition.get("type")
            next_info = types.get(next_type or "", {})
            composite = isinstance(next_info, dict) and next_info.get("kind") in ("OBJECT", "INTERFACE", "UNION")
            if composite and not selection["selections"]:
                issue("error", "graphql-selection-required", f"Field {name!r} returns composite type {next_type}; a selection set is required.", current_path)
            elif not composite and selection["selections"]:
                issue("error", "graphql-selection-not-allowed", f"Field {name!r} returns scalar/enum type {next_type}; it must not have a selection set.", current_path)
            elif selection["selections"]:
                walk(selection["selections"], next_type, depth + 1, current_path)

    root_key = op["type"] if op["type"] in roots else "query"
    root = roots.get(root_key)
    if not root or root not in types:
        issue("error", "graphql-missing-root", f"Schema has no usable {root_key} root type.", "<root>")
    elif not op["selections"]:
        issue("error", "graphql-empty-selection", "Operation has an empty selection set.", "<operation>")
    else:
        walk(op["selections"], root, 1, "")
    if metrics["max_depth"] > 12:
        issue("warning", "graphql-depth-review", "Operation depth exceeds 12; review server-side query depth and complexity controls.", "<operation>" )
    if metrics["field_count"] > 100:
        issue("warning", "graphql-field-count-review", "Operation contains more than 100 fields; review query-cost controls and batching behavior.", "<operation>")
    return {"operation": op["type"], "name": op.get("name"), "metrics": metrics, "findings": findings}


def analyze_graphql(schema_path: str, query_path: str | None = None) -> dict[str, Any]:
    schema = load_graphql_schema(schema_path)
    types = schema["types"]
    summary = {"types": len(types), "object_types": sum(1 for v in types.values() if v.get("kind") == "OBJECT"),
               "query_root": schema["roots"].get("query"), "mutation_root": schema["roots"].get("mutation"),
               "subscription_root": schema["roots"].get("subscription")}
    result: dict[str, Any] = {"tool": "api-sentinel", "feature": "graphql-intelligence", "analysis": "offline-static",
                              "schema_format": schema["format"], "schema_summary": summary, "operations": [],
                              "findings": [], "disclaimer": "Static analysis only. Findings are review leads, not proof of server behavior or exploitable vulnerabilities."}
    if query_path:
        source = _load_source(query_path)
        operations, fragments = _OperationParser(source).parse()
        analyzed = [_analyze_operation(op, schema, fragments) for op in operations]
        named_operations: dict[str, int] = {}
        duplicate_names = set()
        for op in operations:
            if op.get("name"):
                named_operations[op["name"]] = named_operations.get(op["name"], 0) + 1
                if named_operations[op["name"]] > 1:
                    duplicate_names.add(op["name"])
        for duplicate in sorted(duplicate_names):
            result["findings"].append({"severity": "error", "code": "graphql-duplicate-operation-name",
                                       "message": f"Operation name {duplicate!r} is used more than once.",
                                       "field_path": "<document>"})
        result["operations"] = analyzed
        result["findings"].extend(item for op in analyzed for item in op["findings"])
        result["query_summary"] = {"operation_count": len(analyzed),
                                   "field_count": sum(x["metrics"]["field_count"] for x in analyzed),
                                   "max_depth": max((x["metrics"]["max_depth"] for x in analyzed), default=0),
                                   "mutation_count": sum(1 for x in analyzed if x["operation"] == "mutation"),
                                   "subscription_count": sum(1 for x in analyzed if x["operation"] == "subscription")}
        if result["query_summary"]["mutation_count"]:
            result["findings"].append({"severity": "info", "code": "graphql-mutation-present",
                                       "message": "The document contains mutation operations; this is an operation type, not evidence of an authorization flaw.",
                                       "field_path": "<document>"})
    counts = {level: sum(1 for item in result["findings"] if item["severity"] == level)
              for level in ("error", "warning", "info")}
    result["finding_summary"] = counts
    result["status"] = "review_required" if counts["error"] or counts["warning"] else "static_checks_passed"
    return result
