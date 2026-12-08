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


def _type_ref_signature(node: Any, depth: int = 0) -> str | None:
    """Return the complete GraphQL type wrapper, e.g. [User!]!."""
    if depth > 64 or not isinstance(node, dict):
        return None
    kind = node.get("kind")
    if kind == "NON_NULL":
        inner = _type_ref_signature(node.get("ofType"), depth + 1)
        return f"{inner}!" if inner else None
    if kind == "LIST":
        inner = _type_ref_signature(node.get("ofType"), depth + 1)
        return f"[{inner}]" if inner else None
    name = node.get("name")
    return str(name) if isinstance(name, str) and name else None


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
        kind = str(raw.get("kind", "UNKNOWN")).upper()
        fields: dict[str, Any] = {}
        raw_fields = raw.get("inputFields") if kind == "INPUT_OBJECT" else raw.get("fields")
        for field in raw_fields or []:
            if not isinstance(field, dict) or not isinstance(field.get("name"), str):
                continue
            args: dict[str, Any] = {}
            for arg in field.get("args") or []:
                if isinstance(arg, dict) and isinstance(arg.get("name"), str):
                    arg_type = _named_type_ref(arg.get("type"))
                    args[arg["name"]] = {
                        "type": arg_type,
                        "type_signature": _type_ref_signature(arg.get("type")),
                        "required": bool(isinstance(arg.get("type"), dict) and arg["type"].get("kind") == "NON_NULL" and arg.get("defaultValue") is None),
                    }
            type_ref = _named_type_ref(field.get("type"))
            fields[field["name"]] = {
                "type": type_ref,
                "type_signature": _type_ref_signature(field.get("type")),
                "required": bool(kind == "INPUT_OBJECT" and isinstance(field.get("type"), dict)
                                  and field["type"].get("kind") == "NON_NULL"
                                  and field.get("defaultValue") is None),
                "args": args,
            }
        enum_values = sorted(
            field["name"] for field in (raw.get("enumValues") or [])
            if isinstance(field, dict) and isinstance(field.get("name"), str))
        members = sorted(
            field["name"] for field in (raw.get("possibleTypes") or [])
            if isinstance(field, dict) and isinstance(field.get("name"), str))
        types[name] = {"kind": kind, "fields": fields,
                       "enum_values": enum_values, "members": members}
    directives: dict[str, Any] = {}
    raw_directives = schema.get("directives")
    directives_complete = isinstance(raw_directives, list)
    if raw_directives is not None and not isinstance(raw_directives, list):
        raise ValueError("GraphQL introspection __schema.directives must be an array")
    for raw in raw_directives or []:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str):
            continue
        args: dict[str, Any] = {}
        for arg in raw.get("args") or []:
            if isinstance(arg, dict) and isinstance(arg.get("name"), str):
                args[arg["name"]] = {
                    "type": _named_type_ref(arg.get("type")),
                    "type_signature": _type_ref_signature(arg.get("type")),
                    "required": bool(isinstance(arg.get("type"), dict)
                                      and arg["type"].get("kind") == "NON_NULL"
                                      and arg.get("defaultValue") is None),
                }
        directives[raw["name"]] = {
            "args": args,
            "locations": sorted(str(item) for item in (raw.get("locations") or [])
                                 if isinstance(item, str)),
            "repeatable": raw.get("isRepeatable") is True,
        }
    roots = {}
    for key, target in (("query", "queryType"), ("mutation", "mutationType"), ("subscription", "subscriptionType")):
        value = schema.get(target)
        if isinstance(value, dict) and value.get("name"):
            roots[key] = str(value["name"])
    if not roots:
        raise ValueError("GraphQL introspection document has no query root type")
    return {"types": types, "roots": roots, "directives": directives,
            "directives_complete": directives_complete, "format": "introspection-json"}


class _SDLParser:
    def __init__(self, source: str):
        self.t = _tokens(source)
        self.i = 0
        self.types: dict[str, Any] = {}
        self.directives: dict[str, Any] = {}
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

    def parse_type_ref(self, depth: int = 0) -> tuple[str | None, bool, str]:
        if depth > 64:
            raise GraphQLParseError("GraphQL type reference nesting exceeds 64 levels")
        required = False
        if self.peek("["):
            self.take()
            name, _inner_required, inner_signature = self.parse_type_ref(depth + 1)
            self.expect("]")
            signature = f"[{inner_signature}]"
        else:
            name = self.take()
            if not re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", name):
                raise GraphQLParseError(f"expected a named type, got {name!r}")
            signature = name
        if self.peek("!"):
            self.take()
            required = True
            signature += "!"
        return name, required, signature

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
            type_name, required, type_signature = self.parse_type_ref()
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
            result[name] = {"type": type_name, "type_signature": type_signature,
                            "required": required and not has_default}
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
            if token == "directive":
                self.expect("@")
                directive_name = self.take()
                if not re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", directive_name):
                    raise GraphQLParseError(f"invalid directive name {directive_name!r}")
                if directive_name in self.directives:
                    raise GraphQLParseError(f"duplicate directive definition {directive_name!r}")
                args = self.parse_arguments() if self.peek("(") else {}
                repeatable = False
                if self.peek("repeatable"):
                    self.take()
                    repeatable = True
                self.expect("on")
                locations: set[str] = set()
                while self.i < len(self.t):
                    location = self.take()
                    if location == "|":
                        continue
                    if location in {"type", "interface", "input", "enum", "scalar", "union", "schema", "extend", "directive"}:
                        self.i -= 1
                        break
                    if not re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", location):
                        raise GraphQLParseError(f"invalid directive location {location!r}")
                    locations.add(location)
                if not locations:
                    raise GraphQLParseError(f"directive {directive_name!r} must declare at least one location")
                self.directives[directive_name] = {
                    "args": args, "locations": sorted(locations), "repeatable": repeatable,
                }
                continue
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
            kind = {"TYPE": "OBJECT", "INPUT": "INPUT_OBJECT"}.get(token.upper(), token.upper())
            if kind == "SCALAR":
                self.skip_directives()
                existing = self.types.get(name)
                if existing and not is_extension:
                    raise GraphQLParseError(f"duplicate type definition {name!r}")
                self.types[name] = existing or {"kind": kind, "fields": {}}
                continue
            if kind == "UNION":
                # Union members are possible concrete types, not selectable fields.
                while self.i < len(self.t) and not self.peek("="):
                    if self.peek("@"):
                        self.skip_directives()
                    else:
                        self.take()
                members: set[str] = set()
                if not self.peek("="):
                    raise GraphQLParseError(f"union {name!r} is missing its member definition")
                self.take()
                while self.i < len(self.t):
                    candidate = self.t[self.i]
                    if candidate in {"type", "interface", "input", "enum", "scalar", "union", "schema", "extend"}:
                        break
                    self.take()
                    if candidate == "|":
                        continue
                    if re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", candidate):
                        members.add(candidate)
                if not members:
                    raise GraphQLParseError(f"union {name!r} must contain at least one member")
                existing = self.types.get(name)
                if existing and not is_extension:
                    raise GraphQLParseError(f"duplicate type definition {name!r}")
                if existing and existing.get("kind") != kind:
                    raise GraphQLParseError(f"type extension for {name!r} does not match its original kind")
                if existing:
                    members.update(existing.get("members", []))
                self.types[name] = {"kind": kind, "fields": {}, "members": sorted(members)}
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
                        fields[field_name] = {"type": name, "type_signature": name, "args": {}}
                        self.skip_directives()
                        continue
                    args = self.parse_arguments() if self.peek("(") else {}
                    self.expect(":")
                    field_type, _required, type_signature = self.parse_type_ref()
                    has_default = False
                    if self.peek("="):
                        has_default = True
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
                    fields[field_name] = {"type": field_type, "type_signature": type_signature,
                                          "required": (_required and not has_default)
                                          if kind == "INPUT_OBJECT" else False,
                                          "args": args}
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
            self.types[name] = {"kind": kind, "fields": fields,
                                **({"enum_values": sorted(fields)} if kind == "ENUM" else {})}
        if not self.types:
            raise GraphQLParseError("no GraphQL type definitions found in SDL")
        if self.roots.get("query") not in self.types:
            raise GraphQLParseError("SDL query root type is missing; declare `type Query` or `schema { query: ... }`")
        return {"types": self.types, "roots": self.roots, "directives": self.directives,
                "directives_complete": True, "format": "schema-sdl"}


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


def compare_graphql_schemas(current: dict[str, Any], baseline: dict[str, Any]) -> list[dict[str, Any]]:
    """Compare two normalized GraphQL schemas without inferring runtime behavior."""
    if not isinstance(current, dict) or not isinstance(baseline, dict):
        raise ValueError("GraphQL schema comparison requires normalized schema objects")
    current_types = current.get("types")
    baseline_types = baseline.get("types")
    current_roots = current.get("roots")
    baseline_roots = baseline.get("roots")
    if not isinstance(current_types, dict) or not isinstance(baseline_types, dict):
        raise ValueError("GraphQL schemas require type maps")
    if not isinstance(current_roots, dict) or not isinstance(baseline_roots, dict):
        raise ValueError("GraphQL schemas require root maps")

    changes: list[dict[str, Any]] = []

    def add(change: str, impact: str, path: str, message: str, **extra: Any) -> None:
        item = {"change": change, "impact": impact, "path": path, "message": message}
        item.update(extra)
        changes.append(item)

    ignored_types = {"String", "ID", "Boolean", "Float", "Int"}
    for root_kind in ("query", "mutation", "subscription"):
        old_root = baseline_roots.get(root_kind)
        new_root = current_roots.get(root_kind)
        if old_root != new_root:
            impact = "breaking" if old_root else "non-breaking"
            add("root-type-changed" if old_root else "root-type-added", impact,
                f"/roots/{root_kind}",
                f"The GraphQL {root_kind} root changed from {old_root!r} to {new_root!r}.",
                root=root_kind, baseline_type=old_root, current_type=new_root)

    old_directives = baseline.get("directives", {})
    new_directives = current.get("directives", {})
    if (baseline.get("directives_complete", True) is not True
            or current.get("directives_complete", True) is not True):
        add("directive-definitions-unavailable", "review", "/directives",
            "Directive definitions were not included in one or both introspection snapshots; removals cannot be inferred.")
        old_directives, new_directives = {}, {}
    elif not isinstance(old_directives, dict) or not isinstance(new_directives, dict):
        add("directive-definitions-invalid", "review", "/directives",
            "GraphQL directive definitions could not be compared safely.")
        old_directives, new_directives = {}, {}
    for directive_name in sorted(set(old_directives) - set(new_directives)):
        add("directive-removed", "breaking", f"/directives/{directive_name}",
            f"GraphQL directive @{directive_name} was removed.", graphql_directive=directive_name)
    for directive_name in sorted(set(new_directives) - set(old_directives)):
        add("directive-added", "review", f"/directives/{directive_name}",
            f"GraphQL directive @{directive_name} was added; review whether clients should adopt it.",
            graphql_directive=directive_name)
    for directive_name in sorted(set(old_directives) & set(new_directives)):
        old_directive, new_directive = old_directives[directive_name], new_directives[directive_name]
        path = f"/directives/{directive_name}"
        if not isinstance(old_directive, dict) or not isinstance(new_directive, dict):
            add("directive-definition-invalid", "review", path,
                f"GraphQL directive @{directive_name} could not be compared safely.",
                graphql_directive=directive_name)
            continue
        old_locations = set(old_directive.get("locations", []))
        new_locations = set(new_directive.get("locations", []))
        for location in sorted(old_locations - new_locations):
            add("directive-location-removed", "breaking", path + f"/locations/{location}",
                f"Location {location} was removed from directive @{directive_name}.",
                graphql_directive=directive_name, graphql_location=location)
        for location in sorted(new_locations - old_locations):
            add("directive-location-added", "review", path + f"/locations/{location}",
                f"Location {location} was added to directive @{directive_name}.",
                graphql_directive=directive_name, graphql_location=location)
        old_repeatable = old_directive.get("repeatable") is True
        new_repeatable = new_directive.get("repeatable") is True
        if old_repeatable != new_repeatable:
            impact = "breaking" if old_repeatable and not new_repeatable else "review"
            add("directive-repeatability-changed", impact, path + "/repeatable",
                f"Repeatability of directive @{directive_name} changed.",
                graphql_directive=directive_name, baseline_repeatable=old_repeatable,
                current_repeatable=new_repeatable)
        old_args = old_directive.get("args", {})
        new_args = new_directive.get("args", {})
        if not isinstance(old_args, dict) or not isinstance(new_args, dict):
            add("directive-arguments-invalid", "review", path + "/args",
                f"Arguments for directive @{directive_name} could not be compared safely.",
                graphql_directive=directive_name)
            continue
        for arg_name in sorted(set(old_args) - set(new_args)):
            add("directive-argument-removed", "breaking", path + f"/args/{arg_name}",
                f"Argument {arg_name} was removed from directive @{directive_name}.",
                graphql_directive=directive_name, graphql_argument=arg_name)
        for arg_name in sorted(set(new_args) - set(old_args)):
            arg = new_args[arg_name]
            required = isinstance(arg, dict) and arg.get("required") is True
            add("directive-required-argument-added" if required else "directive-optional-argument-added",
                "breaking" if required else "non-breaking", path + f"/args/{arg_name}",
                f"Argument {arg_name} was added to directive @{directive_name}"
                + (" as required." if required else " as optional."),
                graphql_directive=directive_name, graphql_argument=arg_name)
        for arg_name in sorted(set(old_args) & set(new_args)):
            old_arg, new_arg = old_args[arg_name], new_args[arg_name]
            arg_path = path + f"/args/{arg_name}"
            if not isinstance(old_arg, dict) or not isinstance(new_arg, dict):
                add("directive-argument-invalid", "review", arg_path,
                    f"Argument {arg_name} on directive @{directive_name} could not be compared safely.",
                    graphql_directive=directive_name, graphql_argument=arg_name)
                continue
            old_sig = old_arg.get("type_signature") or old_arg.get("type")
            new_sig = new_arg.get("type_signature") or new_arg.get("type")
            became_required = (old_arg.get("type") == new_arg.get("type")
                               and old_arg.get("required") is False
                               and new_arg.get("required") is True)
            if became_required:
                add("directive-argument-made-required", "breaking", arg_path,
                    f"Argument {arg_name} on directive @{directive_name} became required.",
                    graphql_directive=directive_name, graphql_argument=arg_name)
            elif old_sig != new_sig:
                add("directive-argument-type-changed", "breaking", arg_path,
                    f"Argument {arg_name} on directive @{directive_name} changed type.",
                    graphql_directive=directive_name, graphql_argument=arg_name,
                    baseline_type=old_sig, current_type=new_sig)

    old_names = {name for name in baseline_types
                 if name not in ignored_types and not str(name).startswith("__")}
    new_names = {name for name in current_types
                 if name not in ignored_types and not str(name).startswith("__")}
    for type_name in sorted(old_names - new_names):
        add("type-removed", "breaking", f"/types/{type_name}",
            f"GraphQL type {type_name!r} was removed.", graphql_type=type_name)
    for type_name in sorted(new_names - old_names):
        add("type-added", "non-breaking", f"/types/{type_name}",
            f"GraphQL type {type_name!r} was added.", graphql_type=type_name)

    for type_name in sorted(old_names & new_names):
        old_info = baseline_types[type_name]
        new_info = current_types[type_name]
        if not isinstance(old_info, dict) or not isinstance(new_info, dict):
            add("type-definition-invalid", "review", f"/types/{type_name}",
                f"GraphQL type {type_name!r} could not be compared safely.", graphql_type=type_name)
            continue
        old_kind, new_kind = old_info.get("kind"), new_info.get("kind")
        if old_kind != new_kind:
            add("type-kind-changed", "breaking", f"/types/{type_name}/kind",
                f"GraphQL type {type_name!r} changed kind from {old_kind!r} to {new_kind!r}.",
                graphql_type=type_name, baseline_kind=old_kind, current_kind=new_kind)
            continue
        if old_kind == "UNION":
            old_members = set(old_info.get("members", []))
            new_members = set(new_info.get("members", []))
            for member in sorted(old_members - new_members):
                add("union-member-removed", "breaking", f"/types/{type_name}/members/{member}",
                    f"Possible type {member!r} was removed from union {type_name!r}.",
                    graphql_type=type_name, graphql_member=member)
            for member in sorted(new_members - old_members):
                add("union-member-added", "review", f"/types/{type_name}/members/{member}",
                    f"Possible type {member!r} was added to union {type_name!r}; review exhaustive client handling.",
                    graphql_type=type_name, graphql_member=member)
            continue
        if old_kind == "ENUM":
            old_values = set(old_info.get("enum_values", old_info.get("fields", {}).keys()))
            new_values = set(new_info.get("enum_values", new_info.get("fields", {}).keys()))
            for enum_value in sorted(old_values - new_values):
                add("enum-value-removed", "breaking", f"/types/{type_name}/enum_values/{enum_value}",
                    f"Enum value {type_name}.{enum_value} was removed.",
                    graphql_type=type_name, graphql_enum_value=enum_value)
            for enum_value in sorted(new_values - old_values):
                add("enum-value-added", "review", f"/types/{type_name}/enum_values/{enum_value}",
                    f"Enum value {type_name}.{enum_value} was added; review exhaustive client handling.",
                    graphql_type=type_name, graphql_enum_value=enum_value)
            continue
        old_fields = old_info.get("fields", {})
        new_fields = new_info.get("fields", {})
        if not isinstance(old_fields, dict) or not isinstance(new_fields, dict):
            add("type-fields-invalid", "review", f"/types/{type_name}/fields",
                f"Fields on GraphQL type {type_name!r} could not be compared safely.", graphql_type=type_name)
            continue
        for field_name in sorted(set(old_fields) - set(new_fields)):
            add("field-removed", "breaking", f"/types/{type_name}/fields/{field_name}",
                f"Field {type_name}.{field_name} was removed.", graphql_type=type_name,
                graphql_field=field_name)
        for field_name in sorted(set(new_fields) - set(old_fields)):
            added_field = new_fields[field_name]
            required_input = (old_kind == "INPUT_OBJECT" and isinstance(added_field, dict)
                              and added_field.get("required") is True)
            add("required-input-field-added" if required_input else "field-added",
                "breaking" if required_input else "non-breaking",
                f"/types/{type_name}/fields/{field_name}",
                f"Field {type_name}.{field_name} was added" +
                (" as a required input field." if required_input else "."),
                graphql_type=type_name, graphql_field=field_name)
        for field_name in sorted(set(old_fields) & set(new_fields)):
            old_field, new_field = old_fields[field_name], new_fields[field_name]
            path = f"/types/{type_name}/fields/{field_name}"
            if not isinstance(old_field, dict) or not isinstance(new_field, dict):
                add("field-definition-invalid", "review", path,
                    f"Field {type_name}.{field_name} could not be compared safely.",
                    graphql_type=type_name, graphql_field=field_name)
                continue
            old_signature = old_field.get("type_signature") or old_field.get("type")
            new_signature = new_field.get("type_signature") or new_field.get("type")
            if old_signature != new_signature:
                input_made_required = (old_kind == "INPUT_OBJECT"
                                       and old_field.get("type") == new_field.get("type")
                                       and old_field.get("required") is False
                                       and new_field.get("required") is True)
                if input_made_required:
                    add("input-field-made-required", "breaking", path,
                        f"Input field {type_name}.{field_name} became required.",
                        graphql_type=type_name, graphql_field=field_name)
                else:
                    add("field-type-changed", "breaking", path,
                        f"Field {type_name}.{field_name} changed type from {old_signature!r} to {new_signature!r}.",
                        graphql_type=type_name, graphql_field=field_name,
                        baseline_type=old_signature, current_type=new_signature)
            old_args = old_field.get("args", {})
            new_args = new_field.get("args", {})
            if not isinstance(old_args, dict) or not isinstance(new_args, dict):
                add("field-arguments-invalid", "review", path + "/args",
                    f"Arguments for {type_name}.{field_name} could not be compared safely.",
                    graphql_type=type_name, graphql_field=field_name)
                continue
            for arg_name in sorted(set(old_args) - set(new_args)):
                add("argument-removed", "breaking", path + f"/args/{arg_name}",
                    f"Argument {type_name}.{field_name}({arg_name}) was removed.",
                    graphql_type=type_name, graphql_field=field_name, graphql_argument=arg_name)
            for arg_name in sorted(set(new_args) - set(old_args)):
                arg = new_args[arg_name]
                required = isinstance(arg, dict) and arg.get("required") is True
                add("required-argument-added" if required else "optional-argument-added",
                    "breaking" if required else "non-breaking", path + f"/args/{arg_name}",
                    f"Argument {type_name}.{field_name}({arg_name}) was added"
                    + (" as required." if required else " as optional."),
                    graphql_type=type_name, graphql_field=field_name, graphql_argument=arg_name)
            for arg_name in sorted(set(old_args) & set(new_args)):
                old_arg, new_arg = old_args[arg_name], new_args[arg_name]
                if not isinstance(old_arg, dict) or not isinstance(new_arg, dict):
                    add("argument-definition-invalid", "review", path + f"/args/{arg_name}",
                        f"Argument {type_name}.{field_name}({arg_name}) could not be compared safely.",
                        graphql_type=type_name, graphql_field=field_name, graphql_argument=arg_name)
                    continue
                old_arg_type = old_arg.get("type_signature") or old_arg.get("type")
                new_arg_type = new_arg.get("type_signature") or new_arg.get("type")
                if old_arg_type != new_arg_type:
                    became_required = (old_arg.get("type") == new_arg.get("type")
                                       and old_arg.get("required") is False
                                       and new_arg.get("required") is True)
                    if became_required:
                        add("argument-made-required", "breaking", path + f"/args/{arg_name}",
                            f"Argument {type_name}.{field_name}({arg_name}) became required.",
                            graphql_type=type_name, graphql_field=field_name, graphql_argument=arg_name)
                    else:
                        add("argument-type-changed", "breaking", path + f"/args/{arg_name}",
                            f"Argument {type_name}.{field_name}({arg_name}) changed type from {old_arg_type!r} to {new_arg_type!r}.",
                            graphql_type=type_name, graphql_field=field_name, graphql_argument=arg_name,
                            baseline_type=old_arg_type, current_type=new_arg_type)
                elif old_arg.get("required") is False and new_arg.get("required") is True:
                    add("argument-made-required", "breaking", path + f"/args/{arg_name}",
                        f"Argument {type_name}.{field_name}({arg_name}) became required.",
                        graphql_type=type_name, graphql_field=field_name, graphql_argument=arg_name)
    changes.sort(key=lambda item: (item["path"], item["change"], item["impact"]))
    return changes


def analyze_graphql(schema_path: str, query_path: str | None = None,
                    baseline_path: str | None = None) -> dict[str, Any]:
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
        # The per-operation arrays remain unchanged for existing consumers. The
        # flattened findings stream also carries the operation identity so a
        # downstream aggregator never has to guess which query/mutation produced
        # a field-level observation.
        for operation_result in analyzed:
            for finding in operation_result["findings"]:
                flattened = dict(finding)
                flattened["graphql_operation_type"] = operation_result["operation"]
                operation_name = operation_result.get("name")
                if isinstance(operation_name, str) and operation_name:
                    flattened["graphql_operation_name"] = operation_name
                result["findings"].append(flattened)
        result["query_summary"] = {"operation_count": len(analyzed),
                                   "field_count": sum(x["metrics"]["field_count"] for x in analyzed),
                                   "max_depth": max((x["metrics"]["max_depth"] for x in analyzed), default=0),
                                   "mutation_count": sum(1 for x in analyzed if x["operation"] == "mutation"),
                                   "subscription_count": sum(1 for x in analyzed if x["operation"] == "subscription")}
        if result["query_summary"]["mutation_count"]:
            result["findings"].append({"severity": "info", "code": "graphql-mutation-present",
                                       "message": "The document contains mutation operations; this is an operation type, not evidence of an authorization flaw.",
                                       "field_path": "<document>"})
    if baseline_path:
        baseline_schema = load_graphql_schema(baseline_path)
        changes = compare_graphql_schemas(schema, baseline_schema)
        result["compatibility"] = {
            "baseline_format": baseline_schema["format"],
            "current_format": schema["format"],
            "changes": changes,
            "breaking": sum(1 for item in changes if item["impact"] == "breaking"),
            "review": sum(1 for item in changes if item["impact"] == "review"),
            "non_breaking": sum(1 for item in changes if item["impact"] == "non-breaking"),
        }
    counts = {level: sum(1 for item in result["findings"] if item["severity"] == level)
              for level in ("error", "warning", "info")}
    result["finding_summary"] = counts
    result["status"] = "review_required" if counts["error"] or counts["warning"] else "static_checks_passed"
    return result
