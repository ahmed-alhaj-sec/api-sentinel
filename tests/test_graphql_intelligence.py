import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def test_sdl_and_query_static_analysis():
    from graphql_intelligence import analyze_graphql
    report = analyze_graphql(str(ROOT / "examples/graphql/schema.graphql"),
                             str(ROOT / "examples/graphql/operations.graphql"))
    assert report["schema_format"] == "schema-sdl"
    assert report["schema_summary"]["query_root"] == "QueryRoot"
    assert report["query_summary"]["operation_count"] == 2
    assert report["query_summary"]["mutation_count"] == 1
    assert any(x["code"] == "graphql-sensitive-name" for x in report["findings"])
    assert not any(x["code"] == "graphql-unknown-field" for x in report["findings"])


def test_unknown_field_and_required_argument_are_validation_errors(tmp_path):
    schema = tmp_path / "schema.graphql"
    query = tmp_path / "query.graphql"
    schema.write_text("type Query { user(id: ID!): User } type User { id: ID! }", encoding="utf-8")
    query.write_text("{ user { missing } }", encoding="utf-8")
    from graphql_intelligence import analyze_graphql
    report = analyze_graphql(str(schema), str(query))
    codes = {x["code"] for x in report["findings"]}
    assert "graphql-missing-required-argument" in codes


def test_introspection_json_schema_supported(tmp_path):
    schema = tmp_path / "schema.json"
    schema.write_text(json.dumps({"data": {"__schema": {
        "queryType": {"name": "Query"}, "types": [
            {"name": "Query", "kind": "OBJECT", "fields": [{"name": "ping", "args": [],
             "type": {"kind": "SCALAR", "name": "String", "ofType": None}}]},
            {"name": "String", "kind": "SCALAR", "fields": None}
        ]
    }}}), encoding="utf-8")
    from graphql_intelligence import analyze_graphql
    report = analyze_graphql(str(schema))
    assert report["schema_format"] == "introspection-json"
    assert report["schema_summary"]["types"] == 2


def test_cli_graphql_mode_does_not_require_authorization_ack():
    proc = subprocess.run([sys.executable, str(ROOT / "api_sentinel.py"),
                           "--graphql-schema", str(ROOT / "examples/graphql/schema.graphql"),
                           "--graphql-query", str(ROOT / "examples/graphql/operations.graphql")],
                          capture_output=True, text=True)
    assert proc.returncode == 0
    assert "GraphQL Intelligence" in proc.stdout
    assert "does not require --yes-i-am-authorized" not in proc.stderr


def test_fragments_aliases_enum_scalar_and_nested_arguments(tmp_path):
    from graphql_intelligence import analyze_graphql
    schema = tmp_path / "schema.graphql"
    query = tmp_path / "query.graphql"
    schema.write_text('''
      scalar Date
      enum State { ACTIVE INACTIVE }
      input Filter { state: State }
      type Query { users(filter: Filter): [User!]! }
      type User { id: ID! state: State }
    ''', encoding="utf-8")
    query.write_text('''
      query Users { people: users(filter: {state: ACTIVE}) { ...UserFields } }
      fragment UserFields on User { id state }
    ''', encoding="utf-8")
    report = analyze_graphql(str(schema), str(query))
    assert report["query_summary"]["field_count"] == 3
    assert report["operations"][0]["metrics"]["alias_count"] == 1
    assert not any(item["severity"] == "error" for item in report["findings"])


def test_unknown_fragment_type_and_cycle_are_reported(tmp_path):
    from graphql_intelligence import analyze_graphql
    schema = tmp_path / "schema.graphql"
    query = tmp_path / "query.graphql"
    schema.write_text("type Query { user: User } type User { id: ID }", encoding="utf-8")
    query.write_text("query Read { user { ...A } } fragment A on User { ...B } fragment B on Missing { ...A }", encoding="utf-8")
    report = analyze_graphql(str(schema), str(query))
    codes = {item["code"] for item in report["findings"]}
    assert "graphql-unknown-fragment-type" in codes


def test_duplicate_operation_names_are_reported(tmp_path):
    from graphql_intelligence import analyze_graphql
    schema = tmp_path / "schema.graphql"
    query = tmp_path / "query.graphql"
    schema.write_text("type Query { ping: String }", encoding="utf-8")
    query.write_text("query Same { ping } query Same { ping }", encoding="utf-8")
    report = analyze_graphql(str(schema), str(query))
    assert any(item["code"] == "graphql-duplicate-operation-name" for item in report["findings"])


def test_flattened_graphql_findings_retain_operation_identity(tmp_path):
    from graphql_intelligence import analyze_graphql

    schema = tmp_path / "schema.graphql"
    query = tmp_path / "operations.graphql"
    schema.write_text(
        "type Query { viewer: Account } type Mutation { viewer: Account } "
        "type Account { id: ID! }",
        encoding="utf-8",
    )
    query.write_text(
        "query ReadViewer { viewer { missingField } } "
        "mutation UpdateViewer { viewer { missingField } }",
        encoding="utf-8",
    )

    report = analyze_graphql(str(schema), str(query))
    findings = [item for item in report["findings"] if item["code"] == "graphql-unknown-field"]

    assert {(item["graphql_operation_type"], item["graphql_operation_name"]) for item in findings} == {
        ("query", "ReadViewer"), ("mutation", "UpdateViewer")
    }
    # Nested operation findings keep their existing shape for backward compatibility.
    assert all("graphql_operation_name" not in item for op in report["operations"] for item in op["findings"])


def test_graphql_schema_compatibility_detects_breaking_and_non_breaking_changes(tmp_path):
    from graphql_intelligence import analyze_graphql

    baseline = tmp_path / "baseline.graphql"
    current = tmp_path / "current.graphql"
    baseline.write_text(
        "type Query { user(id: ID!): User } type User { id: ID! name: String }",
        encoding="utf-8",
    )
    current.write_text(
        "type Query { user(id: ID!, tenant: ID!): User search(term: String): [User!]! } "
        "type User { id: ID! displayName: String } type AuditEvent { id: ID! }",
        encoding="utf-8",
    )

    report = analyze_graphql(str(current), baseline_path=str(baseline))
    changes = report["compatibility"]["changes"]
    change_keys = {(item["change"], item.get("graphql_type"), item.get("graphql_field"),
                    item.get("graphql_argument")) for item in changes}

    assert ("required-argument-added", "Query", "user", "tenant") in change_keys
    assert ("field-removed", "User", "name", None) in change_keys
    assert ("field-added", "User", "displayName", None) in change_keys
    assert ("field-added", "Query", "search", None) in change_keys
    assert ("type-added", "AuditEvent", None, None) in change_keys
    assert report["compatibility"]["breaking"] == 2
    assert report["compatibility"]["non_breaking"] == 3


def test_graphql_schema_compatibility_preserves_wrapped_type_signatures(tmp_path):
    from graphql_intelligence import analyze_graphql

    baseline = tmp_path / "baseline.graphql"
    current = tmp_path / "current.graphql"
    baseline.write_text("type Query { users: [User] } type User { id: ID }", encoding="utf-8")
    current.write_text("type Query { users: [User!]! } type User { id: ID! }", encoding="utf-8")

    report = analyze_graphql(str(current), baseline_path=str(baseline))
    changes = [item for item in report["compatibility"]["changes"]
               if item["change"] == "field-type-changed"]
    assert {item["path"] for item in changes} == {
        "/types/Query/fields/users", "/types/User/fields/id"
    }
    assert next(item for item in changes if item["graphql_field"] == "users")["current_type"] == "[User!]!"


def test_graphql_compatibility_detects_required_argument_relaxation_and_new_required_arg(tmp_path):
    from graphql_intelligence import analyze_graphql

    baseline = tmp_path / "baseline.graphql"
    current = tmp_path / "current.graphql"
    baseline.write_text("type Query { user(id: ID, filter: String): User } type User { id: ID }",
                        encoding="utf-8")
    current.write_text("type Query { user(id: ID!, filter: String, tenant: ID!): User } type User { id: ID }",
                       encoding="utf-8")

    report = analyze_graphql(str(current), baseline_path=str(baseline))
    changes = report["compatibility"]["changes"]
    assert any(item["change"] == "argument-made-required" and item["graphql_argument"] == "id"
               for item in changes)
    assert any(item["change"] == "required-argument-added" and item["graphql_argument"] == "tenant"
               for item in changes)
    assert report["compatibility"]["breaking"] == 2


def test_graphql_cli_accepts_baseline_and_reports_compatibility(tmp_path):
    current = tmp_path / "current.graphql"
    baseline = tmp_path / "baseline.graphql"
    current.write_text("type Query { ping: String }", encoding="utf-8")
    baseline.write_text("type Query { ping: String oldField: String }", encoding="utf-8")
    output = tmp_path / "graphql.json"

    proc = subprocess.run(
        [sys.executable, str(ROOT / "api_sentinel.py"), "--graphql-schema", str(current),
         "--graphql-baseline", str(baseline), "--graphql-output", str(output)],
        capture_output=True, text=True,
    )
    assert proc.returncode == 1, proc.stderr
    assert "GraphQL compatibility: changes=1, breaking=1" in proc.stdout
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["compatibility"]["changes"][0]["change"] == "field-removed"


def test_graphql_compatibility_covers_enum_values_unions_and_required_input_fields(tmp_path):
    from graphql_intelligence import analyze_graphql

    baseline = tmp_path / "baseline.graphql"
    current = tmp_path / "current.graphql"
    baseline.write_text(
        "enum Status { ACTIVE DISABLED } "
        "type User { id: ID! } type Team { id: ID! } "
        "union SearchResult = User | Team "
        "input UserFilter { term: String } "
        "type Query { search: [SearchResult] }",
        encoding="utf-8",
    )
    current.write_text(
        "enum Status { ACTIVE PENDING } "
        "type User { id: ID! } type Team { id: ID! } type Group { id: ID! } "
        "union SearchResult = User | Group "
        "input UserFilter { term: String! includeDisabled: Boolean! } "
        "type Query { search: [SearchResult] }",
        encoding="utf-8",
    )

    report = analyze_graphql(str(current), baseline_path=str(baseline))
    codes = {item["change"] for item in report["compatibility"]["changes"]}
    assert "enum-value-removed" in codes
    assert "enum-value-added" in codes
    assert "union-member-removed" in codes
    assert "union-member-added" in codes
    assert "required-input-field-added" in codes
    assert "input-field-made-required" in codes


def test_graphql_introspection_compatibility_keeps_nested_wrappers(tmp_path):
    from graphql_intelligence import analyze_graphql

    def named(name):
        return {"kind": "SCALAR", "name": name, "ofType": None}

    baseline = {
        "data": {"__schema": {"queryType": {"name": "Query"}, "types": [
            {"name": "Query", "kind": "OBJECT", "fields": [
                {"name": "users", "args": [], "type": {
                    "kind": "LIST", "name": None, "ofType": named("User")}}]},
            {"name": "User", "kind": "OBJECT", "fields": [
                {"name": "id", "args": [], "type": named("ID")} ]},
            {"name": "ID", "kind": "SCALAR", "fields": None},
        ]}}}
    current = {
        "data": {"__schema": {"queryType": {"name": "Query"}, "types": [
            {"name": "Query", "kind": "OBJECT", "fields": [
                {"name": "users", "args": [], "type": {
                    "kind": "NON_NULL", "name": None,
                    "ofType": {"kind": "LIST", "name": None,
                              "ofType": {"kind": "NON_NULL", "name": None,
                                        "ofType": named("User")}}}}]},
            {"name": "User", "kind": "OBJECT", "fields": [
                {"name": "id", "args": [], "type": named("ID")} ]},
            {"name": "ID", "kind": "SCALAR", "fields": None},
        ]}}}
    old_path, new_path = tmp_path / "old.json", tmp_path / "new.json"
    old_path.write_text(json.dumps(baseline), encoding="utf-8")
    new_path.write_text(json.dumps(current), encoding="utf-8")

    report = analyze_graphql(str(new_path), baseline_path=str(old_path))
    change = next(item for item in report["compatibility"]["changes"]
                  if item["change"] == "field-type-changed")
    assert change["current_type"] == "[User!]!"


def test_graphql_input_field_defaults_do_not_become_required(tmp_path):
    from graphql_intelligence import analyze_graphql

    baseline = tmp_path / "baseline.graphql"
    current = tmp_path / "current.graphql"
    baseline.write_text('input Filter { term: String = "all" } type Query { search(filter: Filter): String }',
                        encoding="utf-8")
    current.write_text('input Filter { term: String = "all" page: Int = 1 } type Query { search(filter: Filter): String }',
                       encoding="utf-8")

    report = analyze_graphql(str(current), baseline_path=str(baseline))
    addition = next(item for item in report["compatibility"]["changes"]
                    if item["change"] == "field-added")
    assert addition["graphql_field"] == "page"
    assert report["compatibility"]["breaking"] == 0


def test_graphql_compatibility_detects_root_type_changes(tmp_path):
    from graphql_intelligence import analyze_graphql

    baseline = tmp_path / "baseline.graphql"
    current = tmp_path / "current.graphql"
    baseline.write_text("type Query { ping: String }", encoding="utf-8")
    current.write_text("schema { query: Root } type Root { ping: String }", encoding="utf-8")

    report = analyze_graphql(str(current), baseline_path=str(baseline))
    assert any(item["change"] == "root-type-changed" and item["root"] == "query"
               for item in report["compatibility"]["changes"])


def test_graphql_directive_schema_compatibility_detects_locations_and_arguments(tmp_path):
    from graphql_intelligence import analyze_graphql

    baseline = tmp_path / "baseline.graphql"
    current = tmp_path / "current.graphql"
    baseline.write_text(
        "directive @auth(role: String) on FIELD_DEFINITION | OBJECT "
        "type Query { ping: String }",
        encoding="utf-8",
    )
    current.write_text(
        "directive @auth(role: String!, tenant: ID) repeatable on FIELD_DEFINITION "
        "directive @audit on OBJECT "
        "type Query { ping: String }",
        encoding="utf-8",
    )

    report = analyze_graphql(str(current), baseline_path=str(baseline))
    changes = report["compatibility"]["changes"]
    change_keys = {(item["change"], item.get("graphql_directive"), item.get("graphql_argument"),
                    item.get("graphql_location")) for item in changes}

    assert ("directive-location-removed", "auth", None, "OBJECT") in change_keys
    assert ("directive-argument-made-required", "auth", "role", None) in change_keys
    assert ("directive-optional-argument-added", "auth", "tenant", None) in change_keys
    assert ("directive-repeatability-changed", "auth", None, None) in change_keys
    assert ("directive-added", "audit", None, None) in change_keys
    assert report["compatibility"]["breaking"] == 2
    assert report["compatibility"]["review"] == 2
    assert report["compatibility"]["non_breaking"] == 1


def test_graphql_introspection_directive_compatibility(tmp_path):
    from graphql_intelligence import analyze_graphql

    def named(name):
        return {"kind": "SCALAR", "name": name, "ofType": None}

    def schema(directive_name, locations, required):
        return {"data": {"__schema": {
            "queryType": {"name": "Query"},
            "types": [{"name": "Query", "kind": "OBJECT", "fields": [
                {"name": "ping", "args": [], "type": named("String")} ]},
                {"name": "String", "kind": "SCALAR", "fields": None}],
            "directives": [{"name": directive_name, "isRepeatable": False,
                "locations": locations, "args": [{"name": "role", "defaultValue": None,
                    "type": ({"kind": "NON_NULL", "name": None, "ofType": named("String")}
                             if required else named("String"))}]}],
        }}}

    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    baseline.write_text(json.dumps(schema("auth", ["FIELD_DEFINITION", "OBJECT"], False)), encoding="utf-8")
    current.write_text(json.dumps(schema("auth", ["FIELD_DEFINITION"], True)), encoding="utf-8")
    report = analyze_graphql(str(current), baseline_path=str(baseline))
    codes = {item["change"] for item in report["compatibility"]["changes"]}
    assert "directive-location-removed" in codes
    assert "directive-argument-made-required" in codes


def test_graphql_introspection_omitted_directives_are_not_misreported_as_removed(tmp_path):
    from graphql_intelligence import analyze_graphql

    def named(name):
        return {"kind": "SCALAR", "name": name, "ofType": None}

    old = {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "types": [{"name": "Query", "kind": "OBJECT", "fields": [
            {"name": "ping", "args": [], "type": named("String")} ]},
            {"name": "String", "kind": "SCALAR", "fields": None}],
        "directives": [{"name": "auth", "isRepeatable": False,
            "locations": ["FIELD_DEFINITION"], "args": []}],
    }}}
    # The newer introspection selection omitted __schema.directives entirely.
    new = {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "types": old["data"]["__schema"]["types"],
    }}}
    baseline, current = tmp_path / "old.json", tmp_path / "new.json"
    baseline.write_text(json.dumps(old), encoding="utf-8")
    current.write_text(json.dumps(new), encoding="utf-8")
    report = analyze_graphql(str(current), baseline_path=str(baseline))
    changes = report["compatibility"]["changes"]
    assert any(item["change"] == "directive-definitions-unavailable" for item in changes)
    assert not any(item["change"] == "directive-removed" for item in changes)
    assert report["compatibility"]["review"] == 1
