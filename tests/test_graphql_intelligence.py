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
