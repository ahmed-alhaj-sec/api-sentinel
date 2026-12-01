import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]


def _write(path, doc):
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


def test_openapi_audit_detects_missing_path_param_and_response(tmp_path):
    from api_schema_intelligence import analyze_openapi
    doc = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "1"},
           "paths": {"/users/{userId}": {"get": {"operationId": "getUser", "responses": {}}}}}
    report = analyze_openapi(_write(tmp_path / "api.json", doc))
    codes = {x["code"] for x in report["findings"]}
    assert "undeclared-path-parameter" in codes
    assert "missing-responses" in codes
    assert report["status"] == "review_required"


def test_openapi_audit_checks_local_refs_and_security_scheme(tmp_path):
    from api_schema_intelligence import analyze_openapi
    doc = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "1"},
           "paths": {"/items": {"get": {"operationId": "getItems", "security": [{"missingAuth": []}],
                                        "responses": {"200": {"description": "ok", "content": {"application/json": {
                                            "schema": {"$ref": "#/components/schemas/Missing"}}}}}}}},
           "components": {"securitySchemes": {}, "schemas": {}}}
    report = analyze_openapi(_write(tmp_path / "api.json", doc))
    codes = {x["code"] for x in report["findings"]}
    assert "unknown-security-scheme" in codes
    assert "unresolved-local-reference" in codes


def test_schema_diff_marks_removed_operation_and_added_operation(tmp_path):
    from api_schema_intelligence import analyze_openapi
    baseline = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "1"},
                "paths": {"/old": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    current = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "2"},
               "paths": {"/new": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    report = analyze_openapi(_write(tmp_path / "current.json", current),
                             _write(tmp_path / "base.json", baseline))
    changes = {x["change"]: x for x in report["compatibility"]["changes"]}
    assert changes["operation-removed"]["impact"] == "breaking"
    assert changes["operation-added"]["impact"] == "non-breaking"
    assert report["compatibility"]["breaking"] == 1


def test_cli_schema_audit_writes_json_and_fails_for_breaking_diff(tmp_path):
    base = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "1"},
            "paths": {"/old": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    current = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "2"}, "paths": {}}
    base_path, current_path, output = tmp_path / "base.json", tmp_path / "current.json", tmp_path / "report.json"
    base_path.write_text(json.dumps(base), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(ROOT / "api_sentinel.py"), "--schema-audit", str(current_path),
                           "--schema-baseline", str(base_path), "--schema-output", str(output)],
                          capture_output=True, text=True)
    assert proc.returncode == 1
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["compatibility"]["breaking"] == 1


def test_path_item_and_parameter_local_refs_are_resolved(tmp_path):
    from api_schema_intelligence import analyze_openapi
    doc = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "1"},
           "paths": {"/users/{id}": {"$ref": "#/components/pathItems/UserItem"}},
           "components": {"pathItems": {"UserItem": {"parameters": [{"$ref": "#/components/parameters/UserId"}],
                                                           "get": {"responses": {"200": {"description": "ok"}}}}},
                          "parameters": {"UserId": {"name": "id", "in": "path", "required": True,
                                                        "schema": {"type": "string"}}}}}
    report = analyze_openapi(_write(tmp_path / "refs.json", doc))
    codes = {x["code"] for x in report["findings"]}
    assert "undeclared-path-parameter" not in codes
    assert "missing-responses" not in codes


def test_empty_operation_security_is_reported_as_intentionally_public(tmp_path):
    from api_schema_intelligence import analyze_openapi
    doc = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "1"},
           "security": [{"Bearer": []}], "components": {"securitySchemes": {"Bearer": {"type": "http", "scheme": "bearer"}}},
           "paths": {"/health": {"get": {"security": [], "responses": {"200": {"description": "ok"}}}}}}
    report = analyze_openapi(_write(tmp_path / "public.json", doc))
    assert any(x["code"] == "explicitly-public-operation" for x in report["findings"])


def test_new_required_parameter_and_schema_property_are_breaking(tmp_path):
    from api_schema_intelligence import analyze_openapi
    baseline = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "1"},
                "paths": {"/items": {"get": {"parameters": [], "responses": {"200": {"description": "ok"}}}}},
                "components": {"schemas": {"Item": {"type": "object", "properties": {"id": {"type": "string"}}, "required": []}}}}
    current = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "2"},
               "paths": {"/items": {"get": {"parameters": [{"name": "tenant", "in": "query", "required": True,
                                                                       "schema": {"type": "string"}}],
                                                   "responses": {"200": {"description": "ok"}}}}},
               "components": {"schemas": {"Item": {"type": "object", "properties": {"id": {"type": "string"}},
                                              "required": ["id"]}}}}
    report = analyze_openapi(_write(tmp_path / "current.json", current),
                             _write(tmp_path / "baseline.json", baseline))
    changes = {item["change"]: item for item in report["compatibility"]["changes"]}
    assert changes["required-parameter-added"]["impact"] == "breaking"
    assert changes["schema-property-now-required"]["impact"] == "breaking"


def test_non_string_operation_id_is_a_reported_error(tmp_path):
    from api_schema_intelligence import analyze_openapi
    doc = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "1"},
           "paths": {"/items": {"get": {"operationId": ["bad"], "responses": {"200": {"description": "ok"}}}}}}
    report = analyze_openapi(_write(tmp_path / "invalid.json", doc))
    assert any(item["code"] == "invalid-operation-id" for item in report["findings"])
