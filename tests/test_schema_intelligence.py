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


def test_schema_diff_detects_explicitly_public_operation_as_security_regression():
    from api_schema_intelligence import compare_schemas
    baseline = {
        "openapi": "3.0.3", "info": {"title": "Demo", "version": "1"},
        "security": [{"Bearer": []}],
        "components": {"securitySchemes": {"Bearer": {"type": "http", "scheme": "bearer"}}},
        "paths": {"/profile": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    current = {
        "openapi": "3.0.3", "info": {"title": "Demo", "version": "2"},
        "security": [{"Bearer": []}],
        "components": {"securitySchemes": {"Bearer": {"type": "http", "scheme": "bearer"}}},
        "paths": {"/profile": {"get": {"security": [], "responses": {"200": {"description": "ok"}}}}},
    }
    changes = compare_schemas(current, baseline)
    assert any(item["change"] == "operation-security-weakened" and
               item["impact"] == "security-regression" for item in changes)


def test_security_scope_reduction_is_downgrade_but_public_to_auth_is_not():
    from api_schema_intelligence import compare_schemas
    base = {"openapi": "3.0.3", "info": {"version": "1"},
            "components": {"securitySchemes": {"OAuth": {"type": "oauth2"}}},
            "paths": {"/data": {"get": {"security": [{"OAuth": ["read", "write"]}],
                                       "responses": {"200": {"description": "ok"}}}}}}
    weaker = json.loads(json.dumps(base))
    weaker["info"]["version"] = "2"
    weaker["paths"]["/data"]["get"]["security"] = [{"OAuth": ["read"]}]
    assert any(item["impact"] == "security-regression" for item in compare_schemas(weaker, base))
    public = json.loads(json.dumps(base))
    public["info"]["version"] = "3"
    public["paths"]["/data"]["get"]["security"] = []
    restored = json.loads(json.dumps(public))
    restored["paths"]["/data"]["get"]["security"] = [{"OAuth": ["read"]}]
    assert not any(item["impact"] == "security-regression" for item in compare_schemas(restored, public))


def test_schema_diff_finds_nested_sensitive_and_constraint_changes():
    from api_schema_intelligence import compare_schemas
    baseline = {"openapi": "3.0.3", "info": {"version": "1"},
                "components": {"schemas": {"Profile": {"type": "object", "properties": {
                    "profile": {"type": "object", "properties": {
                        "email": {"type": "string", "readOnly": True,
                                  "x-data-classification": "personal", "maxLength": 120}}}}}}}}
    current = json.loads(json.dumps(baseline))
    current["info"]["version"] = "2"
    email = current["components"]["schemas"]["Profile"]["properties"]["profile"]["properties"]["email"]
    email["readOnly"] = False
    email["x-data-classification"] = "public"
    email["maxLength"] = 80
    changes = compare_schemas(current, baseline)
    impacts = {(item["change"], item["impact"]) for item in changes}
    assert ("schema-read-only-removed", "security-regression") in impacts
    assert ("schema-data-classification-changed", "security-regression") in impacts
    assert ("schema-constraint-tightened", "breaking") in impacts


def test_schema_diff_checks_request_inline_schema_and_pointer_escape():
    from api_schema_intelligence import compare_schemas
    baseline = {"openapi": "3.0.3", "info": {"version": "1"},
                "paths": {"/accounts": {"post": {
                    "requestBody": {"content": {"application/json": {"schema": {
                        "type": "object", "properties": {"profile/email": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "ok"}}}}}}
    current = json.loads(json.dumps(baseline))
    current["info"]["version"] = "2"
    schema = current["paths"]["/accounts"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    schema["properties"]["profile/email"]["type"] = "integer"
    changes = compare_schemas(current, baseline)
    assert any(item["change"] == "schema-type-changed" and "profile~1email" in item["path"]
               for item in changes)


def test_cli_schema_security_regression_fails_gate(tmp_path):
    base = {"openapi": "3.0.3", "info": {"title": "Demo", "version": "1"},
            "security": [{"Bearer": []}],
            "components": {"securitySchemes": {"Bearer": {"type": "http", "scheme": "bearer"}}},
            "paths": {"/me": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    current = json.loads(json.dumps(base))
    current["info"]["version"] = "2"
    current["paths"]["/me"]["get"]["security"] = []
    base_path, current_path, output = tmp_path / "base.json", tmp_path / "current.json", tmp_path / "out.json"
    base_path.write_text(json.dumps(base), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(ROOT / "api_sentinel.py"), "--schema-audit", str(current_path),
                           "--schema-baseline", str(base_path), "--schema-output", str(output)],
                          capture_output=True, text=True)
    assert proc.returncode == 1
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["compatibility"]["security_regressions"] == 1


def test_removing_global_security_requirement_is_security_regression():
    from api_schema_intelligence import compare_schemas
    baseline = {"openapi": "3.0.3", "info": {"version": "1"},
                "security": [{"Bearer": []}],
                "components": {"securitySchemes": {"Bearer": {"type": "http", "scheme": "bearer"}}},
                "paths": {"/me": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    current = json.loads(json.dumps(baseline))
    current["info"]["version"] = "2"
    current.pop("security")
    changes = compare_schemas(current, baseline)
    assert any(item["change"] == "operation-security-weakened" and
               item["impact"] == "security-regression" for item in changes)


def test_replaced_authentication_scheme_is_review_not_automatic_regression():
    from api_schema_intelligence import compare_schemas
    baseline = {"openapi": "3.0.3", "info": {"version": "1"},
                "components": {"securitySchemes": {"Bearer": {"type": "http", "scheme": "bearer"}}},
                "paths": {"/me": {"get": {"security": [{"Bearer": []}],
                                          "responses": {"200": {"description": "ok"}}}}}}
    current = {"openapi": "3.0.3", "info": {"version": "2"},
               "components": {"securitySchemes": {"AccessToken": {"type": "http", "scheme": "bearer"}}},
               "paths": {"/me": {"get": {"security": [{"AccessToken": []}],
                                         "responses": {"200": {"description": "ok"}}}}}}
    changes = compare_schemas(current, baseline)
    assert changes
    assert not any(item["impact"] == "security-regression" for item in changes)
    assert all(item["impact"] in {"review", "info", "non-breaking"} for item in changes)


def test_public_empty_security_alternative_is_not_misread_as_protected_baseline():
    from api_schema_intelligence import compare_schemas
    baseline = {"openapi": "3.0.3", "info": {"version": "1"},
                "security": [{}],
                "paths": {"/public": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    current = json.loads(json.dumps(baseline))
    current["info"]["version"] = "2"
    current["security"] = []
    changes = compare_schemas(current, baseline)
    assert not any(item["impact"] == "security-regression" for item in changes)


def test_schema_diff_detects_property_removal_and_optional_field_transition():
    from api_schema_intelligence import compare_schemas

    baseline = {
        "openapi": "3.0.3", "info": {"version": "1"},
        "components": {"schemas": {"Profile": {
            "type": "object",
            "required": ["email"],
            "properties": {"email": {"type": "string"}, "displayName": {"type": "string"}},
        }}},
    }
    removed = json.loads(json.dumps(baseline))
    removed["info"]["version"] = "2"
    removed["components"]["schemas"]["Profile"]["properties"].pop("displayName")
    removed_changes = compare_schemas(removed, baseline)
    assert any(item["change"] == "schema-property-removed" and item["impact"] == "breaking"
               for item in removed_changes)

    optional = json.loads(json.dumps(baseline))
    optional["info"]["version"] = "3"
    optional["components"]["schemas"]["Profile"]["required"] = []
    optional_changes = compare_schemas(optional, baseline)
    assert any(item["change"] == "schema-property-no-longer-required" and
               item["impact"] == "non-breaking" for item in optional_changes)


def test_schema_diff_detects_request_body_and_response_removals():
    from api_schema_intelligence import compare_schemas

    baseline = {
        "openapi": "3.0.3", "info": {"version": "1"},
        "paths": {"/profile": {"post": {
            "requestBody": {"required": True, "content": {"application/json": {
                "schema": {"type": "object", "properties": {"email": {"type": "string"}}},
            }}},
            "responses": {
                "200": {"description": "OK"},
                "404": {"description": "Not found"},
            },
        }}},
    }
    current = json.loads(json.dumps(baseline))
    current["info"]["version"] = "2"
    operation = current["paths"]["/profile"]["post"]
    operation.pop("requestBody")
    operation["responses"].pop("404")

    changes = compare_schemas(current, baseline)
    impacts = {(item["change"], item["impact"]) for item in changes}
    assert ("request-body-removed", "breaking") in impacts
    assert ("response-removed", "breaking") in impacts


def test_security_scheme_configuration_change_is_review_not_automatic_regression():
    from api_schema_intelligence import compare_schemas

    baseline = {
        "openapi": "3.0.3", "info": {"version": "1"},
        "components": {"securitySchemes": {"ApiAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": {"/profile": {"get": {"security": [{"ApiAuth": []}],
                                          "responses": {"200": {"description": "OK"}}}}},
    }
    current = json.loads(json.dumps(baseline))
    current["info"]["version"] = "2"
    current["components"]["securitySchemes"]["ApiAuth"]["scheme"] = "basic"

    changes = compare_schemas(current, baseline)
    assert any(item["change"] == "security-scheme-changed" and item["impact"] == "review"
               for item in changes)
    assert not any(item["impact"] == "security-regression" for item in changes)


def test_schema_diff_resolves_referenced_request_bodies_for_requiredness_and_schema():
    from api_schema_intelligence import compare_schemas

    baseline = {
        "openapi": "3.0.3", "info": {"version": "1"},
        "paths": {"/accounts": {"post": {
            "requestBody": {"$ref": "#/components/requestBodies/AccountInput"},
            "responses": {"201": {"description": "Created"}},
        }}},
        "components": {"requestBodies": {"AccountInput": {
            "required": False,
            "content": {"application/json": {"schema": {
                "type": "object", "properties": {"age": {"type": "string"}},
            }}}
        }}},
    }
    current = json.loads(json.dumps(baseline))
    current["info"]["version"] = "2"
    request_body = current["components"]["requestBodies"]["AccountInput"]
    request_body["required"] = True
    request_body["content"]["application/json"]["schema"]["properties"]["age"]["type"] = "integer"

    changes = compare_schemas(current, baseline)
    impacts = {(item["change"], item["impact"]) for item in changes}
    assert ("request-body-now-required", "breaking") in impacts
    assert ("schema-type-changed", "breaking") in impacts


def test_schema_diff_resolves_referenced_request_body_removal_without_false_addition():
    from api_schema_intelligence import compare_schemas

    baseline = {
        "openapi": "3.0.3", "info": {"version": "1"},
        "paths": {"/accounts": {"post": {
            "requestBody": {"$ref": "#/components/requestBodies/AccountInput"},
            "responses": {"201": {"description": "Created"}},
        }}},
        "components": {"requestBodies": {"AccountInput": {
            "required": True,
            "content": {"application/json": {"schema": {"type": "object"}}},
        }}},
    }
    current = json.loads(json.dumps(baseline))
    current["info"]["version"] = "2"
    current["paths"]["/accounts"]["post"].pop("requestBody")
    changes = compare_schemas(current, baseline)
    assert any(item["change"] == "request-body-removed" and item["impact"] == "breaking"
               for item in changes)
    assert not any(item["change"] == "request-body-now-required" for item in changes)
