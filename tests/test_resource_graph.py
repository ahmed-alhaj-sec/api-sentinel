import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))
import api_sentinel as s  # noqa: E402


DOC = {
    "openapi": "3.0.3",
    "paths": {
        "/users/{user_id}/orders": {
            "get": {"operationId": "listUserOrders"},
        },
        "/orders/{id}": {
            "get": {
                "operationId": "getOrder",
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/Order"}
                            }
                        }
                    }
                },
            }
        },
        "/orders": {
            "post": {"operationId": "createOrder"},
        },
    },
    "components": {
        "schemas": {
            "Order": {
                "properties": {
                    "id": {"type": "integer"},
                    "user_id": {"type": "integer"},
                    "item": {"type": "string"},
                }
            }
        }
    },
}


def test_infers_order_resource_with_owner_field():
    graph = s.infer_resource_graph(DOC)
    assert "Order" in graph["resources"]
    assert "user_id" in graph["resources"]["Order"]["owner_fields"]
    # the Order's own primary key must NOT be treated as an ownership field
    assert "id" not in graph["resources"]["Order"]["owner_fields"]


def test_infers_user_owns_order_relationship():
    graph = s.infer_resource_graph(DOC)
    assert any(
        e["from"] == "User" and e["to"] == "Order" and e["via"] == "user_id"
        for e in graph["relationships"]
    )


def test_format_graph_runs_without_error():
    graph = s.infer_resource_graph(DOC)
    text = s.format_graph(graph)
    assert "Order" in text
    assert isinstance(text, str) and len(text) > 0


def test_nested_path_keeps_parent_ids_separate_from_resource_id_and_owner_fields():
    doc = {
        "openapi": "3.0.3",
        "paths": {
            "/organizations/{organization_id}/users/{user_id}/orders/{order_id}": {
                "get": {
                    "responses": {"200": {"content": {"application/json": {
                        "schema": {"$ref": "#/components/schemas/Order"}
                    }}}}
                }
            }
        },
        "components": {"schemas": {"Order": {"properties": {
            "order_id": {"type": "integer"},
            "organization_id": {"type": "integer"},
            "user_id": {"type": "integer"},
            "item": {"type": "string"},
        }}}},
    }

    graph = s.infer_resource_graph(doc)

    assert graph["resources"]["Order"]["id_params"] == ["order_id"]
    assert graph["resources"]["Order"]["owner_fields"] == ["organization_id", "user_id"]
    edges = {(edge["from"], edge["to"], edge["via"], edge["relation"]): edge
             for edge in graph["relationships"]}
    assert set(edges) == {
        ("User", "Order", "user_id", "owns"),
        ("Organization", "Order", "organization_id", "scoped_by"),
    }
    assert edges[("User", "Order", "user_id", "owns")]["ownership_candidate"] is True
    assert edges[("User", "Order", "user_id", "owns")]["ownership_verified"] is False
    assert edges[("User", "Order", "user_id", "owns")]["path_evidence"] == [{
        "path": "/organizations/{organization_id}/users/{user_id}/orders/{order_id}",
        "response_field_match": True,
        "matched_field": "user_id",
    }]
    assert edges[("Organization", "Order", "organization_id", "scoped_by")]["ownership_candidate"] is False


def test_resource_graph_deduplicates_repeated_relationships_across_route_variants():
    doc = {
        "openapi": "3.0.3",
        "paths": {
            "/users/{user_id}/orders": {
                "get": {},
            },
            "/users/{user_id}/orders/{order_id}": {
                "get": {},
            }
        },
    }

    graph = s.infer_resource_graph(doc)

    assert len(graph["relationships"]) == 1
    edge = graph["relationships"][0]
    assert (edge["from"], edge["to"], edge["via"], edge["relation"]) == (
        "User", "Order", "user_id", "owns")
    assert edge["ownership_candidate"] is False
    assert edge["ownership_verified"] is False
    assert edge["path_evidence"] == [
        {"path": "/users/{user_id}/orders", "response_field_match": False},
        {"path": "/users/{user_id}/orders/{order_id}", "response_field_match": False},
    ]


def test_infers_owner_fields_from_202_response_reference_and_composed_schema():
    doc = {
        "openapi": "3.0.3",
        "paths": {
            "/teams/{team_id}/tickets/{ticket_id}": {
                "get": {
                    "responses": {
                        "202": {"$ref": "#/components/responses/TicketAccepted"}
                    }
                }
            }
        },
        "components": {
            "responses": {
                "TicketAccepted": {
                    "description": "Accepted",
                    "content": {"application/json": {"schema": {
                        "allOf": [
                            {"$ref": "#/components/schemas/TicketCore"},
                            {"type": "object", "properties": {
                                "ticket_id": {"type": "integer"},
                                "team_id": {"type": "integer"},
                            }},
                        ]
                    }}},
                }
            },
            "schemas": {
                "TicketCore": {"type": "object", "properties": {
                    "assignee_id": {"type": "integer"},
                    "title": {"type": "string"},
                }}
            },
        },
    }

    graph = s.infer_resource_graph(doc)

    assert graph["resources"]["Ticket"]["id_params"] == ["ticket_id"]
    assert graph["resources"]["Ticket"]["owner_fields"] == ["assignee_id", "team_id"]
    edge = graph["relationships"][0]
    assert (edge["from"], edge["to"], edge["via"], edge["relation"]) == (
        "Team", "Ticket", "team_id", "owns")
    assert edge["ownership_candidate"] is True
    assert edge["ownership_verified"] is False
    assert edge["path_evidence"][0]["matched_field"] == "team_id"


def test_response_field_corroboration_is_path_local_not_resource_aggregate():
    doc = {
        "openapi": "3.0.3",
        "paths": {
            "/users/{user_id}/orders/{order_id}": {
                "get": {"responses": {"200": {"content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/OrderSummary"}
                }}}}}
            },
            "/orders": {
                "get": {"responses": {"200": {"content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/OrderWithOwner"}
                }}}}}
            },
        },
        "components": {"schemas": {
            "OrderSummary": {"type": "object", "properties": {
                "order_id": {"type": "string"}, "title": {"type": "string"}
            }},
            "OrderWithOwner": {"type": "object", "properties": {
                "order_id": {"type": "string"}, "user_id": {"type": "string"}
            }},
        }},
    }

    graph = s.infer_resource_graph(doc)
    assert "user_id" in graph["resources"]["Order"]["owner_fields"]
    edge = graph["relationships"][0]
    assert edge["ownership_candidate"] is False
    assert edge["ownership_verified"] is False
    assert edge["path_evidence"] == [{
        "path": "/users/{user_id}/orders/{order_id}",
        "response_field_match": False,
    }]


def test_response_field_match_marks_candidate_but_never_verified_ownership():
    doc = {
        "openapi": "3.0.3",
        "paths": {"/users/{user_id}/orders/{order_id}": {
            "get": {"responses": {"200": {"content": {"application/json": {
                "schema": {"type": "object", "properties": {
                    "order_id": {"type": "string"}, "user_id": {"type": "string"}
                }}
            }}}}}
        }},
    }
    graph = s.infer_resource_graph(doc)
    edge = graph["relationships"][0]
    assert edge["ownership_candidate"] is True
    assert edge["ownership_verified"] is False
    rendered = s.format_graph(graph)
    assert "ownership unverified" in rendered


def test_resource_graph_unions_fields_from_all_success_response_variants_and_media_types():
    doc = {
        "openapi": "3.0.3",
        "paths": {"/users/{user_id}/orders/{order_id}": {
            "get": {"responses": {
                "200": {"content": {
                    "application/json": {"schema": {"type": "object", "properties": {
                        "order_id": {"type": "string"}, "title": {"type": "string"}
                    }}},
                    "application/xml": {"schema": {"type": "object", "properties": {
                        "user_id": {"type": "string"}
                    }}}
                }},
                "202": {"content": {"application/json": {"schema": {
                    "type": "object", "properties": {"tenant_id": {"type": "string"}}
                }}}},
                "206": {"content": {"application/json": {"schema": {
                    "type": "object", "properties": {"owner_id": {"type": "string"}}
                }}}}
            }}
        }},
    }
    graph = s.infer_resource_graph(doc)
    edge = graph["relationships"][0]
    assert edge["ownership_candidate"] is True
    assert edge["path_evidence"][0]["matched_field"] == "user_id"
    assert {"user_id", "tenant_id", "owner_id"}.issubset(
        set(graph["resources"]["Order"]["owner_fields"])
    )
