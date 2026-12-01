from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import api_sentinel as s  # noqa: E402
from authz_matrix.fixtures import Fixture, Resp  # noqa: E402


def owner():
    return s.Identity("owner", {"Authorization": "Bearer owner"}, [], params={}, owner_values={})


def test_cleanup_does_not_treat_forbidden_precheck_as_resource_absent():
    seen = []

    def app(req):
        seen.append(req.method)
        return Resp(403, {"error": "forbidden"})

    with Fixture(app) as fx:
        findings = s._cleanup(owner(), "r-1", fx.base + "/items/r-1", 2, [])
    assert [f.status for f in findings] == ["residue_or_unknown"]
    assert seen == ["GET"]  # Never DELETE when existence could not be established.


def test_cleanup_verifies_delete_instead_of_trusting_delete_2xx():
    seen = []

    def app(req):
        seen.append(req.method)
        if req.method == "DELETE":
            return Resp(204)
        return Resp(200, {"id": "r-1"})

    with Fixture(app) as fx:
        findings = s._cleanup(owner(), "r-1", fx.base + "/items/r-1", 2, [])
    assert [f.status for f in findings] == ["residue_or_unknown"]
    assert seen == ["GET", "DELETE", "GET"]
    assert "still responds" in findings[0].evidence[0]


def test_cleanup_accepts_confirmed_not_found_after_delete():
    seen = []

    def app(req):
        seen.append(req.method)
        if req.method == "DELETE":
            return Resp(204)
        if seen.count("GET") == 1:
            return Resp(200, {"id": "r-1"})
        return Resp(404, {"error": "not found"})

    with Fixture(app) as fx:
        findings = s._cleanup(owner(), "r-1", fx.base + "/items/r-1", 2, [])
    assert findings == []
    assert seen == ["GET", "DELETE", "GET"]
