from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
import api_sentinel as s  # noqa: E402


def write_ids(doc):
    folder = tempfile.TemporaryDirectory()
    path = Path(folder.name) / "identities.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return folder, str(path)


def test_duplicate_credentials_are_rejected_even_when_identity_names_differ():
    folder, path = write_ids({"identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer same"}},
        {"name": "bob", "headers": {"authorization": "Bearer same"}},
    ]})
    try:
        try:
            s.load_identities(path)
        except s.ConfigError as exc:
            assert "identical headers" in str(exc)
        else:
            raise AssertionError("identical credentials must not be accepted as independent identities")
    finally:
        folder.cleanup()


def test_malformed_owns_is_a_safe_configuration_error_without_echoing_secrets():
    folder, path = write_ids({"identities": [
        {"name": "alice", "headers": {"Authorization": "Bearer private-value"}, "owns": {"id": 1}},
        {"name": "bob", "headers": {"Authorization": "Bearer other"}},
    ]})
    try:
        try:
            s.load_identities(path)
        except s.ConfigError as exc:
            assert "owns" in str(exc)
            assert "private-value" not in str(exc)
        else:
            raise AssertionError("malformed owns must be rejected")
    finally:
        folder.cleanup()


def test_non_object_identity_is_a_safe_configuration_error():
    folder, path = write_ids({"identities": ["not-an-identity", {"name": "bob", "headers": {}}]})
    try:
        try:
            s.load_identities(path)
        except s.ConfigError as exc:
            assert "JSON object" in str(exc)
        else:
            raise AssertionError("non-object identity must be rejected")
    finally:
        folder.cleanup()


def test_identity_loader_handles_ten_thousand_unique_identities(tmp_path):
    identities = [
        {"name": f"user-{index}", "headers": {"Authorization": f"Bearer token-{index}"}, "owns": [str(index)]}
        for index in range(10_000)
    ]
    path = tmp_path / "many-identities.json"
    path.write_text(json.dumps({"identities": identities}), encoding="utf-8")
    loaded = s.load_identities(str(path))
    assert len(loaded) == 10_000
    assert loaded[0].name == "user-0"
    assert loaded[-1].name == "user-9999"
