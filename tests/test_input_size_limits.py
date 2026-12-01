from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import api_sentinel as sentinel  # noqa: E402


def test_openapi_config_file_is_bounded_before_json_parse(tmp_path, monkeypatch):
    monkeypatch.setattr(sentinel, "MAX_OPENAPI_CONFIG_BYTES", 32)
    path = tmp_path / "openapi.json"
    path.write_bytes(b" " * 33)
    with pytest.raises(ValueError, match="exceeds the 32-byte limit"):
        sentinel.load_openapi(str(path))


def test_identities_file_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(sentinel, "MAX_IDENTITIES_FILE_BYTES", 32)
    path = tmp_path / "identities.json"
    path.write_bytes(b" " * 33)
    with pytest.raises(sentinel.ConfigError, match="exceeds the 32-byte limit"):
        sentinel.load_identities(str(path))


def test_authorization_policy_file_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(sentinel, "MAX_AUTHORIZATION_POLICY_BYTES", 32)
    path = tmp_path / "policy.json"
    path.write_bytes(b" " * 33)
    identities = [sentinel.Identity("alice", {}, []), sentinel.Identity("bob", {}, [])]
    with pytest.raises(sentinel.ConfigError, match="exceeds the 32-byte limit"):
        sentinel.load_authorization_policy(str(path), identities)


def test_post_actions_file_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(sentinel, "MAX_POST_ACTIONS_FILE_BYTES", 32)
    path = tmp_path / "actions.json"
    path.write_bytes(b" " * 33)
    with pytest.raises(sentinel.ConfigError, match="exceeds the 32-byte limit"):
        sentinel.load_post_actions(str(path))


def test_shared_bounded_loader_rejects_duplicate_keys_and_non_finite_numbers(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"x": 1, "x": 2}', encoding="utf-8")
    with pytest.raises(ValueError, match="not readable JSON"):
        sentinel._load_bounded_json_object(str(path), 128, "test")
    path.write_text('{"x": NaN}', encoding="utf-8")
    with pytest.raises(ValueError, match="not readable JSON"):
        sentinel._load_bounded_json_object(str(path), 128, "test")
