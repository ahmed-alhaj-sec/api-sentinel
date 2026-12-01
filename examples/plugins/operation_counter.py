"""Example third-party API Sentinel plugin; accepts local JSON only."""
from __future__ import annotations

from collections import Counter
from typing import Any, Mapping

from plugin_architecture import PLUGIN_API_VERSION, PluginManifest, SentinelPlugin


class OperationCounter(SentinelPlugin):
    manifest = PluginManifest(
        name="operation-counter",
        version="1.0.0",
        api_version=PLUGIN_API_VERSION,
        description="Count HTTP methods in a caller-supplied local operations array.",
    )

    def analyze(self, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        operations = payload.get("operations", [])
        if not isinstance(operations, list):
            raise ValueError("operations must be a JSON array")
        methods: Counter[str] = Counter()
        for item in operations:
            if not isinstance(item, dict):
                continue
            method = item.get("method")
            if isinstance(method, str) and method.isascii() and method.isalpha() and len(method) <= 12:
                methods[method.upper()] += 1
        return {"operation_count": sum(methods.values()), "methods": dict(sorted(methods.items()))}
