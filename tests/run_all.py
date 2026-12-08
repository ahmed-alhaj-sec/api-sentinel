#!/usr/bin/env python3
"""Run every unit-test group in an isolated pytest process, then the synthetic authz matrix.

    python3 tests/run_all.py

The split keeps fixture servers, subprocesses and process-wide monkeypatches isolated while
still making this one command the complete verification entry point.
"""
from __future__ import annotations

import argparse
import importlib.util
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

GROUPS = (
    ("false-positive", "False-positive controls, text, IDs, report integrity and CLI", (
        "test_fp_reduction_coverage.py", "test_text_bodies.py", "test_id_field.py",
        "test_validation_integrity.py", "test_cli.py",
    )),
    ("engine", "Engine and recheck flows", (
        "test_engine.py", "test_recheck.py", "test_stateful_recheck.py",
    )),
    ("authorization", "Authorization policy, identity, discovery, resources and calibration", (
        "test_authorization_policy.py", "test_identity_independence.py", "test_identity_validation.py",
        "test_discovery.py", "test_resource_attribution.py", "test_resource_graph.py", "test_calibration.py",
    )),
    ("central", "Central cross-engine correlation, evidence and source provenance", (
        "test_central_intelligence.py", "test_provenance_integrity_audit.py",
        "test_central_provenance_integration.py", "test_central_integrity_receipt.py",
    )),
    ("response", "OpenAPI, request safety, actions, cleanup and response intelligence", (
        "test_openapi.py", "test_request_safety.py", "test_post_actions.py",
        "test_cleanup_safety.py", "test_response_intelligence.py", "test_response_limits.py",
        "test_input_size_limits.py", "test_binary_intelligence.py",
    )),
    ("outputs", "Scope, outputs and local demos", (
        "test_scope.py", "test_outputs.py", "test_demo.py",
    )),
    ("intelligence", "Offline GraphQL and API schema intelligence", (
        "test_graphql_intelligence.py", "test_schema_intelligence.py",
    )),
    ("auth-intelligence", "Offline authentication and authorization deep analysis", (
        "test_authentication_intelligence.py", "test_authorization_intelligence.py",
    )),
    ("extensions", "Sandboxed plugin architecture, dashboard paging and local-only security controls", (
        "test_plugin_architecture.py", "test_dashboard.py",
    )),
    ("ci-performance", "CI quality gates, provider artifacts, compatibility and workload scaling controls", (
        "test_ci_cd_integration.py", "test_performance_scalability.py", "test_cli_performance.py",
        "test_python_compatibility.py", "test_compatibility_workflow.py", "test_run_all.py",
    )),
    ("security-hardening", "Credential redaction, bounded input, CI rendering, JWT and partial authorization review", (
        "test_security_hardening.py", "test_repository_hygiene.py",
    )),
    ("websocket", "Offline WebSocket handshake and event-authorization analysis", (
        "test_websocket_intelligence.py",
    )),
    ("workflow", "Field authorization, workflow transitions, and privacy-preserving state-diff integration", (
        "test_field_authorization_intelligence.py", "test_workflow_intelligence.py",
        "test_state_diff_engine.py", "test_intelligence_integration.py",
    )),
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run isolated API Sentinel pytest groups and the synthetic matrix.")
    parser.add_argument("--group", choices=[item[0] for item in GROUPS],
                        help="run one pytest group only (recommended on resource-constrained local environments)")
    args = parser.parse_args()

    if importlib.util.find_spec("pytest") is None:
        print("pytest is required; install the project dev extra with: pip install -e '.[dev]'",
              file=sys.stderr)
        return 2

    selected = [item for item in GROUPS if args.group is None or item[0] == args.group]
    for index, (_slug, label, filenames) in enumerate(selected, 1):
        print(f"\n[{index}/{len(selected)}] {label}", flush=True)
        # Each test module gets its own interpreter. HTTP fixtures, subprocesses and
        # process-wide monkeypatches therefore cannot leak across sibling test files.
        for filename in filenames:
            print(f"  - {filename}", flush=True)
            proc = subprocess.run([sys.executable, "-m", "pytest", "-q", str(HERE / filename)], cwd=ROOT)
            if proc.returncode:
                print(f"Test file failed: {filename} in group {label} (exit {proc.returncode})",
                      file=sys.stderr, flush=True)
                return int(proc.returncode)

    # A selected group is deliberately a single isolated unit-test run. Run the matrix separately,
    # because it spins up local servers and nested CLI processes.
    if args.group:
        return 0

    print("\nSynthetic authorization matrix", flush=True)
    matrix_runner = HERE / "authz_matrix" / "run_matrix.py"
    proc = subprocess.run([sys.executable, str(matrix_runner), "--write"], cwd=ROOT)
    if proc.returncode:
        print(f"Authorization matrix failed (exit {proc.returncode})", file=sys.stderr, flush=True)
        return int(proc.returncode)

    print("\nAll unit-test groups and the synthetic authorization matrix passed.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
