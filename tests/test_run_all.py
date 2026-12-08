"""Regression tests for the isolated verification entry point."""
from pathlib import Path
import ast

ROOT = Path(__file__).resolve().parents[1]


def _assignment(tree, name):
    return next(
        node.value for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)
    )


def test_run_all_does_not_execute_authorization_matrix_twice():
    tree = ast.parse((ROOT / "tests" / "run_all.py").read_text(encoding="utf-8"))
    groups = ast.literal_eval(_assignment(tree, "GROUPS"))
    listed = [filename for _slug, _label, filenames in groups for filename in filenames]
    assert "test_matrix.py" not in listed
    assert len(listed) == len(set(listed))


def test_matrix_runner_keeps_migrated_scenario_guard():
    source = (ROOT / "tests" / "authz_matrix" / "run_matrix.py").read_text(encoding="utf-8")
    assert 'required_scenarios = {"S21", "S22", "S23", "S24", "S25", "S26", "S28"}' in source



def test_central_intelligence_has_a_dedicated_isolated_test_group():
    tree = ast.parse((ROOT / "tests" / "run_all.py").read_text(encoding="utf-8"))
    groups = ast.literal_eval(_assignment(tree, "GROUPS"))
    central_groups = [filenames for slug, _label, filenames in groups if slug == "central"]
    assert central_groups == [(
        "test_central_intelligence.py", "test_provenance_integrity_audit.py",
        "test_central_provenance_integration.py", "test_central_integrity_receipt.py",
    )]


def test_binary_intelligence_has_a_dedicated_response_test_entry():
    tree = ast.parse((ROOT / "tests" / "run_all.py").read_text(encoding="utf-8"))
    groups = ast.literal_eval(_assignment(tree, "GROUPS"))
    response_groups = [filenames for slug, _label, filenames in groups if slug == "response"]
    assert len(response_groups) == 1
    assert "test_binary_intelligence.py" in response_groups[0]
