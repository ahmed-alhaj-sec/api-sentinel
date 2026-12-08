from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_compatibility_workflow_covers_declared_python_versions_and_os_targets():
    workflow = ROOT / ".github" / "workflows" / "compatibility.yml"
    assert workflow.is_file(), "the documented compatibility workflow must ship with the source archive"
    source = workflow.read_text(encoding="utf-8")
    for version in ('"3.9"', '"3.10"', '"3.11"', '"3.12"', '"3.13"'):
        assert version in source
    assert "ubuntu-latest" in source
    assert "macos-latest" in source
    assert "python tests/run_all.py" in source
    assert "python -m compileall -q ." in source
