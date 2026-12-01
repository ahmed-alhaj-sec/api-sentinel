from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_all_project_python_files_parse_with_python_39_grammar():
    source_roots = (ROOT, ROOT / "examples" / "ci", ROOT / "tests")
    checked = set()
    for folder in source_roots:
        for path in folder.rglob("*.py"):
            if any(part in {".venv", "__pycache__", "build", "dist"} for part in path.parts):
                continue
            if path in checked:
                continue
            checked.add(path)
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 9))
    assert len(checked) >= 40
