from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_gitignore_excludes_local_secrets_and_generated_artifacts_without_ignoring_examples():
    gitignore = ROOT / ".gitignore"
    assert gitignore.is_file(), "the source archive must include repository hygiene rules"
    patterns = set(gitignore.read_text(encoding="utf-8").splitlines())
    for required in (
        "__pycache__/", "*.py[cod]", ".pytest_cache/", ".venv/", ".env",
        "/identities.json", "/identities.local.json", "/sentinel-reports/",
        "/api-sentinel-report.json", "build/", "dist/",
    ):
        assert required in patterns
    # Root-only identity ignores must not hide the synthetic, documented fixture.
    assert (ROOT / "examples" / "identities.json").is_file()
    assert "/identities.json" in patterns
    assert "identities.json" not in patterns


def test_binary_intelligence_module_is_included_in_distribution_modules():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"binary_intelligence"' in pyproject
    assert (ROOT / "binary_intelligence.py").is_file()
