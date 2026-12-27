"""Checks on the package metadata. What is uploaded to PyPI cannot be changed afterwards."""

import re
import tomllib
from pathlib import Path

from redprobe import __version__
from redprobe.models import RunReport

ROOT = Path(__file__).parent.parent
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
README = (ROOT / "README.md").read_text(encoding="utf-8")

OTHER_PROJECT = re.compile(
    r"\b(?:pip3? install|pipx (?:install|run)|uv add|uv tool (?:install|run)|uvx)\b"
    r"[^\n`]*(?<![-\w/])redprobe(?![-\w/])"
)


def test_the_package_name_differs_from_the_command() -> None:
    # "redprobe" on PyPI belongs to another project.
    assert PROJECT["name"] == "redprobe-cli"
    assert PROJECT["scripts"] == {"redprobe": "redprobe.cli:app"}


def test_the_docs_never_install_the_other_project() -> None:
    for path in [ROOT / "README.md", *(ROOT / "examples").rglob("*.md")]:
        assert not OTHER_PROJECT.search(path.read_text(encoding="utf-8")), path
    assert "pip install redprobe-cli" in README
    for command in ("pip install redprobe", "uvx redprobe run", "pip install -U redprobe==0.1"):
        assert OTHER_PROJECT.search(command)


def test_all_version_numbers_agree() -> None:
    assert PROJECT["version"] == __version__
    assert RunReport.model_fields["version"].default == __version__


def test_readme_links_work_outside_the_repository() -> None:
    targets = re.findall(r"\]\(([^)\s]+)", README)
    assert targets
    assert [target for target in targets if not target.startswith("https://")] == []


def test_readme_links_to_files_that_exist() -> None:
    pattern = r"muhammaddani/redprobe/(?:blob/)?main/([^)\s]+)"
    paths = re.findall(pattern, README)
    assert len(paths) >= 4
    assert [path for path in paths if not (ROOT / path).is_file()] == []
