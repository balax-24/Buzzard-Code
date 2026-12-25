"""What people get from PyPI: one version number, one package, working links."""

import importlib.util
import tomllib
from pathlib import Path

import pytest

from core.version import VERSION

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "packaging" / "build_pypi.py"


def test_the_version_is_the_same_everywhere():
    assert tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"] == VERSION


@pytest.fixture
def builder(monkeypatch):
    if not BUILDER.is_file():
        pytest.skip("the release script is not part of the public repository")
    monkeypatch.syspath_prepend(str(BUILDER.parent))
    spec = importlib.util.spec_from_file_location("build_pypi", BUILDER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_release_metadata_ships_one_package_and_only_buzzard_commands(builder):
    released = tomllib.loads(builder.release_metadata((ROOT / "pyproject.toml").read_text(encoding="utf-8")))
    assert set(released["project"]["scripts"]) == {"buzzard", "buzzard-code"}
    assert set(released["project"]["optional-dependencies"]) == {"dev"}
    assert len(released["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"]) == 1


def test_readme_links_become_absolute(builder):
    text = builder.absolute_links('<img src="docs/a.png"> <a href="LICENSE"> [x](install.ps1) [y](#top) [z](https://e.org)')
    assert f'src="{builder.RAW_URL}docs/a.png"' in text
    assert f'href="{builder.PAGE_URL}LICENSE"' in text and f"]({builder.PAGE_URL}install.ps1)" in text
    assert "[y](#top)" in text and "[z](https://e.org)" in text
