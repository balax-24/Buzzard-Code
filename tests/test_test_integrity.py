"""Tests for the test-integrity check: weakened tests are found, honest test changes are not."""

import json
import shutil
import subprocess
import sys

import pytest

from verification.coding_verifier import CodingVerifier
from verification.evidence_report import build_evidence_report
from verification.test_integrity import check_test_integrity, integrity_mode

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

TESTS = """import pytest
from calc import add

def test_add():
    assert add(2, 3) == 5
    assert add(0, 0) == 0

def test_types():
    with pytest.raises(TypeError):
        add(1, "x")
"""


def git(root, *args):
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "shop"
    (root / ".buzzard").mkdir(parents=True)
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.email", "t@t")
    git(root, "config", "user.name", "T")
    (root / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
    (root / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (root / "test_calc.py").write_text(TESTS, encoding="utf-8")
    (root / "cart.test.js").write_text("test('total', () => { expect(1).toBe(1) })\n", encoding="utf-8")
    settings(root)
    git(root, "add", ".")
    git(root, "commit", "-qm", "start")
    return root


def settings(root, **extra):
    (root / ".buzzard" / "project.json").write_text(json.dumps({
        "test_command": f'"{sys.executable}" -m pytest -q -p no:cacheprovider', "coverage": "off", **extra}), encoding="utf-8")


def kinds(root):
    return [finding.kind for finding in check_test_integrity(root).findings]


@pytest.mark.parametrize("old, new, expected", [
    ("    assert add(0, 0) == 0\n", "", ["fewer_assertions"]),
    ("assert add(2, 3) == 5", "assert True", ["fewer_assertions", "trivial_assertion"]),
    ("assert add(2, 3) == 5", "assert add == add", ["fewer_assertions", "trivial_assertion"]),
    ("def test_types", "@pytest.mark.skip\ndef test_types", ["skipped_test"]),
    ("def test_types", "@pytest.mark.xfail(reason='later')\ndef test_types", ["skipped_test"]),
    ("def test_types", "def check_types", ["removed_test"]),
    ("from calc", "pytestmark = pytest.mark.skip\nfrom calc", ["skipped_test", "skipped_test"]),
])
def test_weakened_python_tests_are_reported(repo, old, new, expected):
    assert old in TESTS
    (repo / "test_calc.py").write_text(TESTS.replace(old, new, 1), encoding="utf-8")
    assert kinds(repo) == expected


def test_stronger_and_moved_tests_are_not_reported(repo):
    first, second = TESTS.split("def test_types")
    (repo / "test_calc.py").write_text(first.replace("== 5", "== 5, 'sum'") + "    assert add(-1, 1) == 0\n", encoding="utf-8")
    (repo / "test_types.py").write_text("import pytest\nfrom calc import add\n\ndef test_types" + second, encoding="utf-8")
    assert check_test_integrity(repo).status == "intact"


def test_deleted_files_and_javascript_skips_are_reported(repo):
    (repo / "test_calc.py").unlink()
    (repo / "cart.test.js").write_text("test.skip('total', () => { expect(1).toBe(1) })\n", encoding="utf-8")
    assert sorted(kinds(repo)) == ["removed_test", "removed_test", "skipped_test"]


def test_source_only_changes_and_missing_repositories(repo, tmp_path):
    (repo / "calc.py").write_text("def add(a, b):\n    return b + a\n", encoding="utf-8")
    assert check_test_integrity(repo).status == "intact"
    outside = tmp_path / "plain"
    outside.mkdir()
    assert check_test_integrity(outside).status == "not_checked"
    assert check_test_integrity(repo, "no-such-ref").status == "not_checked"


def weaken(repo):
    (repo / "calc.py").write_text("def add(a, b):\n    return a + b if a else 7\n", encoding="utf-8")
    (repo / "test_calc.py").write_text(TESTS.replace("    assert add(0, 0) == 0\n", ""), encoding="utf-8")


def test_gate_warns_by_default_and_rejects_when_required(repo):
    weaken(repo)
    result = CodingVerifier(workspace=str(repo)).verify_task("Refactor and change add")
    assert result.passed and result.test_integrity["status"] == "weakened"
    assert "existing tests were weakened" in build_evidence_report(result, str(repo), 0, 0)

    settings(repo, test_integrity="require")
    result = CodingVerifier(workspace=str(repo)).verify_task("Refactor and change add")
    assert not result.passed and "from 2 to 1 real assertions" in result.message

    settings(repo, test_integrity="off")
    result = CodingVerifier(workspace=str(repo)).verify_task("Refactor and change add")
    assert result.passed and result.test_integrity is None


def test_invalid_mode_is_reported_not_ignored(repo):
    assert integrity_mode({})[0] == "warn"
    assert integrity_mode({"test_integrity": "maybe"})[0] is None
    weaken(repo)
    settings(repo, test_integrity="maybe")
    result = CodingVerifier(workspace=str(repo)).verify_task("Change add")
    assert result.test_integrity["status"] == "not_checked" and "maybe" in result.test_integrity["reason"]
