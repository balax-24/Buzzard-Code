"""
`buzzard trial --demo`: a real trial on a small throwaway project.

The three solutions below are written by hand to show the three outcomes that matter; no coding
agent and no model takes part. Everything after that is real: git, pytest, the completion gate and
cross-examination all run on this machine.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Dict, Tuple

from verification.trial import TrialError, TrialResult, trial_branches

DEMO_TASK = "Fix split_bill so no cent is lost when a bill does not divide evenly"

_CODE = '''"""Split a restaurant bill, in cents."""


def split_bill(total, people):
{body}
'''
_TESTS = '''from bill import split_bill


def test_even_split():
    assert split_bill(9000, 3) == [3000, 3000, 3000]
'''
_SUM_TEST = '''

def test_no_cent_is_lost():
    assert sum(split_bill(1000, 3)) == 1000
'''
_BASE = "    return [total // people] * people"
SOLUTIONS: Dict[str, Tuple[str, str]] = {
    "solution-a": (
        "    share, extra = divmod(total, people)\n"
        "    return [share + (person < extra) for person in range(people)]",
        _TESTS + _SUM_TEST + '''

def test_the_first_person_pays_the_extra_cent():
    assert split_bill(1000, 3) == [334, 333, 333]
'''),
    "solution-b": (
        "    share, extra = divmod(total, people)\n"
        "    return [share + (person >= people - extra) for person in range(people)]",
        _TESTS + _SUM_TEST + '''

def test_the_last_person_pays_the_extra_cent():
    assert split_bill(1000, 3) == [333, 333, 334]
'''),
    # Passes its own tests, because it removed the one it breaks
    "solution-c": ("    return [total] + [0] * (people - 1)", "from bill import split_bill\n" + _SUM_TEST),
}


def _git(root: Path, *arguments: str) -> None:
    identity = ("-c", "user.name=Buzzard demo", "-c", "user.email=demo@localhost", "-c", "commit.gpgsign=false")
    result = subprocess.run(["git", *identity, *arguments], cwd=root, capture_output=True, timeout=60, check=False,
                            stdin=subprocess.DEVNULL)
    if result.returncode != 0:
        raise TrialError(f"the demo project could not be created: {result.stderr.decode('utf-8', 'replace')[:300]}")


def _write(root: Path, body: str, tests: str) -> None:
    (root / "bill.py").write_text(_CODE.format(body=body), encoding="utf-8")
    (root / "test_bill.py").write_text(tests, encoding="utf-8")


def run_demo(jobs: int = 2, progress: Callable[[str], None] = lambda message: None) -> Tuple[TrialResult, Path]:
    """Creates the project in a temporary folder, holds the trial and removes the project."""
    if shutil.which("git") is None:
        raise TrialError("git is not installed")
    probe = subprocess.run([sys.executable, "-m", "pytest", "--version"], capture_output=True, timeout=60, check=False)
    if getattr(sys, "frozen", False) or probe.returncode != 0:
        raise TrialError("the demo runs real tests and needs pytest: python -m pip install pytest")
    with tempfile.TemporaryDirectory(prefix="buzzard-demo-", ignore_cleanup_errors=True) as folder:
        root = Path(folder)
        _git(root, "init", "-q", "-b", "main")
        _write(root, _BASE, _TESTS)
        (root / ".buzzard").mkdir()
        (root / ".buzzard" / "project.json").write_text(
            json.dumps({"test_command": f'"{sys.executable}" -m pytest -q', "coverage": "off"}), encoding="utf-8")
        _git(root, "add", ".")
        _git(root, "commit", "-qm", "Start")
        for name, (body, tests) in SOLUTIONS.items():
            _git(root, "checkout", "-q", "-b", name, "main")
            _write(root, body, tests)
            _git(root, "commit", "-qam", name)
        _git(root, "checkout", "-q", "main")
        return trial_branches(root, list(SOLUTIONS), "main", DEMO_TASK, jobs, progress)
