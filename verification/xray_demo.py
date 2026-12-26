"""
`buzzard xray --demo`: a real X-ray of a small throwaway project.

The change below is written by hand; no coding agent and no model takes part. It is described as a
tidy-up that changes nothing, and every test passes before and after it. The X-ray is real: git,
pytest and both versions of the code run on this machine.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Tuple

from verification.trial import TrialError
from verification.trial_demo import _git
from verification.xray import XrayError, XrayResult, run_xray

DEMO_CHANGE = "Tidy up shipping.py. No change in behaviour, all tests pass."
BEFORE = '''"""Shipping, in cents."""


def shipping_fee(subtotal, member=False):
    if member:
        return 0
    if subtotal >= 5000:
        return 0
    return 499
'''
AFTER = '''"""Shipping, in cents."""

FREE_SHIPPING_FROM = 5000
FEE = 499


def shipping_fee(subtotal, member=False):
    is_free = member or subtotal > FREE_SHIPPING_FROM
    return 0 if is_free else FEE
'''
CHECKOUT = '''from shipping import shipping_fee


def order_total(prices, member=False):
    subtotal = sum(prices)
    return subtotal + shipping_fee(subtotal, member)
'''
TESTS = '''from checkout import order_total
from shipping import shipping_fee


def test_small_orders_pay_shipping():
    assert shipping_fee(1200) == 499


def test_large_orders_ship_free():
    assert shipping_fee(8000) == 0


def test_members_never_pay_shipping():
    assert shipping_fee(1200, member=True) == 0


def test_order_total():
    assert order_total([1000, 1500]) == 2999
'''


def run_demo(progress: Callable[[str], None] = lambda message: None) -> Tuple[XrayResult, Path, str]:
    """Creates the project in a temporary folder, examines the change and removes the project. Also returns the diff."""
    probe = subprocess.run([sys.executable, "-m", "pytest", "--version"], capture_output=True, timeout=60, check=False)
    if getattr(sys, "frozen", False) or probe.returncode != 0:
        raise XrayError("the demo runs real tests and needs pytest: python -m pip install pytest")
    with tempfile.TemporaryDirectory(prefix="buzzard-demo-", ignore_cleanup_errors=True) as folder:
        root = Path(folder)
        command = f'"{sys.executable}" -m pytest -q'
        files = {"shipping.py": BEFORE, "checkout.py": CHECKOUT, "test_shop.py": TESTS,
                 ".buzzard/project.json": json.dumps({"test_command": command})}
        (root / ".buzzard").mkdir()
        for name, text in files.items():
            (root / name).write_text(text, encoding="utf-8")
        try:
            _git(root, "init", "-q", "-b", "main")
            _git(root, "add", ".")
            _git(root, "commit", "-qm", "Start")
        except (TrialError, OSError) as error:
            raise XrayError(str(error)) from error
        (root / "shipping.py").write_text(AFTER, encoding="utf-8")
        tests = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=root, capture_output=True,
                               text=True, timeout=120, check=False, stdin=subprocess.DEVNULL)
        if tests.returncode != 0:
            raise XrayError(f"the demo's own tests did not pass: {tests.stdout[-300:]}")
        progress("the demo project's tests pass on the changed code: " + tests.stdout.strip().splitlines()[-1])
        result, directory = run_xray(root, progress=progress)
        return result, directory, DEMO_CHANGE
