"""Tests for `buzzard xray`: real git, real pytest and real worker processes on small projects."""

import json
import shutil
import subprocess
import sys

import pytest
from click.testing import CliRunner

from cli.main import main
from runtime.mcp_server import call_tool
from verification.coding_verifier import CodingVerifier
from verification.evidence_report import build_evidence_report
from verification.xray import (
    Example, Finding, XrayError, XrayResult, describe_condition, find_targets, promises_same_behaviour, run_xray, units, xray_mode,
)
from verification.xray_report import render_html, render_markdown, render_text

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def git(root, *arguments):
    identity = ("-c", "user.name=t", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false")
    return subprocess.run(["git", *identity, *arguments], cwd=root, check=True, capture_output=True, text=True).stdout.strip()


def write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


@pytest.fixture
def project(tmp_path):
    def create(before, after, **settings):
        root = tmp_path / "project"
        write(root, {".buzzard/project.json": json.dumps(
            {"test_command": f'"{sys.executable}" -m pytest -q', "coverage": "off", **settings}), **before})
        git(root, "init", "-q", "-b", "main")
        git(root, "add", ".")
        git(root, "commit", "-qm", "Start")
        write(root, after)
        return root
    return create


def by_name(result):
    return {finding.qualname: finding for finding in result.findings}


def reasons(result):
    return {item.qualname: item.reason for item in result.skipped}


PRICE = {
    "price.py": "def price(amount, member=False):\n    if amount >= 100:\n        return amount - 10\n    return amount\n",
    "test_price.py": "from price import price\n\n\ndef test_price():\n    assert price(50) == 50\n    assert price(200) == 190\n",
}


# --- finding what a change does -----------------------------------------------------------------

def test_a_difference_that_every_test_misses_is_found_and_reaches_an_unchanged_caller(project):
    root = project(
        {**PRICE, "bill.py": "from price import price\n\n\ndef total(amounts):\n    return sum(price(item) for item in amounts)\n",
         "test_bill.py": "from bill import total\n\n\ndef test_total():\n    assert total([10, 20]) == 30\n    assert total([200]) == 190\n"},
        {"price.py": PRICE["price.py"].replace(">=", ">")})
    status = git(root, "status", "--porcelain")
    result, _ = run_xray(root)
    found = by_name(result)
    assert found["price"].changed and found["price"].different
    assert found["price"].condition == "" or "amount = 100" in found["price"].condition
    example = found["price"].examples[0]
    assert (example.call, example.before, example.after) == ("price(amount=100)", "90", "100")
    assert not found["price"].different_in_tests
    assert found["total"].different and not found["total"].changed and found["total"].because == "price"
    assert git(root, "status", "--porcelain") == status and len(git(root, "worktree", "list").splitlines()) == 1


def test_a_faithful_refactoring_shows_no_difference(project):
    result, _ = run_xray(project(PRICE, {
        "price.py": '"""Prices."""\n\nLIMIT = 100\n\n\ndef price(amount, member=False):\n    """Ten off."""\n'
                    "    return amount - 10 if amount >= LIMIT else amount\n"}))
    assert result.status == "same" and result.inputs > 20


def test_comments_docstrings_and_tests_are_not_behaviour(project):
    root = project(PRICE, {"price.py": '"""Prices."""\n' + PRICE["price.py"].replace("    if", '    """Ten off."""\n    if', 1),
                           "test_price.py": PRICE["test_price.py"] + "    assert price(1) == 1\n"})
    result, _ = run_xray(root)
    assert result.status == "not_checked" and "no function" in result.note


def test_exceptions_arguments_and_printed_text_count_as_behaviour(project):
    before = ("def first(items):\n    return items[0] if items else None\n\n\n"
              "def add(items, item):\n    items = items + [item]\n    return items\n\n\n"
              "def greet(name):\n    print('Hello', name)\n")
    after = ("def first(items):\n    return items[0]\n\n\n"
             "def add(items, item):\n    items.append(item)\n    return items\n\n\n"
             "def greet(name):\n    print('Hi', name)\n")
    tests = ("from lib import add, first, greet\n\n\ndef test_all():\n    assert first([3, 4]) == 3\n"
             "    assert add([1], 2) == [1, 2]\n    greet('Ann')\n")
    found = by_name(run_xray(project({"lib.py": before, "test_lib.py": tests}, {"lib.py": after}))[0])
    assert any(example.after.startswith("raises IndexError") for example in found["first"].examples)
    assert "leaves its arguments" in found["add"].examples[0].after
    assert "Hi Ann" in found["greet"].examples[0].after


def test_type_hints_give_inputs_when_no_test_calls_the_function(project):
    before = ("from dataclasses import dataclass\nfrom typing import Optional\n\n\n@dataclass(frozen=True)\nclass Item:\n"
              "    cents: int\n    note: Optional[str] = None\n\n    def label(self) -> str:\n        return f'{self.cents}'\n\n\n"
              "def total(items: list[Item]) -> int:\n    return sum(item.cents for item in items)\n\n\n"
              "def mystery(thing):\n    return thing\n")
    after = before.replace("sum(item.cents", "sum(abs(item.cents)").replace("f'{self.cents}'", "f'{self.cents}c'").replace(
        "return thing", "return [thing]")
    result, _ = run_xray(project({"shop.py": before, "test_other.py": "def test_ok():\n    pass\n"}, {"shop.py": after}))
    found = by_name(result)
    assert found["total"].different and "Item(cents=-" in found["total"].examples[0].call
    assert found["Item.label"].different == found["Item.label"].inputs
    assert "thing has no type hint" in reasons(result)["mystery"]


def test_two_named_versions_are_compared_exactly(project):
    root = project(PRICE, {"price.py": PRICE["price.py"].replace("- 10", "- 20")})
    git(root, "checkout", "-qb", "twenty")
    git(root, "commit", "-qam", "Twenty")
    git(root, "checkout", "-qb", "thirty", "main")
    write(root, {"price.py": PRICE["price.py"].replace("- 10", "- 30")})
    git(root, "commit", "-qam", "Thirty")
    result, _ = run_xray(root, "twenty..thirty")
    finding = by_name(result)["price"]
    assert (result.before, result.after) == ("twenty", "thirty")
    assert finding.examples[0].before == str(int(finding.examples[0].after) + 10)
    for wrong in ("missing", "main...thirty", "--all", "..--all"):
        with pytest.raises(XrayError):
            run_xray(root, wrong)


def test_a_generated_module_is_available_but_private_files_are_not(project):
    root = project({"pkg/__init__.py": "from pkg._version import V\n", ".gitignore": "_version.py\nlocal_settings.py\n",
                    "pkg/calc.py": "import os.path\n\n\ndef calc(n: int):\n    here = os.path.dirname(__file__)\n"
                                   "    return n, os.path.exists(os.path.join(here, 'local_settings.py'))\n"},
                   {"pkg/calc.py": "import os.path\n\n\ndef calc(n: int):\n    here = os.path.dirname(__file__)\n"
                                   "    return n + 1, os.path.exists(os.path.join(here, 'local_settings.py'))\n",
                    "pkg/_version.py": "V = 1\n", "pkg/local_settings.py": "TOKEN = 1\n"})
    example = by_name(run_xray(root)[0])["calc"].examples[0]
    assert "False" in example.before and "False" in example.after


# --- safety -------------------------------------------------------------------------------------

def test_dangerous_calls_are_refused_and_reported_not_run(project, tmp_path, monkeypatch):
    monkeypatch.setenv("SHOP_API_KEY", "not-for-the-worker")
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me", encoding="utf-8")
    body = f'''import os
import shutil
import socket
import sqlite3
import subprocess

VICTIM = {str(victim)!r}


def delete(n: int):
    os.remove(VICTIM)
    return n


def overwrite(n: int):
    with open(VICTIM, "w") as file:
        file.write("gone")
    return n


def move(n: int):
    shutil.move(VICTIM, VICTIM + ".moved")
    return n


def run(n: int):
    subprocess.run(["git", "--version"])
    return n


def connect(n: int):
    socket.create_connection(("127.0.0.1", 9), timeout=1)
    return n


def store(n: int):
    sqlite3.connect(VICTIM + ".db")
    return n


def swallow(n: int):
    try:
        os.remove(VICTIM)
    except BaseException:
        pass
    return n


def read(n: int):
    with open(VICTIM) as file:
        return n, file.read(), os.environ.get("SHOP_API_KEY")
'''
    names = ("delete", "overwrite", "move", "run", "connect", "store", "swallow", "read")
    changed = body.replace("return n\n", "return n + 1\n").replace("return n, file", "return n + 1, file")
    result, _ = run_xray(project({"danger.py": body}, {"danger.py": changed}), inputs=10)
    assert victim.read_text(encoding="utf-8") == "keep me"
    assert sorted(path.name for path in tmp_path.iterdir() if path.name.startswith("victim")) == ["victim.txt"]
    refused = reasons(result)
    assert set(refused) == set(names) - {"read"}
    assert refused["overwrite"] == "writes a file" and refused["run"] == "starts a program"
    assert refused["connect"] == "uses the network" and refused["store"] == "opens a database"
    assert "keep me" in by_name(result)["read"].examples[0].before and "not-for" not in json.dumps(result.to_dict())


def test_endless_random_and_crashing_functions_do_not_break_or_mislead(project):
    before = ("import os\nimport uuid\n\n\ndef countdown(n: int):\n    while n > 0:\n        n -= 1\n    return n\n\n\n"
              "def token(n: int):\n    return uuid.uuid4().hex\n\n\ndef leave(n: int):\n    return n\n\n\n"
              "def fine(n: int):\n    return n\n")
    after = before.replace("while n > 0", "while n != 0").replace(".hex", ".hex[:8]").replace(
        "def leave(n: int):\n    return n", "def leave(n: int):\n    if n == 3:\n        os._exit(5)\n    return n").replace(
        "def fine(n: int):\n    return n", "def fine(n: int):\n    return n * 2")
    result, _ = run_xray(project({"odd.py": before}, {"odd.py": after}), inputs=40)
    found = by_name(result)
    assert any("does not finish" in example.after for example in found["countdown"].examples)
    assert "different answer each time" in reasons(result)["token"]
    assert found["leave"].examples[0].after == "ends Python itself"
    assert found["fine"].different


# --- the pieces ---------------------------------------------------------------------------------

def test_a_condition_is_given_only_when_it_separates_every_input():
    same = [{"n": 1, "m": True}, {"n": 9, "m": False}, {"n": 3, "m": True}]
    assert describe_condition([{"n": 5, "m": True}, {"n": 8, "m": True}], same) == "m = True and n ≥ 5"
    assert describe_condition([{"n": 2, "m": True}, {"n": 4, "m": False}], same) == ""
    assert describe_condition([{"n": 5, "m": True}], same) == ""  # the example already says it


def test_affected_functions_are_found_through_constants_classes_and_imports(tmp_path):
    before, after = tmp_path / "before", tmp_path / "after"
    shop = ("RATE = 2\n\n\ndef tax(n):\n    return n * RATE\n\n\nclass Cart:\n    size = 1\n\n    def total(self):\n"
            "        return tax(self.size)\n\n\ndef unrelated():\n    return 1\n")
    page = "from shop import Cart\n\n\ndef page(cart):\n    return cart.total()\n\n\ndef footer():\n    return 'x'\n"
    write(before, {"shop.py": shop, "page.py": page})
    write(after, {"shop.py": shop.replace("RATE = 2", "RATE = 3"), "page.py": page})
    targets = find_targets(before, after, ["shop.py"], ["shop.py", "page.py"])
    assert [target.qualname for target in targets] == ["tax", "Cart.total", "page"]
    assert not any(target.changed for target in targets) and {2, 3} <= set(targets[0].literals)


def test_units_ignore_formatting():
    assert units("def f(a):\n    return a  # x\n")["f"].dump == units('def f(a):\n    """Doc."""\n\n    return (a)\n')["f"].dump


@pytest.mark.parametrize("task, expected", [
    ("Refactor the parser", True), ("clean up shipping.py", True), ("Extract a helper from total", True),
    ("Fix the rounding bug", False), ("Add a discount", False),
])
def test_tasks_that_promise_the_same_behaviour(task, expected):
    assert promises_same_behaviour(task) is expected


def test_reports_escape_repository_text():
    nasty = "<script>alert(1)</script>|`@someone`"
    result = XrayResult("a", "b", [Finding(nasty, nasty, 1, True, "", 5, 2, 0, nasty, [Example(nasty, nasty, nasty, "tests")])])
    assert "<script>" not in render_html(result, nasty)
    comment = render_markdown(result)
    assert "`@someone`" not in comment and "|`" not in comment.replace(" |", "")
    assert nasty in render_text(result)


# --- where people meet it -----------------------------------------------------------------------

def test_the_demo_shows_the_missed_input_and_expect_same_sets_the_exit_code():
    outcome = CliRunner().invoke(main, ["xray", "--demo", "--expect-same"])
    assert outcome.exit_code == 1, outcome.output
    assert "shipping_fee(subtotal=5000)" in outcome.output and "checkout.py" in outcome.output


def test_the_command_reports_as_json_and_as_a_comment(project, tmp_path):
    root = project(PRICE, {"price.py": PRICE["price.py"].replace("- 10", "- 20")})
    comment = tmp_path / "comment.md"
    outcome = CliRunner().invoke(main, ["xray", "--yes", "--json", "--workspace", str(root), "--report-file", str(comment),
                                        "--function", "price"])
    assert outcome.exit_code == 0
    assert json.loads(outcome.stdout)["status"] == "different"
    assert "| `price(amount=200)` | `190` | `180` |" in comment.read_text(encoding="utf-8")
    assert CliRunner().invoke(main, ["xray", "--yes", "--workspace", str(root), "--function", "nothing"]).exit_code == 2
    assert CliRunner().invoke(main, ["xray", "--workspace", str(root)], input="n\n").exit_code == 1


def test_the_mcp_tool_returns_the_differences(project):
    root = project(PRICE, {"price.py": PRICE["price.py"].replace("- 10", "- 20")})
    answer = call_tool(root, "xray_changes", {"function": "price"})
    assert not answer["isError"] and "before  190" in answer["content"][0]["text"]
    assert call_tool(root, "xray_changes", {"revisions": "nope"})["isError"]


def test_the_gate_reports_a_refactoring_that_changes_answers(project):
    root = project(PRICE, {"price.py": PRICE["price.py"].replace(">=", ">")})
    asked = []
    verifier = CodingVerifier(workspace=str(root), command_approver=lambda command: asked.append(command) or True)
    verification = verifier.verify_task("Refactor price.py")
    assert verification.passed and "buzzard xray --yes" in asked
    report = build_evidence_report(verification, str(root), 1, 0)
    assert "⚠ X-ray: 1 function answer" in report and "`price(amount=100)` was `90`, now `100`" in report


def test_the_gate_can_require_the_same_answers_and_respects_a_refusal(project):
    root = project(PRICE, {"price.py": PRICE["price.py"].replace(">=", ">")}, xray="require")
    rejected = CodingVerifier(workspace=str(root)).verify_task("Refactor price.py")
    assert not rejected.passed and "`price(amount=100)` was `90`, now `100`" in rejected.message
    assert CodingVerifier(workspace=str(root)).verify_task("Change when the discount starts").xray is None
    refused = CodingVerifier(workspace=str(root), command_approver=lambda command: "xray" not in command).verify_task("Refactor price.py")
    assert refused.passed and refused.xray["status"] == "not_checked"


def test_an_invalid_setting_is_a_problem_not_a_default():
    assert xray_mode({}) == ("auto", None)
    assert xray_mode({"xray": "yes"})[0] is None
