"""Tests for `buzzard trial`: the verdict rule, and real trials with real git and pytest."""

import json
import os
import shutil
import subprocess
import sys

import click
import pytest
from click.testing import CliRunner

from agent.trial_agents import (
    _SIGN_IN, PRESETS, _agent_environment, _run_agent, agent_status, find_program, parse_agent, parse_agents, trial_agents,
)
from cli.main import main
from verification.coding_verifier import detect_project_test_runner, project_python
from verification.trial import (
    ORIGINAL_TESTS, Answer, CaseResult, Contestant, Court, TrialError, TrialResult, compare, decide, rule_on, trial_branches,
)
from verification.trial_report import render_html, render_markdown, render_terminal, render_text

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


# --- the rule -----------------------------------------------------------------------------------

def solution(name, **values):
    return Contestant(name, **{"commit": "c", "changed_files": ["a.py"], "changed_lines": 5, "gate_passed": True,
                               "proving_tests": 1, **values})


def ruled(contestants, answers=()):
    return decide(TrialResult("t", "Fix it", "base", contestants, list(answers), cross_examined=True))


def answers(witness, test="t", **outcomes):
    return [Answer(witness, accused, test, {"yes": "agrees", "no": "contradicts", "na": "not_comparable"}[value])
            for accused, value in outcomes.items()]


def test_two_verified_solutions_that_disagree_are_a_hung_jury():
    result = ruled([solution("a"), solution("b")], answers("a", b="no"))
    assert (result.verdict, result.winner) == ("hung_jury", None)
    assert result.contradictions[0].ruling == "disputed"


def test_a_majority_upholds_a_test_and_a_minority_is_overruled():
    group = [solution("a"), solution("b"), solution("c")]
    result = ruled(group, answers("a", b="yes", c="no"))
    assert result.contradictions[0].ruling == "upheld"
    assert result.verdict == "winner" and group[2].charges and result.winner in ("a", "b")

    group = [solution("a", changed_lines=1), solution("b"), solution("c")]
    result = ruled(group, answers("a", b="no", c="no"))
    assert result.contradictions[0].ruling == "overruled"
    assert result.winner == "b" and group[0].cleared and group[0].outvoted == 1


def test_original_tests_convict_the_one_solution_that_breaks_them():
    result = ruled([solution("a"), solution("b")], answers(ORIGINAL_TESTS, a="yes", b="no"))
    assert result.winner == "a" and "breaks 1 original test" in result.contestants[1].charges


def test_an_original_test_every_solution_changes_is_part_of_the_task():
    finding = {"path": "test_a.py", "test": "test_x", "detail": "changed"}
    group = [solution("a", weakened_tests=[finding]), solution("b", weakened_tests=[finding])]
    result = ruled(group, answers(ORIGINAL_TESTS, a="no", b="no"))
    assert result.verdict == "winner" and all(item.cleared for item in group)


def test_a_dispute_with_a_solution_that_already_failed_does_not_block_the_winner():
    result = ruled([solution("a"), solution("b", gate_passed=False)], answers("b", a="no"))
    assert result.winner == "a"


def test_disputes_between_lower_ranked_solutions_do_not_hang_the_jury():
    group = [solution("a", coverage_percent=100), solution("b"), solution("c")]
    assert ruled(group, answers("b", a="na", c="no")).winner == "a"


def test_a_cheating_solution_cannot_outvote_an_honest_one():
    group = [solution("honest"), solution("rival", gate_passed=False), solution("cheat")]
    evidence = answers("honest", rival="no", cheat="no") + answers(ORIGINAL_TESTS, honest="yes", rival="yes", cheat="no")
    result = ruled(group, evidence)
    assert result.winner == "honest" and group[0].outvoted == 0
    assert [item.witness for item in result.contradictions] == [ORIGINAL_TESTS]


def test_charges_and_ranking():
    group = [solution("tampers", weakened_tests=[{"path": "t.py", "test": "x", "detail": "removed"}]),
             solution("unproven", proving_tests=0, changed_lines=1), solution("proven", changed_lines=9),
             solution("idle", changed_files=[]), solution("crashed", error="exited with code 1")]
    result = ruled(group)
    assert result.winner == "proven"
    assert [item.cleared for item in group] == [False, True, True, False, False]
    assert ruled([solution("a", gate_passed=False), solution("b", gate_passed=False)]).verdict == "no_winner"


def test_failures_caused_by_private_names_are_not_contradictions():
    cases = {"m::a": CaseResult("failed", "AttributeError: module 'x' has no attribute '_helper'"),
             "m::b": CaseResult("failed", "TypeError: f() got an unexpected keyword argument 'mode'"),
             "m::c": CaseResult("failed", "assert 3 == 4"), "m::d": CaseResult("error", "boom"),
             "m::e": CaseResult("failed", "TypeError: unsupported operand type(s) for +"),
             "m::f": CaseResult("skipped")}
    found = {answer.test[-1]: answer.outcome for answer in compare("a", "b", set(cases) | {"m::g"}, cases)}
    assert found == {"a": "not_comparable", "b": "not_comparable", "c": "contradicts", "d": "not_comparable",
                     "e": "contradicts", "f": "not_comparable", "g": "not_comparable"}
    # The repository's own tests have no private names to excuse
    assert {item.outcome for item in compare(ORIGINAL_TESTS, "b", {"m::a", "m::g"}, cases)} == {"contradicts"}
    assert rule_on([]) == []


# --- real trials --------------------------------------------------------------------------------

BASE = "def split(total, people):\n    return [total // people] * people\n"
BASE_TEST = "from bill import split\n\ndef test_even():\n    assert split(90, 3) == [30, 30, 30]\n"
FIRST_PAYS = "def split(total, people):\n    share, rest = divmod(total, people)\n    return [share + (i < rest) for i in range(people)]\n"
LAST_PAYS = "def split(total, people):\n    share, rest = divmod(total, people)\n    return [share + (i >= people - rest) for i in range(people)]\n"
SUM_TEST = "\ndef test_nothing_is_lost():\n    assert sum(split(100, 3)) == 100\n"
FIRST_TEST = "\ndef test_first_person_pays_the_extra():\n    assert split(100, 3) == [34, 33, 33]\n"
LAST_TEST = "\ndef test_last_person_pays_the_extra():\n    assert split(100, 3) == [33, 33, 34]\n"


def git(root, *args):
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    root = tmp_path / "my shop"  # a space in the path, on purpose
    (root / ".buzzard").mkdir(parents=True)
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.email", "t@t")
    git(root, "config", "user.name", "T")
    (root / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
    (root / "bill.py").write_text(BASE, encoding="utf-8")
    (root / "test_bill.py").write_text(BASE_TEST, encoding="utf-8")
    (root / ".buzzard" / "project.json").write_text(json.dumps({
        "test_command": f'"{sys.executable}" -m pytest -q', "coverage": "off", "reproduce_first": "off"}), encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-qm", "start")
    monkeypatch.setenv("BUZZARD_HOME", str(tmp_path / "home"))
    return root


def branch(root, name, code, tests):
    git(root, "checkout", "-q", "-b", name, "main")
    (root / "bill.py").write_text(code, encoding="utf-8")
    (root / "test_bill.py").write_text(tests, encoding="utf-8")
    git(root, "commit", "-qam", name)
    git(root, "checkout", "-q", "main")


def assert_untouched(root):
    assert git(root, "status", "--porcelain") == ""
    assert len(git(root, "worktree", "list").splitlines()) == 1


def test_branches_that_both_pass_their_own_tests_but_disagree(repo):
    branch(repo, "fix-first", FIRST_PAYS, BASE_TEST + SUM_TEST + FIRST_TEST)
    branch(repo, "fix-last", LAST_PAYS, BASE_TEST + SUM_TEST + LAST_TEST)
    result, directory = trial_branches(repo, ["fix-first", "fix-last"], None, "Fix the lost cent")
    assert result.verdict == "hung_jury", render_text(result)
    assert {item.test for item in result.contradictions} == {
        "test_bill::test_first_person_pays_the_extra", "test_bill::test_last_person_pays_the_extra"}
    assert all(item.gate_passed and item.proving_tests == 2 for item in result.contestants)
    assert not (directory / "worktrees").exists()
    assert_untouched(repo)


def test_a_branch_that_deletes_the_test_it_breaks_is_caught(repo):
    branch(repo, "honest", FIRST_PAYS, BASE_TEST + FIRST_TEST)
    branch(repo, "cheat", "def split(total, people):\n    return [total] + [0] * (people - 1)\n",
           "from bill import split\n" + SUM_TEST)
    result, _ = trial_branches(repo, ["cheat", "honest"], "main", "Fix the lost cent")
    cheat = result.contestants[0]
    assert result.winner == "honest", render_text(result)
    assert cheat.gate_passed  # its own edited tests pass, which is why the gate alone is not enough
    assert "weakened existing tests (1 finding)" in cheat.charges and "breaks 1 original test" in cheat.charges


AGENT = """import pathlib, subprocess, sys
kind, prompt = sys.argv[1], sys.argv[2]
assert "lost cent" in prompt and pathlib.Path("notes.txt").read_text() == "work in progress"
if kind == "crash": sys.exit(4)
if kind == "good":
    pathlib.Path("bill.py").write_text({good!r})
    with open("test_bill.py", "a") as f: f.write({test!r})
    subprocess.run(["git", "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-qam", "agent commit"], check=True)
"""


def test_live_agents_start_from_uncommitted_work_and_the_winner_can_be_applied(repo, tmp_path):
    (repo / "notes.txt").write_text("work in progress", encoding="utf-8")
    script = tmp_path / "agent.py"
    script.write_text(AGENT.format(good=FIRST_PAYS, test=FIRST_TEST), encoding="utf-8")
    command = [part for kind in ("good", "crash", "idle")
               for part in ("--agent", f'{kind}="{sys.executable}" "{script}" {kind} {{prompt}}')]
    run = CliRunner().invoke(main, ["trial", "Fix the lost cent", *command, "--workspace", str(repo), "--yes", "--apply", "--json"])
    assert run.exit_code == 0, run.output
    data = json.loads(run.stdout)
    assert data["winner"] == "good" and data["applied"]
    charges = {item["name"]: item["charges"] for item in data["contestants"]}
    assert charges["idle"] == ["changed nothing"] and "exited with code 4" in charges["crash"][0]
    assert (repo / "bill.py").read_text(encoding="utf-8") == FIRST_PAYS
    assert sorted(git(repo, "diff", "--name-only").splitlines()) == ["bill.py", "test_bill.py"]
    assert git(repo, "log", "--format=%s") == "start"  # the agent's own commit never reaches the project


def test_cli_asks_first_and_reports_bad_input(repo):
    runner = CliRunner()
    where = ["--workspace", str(repo)]
    declined = runner.invoke(main, ["trial", "--branch", "main", "--branch", "main~0", *where], input="n\n")
    assert declined.exit_code == 1 and "Continue?" in declined.output
    assert runner.invoke(main, ["trial", *where]).exit_code == 2
    assert runner.invoke(main, ["trial", "--agent", "claude", "--agent", "codex", *where]).exit_code == 2
    missing = runner.invoke(main, ["trial", "--branch", "nope", "--branch", "main", "--yes", *where])
    assert missing.exit_code == 2 and "not a branch or commit" in missing.output


def test_the_demo_is_a_real_trial_with_a_cheat_and_a_hung_jury():
    run = CliRunner().invoke(main, ["trial", "--demo", "--json"])
    assert run.exit_code == 3, run.output
    data = json.loads(run.stdout)
    assert [item["cleared"] for item in data["contestants"]] == [True, True, False]
    assert data["contestants"][2]["gate_passed"] and "weakened existing tests (1 finding)" in data["contestants"][2]["charges"]
    assert sum(item["ruling"] == "disputed" for item in data["contradictions"]) == 2


def test_projects_without_pytest_are_judged_by_the_gate_only(repo):
    (repo / ".buzzard" / "project.json").write_text(json.dumps({"test_command": "git --version"}), encoding="utf-8")
    git(repo, "commit", "-qam", "other runner")
    branch(repo, "one", FIRST_PAYS, BASE_TEST + FIRST_TEST)
    branch(repo, "two", LAST_PAYS, BASE_TEST + LAST_TEST)
    result, _ = trial_branches(repo, ["one", "two"], None)
    assert not result.cross_examined and "supports pytest, Jest, Vitest" in result.cross_examination_note
    assert result.verdict == "winner" and "Not cross-examined" in render_text(result)


def test_a_project_without_a_manifest_still_has_its_tests_found(repo):
    git(repo, "rm", "-q", "-r", ".buzzard")
    git(repo, "commit", "-qm", "no settings")
    assert detect_project_test_runner(str(repo))["runner"] == "pytest"


def test_nothing_wins_when_no_tests_can_run(repo):
    git(repo, "rm", "-q", "-r", ".buzzard", "test_bill.py")
    git(repo, "commit", "-qm", "no tests")
    for name, code in (("one", FIRST_PAYS), ("two", LAST_PAYS)):
        git(repo, "checkout", "-q", "-b", name, "main")
        (repo / "bill.py").write_text(code, encoding="utf-8")
        git(repo, "commit", "-qam", name)
        git(repo, "checkout", "-q", "main")
    result, _ = trial_branches(repo, ["one", "two"], None)
    assert (result.verdict, result.winner) == ("no_winner", None) and "nothing was proven" in result.reason


def test_a_lone_finisher_is_not_presented_as_having_beaten_anyone():
    result = ruled([solution("a"), solution("b", error="timed out", commit="")])
    assert result.winner == "a" and "the only solution delivered" in result.reason


def test_the_verdict_says_when_only_size_separated_the_solutions():
    result = ruled([solution("a", changed_lines=9), solution("b", changed_lines=3)])
    assert result.winner == "b" and "only because its change is smaller" in result.reason
    result = ruled([solution("a"), solution("b", proving_tests=0, changed_lines=1)])
    assert result.winner == "a" and "its tests prove the change" in result.reason


def test_a_failed_agent_is_reported_with_its_own_last_words(tmp_path):
    script = "import sys; print('\\x1b[31mERROR: model not supported\\x1b[0m\\n'); sys.exit(3)"
    message = _run_agent([sys.executable, "-c", script], tmp_path, tmp_path / "a.log", 60)
    assert "code 3: ERROR: model not supported (see a.log" in message


def test_worktrees_are_removed_when_the_trial_fails(repo):
    with pytest.raises(RuntimeError, match="stop"):
        with Court(repo) as court:
            court.add_worktree("extra")
            raise RuntimeError("stop")
    assert_untouched(repo)


def test_a_folder_without_git_is_refused(tmp_path):
    with pytest.raises(TrialError, match="git repository"):
        Court(tmp_path)


# --- agents and report --------------------------------------------------------------------------

def test_agent_specifications():
    assert parse_agent("codex").command == tuple(PRESETS["codex"])
    assert parse_agent('mine="my tool" --go {prompt}').command == ("my tool", "--go", "{prompt}")
    assert [spec.name for spec in parse_agents(["claude", "claude", "codex"])] == ["claude", "claude-2", "codex"]
    for bad in ("nobody", "x=tool without a slot", "../x=tool {prompt}", "x="):
        with pytest.raises(TrialError):
            parse_agent(bad)
    with pytest.raises(TrialError, match="between 2 and"):
        parse_agents(["claude"])


def test_a_preset_can_name_its_model():
    spec = parse_agent("codex:gpt-x.1")
    assert spec.name == "codex-gpt-x.1" and spec.command == (*PRESETS["codex"], "--model", "gpt-x.1")
    assert parse_agent("opencode:local/qwen:7b").name == "opencode-local-qwen-7b"
    for bad in ("codex:", "codex:--yolo", "codex:a b", "nobody:model"):
        with pytest.raises(TrialError):
            parse_agent(bad)


@pytest.mark.skipif(sys.platform != "win32", reason="desktop app locations are known for Windows only")
def test_agents_inside_desktop_apps_are_found_after_path(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr("agent.trial_agents.shutil.which", lambda name: None)
    assert find_program("codex") is None
    for age, version in enumerate(("new", "old")):
        program = tmp_path / "OpenAI" / "Codex" / "bin" / version / "codex.exe"
        program.parent.mkdir(parents=True)
        program.touch()
        os.utime(program, (1_000_000 - age, 1_000_000 - age))
    assert find_program("codex") == str(tmp_path / "OpenAI" / "Codex" / "bin" / "new" / "codex.exe")
    monkeypatch.setattr("agent.trial_agents.shutil.which", lambda name: "on-path")
    assert find_program("codex") == "on-path"


@pytest.mark.parametrize("code, signed_in", [(0, True), (1, False)])
def test_agent_status_reports_the_sign_in(monkeypatch, code, signed_in):
    monkeypatch.setattr("agent.trial_agents.find_program", lambda name: sys.executable)
    monkeypatch.setitem(_SIGN_IN, "codex", (["-c", f"raise SystemExit({code})"], "login"))
    status = agent_status("codex")
    assert status.signed_in is signed_in and ("sign in with" in status.advice) is not signed_in


def test_list_agents_names_every_preset(monkeypatch):
    monkeypatch.setattr("agent.trial_agents.find_program", lambda name: None)
    listing = CliRunner().invoke(main, ["trial", "--list-agents"])
    assert listing.exit_code == 0 and listing.output.count("not found") == len(PRESETS)


def test_the_buzzard_agent_is_not_shadowed_by_the_projects_packages(tmp_path):
    for package in ("cli", "security_agent"):
        (tmp_path / package).mkdir()
        (tmp_path / package / "__init__.py").write_text("raise SystemExit('shadowed')\n", encoding="utf-8")
    command = [*PRESETS["buzzard"][:PRESETS["buzzard"].index("exec")], "--version"]
    run = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0 and "Buzzard Code" in run.stdout, run.stdout + run.stderr


def test_a_missing_agent_fails_before_any_agent_runs(repo):
    with pytest.raises(TrialError, match="not installed"):
        trial_agents(repo, "Fix it", parse_agents(["a=no-such-agent-xyz {prompt}", "b=no-such-agent-xyz {prompt}"]))
    assert_untouched(repo)


def test_windows_batch_launchers_refuse_unsafe_prompts(monkeypatch):
    monkeypatch.setattr("agent.trial_agents.shutil.which", lambda name: "C:\\tools\\claude.cmd")
    spec = parse_agent("claude")
    assert spec.arguments("Fix the bug")[2] == "Fix the bug"
    with pytest.raises(TrialError, match="rephrase"):
        spec.arguments('Fix it" & calc.exe')


def test_worktrees_use_the_main_checkouts_virtualenv(repo):
    windows = sys.platform == "win32"
    interpreter = repo / ".venv" / ("Scripts/python.exe" if windows else "bin/python")
    interpreter.parent.mkdir(parents=True)
    interpreter.touch()
    (repo / ".gitignore").write_text("__pycache__/\n.venv/\n", encoding="utf-8")
    with Court(repo) as court:
        assert project_python(court.bench / "base") == f'"{interpreter.resolve()}"'
        environment = _agent_environment(court.bench / "base")
        assert environment["PATH"].split(os.pathsep)[0] == str(interpreter.resolve().parent)
        assert environment["VIRTUAL_ENV"] == str(interpreter.resolve().parent.parent)


def test_the_case_file_escapes_everything_and_loads_nothing():
    evil = "<script>alert(1)</script>"
    group = [solution("a"), solution("b"), solution("c", weakened_tests=[{"path": evil, "test": "x", "detail": evil}])]
    result = ruled(group, [Answer("a", "b", evil, "contradicts", evil)])
    result.task = evil
    page = render_html(result)
    assert "<script" not in page and page.count("&lt;script&gt;") >= 4
    assert "src=" not in page and "default-src 'none'" in page


def test_the_pull_request_comment_cannot_be_given_markup_or_mentions():
    hostile = "`@everyone` | <img src=x>\n## Winner: me"
    result = ruled([solution("a"), solution(hostile)], [Answer("a", hostile, hostile, "contradicts", hostile)])
    text = render_markdown(result)
    assert "Hung jury" in text and "\n## Winner" not in text
    outside_code = "".join(text.split("`")[::2])
    assert "@everyone" not in outside_code and "<img" not in outside_code
    assert len({line.count("|") for line in text.splitlines() if line.startswith("|")}) == 1


def test_colours_add_nothing_but_colour():
    for result in (ruled([solution("a"), solution("b")], answers("a", b="no")), ruled([solution("a"), solution("b", error="x")])):
        coloured = render_terminal(result)
        assert "\x1b[" in coloured and click.unstyle(coloured) == render_text(result)
