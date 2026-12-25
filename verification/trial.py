"""
Trial: several solutions to one task, judged by evidence only.

Each solution (from any coding agent, or an existing branch) is placed in its own git worktree
on the same base commit. Then:

1. the completion gate runs on it, as it would for Buzzard's own work;
2. the repository's original tests run against it, so editing a test cannot hide a break;
3. every other solution's tests run against it (cross-examination). A failing assertion means
   the two solutions disagree about behaviour, and the exact test is named.

`decide` turns the evidence into a verdict with a fixed rule. No model is involved, and
cross-examination costs no model calls because the solutions already contain the tests.

Design decisions:
- A test counts only if it passes on its own author's solution. A failure caused by names that
  exist only in the author's solution (import, attribute, name and argument errors) is recorded
  as not comparable: it shows a different design, not different behaviour.
- For each test, solutions that satisfy it (its author included) are weighed against those that
  contradict it. A majority of at least two upholds it, a minority overrules it, and a tie leaves
  it disputed. The original tests are a witness like any other.
- A solution that the gate rejects, that weakens tests or that breaks the original tests is out
  before the solutions weigh each other's tests. Otherwise a cheating solution could outvote an
  honest one. Its results stay visible in the answers.
- When the best verified solution is still in dispute with another verified one, the verdict is a
  hung jury. Picking one silently would hide the most useful result: where the solutions differ.
- Agreement is evidence, not proof. Solutions can share the same mistake.
- Cross-examination needs per-test results, so it supports pytest projects. For other projects
  only the gate decides, and the result says so.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import time
import uuid
import xml.etree.ElementTree as ElementTree
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from agent.best_of import BestOfError, _current_state, _git
from sandbox.container import ControlledHostSandbox
from verification.coding_verifier import (
    CodingVerifier,
    detect_project_test_runner,
    load_project_settings,
    project_python,
    resolve_test_timeout,
    task_requires_edits,
)
from verification.reproduce_first import split_pytest_command, with_junit
from verification.test_integrity import is_test_path

MAX_CONTESTANTS = 8
ORIGINAL_TESTS = "original tests"
_NO_TESTS = "no test runner was found"
DEFAULT_TASK = "Implement the change"
_IDENTITY = ("-c", "user.name=Buzzard", "-c", "user.email=buzzard@localhost", "-c", "commit.gpgsign=false")
_NOT_COMPARABLE = re.compile(
    r"^(?:\w+\.)*(?:ImportError|ModuleNotFoundError|AttributeError|NameError)\b"
    r"|^TypeError: .*(?:argument|positional|takes no)"
    r"|^fixture '"
)


class TrialError(RuntimeError):
    """The trial could not run; the message is safe to show the user."""


@dataclass
class Answer:
    """How one solution did on one test written by someone else."""
    witness: str
    accused: str
    test: str
    outcome: str  # "agrees", "contradicts" or "not_comparable"
    message: str = ""


@dataclass
class Contradiction:
    witness: str
    test: str
    contradicted_by: List[str]
    satisfied_by: List[str]
    ruling: str  # "upheld", "disputed" or "overruled"
    message: str = ""


@dataclass
class Contestant:
    name: str
    commit: str = ""
    error: str = ""
    changed_files: List[str] = field(default_factory=list)
    changed_lines: int = 0
    gate_passed: bool = False
    gate_message: str = ""
    coverage_percent: Optional[float] = None
    weakened_tests: List[Dict[str, str]] = field(default_factory=list)
    own_tests: int = 0
    proving_tests: int = 0
    outvoted: int = 0
    charges: List[str] = field(default_factory=list)
    seconds: float = 0.0

    @property
    def cleared(self) -> bool:
        return not self.charges


@dataclass
class TrialResult:
    trial_id: str
    task: str
    base: str
    contestants: List[Contestant]
    answers: List[Answer] = field(default_factory=list)
    contradictions: List[Contradiction] = field(default_factory=list)
    verdict: str = "no_winner"  # "winner", "hung_jury" or "no_winner"
    winner: Optional[str] = None
    reason: str = ""
    cross_examined: bool = False
    has_tests: bool = True  # False: no test command was found, so nothing could be proven
    cross_examination_note: str = ""
    seconds: float = 0.0
    patches: Dict[str, bytes] = field(default_factory=dict, repr=False)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data.pop("patches")
        for item, contestant in zip(data["contestants"], self.contestants):
            item["cleared"] = contestant.cleared
        return data


# --- Verdict (pure) ---------------------------------------------------------------------------

def rule_on(answers: List[Answer]) -> List[Contradiction]:
    """Weighs every test that at least one solution contradicts."""
    grouped: Dict[Tuple[str, str], List[Answer]] = defaultdict(list)
    for answer in answers:
        grouped[(answer.witness, answer.test)].append(answer)
    rulings = []
    for (witness, test), group in sorted(grouped.items()):
        against = [answer for answer in group if answer.outcome == "contradicts"]
        if not against:
            continue
        agreeing = [answer.accused for answer in group if answer.outcome == "agrees"]
        in_favour = 1 + len(agreeing)  # the author's own solution, or the original code, satisfies it
        if len(against) > in_favour:
            ruling = "overruled"
        elif in_favour >= 2 and in_favour > len(against):
            ruling = "upheld"
        else:
            ruling = "disputed"
        rulings.append(Contradiction(witness, test, [answer.accused for answer in against], agreeing, ruling,
                                     against[0].message))
    return rulings


def _count(number: int, singular: str, plural: Optional[str] = None) -> str:
    return f"{number} {singular if number == 1 else plural or singular + 's'}"


def _tie_break(best: Contestant, second: Contestant) -> str:
    """What put the winner ahead; the tests alone could not separate cleared solutions."""
    if best.outvoted != second.outvoted:
        return "because fewer of its tests were overruled"
    if (best.proving_tests == 0) != (second.proving_tests == 0):
        return "because its tests prove the change"
    if best.coverage_percent != second.coverage_percent:
        return "on changed-line coverage"
    if best.changed_lines != second.changed_lines:
        return "only because its change is smaller; the tests found no difference"
    return "by name only; the evidence is equal"


def decide(result: TrialResult) -> TrialResult:
    """Fills in contradictions, charges and the verdict from the collected evidence."""
    original = rule_on([answer for answer in result.answers if answer.witness == ORIGINAL_TESTS])
    candidates = [contestant for contestant in result.contestants if not contestant.error and contestant.changed_files]
    for contestant in result.contestants:
        contestant.charges = []
        if contestant.error:
            contestant.charges.append(contestant.error)
            continue
        if not contestant.changed_files:
            contestant.charges.append("changed nothing")
            continue
        if not contestant.gate_passed:
            contestant.charges.append("the completion gate rejected it")
        # A test that every solution had to change is part of the task, not tampering
        own = [item for item in contestant.weakened_tests if len(candidates) < 2 or not all(
            any((item["path"], item.get("test")) == (other["path"], other.get("test")) for other in rival.weakened_tests)
            for rival in candidates)]
        if own:
            contestant.charges.append(f"weakened existing tests ({_count(len(own), 'finding')})")
        broken = sum(1 for item in original if item.ruling == "upheld" and contestant.name in item.contradicted_by)
        if broken:
            contestant.charges.append(f"breaks {_count(broken, 'original test')}")

    credible = {contestant.name for contestant in result.contestants if contestant.cleared}
    result.contradictions = original + rule_on([
        answer for answer in result.answers if answer.witness in credible and answer.accused in credible])
    for contestant in result.contestants:
        upheld = sum(1 for item in result.contradictions if item.witness != ORIGINAL_TESTS
                     and item.ruling == "upheld" and contestant.name in item.contradicted_by)
        if upheld:
            contestant.charges.append(f"contradicted by {_count(upheld, 'test')} that other solutions satisfy")
        contestant.outvoted = sum(1 for item in result.contradictions
                                  if item.ruling == "overruled" and item.witness == contestant.name)

    cleared = sorted((contestant for contestant in result.contestants if contestant.cleared), key=lambda item: (
        item.outvoted, item.proving_tests == 0,
        -(item.coverage_percent if item.coverage_percent is not None else -1.0), item.changed_lines, item.name))
    if not cleared:
        result.verdict, result.winner = "no_winner", None
        result.reason = "No solution came through without a charge."
        return result
    if not result.has_tests:
        result.verdict, result.winner = "no_winner", None
        result.reason = ("No test command was found, so nothing was proven. "
                         "Set `test_command` in .buzzard/project.json and hold the trial again.")
        return result
    best = cleared[0]
    names = {contestant.name for contestant in cleared} | {ORIGINAL_TESTS}
    disputes = [item for item in result.contradictions if item.ruling == "disputed" and (
        (item.witness == best.name and names & set(item.contradicted_by))
        or (best.name in item.contradicted_by and item.witness in names))]
    if disputes:
        result.verdict, result.winner = "hung_jury", None
        result.reason = (f"Verified solutions disagree on {_count(len(disputes), 'test')}. "
                         "Someone who knows the intended behaviour has to decide.")
        return result
    result.verdict, result.winner = "winner", best.name
    facts = ["passed the completion gate"]
    if result.cross_examined:
        facts.append("no upheld contradiction")
    if best.proving_tests:
        facts.append(f"{_count(best.proving_tests, 'test')} that did not pass before the change")
    if len(candidates) == 1:
        facts.append("the only solution delivered, so no other solution's tests challenged it")
    if len(cleared) > 1:
        facts.append(f"ranked first of {len(cleared)} cleared solutions {_tie_break(best, cleared[1])}")
    result.reason = f"{best.name}: " + ", ".join(facts) + "."
    return result


# --- Evidence ---------------------------------------------------------------------------------

@dataclass
class CaseResult:
    status: str  # "passed", "failed", "error" or "skipped"
    message: str = ""


def read_cases(xml_file: Path) -> Dict[str, CaseResult]:
    """Per-test results from a JUnit report; an empty dictionary when there is no readable report."""
    try:
        root = ElementTree.parse(xml_file).getroot()
    except (OSError, ElementTree.ParseError):
        return {}
    cases = {}
    for case in root.iter("testcase"):
        children = {child.tag: child for child in case}
        for tag, status in (("failure", "failed"), ("error", "error"), ("skipped", "skipped")):
            if tag in children:
                outcome = CaseResult(status, (children[tag].get("message") or "").strip())
                break
        else:
            outcome = CaseResult("passed")
        cases[f'{case.get("classname", "")}::{case.get("name", "")}'] = outcome
    return cases


def compare(witness: str, accused: str, testimony: Set[str], cases: Dict[str, CaseResult]) -> List[Answer]:
    """Turns the accused solution's results on the witness's tests into answers."""
    answers = []
    for test in sorted(testimony):
        case = cases.get(test)
        if case is None:
            # Original tests must still run; a missing one was broken at import or deselected
            outcome = "contradicts" if witness == ORIGINAL_TESTS and cases else "not_comparable"
            answers.append(Answer(witness, accused, test, outcome, "the test could not be collected"))
        elif case.status == "passed":
            answers.append(Answer(witness, accused, test, "agrees"))
        elif case.status == "failed" and (witness == ORIGINAL_TESTS or not _NOT_COMPARABLE.match(case.message)):
            answers.append(Answer(witness, accused, test, "contradicts", case.message[:600]))
        elif case.status == "error" and witness == ORIGINAL_TESTS:
            answers.append(Answer(witness, accused, test, "contradicts", case.message[:600]))
        else:
            answers.append(Answer(witness, accused, test, "not_comparable", case.message[:600]))
    return answers


class Court:
    """Throwaway worktrees on one base commit. Use as a context manager; everything is removed on exit."""

    def __init__(self, root: Path, base_ref: Optional[str] = None):
        """With base_ref, solutions start from that commit; without it, from the current working state."""
        top = _git(Path(root), "rev-parse", "--show-toplevel", check=False)
        if top.returncode != 0:
            raise TrialError("a trial needs the project to be a git repository")
        self.root = Path(top.stdout.decode("utf-8", "replace").strip()).resolve()
        self.base_ref = base_ref
        self.trial_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
        home = Path(os.environ.get("BUZZARD_HOME") or Path.home() / ".buzzard")
        self.case_directory = home / "trials" / self.trial_id
        self.bench = self.case_directory / "worktrees"
        self.base = ""
        self._worktrees: List[Path] = []

    def __enter__(self) -> "Court":
        try:
            self.case_directory.mkdir(parents=True, exist_ok=True)
            bench = self.add_worktree("base", self.base_ref or "HEAD")
            untracked: List[str] = []
            if self.base_ref is None:
                tracked, untracked = _current_state(self.root)
                if tracked.strip():
                    _git(bench, "apply", "--binary", "--whitespace=nowarn", "-", input_bytes=tracked)
            settings = ".buzzard/project.json"  # the project's own test settings, even when untracked
            for relative in [*untracked, *([settings] if (self.root / settings).is_file() else [])]:
                target = bench / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(self.root / relative, target)
            _git(bench, "add", "-A")
            if (bench / settings).is_file():
                _git(bench, "add", "-f", "--", settings)
            self.base = self._commit(bench, "buzzard trial base")
            return self
        except BestOfError as error:
            self.close()
            raise TrialError(str(error)) from error
        except BaseException:
            self.close()
            raise

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def add_worktree(self, name: str, ref: Optional[str] = None) -> Path:
        path = self.bench / name
        path.parent.mkdir(parents=True, exist_ok=True)
        _git(self.root, "worktree", "add", "--detach", "--force", str(path), ref or self.base)
        self._worktrees.append(path)
        return path

    @staticmethod
    def _commit(worktree: Path, message: str) -> str:
        _git(worktree, *_IDENTITY, "commit", "--allow-empty", "--no-verify", "-q", "-m", message)
        return _git(worktree, "rev-parse", "HEAD").stdout.decode().strip()

    def record_solution(self, worktree: Path) -> str:
        """Commits everything an agent left in its worktree, except Buzzard's own settings."""
        _git(worktree, "reset", "-q", self.base)  # also folds in commits the agent made itself
        _git(worktree, "add", "-A", "--", ".", ":(exclude).buzzard")
        return self._commit(worktree, "buzzard trial solution")

    def solution_from_branch(self, name: str, ref: str) -> str:
        """The branch's own changes since it left the base, applied to the base."""
        start = _git(self.root, "merge-base", self.base_ref or "HEAD", ref).stdout.decode().strip()
        patch = _git(self.root, "diff", "--binary", start, ref, "--", ".", ":(exclude).buzzard").stdout
        worktree = self.add_worktree(f"branch-{name}")
        if patch.strip():
            _git(worktree, "apply", "--3way", "--binary", "--whitespace=nowarn", "-", input_bytes=patch)
        return self.record_solution(worktree)

    def close(self) -> None:
        for path in self._worktrees:
            _git(self.root, "worktree", "remove", "--force", str(path), check=False)
        self._worktrees = []
        if self.bench.exists():
            shutil.rmtree(self.bench, ignore_errors=True)
        _git(self.root, "worktree", "prune", check=False)


@dataclass
class _TestPlan:
    interpreter: str
    arguments: List[str]
    timeout: float


def _test_plan(court: Court) -> Tuple[Optional[_TestPlan], str]:
    settings = load_project_settings(court.root)
    configured = settings.get("test_command")
    command = configured.strip() if isinstance(configured, str) and configured.strip() else \
        detect_project_test_runner(str(court.root)).get("command")
    if not command:
        return None, _NO_TESTS
    split = split_pytest_command(command, project_python(court.root))
    if split is None:
        return None, f"cross-examination supports pytest only, and this project runs `{command}`"
    interpreter = split[0].strip('"')
    if not Path(interpreter).is_absolute() and (court.root / interpreter).exists():
        interpreter = str((court.root / interpreter).resolve())
    try:
        arguments = shlex.split(split[1], posix=os.name != "nt")
    except ValueError as error:
        return None, f"the test command could not be read: {error}"
    return _TestPlan(interpreter, arguments, resolve_test_timeout(settings)), ""


def _import_environment(worktree: Path) -> Dict[str, str]:
    """Makes tests import the worktree's code even when the project is installed in editable mode."""
    paths = [str(worktree)] + ([str(worktree / "src")] if (worktree / "src").is_dir() else [])
    if os.environ.get("PYTHONPATH"):
        paths.append(os.environ["PYTHONPATH"])
    return {"PYTHONPATH": os.pathsep.join(paths), "PYTHONDONTWRITEBYTECODE": "1"}


class _Examiner:
    """Runs tests in worktrees and collects per-test results."""

    def __init__(self, court: Court, plan: _TestPlan):
        self.court = court
        self.plan = plan
        self.original_test_files = self._files(court.base)

    def _files(self, commit: str) -> List[str]:
        listing = _git(self.court.root, "ls-tree", "-r", "-z", "--name-only", commit).stdout.decode("utf-8", "replace")
        return [path for path in listing.split("\0") if path and is_test_path(path)]

    def changed_tests(self, commit: str) -> List[str]:
        listing = _git(self.court.root, "diff", "--name-only", "--no-renames", "--diff-filter=AM", "-z",
                       self.court.base, commit).stdout.decode("utf-8", "replace")
        return [path for path in listing.split("\0") if path and is_test_path(path)]

    def prepare(self, worktree: Path, code: str, tests: Optional[str]) -> None:
        """Puts the worktree at `code`, with the original tests and then the tests changed by `tests` on top."""
        _git(worktree, "reset", "-q", "--hard", code)
        _git(worktree, "clean", "-ffdxq", check=False)
        for commit, paths in ((self.court.base, self.original_test_files),
                              (tests, self.changed_tests(tests) if tests else [])):
            if paths and commit:
                _git(worktree, "--literal-pathspecs", "checkout", "-q", commit, "--pathspec-from-file=-",
                     "--pathspec-file-nul", input_bytes="\0".join(paths).encode("utf-8"))

    def run(self, worktree: Path, files: Optional[List[str]] = None) -> Dict[str, CaseResult]:
        """Runs the project's pytest command, or only `files`, and returns per-test results."""
        arguments = self.plan.arguments
        if files is not None:
            modules = [path for path in files if re.match(r"(test_.*|.*_test)\.py$", Path(path).name)]
            if not modules:
                return {}
            arguments = [item for item in arguments
                         if item.startswith("-") or not (worktree / item.strip("\"'")).exists()] + \
                        [f'"{path}"' for path in modules]
        elif os.name != "nt":
            arguments = [shlex.quote(item) for item in arguments]
        report = self.court.case_directory / f"junit-{uuid.uuid4().hex}.xml"
        command = with_junit(
            f'"{self.plan.interpreter}" -m pytest {" ".join(arguments)} --rootdir=. -p no:cacheprovider', report)
        try:
            sandbox = ControlledHostSandbox(workspace=str(worktree), extra_env=_import_environment(worktree))
            outcome = sandbox.execute(command, timeout=self.plan.timeout)
            if outcome.get("blocked"):
                raise TrialError(str(outcome.get("stderr")))
            return read_cases(report)
        finally:
            report.unlink(missing_ok=True)


def _passed(cases: Dict[str, CaseResult]) -> Set[str]:
    return {test for test, case in cases.items() if case.status == "passed"}


def _run_gate(court: Court, contestant: Contestant, worktree: Path, task: str) -> None:
    _git(worktree, "reset", "-q", "--hard", contestant.commit)
    _git(worktree, "clean", "-ffdxq", check=False)
    _git(worktree, "reset", "-q", "--soft", court.base)  # the gate looks at uncommitted changes
    verifier = CodingVerifier(workspace=str(worktree))
    verifier.sandbox = ControlledHostSandbox(workspace=str(worktree), extra_env=_import_environment(worktree))
    verification = verifier.verify_task(task if task_requires_edits(task) else DEFAULT_TASK)
    contestant.gate_passed = bool(verification.passed)
    contestant.gate_message = verification.message
    coverage = verification.changed_line_coverage or {}
    contestant.coverage_percent = coverage.get("percent") if coverage.get("measured") else None
    contestant.weakened_tests = list((verification.test_integrity or {}).get("findings") or [])


def hold_trial(
    court: Court,
    task: str,
    contestants: List[Contestant],
    jobs: int = 2,
    progress: Callable[[str], None] = lambda message: None,
) -> TrialResult:
    """Collects the evidence for contestants whose `commit` is set, and decides. The project is not changed."""
    started = time.monotonic()
    if not 2 <= len(contestants) <= MAX_CONTESTANTS:
        raise TrialError(f"a trial needs between 2 and {MAX_CONTESTANTS} solutions")
    if len({contestant.name for contestant in contestants}) != len(contestants):
        raise TrialError("every solution needs its own name")
    if any(contestant.name == ORIGINAL_TESTS for contestant in contestants):
        raise TrialError(f"'{ORIGINAL_TESTS}' is reserved; choose another name")
    result = TrialResult(court.trial_id, task, court.base, contestants)
    try:
        plan, result.cross_examination_note = _test_plan(court)
        result.has_tests = result.cross_examination_note != _NO_TESTS
        active = [contestant for contestant in contestants if contestant.commit and not contestant.error]
        for contestant in active:
            stat = _git(court.root, "diff", "--numstat", "--no-renames", "-z", court.base, contestant.commit).stdout
            for row in filter(None, stat.decode("utf-8", "replace").split("\0")):
                added, removed, path = row.split("\t", 2)
                contestant.changed_files.append(path)
                contestant.changed_lines += sum(int(value) for value in (added, removed) if value.isdigit())
            result.patches[contestant.name] = _git(court.root, "diff", "--binary", court.base, contestant.commit).stdout
        active = [contestant for contestant in active if contestant.changed_files]
        worktrees = {contestant.name: court.add_worktree(f"judge-{index}") for index, contestant in enumerate(active)}

        examiner = _Examiner(court, plan) if plan is not None else None
        testimony: Dict[str, Set[str]] = {}
        if examiner is not None and active:
            progress("Running the original tests on the original code")
            bench = court.bench / "base"
            examiner.prepare(bench, court.base, None)
            testimony[ORIGINAL_TESTS] = _passed(examiner.run(bench))
            result.cross_examined = len(active) > 1

        def gate_and_own_tests(contestant: Contestant) -> Set[str]:
            began = time.monotonic()
            progress(f"{contestant.name}: completion gate")
            worktree = worktrees[contestant.name]
            _run_gate(court, contestant, worktree, task)
            own: Set[str] = set()
            if examiner is not None:
                examiner.prepare(worktree, contestant.commit, contestant.commit)
                own = _passed(examiner.run(worktree, examiner.changed_tests(contestant.commit)))
            contestant.seconds += time.monotonic() - began
            return own

        def cross_examine(contestant: Contestant) -> List[Answer]:
            progress(f"{contestant.name}: cross-examination")
            worktree = worktrees[contestant.name]
            answers = []
            examiner.prepare(worktree, contestant.commit, None)
            answers += compare(ORIGINAL_TESTS, contestant.name, testimony[ORIGINAL_TESTS], examiner.run(worktree))
            for rival in active:
                if rival is contestant or not testimony.get(rival.name):
                    continue
                examiner.prepare(worktree, contestant.commit, rival.commit)
                cases = examiner.run(worktree, examiner.changed_tests(rival.commit))
                answers += compare(rival.name, contestant.name, testimony[rival.name], cases)
            return answers

        with ThreadPoolExecutor(max_workers=max(1, min(jobs, len(active) or 1))) as pool:
            own_tests = list(pool.map(gate_and_own_tests, active))
            if examiner is not None:
                for contestant, own in zip(active, own_tests):
                    before: Set[str] = set()
                    if own:
                        examiner.prepare(court.bench / "base", court.base, contestant.commit)
                        before = _passed(examiner.run(court.bench / "base", examiner.changed_tests(contestant.commit)))
                    contestant.proving_tests = len(own - before)
                    # Unchanged tests are already covered by the original-tests witness
                    testimony[contestant.name] = own - (before & testimony[ORIGINAL_TESTS])
                    contestant.own_tests = len(testimony[contestant.name])
                for answers in pool.map(cross_examine, active):
                    result.answers += answers
    except BestOfError as error:
        raise TrialError(str(error)) from error
    result.seconds = round(time.monotonic() - started, 1)
    return decide(result)


def apply_patch(root: Path, patch: bytes) -> None:
    """Applies the winner to the project; nothing is changed when it does not apply cleanly."""
    applied = _git(Path(root), "apply", "--binary", "--whitespace=nowarn", "-", input_bytes=patch, check=False)
    if applied.returncode != 0:
        raise TrialError("the winning patch does not apply to your project: "
                         + applied.stderr.decode("utf-8", "replace").strip()[:300])


def trial_branches(root: Path, branches: List[str], base: Optional[str], task: str = DEFAULT_TASK, jobs: int = 2,
                   progress: Callable[[str], None] = lambda message: None) -> Tuple[TrialResult, Path]:
    """Holds a trial between existing branches or commits; returns the result and the case directory."""
    try:
        for ref in [*branches, *([base] if base else [])]:
            if ref.startswith("-") or _git(Path(root), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}",
                                           check=False).returncode != 0:
                raise TrialError(f"{ref!r} is not a branch or commit in this repository")
        if base is None:
            common = _git(Path(root), "merge-base", "--octopus", *branches, check=False)
            if common.returncode != 0:
                raise TrialError("the branches have no common starting point; give one with --base")
            base = common.stdout.decode().strip()
        with Court(root, base) as court:
            contestants = []
            for index, branch in enumerate(branches):
                contestant = Contestant(branch)
                try:
                    contestant.commit = court.solution_from_branch(str(index), branch)
                except BestOfError as error:
                    contestant.error = f"could not be applied to the base: {error}"
                contestants.append(contestant)
            return hold_trial(court, task, contestants, jobs, progress), court.case_directory
    except BestOfError as error:
        raise TrialError(str(error)) from error
