"""
Test runners a trial can cross-examine with: pytest, Jest, Vitest, node:test and Go.

A runner knows how to write one command that runs all tests or only some files, and how to read
its report into one result per test. It never executes anything; trial.py does.

Design decisions:
- The project's own test command is used, so its flags and configuration apply. A command that
  cannot be read safely (`tsc && jest`, a `pretest` step) is refused with a reason instead of being
  run in a shortened form that could test something else.
- A worktree has no `node_modules`. `share_node_modules` links the project's folder *beside* the
  worktrees, where Node finds it by walking up. A link inside a worktree would sit in the way of
  `git clean`, which must never be able to reach the real folder.
- Workspace packages in `node_modules` point back at the project's working copy, so every solution
  would be tested against that code. Such projects are refused.
- A file or package that cannot be loaded gets one "error" entry. Without it, a solution that
  breaks every test at once would look like one that has no tests.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import xml.etree.ElementTree as ElementTree
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Tuple

from verification.coding_verifier import project_python
from verification.reproduce_first import split_pytest_command, with_junit

SUPPORTED = "pytest, Jest, Vitest, node:test and go test"
NOT_LOADED = "(could not be loaded)"
_TERMINAL_CODES = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_STACK = re.compile(r"\n\s+at .*", re.DOTALL)
_ASSIGNMENT = re.compile(r"^([A-Za-z_]\w*)=(.*)$", re.DOTALL)
_JS_TEST = re.compile(r"(^|/)__tests__/.*\.[cm]?[jt]sx?$|\.(test|spec)\.[cm]?[jt]sx?$")
_NODE_TEST = re.compile(r"(^|/)(test/.*|test|test[-.][^/]*|[^/]*[._-]test)\.[cm]?[jt]s$")
_SEVERITY = {"skipped": 0, "passed": 1, "failed": 2, "error": 3}


class UnsupportedCommand(ValueError):
    """The project's tests cannot be cross-examined; the message completes "this project ..."."""


@dataclass
class CaseResult:
    status: str  # "passed", "failed", "error" or "skipped"
    message: str = ""


def _quote(argument: str) -> str:
    """Quotes one argument for the shell that ControlledHostSandbox uses."""
    if os.name != "nt":
        return shlex.quote(argument)
    if '"' in argument or "%" in argument:
        raise UnsupportedCommand(f"has a test argument that cannot be passed on safely: {argument}")
    return argument if re.fullmatch(r"[\w./:=\\@,+-]+", argument) else f'"{argument}"'


def _positional_removed(arguments: List[str], with_value: FrozenSet[str]) -> List[str]:
    """Keeps options and their values; drops files and patterns, which the caller replaces."""
    kept, value_expected = [], False
    for argument in arguments:
        if argument.startswith("-") or value_expected:
            kept.append(argument)
        value_expected = argument in with_value and not value_expected
    return kept


def _add_case(cases: Dict[str, CaseResult], name: str, result: CaseResult) -> None:
    """Several cases can share a name (`it.each`); the worst result speaks for all of them."""
    if name not in cases or _SEVERITY[result.status] > _SEVERITY[cases[name].status]:
        cases[name] = result


def _relative(path: str, worktree: Path) -> str:
    try:
        return Path(path).resolve().relative_to(worktree.resolve()).as_posix()
    except (ValueError, OSError):
        return Path(path).name


# --- pytest -----------------------------------------------------------------------------------

def read_cases(xml_file: Path) -> Dict[str, CaseResult]:
    """Per-test results from a pytest JUnit report; an empty dictionary when there is no readable report."""
    try:
        root = ElementTree.parse(xml_file).getroot()
    except (OSError, ElementTree.ParseError):
        return {}
    cases = {}
    for case in root.iter("testcase"):
        cases[f'{case.get("classname", "")}::{case.get("name", "")}'] = _junit_outcome(case)
    return cases


def _junit_outcome(case: ElementTree.Element) -> CaseResult:
    children = {child.tag: child for child in case}
    for tag, status in (("failure", "failed"), ("error", "error"), ("skipped", "skipped")):
        if tag in children:
            return CaseResult(status, (children[tag].get("message") or "").strip())
    return CaseResult("passed")


@dataclass
class PytestRunner:
    interpreter: str
    arguments: List[str]
    name: str = "pytest"
    one_package_per_folder: bool = False

    def environment(self, worktree: Path) -> Dict[str, str]:
        """Makes tests import the worktree's code even when the project is installed in editable mode."""
        paths = [str(worktree)] + ([str(worktree / "src")] if (worktree / "src").is_dir() else [])
        if os.environ.get("PYTHONPATH"):
            paths.append(os.environ["PYTHONPATH"])
        return {"PYTHONPATH": os.pathsep.join(paths), "PYTHONDONTWRITEBYTECODE": "1"}

    def is_module(self, path: str) -> bool:
        return bool(re.match(r"(test_.*|.*_test)\.py$", Path(path).name))

    def command(self, worktree: Path, files: Optional[List[str]], report: Path) -> str:
        arguments = self.arguments
        if files is not None:
            arguments = [item for item in arguments
                         if item.startswith("-") or not (worktree / item.strip("\"'")).exists()] + \
                        [f'"{path}"' for path in files]
        elif os.name != "nt":
            arguments = [shlex.quote(item) for item in arguments]
        return with_junit(f'"{self.interpreter}" -m pytest {" ".join(arguments)} --rootdir=. -p no:cacheprovider', report)

    def read(self, report: Path, worktree: Path) -> Dict[str, CaseResult]:
        return read_cases(report)


# --- JavaScript and TypeScript ----------------------------------------------------------------

_NODE_VALUES = frozenset({"--import", "--require", "-r", "--loader", "--experimental-loader", "--conditions", "-C",
                          "--test-name-pattern", "--test-concurrency", "--test-timeout"})
_JS_VALUES = frozenset({"--config", "-c", "--project", "--selectProjects", "--root", "-r", "--rootDir", "--dir", "--env",
                        "--environment", "--pool", "--testTimeout", "--maxWorkers", "-t", "--testNamePattern", "--mode"})
_DROPPED = {"--watch", "--watchAll", "--ui", "--coverage", "--json"}
_PROGRAMS = {"jest": ("jest", "bin/jest.js"), "vitest": ("vitest", "vitest.mjs")}


def _words(text: str) -> List[str]:
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        words = list(lexer)
    except ValueError as error:
        raise UnsupportedCommand(f"has a test command that could not be read ({error})") from error
    if any(re.fullmatch(r"[();<>|&]+", word) or "$" in word or "`" in word for word in words):
        raise UnsupportedCommand(f"runs several steps or shell features in its test command (`{text}`)")
    return words


@dataclass
class NodeRunner:
    name: str  # "jest", "vitest" or "node:test"
    program: str = ""
    node_flags: List[str] = field(default_factory=list)
    arguments: List[str] = field(default_factory=list)
    variables: Dict[str, str] = field(default_factory=dict)
    one_package_per_folder: bool = False

    def environment(self, worktree: Path) -> Dict[str, str]:
        # CI=1 stops watch mode, and stops new snapshots from being written and then trusted
        return {"CI": "1", "NO_COLOR": "1", "FORCE_COLOR": "0", **self.variables}

    def is_module(self, path: str) -> bool:
        pattern = _NODE_TEST if self.name == "node:test" else _JS_TEST
        return bool(pattern.search(path) or _JS_TEST.search(path))

    def command(self, worktree: Path, files: Optional[List[str]], report: Path) -> str:
        if self.name == "node:test":
            flags = [flag for flag in self.node_flags if flag != "--test"]
            words = ["node", *flags, "--test", "--test-reporter=junit", f"--test-reporter-destination={report}",
                     *(self.arguments if files is None else files)]
            return " ".join(map(_quote, words))
        arguments = self.arguments if files is None else _positional_removed(self.arguments, _JS_VALUES)
        words = ["node", *self.node_flags, self.program]
        if self.name == "jest":
            words += [*arguments, "--ci", "--json", f"--outputFile={report}"]
            if files is not None:
                words += ["--runTestsByPath", *files]
        else:
            words += ["run", *arguments, "--reporter=json", f"--outputFile.json={report}", *(files or [])]
        return " ".join(map(_quote, words))

    def read(self, report: Path, worktree: Path) -> Dict[str, CaseResult]:
        return (read_node_cases if self.name == "node:test" else read_jest_cases)(report, worktree)


def _clean(message: str) -> str:
    return _STACK.sub("", _TERMINAL_CODES.sub("", message)).strip()


def read_jest_cases(report: Path, worktree: Path) -> Dict[str, CaseResult]:
    """Jest's JSON report, which Vitest also writes."""
    try:
        files = json.loads(report.read_text(encoding="utf-8"))["testResults"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    cases: Dict[str, CaseResult] = {}
    for item in files:
        path = _relative(str(item.get("name", "")), worktree)
        tests = item.get("assertionResults") or []
        if not tests and item.get("status") == "failed":
            cases[f"{path}::{NOT_LOADED}"] = CaseResult("error", _clean(str(item.get("message") or "")))
        for test in tests:
            title = " > ".join([*map(str, test.get("ancestorTitles") or []), str(test.get("title", ""))])
            status = {"passed": "passed", "failed": "failed"}.get(str(test.get("status")), "skipped")
            messages = test.get("failureMessages") or [""]
            _add_case(cases, f"{path}::{title}", CaseResult(status, _clean(str(messages[0])) if status == "failed" else ""))
    return cases


def read_node_cases(report: Path, worktree: Path) -> Dict[str, CaseResult]:
    """node:test's JUnit report: suites are nested, and each test names its file (Node 22 and later)."""
    try:
        root = ElementTree.parse(report).getroot()
    except (OSError, ElementTree.ParseError):
        return {}
    cases: Dict[str, CaseResult] = {}

    def visit(element: ElementTree.Element, titles: Tuple[str, ...]) -> None:
        for child in element:
            name = child.get("name", "")
            if child.tag == "testsuite":
                visit(child, (*titles, name))
            elif child.tag == "testcase":
                path = _relative(child.get("file", ""), worktree) if child.get("file") else ""
                result = _junit_outcome(child)
                result.message = _clean(result.message)
                # A file that cannot be loaded is reported as one failed test named after the file
                if result.status == "failed" and (not path or _relative(str(worktree / name), worktree) == path):
                    _add_case(cases, f"{path or name}::{NOT_LOADED}", CaseResult("error", result.message))
                else:
                    _add_case(cases, f'{path}::{" > ".join((*titles, name))}', result)

    visit(root, ())
    return cases


def _node_runner(root: Path, command: str, depth: int = 0) -> NodeRunner:
    """Follows `npm test` to the program it starts."""
    words, variables = _words(command), {}
    while words:
        assignment = _ASSIGNMENT.match(words[0])
        if assignment:
            variables[assignment[1]] = assignment[2]
        elif words[0] not in ("cross-env", "npx", "bunx", "--no-install", "--no", "--yes", "-y"):
            break
        words = words[1:]
    if not words:
        raise UnsupportedCommand(f"runs `{command}`")
    first, rest = words[0], words[1:]

    if first in ("npm", "pnpm", "yarn", "bun") and rest:
        if rest[0] in ("exec", "dlx", "x"):
            return _with_variables(_node_runner(root, shlex.join([word for word in rest[1:] if word != "--"]), depth + 1), variables)
        if rest[0] in ("run", "run-script"):
            rest = rest[1:]
        if first == "bun" and words[1] == "test":
            raise UnsupportedCommand("runs Bun's own test runner")
        try:
            scripts = json.loads((root / "package.json").read_text(encoding="utf-8")).get("scripts") or {}
        except (OSError, ValueError, AttributeError) as error:
            raise UnsupportedCommand("has no readable package.json") from error
        name = {"t": "test", "tst": "test"}.get(rest[0], rest[0]) if rest else ""
        script = scripts.get(name)
        if isinstance(script, str) and depth < 3:
            if f"pre{name}" in scripts:
                raise UnsupportedCommand(f"runs a `pre{name}` step before its tests")
            found = _node_runner(root, script, depth + 1)
            found.arguments += [word for word in rest[1:] if word != "--"]
            return _with_variables(found, variables)
        if name in _PROGRAMS:
            return _with_variables(_node_runner(root, shlex.join(rest), depth + 1), variables)
        raise UnsupportedCommand(f"runs `{command}`")

    flags: List[str] = []
    if first == "node":
        value_expected = False
        while rest and (rest[0].startswith("-") or value_expected):
            value_expected = rest[0] in _NODE_VALUES and not value_expected
            flags.append(rest[0])
            rest = rest[1:]
        if "--test" in flags:
            return NodeRunner("node:test", "", flags, rest, variables)
        if not rest:
            raise UnsupportedCommand(f"runs `{command}`")
        first, rest = rest[0], rest[1:]
    program = re.sub(r"^(?:.*[/\\])?(jest|vitest)(?:\.m?js|\.cmd)?$", r"\1", first)
    if program not in _PROGRAMS:
        raise UnsupportedCommand(f"runs `{command}`")
    package, entry = _PROGRAMS[program]
    path = root / "node_modules" / package / entry
    if not path.is_file():
        raise UnsupportedCommand(f"uses {program}, which is not in node_modules; install the dependencies first")
    if program == "vitest" and rest and rest[0] in ("run", "watch", "dev"):
        rest = rest[1:]
    return NodeRunner(program, str(path), flags, [word for word in rest if word not in _DROPPED], variables)


def _with_variables(runner: NodeRunner, variables: Dict[str, str]) -> NodeRunner:
    runner.variables = {**variables, **runner.variables}
    return runner


def _links_into_project(modules: Path) -> Optional[str]:
    """The first package that is a link to the project's own working copy, as npm workspaces are."""
    project, store = modules.parent.resolve(), modules.resolve()
    for folder in [modules, *(item for item in modules.glob("@*") if item.is_dir())]:
        for item in folder.iterdir():
            if not (item.is_symlink() or item.is_junction()):
                continue
            target = item.resolve()
            if target.is_relative_to(project) and not target.is_relative_to(store):
                return item.relative_to(modules).as_posix()
    return None


def share_node_modules(root: Path, bench: Path) -> Optional[Path]:
    """Links the project's node_modules into the folder that holds the worktrees. Returns the link, if one was made."""
    modules = root / "node_modules"
    if not modules.is_dir() or _links_into_project(modules):
        return None
    bench.mkdir(parents=True, exist_ok=True)
    link = bench / "node_modules"
    if os.name == "nt":
        import _winapi  # a junction needs no administrator rights, unlike a symbolic link

        _winapi.CreateJunction(str(modules.resolve()), str(link))
    else:
        link.symlink_to(modules.resolve(), target_is_directory=True)
    return link


def remove_link(link: Path) -> None:
    """Removes the link only. Raises OSError when it is not one, so the real folder can never be emptied."""
    if link.is_junction():
        link.rmdir()
    elif link.is_symlink():
        link.unlink()
    elif link.exists():
        raise OSError(f"{link} is not a link")


# --- Go ---------------------------------------------------------------------------------------

_GO_VALUES = frozenset({"-run", "-skip", "-timeout", "-tags", "-count", "-parallel", "-p", "-cpu", "-ldflags", "-gcflags",
                        "-mod", "-modfile", "-coverprofile", "-covermode", "-coverpkg", "-shuffle", "-vet", "-exec", "-bench"})
_GO_NOISE = re.compile(r"^\s*(=== |--- |FAIL\b|PASS\b|exit status)")


@dataclass
class GoRunner:
    arguments: List[str]
    name: str = "go test"
    # Every _test.go file of a folder is compiled together, so two solutions' new tests can clash
    one_package_per_folder: bool = True

    def environment(self, worktree: Path) -> Dict[str, str]:
        return {}

    def is_module(self, path: str) -> bool:
        return path.endswith("_test.go")

    def command(self, worktree: Path, files: Optional[List[str]], report: Path) -> str:
        options = _positional_removed(self.arguments, _GO_VALUES)
        packages = [item for item in self.arguments if item not in options] or ["."]
        if files is not None:
            packages = sorted({f"./{Path(path).parent.as_posix()}" for path in files})
        words = ["go", "test", "-json", "-count=1", *options, *packages]
        return f'{" ".join(map(_quote, words))} > {_quote(str(report))}'

    def read(self, report: Path, worktree: Path) -> Dict[str, CaseResult]:
        return read_go_cases(report)


def read_go_cases(report: Path) -> Dict[str, CaseResult]:
    """`go test -json`: one event per line."""
    try:
        lines = report.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {}
    output: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    ended: Dict[Tuple[str, str], str] = {}
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue  # the go command also prints plain text
        if not isinstance(event, dict):
            continue
        # Compiler messages carry an ImportPath such as "shop [shop.test]" instead of a Package
        package = str(event.get("Package") or str(event.get("ImportPath", "")).split(" ")[0])
        key = (package, str(event.get("Test", "")))
        if event.get("Action") in ("output", "build-output"):
            output[key].append(str(event.get("Output", "")))
        elif event.get("Action") in ("pass", "fail", "skip"):
            ended[key] = str(event["Action"])
    cases: Dict[str, CaseResult] = {}
    failed = [key for key, action in ended.items() if action == "fail"]
    for (package, test), action in ended.items():
        message = "".join(line for line in output[(package, test)] if not _GO_NOISE.match(line)).strip()
        if not test:
            if action == "fail" and not any(other == package and name for other, name in failed):
                cases[f"{package}::{NOT_LOADED}"] = CaseResult("error", message)
            continue
        if action == "fail" and any(other == package and name.startswith(test + "/") for other, name in failed):
            cases[f"{package}::{test}"] = CaseResult("skipped", "one of its subtests failed")
            continue
        status = {"pass": "passed", "fail": "failed"}.get(action, "skipped")
        cases[f"{package}::{test}"] = CaseResult(status, message if status == "failed" else "")
    return cases


# --- choosing ---------------------------------------------------------------------------------

def choose_runner(root: Path, command: str):
    """The runner for the project's test command. Raises UnsupportedCommand with the reason when there is none."""
    split = split_pytest_command(command, project_python(root))
    if split is not None:
        interpreter = split[0].strip('"')
        if not Path(interpreter).is_absolute() and (root / interpreter).exists():
            interpreter = str((root / interpreter).resolve())
        try:
            return PytestRunner(interpreter, shlex.split(split[1], posix=os.name != "nt"))
        except ValueError as error:
            raise UnsupportedCommand(f"has a test command that could not be read ({error})") from error
    if re.match(r"go\s+test\b", command.strip()):
        arguments = _words(command)[2:]
        if "-args" in arguments or "--args" in arguments:
            raise UnsupportedCommand("passes -args to its test programs")
        return GoRunner([item for item in arguments if item not in ("-json", "-v")])
    if not (root / "package.json").is_file():
        raise UnsupportedCommand(f"runs `{command}`")
    runner = _node_runner(root, command)
    if (root / "node_modules").is_dir():
        linked = _links_into_project(root / "node_modules")
        if linked:
            raise UnsupportedCommand(f"has the workspace package `{linked}` in node_modules, which points at your working copy "
                                     "instead of each solution's code")
    return runner
