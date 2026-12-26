"""
X-ray: what does a code change really do?

A diff shows which lines changed, and tests show what somebody thought of checking. The X-ray calls
the old and the new version of the affected Python functions with the same inputs and reports every
input that gets a different answer. No model takes part.

1. Affected functions are found from the syntax trees: functions whose code changed, and functions
   that use them, including ones in files the diff never touches.
2. The project's tests run once, only to record which arguments they pass to those functions.
3. xray_worker.py turns the recordings, type hints and literals from the code into more inputs.
4. Both versions get the same inputs, in separate processes and separate git worktrees.
5. Every difference is repeated in fresh processes, in reverse order. Only what repeats is reported.

Design decisions:
- Calling functions with made-up inputs is dangerous when they delete files or charge cards. The
  worker refuses file writes, programs and network access from Python code, the environment is
  emptied of everything it does not need, and both versions run in throwaway checkouts. This guards
  against accidents. It is not a sandbox for hostile code.
- Anything not examined is listed with its reason, never counted as "no difference".
- "No difference found" is evidence, not proof: only the inputs that were tried count.
- A result is compared with the state of the arguments after the call and with printed text, so a
  function that changes its argument or prints instead of returning is covered.
- Exceptions are compared by type. Their messages are shown but do not count as behaviour.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from agent.best_of import BestOfError, _git
from sandbox.container import ControlledHostSandbox
from verification.coding_verifier import detect_project_test_runner, load_project_settings, project_python
from verification.reproduce_first import split_pytest_command
from verification.test_integrity import is_test_path
from verification.trial import Court, TrialError

XRAY_MODES = ("auto", "on", "require", "off")
MAX_TARGETS = 40
MAX_CALLER_DEPTH = 3
DEFAULT_INPUTS = 300
GATE_INPUTS = 150
GATE_RECORD_SECONDS = 90.0
SECONDS_PER_CALL = 2.0
MAX_STOPS = 12  # restarts after a call that hangs or ends Python, for all functions together
MAX_STOPS_PER_FUNCTION = 2
MAX_EXAMPLES = 3
WORKER_NAME = "buzzard_xray_worker"
HANG_EXIT = 97
_PRIVATE_FILE = re.compile(r"secret|credential|password|token|key|settings|config|local|env", re.IGNORECASE)
_SKIPPED_FILES = {"setup.py", "__main__.py", "conftest.py"}
_SAME_BEHAVIOUR_TASK = re.compile(
    r"\b(refactor\w*|clean(?:ing)?[ -]?up|tidy\w*|simplif\w+|renam\w+|restructur\w+|reorgani[sz]\w+|extract\w*|"
    r"optimi[sz]\w+|speed[ -]up|dedup\w*|moderni[sz]\w+)\b", re.IGNORECASE)


class XrayError(RuntimeError):
    """The X-ray could not run; the message says why."""


@dataclass
class Target:
    path: str
    qualname: str
    module: str
    kind: str  # "function", "method", "staticmethod", "classmethod" or "property"
    line: int
    first_line: int  # where its code object starts (the first decorator); 0 when it now lives elsewhere
    parameters: List[str]
    literals: List[Any]
    defaults: Dict[str, Any]  # plain defaults that both versions share; left out of the calls in a report
    changed: bool  # its own code changed; otherwise it only uses something that did
    because: str = ""  # for callers: the changed name it uses


@dataclass
class Example:
    call: str
    before: str
    after: str
    source: str  # "tests", "varied" or "types"


@dataclass
class Finding:
    """One examined function."""
    path: str
    qualname: str
    line: int
    changed: bool
    because: str
    inputs: int
    different: int = 0
    different_in_tests: int = 0
    condition: str = ""
    examples: List[Example] = field(default_factory=list)


@dataclass
class Skipped:
    path: str
    qualname: str
    reason: str


@dataclass
class XrayResult:
    before: str
    after: str
    findings: List[Finding] = field(default_factory=list)
    skipped: List[Skipped] = field(default_factory=list)
    note: str = ""
    seconds: float = 0.0

    @property
    def different(self) -> List[Finding]:
        return [finding for finding in self.findings if finding.different]

    @property
    def same(self) -> List[Finding]:
        return [finding for finding in self.findings if not finding.different]

    @property
    def inputs(self) -> int:
        return sum(finding.inputs for finding in self.findings)

    @property
    def status(self) -> str:
        return "different" if self.different else "same" if self.findings else "not_checked"

    def to_dict(self) -> Dict[str, Any]:
        return {"status": self.status, "inputs": self.inputs, **asdict(self)}


def xray_mode(settings: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    value = settings.get("xray", "auto")
    if value not in XRAY_MODES:
        return None, f'xray must be "auto", "on", "require" or "off" in .buzzard/project.json, not {value!r}'
    return str(value), None


def promises_same_behaviour(task: str) -> bool:
    """True for tasks such as a refactoring, where any difference in behaviour is suspicious."""
    return bool(_SAME_BEHAVIOUR_TASK.search(task or ""))


# --- which functions are affected ---------------------------------------------------------------

@dataclass
class _Unit:
    """A named piece of a file: a function, a method, a class body or a module-level name."""
    dump: str
    references: Set[str]
    node: Optional[ast.AST] = None
    kind: str = ""


def _names_used(node: ast.AST) -> Set[str]:
    names = {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}
    return names | {item.attr for item in ast.walk(node) if isinstance(item, ast.Attribute)}


def _dump(node: ast.AST) -> str:
    """The code without positions or docstring, so that comments and documentation do not count."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and ast.get_docstring(node, clean=False) is not None:
        body = ast.Module(body=node.body[1:], type_ignores=[])
        arguments = ast.dump(node.args) if not isinstance(node, ast.ClassDef) else ""
        extra = [ast.dump(item) for item in node.decorator_list]
        return f"{type(node).__name__}|{arguments}|{extra}|{ast.dump(body)}"
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        body = ast.Module(body=node.body, type_ignores=[])
        return f"{type(node).__name__}|{ast.dump(node.args)}|{[ast.dump(item) for item in node.decorator_list]}|{ast.dump(body)}"
    return ast.dump(node)


def _method_kind(node: ast.AST) -> str:
    for decorator in node.decorator_list:
        name = decorator.id if isinstance(decorator, ast.Name) else getattr(decorator, "attr", "")
        if name in ("staticmethod", "classmethod"):
            return name
        if name in ("property", "cached_property"):
            return "property"
        if name in ("setter", "deleter"):
            return name
    return "method"


def units(source: str) -> Dict[str, _Unit]:
    """Every unit of a file by qualified name. Raises SyntaxError."""
    found: Dict[str, _Unit] = {}

    def add(name: str, node: ast.AST, kind: str = "") -> None:
        if name in found:  # overloads and conditional definitions: compared together, examined as the last one
            earlier = found[name]
            found[name] = _Unit(earlier.dump + _dump(node), earlier.references | _names_used(node), node, kind)
        else:
            found[name] = _Unit(_dump(node), _names_used(node), node, kind)

    def visit_class(node: ast.ClassDef, prefix: str) -> None:
        name = prefix + node.name
        rest = [item for item in node.body if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        add(name, ast.Module(body=[ast.Expr(item) for item in [*node.bases, *node.decorator_list]] + rest, type_ignores=[]))
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                add(f"{name}.{item.name}", item, _method_kind(item))
            elif isinstance(item, ast.ClassDef):
                visit_class(item, f"{name}.")

    def visit(body: List[ast.stmt]) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                add(node.name, node, "function")
            elif isinstance(node, ast.ClassDef):
                visit_class(node, "")
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    single = type(node)(**{**dict(ast.iter_fields(node)), "names": [alias]})
                    add(alias.asname or alias.name.split(".")[0], single)
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for name in {item.id for target in targets for item in ast.walk(target) if isinstance(item, ast.Name)}:
                    add(name, node)
            elif isinstance(node, (ast.If, ast.Try)):
                visit([*node.body, *node.orelse, *getattr(node, "finalbody", [])])
                for handler in getattr(node, "handlers", []):
                    visit(handler.body)

    visit(ast.parse(source).body)
    return found


def _read_units(root: Path, path: str) -> Dict[str, _Unit]:
    try:
        return units((root / path).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, SyntaxError, ValueError, RecursionError):
        return {}


def _simple(qualname: str) -> str:
    """The name other code uses to reach this unit."""
    parts = qualname.split(".")
    return parts[-2] if parts[-1] in ("__init__", "__post_init__", "__new__") and len(parts) > 1 else parts[-1]


def _module_of(root: Path, path: str) -> Tuple[str, str]:
    """(dotted module name, folder that must be on sys.path, relative to the project)"""
    file = Path(path)
    parts = [] if file.name == "__init__.py" else [file.stem]
    folder = file.parent
    while folder != Path(".") and (root / folder / "__init__.py").is_file():
        parts.insert(0, folder.name)
        folder = folder.parent
    return ".".join(parts), folder.as_posix()


def _literals(*nodes: Optional[ast.AST]) -> List[Any]:
    found = {(type(item.value).__name__, item.value) for node in nodes if node is not None for item in ast.walk(node)
             if isinstance(item, ast.Constant) and type(item.value) in (int, float, str)
             and not (isinstance(item.value, str) and len(item.value) > 200)
             and not (isinstance(item.value, float) and item.value != item.value)}
    return [value for _, value in sorted(found, key=str)][:60]


def find_targets(before_root: Path, after_root: Path, changed_files: List[str], python_files: List[str]) -> List[Target]:
    """Changed functions first, then the functions that use them, nearest first."""
    before = {path: _read_units(before_root, path) for path in changed_files}
    after = {path: _read_units(after_root, path) for path in python_files}
    frontier: List[Tuple[str, str]] = []  # (file, unit) whose behaviour may have changed
    for path in changed_files:
        old, new = before[path], after.get(path, {})
        frontier += [(path, name) for name in sorted(set(old) | set(new))
                     if name not in old or name not in new or old[name].dump != new[name].dump]
    changed = set(frontier)
    reached: Dict[Tuple[str, str], str] = {item: "" for item in frontier}
    order = list(frontier)
    for _ in range(MAX_CALLER_DEPTH):
        by_file: Dict[str, Dict[str, str]] = {}
        for path, name in frontier:
            by_file.setdefault(path, {})[_simple(name)] = name
        found: List[Tuple[str, str]] = []
        for path, file_units in after.items():
            imported = {word for unit in file_units.values() if isinstance(unit.node, (ast.Import, ast.ImportFrom))
                        for word in re.split(r"\W+", " ".join([
                            *(alias.name for alias in unit.node.names), getattr(unit.node, "module", None) or ""]))}
            visible = {simple: name for origin, names in by_file.items() for simple, name in names.items()
                       if origin == path or _module_of(after_root, origin)[0].split(".")[-1] in imported}
            for name, unit in file_units.items():
                if (path, name) in reached or isinstance(unit.node, (ast.Import, ast.ImportFrom)):
                    continue
                used = sorted(unit.references & set(visible))
                if used:
                    reached[(path, name)] = visible[used[0]]
                    found.append((path, name))
        frontier = found
        order += found
    targets = []
    for path, name in order:
        new = after.get(path, {}).get(name)
        old = before[path].get(name) if path in before else new
        if old is None or new is None or not old.kind or old.kind in ("setter", "deleter"):
            continue
        if not new.kind and not isinstance(new.node, (ast.Import, ast.ImportFrom)):
            continue
        if name.rsplit(".", 1)[-1] in ("__del__", "__getattr__", "__getattribute__", "__reduce__", "__getstate__"):
            continue
        node = new.node if new.kind else old.node
        decorators = [item.lineno for item in node.decorator_list]
        arguments = old.node.args
        names = [item.arg for item in [*arguments.posonlyargs, *arguments.args]]
        targets.append(Target(
            path, name, _module_of(after_root, path)[0], new.kind or old.kind, node.lineno if new.kind else new.node.lineno,
            min([node.lineno, *decorators]) if new.kind else 0,
            names[1:] if old.kind == "classmethod" else names, _literals(old.node, new.node), _shared_defaults(old.node, new.node if new.kind else old.node),
            (path, name) in changed, reached[(path, name)],
        ))
    # A constant or class body has no answer of its own, so its literals go to the functions that use it
    loose = _literals(*(side[path][name].node for path, name in changed for side in (before, after)
                        if path in side and name in side[path] and not side[path][name].kind))
    for target in targets:
        target.literals = _literals_union(target.literals, loose)
    return targets


def _shared_defaults(old: ast.AST, new: ast.AST) -> Dict[str, Any]:
    def defaults(node: ast.AST) -> Dict[str, Any]:
        arguments = node.args
        positional = [*arguments.posonlyargs, *arguments.args]
        pairs = [*zip(reversed(positional), reversed(arguments.defaults)), *zip(arguments.kwonlyargs, arguments.kw_defaults)]
        return {argument.arg: default.value for argument, default in pairs
                if isinstance(default, ast.Constant) and isinstance(default.value, (bool, int, float, str, type(None)))}

    before, after = defaults(old), defaults(new)
    return {name: value for name, value in before.items()
            if name in after and type(after[name]) is type(value) and after[name] == value}


def _literals_union(first: List[Any], second: List[Any]) -> List[Any]:
    known = {(type(value), value) for value in first}
    return first + [value for value in second if (type(value), value) not in known][:40]


# --- running the worker -------------------------------------------------------------------------

_KEPT_ENVIRONMENT = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "SYSTEMDRIVE", "NUMBER_OF_PROCESSORS",
                     "PROCESSOR_ARCHITECTURE", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "LD_LIBRARY_PATH")


class _Lab(Court):
    """The two versions in throwaway worktrees, plus a scratch folder."""

    def __init__(self, root: Path, after_ref: Optional[str]):
        super().__init__(root, after_ref)
        home = Path(os.environ.get("BUZZARD_HOME") or Path.home() / ".buzzard")
        self.case_directory = home / "xray" / self.trial_id
        self.bench = self.case_directory / "worktrees"
        self.scratch = self.case_directory / "scratch"

    def close(self) -> None:
        super().close()
        shutil.rmtree(self.scratch, ignore_errors=True)


class _Examination:
    def __init__(self, lab: _Lab, before: Path, after: Path, python: str, targets: List[Target], inputs: int):
        self.lab = lab
        self.trees = {"before": before, "after": after}
        self.python = python
        self.targets = targets
        self.inputs = inputs
        self.import_roots: List[str] = []
        for entry in [*(_module_of(after, target.path)[1] for target in targets), ".", *(["src"] if (after / "src").is_dir() else [])]:
            if entry not in self.import_roots:
                self.import_roots.append(entry)
        lab.scratch.mkdir(parents=True, exist_ok=True)
        (lab.scratch / "home").mkdir(exist_ok=True)
        self.worker = lab.scratch / "tool" / f"{WORKER_NAME}.py"
        self.worker.parent.mkdir(exist_ok=True)
        shutil.copyfile(Path(__file__).with_name("xray_worker.py"), self.worker)
        self.environment = self._environment()

    def _environment(self) -> Dict[str, str]:
        """Almost empty: no credentials, no home folder, and only the packages the project's Python has."""
        script = "import site, sys; print(sys.version_info >= (3, 8)); print(site.getuserbase())"
        try:
            answer = subprocess.run([self.python, "-c", script], capture_output=True, text=True, encoding="utf-8",
                                    errors="replace", timeout=60, check=False, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as error:
            raise XrayError(f"the project's Python could not start: {error}") from error
        lines = answer.stdout.split("\n")
        if answer.returncode != 0 or lines[0].strip() != "True":
            raise XrayError("the X-ray needs the project to use Python 3.8 or newer")
        home = str(self.lab.scratch / "home")
        return {
            **{name: value for name, value in os.environ.items() if name.upper() in _KEPT_ENVIRONMENT},
            "HOME": home, "USERPROFILE": home, "APPDATA": home, "LOCALAPPDATA": home, "TEMP": home, "TMP": home, "TMPDIR": home,
            "PYTHONUSERBASE": lines[1].strip(), "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1",
            "MPLBACKEND": "Agg",
        }

    def write_spec(self, tree: str) -> Path:
        path = self.lab.scratch / f"{tree}-spec.json"
        path.write_text(json.dumps({
            "root": str(self.trees[tree]), "import_roots": self.import_roots, "inputs": self.inputs,
            "seconds_per_call": SECONDS_PER_CALL, "targets": [asdict(target) for target in self.targets],
        }), encoding="utf-8")
        return path

    def record(self, pytest_arguments: str, timeout: float) -> Tuple[List[Dict[str, Any]], str]:
        """Runs the tests on the new version; returns what they passed to the targets, and a note."""
        recording = self.lab.scratch / "recording.jsonl"
        sandbox = ControlledHostSandbox(workspace=str(self.trees["after"]), extra_env={
            "BUZZARD_XRAY_SPEC": str(self.write_spec("after")), "BUZZARD_XRAY_RECORDING": str(recording),
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": os.pathsep.join(
                [str(self.worker.parent), *(str(self.trees["after"] / entry) for entry in self.import_roots)]),
        })
        outcome = sandbox.execute(f'"{self.python}" -m pytest{pytest_arguments} -p {WORKER_NAME} -p no:cacheprovider', timeout=timeout)
        if outcome.get("blocked"):
            raise XrayError(str(outcome.get("stderr")))
        records = _read_lines(recording)
        for record in records:
            for entry in record.get("import_roots", []):
                entry = Path(entry).as_posix()
                if entry not in self.import_roots and not entry.startswith(".."):
                    self.import_roots.append(entry)
            if "target" in record and record.get("module"):  # the name the project itself uses for the module
                self.targets[record["target"]].module = record["module"]
        if not records:
            return [], "the tests could not be recorded, so inputs come from type hints only"
        return records, "" if any("import_roots" in record for record in records) else "the test run was cut short"

    def _worker(self, tree: str, arguments: List[str], timeout: float) -> int:
        try:
            return subprocess.run(
                [self.python, str(self.worker), *arguments], cwd=self.trees[tree], env=self.environment, timeout=timeout,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False).returncode
        except subprocess.TimeoutExpired:
            return -1
        except OSError as error:
            raise XrayError(f"the project's Python could not start: {error}") from error

    def plan(self) -> Tuple[List[Dict[str, Any]], Dict[int, str]]:
        """(inputs, reason by target for those without any)"""
        output = self.lab.scratch / "cases.jsonl"
        recording = self.lab.scratch / "recording.jsonl"
        recording.touch()
        code = self._worker("after", ["plan", str(self.write_spec("after")), str(recording), str(output)], 120)
        cases, notes = [], {}
        for line in _read_lines(output):
            if "data" in line:
                cases.append(line)
            else:
                notes[line["target"]] = line["note"] if not line["inputs"] else ""
        for index in range(len(self.targets)):
            notes.setdefault(index, "making inputs for it took too long" if code == -1 else "Python stopped while making its inputs")
        return cases, {index: note for index, note in notes.items() if note}

    def probe(self, tree: str, cases: List[Dict[str, Any]], label: str, budget: float) -> Dict[int, Dict[str, Any]]:
        """Outcome by position in `cases`. Restarts after a call that never ends or ends Python itself."""
        source = self.lab.scratch / f"{label}-{tree}-in.jsonl"
        output = self.lab.scratch / f"{label}-{tree}-out.jsonl"
        source.write_text("".join(json.dumps(case) + "\n" for case in cases), encoding="utf-8")
        spec = self.write_spec(tree)
        deadline = time.monotonic() + budget
        outcomes: Dict[int, Dict[str, Any]] = {}
        stops: Counter = Counter()
        start = 0
        while start < len(cases) and stops.total() <= MAX_STOPS and time.monotonic() < deadline:
            given_up = [target for target, count in stops.items() if count >= MAX_STOPS_PER_FUNCTION]
            code = self._worker(tree, ["probe", str(spec), str(source), str(output), str(start), json.dumps(given_up)], max(deadline - time.monotonic(), 1))
            outcomes = {line["case"]: line for line in _read_lines(output)}
            start = max(max(outcomes, default=-1) + 1, start)
            while start < len(cases) and cases[start]["target"] in given_up:
                start += 1
            if start >= len(cases) or code in (0, -1):
                break
            outcomes[start] = {"kind": "hangs", "key": "hangs", "shown": f"does not finish within {SECONDS_PER_CALL:.0f} seconds"} \
                if code == HANG_EXIT else {"kind": "crashes", "key": "crashes", "shown": "ends Python itself"}
            with output.open("a", encoding="utf-8") as file:
                file.write(json.dumps({**outcomes[start], "case": start}) + "\n")
            stops[cases[start]["target"]] += 1
            start += 1
        return outcomes

    def probe_both(self, cases: List[Dict[str, Any]], label: str, budget: float) -> Tuple[Dict[int, Any], Dict[int, Any]]:
        with ThreadPoolExecutor(max_workers=2) as pool:
            runs = [pool.submit(self.probe, tree, cases, label, budget) for tree in ("before", "after")]
            return runs[0].result(), runs[1].result()


def _read_lines(path: Path) -> List[Dict[str, Any]]:
    lines = []
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                lines.append(json.loads(line))
            except ValueError:  # cut off when the process was stopped
                continue
    return lines


# --- judging the outcomes -----------------------------------------------------------------------

_COMPARABLE = ("returns", "raises", "hangs", "crashes")


def describe_condition(different: List[Dict[str, Any]], same: List[Dict[str, Any]]) -> str:
    """
    The plain parameter values that separate the inputs with a different answer from all the others,
    for example "member = True and subtotal ≥ 5000". Empty when no such simple rule fits every input.
    """
    if len(different) < 2 or not same:  # a single input is its own best description
        return ""
    parts: List[str] = []
    remaining = same
    shared = [name for name in different[0] if all(name in plain for plain in different)]

    def excluded_by(test: Callable[[Any], bool], name: str) -> List[Dict[str, Any]]:
        return [plain for plain in remaining if name in plain and test(plain[name])]

    def number(value: Any) -> bool:
        return isinstance(value, (int, float)) and not isinstance(value, bool)

    for allow_ranges in (False, True):
        for name in shared:
            values = [plain[name] for plain in different]
            options: List[Tuple[str, Callable[[Any], bool]]] = []
            if len({(type(value), value) for value in values}) == 1:
                fixed = values[0]
                if not allow_ranges:
                    options.append((f"{name} = {fixed!r}", lambda value, fixed=fixed: type(value) is type(fixed) and value == fixed))
            elif allow_ranges and all(map(number, values)):
                low, high = min(values), max(values)
                options.append((f"{name} ≥ {low!r}", lambda value, low=low: number(value) and value >= low))
                options.append((f"{name} ≤ {high!r}", lambda value, high=high: number(value) and value <= high))
            for text, test in options:
                kept = excluded_by(test, name)
                if len(kept) < len(remaining):
                    parts.append(text)
                    remaining = kept
                if not remaining:
                    return " and ".join(parts)
    return ""


def _pick_examples(cases: List[Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]]) -> List[Example]:
    """The simplest inputs, inputs from the tests first, and one of each kind of difference before a second."""
    def text(outcome: Dict[str, Any], other: Dict[str, Any]) -> str:
        shown = outcome["shown"]
        if shown == other["shown"]:
            if outcome.get("printed") != other.get("printed"):
                shown = f"{shown}, prints {outcome.get('printed', '')!r}"
            elif outcome.get("arguments") != other.get("arguments"):
                shown = f"{shown}, leaves its arguments as {outcome.get('arguments')}"
            else:
                shown = f"{shown} (differs inside)"
        return f"raises {shown}" if outcome["kind"] == "raises" else shown

    ranked = sorted(cases, key=lambda item: (item[0]["source"] != "tests", len(item[0]["call"]), item[0]["call"]))
    seen: Set[Tuple[str, str]] = set()
    first, rest = [], []
    for case, before, after in ranked:
        kind = (before["kind"], after["kind"])
        (rest if kind in seen else first).append(Example(case["call"], text(before, after), text(after, before), case["source"]))
        seen.add(kind)
    return (first + rest)[:MAX_EXAMPLES]


def judge(targets: List[Target], cases: List[Dict[str, Any]], before: Dict[int, Any], after: Dict[int, Any],
          confirmed: Set[int], notes: Dict[int, str]) -> Tuple[List[Finding], List[Skipped]]:
    """Turns the outcomes into findings. `confirmed` holds the cases whose difference was repeated."""
    findings, skipped = [], []
    for index, target in enumerate(targets):
        if index in notes:
            skipped.append(Skipped(target.path, target.qualname, notes[index]))
            continue
        numbers = [number for number, case in enumerate(cases) if case["target"] == index]
        usable, different = [], []
        obstacles: Counter = Counter()
        for number in numbers:
            old, new = before.get(number), after.get(number)
            if old is None or new is None:
                obstacles["it hangs or ends Python too often, or there was not enough time"] += 1
                continue
            bad = next((side for side in (old, new) if side["kind"] not in _COMPARABLE), None)
            if bad is not None:
                version = " in the old version" if bad is old and new["kind"] in _COMPARABLE else ""
                obstacles[f"{bad['shown'] or 'its inputs do not exist'}{version}"] += 1
            elif old["key"] != new["key"] and number not in confirmed:
                obstacles["gives a different answer each time"] += 1
            else:
                usable.append(number)
                if old["key"] != new["key"]:
                    different.append(number)
        rejected = usable and not different and all(
            before[number]["kind"] == "raises" and before[number]["shown"].startswith("TypeError") for number in usable)
        if not usable or rejected:
            reason = "every input was refused with a TypeError" if rejected else obstacles.most_common(1)[0][0] if obstacles else "no inputs"
            skipped.append(Skipped(target.path, target.qualname, reason))
            continue
        changed = set(different)
        findings.append(Finding(
            target.path, target.qualname, target.line, target.changed, target.because, len(usable), len(different),
            sum(cases[number]["source"] == "tests" for number in different),
            describe_condition([cases[number]["plain"] for number in different],
                               [cases[number]["plain"] for number in usable if number not in changed]),
            _pick_examples([(cases[number], before[number], after[number]) for number in different]),
        ))
    findings.sort(key=lambda finding: (not finding.different, not finding.changed))
    return findings, skipped


# --- the whole examination ----------------------------------------------------------------------

def parse_revisions(root: Path, revisions: Optional[str]) -> Tuple[str, Optional[str], str, str]:
    """
    (before commit, after ref or None for the current files, and a label for each).
    Nothing: the last commit against the current files. `main`: where this work left main, against the
    current files. `a..b`: exactly those two versions.
    """
    def commit(name: str) -> str:
        if not name or name.startswith("-"):
            raise XrayError(f"{name!r} is not a branch or commit")
        found = _git(root, "rev-parse", "--verify", "--quiet", f"{name}^{{commit}}", check=False)
        if found.returncode != 0:
            raise XrayError(f"{name!r} is not a branch or commit in this repository")
        return found.stdout.decode().strip()

    if not revisions:
        return commit("HEAD"), None, "last commit", "current files"
    if ".." in revisions:
        first, _, second = revisions.partition("..")
        if second.startswith("."):
            raise XrayError("use two dots: OLD..NEW")
        return commit(first), commit(second or "HEAD"), first, second or "HEAD"
    base = _git(root, "merge-base", commit(revisions), "HEAD", check=False)
    start = base.stdout.decode().strip() if base.returncode == 0 else commit(revisions)
    return start, None, revisions, "current files"


def _interpreter(root: Path, worktree: Path) -> Tuple[str, Optional[str]]:
    """(the project's Python, pytest arguments or None when the project does not use pytest)"""
    command = load_project_settings(worktree).get("test_command") or load_project_settings(root).get("test_command")
    if not isinstance(command, str) or not command.strip():
        command = detect_project_test_runner(str(root)).get("command") or ""
    split = split_pytest_command(command, project_python(root))
    python, arguments = split if split else (project_python(root), None)
    python = python.strip('"')
    if (root / python).is_file():
        return str(root / python), arguments
    return shutil.which(python) or sys.executable, arguments


def _python_files(root: Path) -> Iterator[str]:
    listing = _git(root, "ls-files", "-z", "--", "*.py").stdout.decode("utf-8", "replace")
    for path in listing.split("\0"):
        if path and not is_test_path(path) and Path(path).name not in _SKIPPED_FILES:
            yield path


def run_xray(root: Path, revisions: Optional[str] = None, inputs: int = DEFAULT_INPUTS, only: Optional[str] = None,
             record_timeout: float = 180.0, progress: Callable[[str], None] = lambda message: None) -> Tuple[XrayResult, Path]:
    """Examines one change. Returns the result and the folder for its report."""
    started = time.monotonic()
    try:
        top = _git(Path(root), "rev-parse", "--show-toplevel", check=False)
        if top.returncode != 0:
            raise XrayError("the X-ray needs the project to be a git repository")
        root = Path(top.stdout.decode("utf-8", "replace").strip()).resolve()
        before_commit, after_ref, before_label, after_label = parse_revisions(root, revisions)
        result = XrayResult(before_label, after_label)
        with _Lab(root, after_ref) as lab:
            _examine(lab, before_commit, result, inputs, only, record_timeout, progress)
            result.seconds = time.monotonic() - started
            return result, lab.case_directory
    except (BestOfError, TrialError) as error:
        raise XrayError(str(error)) from error
    except (OSError, subprocess.SubprocessError) as error:
        raise XrayError(f"{type(error).__name__}: {error}") from error


def _copy_generated_code(root: Path, worktrees: List[Path]) -> None:
    """
    Git-ignored modules beside tracked ones, such as a generated `_version.py` or a compiled extension:
    without them the package cannot be imported. Files that look like settings or secrets stay behind.
    """
    folders = {Path(path).parent for path in _python_files(root)}
    listing = _git(root, "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory", "--",
                   "*.py", "*.pyd", "*.so").stdout.decode("utf-8", "replace")
    generated = [path for path in listing.split("\0") if path and not path.endswith("/") and Path(path).parent in folders
                 and not _PRIVATE_FILE.search(Path(path).name)]
    for path in generated[:200]:
        for worktree in worktrees:
            target = worktree / path
            if not target.exists() and target.parent.is_dir():
                shutil.copy2(root / path, target)


def _examine(lab: _Lab, before_commit: str, result: XrayResult, inputs: int, only: Optional[str], record_timeout: float,
             progress: Callable[[str], None]) -> None:
    before = lab.add_worktree("before", before_commit)
    after = lab.bench / "base"  # Court puts the version to examine here
    _copy_generated_code(lab.root, [before, after])
    files = list(_python_files(after))
    listing = _git(lab.root, "diff", "--name-only", "--no-renames", "-z", before_commit, lab.base, "--", "*.py")
    changed_files = [path for path in listing.stdout.decode("utf-8", "replace").split("\0")
                     if path and not is_test_path(path) and Path(path).name not in _SKIPPED_FILES]
    if not changed_files:
        result.note = "no Python code outside the tests changed"
        return
    targets = find_targets(before, after, changed_files, files)
    if only:
        targets = [target for target in targets if only in (target.qualname, target.qualname.rsplit(".", 1)[-1])]
        if not targets:
            raise XrayError(f"the change does not affect a function called {only!r}")
    if not targets:
        result.note = "no function that exists in both versions is affected"
        return
    for target in targets[MAX_TARGETS:]:
        result.skipped.append(Skipped(target.path, target.qualname, f"only the {MAX_TARGETS} closest functions are examined"))
    targets = targets[:MAX_TARGETS]
    python, pytest_arguments = _interpreter(lab.root, after)
    examination = _Examination(lab, before, after, python, targets, inputs)
    if pytest_arguments is None:
        result.note = "only pytest runs can be recorded, so inputs come from type hints only"
    else:
        progress(f"running the tests once to see which inputs {len(targets)} affected function{'s' * (len(targets) != 1)} really get")
        _, result.note = examination.record(pytest_arguments, record_timeout)
    cases, notes = examination.plan()
    progress(f"calling the old and the new code with the same {len(cases)} input{'s' * (len(cases) != 1)}")
    old, new = examination.probe_both(cases, "first", 120.0)
    suspects = [number for number in range(len(cases)) if number in old and number in new
                and old[number]["kind"] in _COMPARABLE and new[number]["kind"] in _COMPARABLE and old[number]["key"] != new[number]["key"]]
    confirmed: Set[int] = set()
    if suspects:
        progress(f"repeating {len(suspects)} difference{'s' * (len(suspects) != 1)} in fresh processes")
        again = suspects[::-1]
        old_again, new_again = examination.probe_both([cases[number] for number in again], "again", 120.0)
        confirmed = {number for position, number in enumerate(again)
                     if old_again.get(position, {}).get("key") == old[number]["key"]
                     and new_again.get(position, {}).get("key") == new[number]["key"]}
    result.findings, skipped = judge(targets, cases, old, new, confirmed, notes)
    result.skipped = skipped + result.skipped
