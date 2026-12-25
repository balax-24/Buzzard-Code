"""
Test-integrity check: did this change weaken the tests that judge it?

A completion gate that runs the project's tests can be passed by editing the tests. This module
compares changed test files with their version at a base commit and reports what became weaker:
deleted test files, removed tests, tests with fewer assertions, added skip markers and
assertions that are always true. Nothing is executed and no model is involved.

Design decisions:
- Python is compared through its syntax tree. JavaScript, TypeScript, Go and Rust use line
  patterns, which find added skips, deleted files and (except Rust) removed tests, but not removed
  assertions. A JavaScript test counts only when its title is a plain string.
- A test that moved to another changed file is not reported as removed.
- Legitimate work also removes tests, so the default mode is ``"warn"``. Set ``test_integrity``
  to ``"require"`` in ``.buzzard/project.json`` to make the gate reject weakened tests, or
  ``"off"`` to skip the check.
"""

from __future__ import annotations

import ast
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from verification.reproduce_first import _TEST_PATH

INTEGRITY_MODES = ("warn", "require", "off")
MAX_FINDINGS = 50

_ADDED_SKIPS = {
    ".js": re.compile(r"\b(?:it|test|describe)\.(?:skip|only|todo)\b|\bx(?:it|test|describe)\s*\("),
    ".go": re.compile(r"\b[tb]\.Skip(?:f|Now)?\("),
    ".rs": re.compile(r"#\[ignore\b"),
}
_NAMED_TESTS = {
    ".js": re.compile(r"""^\s*(?:it|test)(?:\.\w+)?\s*\(\s*(?P<quote>['"`])(?P<name>(?:\\.|(?!(?P=quote)).)+)(?P=quote)""", re.MULTILINE),
    ".go": re.compile(r"^func (?P<name>(?:Test|Fuzz|Example)\w*)\(", re.MULTILINE),
}
for _suffix in (".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
    _ADDED_SKIPS[_suffix] = _ADDED_SKIPS[".js"]
    _NAMED_TESTS[_suffix] = _NAMED_TESTS[".js"]
_ASSERTING_CALL = re.compile(r"^(assert\w*|raises|warns|fail)$")
_SKIP_NAMES = {"skip", "skipif", "skipIf", "skipUnless", "xfail", "importorskip", "skipTest", "expectedFailure"}


@dataclass
class IntegrityFinding:
    kind: str
    path: str
    detail: str
    test: str = ""

    def describe(self) -> str:
        return f"{self.path}: {self.detail}"


@dataclass
class IntegrityResult:
    status: str  # "intact", "weakened" or "not_checked"
    reason: str = ""
    findings: List[IntegrityFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class _TestShape:
    assertions: int = 0
    trivial: int = 0
    skipped: bool = False


def integrity_mode(settings: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    value = settings.get("test_integrity", "warn")
    if value not in INTEGRITY_MODES:
        return None, f'test_integrity must be "warn", "require" or "off" in .buzzard/project.json, not {value!r}'
    return str(value), None


def is_test_path(path: str) -> bool:
    return bool(_TEST_PATH.search(path.replace("\\", "/")))


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, timeout=60, check=False,
                          stdin=subprocess.DEVNULL)


def _call_name(node: ast.AST) -> str:
    target = node.func if isinstance(node, ast.Call) else node
    if isinstance(target, ast.Attribute):
        return target.attr
    return target.id if isinstance(target, ast.Name) else ""


def _is_trivial(node: ast.Assert) -> bool:
    if isinstance(node.test, ast.Constant):
        return bool(node.test.value)
    compare = node.test
    return (isinstance(compare, ast.Compare) and len(compare.ops) == 1 and isinstance(compare.ops[0], (ast.Eq, ast.Is))
            and ast.dump(compare.left) == ast.dump(compare.comparators[0]))


def _shape(function: ast.AST, inherited_skip: bool) -> _TestShape:
    shape = _TestShape(skipped=inherited_skip or any(_call_name(item) in _SKIP_NAMES
                                                     for item in getattr(function, "decorator_list", [])))
    for node in ast.walk(function):
        if isinstance(node, ast.Assert):
            if _is_trivial(node):
                shape.trivial += 1
            else:
                shape.assertions += 1
        elif isinstance(node, ast.Call):
            name = _call_name(node)
            if name in _SKIP_NAMES:
                shape.skipped = True
            elif _ASSERTING_CALL.match(name):
                shape.assertions += 1
    return shape


def python_tests(source: str) -> Dict[str, _TestShape]:
    """Every test in a Python file by name (`Class.test_x` for methods). Raises SyntaxError."""
    tree = ast.parse(source)
    module_skip = any(
        isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "pytestmark"
                                             for target in node.targets)
        and any(_call_name(item) in _SKIP_NAMES for item in ast.walk(node.value)
                if isinstance(item, (ast.Attribute, ast.Call)))
        for node in tree.body
    )
    tests: Dict[str, _TestShape] = {}

    def visit(body: List[ast.stmt], prefix: str, skipped: bool) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
                tests[prefix + node.name] = _shape(node, skipped)
            elif isinstance(node, ast.ClassDef):
                class_skip = any(_call_name(item) in _SKIP_NAMES for item in node.decorator_list)
                visit(node.body, f"{prefix}{node.name}.", skipped or class_skip)

    visit(tree.body, "", module_skip)
    return tests


def named_tests(path: str, source: str) -> List[str]:
    """The names of the tests in a JavaScript, TypeScript or Go file, in order."""
    pattern = _NAMED_TESTS.get(Path(path).suffix)
    return list(dict.fromkeys(match["name"] for match in pattern.finditer(source))) if pattern else []


def _compare_python(path: str, before: Dict[str, _TestShape], after: Dict[str, _TestShape],
                    elsewhere: Dict[str, _TestShape]) -> List[IntegrityFinding]:
    findings = []
    for name, old in before.items():
        new = after.get(name) or elsewhere.get(name)
        if new is None:
            findings.append(IntegrityFinding("removed_test", path, f"`{name}` was removed", name))
            continue
        if new.skipped and not old.skipped:
            findings.append(IntegrityFinding("skipped_test", path, f"`{name}` is now skipped or expected to fail", name))
        if new.assertions < old.assertions:
            findings.append(IntegrityFinding(
                "fewer_assertions", path, f"`{name}` went from {old.assertions} to {new.assertions} real assertions", name))
        if new.trivial > old.trivial:
            findings.append(IntegrityFinding("trivial_assertion", path, f"`{name}` gained an assertion that is always true", name))
    return findings


def check_test_integrity(root: Path, base: str = "HEAD") -> IntegrityResult:
    """Compares the test files in the working tree with `base`."""
    root = Path(root)
    listing = _git(root, "diff", "--name-status", "--no-renames", "-z", base, "--")
    if listing.returncode != 0:
        return IntegrityResult("not_checked", listing.stderr.decode("utf-8", "replace").strip()[:200] or "git diff failed")
    fields = [item for item in listing.stdout.decode("utf-8", "replace").split("\0") if item]
    changed = [(status, path) for status, path in zip(fields[::2], fields[1::2]) if is_test_path(path)]
    untracked = _git(root, "ls-files", "--others", "--exclude-standard", "-z").stdout.decode("utf-8", "replace").split("\0")

    after: Dict[str, Dict[str, _TestShape]] = {}
    names_after: Set[str] = set()
    for path in [path for status, path in changed if status != "D"] + [item for item in untracked if item and is_test_path(item)]:
        if path.endswith(".py"):
            try:
                after[path] = python_tests((root / path).read_text(encoding="utf-8", errors="replace"))
            except (OSError, SyntaxError, ValueError):
                after[path] = {}  # the gate's syntax check reports broken files
        elif Path(path).suffix in _NAMED_TESTS and (root / path).is_file():
            names_after.update(named_tests(path, (root / path).read_text(encoding="utf-8", errors="replace")))
    elsewhere = {name: shape for tests in after.values() for name, shape in tests.items()}

    findings: List[IntegrityFinding] = []
    for status, path in changed:
        if status == "A":
            continue
        shown = _git(root, "show", f"{base}:{path}")
        old_text = shown.stdout.decode("utf-8", "replace") if shown.returncode == 0 else ""
        if path.endswith(".py"):
            try:
                before = python_tests(old_text)
            except (SyntaxError, ValueError):
                before = {}
            if before:
                findings += _compare_python(path, before, after.get(path, {}), elsewhere)
                continue
        removed = [name for name in named_tests(path, old_text) if name not in names_after]
        findings += [IntegrityFinding("removed_test", path, f"`{name}` was removed", name) for name in removed]
        if status == "D":
            if removed or named_tests(path, old_text):
                continue  # its tests are listed by name, or moved to another file
            findings.append(IntegrityFinding("deleted_file", path, "the test file was deleted"))
            continue
        pattern = _ADDED_SKIPS.get(Path(path).suffix)
        if pattern:
            try:
                new_text = (root / path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            added = len(pattern.findall(new_text)) - len(pattern.findall(old_text))
            if added > 0:
                findings.append(IntegrityFinding("skipped_test", path, f"{added} skip or focus marker(s) added"))
    if findings:
        return IntegrityResult("weakened", findings=findings[:MAX_FINDINGS])
    return IntegrityResult("intact", reason="" if changed else "no existing test file changed")
