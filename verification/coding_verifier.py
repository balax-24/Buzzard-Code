"""
Coding Agent Verification Subsystem for Buzzard Code.

Enforces an authoritative completion gate for software engineering tasks:
1. Detects project manifest and test runner (pytest, npm, cargo, go, etc.).
2. Validates code syntax on modified files (AST parsing for Python, JSON/YAML).
3. Executes project tests inside the ControlledHostSandbox.
4. Enforces uncommitted diff verification before allowing task completion.
5. Rejects premature completion if tests fail or no changes were made for modification tasks.
"""

from __future__ import annotations

import os
import ast
import json
import logging
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Any, List, Optional, Tuple

from tools.filesystem import get_active_workspace
from sandbox.container import ControlledHostSandbox
from verification.changed_coverage import CoveragePlan, not_measured, plan_coverage
from verification import mutation_check
from verification.reproduce_first import (
    ReproductionResult,
    check_directory,
    check_reproduction,
    is_bug_fix_task,
    not_checked,
    reproduce_mode,
    split_pytest_command,
    with_junit,
)
from verification.test_integrity import IntegrityResult, check_test_integrity, integrity_mode
from verification.docker_tests import (
    IsolationConfigError,
    container_command,
    docker_available,
    resolve_isolation,
    run_tests_in_docker,
)


logger = logging.getLogger(__name__)


@dataclass
class CodingVerificationResult:
    """Outcome of the coding task verification gate."""
    passed: bool
    requires_action: bool
    message: str
    runner_detected: Optional[str] = None
    test_command: Optional[str] = None
    test_exit_code: Optional[int] = None
    test_output: Optional[str] = None
    diff_summary: Optional[str] = None
    syntax_errors: List[str] = field(default_factory=list)
    lint_command: Optional[str] = None
    lint_status: str = "not configured"
    test_environment: str = "host"
    changed_line_coverage: Optional[Dict[str, Any]] = None
    reproduction: Optional[Dict[str, Any]] = None
    mutation: Optional[Dict[str, Any]] = None
    test_integrity: Optional[Dict[str, Any]] = None
    xray: Optional[Dict[str, Any]] = None


_EDIT_REQUEST = re.compile(
    r"\b(fix|add|refactor|implement|update|modify|change|create|write|repair|patch|edit|rename|remove|delete)\b",
    re.IGNORECASE,
)
# Only a ban on all changes makes a task read-only. "Do not modify the tests" still requires edits.
_EDITS_FORBIDDEN = re.compile(
    r"\b(do not|don't|dont|without|never)\s+"
    r"(fix|fixing|change|changing|modify|modifying|edit|editing|write|writing|touch|touching)\s+"
    r"(any\s+|the\s+)?(files?|code|codebase|repo|repository|anything)\b"
    r"|\bno\s+(code\s+|file\s+)?(changes|edits)\b",
    re.IGNORECASE,
)


def task_requires_edits(task_goal: str) -> bool:
    """True when the task asks for code changes, rather than only explanation or diagnosis."""
    if _EDITS_FORBIDDEN.search(task_goal):
        return False
    return bool(_EDIT_REQUEST.search(task_goal))


DEFAULT_TEST_TIMEOUT_SECONDS = 300.0
PROJECT_SETTINGS_FILE = Path(".buzzard") / "project.json"


def load_project_settings(workspace: Path) -> Dict[str, Any]:
    """Reads .buzzard/project.json. Any command it names still needs operator approval."""
    path = workspace / PROJECT_SETTINGS_FILE
    try:
        settings = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        logger.warning("Ignoring unreadable %s: %s", path, e)
        return {}
    return settings if isinstance(settings, dict) else {}


def resolve_test_timeout(settings: Dict[str, Any]) -> float:
    """Project setting, then BUZZARD_TEST_TIMEOUT, then the default. Invalid values are ignored."""
    for candidate in (settings.get("test_timeout"), os.environ.get("BUZZARD_TEST_TIMEOUT")):
        try:
            value = float(candidate)
        except (TypeError, ValueError):
            continue
        if value > 0:
            return value
    return DEFAULT_TEST_TIMEOUT_SECONDS


_PYTHON_TEST_FILES = ("test_*.py", "*_test.py", "tests/**/test_*.py", "tests/**/*_test.py")


def project_python(workspace: Path) -> str:
    """Prefers the project's own virtual environment, so tests see its dependencies."""
    for folder in (".venv", "venv"):
        relative = Path(folder) / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        if (workspace / relative).is_file():
            return str(relative)
    # A git worktree (attempts, parallel subtasks, trials) has no virtualenv of its own
    main_checkout = _main_checkout(workspace)
    if main_checkout is not None:
        for folder in (".venv", "venv"):
            interpreter = main_checkout / folder / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            if interpreter.is_file():
                return f'"{interpreter}"'
    return "python"


def _main_checkout(workspace: Path) -> Optional[Path]:
    """The main checkout when `workspace` is the root of a linked git worktree, else None."""
    marker = workspace / ".git"
    try:
        if not marker.is_file():  # a normal checkout has a .git directory
            return None
        git_dir = Path(marker.read_text(encoding="utf-8").strip().removeprefix("gitdir:").strip())
    except OSError:
        return None
    # <main>/.git/worktrees/<name>; submodules point elsewhere
    if git_dir.parent.name != "worktrees" or git_dir.parent.parent.name != ".git":
        return None
    return git_dir.parent.parent.parent


def detect_project_test_runner(workspace: Optional[str] = None) -> Dict[str, Any]:
    """
    Detects the project's test framework from manifest files in the repository root.
    Returns:
        {"detected": bool, "runner": str, "command": str, "description": str}
    """
    ws = Path(workspace or get_active_workspace()).resolve()

    # 1. Rust Cargo
    if (ws / "Cargo.toml").is_file():
        return {
            "detected": True,
            "runner": "cargo",
            "command": "cargo test",
            "description": "Rust Cargo test suite"
        }

    # 2. Go Modules
    if (ws / "go.mod").is_file():
        return {
            "detected": True,
            "runner": "go",
            "command": "go test ./...",
            "description": "Go test suite"
        }

    # 3. Node.js / JavaScript / TypeScript
    pkg_json = ws / "package.json"
    if pkg_json.is_file():
        runner = "npm"
        if (ws / "pnpm-lock.yaml").is_file():
            runner = "pnpm"
        elif (ws / "yarn.lock").is_file():
            runner = "yarn"
        elif (ws / "bun.lockb").is_file() or (ws / "bun.lock").is_file():
            runner = "bun"
        return {
            "detected": True,
            "runner": runner,
            "command": f"{runner} test",
            "description": f"Node.js ({runner}) test runner"
        }

    # 4. Python (pyproject.toml, pytest.ini, setup.cfg, setup.py, requirements.txt)
    py_indicators = ["pyproject.toml", "pytest.ini", "setup.cfg", "setup.py", "requirements.txt"]
    if any((ws / f).is_file() for f in py_indicators):
        # Prefer python -m pytest if available or pytest
        return {
            "detected": True,
            "runner": "pytest",
            "command": f"{project_python(ws)} -m pytest -q",
            "description": "Python pytest test suite"
        }

    # 5. Java Maven or Gradle
    if (ws / "pom.xml").is_file():
        return {
            "detected": True,
            "runner": "maven",
            "command": "mvn test",
            "description": "Java Maven test suite"
        }
    if (ws / "build.gradle").is_file() or (ws / "build.gradle.kts").is_file():
        cmd = "./gradlew test" if os.name != "nt" else "gradlew.bat test"
        return {
            "detected": True,
            "runner": "gradle",
            "command": cmd,
            "description": "Gradle test suite"
        }

    # 6. Ruby
    if (ws / "Gemfile").is_file():
        return {
            "detected": True,
            "runner": "rspec",
            "command": "bundle exec rspec",
            "description": "Ruby RSpec test suite"
        }

    # 7. Makefile fallback
    if (ws / "Makefile").is_file():
        return {
            "detected": True,
            "runner": "make",
            "command": "make test",
            "description": "Makefile test target"
        }

    # 8. Python test files in a project without a manifest
    if any(next(ws.glob(pattern), None) for pattern in _PYTHON_TEST_FILES):
        return {
            "detected": True,
            "runner": "pytest",
            "command": f"{project_python(ws)} -m pytest -q",
            "description": "Python pytest test suite"
        }

    return {
        "detected": False,
        "runner": None,
        "command": None,
        "description": "No recognized test manifest found"
    }


def _run_git(workspace: Path, args: List[str]) -> Tuple[int, str]:
    """Runs git in the verified workspace, which may differ from the active workspace."""
    git_bin = shutil.which("git")
    if not git_bin:
        return 1, ""
    try:
        res = subprocess.run(
            [git_bin, *args],
            cwd=workspace,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30.0,
        )
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return res.returncode, res.stdout


def list_changed_files(workspace: Path) -> List[str]:
    """Returns meaningful staged, unstaged and untracked paths.

    Untracked interpreter and test-runner caches are omitted because they are generated by
    verification itself and must not make an otherwise unchanged task look edited.
    Tracked files with these names remain visible.
    """
    ret, out = _run_git(workspace, ["status", "--porcelain=v1", "-z", "--untracked-files=all"])
    if ret != 0:
        return []
    changed: List[str] = []
    entries = iter(out.split("\0"))
    for entry in entries:
        if not entry:
            continue
        status, path = entry[:2], entry[3:]
        normalized_parts = Path(path.replace("\\", "/")).parts
        generated_cache = any(part in {
            "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
        } for part in normalized_parts) or Path(path).name == ".coverage"
        if not (status == "??" and generated_cache):
            changed.append(path)
        # Renames and copies are followed by a separate original-path entry
        if status[0] in ("R", "C") or status[1] in ("R", "C"):
            next(entries, None)
    return changed


def _workspace_diff(workspace: Path) -> str:
    """Returns the staged and unstaged diff against HEAD for the verified workspace."""
    ret, out = _run_git(workspace, ["diff", "HEAD"])
    return out if ret == 0 else ""


def check_code_syntax(workspace: Optional[str] = None) -> List[str]:
    """
    Scans changed files for syntax/parsing errors (AST check for Python, JSON check).
    """
    ws = Path(workspace or get_active_workspace()).resolve()
    errors: List[str] = []

    files_to_check = [ws / rel_path for rel_path in list_changed_files(ws)]
    files_to_check = [f_path for f_path in files_to_check if f_path.is_file()]

    for p in files_to_check:
        if p.suffix == ".py":
            try:
                content = p.read_text(encoding="utf-8", errors="replace")
                ast.parse(content, filename=str(p))
            except SyntaxError as se:
                errors.append(f"SyntaxError in {p.name} (line {se.lineno}): {se.msg}")
            except Exception as e:
                errors.append(f"Parse error in {p.name}: {e}")
        elif p.suffix == ".json":
            try:
                content = p.read_text(encoding="utf-8", errors="replace")
                json.loads(content)
            except Exception as e:
                errors.append(f"JSONDecodeError in {p.name}: {e}")

    return errors


LINT_SAFE_PATH = re.compile(r"^[\w./-]+$")
ESLINT_CONFIGS = ("eslint.config.js", "eslint.config.mjs", ".eslintrc", ".eslintrc.js", ".eslintrc.json")


def detect_lint_command(workspace: Path, changed: List[str]) -> Optional[str]:
    """Returns a linter command for changed files when the project configures one."""
    # Paths go into a shell command, so unusual names are left out rather than trusted
    safe = [path for path in changed if LINT_SAFE_PATH.match(path) and (workspace / path).is_file()]
    python_files = [path for path in safe if path.endswith(".py")]
    pyproject = workspace / "pyproject.toml"
    has_ruff = (workspace / "ruff.toml").is_file() or (
        pyproject.is_file() and "[tool.ruff" in pyproject.read_text(encoding="utf-8", errors="replace")
    )
    if python_files and has_ruff:
        return f"{project_python(workspace)} -m ruff check {' '.join(python_files)}"
    script_files = [path for path in safe if path.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs"))]
    if script_files and any((workspace / name).is_file() for name in ESLINT_CONFIGS):
        return f"npx --no-install eslint {' '.join(script_files)}"
    return None


class CodingVerifier:
    """
    Authoritative completion verification gate for Buzzard Code engineering tasks.
    """

    def __init__(
        self,
        workspace: Optional[str] = None,
        command_approver: Optional[Callable[[str], bool]] = None,
    ):
        self.workspace = workspace or get_active_workspace()
        self.command_approver = command_approver
        self.sandbox = ControlledHostSandbox(workspace=self.workspace)

    def _plan_reproduction(
        self, task_goal: str, test_command: str, settings: Dict[str, Any], workspace: Path
    ) -> Tuple[Optional[ReproductionResult], Optional[Path]]:
        """Decides whether the reproduce-first check applies; returns (result so far, JUnit path)."""
        if not is_bug_fix_task(task_goal):
            return None, None
        mode, problem = reproduce_mode(settings)
        if problem:
            return not_checked(problem), None
        if mode == "off":
            return not_checked("turned off in .buzzard/project.json"), None
        if split_pytest_command(test_command, project_python(workspace)) is None:
            return not_checked("only pytest test commands are checked so far"), None
        after_junit = check_directory(workspace) / "after-junit"
        try:
            after_junit.parent.mkdir(parents=True, exist_ok=True)
            after_junit.unlink(missing_ok=True)
        except OSError as error:
            return not_checked(f"could not prepare the test report: {error}"), None
        return not_checked("tests did not finish"), after_junit

    def _run_in_directory(self, timeout: float) -> Callable[[Path, str], int]:
        def run(directory: Path, command: str) -> int:
            result = ControlledHostSandbox(workspace=str(directory)).execute(command, timeout=timeout)
            return int(result.get("exit_code", 1)) if isinstance(result, dict) else int(getattr(result, "exit_code", 1))
        return run

    def _run_mutation_check(
        self, settings: Dict[str, Any], workspace: Path, test_command: str, use_docker: bool
    ) -> Optional[mutation_check.MutationResult]:
        """The optional mutation check (C5); None when it is turned off."""
        mode, limit, problem = mutation_check.mutation_settings(settings)
        if problem:
            return mutation_check.not_checked(problem)
        if mode == "off":
            return None
        if use_docker:
            return mutation_check.not_checked("tests ran in Docker; the mutation check runs on the host only")
        workers = int(settings.get("mutation_workers", 1)) if isinstance(settings.get("mutation_workers"), (int, float)) else 1
        return mutation_check.check_mutations(
            workspace, test_command, project_python(workspace), mutation_check.changed_source_lines(workspace),
            list_changed_files(workspace), limit, self.command_approver,
            self._run_in_directory(resolve_test_timeout(settings)),
            workers=workers,
        )

    def _run_lint(self, workspace: Path) -> Tuple[Optional[str], str]:
        """Reports lint results without blocking, so existing lint debt cannot stop a good fix."""
        command = detect_lint_command(workspace, list_changed_files(workspace))
        if command is None:
            return None, "not configured"
        if self.command_approver is not None and not self.command_approver(command):
            return command, "not approved"
        result = self.sandbox.execute(command, timeout=120.0)
        exit_code = result.get("exit_code", 1) if isinstance(result, dict) else getattr(result, "exit_code", 1)
        output = str(result.get("stdout", "") if isinstance(result, dict) else "") + str(result.get("stderr", "") if isinstance(result, dict) else "")
        if exit_code == 0:
            return command, "passed"
        if "No module named" in output or "not found" in output.lower() or exit_code in (126, 127):
            return command, "could not run"
        return command, "issues found"

    def verify_task(
        self,
        task_goal: str,
        auto_run_tests: bool = True
    ) -> CodingVerificationResult:
        """
        Evaluates whether the coding task satisfies all completion requirements.
        """
        result = self._verify_task(task_goal, auto_run_tests)
        if not result.passed or not task_requires_edits(task_goal):
            return result
        result = self._apply_integrity_check(result)
        return self._apply_xray(result, task_goal) if result.passed else result

    def _apply_xray(self, result: CodingVerificationResult, task_goal: str) -> CodingVerificationResult:
        """
        Records which inputs get a different answer from the changed Python code (see xray.py). By default
        only for tasks that promise the same behaviour; "require" rejects such a task when an answer differs.
        """
        from verification import xray  # xray imports this module
        from verification.xray_report import describe_difference

        workspace = Path(self.workspace).resolve()
        mode, problem = xray.xray_mode(load_project_settings(workspace))
        same_expected = xray.promises_same_behaviour(task_goal)
        if mode == "off" or (mode in ("auto", "require") and not same_expected):
            return result
        if not any(path.endswith(".py") for path in list_changed_files(workspace)):
            return result

        def skipped(reason: str) -> CodingVerificationResult:
            result.xray = {"status": "not_checked", "note": reason}
            return result

        if problem:
            return skipped(problem)
        if result.test_environment.startswith("Docker"):
            return skipped("tests ran in Docker; the X-ray runs on the host only")
        if self.command_approver is not None and not self.command_approver("buzzard xray --yes"):
            return skipped("running the old and the new code was not approved")
        try:
            examined, _ = xray.run_xray(workspace, inputs=xray.GATE_INPUTS, record_timeout=xray.GATE_RECORD_SECONDS)
        except xray.XrayError as error:
            return skipped(str(error)[:300])
        result.xray = examined.to_dict()
        if mode == "require" and examined.different:
            result.passed = False
            result.requires_action = True
            result.message = (
                "COMPLETION GATE REJECTED: The tests pass, but this task promises the same behaviour and some answers "
                "changed (xray is \"require\"):\n"
                + "\n".join(f"- {describe_difference(finding)}" for finding in examined.different[:10])
                + "\nRestore the old behaviour, then complete again."
            )
        return result

    def _apply_integrity_check(self, result: CodingVerificationResult) -> CodingVerificationResult:
        """Records whether the change weakened existing tests; rejects only in "require" mode."""
        workspace = Path(self.workspace).resolve()
        mode, problem = integrity_mode(load_project_settings(workspace))
        if mode == "off":
            return result
        try:
            integrity = IntegrityResult("not_checked", problem) if problem else check_test_integrity(workspace)
        except (OSError, subprocess.SubprocessError) as error:
            integrity = IntegrityResult("not_checked", str(error)[:200])
        result.test_integrity = integrity.to_dict()
        if mode == "require" and integrity.status == "weakened":
            result.passed = False
            result.requires_action = True
            result.message = (
                "COMPLETION GATE REJECTED: The tests pass, but this change weakened existing tests "
                "(test_integrity is \"require\"):\n"
                + "\n".join(f"- {finding.describe()}" for finding in integrity.findings)
                + "\nRestore these tests and fix the code instead, then complete again."
            )
        return result

    def _verify_task(self, task_goal: str, auto_run_tests: bool) -> CodingVerificationResult:
        requires_edits = task_requires_edits(task_goal)
        if not requires_edits:
            return CodingVerificationResult(
                passed=True,
                requires_action=False,
                message="Verification gate passed: This task did not request code changes.",
            )

        # Gate 1: Git Diff & Modification Check
        workspace_path = Path(self.workspace).resolve()
        diff_text = _workspace_diff(workspace_path)
        has_changes = bool(list_changed_files(workspace_path))

        if requires_edits and not has_changes:
            return CodingVerificationResult(
                passed=False,
                requires_action=True,
                message=(
                    "COMPLETION GATE REJECTED: No modifications were made in the repository.\n"
                    "The task requested code changes, but git diff is empty.\n"
                    "Please inspect the relevant files with file_read/file_view, apply changes with file_edit, "
                    "and verify with tests before concluding."
                ),
            )

        # Gate 2: Code Syntax Validation Check
        syntax_errors = check_code_syntax(self.workspace)
        if syntax_errors:
            err_summary = "\n".join(f"- {e}" for e in syntax_errors)
            return CodingVerificationResult(
                passed=False,
                requires_action=True,
                message=(
                    f"COMPLETION GATE REJECTED: Code syntax errors detected in modified files:\n{err_summary}\n"
                    "Please fix the syntax errors using file_edit before completing."
                ),
                syntax_errors=syntax_errors,
            )

        # Gate 3: Test Runner Detection & Test Execution
        settings = load_project_settings(workspace_path)
        test_info = detect_project_test_runner(self.workspace)
        configured_command = settings.get("test_command")
        configured = isinstance(configured_command, str) and bool(configured_command.strip())
        if configured:
            test_info = {"detected": True, "runner": "configured", "command": configured_command.strip()}
        if test_info["detected"] and auto_run_tests:
            runner = test_info["runner"]
            cmd = test_info["command"]
            detected_runner = detect_project_test_runner(self.workspace).get("runner")

            try:
                isolation = resolve_isolation(settings, detected_runner)
            except IsolationConfigError as error:
                return CodingVerificationResult(
                    passed=False,
                    requires_action=True,
                    message=f"COMPLETION GATE REJECTED: Invalid test isolation settings in .buzzard/project.json: {error}",
                    runner_detected=runner,
                    test_command=cmd,
                )
            use_docker = isolation.mode == "docker" or (isolation.mode == "auto" and docker_available())
            if isolation.mode == "docker" and not docker_available():
                return CodingVerificationResult(
                    passed=False,
                    requires_action=True,
                    message=(
                        "COMPLETION GATE REJECTED: This project requires tests to run in Docker "
                        "(test_isolation is 'docker'), but Docker is not reachable. Start Docker, or set "
                        "test_isolation to 'auto' or 'host' in .buzzard/project.json if you trust this repository."
                    ),
                    runner_detected=runner,
                    test_command=cmd,
                    test_environment="docker (unavailable)",
                )
            coverage_plan: Optional[CoveragePlan] = None
            reproduction: Optional[ReproductionResult] = None
            after_junit: Optional[Path] = None
            plain_test_command = cmd
            if use_docker:
                container_test = container_command(detected_runner, cmd, configured)
                cmd = f"{isolation.setup} && {container_test}" if isolation.setup else container_test
                environment = isolation.describe()
                coverage_plan = CoveragePlan(cmd, not_measured(
                    "tests ran in Docker; the coverage tool would have to be installed in the container image"
                ))
                if is_bug_fix_task(task_goal):
                    reproduction = not_checked("tests ran in Docker; the reproduce-first check runs on the host only")
            else:
                environment = "host (Docker not reachable)" if isolation.mode == "auto" else "host"
                plain_test_command = cmd
                coverage_plan = plan_coverage(
                    workspace_path, cmd, detected_runner, settings, project_python(workspace_path)
                )
                cmd = coverage_plan.command
                reproduction, after_junit = self._plan_reproduction(task_goal, plain_test_command, settings, workspace_path)
                if after_junit is not None:
                    cmd = with_junit(cmd, after_junit)

            if self.command_approver is not None and not self.command_approver(cmd):
                return CodingVerificationResult(
                    passed=False,
                    requires_action=True,
                    message=(
                        f"COMPLETION GATE REJECTED: The test command `{cmd}` was not approved, "
                        "so this task cannot be verified as complete."
                    ),
                    runner_detected=runner,
                    test_command=cmd,
                    diff_summary=diff_text[:800] if diff_text else None,
                )

            if use_docker:
                res = run_tests_in_docker(
                    workspace_path, container_test, isolation, timeout=resolve_test_timeout(settings)
                )
            else:
                res = self.sandbox.execute(cmd, timeout=resolve_test_timeout(settings))
            coverage_result = coverage_plan.result().to_dict() if coverage_plan is not None else None
            if isinstance(res, dict):
                exit_code = res.get("exit_code", 1)
                stdout = res.get("stdout", "")
                stderr = res.get("stderr", "")
            else:
                exit_code = getattr(res, "exit_code", 1)
                stdout = getattr(res, "stdout", "")
                stderr = getattr(res, "stderr", "")
            output = (stdout + "\n" + stderr).strip()

            if exit_code != 0:
                truncated_output = output[-1200:] if len(output) > 1200 else output
                return CodingVerificationResult(
                    passed=False,
                    requires_action=True,
                    message=(
                        f"COMPLETION GATE REJECTED: Test suite failed (exit code {exit_code}).\n"
                        f"Command: `{cmd}`\n"
                        f"Ran in: {environment}\n"
                        f"Test Failure Output:\n```\n{truncated_output}\n```\n"
                        "Please inspect the test failure, modify the code to fix the issue, and re-test."
                    ),
                    runner_detected=runner,
                    test_command=cmd,
                    test_exit_code=exit_code,
                    test_output=output,
                    diff_summary=diff_text[:800] if diff_text else None,
                    test_environment=environment,
                    changed_line_coverage=coverage_result,
                )

            # Test suite passed: for a bug fix, check that some test failed before the fix
            if after_junit is not None:
                reproduction = check_reproduction(
                    workspace_path, plain_test_command, project_python(workspace_path), after_junit,
                    self.command_approver, self._run_in_directory(resolve_test_timeout(settings)),
                )
            reproduction_result = reproduction.to_dict() if reproduction is not None else None
            mode, _ = reproduce_mode(settings)
            if mode == "require" and reproduction is not None and reproduction.status == "not_reproduced":
                return CodingVerificationResult(
                    passed=False,
                    requires_action=True,
                    message=(
                        "COMPLETION GATE REJECTED: This is a bug fix, but no test fails on the original code "
                        "and passes with the fix (reproduce_first is \"require\").\n"
                        "Write a test that reproduces the bug, confirm it fails without the fix, then complete again."
                    ),
                    runner_detected=runner,
                    test_command=cmd,
                    test_exit_code=0,
                    test_output=output[-500:],
                    diff_summary=diff_text[:800] if diff_text else None,
                    test_environment=environment,
                    changed_line_coverage=coverage_result,
                    reproduction=reproduction_result,
                )
            mutation = self._run_mutation_check(settings, workspace_path, plain_test_command, use_docker)
            mutation_result = mutation.to_dict() if mutation is not None else None
            if mutation is not None and mutation.survived and mutation_check.mutation_settings(settings)[0] == "require":
                survivors = "\n".join(f"- {item['path']}:{item['line']}: {item['change']}" for item in mutation.survived)
                return CodingVerificationResult(
                    passed=False,
                    requires_action=True,
                    message=(
                        "COMPLETION GATE REJECTED: The tests pass, but they also pass when these changed lines are "
                        f"broken on purpose (mutation_check is \"require\"):\n{survivors}\n"
                        "Add or strengthen tests so each of these changes makes a test fail, then complete again."
                    ),
                    runner_detected=runner,
                    test_command=cmd,
                    test_exit_code=0,
                    test_output=output[-500:],
                    diff_summary=diff_text[:800] if diff_text else None,
                    test_environment=environment,
                    changed_line_coverage=coverage_result,
                    reproduction=reproduction_result,
                    mutation=mutation_result,
                )
            lint_command, lint_status = self._run_lint(workspace_path)
            return CodingVerificationResult(
                lint_command=lint_command,
                lint_status=lint_status,
                passed=True,
                requires_action=False,
                message=f"All verification gates passed: Test suite `{cmd}` passed with exit code 0 ({environment}).",
                test_environment=environment,
                runner_detected=runner,
                test_command=cmd,
                test_exit_code=0,
                test_output=output[-500:],
                diff_summary=diff_text[:800] if diff_text else None,
                changed_line_coverage=coverage_result,
                reproduction=reproduction_result,
                mutation=mutation_result,
            )

        # Gate 4: If no test runner configured, pass if syntax and diff are valid
        return CodingVerificationResult(
            passed=True,
            requires_action=False,
            message="Verification gate passed: Syntax valid and modifications confirmed (no project test runner configured).",
            diff_summary=diff_text[:800] if diff_text else None,
        )
