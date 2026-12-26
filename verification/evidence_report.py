"""
The evidence shown at the end of a coding task.

Everything comes from real records (git, exit codes and the approval log). Anything not
checked is shown as not checked, never as a pass.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, List, Optional

from verification.coding_verifier import _run_git, list_changed_files

TEST_FILE = re.compile(r"(^|/)(tests?/|test_[^/]*$|[^/]*_test\.|[^/]*\.(test|spec)\.)")
SOURCE_FILE = re.compile(r"\.(py|js|jsx|ts|tsx|mjs|go|rs|java|kt|cs|c|cc|cpp|h|hpp|rb|php|swift|dart)$")


def _change_lines(workspace: Path, changed: List[str]) -> List[str]:
    counts = {}
    code, output = _run_git(workspace, ["diff", "HEAD", "--numstat"])
    if code == 0:
        for line in output.splitlines():
            parts = line.split("\t")
            if len(parts) == 3:
                counts[parts[2]] = f"+{parts[0]} -{parts[1]}"
    return [f"`{path}` {counts.get(path, 'new')}" for path in changed]


def build_evidence_report(verification: Any, workspace: str, approved: int, denied: int) -> Optional[str]:
    """Returns the report as markdown, or None when a task neither changed nor tested anything."""
    root = Path(workspace)
    changed = list_changed_files(root)
    command = getattr(verification, "test_command", None)
    if not changed and not command:
        return None

    lines = ["**Evidence Report**", ""]
    exit_code = getattr(verification, "test_exit_code", None)
    if command and exit_code == 0:
        lines.append(f"- ✓ Tests: `{command}` exit 0, run by the gate")
    elif command and exit_code is not None:
        lines.append(f"- ✕ Tests: `{command}` exit {exit_code}, run by the gate")
    elif command:
        lines.append(f"- ○ Tests: `{command}` was not run")
    else:
        rejected = getattr(verification, "passed", None) is False
        lines.append("- ○ Tests: not run (the gate stopped earlier)" if rejected
                     else "- ○ Tests: not checked (no test runner found)")

    environment = getattr(verification, "test_environment", "host")
    if command and isinstance(environment, str) and environment != "host":
        lines.append(f"- {'✓' if environment.startswith('Docker') else '⚠'} Test environment: {environment}")

    lines.append("- ✓ Changed: " + ", ".join(_change_lines(root, changed)) if changed else "- ○ Changed: no files")
    lines.append(f"- ✓ Approvals: {approved} approved, {denied} denied")

    source_changed = [path for path in changed if SOURCE_FILE.search(path) and not TEST_FILE.search(path)]
    if source_changed and not any(TEST_FILE.search(path) for path in changed):
        lines.append("- ⚠ No test changed: the gate only proves what existing tests check")

    coverage = getattr(verification, "changed_line_coverage", None)
    if command and isinstance(coverage, dict):
        lines.append(f"- {_coverage_mark(coverage)} Changed-line coverage: {_coverage_text(coverage)}")

    reproduction = getattr(verification, "reproduction", None)
    if command and isinstance(reproduction, dict):
        status = reproduction.get("status")
        if status == "reproduced":
            tests = ", ".join(f"`{test}`" for test in reproduction.get("reproduced_tests") or [])
            lines.append(f"- ✓ Reproduced: failed before the fix and passes now: {tests}")
        elif status == "not_reproduced":
            lines.append(f"- ⚠ Not reproduced: {reproduction.get('reason')}")
        else:
            lines.append(f"- ○ Reproduce-first: not checked ({reproduction.get('reason') or 'unknown reason'})")

    mutation = getattr(verification, "mutation", None)
    if command and isinstance(mutation, dict):
        if mutation.get("status") == "checked":
            survived = mutation.get("survived") or []
            text = f"{mutation.get('killed')} of {mutation.get('mutants')} deliberate breakages caught by the tests"
            if survived:
                shown = "; ".join(f"`{item['path']}:{item['line']}` {item['change']}" for item in survived[:5])
                lines.append(f"- ⚠ Mutation check: {text}; not caught: {shown}")
            else:
                lines.append(f"- ✓ Mutation check: {text}")
        else:
            lines.append(f"- ○ Mutation check: not checked ({mutation.get('reason') or 'unknown reason'})")

    integrity = getattr(verification, "test_integrity", None)
    if isinstance(integrity, dict):
        findings = integrity.get("findings") or []
        if integrity.get("status") == "weakened":
            shown = "; ".join(f"`{item['path']}` {item['detail']}" for item in findings[:5])
            more = f"; and {len(findings) - 5} more" if len(findings) > 5 else ""
            lines.append(f"- ⚠ Test integrity: existing tests were weakened: {shown}{more}")
        elif integrity.get("status") == "intact":
            lines.append("- ✓ Test integrity: no existing test was removed, skipped or weakened")
        else:
            lines.append(f"- ○ Test integrity: not checked ({integrity.get('reason') or 'unknown reason'})")

    xray = getattr(verification, "xray", None)
    if isinstance(xray, dict):
        lines.append(f"- {_xray_text(xray)}")

    lint_status = getattr(verification, "lint_status", "not configured")
    lint_mark = {"passed": "✓", "issues found": "⚠"}.get(lint_status, "○")
    lines.append(f"- {lint_mark} Lint: {lint_status}")
    return "\n".join(lines)


def _xray_text(xray: dict) -> str:
    """Renders the gate's X-ray record; see verification/xray.py."""
    findings = xray.get("findings") or []
    different = [finding for finding in findings if finding.get("different")]
    if different:
        examples = [(finding, finding["examples"][0]) for finding in different[:3]]
        shown = "; ".join(f"`{example['call']}` was `{example['before']}`, now `{example['after']}`" for _, example in examples)
        more = f"; and {len(different) - 3} more" if len(different) > 3 else ""
        return f"⚠ X-ray: {len(different)} function{'s' * (len(different) != 1)} answer differently: {shown}{more}"
    if findings:
        skipped = len(xray.get("skipped") or [])
        rest = f"; {skipped} not compared" if skipped else ""
        return (f"✓ X-ray: old and new code gave the same answers to {xray.get('inputs')} inputs "
                f"({len(findings)} function{'s' * (len(findings) != 1)}{rest})")
    reasons = [item.get("reason") for item in xray.get("skipped") or []]
    return f"○ X-ray: not checked ({xray.get('note') or next(iter(reasons), None) or 'unknown reason'})"


def _coverage_mark(coverage: dict) -> str:
    if not coverage.get("measured"):
        return "○"
    return "✓" if not coverage.get("uncovered") else "⚠"


def _coverage_text(coverage: dict) -> str:
    """Renders the gate's changed-line coverage record; see verification/changed_coverage.py."""
    tool = coverage.get("tool") or "coverage tool"
    if not coverage.get("measured"):
        return f"not measured ({coverage.get('reason') or 'unknown reason'})"
    total = int(coverage.get("total") or 0)
    if total == 0:
        text = "no executable non-test lines changed"
    else:
        text = f"{coverage.get('covered', 0)}/{total} changed lines run by tests ({coverage.get('percent')}%)"
    uncovered = coverage.get("uncovered") or {}
    if uncovered:
        text += "; not run: " + "; ".join(
            f"`{path}` {', '.join(str(line) for line in lines)}" for path, lines in sorted(uncovered.items())
        )
    unmeasured = coverage.get("unmeasured_files") or []
    if unmeasured:
        text += "; not in the coverage report: " + ", ".join(f"`{path}`" for path in unmeasured)
    return f"{text} ({tool})"
