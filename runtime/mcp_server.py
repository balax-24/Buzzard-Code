"""
MCP server (stdio): lets any MCP-capable coding agent use Buzzard's completion gate.

Tools:
- `verify_changes`: runs the completion gate on the project's changes and returns the Evidence Report.
- `check_test_integrity`: reports existing tests that the changes removed, skipped or weakened.
- `xray_changes`: calls the old and the new code with the same inputs and lists every different answer.
- `trial_branches`: judges two or more branches by cross-examination.

The project folder is fixed when the server starts; no tool accepts a path. Each request is
handled on its own, so an error in one becomes an error result and never ends the server.
Protocol messages go to stdout, and anything the tools print is sent to stderr.
"""

from __future__ import annotations

import contextlib
import json
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional, TextIO

from core.version import VERSION

logger = logging.getLogger(__name__)

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_TEXT = 60_000


class ToolInputError(ValueError):
    """The arguments are not usable; the message goes back to the calling agent."""


@dataclass(frozen=True)
class McpTool:
    description: str
    schema: Dict[str, Any]
    annotations: Dict[str, Any]
    handler: Callable[[Path, Dict[str, Any]], str]


def _text(arguments: Dict[str, Any], name: str, default: Optional[str] = None) -> Optional[str]:
    value = arguments.get(name, default)
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 2000:
        raise ToolInputError(f"'{name}' must be a string of at most 2000 characters")
    if name == "base" and (not value.strip() or value.startswith("-")):
        raise ToolInputError("'base' must be a branch or commit")
    return value.strip() or None


def _verify_changes(workspace: Path, arguments: Dict[str, Any]) -> str:
    from verification.coding_verifier import CodingVerifier
    from verification.evidence_report import build_evidence_report
    from verification.pr_gate import gate_goal, run_pr_gate

    task, base = _text(arguments, "task"), _text(arguments, "base")
    if base:
        result = run_pr_gate(workspace, base, task)
        passed, message, report = result.passed, result.message, result.report
    else:
        verification = CodingVerifier(workspace=str(workspace)).verify_task(gate_goal(task))
        passed, message = verification.passed, verification.message
        report = build_evidence_report(verification, str(workspace), 0, 0) or ""
    return f"VERDICT: {'PASSED' if passed else 'REJECTED'}\n\n{message}\n\n{report}".strip()


def _check_test_integrity(workspace: Path, arguments: Dict[str, Any]) -> str:
    from verification.test_integrity import check_test_integrity

    result = check_test_integrity(workspace, _text(arguments, "base", "HEAD") or "HEAD")
    lines = [f"Test integrity: {result.status}" + (f" ({result.reason})" if result.reason else "")]
    return "\n".join(lines + [f"- {finding.describe()}" for finding in result.findings])


def _trial_branches(workspace: Path, arguments: Dict[str, Any]) -> str:
    from verification.trial import DEFAULT_TASK, trial_branches
    from verification.trial_report import render_text, save_case

    branches = arguments.get("branches")
    if not isinstance(branches, list) or len(branches) < 2 or not all(isinstance(item, str) and item for item in branches):
        raise ToolInputError("'branches' must list at least two branches or commits")
    result, directory = trial_branches(workspace, branches, _text(arguments, "base"),
                                       _text(arguments, "task") or DEFAULT_TASK)
    return f"{render_text(result)}\n\nCase file: {save_case(result, directory)}"


def _xray_changes(workspace: Path, arguments: Dict[str, Any]) -> str:
    from verification.xray import run_xray
    from verification.xray_report import render_text

    result, _ = run_xray(workspace, _text(arguments, "revisions"), only=_text(arguments, "function"))
    return render_text(result)


_TASK = {"type": "string", "description": "What the change is for. A bug-fix task also checks that a test failed before the fix."}
# Running tests executes project code, so those tools are not marked read-only
_RUNS_TESTS = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}

TOOLS: Dict[str, McpTool] = {
    "verify_changes": McpTool(
        "Check whether a coding task is really finished. Runs the project's own tests on the current changes, checks "
        "syntax, changed-line coverage and whether existing tests were weakened, and returns PASSED or REJECTED with an "
        "Evidence Report. Call it before telling the user that a task is done.",
        {"type": "object", "additionalProperties": False, "properties": {
            "task": _TASK,
            "base": {"type": "string", "description": "Verify the commits since this branch or commit. "
                                                      "Leave out to verify uncommitted changes."},
        }},
        {"title": "Verify changes with the completion gate", **_RUNS_TESTS}, _verify_changes),
    "check_test_integrity": McpTool(
        "List existing tests that the current changes removed, skipped, or left with fewer assertions. Runs nothing.",
        {"type": "object", "additionalProperties": False, "properties": {
            "base": {"type": "string", "description": "Branch or commit to compare with (default HEAD)."},
        }},
        {"title": "Check for weakened tests", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True,
         "openWorldHint": False}, _check_test_integrity),
    "xray_changes": McpTool(
        "Find out what a change to Python code really does. Calls the old and the new version of every affected function, "
        "including callers in files the diff does not touch, with the same inputs (from the tests, their variations and "
        "type hints) and lists the inputs that get a different answer. Call it after a refactoring, or to describe a "
        "change to the user with real examples.",
        {"type": "object", "additionalProperties": False, "properties": {
            "revisions": {"type": "string", "description": "A branch (everything since it was left) or OLD..NEW. "
                                                           "Leave out to compare the last commit with the current files."},
            "function": {"type": "string", "description": "Examine only this function (name, or Class.method)."},
        }},
        {"title": "X-ray a change", **_RUNS_TESTS}, _xray_changes),
    "trial_branches": McpTool(
        "Judge two or more branches that solve the same task. Runs the completion gate on each, the original tests on "
        "each, and each branch's tests against the others, then returns a winner or the exact tests they disagree on.",
        {"type": "object", "additionalProperties": False, "required": ["branches"], "properties": {
            "branches": {"type": "array", "items": {"type": "string"}, "minItems": 2, "maxItems": 8},
            "base": {"type": "string", "description": "Common starting point (default: where the branches split)."},
            "task": _TASK,
        }},
        {"title": "Put branches on trial", **_RUNS_TESTS}, _trial_branches),
}


def call_tool(workspace: Path, name: str, arguments: Any) -> Dict[str, Any]:
    """Runs one tool. Every failure becomes an MCP error result that the calling agent can read."""
    tool = TOOLS.get(name)
    try:
        if tool is None:
            raise ToolInputError(f"unknown tool {name!r}")
        if not isinstance(arguments, dict):
            raise ToolInputError("arguments must be an object")
        unknown = sorted(set(arguments) - set(tool.schema["properties"]))
        if unknown:
            raise ToolInputError(f"unknown argument(s): {', '.join(unknown)}")
        with contextlib.redirect_stdout(sys.stderr):
            text = tool.handler(workspace, arguments)
        return {"content": [{"type": "text", "text": text[:MAX_TEXT]}], "isError": False}
    except Exception as error:  # the protocol boundary: report the failure instead of ending the server
        if not isinstance(error, ToolInputError):
            logger.warning("MCP tool %s failed", name, exc_info=True)
        return {"content": [{"type": "text", "text": f"{name} failed: {error}"[:MAX_TEXT]}], "isError": True}


def handle_message(workspace: Path, message: Any) -> Optional[Dict[str, Any]]:
    """Returns the JSON-RPC response, or None for notifications."""
    if not isinstance(message, dict) or not isinstance(message.get("method"), str):
        if isinstance(message, dict) and "id" in message and ("result" in message or "error" in message):
            return None  # a response; this server sends no requests
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}
    if "id" not in message:
        return None
    method, params = message["method"], message.get("params") or {}
    if not isinstance(params, dict):
        return {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32602, "message": "params must be an object"}}
    if method == "initialize":
        requested = params.get("protocolVersion")
        result: Dict[str, Any] = {
            "protocolVersion": requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "buzzard-code", "title": "Buzzard Code", "version": VERSION},
            "instructions": "Before you tell the user a coding task is finished, call verify_changes and report its verdict.",
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [{"name": name, "title": tool.annotations["title"], "description": tool.description,
                             "inputSchema": tool.schema, "annotations": tool.annotations} for name, tool in TOOLS.items()]}
    elif method == "tools/call":
        result = call_tool(workspace, str(params.get("name")), params.get("arguments") or {})
    else:
        return {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": f"Unknown method {method}"}}
    return {"jsonrpc": "2.0", "id": message["id"], "result": result}


def serve(workspace: Path, stdin: Optional[TextIO] = None, stdout: Optional[TextIO] = None) -> int:
    """Handles one message per line until stdin closes."""
    workspace = Path(workspace).resolve()
    source, sink = stdin or sys.stdin, stdout or sys.stdout
    for stream in (source, sink):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    for line in source:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response: Optional[Dict[str, Any]] = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            response = handle_message(workspace, message)
        if response is not None:
            sink.write(json.dumps(response) + "\n")
            sink.flush()
    return 0
