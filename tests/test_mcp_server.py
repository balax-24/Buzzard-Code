"""Tests `buzzard mcp` as a real process, through Buzzard's own MCP client and raw JSON lines."""

import io
import json
import shutil
import subprocess
import sys

import pytest

from runtime.mcp_server import TOOLS, call_tool, handle_message, serve
from tools.mcp_client import McpManager

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def git(root, *args):
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "shop"
    (root / ".buzzard").mkdir(parents=True)
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.email", "t@t")
    git(root, "config", "user.name", "T")
    (root / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
    (root / "calc.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    (root / "test_calc.py").write_text("from calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n", encoding="utf-8")
    (root / ".buzzard" / "project.json").write_text(json.dumps({
        "test_command": f'"{sys.executable}" -m pytest -q -p no:cacheprovider', "coverage": "off"}), encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-qm", "start")
    return root


def text(result):
    return result["content"][0]["text"]


def test_a_real_client_lists_and_calls_the_tools(repo, tmp_path):
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {"buzzard": {
        "command": sys.executable, "args": ["-m", "cli.main", "mcp", "--workspace", str(repo)],
        "env": {"PYTHONPATH": str(__import__("pathlib").Path(__file__).resolve().parent.parent)}}}}), encoding="utf-8")
    manager = McpManager()
    try:
        manager.load(config)
        assert not manager.errors
        connection = manager.connections["buzzard"]
        assert {tool["name"] for tool in connection.tools} == set(TOOLS)
        (repo / "calc.py").write_text("def add(a, b):\n    return a * b\n", encoding="utf-8")
        answer = connection.request("tools/call", {"name": "verify_changes", "arguments": {"task": "Fix add"}}, timeout=120)
        assert text(answer).startswith("VERDICT: REJECTED")
        (repo / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        answer = connection.request("tools/call", {"name": "verify_changes", "arguments": {"task": "Fix add"}}, timeout=120)
        assert text(answer).startswith("VERDICT: PASSED") and "Evidence Report" in text(answer)
    finally:
        manager.close()


def test_every_tool_is_annotated_and_closed_to_unknown_arguments():
    listed = handle_message(None, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
    for tool in listed:
        assert set(tool["annotations"]) == {"title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
        assert tool["inputSchema"]["additionalProperties"] is False
        assert not {"workspace", "path"} & set(tool["inputSchema"]["properties"])
    assert [tool["name"] for tool in listed if tool["annotations"]["readOnlyHint"]] == ["check_test_integrity"]


@pytest.mark.parametrize("name, arguments, expected", [
    ("nope", {}, "unknown tool"),
    ("verify_changes", {"workspace": "/"}, "unknown argument"),
    ("verify_changes", {"base": "--upload-pack=x"}, "must be a branch"),
    ("verify_changes", {"task": 5}, "must be a string"),
    ("verify_changes", ["x"], "must be an object"),
    ("trial_branches", {"branches": ["main"]}, "at least two"),
    ("trial_branches", {"branches": ["main", "missing"]}, "not a branch or commit"),
])
def test_bad_calls_are_error_results(repo, name, arguments, expected):
    result = call_tool(repo, name, arguments)
    assert result["isError"] and expected in text(result)


def test_integrity_tool_reports_weakened_tests(repo):
    (repo / "test_calc.py").write_text("def test_add():\n    assert True\n", encoding="utf-8")
    result = call_tool(repo, "check_test_integrity", {})
    assert not result["isError"] and "weakened" in text(result) and "always true" in text(result)


def test_the_server_survives_garbage_and_answers_in_order(repo):
    lines = ["not json", "[]", json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
             json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}}),
             json.dumps({"jsonrpc": "2.0", "id": 2, "method": "nope"}),
             json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": 7}),
             json.dumps({"jsonrpc": "2.0", "id": 4, "method": "ping"})]
    output = io.StringIO()
    assert serve(repo, io.StringIO("\n".join(lines) + "\n"), output) == 0
    replies = [json.loads(line) for line in output.getvalue().splitlines()]
    assert [reply.get("error", {}).get("code") for reply in replies] == [-32700, -32600, None, -32601, -32602, None]
    assert replies[2]["result"]["protocolVersion"] == "2025-06-18"
