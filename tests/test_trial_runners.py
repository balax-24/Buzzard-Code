"""Tests for the trial's test runners: reading commands and reports, and real node:test and Go trials."""

import json
import os
import re
import shutil
import subprocess

import pytest

from verification.test_integrity import check_test_integrity
from verification.trial import Answer, CaseResult, compare, trial_branches
from verification.trial_report import render_text
from verification.trial_runners import (
    NOT_LOADED, GoRunner, NodeRunner, PytestRunner, UnsupportedCommand, choose_runner, read_go_cases, read_jest_cases,
    read_node_cases, remove_link, share_node_modules,
)


def javascript(root, script, installed=("jest", "vitest"), **scripts):
    (root / "package.json").write_text(json.dumps({"scripts": {"test": script, **scripts}}), encoding="utf-8")
    for name, entry in (("jest", "bin/jest.js"), ("vitest", "vitest.mjs")):
        if name in installed:
            program = root / "node_modules" / name / entry
            program.parent.mkdir(parents=True, exist_ok=True)
            program.touch()


@pytest.mark.parametrize("script, name, arguments, variables", [
    ("jest", "jest", [], {}),
    ("NODE_OPTIONS=--experimental-vm-modules npx jest --watch -c jest.ci.js src", "jest", ["-c", "jest.ci.js", "src"],
     {"NODE_OPTIONS": "--experimental-vm-modules"}),
    ("cross-env TZ=UTC vitest run --coverage --project unit", "vitest", ["--project", "unit"], {"TZ": "UTC"}),
    ("node --experimental-vm-modules node_modules/jest/bin/jest.js", "jest", [], {}),
    ("node --import tsx --test test/a.test.ts", "node:test", ["test/a.test.ts"], {}),
    ("npm run unit -- --silent", "vitest", ["--silent"], {}),
])
def test_npm_test_is_followed_to_the_program_it_starts(tmp_path, script, name, arguments, variables):
    javascript(tmp_path, script, unit="vitest")
    runner = choose_runner(tmp_path, "npm test")
    assert isinstance(runner, NodeRunner) and runner.name == name
    assert (runner.arguments, runner.variables) == (arguments, variables)


@pytest.mark.parametrize("script, reason", [
    ("tsc --noEmit && jest", "several steps"), ("jest $ARGS", "shell features"), ("mocha", "runs `mocha`"),
    ("npm run test", "runs `npm run test`"), ('jest "unclosed', "could not be read"),
])
def test_commands_that_would_have_to_be_shortened_are_refused(tmp_path, script, reason):
    javascript(tmp_path, script)
    with pytest.raises(UnsupportedCommand, match=re.escape(reason)):
        choose_runner(tmp_path, "npm test")


def test_a_build_step_or_missing_packages_are_refused(tmp_path):
    javascript(tmp_path, "jest", pretest="npm run build")
    with pytest.raises(UnsupportedCommand, match="`pretest` step"):
        choose_runner(tmp_path, "npm test")
    javascript(tmp_path, "vitest")
    shutil.rmtree(tmp_path / "node_modules")
    with pytest.raises(UnsupportedCommand, match="install the dependencies"):
        choose_runner(tmp_path, "npm test")


def test_other_commands(tmp_path):
    assert isinstance(choose_runner(tmp_path, "python -m pytest -q"), PytestRunner)
    runner = choose_runner(tmp_path, "go test -v -tags e2e ./...")
    assert isinstance(runner, GoRunner)
    command = runner.command(tmp_path, ["a/x_test.go", "a/y_test.go", "z_test.go"], tmp_path / "r")
    assert command.startswith("go test -json -count=1 -tags e2e ./. ./a > ")
    for unsupported in ("cargo test", "make test", "go test ./... -args -x"):
        with pytest.raises(UnsupportedCommand):
            choose_runner(tmp_path, unsupported)


def test_files_replace_patterns_but_not_option_values(tmp_path):
    runner = NodeRunner("jest", "jest.js", arguments=["--config", "jest.ci.js", "src"])
    command = runner.command(tmp_path, ["a b.test.js"], tmp_path / "r")
    assert "--config jest.ci.js --ci" in command and " src" not in command and re.search(r"""--runTestsByPath ["']a b""", command)


def test_node_modules_are_linked_beside_the_worktrees_and_never_emptied(tmp_path):
    root, bench = tmp_path / "project", tmp_path / "bench"
    (root / "node_modules" / "left").mkdir(parents=True)
    (root / "node_modules" / "left" / "index.js").write_text("1", encoding="utf-8")
    link = share_node_modules(root, bench)
    assert (bench / "node_modules" / "left" / "index.js").is_file()
    remove_link(link)
    assert not link.exists() and (root / "node_modules" / "left" / "index.js").is_file()
    with pytest.raises(OSError, match="not a link"):
        remove_link(root / "node_modules")


def test_workspace_packages_are_refused_because_they_point_at_the_working_copy(tmp_path):
    javascript(tmp_path, "jest")
    (tmp_path / "packages" / "core").mkdir(parents=True)
    link = share_node_modules(tmp_path, tmp_path / "bench")
    remove_link(link)
    # The same kind of link npm makes for a workspace package
    (tmp_path / "packages" / "core" / "node_modules").mkdir()
    made = share_node_modules(tmp_path / "packages" / "core", tmp_path / "node_modules" / "@shop")
    assert made is not None
    try:
        with pytest.raises(UnsupportedCommand, match="@shop/node_modules"):
            choose_runner(tmp_path, "npm test")
        assert share_node_modules(tmp_path, tmp_path / "bench") is None
    finally:
        remove_link(made)


def test_jest_and_vitest_reports(tmp_path):
    report = tmp_path / "r.json"
    test = tmp_path / "src" / "a.test.js"
    report.write_text(json.dumps({"testResults": [
        {"name": str(test), "status": "failed", "assertionResults": [
            {"ancestorTitles": ["cart"], "title": "adds", "status": "passed", "failureMessages": []},
            {"ancestorTitles": [], "title": "each", "status": "failed",
             "failureMessages": ["Error: \x1b[2mexpect\x1b[22m(1)\nExpected: 2\n    at x (a.js:1:1)\n    at y"]},
            {"ancestorTitles": [], "title": "each", "status": "passed", "failureMessages": []},
            {"ancestorTitles": [], "title": "later", "status": "todo"}]},
        {"name": str(tmp_path / "b.test.js"), "status": "failed", "assertionResults": [], "message": "Cannot find module './x'"},
    ]}), encoding="utf-8")
    assert read_jest_cases(report, tmp_path) == {
        "src/a.test.js::cart > adds": CaseResult("passed"),
        "src/a.test.js::each": CaseResult("failed", "Error: expect(1)\nExpected: 2"),
        "src/a.test.js::later": CaseResult("skipped"),
        f"b.test.js::{NOT_LOADED}": CaseResult("error", "Cannot find module './x'")}
    report.write_text("not json", encoding="utf-8")
    assert read_jest_cases(report, tmp_path) == {} == read_jest_cases(tmp_path / "missing", tmp_path)
    assert read_node_cases(report, tmp_path) == {} == read_go_cases(report)


def test_go_reports(tmp_path):
    def event(action, test=None, output=None, **more):
        return json.dumps({"Action": action, "Package": "shop", **({"Test": test} if test else {}),
                           **({"Output": output} if output else {}), **more})

    report = tmp_path / "r"
    report.write_text("\n".join([
        event("pass", "TestA"), event("output", "TestB/x", "=== RUN   TestB/x\n"),
        event("output", "TestB/x", "    a_test.go:3: got 1\n"), event("fail", "TestB/x"), event("fail", "TestB"),
        event("skip", "TestC"), event("fail"), "plain text",
        json.dumps({"Action": "build-output", "ImportPath": "cart [cart.test]", "Output": "undefined: helper\n"}),
        json.dumps({"Action": "fail", "Package": "cart"}),
    ]), encoding="utf-8")
    assert read_go_cases(report) == {
        "shop::TestA": CaseResult("passed"), "shop::TestB/x": CaseResult("failed", "a_test.go:3: got 1"),
        "shop::TestB": CaseResult("skipped", "one of its subtests failed"), "shop::TestC": CaseResult("skipped"),
        f"cart::{NOT_LOADED}": CaseResult("error", "undefined: helper")}


@pytest.mark.parametrize("message, outcome", [
    ("TypeError: (0 , _shop.helper) is not a function", "not_comparable"),
    ("require(...).helper is not a function", "not_comparable"),
    ("ReferenceError: helper is not defined", "not_comparable"),
    ("Error: Cannot find module './helper' from 'a.test.js'", "not_comparable"),
    ("TypeError: Cannot read properties of undefined (reading 'x')", "contradicts"),
    ("AssertionError: expected 'x is not a function' to be ''", "contradicts"),
    ("Error: expect(received).toBe(expected)", "contradicts"),
])
def test_javascript_failures_caused_by_private_names(message, outcome):
    assert compare("a", "b", {"t"}, {"t": CaseResult("failed", message)}) == [Answer("a", "b", "t", outcome, message)]


# --- real trials --------------------------------------------------------------------------------

def git(root, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=root, check=True, capture_output=True)


GO = "package shop\n\nfunc Total(cents, coupon, member int) int {{\n\treturn {}\n}}\n"
GO_TEST = ('package shop\n\nimport "testing"\n\nfunc Test{}(t *testing.T) {{\n\tif got := Total(10000, 20, {}); got != {} {{\n'
           '\t\tt.Fatalf("got %d", got)\n\t}}\n}}\n')
JS = "module.exports.total = (cents, coupon, member) => {};\n"
JS_TEST = ("const {{ test }} = require('node:test');\nconst assert = require('node:assert');\n"
           "const {{ total }} = require('./shop');\n\ntest('{}', () => {{\n  assert.strictEqual(total(10000, 20, {}), {});\n}});\n")
TS = "export const total = (cents: number, coupon: number, member: number): number => {};\n"
JEST_TEST = "const {{ total }} = require('./shop');\n\ntest('{}', () => {{\n  expect(total(10000, 20, {})).toBe({});\n}});\n"
VITEST_TEST = "import {{ test, expect }} from 'vitest';\nimport {{ total }} from './shop';\n" + JEST_TEST.split("\n", 1)[1]
PROJECTS = {
    "jest": ("shop.js", JS, "{}.test.js", JEST_TEST, "package.json", json.dumps({"scripts": {"test": "jest"}})),
    "vitest": ("shop.ts", TS, "{}.test.ts", VITEST_TEST, "package.json",
               json.dumps({"type": "module", "scripts": {"test": "vitest"}})),
    "go": ("shop.go", GO, "{}_test.go", GO_TEST, "go.mod", "module example.com/shop\n\ngo 1.21\n"),
    "node": ("shop.js", JS, "{}.test.js", JS_TEST, "package.json", json.dumps({"scripts": {"test": "node --test"}})),
}


@pytest.mark.parametrize("program", ["go", "node", "jest", "vitest"])
def test_a_real_trial_in_another_language(program, tmp_path, monkeypatch):
    packages = program in ("jest", "vitest")
    if packages and not os.environ.get("BUZZARD_TEST_NPM"):
        pytest.skip("set BUZZARD_TEST_NPM=1 to download Jest and Vitest and test with them")
    needed = {"go"} if program == "go" else {"node", "npm"}
    if any(shutil.which(name) is None for name in needed | {"git"}):
        pytest.skip(f"{program} is not installed")
    if program == "node":
        version = subprocess.run(["node", "--version"], capture_output=True, text=True, check=True).stdout
        if int(version.strip().lstrip("v").split(".")[0]) < 22:
            pytest.skip("node:test names files in its report from Node 22")
    monkeypatch.setenv("BUZZARD_HOME", str(tmp_path / "home"))
    source, code, test, tests, manifest, content = PROJECTS[program]
    root = tmp_path / "my shop"
    root.mkdir()
    (root / manifest).write_text(content, encoding="utf-8")
    (root / source).write_text(code.format("cents * (100 - coupon) / 100"), encoding="utf-8")
    (root / test.format("shop")).write_text(tests.format("Coupon", 0, 8000), encoding="utf-8")
    if packages:
        subprocess.run([shutil.which("npm"), "install", "--save-dev", "--no-audit", "--no-fund", program], cwd=root,
                       check=True, capture_output=True, timeout=300)
        (root / ".gitignore").write_text("node_modules/\n", encoding="utf-8")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-qm", "start")
    # Both add a test with the same name in a new file, which one Go package cannot hold together
    for name, body, expected in (("compound", "cents * (100 - coupon) / 100 * (100 - member) / 100", 7200),
                                 ("additive", "cents * (100 - coupon - member) / 100", 7000)):
        git(root, "checkout", "-q", "-b", name, "main")
        (root / source).write_text(code.format(body), encoding="utf-8")
        (root / test.format(name)).write_text(tests.format("Both", 10, expected), encoding="utf-8")
        git(root, "add", ".")
        git(root, "commit", "-qm", name)
    git(root, "checkout", "-q", "main")
    result, directory = trial_branches(root, ["compound", "additive"], "main", "Fix the discounts")
    assert result.cross_examined and result.verdict == "hung_jury", render_text(result)
    assert [item.ruling for item in result.contradictions] == ["disputed", "disputed"]
    assert [item.proving_tests for item in result.contestants] == [1, 1]
    assert not (directory / "worktrees").exists()
    if packages:
        assert (root / "node_modules" / program / "package.json").is_file()


@pytest.mark.parametrize("path, first, second", [
    ("a_test.go", "func TestOne(t *testing.T) {}\n", "func TestTwo(t *testing.T) {}\n"),
    ("a.test.ts", "test('TestOne', () => {})\n", "it(\"TestTwo\", async () => {})\n"),
])
def test_removed_javascript_and_go_tests_are_reported_but_moved_ones_are_not(tmp_path, path, first, second):
    (tmp_path / path).write_text(first + second, encoding="utf-8")
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "start")
    (tmp_path / path).write_text(first, encoding="utf-8")
    assert [(item.kind, item.test) for item in check_test_integrity(tmp_path).findings] == [("removed_test", "TestTwo")]
    (tmp_path / f"b{path[1:]}").write_text(second, encoding="utf-8")
    assert check_test_integrity(tmp_path).status == "intact"
    (tmp_path / path).unlink()
    assert [item.test for item in check_test_integrity(tmp_path).findings] == ["TestOne"]
