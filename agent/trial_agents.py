"""
Runs other coding agents for `buzzard trial`, each in its own git worktree.

An agent is a command template containing `{prompt}`. Templates are split into arguments and run
without a shell. Presets cover common command-line agents in their non-interactive mode with file
edits allowed; anything else can be given as `name=command {prompt}`. `agent:model` picks a preset's
model. Agents that come inside a desktop app are found there when they are not on PATH.

A worktree separates the agents' files from each other and from the project. It is not a sandbox:
each agent runs as the current user, with its own login and its own permission rules.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Tuple

from agent.best_of import BestOfError
from sandbox.container import _terminate_process_tree
from verification.coding_verifier import project_python
from verification.trial import (
    MAX_CONTESTANTS,
    Contestant,
    Court,
    TrialError,
    TrialResult,
    hold_trial,
)

DEFAULT_AGENT_TIMEOUT_SECONDS = 1800.0
# One line on purpose: Windows batch launchers cannot take a prompt with line breaks
TASK_NOTE = (" Add tests for the behaviour you change, and test only behaviour the task describes, through names that "
             "already exist or that the task gives. Do not weaken existing tests. Do not commit.")
_BATCH_UNSAFE = re.compile(r'["%!&|<>^\r\n]')
_NAME = re.compile(r"^[A-Za-z0-9][\w.-]{0,39}$")
_MODEL = re.compile(r"^[A-Za-z0-9][\w./:-]{0,99}$")
_TERMINAL_CODES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b-\x1f\x7f]")
_STATUS_TIMEOUT_SECONDS = 30.0


def _own_command() -> List[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable]
    # -P: the agent starts in the project, whose own packages must not shadow Buzzard's
    return [sys.executable, "-P", "-m", "cli.main"]


PRESETS: Dict[str, List[str]] = {
    "buzzard": [*_own_command(), "exec", "{prompt}", "--allow-edits", "--allow-commands"],
    "claude": ["claude", "-p", "{prompt}", "--permission-mode", "acceptEdits"],
    "codex": ["codex", "exec", "--sandbox", "workspace-write", "{prompt}"],
    "gemini": ["gemini", "-p", "{prompt}", "--approval-mode", "auto_edit"],
    "opencode": ["opencode", "run", "{prompt}"],
}

# Where the Windows desktop apps keep their command-line agent, below %LOCALAPPDATA%
_APP_PROGRAMS: Dict[str, str] = {
    "codex": "OpenAI/Codex/bin/*/codex.exe",
    "claude": "Claude-Data/*/claude-code/*/*/claude.exe",
}
# Commands that exit with 0 when the agent has a stored sign-in, and how to sign in
_SIGN_IN: Dict[str, Tuple[List[str], str]] = {
    "codex": (["login", "status"], "login"),
    "claude": (["auth", "status"], "auth login"),
}


def find_program(name: str) -> str | None:
    """The program on PATH, or else the newest copy inside the agent's desktop app."""
    on_path = shutil.which(name)
    if on_path is not None:
        return on_path
    pattern, local = _APP_PROGRAMS.get(name), os.environ.get("LOCALAPPDATA")
    if os.name != "nt" or pattern is None or not local:
        return None
    copies = [path for path in Path(local).glob(pattern) if path.is_file()]
    return str(max(copies, key=lambda path: path.stat().st_mtime)) if copies else None


@dataclass(frozen=True)
class AgentStatus:
    name: str
    program: str | None
    signed_in: bool | None  # None: this agent has no way to ask
    advice: str = ""


def agent_status(name: str) -> AgentStatus:
    """Whether a preset can be found and, where the agent can tell, whether it is signed in."""
    program = find_program(PRESETS[name][0])
    if program is None:
        return AgentStatus(name, None, None)
    if name not in _SIGN_IN:
        return AgentStatus(name, program, None)
    question, sign_in = _SIGN_IN[name]
    try:
        answer = subprocess.run([program, *question], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=_STATUS_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as error:
        return AgentStatus(name, program, None, f"could not ask whether it is signed in: {type(error).__name__}")
    if answer.returncode == 0:
        return AgentStatus(name, program, True)
    return AgentStatus(name, program, False, f'sign in with: "{program}" {sign_in}')


@dataclass(frozen=True)
class AgentSpec:
    name: str
    command: Tuple[str, ...]

    def arguments(self, prompt: str) -> List[str]:
        """The exact argument list, with the program resolved. Raises TrialError when it cannot run."""
        program = find_program(self.command[0])
        if program is None:
            raise TrialError(f"{self.name}: '{self.command[0]}' is not installed or not on PATH")
        if program.lower().endswith((".cmd", ".bat")) and _BATCH_UNSAFE.search(prompt):
            raise TrialError(f"{self.name}: its Windows launcher cannot safely receive a task containing "
                             'line breaks or any of " % ! & | < > ^; rephrase the task without them')
        return [program, *(part.replace("{prompt}", prompt) for part in self.command[1:])]


def parse_agent(text: str) -> AgentSpec:
    """`claude`, `claude:model`, or `name=command with {prompt}`."""
    name, separator, template = text.partition("=")
    name = name.strip()
    if not separator:
        name, chosen, model = name.partition(":")
        if name not in PRESETS:
            raise TrialError(f"unknown agent {name!r}; use one of {', '.join(sorted(PRESETS))}, or name=\"command {{prompt}}\"")
        if not chosen:
            return AgentSpec(name, tuple(PRESETS[name]))
        if not _MODEL.match(model):
            raise TrialError(f"{name}: {model!r} is not a usable model name")
        label = re.sub(r"[/:]", "-", f"{name}-{model}")[:40]
        return AgentSpec(label, (*PRESETS[name], "--model", model))
    if not _NAME.match(name):
        raise TrialError(f"agent name {name!r} may contain only letters, digits, dots, dashes and underscores")
    try:
        command = [part.strip("\"'") if os.name == "nt" else part for part in shlex.split(template, posix=os.name != "nt")]
    except ValueError as error:
        raise TrialError(f"{name}: the command could not be read: {error}") from error
    if not command or not any("{prompt}" in part for part in command[1:]):
        raise TrialError(f"{name}: the command needs {{prompt}} where the task goes")
    return AgentSpec(name, tuple(command))


def parse_agents(texts: List[str]) -> List[AgentSpec]:
    """Parses agents and numbers repeated names, so one agent can be entered twice."""
    if not 2 <= len(texts) <= MAX_CONTESTANTS:
        raise TrialError(f"a trial needs between 2 and {MAX_CONTESTANTS} agents")
    specs: List[AgentSpec] = []
    for spec in map(parse_agent, texts):
        name, number = spec.name, 2
        while any(existing.name == name for existing in specs):
            name, number = f"{spec.name}-{number}", number + 1
        specs.append(AgentSpec(name, spec.command))
    return specs


def _agent_environment(worktree: Path) -> Dict[str, str]:
    """The user's environment with the project's virtualenv active, since a worktree has none of its own."""
    environment = dict(os.environ)
    interpreter = Path(project_python(worktree).strip('"'))
    if interpreter.is_absolute():
        environment["VIRTUAL_ENV"] = str(interpreter.parent.parent)
        environment["PATH"] = os.pathsep.join([str(interpreter.parent), environment.get("PATH", "")])
        environment.pop("PYTHONHOME", None)
    return environment


def _run_agent(arguments: List[str], worktree: Path, log: Path, timeout: float) -> str:
    """Runs one agent to completion; returns an error message, or an empty string."""
    try:
        with log.open("wb") as output:
            process = subprocess.Popen(arguments, cwd=str(worktree),
                                       env=_agent_environment(worktree), stdin=subprocess.DEVNULL,
                                       stdout=output, stderr=subprocess.STDOUT, start_new_session=os.name != "nt")
            try:
                code = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                _terminate_process_tree(process)
                return f"did not finish within {timeout:.0f} s"
            except BaseException:  # Ctrl+C must not leave agents running
                _terminate_process_tree(process)
                raise
    except OSError as error:
        return f"could not start: {error}"
    return f"exited with code {code}: {_last_words(log)} (see {log.name} in the case folder)" if code != 0 else ""


def _last_words(log: Path) -> str:
    """The last line an agent printed, which usually says why it stopped."""
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 4096))
        text = _TERMINAL_CODES.sub("", stream.read().decode("utf-8", "replace"))
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1][:200] if lines else "it printed nothing"


def trial_agents(root: Path, task: str, agents: List[AgentSpec], jobs: int = 2,
                 timeout: float = DEFAULT_AGENT_TIMEOUT_SECONDS,
                 progress: Callable[[str], None] = lambda message: None) -> Tuple[TrialResult, Path]:
    """Gives every agent the same task and starting point, then holds the trial."""
    prompt = task.strip() + TASK_NOTE
    commands = {agent.name: agent.arguments(prompt) for agent in agents}  # fail before any agent starts
    try:
        with Court(root) as court:
            worktrees = {agent.name: court.add_worktree(f"agent-{index}") for index, agent in enumerate(agents)}

            def solve(agent: AgentSpec) -> Contestant:
                contestant = Contestant(agent.name)
                progress(f"{agent.name}: working on the task")
                started = time.monotonic()
                worktree = worktrees[agent.name]
                contestant.error = _run_agent(commands[agent.name], worktree,
                                              court.case_directory / f"{agent.name}.log", timeout)
                contestant.seconds = time.monotonic() - started
                if not contestant.error:
                    contestant.commit = court.record_solution(worktree)
                progress(f"{agent.name}: {contestant.error or 'finished'}")
                return contestant

            with ThreadPoolExecutor(max_workers=len(agents)) as pool:
                contestants = list(pool.map(solve, agents))
            return hold_trial(court, task, contestants, jobs, progress), court.case_directory
    except BestOfError as error:
        raise TrialError(str(error)) from error
