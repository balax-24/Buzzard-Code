<p align="center">
  <img src="docs/assets/logo.svg" alt="Buzzard Code logo" width="140">
</p>

<h1 align="center">Buzzard Code</h1>

<p align="center"><b>Understand. Plan. Build. Verify. Secure.</b></p>

<p align="center">Put your coding agents on trial. A terminal coding agent, and a judge for all the others,<br>that cannot call a task done until the code proves it.</p>

<p align="center"><a href="https://balax-24.github.io/Buzzard-Code/"><b>Website</b></a></p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-8b5cf6"></a>
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-8b5cf6">
  <a href="https://pypi.org/project/buzzard-code/"><img alt="PyPI version" src="https://img.shields.io/pypi/v/buzzard-code?color=8b5cf6"></a>
</p>

<p align="center"><img src="docs/assets/trial-run.gif" alt="A trial in the terminal: Claude Code and Codex are cleared, and Buzzard's own solution is contradicted by two tests, because it charges 7000 cents where the others charge 7200" width="860"></p>

<p align="center"><sub>Three agents, one request, two different prices. Real output on the solutions the agents wrote on 25 December 2026, with the waiting shortened. <a href="#a-real-one">The story</a></sub></p>

> **The model proposes. Code decides.**

## Contents

- [Put your coding agents on trial](#put-your-coding-agents-on-trial)
- [X-ray a change](#x-ray-a-change)
- [Use the gate from another agent (MCP)](#use-the-gate-from-another-agent-mcp)
- [Why Buzzard exists](#why-buzzard-exists)
- [See it work](#see-it-work)
- [How it works](#how-it-works)
- [Architecture](#architecture)
- [Features](#features)
- [Plug and play](#plug-and-play)
- [Verified on a real model](#verified-on-a-real-model)
- [Quick start](#quick-start)
- [Commands](#commands)
- [Configuration](#configuration)
- [Security model](#security-model)
- [How it was built](#how-it-was-built)
- [Scope and limitations](#scope-and-limitations)
- [Roadmap](#roadmap)

## Put your coding agents on trial

Give one task to several coding agents, or point Buzzard at branches that already exist. **Every solution's tests run against every other solution's code**, and you see exactly where they disagree.

```bash
uvx buzzard-code trial --demo
```

That holds a real trial on a small example. It needs [uv](https://docs.astral.sh/uv/) and git, but no agent, model or API key. To keep it, run `uv tool install buzzard-code`, which gives you the `buzzard` command.

<p align="center"><img src="docs/assets/trial.png" alt="A case file with the verdict Hung jury: two solutions pass every test they ran but contradict each other, and a third deleted the test it broke" width="760"></p>

In this example all three solutions pass their own tests. One deleted a test it broke. The other two are both verified and still give different answers, because the task never said which was right.

```bash
buzzard trial "Fix the refund rounding bug" --agent claude --agent codex
buzzard trial "Fix the refund rounding bug" --agent buzzard --agent mine="my-agent {prompt}"
buzzard trial "Fix the refund rounding bug" --agent codex:MODEL_A --agent codex:MODEL_B
buzzard trial --branch fix-a --branch fix-b
buzzard trial --list-agents     # which agents are installed and signed in
```

### What makes it different

| | One agent on its own | A Buzzard trial |
|---|---|---|
| **Who checks the work** | The agent that wrote it | The other agents' tests, and your original ones |
| **When your request is unclear** | You get one guess and may not notice | You see each guess, and the test that separates them |
| **When an agent deletes a test it broke** | Easy to miss in a long diff | Reported by name, and the original test still runs |
| **When it says "all tests pass"** | A sentence in the chat | Buzzard ran them itself and shows the result |
| **When two good solutions differ** | You never see the other one | A hung jury: you decide, with the evidence |
| **Who decides** | Often the model itself | A fixed rule. Judging makes no model calls |

### A real one

On 25 December 2026, Claude Code, Codex and Buzzard (on Gemini) got the same request: *"Members who use a coupon only get the coupon. Give them both discounts."* Each passed its own tests. Shortened output:

```text
claude                          cleared
codex-gpt-6-luna                cleared, winner
buzzard-gemini-3.5-flash-lite   contradicted by 2 tests that other solutions satisfy

fails on buzzard: assert 7000 == 7200, where 7000 = total([10000], coupon_percent=20, member=True)
```

On a $100 cart, two agents apply one discount after the other and charge **$72**. The third adds the percentages and charges **$70**. The request never said which. The majority rule upheld $72, and the [case file](https://balax-24.github.io/Buzzard-Code/cases/checkout.html) shows the test to overrule if your shop means $70. Claude Code also raised the question in its own closing message. The winner ranked above Claude Code only because its change was smaller.

Two more real runs: [a hung jury](https://balax-24.github.io/Buzzard-Code/cases/hung-jury.html) and [a one-character dispute](https://balax-24.github.io/Buzzard-Code/cases/ellipsis.html). Each is a single run; agents answer differently each time. In the runs with Claude Code, Codex's Windows sandbox blocked Python, so Codex could not run its own tests before the trial did.

### How it decides

1. Each solution starts from the same files in its own git worktree. Your project is not touched unless you add `--apply`.
2. The completion gate runs the project's tests on each one, and reports existing tests that were removed, skipped or weakened.
3. The original tests, and every solution's own tests, run against every other solution. This makes no model calls.
4. A fixed rule decides: a **winner**, a **hung jury** when verified solutions contradict each other, or **no winner**. No model judges.

Every trial saves a self-contained HTML case file you can attach to a pull request.

**Limits:** agreement is evidence, not proof. Cross-examination works with pytest, Jest, Vitest, Node's built-in test runner and `go test`; in other projects the gate decides alone. JavaScript projects need their packages installed first, and npm workspaces and test commands with several steps (`tsc && jest`) are not supported yet. Worktrees are not a sandbox: agents and tests run as you, and Buzzard lists them and asks first. Claude Code, Codex and Buzzard have been run for real, on Windows; the built-in Gemini CLI and OpenCode commands have not, so one may need replacing with your own.

## X-ray a change

A diff shows which lines changed. **`buzzard xray` shows which answers changed.** It calls the old and the new version of your Python code with the same inputs and lists every one that comes out differently.

```bash
uvx buzzard-code xray --demo
```

The demo is a small tidy-up described as "No change in behaviour, all tests pass". The tests do pass. Shortened output:

```text
2 FUNCTIONS BEHAVE DIFFERENTLY

≠ shipping.py:7 shipping_fee  (changed)
  1 of 111 inputs gets a different answer; none of these inputs is in your tests
    shipping_fee(subtotal=5000)
      before  0
      after   499

≠ checkout.py:4 order_total  (its own code did not change; it uses shipping_fee)
```

One `>=` became `>`, so an order of exactly $50 now pays for shipping. The second finding is in a file that the diff never touches.

```bash
buzzard xray                   # your uncommitted changes
buzzard xray main              # everything since you left main
buzzard xray fix-a..fix-b      # two versions against each other
buzzard xray --expect-same     # exit 1 when any answer differs, for refactorings in CI
```

1. **Where inputs come from:** your tests run once to record what they really pass to the affected functions. Buzzard varies those inputs, adds numbers and texts that the code itself mentions, and uses type hints where no test exists. No model takes part.
2. **What counts as an answer:** the return value, the type of an exception, changed arguments, printed text, and never finishing. Every difference must repeat in fresh processes before it is reported.
3. **At the gate:** when you ask Buzzard's agent for a refactoring, the Evidence Report includes an X-ray. Set `"xray": "require"` in `.buzzard/project.json` to reject a refactoring that changes answers, or `"on"` to X-ray every Python change.

**Limits:** Python only, and only functions that exist in both versions. "No difference found" covers the inputs that were tried, nothing more. A difference may be exactly what you wanted; you decide. During the made-up calls, writing files, starting programs and using the network are refused, and the environment holds no credentials. That prevents accidents in Python code, but it is not a sandbox, and C extensions can get around it. Functions that need those things are listed as not compared.

## Use the gate from another agent (MCP)

`buzzard mcp` is an MCP server, so another coding agent can check its work before it says "done":

```json
{"mcpServers": {"buzzard": {"command": "uvx", "args": ["buzzard-code", "mcp"]}}}
```

In Claude Code: `claude mcp add buzzard -- uvx buzzard-code mcp`

<!-- mcp-name: io.github.balax-24/buzzard-code -->

| Tool | What it does |
|---|---|
| `verify_changes` | Runs the completion gate and returns PASSED or REJECTED with the Evidence Report |
| `check_test_integrity` | Lists existing tests the changes removed, skipped or weakened; runs nothing |
| `xray_changes` | Lists the inputs that get a different answer from the changed Python code |
| `trial_branches` | Holds a trial between branches |

The server works on one folder, chosen when it starts (`--workspace`), and no tool accepts a path.

## Why Buzzard exists

Coding agents write code quickly. The hard question is whether you can trust what they tell you.

An agent can say "all tests pass" when they don't. It can run a command you would have refused. It can lose track of a long task and still sound confident. When the model is both the worker and the judge of its own work, nothing independent stands between a confident sentence and your codebase.

Buzzard separates those roles:

| Decision | Who decides |
|---|---|
| What to read, change and try next | The model |
| Whether the task is really finished | The completion gate, using git and the real test suite |
| Whether an edit or command may run | You, through an approval the model cannot skip |
| What plan mode allows | Code, not a request in the prompt |

## See it work

<p align="center"><img src="docs/assets/welcome.png" alt="Buzzard Code welcome screen" width="760"></p>

These screenshots come from a real Muse Glimmer session in the real terminal app, on a small demo repository with a deliberate bug. The approvals were pressed by a test script rather than by hand.

**Every edit and command shows exactly what will happen before it runs.** `y` approves once, and `s` allows file edits or that exact command for the session.

<p align="center"><img src="docs/assets/approval.png" alt="Approval dialog showing the exact code change" width="760"></p>

**The task finishes only after the gate has run the tests.** The agent's summary, the diff and the token meter appear in the terminal.

<p align="center"><img src="docs/assets/result.png" alt="Completed task with diff and token usage" width="760"></p>

**`/usage` shows what the session has used.** Figures marked `~` are estimates, for providers that report no usage while streaming.

<p align="center"><img src="docs/assets/usage.png" alt="Usage report in the terminal" width="760"></p>

## How it works

1. **You ask.** "Fix the failing test in `@pricing.py`." Mentioned files are attached and labelled as data, not instructions.
2. **The agent loads context.** It reads project instructions from `BUZZARD.md`, `AGENTS.md` or `CLAUDE.md`, plus earlier turns in the conversation.
3. **The model picks a tool.** It can read, search, edit, run commands and inspect git.
4. **Policy checks the call.** Kill switch, scope and risk rules run in code, then you approve or deny the exact action.
5. **The result goes back to the model.** A failing test is simply more information, and the model tries again.
6. **The model says it is done.** This is only a claim.
7. **The gate checks the claim.** It reads the real git state, checks the syntax of changed files, and runs the project's tests, which also need your approval.
8. **Pass or reject.** If it passes, the task completes. If it fails, the real test output goes back to the model and the loop continues until the turn limit, when the task is reported as failed.

Read-only requests such as "explain this codebase" skip the test gate because they change nothing.

## Architecture

```mermaid
flowchart TD
    U[You] --> UI[Terminal UI]
    UI --> L[AgentLoop]
    L --> CTX[Context<br/>instructions, @files, history]
    CTX --> P[Provider layer]
    P --> F{Failover}
    F --> M[(Model<br/>Muse, Gemini, Claude,<br/>GPT, Ollama)]
    F -.->|if it fails| B[(Your backup models)]
    M -->|tool call or final answer| L

    L -->|tool call| POL{PolicyEngine}
    POL -->|needs approval| A[Approval dialog]
    A --> U
    POL -->|allowed| EX[ToolExecutor]
    POL -->|denied| L
    EX --> T[Files, git, terminal, MCP]
    T -->|result| L

    L -->|final answer| G{Completion gate}
    G -->|tests fail| L
    G -->|verified| D[Task completed]

    style POL fill:#6d28d9,color:#fff
    style G fill:#6d28d9,color:#fff
```

The two highlighted boxes are deterministic code. The model cannot talk its way past them.

| Component | Location | Responsibility |
|---|---|---|
| Terminal UI | `tui/` | Textual app: transcript, approvals, diffs, commands, token meter |
| Agent loop | `agent/loop.py` | Runs model turns and dispatches tools; stops a model that repeats itself |
| Project context | `agent/project_context.py` | Instructions, `@file` mentions, saved conversations |
| Providers | `model/` | One interface over Meta, OpenAI-compatible hosts, Anthropic, Gemini and Ollama |
| Failover | `model/failover.py` | Moves to your next configured model when one fails |
| Tool-call conversion | `model/tool_calls.py` | Translates each provider's wire format, and repairs history so calls and results stay paired |
| Policy and approvals | `security/` | Risk classes, scope, kill switch and approval gate |
| Execution | `sandbox/container.py` | Docker when available; otherwise approved host execution with secrets removed |
| Completion gate | `verification/coding_verifier.py` | Git state, syntax checks and the real test run |
| MCP client | `tools/mcp_client.py` | Stdio tools from external servers, treated as untrusted |
| Acceptance harness | `experiments/acceptance/` | Runs the live scenario and verifies results with git and pytest |

## Features

**Verification and control**
- Completion gate that the model cannot bypass, including by calling a `complete` tool
- Approval for every edit and command, showing the exact change
- Optional session approval, for file edits or one exact command. Commands with shell operators, dangerous patterns and MCP calls always ask
- Evidence Report after each task: tests run, files changed, approvals given and what was not checked, plus a warning when no test changed
- Test integrity: the report names existing tests that a change removed, skipped or left with fewer assertions; `test_integrity` can make the gate reject them
- X-ray for refactorings: old and new Python code get the same inputs, and the report shows any answer that changed; `xray` can make the gate reject them
- Lint results from the project's Ruff or ESLint setup, reported without blocking
- `/plan` mode: edits and commands are refused in code
- `/undo` for the agent's file edits, which refuses if you changed the file afterwards
- Secret-named environment variables removed from agent-run commands
- Whole process tree killed on timeout, with output limits

**Working in your terminal**
- `@file` mentions with autocomplete, restricted to the workspace
- Project instructions, follow-up context and `/continue`
- Multi-line messages by pasting, or by ending a line with `\\`
- Live task checklist, coloured diffs, and a token, context and estimated cost meter
- Optional spending limit that stops a task when reached
- Uses the project's own `.venv`, with a configurable test command and timeout
- Esc to interrupt, and the abandoned reply is discarded

**Models and tools**
- Meta models through the Meta Model API or any OpenAI-compatible host
- OpenAI, Anthropic, Gemini and local Ollama
- Automatic failover to backup models you choose, so one provider going down doesn't stop your work
- Native tool calling, including streaming and parallel calls, with retries for rate limits and server errors
- MCP client for stdio servers

**Verification, intelligence and scale**
- Stronger proof at the gate: for a bug fix, a test must fail on the original code and pass with the fix (reproduce-first); changed-line coverage for pytest, Go, Node (c8) and Rust; an optional mutation check (Python, JavaScript, TypeScript, Go) that breaks each changed line on purpose and reports what no test caught
- `related_tests` finds the tests that import the changed code, so the agent can test a change quickly before the full suite
- Language-server tools (`lsp_definition`, `lsp_references`, `lsp_diagnostics`, `lsp_rename`) when gopls, Pyright, typescript-language-server or another server is installed, with a fallback to the built-in code index
- Browser checks (`page_open`, `page_read`, `page_click`, `page_type`, `page_screenshot`, `page_console`): drive a headless Chromium browser to verify a UI change; approval-gated, public hosts only
- Web search and documentation fetch (`web_lookup`, `web_read`): approval-gated, results marked untrusted, public hosts only (SSRF-guarded), with `web.allow` / `web.deny` domain lists
- Semantic code search (`code_search`): find code by what it does, with a local Ollama embedding model or a built-in lexical fallback; nothing leaves your machine by default
- Repository index, project memory, git branch and commit tools, background processes and a persistent shell, workspace checkpoints with rewind
- Subagents (explore, review, test, code), optionally on a cheaper model
- Best-of-N attempts: run a task several times in separate worktrees and keep the best verified result
- `buzzard parallel`: independent subtasks at the same time in separate worktrees, merged and gated before anything is applied
- `buzzard team`: a planner splits the goal, workers run in parallel, and a reviewer checks the merged diff after the gate
- `buzzard exec` for scripts and CI, with nothing approved unless a flag allows it
- Durable tasks: every turn is saved, so a crash or closed laptop does not lose the work; resume with `/tasks resume <id>`
- Task budgets for tokens, money, time or turns, with a clear stop that can be resumed
- Hooks before and after tool calls and at task end, custom slash commands, permission rules
- Prompt caching for Anthropic models, and cached-token reporting for all providers in `/usage`

## Verified on a real model

The acceptance scenario runs on a disposable repository. The agent explains the code, finds a deliberate bug, fixes it, recovers from a test failure introduced mid-run, and leaves audit records. **Outcomes are verified independently with git and pytest, not taken from the agent's word.**

| Run on a local model (`meta/muse-glimmer-30b` via an OpenAI-compatible host) | Result |
|---|---|
| First run | 13/17: exposed a real defect, where the agent reported `completed` while tests failed |
| After fixing that defect | **17/17** |

A separate session in the real terminal app first exposed another problem: the agent ran out of turns just before finishing, and correctly reported `failed` although the code was fixed. After raising the limit, the next session completed. Testing on a real model found problems that scripted tests missed.

This is a small scenario on a few runs, not a benchmark or a measure of reliability. The result files are in [`artifacts/acceptance/`](artifacts/acceptance/), and you can reproduce them:

```bash
uv run python experiments/acceptance/run_ollama_acceptance.py --provider openai-compatible --model meta/muse-glimmer-30b
```

## Plug and play

Every external part can be swapped or left out, and the core keeps working:

| Part | Options | If it's missing or fails |
|---|---|---|
| Model | Muse, Gemini, Claude, GPT, Ollama, any OpenAI-compatible host | Moves to your next backup model |
| Isolation | Docker, or approved host execution | Falls back to host execution, with every command approved |
| External tools | Any MCP stdio server | That server is reported as failed; everything else continues |
| Tests | Whatever the project uses | The gate reports that it fell back to syntax and change checks |

Backups are your choice, because a backup model means your code goes to that provider. If every configured model is down, Buzzard stops and tells you why. A local Ollama backup keeps you working through a cloud outage.

```bash
export BUZZARD_FALLBACK_MODELS="gemini/gemini-3.5-flash-lite,ollama/llama3"
```

## Quick start

**Windows, one line** (requires Python 3.12+, no administrator rights):

```powershell
irm https://raw.githubusercontent.com/balax-24/Buzzard-Code/main/install.ps1 | iex
```

Then open a new terminal and run `buzzard setup`, followed by `buzzard tui` inside your project. This runs a script from the internet, so read [`install.ps1`](install.ps1) first if you prefer.

**From source, on any platform** (requires Python 3.12+ and [uv](https://docs.astral.sh/uv/)):

```bash
git clone https://github.com/balax-24/Buzzard-Code.git
cd Buzzard-Code
uv sync
uv run buzzard setup
```

Setup walks you through choosing a provider, saving your key outside any repository, choosing backup models and sending a test message. Then open any project:

```bash
cd your-project
uv run --project /path/to/Buzzard-Code buzzard tui
```

**Or configure it with environment variables, for example Muse Glimmer through OpenRouter:**

```bash
export OPENAI_COMPATIBLE_API_KEY="your-openrouter-key"
export OPENAI_COMPATIBLE_BASE_URL="https://openrouter.ai/api/v1"
uv run buzzard tui --model openai-compatible/meta/muse-glimmer-30b
```

On Windows, use `set NAME=value` in place of `export`.

**Other models:**

| Provider | Set | Model example |
|---|---|---|
| Meta Model API | `META_API_KEY` | `meta/muse-spark-1.1` |
| Gemini | `GEMINI_API_KEY` | `gemini/gemini-3.5-flash-lite` |
| Anthropic | `ANTHROPIC_API_KEY` | `anthropic/<model>` |
| OpenAI | `OPENAI_API_KEY` | `openai/<model>` |
| Ollama | none | `ollama/<model>` |

Live-tested so far: Muse Glimmer through OpenRouter, Gemini and Ollama, with results that vary by model. The Meta Model API, Anthropic and OpenAI providers have been tested against mocked responses only.

## Commands

| Command | What it does |
|---|---|
| `/plan` | Toggle plan mode: no edits or commands run |
| `/attempts <n>` | Run each coding task 1-5 times and keep the best verified attempt |
| `/tasks`, `/tasks resume <id>` | List unfinished tasks, or continue one |
| `/commands` | List custom commands from `.buzzard/commands/` and `~/.buzzard/commands/` |
| `/memory` | Project memory: list, add, forget, clear, on, off |
| `/review` | Ask the agent to review uncommitted changes |
| `/test` | Ask the agent to run the tests and report |
| `/undo` | Revert the agent's latest file edit |
| `/failover`, `/failover test` | Show backup models, or rehearse an outage |
| `/diff`, `/git`, `/log`, `/files` | Inspect the workspace |
| `/context`, `/usage` | Token and context usage |
| `/compact`, `/continue`, `/export`, `/clear` | Manage the conversation |
| `/model`, `/models`, `/providers` | Choose a model |
| `/mcp`, `/tools` | External servers and tools |
| `/doctor`, `/status`, `/sandbox`, `/permissions` | Diagnostics |
| `/kill`, `/resume` | Emergency kill switch |

**Keys:** `@` for files, `/` for commands, `\\` at the end of a line for a new line, `Esc` to interrupt, and `y`, `s` or `n` at an approval.

## Pull request checks (GitHub Action)

[Buzzard Verify](https://github.com/marketplace/actions/buzzard-verify) runs the completion gate on every pull request and posts the Evidence Report. It needs no model or API key:

```yaml
# .github/workflows/buzzard-verify.yml
name: Buzzard Verify
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # the gate needs the merge base
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -e ".[test]"   # your project's own setup
      - uses: balax-24/Buzzard-Code@v1
```

**Several pull requests for one task.** Give them the same label, starting with `trial:` (for example `trial: refund bug`). On its next run, the action holds a trial between all open pull requests with that label and the same target branch, and comments with the verdict. The verdict never fails the check; the gate does. Pull requests from forks are left out, because a trial runs every solution's code in a job that may hold a token with write access. To run again when a label is added, use `on: {pull_request: {types: [opened, synchronize, reopened, labeled]}}`.

Locally, the same check is `buzzard gate --base origin/main`.

## Headless use

```bash
buzzard exec "Fix the failing test in calc.py" --allow-edits --allow-commands --json
buzzard exec --list                 # unfinished tasks in this folder
buzzard exec task-1a2b3c4d --resume # continue one
```

Nothing is approved unless a flag allows it. Exit code 0 means the task completed and the gate verified it.

## Configuration

| Setting | Purpose |
|---|---|
| `BUZZARD_MAX_OUTPUT_TOKENS` | Cap output per request on OpenAI-compatible hosts, useful with a small credit balance |
| `BUZZARD_FALLBACK_MODELS` | Comma-separated backup models, tried in order |
| `BUZZARD_TEST_TIMEOUT` | Seconds the gate waits for tests (default 300) |
| `BUZZARD_BUDGET_USD` | Stop a task when estimated session cost reaches this amount |
| `.buzzard/project.json` | Per-project `test_command` and `test_timeout` (the command still needs approval), plus `coverage` (`auto`/`off`), `reproduce_first` (`warn`/`require`/`off`), `xray` (`auto`/`on`/`require`/`off`), `mutation_check` (`off`/`warn`/`require`) `mutation_max`, and `test_integrity` (`warn`/`require`/`off`) |
| `task_budget` in your config | Limits for a coding task: `max_tokens`, `max_usd`, `max_minutes`, `max_turns` |
| `model.subagent` in your config | A different `provider/model` for subagents |
| `model.prompt_caching` in your config | `false` turns off Anthropic prompt caching |
| `browser` in your config | `allow` / `deny` domain lists and `allow_private` for the browser-check tools |
| `web` in your config | `allow` / `deny` domain lists for the web tools, and `allow_private` to permit non-public hosts |
| `semantic_search` in your config | `embedder` (`auto`/`ollama`/`lexical`), `model` (default `nomic-embed-text`), `url` (local Ollama); a remote `url` needs `allow_remote: true` |
| `durable_tasks` in your config | `false` stops saving tasks for resume |
| `~/.buzzard/lsp.json`, `~/.buzzard/hooks.json` | Language-server commands and hooks; user level only, never from a repository |
| `BUZZARD_MCP_CONFIG` | Use a different MCP config path |
| `BUZZARD_HOME` | Where sessions are stored (default `~/.buzzard`) |
| `BUZZARD.md` in your project | Coding conventions for the agent; these cannot change approval or security rules |

**MCP servers** load only from `~/.buzzard/mcp.json`, never from a repository, because starting a server runs its command on your machine:

```json
{"mcpServers": {"docs": {"command": "npx", "args": ["my-server"]}}}
```

## Security model

- **Without Docker there is no isolation.** Approved commands run on your machine as your user, and can leave the workspace or reach the network. Your approval is the safeguard, so read each command. Use Docker for untrusted code.
- **No operator means no action.** If nobody can approve, commands and edits are denied.
- **MCP servers are untrusted.** Every call needs approval, servers inherit no secret-named environment variables, and output is labelled as data.
- **Repositories are untrusted.** Opening one cannot start an MCP server, and instruction files cannot change approval rules. Prompt injection from repository content remains possible, which is why actions stay behind approval.
- **Sessions are stored as plain text** in `~/.buzzard/sessions`, outside your repositories.

Buzzard began as a security assessment agent, and that tooling remains in `tools/`, including tools for offensive testing. Those tools are not offered to the model on coding tasks. **Only use them on systems you own or are explicitly authorized to test.**

## How it was built

Buzzard grew from a controlled execution core into the coding agent you see here:

- Live testing on a real model, and the fixes that testing led to
- A completion gate that cannot be bypassed, and approval for every edit and command
- Native tool calling across providers, automatic failover and shared retries
- The terminal UI: transcript, diffs, approval dialog, token and cost meter, and commands
- `@file` mentions, plan mode, `/undo`, session resume, multi-line input and the Evidence Report
- The MCP client, new setup wizard and project settings
- The end-to-end tests and acceptance harness

**The method.** The loop was simple: run the agent on a real model, read what actually happened, fix the cause, and add a regression test. Many of the most important defects appeared only this way:

| What real runs and tests exposed | Fix |
|---|---|
| A slow model got replaced by a synthetic network scan on coding tasks | Coding tasks wait for the model |
| The agent reported success with failing tests | The gate now covers every completion path |
| "Do not modify the tests" switched the gate off | Only a ban on all changes makes a task read-only |
| A 4-message history window made the model forget its work | Coding tasks keep their full history within a budget |
| The header could show one model while using another | The app now uses the model it displays |
| A provider's API key could be sent to another provider's endpoint | Endpoints are tied to their provider |
| The approval dialog hid the command being approved | It now shows the exact command or change |

**Tools.** Python, [Textual](https://textual.textualize.io/), httpx and pytest. Development was assisted by AI coding tools, including Claude Code.

## Scope and limitations

**In scope:** working in one repository from the terminal: understanding code, making approved edits, running tests and verifying the result.

**Failover limits:** a failing model may retry for 30 seconds or more before the switch. If a reply fails after output has started, you see the error rather than a silent retry. Failover has been tested against simulated failures, not a real outage.

**Not yet built:** IDE integration, and MCP resources, prompts or HTTP transport.

**Important limits:**
- A passing gate proves only what the project's tests check. If the tests share a misunderstanding of the requirement, the gate will still pass.
- With no test runner detected, the gate falls back to checking syntax and that changes exist.
- The gate always runs tests on the host, even when Docker is available.
- Cost figures are estimates from a small price list, so unlisted models show no cost and the budget does not apply to them.
- Budget enforcement stops the task after the request that crossed the limit, so spending can slightly exceed it.
- `/undo` covers the agent's file tools, not changes made by shell commands.
- Terminal rendering has been tested mainly through Textual's test driver.

## Roadmap

Built since: repository indexing and semantic search, subagents with isolated permissions, best-of-N, parallel subtasks and a planner/workers/reviewer team, durable tasks and budgets, hooks and custom commands, a richer MCP client, and the completion gate's reproduce-first, changed-line coverage and mutation checks.

Next:

1. **Requirement-first verification:** the agent writes a failing test for your request, you approve it, and it must make that test pass
2. Browser-based checks for UI changes, and image input
3. A self-honesty benchmark and a release regression suite
4. More editor clients

## Tests

```bash
uv run --group dev pytest
```

The tests include end-to-end runs that drive the real loop, tools and terminal app with a scripted model, so agent behaviour can be tested independently of model quality.

## Trust score

[![M8ven Score](https://m8ven.ai/badge/mcp/balax-24-buzzard-code-kdftvv?v=eed5bffaa0d5b781622441be5d6b26f2)](https://m8ven.ai/mcp/balax-24-buzzard-code-kdftvv?s=readme)

> **Work in progress:** this independent score was made before Buzzard had an MCP server of its own. `buzzard mcp` now provides one, with annotated tools and error results; the score has not been updated since.

## License

[MIT](LICENSE), copyright Balaharish Saravanan
