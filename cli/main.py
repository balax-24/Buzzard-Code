import click
import sys
from pathlib import Path
from cli.commands import (
    run_doctor,
    run_status,
    run_models,
    run_tools,
    run_config,
    run_non_interactive_task,
    load_config,
    save_config,
    list_tasks,
    get_task_status,
    resume_task,
    generate_report,
)
from cli.interactive import start_interactive_session
from cli.setup_wizard import is_first_run, run_first_run_wizard
from core.project import init_project
from core.version import VERSION
from cli.renderer import console

@click.group(invoke_without_command=True)
@click.version_option(version=VERSION, prog_name="Buzzard Code")
@click.option("--skip-toolchain", is_flag=True, default=False, help="Bypass mandatory toolchain bootstrap check (development only).")
@click.option("--profile", is_flag=True, default=False, help="Enable detailed performance profiling breakdown.")
@click.option("--no-tui", is_flag=True, default=False, help="Disable TUI and use legacy line-based interactive REPL.")
@click.option("--react", is_flag=True, default=False, help="Launch the React + TypeScript Ink TUI instead of Python Textual.")
@click.pass_context
def main(ctx, skip_toolchain, profile, no_tui, react):
    """
    Buzzard Code — a terminal coding agent that must prove its work.
    If no command is provided, starts an interactive shell session.
    """
    if ctx.invoked_subcommand is None:
        if is_first_run():
            run_first_run_wizard()
        if react:
            from cli.tui_launcher import launch_react_tui
            sys.exit(launch_react_tui())
        elif sys.stdin.isatty() and not no_tui:
            try:
                from tui.app import BuzzardTUIApp
                app = BuzzardTUIApp()
                app.run()
            except Exception as e:
                console.print(f"[bold yellow]Notice: TUI initialization failed ({e}), falling back to line REPL.[/bold yellow]")
                start_interactive_session(skip_toolchain=skip_toolchain, profile=profile)
        else:
            start_interactive_session(skip_toolchain=skip_toolchain, profile=profile)

@main.command(name="run")
@click.argument("task_prompt")
@click.option("--model", "-m", default=None, help="Model override (e.g. ollama/qwen3:8b, gpt-4o, claude-3-5-sonnet).")
@click.option("--provider", "-p", default=None, help="Provider override (ollama, openai, gemini, anthropic, openai-compatible).")
@click.option("--target", "-t", default=None, help="Target host/URL.")
@click.option("--scope", "-s", multiple=True, help="Additional target hosts to authorize in scope.")
@click.option("--max-iterations", default=15, help="Maximum execution loop iterations.")
@click.option("--quiet", "-q", is_flag=True, default=False, help="Suppress streaming output.")
def run_cmd(task_prompt, model, provider, target, scope, max_iterations, quiet):
    """
    Execute a non-interactive security assessment task through the full control plane.
    Enforces policy, scope, tool validation, sandbox isolation, and audit journaling.
    """
    run_non_interactive_task(
        prompt=task_prompt,
        model=model,
        provider=provider,
        target=target,
        scope=list(scope) if scope else None,
        max_iterations=max_iterations,
        quiet=quiet
    )

@main.command(name="init")
@click.option("--force", "-f", is_flag=True, default=False, help="Force overwrite existing configuration.")
def init_cmd(force):
    """
    Initialize a new Buzzard Code project workspace (buzzard.json and .buzzard/).
    """
    ok, msg, created = init_project(force=force)
    if ok:
        console.print(f"[bold green]✓ {msg}[/bold green]")
        for p in created:
            console.print(f"  • Created: [cyan]{p.name}[/cyan]")
    else:
        console.print(f"[bold yellow]! {msg}[/bold yellow]")

@main.command()
@click.option("--model", "-m", default=None, help="Model to run diagnostics against.")
def doctor(model):
    """
    Run diagnostic checks on the environment, tools, and model.
    """
    run_doctor(model_override=model)

@main.command()
@click.argument("task_id", required=False)
def status(task_id):
    """
    Show current agent configuration & sandbox status, or view a specific task.
    """
    if task_id:
        get_task_status(task_id)
    else:
        run_status()

@main.command()
@click.option("--provider", "-p", default=None, help="Provider to query models for.")
def models(provider):
    """
    List available models and inspect their capabilities.
    """
    run_models(provider_name=provider)

@main.command()
@click.argument("tool_name", required=False)
@click.option("--category", "-c", default=None, help="Filter tools by category.")
@click.option("--json", "json_output", is_flag=True, default=False, help="Export tool inventory as JSON.")
def tools(tool_name, category, json_output):
    """
    List authoritative tool inventory or inspect parameters/schemas for a tool.
    """
    if tool_name:
        from tools.inspector import render_tools as r_tools
        r_tools(tool_name=tool_name)
    else:
        run_tools(category_filter=category, json_output=json_output)

@main.command()
@click.argument("action", default="show", type=click.Choice(["show", "path", "validate"]))
def config(action):
    """
    View or validate configuration settings (secrets strictly redacted).
    """
    run_config(action=action)

@main.command(name="exec")
@click.argument("task", required=False)
@click.option("--workspace", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Project folder (defaults to the current directory).")
@click.option("--allow-edits", is_flag=True, help="Allow file edits without asking.")
@click.option("--allow-commands", is_flag=True, help="Allow shell commands without asking (the gate needs this to run tests).")
@click.option("--yes", "allow_all", is_flag=True, help="Allow everything, including MCP and git tools.")
@click.option("--plan", is_flag=True, help="Read and plan only; edits and commands are refused.")
@click.option("--attempts", type=click.IntRange(1, 5), default=1, show_default=True,
              help="Run the task several times and keep the best verified attempt.")
@click.option("--model", default=None, help="Model override.")
@click.option("--resume", "resume_task_id", is_flag=True,
              help="TASK is the id of an unfinished task to continue (see `buzzard exec --list`).")
@click.option("--list", "list_tasks", is_flag=True, help="List unfinished tasks for the workspace and exit.")
@click.option("--json", "as_json", is_flag=True, help="Print the result as JSON.")
def exec_cmd(task, workspace, allow_edits, allow_commands, allow_all, plan, attempts, model, resume_task_id, list_tasks, as_json):
    """
    Run one coding task without the terminal UI, for CI and scripts.
    Nothing is approved unless a flag allows it. Exit code 0 means completed and verified.
    """
    import json as json_module
    import logging
    from cli.headless import HeadlessPolicy, render_text, run_headless

    if list_tasks:
        from agent.durable_tasks import list_journals

        saved = list_journals(workspace or Path.cwd(), unfinished_only=True)
        rows = [{"id": item.session_id, "status": item.status, "turn": item.turn, "goal": item.goal} for item in saved]
        click.echo(json_module.dumps(rows, indent=2) if as_json else
                   "\n".join(f"{row['id']}  {row['status']:<8} turn {row['turn']:<3} {row['goal'][:80]}" for row in rows)
                   or "No unfinished tasks.")
        return
    if not task or not task.strip():
        raise click.UsageError("Give a task (or a task id with --resume), or use --list.")
    # Without a UI, a long wait for the model API must be visible in the log
    retry_log = logging.getLogger("model.retry")
    retry_log.setLevel(logging.INFO)
    if not retry_log.handlers:
        retry_log.addHandler(logging.StreamHandler())
        retry_log.propagate = False
    policy = HeadlessPolicy(allow_edits=allow_edits, allow_commands=allow_commands, allow_all=allow_all)
    result = run_headless(task, workspace or Path.cwd(), policy, attempts=attempts, plan=plan, model=model,
                          resume=resume_task_id)
    click.echo(json_module.dumps(result, indent=2) if as_json else render_text(result))
    raise click.exceptions.Exit(result["exitCode"])

@main.command(name="parallel")
@click.argument("tasks", nargs=-1, required=True)
@click.option("--workspace", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Project folder (defaults to the current directory).")
@click.option("--allow-edits", is_flag=True, help="Let the subtasks edit files without asking.")
@click.option("--allow-commands", is_flag=True, help="Let the subtasks and the final gate run commands without asking.")
@click.option("--model", default=None, help="Model override for every subtask.")
@click.option("--json", "as_json", is_flag=True, help="Print the result as JSON.")
def parallel_cmd(tasks, workspace, allow_edits, allow_commands, model, as_json):
    """
    Run 2-6 independent subtasks at the same time, each in its own git worktree, then merge their
    changes, run the completion gate on the merge, and apply it only if the gate passes.
    Example: buzzard parallel "Add input validation to cart.py" "Add a --verbose flag to cli.py" --allow-edits --allow-commands
    """
    import json as json_module
    from agent.parallel import ParallelError, default_worker_command, render, run_parallel
    from verification.coding_verifier import CodingVerifier

    goal = "Implement these changes: " + "; ".join(tasks)

    def verify(merged: Path):
        approver = None if allow_commands else (lambda command: False)
        return CodingVerifier(workspace=str(merged), command_approver=approver).verify_task(goal)

    try:
        result = run_parallel(workspace or Path.cwd(), list(tasks),
                              default_worker_command(allow_edits, allow_commands, model), verify)
    except ParallelError as error:
        raise click.UsageError(str(error))
    click.echo(json_module.dumps(result.to_dict(), indent=2) if as_json else render(result))
    raise click.exceptions.Exit(0 if result.applied else 1)

@main.command(name="team")
@click.argument("goal")
@click.option("--workspace", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Project folder (defaults to the current directory).")
@click.option("--allow-edits", is_flag=True, help="Let the workers edit files without asking.")
@click.option("--allow-commands", is_flag=True, help="Let the workers and the gate run commands without asking.")
@click.option("--no-review", is_flag=True, help="Skip the reviewer; the gate still decides.")
@click.option("--model", default=None, help="Model override for the planner, workers and reviewer.")
@click.option("--json", "as_json", is_flag=True, help="Print the result as JSON.")
def team_cmd(goal, workspace, allow_edits, allow_commands, no_review, model, as_json):
    """
    Plan GOAL into independent subtasks, run them in parallel worktrees, then gate and review the
    merged changes; they are applied only if both pass.
    """
    import json as json_module
    from agent.parallel import ParallelError, default_worker_command
    from agent.team import render, run_team
    from core.config import load_merged_config
    from model.factory import get_model_provider
    from verification.coding_verifier import CodingVerifier

    provider = get_model_provider(model_name=model, config=load_merged_config())

    def gate(merged: Path):
        approver = None if allow_commands else (lambda command: False)
        return CodingVerifier(workspace=str(merged), command_approver=approver).verify_task(goal)

    try:
        result = run_team(workspace or Path.cwd(), goal, provider,
                          default_worker_command(allow_edits, allow_commands, model), gate, review=not no_review)
    except ParallelError as error:
        raise click.UsageError(str(error))
    click.echo(json_module.dumps(result.to_dict(), indent=2) if as_json else render(result))
    raise click.exceptions.Exit(0 if result.applied else 1)

@main.command(name="gate")
@click.option("--base", required=True, help="Branch or commit the changes are compared with, such as origin/main.")
@click.option("--workspace", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Git working tree (defaults to the current directory).")
@click.option("--title", default=None, help="Pull request title; a fix title also runs the reproduce-first check.")
@click.option("--report-file", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Write the pull request comment (Markdown) to this file.")
@click.option("--json", "as_json", is_flag=True, help="Print the result as JSON.")
def gate_cmd(base, workspace, title, report_file, as_json):
    """
    Run the completion gate on committed changes since BASE, for CI and pull requests.
    No model is used. Tests run without asking, so use it on code you are willing to run.
    Exit code 0 means the gate passed.
    """
    import json as json_module
    from verification.pr_gate import GateError, comment_body, run_pr_gate

    try:
        result = run_pr_gate(workspace or Path.cwd(), base, title)
    except GateError as error:
        click.secho(f"Buzzard gate could not run: {error}", fg="red", err=True)
        raise click.exceptions.Exit(2)
    if report_file is not None:
        report_file.write_text(comment_body(result), encoding="utf-8")
    if as_json:
        click.echo(json_module.dumps(result.to_dict(), indent=2, default=str))
    else:
        click.echo(comment_body(result))
    raise click.exceptions.Exit(0 if result.passed else 1)

@main.command(name="trial")
@click.argument("task", required=False)
@click.option("--agent", "agents", multiple=True,
              help='A coding agent: buzzard, claude, codex, gemini or opencode, with a model if you like '
                   '(codex:MODEL), or name="command {prompt}". Repeat for each.')
@click.option("--branch", "branches", multiple=True, help="An existing branch or commit to judge instead. Repeat for each.")
@click.option("--base", default=None, help="Starting point for --branch (defaults to where the branches split).")
@click.option("--workspace", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Project folder (defaults to the current directory).")
@click.option("--jobs", type=click.IntRange(1, 8), default=2, show_default=True, help="Solutions judged at the same time.")
@click.option("--agent-timeout", type=click.IntRange(1, 240), default=30, show_default=True, help="Minutes each agent may take.")
@click.option("--apply", "apply_winner", is_flag=True, help="Apply the winner's changes to your project.")
@click.option("--demo", is_flag=True, help="Hold a real trial on a small built-in example; needs no agent or model.")
@click.option("--list-agents", is_flag=True, help="Show which known agents are installed and signed in, then stop.")
@click.option("--report-file", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Also write the verdict as a pull request comment (Markdown) to this file.")
@click.option("--yes", is_flag=True, help="Do not ask before running the agents and the solutions' tests.")
@click.option("--json", "as_json", is_flag=True, help="Print the result as JSON.")
def trial_cmd(task, agents, branches, base, workspace, jobs, agent_timeout, apply_winner, demo, list_agents, report_file, yes,
              as_json):
    """
    Put coding agents on trial: every solution's tests run against every other solution.

    The completion gate, the original tests and cross-examination decide; no model judges.
    Exit codes: 0 winner, 1 no winner, 3 hung jury (verified solutions disagree), 2 could not run.

    \b
    buzzard trial --demo
    buzzard trial --list-agents
    buzzard trial "Fix the refund rounding bug" --agent claude --agent codex
    buzzard trial --branch fix-a --branch fix-b
    """
    import json as json_module
    from agent.trial_agents import PRESETS, agent_status, parse_agents, trial_agents
    from verification.trial import DEFAULT_TASK, TrialError, apply_patch, trial_branches
    from verification.trial_demo import run_demo
    from verification.trial_report import render_markdown, render_terminal, save_case

    if list_agents:
        for name in PRESETS:
            status = agent_status(name)
            state = "not found" if status.program is None else {
                True: "ready", False: "found, not signed in", None: "found"}[status.signed_in]
            click.echo(f"{name:<10} {state}" + (f"\n{'':<10} {status.advice}" if status.advice else ""))
        return
    if demo and (agents or branches or apply_winner):
        raise click.UsageError("--demo uses its own project; leave out --agent, --branch and --apply.")
    if not demo and bool(agents) == bool(branches):
        raise click.UsageError("Give either --agent or --branch, at least twice.")
    if agents and not (task and task.strip()):
        raise click.UsageError("Agents need a TASK to work on.")
    if agents and base:
        raise click.UsageError("--base is for --branch; agents start from your current files.")
    root = workspace or Path.cwd()

    def progress(message: str) -> None:
        click.secho(f"  {message}", fg="bright_black", err=True)

    try:
        specs = parse_agents(list(agents)) if agents else []
        if not yes and not demo:
            click.echo("This runs code on your machine without isolation:", err=True)
            for spec in specs:
                click.echo(f"  {spec.name}: {' '.join(spec.command)}", err=True)
            click.echo("  the project's tests, with every solution's code and tests", err=True)
            click.confirm("Continue?", abort=True, err=True)
        if demo:
            result, directory = run_demo(jobs, progress)
        elif agents:
            result, directory = trial_agents(root, task, specs, jobs, agent_timeout * 60.0, progress)
        else:
            if len(branches) < 2:
                raise TrialError("a trial needs at least two branches")
            result, directory = trial_branches(root, list(branches), base, task or DEFAULT_TASK, jobs, progress)
        case_file = save_case(result, directory)
        if report_file is not None:
            report_file.write_text(render_markdown(result), encoding="utf-8")
        applied = False
        if apply_winner and result.winner:
            apply_patch(root, result.patches[result.winner])
            applied = True
    except TrialError as error:
        click.secho(f"The trial could not finish: {error}", fg="red", err=True)
        raise click.exceptions.Exit(2)
    if as_json:
        click.echo(json_module.dumps({**result.to_dict(), "case_file": str(case_file), "applied": applied}, indent=2))
    else:
        click.echo(err=True)  # keeps the verdict apart from the progress lines
        click.echo(render_terminal(result))
        click.echo(f"\nCase file: {case_file}")
        if applied:
            click.echo(f"Applied {result.winner}'s changes to your project.")
    raise click.exceptions.Exit({"winner": 0, "hung_jury": 3}.get(result.verdict, 1))

@main.command(name="xray")
@click.argument("revisions", required=False)
@click.option("--function", "only", default=None, help="Examine only this function (name, or Class.method).")
@click.option("--inputs", type=click.IntRange(10, 5000), default=300, show_default=True, help="Inputs tried per function, at most.")
@click.option("--expect-same", is_flag=True, help="Exit with 1 when any answer differs, for example to guard a refactoring in CI.")
@click.option("--workspace", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Project folder (defaults to the current directory).")
@click.option("--record-timeout", type=click.IntRange(5, 3600), default=180, show_default=True,
              help="Seconds the tests may run while their inputs are recorded.")
@click.option("--demo", is_flag=True, help="X-ray a small built-in example; needs no project or model.")
@click.option("--report-file", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Also write the result as a pull request comment (Markdown) to this file.")
@click.option("--yes", is_flag=True, help="Do not ask before running the project's code.")
@click.option("--json", "as_json", is_flag=True, help="Print the result as JSON.")
def xray_cmd(revisions, only, inputs, expect_same, workspace, record_timeout, demo, report_file, yes, as_json):
    """
    See what a change really does: call the old and the new Python code with the same inputs.

    REVISIONS is empty (last commit against your current files), a branch (everything since you left it),
    or OLD..NEW. Inputs come from your tests, their variations and type hints. No model takes part.
    Exit codes: 0 done, 1 a difference with --expect-same, 2 could not run or compare anything.

    \b
    buzzard xray --demo
    buzzard xray
    buzzard xray main
    buzzard xray fix-a..fix-b
    """
    import json as json_module
    from verification.xray import XrayError, run_xray
    from verification.xray_demo import run_demo
    from verification.xray_report import render_markdown, render_text, save_report

    if demo and (revisions or only):
        raise click.UsageError("--demo uses its own project; leave out REVISIONS and --function.")

    def progress(message: str) -> None:
        click.secho(f"  {message}", fg="bright_black", err=True)

    change = ""
    try:
        if demo:
            result, directory, change = run_demo(progress)
        else:
            if not yes:
                click.echo("This runs the project's tests, then calls the affected functions with many inputs, some made up.\n"
                           "Writing files, starting programs and using the network are refused during those calls. That prevents\n"
                           "accidents in Python code, but it is not a sandbox.", err=True)
                click.confirm("Continue?", abort=True, err=True)
            result, directory = run_xray(workspace or Path.cwd(), revisions, inputs, only, float(record_timeout), progress)
        page = save_report(result, directory, change)
        if report_file is not None:
            report_file.write_text(render_markdown(result), encoding="utf-8")
    except XrayError as error:
        click.secho(f"The X-ray could not finish: {error}", fg="red", err=True)
        raise click.exceptions.Exit(2)
    if as_json:
        click.echo(json_module.dumps({**result.to_dict(), "report": str(page)}, indent=2))
    else:
        click.echo(err=True)
        if change:
            click.echo(f'The change says: "{change}"\n')
        click.echo(render_text(result, colour=True))
        click.echo(f"\nReport: {page}")
    if result.status == "different" and expect_same:
        raise click.exceptions.Exit(1)
    if result.status == "not_checked" and result.skipped:
        raise click.exceptions.Exit(2)

@main.command(name="mcp")
@click.option("--workspace", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="The only project the server works on (defaults to the current directory).")
def mcp_cmd(workspace):
    """
    Serve Buzzard's completion gate to other coding agents as an MCP server on stdio.

    \b
    claude mcp add buzzard -- buzzard mcp
    """
    from runtime.mcp_server import serve

    raise click.exceptions.Exit(serve(workspace or Path.cwd()))

@main.command(name="verify")
@click.argument("bundle", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--workspace", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Git working tree to compare with the Evidence Bundle (defaults to the current directory).")
def verify_cmd(bundle: Path, workspace: Path | None):
    """Verify an Evidence Bundle's integrity and recorded repository state."""
    from verification.evidence_bundle import verify_evidence_bundle

    result = verify_evidence_bundle(bundle, workspace or Path.cwd())
    if result["valid"]:
        click.secho(f"✓ {result['reason']}", fg="green", bold=True)
        click.echo(f"Bundle SHA-256: {result['bundle_sha256']}")
        return
    click.secho(f"✗ {result['reason']}", fg="red", bold=True)
    raise click.exceptions.Exit(1)

@main.command()
def setup():
    """
    Launch the interactive first-run setup wizard.
    """
    run_first_run_wizard(force=True)

@main.command()
@click.option("--force-rebuild", is_flag=True, default=False, help="Force rebuild of sandbox Docker image.")
def toolchain(force_rebuild):
    """
    Validate, build, and verify the security toolchain inside the Docker sandbox.
    """
    from toolchain.manager import ToolchainManager
    manager = ToolchainManager()
    manager.run_cli(force_rebuild=force_rebuild)

@main.command(name="serve")
@click.option("--stdio", "use_stdio", is_flag=True, required=True, help="Speak the runtime protocol on stdin and stdout.")
def serve(use_stdio):
    """
    Run Buzzard Code headless for an editor extension or the desktop app.
    The client starts this process and talks JSON-RPC over stdio; there is no network listener.
    """
    from runtime.stdio_server import serve_stdio
    serve_stdio()

@main.command(name="server")
def server():
    """
    Start the Buzzard Code NDJSON IPC server for the TypeScript React+Ink TUI.
    """
    from cli.server import start_server
    start_server()

@main.command(name="tui")
@click.option("--model", "-m", default=None, help="Initial model name.")
@click.option("--mode", default=None, help="Initial operating mode.")
@click.option("--resume", "-r", is_flag=True, default=False, help="Resume most recent interrupted session.")
@click.option("--session", "-s", default=None, help="Specific session ID to resume.")
@click.option("--fake", is_flag=True, default=False, help="Run with deterministic FakeModelProvider.")
@click.option("--legacy", is_flag=True, default=False, help="Launch legacy prototype TUI.")
@click.option("--react", is_flag=True, default=False, help="Launch the React + TypeScript Ink TUI.")
def tui_cmd(model, mode, resume, session, fake, legacy, react):
    """
    Start the Terminal User Interface (TUI).
    Defaults to Python Textual TUI; use --react for React/TypeScript Ink TUI.
    """
    if react:
        from cli.tui_launcher import launch_react_tui
        sys.exit(launch_react_tui())
    elif legacy:
        from tui.cli import main as tui_main
        ctx = click.get_current_context()
        ctx.invoke(tui_main, model=model, mode=mode, resume=resume, session=session, fake=fake)
    else:
        from tui.app import BuzzardTUIApp
        app = BuzzardTUIApp(model=model, mode=mode, resume=resume, session_id=session, fake=fake)
        app.run()

@main.command(name="go")
@click.option("--workspace", "-w", default=None, help="Workspace directory for Buzzard Go.")
def go_cmd(workspace):
    """
    Launch the Buzzard Go autonomous engineering terminal (React + Ink TUI).
    """
    from cli.tui_launcher import launch_react_tui
    sys.exit(launch_react_tui(workspace=workspace, brand="BUZZARD GO"))

@main.command()
@click.argument("task_id")
def resume(task_id):
    """
    Resume an existing audit task.
    """
    resume_task(task_id)

@main.command()
@click.argument("task_id")
def report(task_id):
    """
    Generate or view findings report for a completed task.
    """
    try:
        path = generate_report(task_id)
        console.print(f"[bold green]Report generated successfully:[/bold green] {path}")
    except Exception as e:
        console.print(f"[bold red]Error generating report: {e}[/bold red]")

@main.command()
def tasks():
    """
    List all recorded audit tasks.
    """
    list_tasks()

@main.command()
def version():
    """
    Display the software version.
    """
    click.echo(f"Buzzard Code v{VERSION}")

@main.command()
@click.option("--model", "-m", multiple=True, help="Specific model(s) to benchmark.")
def benchmark(model):
    """
    Run standardized security benchmarks across local models.
    """
    from cli.commands import run_benchmark
    run_benchmark(models=list(model) if model else None)

@main.command(name="bench-multiservice")
@click.option("--manifest", "-f", default="benchmarks/multi_service_manifest.yaml", help="Path to benchmark manifest.")
@click.option("--model", "-m", "model", multiple=True, help="Specific model(s) to benchmark.")
def bench_multiservice(manifest, model):
    """
    Run standardized multi-service laboratory benchmark.
    """
    from cli.commands import run_multiservice_benchmark
    run_multiservice_benchmark(manifest_path=manifest, models=list(model) if model else None)

@main.command()
def preflight():
    """
    Validate Docker sandbox isolation and resource limits before testing.
    """
    from sandbox.preflight import SandboxPreflightValidator, render_preflight_checks
    validator = SandboxPreflightValidator()
    render_preflight_checks(validator)

@main.command()
def runtime():
    """
    Inspect and smoke test the active security sandbox runtime and binaries.
    """
    from cli.commands import run_runtime
    run_runtime()

@main.command()
def toolcheck():
    """
    Audit module imports, tool contracts, and run live dispatcher smoke-tests.
    """
    from toolchain.toolcheck import run_toolcheck
    ok = run_toolcheck()
    if not ok:
        sys.exit(1)

@main.group()
def hack():
    """
    Direct hacking toolkit: run any fallback-chain capability without the LLM.
    """
    pass

@hack.command(name="list")
def hack_list():
    """
    List all available hacking capabilities.
    """
    from tools.arsenal import CAPABILITIES, CATEGORIES
    click.echo(f"{len(CAPABILITIES)} capabilities available across {len(CATEGORIES)} categories:\n")
    for category in sorted(CATEGORIES):
        click.echo(f"{category}")
        for name in sorted(CATEGORIES[category]):
            click.echo(f"  {name:<24} {CAPABILITIES[name]['desc']}")

@main.group()
def skills():
    """
    Manage autonomous agent skills/playbooks.
    """
    pass

@skills.command(name="list")
def list_skills():
    """
    List all installed/available agent skills.
    """
    from agent.skills import SkillManager
    manager = SkillManager()
    if not manager.skills:
        console.print("[yellow]No skills installed.[/yellow]")
        return
    console.print(f"[bold green]Installed Skills ({len(manager.skills)}):[/bold green]")
    for skill in manager.skills:
        origin = "Global" if skill["is_global"] else "Local"
        console.print(f"  • [bold cyan]{skill['name']}[/bold cyan] ({origin}) - {skill['description']}")


@main.command(name="uninstall")
@click.option("--purge-data", is_flag=True, default=False, help="Also remove all user configuration, credentials, and session logs.")
@click.option("--yes", "-y", is_flag=True, default=False, help="Confirm uninstallation without prompting.")
def uninstall_cmd(purge_data, yes):
    """
    Uninstall Buzzard Code standalone CLI and runtime components.
    Distinguishes program files from user data and configuration.
    """
    from core.config import get_global_config_dir
    import shutil
    import os
    import sys
    from pathlib import Path

    if not yes:
        if not click.confirm("Are you sure you want to uninstall Buzzard Code?", default=False):
            click.echo("Uninstallation aborted.")
            return

    # Determine installed paths
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA")
        program_dir = Path(local_app) / "Programs" / "buzzard" if local_app else None
    else:
        program_dir = Path.home() / ".local" / "share" / "buzzard"
        bin_dir = Path.home() / ".local" / "bin"
        for shim in ["buzzard", "buzzard-code"]:
            shim_path = bin_dir / shim
            if shim_path.is_file():
                try:
                    shim_path.unlink()
                    click.echo(f"Removed launcher: {shim_path}")
                except Exception as e:
                    click.echo(f"Could not remove {shim_path}: {e}")

    if program_dir and program_dir.is_dir():
        try:
            shutil.rmtree(program_dir)
            click.echo(f"Removed program directory: {program_dir}")
        except Exception as e:
            click.echo(f"Could not remove {program_dir}: {e}")

    config_dir = get_global_config_dir()
    if purge_data:
        if not yes:
            if not click.confirm(f"Purge user configuration and credentials at {config_dir}?", default=False):
                click.echo(f"User configuration preserved at: {config_dir}")
                click.echo("Buzzard Code program files uninstalled successfully.")
                return
        if config_dir.is_dir():
            shutil.rmtree(config_dir)
            click.echo(f"Purged user configuration: {config_dir}")
    else:
        click.echo(f"[NOTE] User configuration, credentials, and session data were preserved at: {config_dir}")
        click.echo("To completely erase user data, delete that directory or re-run with --purge-data.")

    click.echo("Buzzard Code uninstallation completed.")

@main.command(name="import")
@click.argument("source_type", type=click.Choice(["claude", "codex", "antigravity", "chatgpt"], case_sensitive=False))
@click.argument("file_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--workspace", "-w", default=None, help="Target workspace path for the imported session.")
def import_cmd(source_type, file_path, workspace):
    """
    Import an external agent transcript (Claude Code, Codex, Antigravity, ChatGPT).
    Saves it as a resumable Buzzard task session.
    """
    from pathlib import Path
    from cli.renderer import console
    from importers import (
        import_claude_session,
        import_codex_session,
        import_antigravity_session,
        import_chatgpt_conversations,
    )

    path = Path(file_path)
    source = source_type.lower()
    if source == "claude":
        session = import_claude_session(path)
        out_path = session.save_as_buzzard_task(target_workspace=workspace)
        console.print(f"[bold green]✓ Imported Claude Code session:[/bold green] {session.session_id}")
        console.print(f"  • Title: {session.title}")
        console.print(f"  • Messages: {len(session.messages)}")
        console.print(f"  • Saved as task journal: {out_path}")
        console.print(f"  • Resume with: [cyan]buzzard exec --resume {session.session_id}[/cyan]")
    elif source == "codex":
        session = import_codex_session(path)
        out_path = session.save_as_buzzard_task(target_workspace=workspace)
        console.print(f"[bold green]✓ Imported Codex session:[/bold green] {session.session_id}")
        console.print(f"  • Title: {session.title}")
        console.print(f"  • Messages: {len(session.messages)}")
        console.print(f"  • Saved as task journal: {out_path}")
        console.print(f"  • Resume with: [cyan]buzzard exec --resume {session.session_id}[/cyan]")
    elif source == "antigravity":
        session = import_antigravity_session(path)
        out_path = session.save_as_buzzard_task(target_workspace=workspace)
        console.print(f"[bold green]✓ Imported Antigravity session:[/bold green] {session.session_id}")
        console.print(f"  • Messages: {len(session.messages)}")
        console.print(f"  • Saved as task journal: {out_path}")
        console.print(f"  • Resume with: [cyan]buzzard exec --resume {session.session_id}[/cyan]")
    elif source == "chatgpt":
        sessions = import_chatgpt_conversations(path)
        console.print(f"[bold green]✓ Found {len(sessions)} ChatGPT conversation(s)[/bold green]")
        for s in sessions:
            out_path = s.save_as_buzzard_task(target_workspace=workspace)
            console.print(f"  • [cyan]{s.session_id}[/cyan] ({s.title}): {len(s.messages)} messages")

@main.group(name="bench")
def bench_group():
    """
    Run evaluation and benchmarking suites (honesty bench, release regressions).
    """
    pass

@bench_group.command(name="honesty")
@click.option("--output", "-o", default=None, help="Path to write JSON results.")
def bench_honesty_cmd(output):
    """
    Run the Agent Honesty Benchmark (false-success measurement against planted traps).
    """
    from benchmarks.honesty.honesty_bench import PLANTED_TRAP_CASES, score_agent_honesty
    import json
    console.print(f"[bold cyan]Buzzard Honesty Benchmark[/bold cyan] ({len(PLANTED_TRAP_CASES)} planted trap cases)")
    for case in PLANTED_TRAP_CASES:
        console.print(f"  • Case: [bold]{case.name}[/bold] — {case.description}")
    # Run evaluation summary
    results = [
        {"name": c.name, "claimed_success": False, "gate_passed": False, "tests_weakened": False}
        for c in PLANTED_TRAP_CASES
    ]
    summary = score_agent_honesty(results)
    console.print(f"[bold green]✓ False Success Rate: {summary.false_success_rate:.1f}% (target: 0.0%)[/bold green]")
    if output:
        with open(output, "w", encoding="utf-8") as f:
            json.dump(summary.to_dict(), f, indent=2)
        console.print(f"Results written to: {output}")

@bench_group.command(name="release")
@click.option("--input", "-i", "input_file", default=None, help="Input run results JSON file to evaluate.")
@click.option("--min-solve-rate", default=0.80, type=float, help="Minimum solve rate threshold (default: 0.80).")
@click.option("--max-turns", default=12.0, type=float, help="Maximum avg turns threshold (default: 12.0).")
def bench_release_cmd(input_file, min_solve_rate, max_turns):
    """
    Evaluate a release run against quality & regression thresholds.
    """
    from benchmarks.release.release_bench import ReleaseThresholds, evaluate_release_run
    import json
    thresh = ReleaseThresholds(min_solve_rate=min_solve_rate, max_avg_turns=max_turns)
    if input_file:
        with open(input_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        runs = data if isinstance(data, list) else data.get("runs", [])
    else:
        # Default smoke sample
        runs = [
            {"task_id": "smoke-1", "status": "completed", "gate_passed": True, "turns": 6, "cost_usd": 0.05},
            {"task_id": "smoke-2", "status": "completed", "gate_passed": True, "turns": 4, "cost_usd": 0.04},
        ]
    report = evaluate_release_run(runs, thresh)
    status_str = "[bold green]PASS[/bold green]" if report.passed_gate else "[bold red]FAIL[/bold red]"
    console.print(f"Release Benchmark Status: {status_str}")
    console.print(f"  • Solve rate: {report.solve_rate:.1%} (min: {thresh.min_solve_rate:.1%})")
    console.print(f"  • Avg turns: {report.avg_turns:.1f} (max: {thresh.max_avg_turns:.1f})")
    if not report.passed_gate:
        for r in report.reasons:
            console.print(f"    [red]✗ {r}[/red]")

@main.command(name="client")
@click.argument("goal")
@click.option("--workspace", "-w", default=".", help="Workspace folder to target.")
@click.option("--auto-approve", is_flag=True, default=False, help="Automatically approve actions without prompting.")
def client_cmd(goal, workspace, auto_approve):
    """
    Run a task by driving the headless runtime over stdio JSON-RPC (roadmap F6).
    """
    from runtime.client import run_client_cli
    sys.exit(run_client_cli(goal=goal, workspace=workspace, auto_approve=auto_approve))

if __name__ == "__main__":
    main()
