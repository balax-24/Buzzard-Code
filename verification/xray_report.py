"""
Renders an X-ray (xray.py) as terminal text, Markdown and a self-contained HTML page.

Reports contain inputs and results that come from the project's tests, so they can contain test
data. Everything from the repository is escaped, and the page loads nothing from the network.
"""

from __future__ import annotations

import json
from html import escape
from pathlib import Path
from typing import Callable, List

import click

from verification.trial_report import _STYLE, _code
from verification.xray import Finding, Skipped, XrayResult

MAX_LISTED = 25
LIMITS = ("Only the inputs that were tried count: no difference found is evidence, not proof. "
          "A difference can be exactly what the change was for; you decide.")


def _plural(number: int, word: str) -> str:
    return f"{number:,} {word}" + ("" if number == 1 else "s")


def title(result: XrayResult) -> str:
    if result.status == "different":
        return f"{_plural(len(result.different), 'function')} behave{'s' if len(result.different) == 1 else ''} differently"
    return "No difference found" if result.status == "same" else "Nothing could be compared"


def summary(result: XrayResult) -> str:
    if result.status == "not_checked":
        return (result.note or "no affected function could be called safely") + "."
    text = (f"Called {_plural(len(result.findings), 'affected function')} in both versions ({result.before} → {result.after}) "
            f"with the same {_plural(result.inputs, 'input')}.")
    return text + (f" Note: {result.note}." if result.note else "")


def _origin(finding: Finding) -> str:
    return "changed" if finding.changed else f"its own code did not change; it uses {finding.because}"


def _extent(finding: Finding, quote: Callable[[str], str] = str) -> str:
    text = f"{finding.different:,} of {_plural(finding.inputs, 'input')} {'gets' if finding.different == 1 else 'get'} a different answer"
    if finding.condition:
        text += f", all with {quote(finding.condition)}"
    return text


def describe_difference(finding: Finding) -> str:
    """One line for the Evidence Report and for an agent that has to fix the difference."""
    example = finding.examples[0]
    return f"`{finding.path}:{finding.line}` `{example.call}` was `{example.before}`, now `{example.after}`"


def _in_tests(finding: Finding) -> str:
    return ("none of these inputs is in your tests" if not finding.different_in_tests
            else f"{finding.different_in_tests} of these inputs {'is' if finding.different_in_tests == 1 else 'are'} used by your tests")


def _name(item: Finding | Skipped) -> str:
    return f"{item.path}:{item.line} {item.qualname}" if isinstance(item, Finding) else f"{item.path} {item.qualname}"


def render_text(result: XrayResult, colour: bool = False) -> str:
    def style(text: str, **options: object) -> str:
        return click.style(text, **options) if colour else text

    lines = [style(title(result).upper(), fg={"different": "yellow", "same": "green"}.get(result.status, "red"), bold=True),
             summary(result)]
    for finding in result.different[:MAX_LISTED]:
        lines += ["", f"{style('≠', fg='yellow', bold=True)} {style(_name(finding), bold=True)}  ({_origin(finding)})",
                  f"  {_extent(finding)}; {_in_tests(finding)}"]
        for example in finding.examples:
            lines += [f"    {example.call}", "      before  " + style(example.before, fg="red"),
                      "      after   " + style(example.after, fg="green")]
    if len(result.different) > MAX_LISTED:
        lines.append(f"and {len(result.different) - MAX_LISTED} more in the report")
    if result.same:
        lines += ["", "Same answers"]
        lines += [f"  {style('✓', fg='green')} {_name(finding)}  {_plural(finding.inputs, 'input')}" for finding in result.same[:MAX_LISTED]]
        if len(result.same) > MAX_LISTED:
            lines.append(f"  and {len(result.same) - MAX_LISTED} more")
    if result.skipped:
        lines += ["", "Not compared"]
        lines += [f"  ○ {_name(item)}: {item.reason}" for item in result.skipped[:MAX_LISTED]]
        if len(result.skipped) > MAX_LISTED:
            lines.append(f"  and {len(result.skipped) - MAX_LISTED} more")
    return "\n".join([*lines, "", LIMITS])


def render_markdown(result: XrayResult) -> str:
    """A pull request comment."""
    lines = [f"## 🩻 {title(result)}", "", _code(summary(result)) if result.status == "not_checked" else summary(result), ""]
    for finding in result.different[:MAX_LISTED]:
        lines += [f"### {_code(_name(finding))}", "", f"{'Changed' if finding.changed else 'Not in the diff, but affected'}. "
                  f"{_extent(finding, _code)}; {_in_tests(finding)}.", "",
                  "| Call | Before | After |", "|---|---|---|"]
        lines += [f"| {_code(example.call)} | {_code(example.before)} | {_code(example.after)} |" for example in finding.examples]
        lines.append("")
    if result.same:
        lines += [f"**Same answers:** {', '.join(_code(finding.qualname) for finding in result.same[:MAX_LISTED])}", ""]
    if result.skipped:
        lines += ["**Not compared**", "", *(f"- {_code(_name(item))}: {_code(item.reason)}" for item in result.skipped[:MAX_LISTED]), ""]
    return "\n".join([*lines, LIMITS]) + "\n"


def render_html(result: XrayResult, change: str = "") -> str:
    parts: List[str] = [f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{escape(title(result))} · Buzzard X-ray</title><style>{_STYLE}</style></head><body><main>
<header><div class="id">Buzzard X-ray</div><h1>{escape(title(result))}</h1><p>{escape(summary(result))}</p>"""
                        + (f'<p class="soft">The change says: {escape(change)}</p>' if change else "") + "</header>"]
    if result.different:
        parts.append("<h2>Different answers</h2>")
    for finding in result.different:
        rows = "".join(f'<tr><th class="m" scope="row" style="white-space:normal">{escape(example.call)}</th>'
                       f'<td class="bad">{escape(example.before)}</td><td class="good">{escape(example.after)}</td></tr>'
                       for example in finding.examples)
        tag = "Changed" if finding.changed else "Not in the diff, but affected"
        parts.append(f"""<article><span class="tag mid">{tag}</span><div class="t">{escape(_name(finding))}</div>
<p>{escape(_extent(finding))}; {escape(_in_tests(finding))}.</p><div class="scroll"><table><thead><tr><th scope="col">Call</th>
<th scope="col">Before</th><th scope="col">After</th></tr></thead><tbody>{rows}</tbody></table></div></article>""")
    if result.same:
        rows = "".join(f'<tr><th class="m" scope="row">{escape(_name(finding))}</th><td class="good">{_plural(finding.inputs, "input")}</td></tr>'
                       for finding in result.same)
        parts.append('<h2>Same answers</h2><div class="scroll"><table><thead><tr><th scope="col">Function</th>'
                     f'<th scope="col">Tried</th></tr></thead><tbody>{rows}</tbody></table></div>')
    if result.skipped:
        rows = "".join(f'<tr><th class="m" scope="row">{escape(_name(item))}</th><td>{escape(item.reason)}</td></tr>' for item in result.skipped)
        parts.append('<h2>Not compared</h2><div class="scroll"><table><thead><tr><th scope="col">Function</th>'
                     f'<th scope="col">Why</th></tr></thead><tbody>{rows}</tbody></table></div>')
    parts.append(f"""<h2>How this works</h2><p>The project's tests ran once to record which inputs the affected functions really get.
Those inputs, and variations of them, went to the old and the new code. Every difference was repeated in fresh processes. No model took part.</p>
<p>{escape(LIMITS)}</p><footer>Examined in {result.seconds:.0f} s by <a href="https://github.com/balax-24/Buzzard-Code">Buzzard Code</a></footer>
</main></body></html>
""")
    return "".join(parts)


def save_report(result: XrayResult, directory: Path, change: str = "") -> Path:
    """Writes xray.html and xray.json; returns the path of xray.html."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "xray.json").write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    page = directory / "xray.html"
    page.write_text(render_html(result, change), encoding="utf-8")
    return page
