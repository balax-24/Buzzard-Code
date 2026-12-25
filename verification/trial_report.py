"""
Renders a trial (trial.py) as terminal text and as a self-contained HTML case file.

The case file has no scripts and loads nothing from the network, so it can be attached to a pull
request or shared as it is. Every value that comes from a repository or an agent is escaped. It
names files, tests and failure messages, but contains no source code; patches are saved beside it.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from html import escape
from pathlib import Path
from typing import List, Tuple

import click

from verification.trial import ORIGINAL_TESTS, Contestant, TrialResult

MAX_LISTED = 25
_VERDICTS = {"winner": "Winner", "hung_jury": "Hung jury", "no_winner": "No winner"}
_RULINGS = {
    "upheld": "Upheld: most solutions satisfy this test",
    "disputed": "Disputed: the solutions are evenly split",
    "overruled": "Overruled: most solutions contradict this test",
}


def verdict_title(result: TrialResult) -> str:
    title = _VERDICTS[result.verdict]
    return f"{title}: {result.winner}" if result.winner else title


def _tally(result: TrialResult, witness: str, accused: str) -> Tuple[int, int, int]:
    """(agrees, contradicts, not comparable) for one witness and one solution."""
    counts = Counter(answer.outcome for answer in result.answers
                     if answer.witness == witness and answer.accused == accused)
    return counts["agrees"], counts["contradicts"], counts["not_comparable"]


def _tally_text(tally: Tuple[int, int, int]) -> str:
    agrees, contradicts, skipped = tally
    if not agrees + contradicts:
        return "not comparable" if skipped else "no tests"
    return f"{agrees}/{agrees + contradicts} pass" + (f", {skipped} not comparable" if skipped else "")


def _short(message: str, limit: int = 160) -> str:
    line = " ".join(message.split())
    return line if len(line) <= limit else line[:limit - 1] + "…"


def _test_name(test: str) -> str:
    return re.sub(r"::", " › ", test)


def _standing(contestant: Contestant) -> str:
    return "cleared" if contestant.cleared else "; ".join(contestant.charges)


def render_text(result: TrialResult) -> str:
    lines = [verdict_title(result).upper(), result.reason, ""]
    width = max(len(contestant.name) for contestant in result.contestants)
    for contestant in result.contestants:
        mark = "✓" if contestant.cleared else "✕"
        lines.append(f"{mark} {contestant.name:<{width}}  {_standing(contestant)}")
        if contestant.changed_files:
            coverage = "" if contestant.coverage_percent is None else f", {contestant.coverage_percent}% of changed lines tested"
            lines.append(f"  {'':<{width}}  {contestant.changed_lines} changed lines, "
                         f"{contestant.proving_tests} new proving test{'' if contestant.proving_tests == 1 else 's'}{coverage}")
    if result.cross_examined:
        lines += ["", "Cross-examination (tests down, solutions across)"]
        accused = [contestant.name for contestant in result.contestants if contestant.changed_files]
        for witness in [ORIGINAL_TESTS, *accused]:
            cells = [f"{name}: {_tally_text(_tally(result, witness, name))}" for name in accused if name != witness]
            lines.append(f"  {witness} → " + " | ".join(cells))
    else:
        lines += ["", f"Not cross-examined: {result.cross_examination_note or 'fewer than two solutions changed anything'}."]
    if result.contradictions:
        lines += ["", "Where they disagree"]
        for item in result.contradictions[:MAX_LISTED]:
            lines.append(f"  [{item.ruling}] {_test_name(item.test)} (from {item.witness})")
            lines.append(f"      fails on {', '.join(item.contradicted_by)}: {_short(item.message) or 'no message'}")
        if len(result.contradictions) > MAX_LISTED:
            lines.append(f"  and {len(result.contradictions) - MAX_LISTED} more in the case file")
    return "\n".join(lines)


_LINE_COLOURS = (
    (re.compile(r"^✓"), "green"), (re.compile(r"^✕"), "red"), (re.compile(r"^  \[disputed\]"), "yellow"),
    (re.compile(r"^  \[upheld\]"), "red"), (re.compile(r"^  \[overruled\]"), "bright_black"),
)


def render_terminal(result: TrialResult) -> str:
    """`render_text` with colours; click removes them when the output is not a terminal."""
    first, *rest = render_text(result).split("\n")
    verdict = {"winner": "green", "hung_jury": "yellow"}.get(result.verdict, "red")
    lines = [click.style(first, fg=verdict, bold=True)]
    for line in rest:
        colour = next((colour for pattern, colour in _LINE_COLOURS if pattern.match(line)), None)
        lines.append(click.style(line, fg=colour) if colour else line)
    return "\n".join(lines)


def _code(text: str) -> str:
    """Repository text as Markdown code, so it cannot add markup, links or mentions to a comment."""
    return f"`{_short(text).replace('`', chr(39)).replace('|', '¦') or ' '}`"


def render_markdown(result: TrialResult) -> str:
    """A pull request comment."""
    rows = [f"| {_code(item.name)} | {'✅ cleared' if item.cleared else '❌ ' + _code(_standing(item))} "
            f"| {item.proving_tests} | {item.changed_lines} |" for item in result.contestants]
    title = _VERDICTS[result.verdict] + (f": {_code(result.winner)}" if result.winner else "")
    body = [f"## ⚖️ {title}", "", _code(result.reason), "",
            "| Solution | Finding | New proving tests | Changed lines |", "|---|---|---|---|", *rows, ""]
    if result.contradictions:
        body += ["### Where they disagree", ""]
        for item in result.contradictions[:MAX_LISTED]:
            body += [f"- **{item.ruling.capitalize()}:** {_code(_test_name(item.test))} from {_code(item.witness)} "
                     f"fails on {', '.join(map(_code, item.contradicted_by))}: {_code(item.message or 'no message')}"]
        if len(result.contradictions) > MAX_LISTED:
            body.append(f"- and {len(result.contradictions) - MAX_LISTED} more")
        body.append("")
    if not result.cross_examined:
        note = result.cross_examination_note or "fewer than two solutions changed anything"
        body += [f"Not cross-examined: {_code(note)}", ""]
    body.append("Each solution's tests ran against every other solution. A fixed rule decided; no model judged. "
                "Agreement is evidence, not proof.")
    return "\n".join(body) + "\n"


_STYLE = """
:root{color-scheme:light dark;--bg:#f3f3f6;--card:#fff;--ink:#15131d;--soft:#5b5768;--line:#d9d7e0;--accent:#6d28d9;
--good:#0b6b46;--goodbg:#ddf2e8;--bad:#b3202c;--badbg:#fbe3e4;--mid:#805400;--midbg:#faedcf}
@media(prefers-color-scheme:dark){:root{--bg:#0e0d14;--card:#171520;--ink:#f0eef6;--soft:#a8a3b8;--line:#2f2b3c;
--accent:#b794ff;--good:#6fd6a8;--goodbg:#12352a;--bad:#ff9a9f;--badbg:#431c22;--mid:#f0c465;--midbg:#3a2d10}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,"Segoe UI",sans-serif}
main{max-width:1040px;margin:0 auto;padding:40px 20px 64px}code,td,th.m,.t{font-family:ui-monospace,"Cascadia Code",Consolas,monospace;font-variant-ligatures:none}th.m{white-space:nowrap}
header{border-bottom:3px solid var(--ink);padding-bottom:24px}.id{font-size:14px;color:var(--soft)}
h1{font-size:clamp(34px,7vw,64px);line-height:1.02;letter-spacing:-.03em;margin:12px 0;overflow-wrap:anywhere}
h2{font-size:22px;margin:44px 0 14px}p{max-width:70ch;margin:8px 0}.soft{color:var(--soft)}
.scroll{overflow-x:auto;border:1px solid var(--line);border-radius:6px;background:var(--card)}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{padding:11px 14px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child>*{border-bottom:0}.good{color:var(--good);background:var(--goodbg)}.bad{color:var(--bad);background:var(--badbg)}
.mid{color:var(--mid);background:var(--midbg)}.tag{padding:2px 8px;border-radius:4px;font-size:13px;font-weight:600;white-space:nowrap}
article{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:16px;margin:12px 0}
.t{overflow-wrap:anywhere;font-weight:600;margin:10px 0}pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:10px 0 0;font-size:13px}
footer{margin-top:48px;border-top:1px solid var(--line);padding-top:16px;font-size:14px;color:var(--soft)}a{color:var(--accent)}
"""


def render_html(result: TrialResult) -> str:
    accused = [contestant for contestant in result.contestants if contestant.changed_files]
    standing = "".join(
        f'<tr><th class="m" scope="row">{escape(item.name)}</th>'
        f'<td class="{"good" if item.cleared else "bad"}">{escape(_standing(item))}</td>'
        f'<td>{"passed" if item.gate_passed else "rejected" if item.changed_files else "not run"}</td>'
        f"<td>{item.proving_tests}</td>"
        f'<td>{"not measured" if item.coverage_percent is None else f"{item.coverage_percent}%"}</td>'
        f"<td>{item.changed_lines}</td></tr>"
        for item in result.contestants)
    parts = [f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{escape(verdict_title(result))} · Buzzard trial</title><style>{_STYLE}</style></head><body><main>
<header><div class="id">Buzzard case file {escape(result.trial_id)}</div><h1>{escape(verdict_title(result))}</h1>
<p>{escape(result.reason)}</p><p class="soft">Task: {escape(result.task)}</p></header>
<h2>The solutions</h2><div class="scroll"><table><thead><tr><th>Solution</th><th>Finding</th><th>Gate</th>
<th>New proving tests</th><th>Changed lines tested</th><th>Changed lines</th></tr></thead><tbody>{standing}</tbody></table></div>"""]
    if result.cross_examined:
        head = "".join(f'<th class="m" scope="col">{escape(item.name)}</th>' for item in accused)
        rows = []
        for witness in [ORIGINAL_TESTS, *(item.name for item in accused)]:
            cells = []
            for item in accused:
                if item.name == witness:
                    cells.append('<td class="soft">own tests</td>')
                    continue
                tally = _tally(result, witness, item.name)
                style = "bad" if tally[1] else "good" if tally[0] else "soft"
                cells.append(f'<td class="{style}">{escape(_tally_text(tally))}</td>')
            rows.append(f'<tr><th class="m" scope="row">{escape(witness)}</th>{"".join(cells)}</tr>')
        parts.append(f"""<h2>Cross-examination</h2><p class="soft">Each row is a set of tests. Each column is the code they ran against.</p>
<div class="scroll"><table><thead><tr><th scope="col">Tests from</th>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>""")
    else:
        note = result.cross_examination_note or "fewer than two solutions changed anything"
        parts.append(f"<h2>Cross-examination</h2><p>Not run: {escape(note)}. Only the completion gate decided.</p>")
    if result.contradictions:
        parts.append("<h2>Where they disagree</h2>")
        for item in result.contradictions[:MAX_LISTED]:
            style = {"upheld": "bad", "disputed": "mid", "overruled": "good"}[item.ruling]
            parts.append(
                f'<article><span class="tag {style}">{escape(_RULINGS[item.ruling])}</span>'
                f'<div class="t">{escape(_test_name(item.test))}</div>'
                f"<div>From <code>{escape(item.witness)}</code>. Fails on "
                f"<code>{escape(', '.join(item.contradicted_by))}</code>.</div>"
                f"<pre>{escape(item.message or 'no message')}</pre></article>")
        if len(result.contradictions) > MAX_LISTED:
            parts.append(f"<p>{len(result.contradictions) - MAX_LISTED} more are listed in case.json.</p>")
    weakened: List[str] = [f"<li><code>{escape(item.name)}</code>: {escape(finding['path'])}: {escape(finding['detail'].replace('`', ''))}</li>"
                           for item in result.contestants for finding in item.weakened_tests]
    if weakened:
        parts.append(f"<h2>Changes to existing tests</h2><ul>{''.join(weakened)}</ul>")
    parts.append(f"""<h2>How this was decided</h2><p>The completion gate ran the project's tests on each solution. The original
tests, and each solution's own tests, then ran against the other solutions. A fixed rule weighed the results; no model judged.</p>
<p>Agreement is evidence, not proof: solutions can share the same mistake, and tests check only what they describe.</p>
<footer>Judged in {result.seconds:.0f} s on base {escape(result.base[:10])} by
<a href="https://github.com/balax-24/Buzzard-Code">Buzzard Code</a></footer></main></body></html>
""")
    return "".join(parts)


def save_case(result: TrialResult, directory: Path) -> Path:
    """Writes case.html, case.json and one patch per solution; returns the path of case.html."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "case.json").write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    for index, (name, patch) in enumerate(result.patches.items(), 1):
        safe = re.sub(r"[^\w.-]+", "-", name).strip(".-") or "solution"
        (directory / f"{index}-{safe}.patch").write_bytes(patch)
    page = directory / "case.html"
    page.write_text(render_html(result), encoding="utf-8")
    return page
