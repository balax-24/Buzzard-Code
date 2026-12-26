# Site design

The site and the HTML case files (`verification/trial_report.py`) share one look, so a shared case file is recognisable. No outside design library was used; the project's violet and terminal look are the starting point, and the plain "one long page per project" structure follows the example the owner chose.

**Idea:** a public record. Solid colour, large condensed type, ruled tables. The visitor sits on the jury and decides a real case.

| Token | Light | Dark | Role |
|---|---|---|---|
| `--bg` | `#f3f3f6` | `#0e0d14` | Page |
| `--card` | `#ffffff` | `#171520` | Tables, code, evidence |
| `--ink` | `#15131d` | `#f0eef6` | Text and heavy rules |
| `--soft` | `#5b5768` | `#a8a3b8` | Secondary text |
| `--line` | `#d9d7e0` | `#2f2b3c` | Borders |
| `--accent` | `#6d28d9` | `#b794ff` | Links and focus |
| `--court` | `#5b21b6` | `#3b1580` | Opening band, primary buttons |
| `--good` / `--bad` / `--mid` | green / red / amber | same roles | Passes / contradicts / disputed. Never decoration |

- **Type:** Archivo (variable width, headings at 75% width, weight 800) and JetBrains Mono for anything a program printed. Both self-hosted under the OFL. Body 17px, line height 1.6, at most 68 characters.
- **Space:** multiples of 4; sections 72 to 128px apart; content 1120px.
- **Shape:** 6px corners, 1px borders, no shadows, no gradients, no glass.
- **Motion:** one moment, the verdict stamp after the visitor decides. Off with reduced motion.
- **Content rule:** results shown on the page come from `buzzard trial --demo`, `buzzard xray --demo` or published runs. No invented numbers, quotes or logos.

Sections: opening and command, the case record, the jury, how a verdict is reached, X-ray, agents, MCP, the agent itself, limits, install.
