# Changelog — evo-posture-report

## 0.9.2 — 2026-09-25

Closes the three places the spec left a run free to differ from the last one.

- **No footer.** The page ends with the last tab panel. Every clause the footer
  carried is already on the page: the connector in the Onboarding section, the
  read date in the header, and both severity scales in the column headers that
  use them.
- **The header is a brand mark, the title and the read date.** Access level,
  Organization, open issue count and runtime window came out of it; each is
  stated where it belongs, and a header tag repeating one is the same
  duplication as a note under a heading.
- **"Risk-scored" is pinned** to *scored on at least one of the 15 L2
  dimensions*, with a 3-step procedure to compute it. Two runs against one
  tenant had reported 54 and 60 for the same estate, each reading a different
  dimension's marginal as if it were the total. The correct figure for that
  estate is 61.
- **Palette and type are fixed, not chosen per run** — the Snyk purple accent
  `#6F00DD`, the full light and dark token table, and Geist with Geist Mono
  from Google Fonts. Two runs had produced two different-looking documents
  from one tenant. Also records the `@import`-inside-`<style>` bug that
  silently dropped the monospace face.

## 0.9.1 — 2026-09-25

- **Findings render as cells, not sentences.** F1–F12b were being printed as a
  line of prose under the section heading they belonged to, one line above the
  table that already showed the same figure. A finding is now a row, a column
  or a pill inside that table; where it has no cell to live in, the fix is to
  add the column, not to write the sentence.
- **Explanatory prose is off by default.** A heading is followed by its table.
  A note is admissible only where no column can carry the fact, which in
  practice is four warnings: a null that would read as a zero, two scales a
  reader would otherwise compare, a key that is not unique, and a denominator
  two tables count differently. Restating a share, a total or a largest bucket
  in prose is now named as this report's most common failure.
- **Readiness is renamed Onboarding**, same position and same content — the
  first section of the Overview, never its own tab.

## 0.9.0 — 2026-09-25

Pre-release. Goes to 1.0.0 when it is published somewhere public.

Reads an Evo tenant through the Snyk Evo MCP connector and publishes a posture
report as a Claude artifact: overview, machines, models, skills, MCP servers
and policies. Readiness is a section on the overview.

- **Preflight.** Detects which of 6 gates is blocking — Evo not enabled for the
  tenant, MCP server not added, wrong regional endpoint, no Evo role,
  Organization-scoped access, or a capability not deployed — and names who can
  clear each. Asks the operator nothing.
- **The estate shape builds the query plan.** A surface with nothing in it is
  not queried, and the report says what was skipped and why.
- **Independent queries run in one batch** — 4 or 5 rounds rather than one
  call per turn, which is what run cost scales with. Score distributions are
  read one index at a time, so every coverage figure is read off the response
  instead of reconstructed from a cross-product. The font is published as a
  supporting file rather than inlined as base64, which was 68% of the page for
  no visible difference.
- **Readiness leads the report.** What is connected, what is not, what each
  absence costs, and the access level the run was made at.
- **Findings and issues are rendered as 2 layers** on every asset tab, with the
  gap between them shown. A finding is a scored observation; an issue is a
  policy violation, which is where severity attaches.
- **Findings are computed from firing rules**, not written. Section headings
  are structural, so they hold for any tenant.
- **Read-only.** Calls no write tool. Tenant-controlled strings are escaped
  before rendering and are never treated as instructions. Policy editors' names
  are suppressed by default.
- **No stored history.** The report is a dated snapshot. It shows what arrived
  in the last 7 days, which needs no history, and claims no trend.
