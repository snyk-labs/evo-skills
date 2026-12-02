# Changelog — evo-explore

## 0.11.0 — 2026-09-30

Pre-release. Adds a script mode alongside the connector.

- **Bundled script for terminals.** `explore.py` (Python 3.8+, standard
  library only) signs in through the browser, runs the skill's fixed read-only
  queries and returns compact results. In Claude Code, Cursor and Codex the
  skill uses it by default, which keeps the connector's tool and schema
  definitions out of the context. Commands: `shape` for the menu, `dive
  <area>` for example rows, `ask` for one follow-up query, `schema` for a
  compact field list, `logout`.
- **Connector mode unchanged.** Claude Desktop, Cowork and claude.ai use the
  Evo MCP connector exactly as in 0.10.0. If the script fails and the
  connector is present, the skill falls back to it. The script never
  runs in a sandboxed or remote shell.
- **Query discipline in code.** `get_query_schema` before each catalogue,
  unavailable fields dropped rather than substituted, exact asset-type
  matches, every page read, and transient errors retried. The menu's asset
  and issue counts are reconciled against scalar totals.
- **Issue split read from conditions, in both modes.** Every rule is
  classified by its condition clauses, so "crossed a risk score" and "matched
  a name or vendor" no longer approximate from `policy_user_defined`.
- **Empty tenant told apart from an access gate.** No assets and no rules
  fails with the gate and who clears it; rules with no assets shows the Setup
  menu.
- **Only counts on the terminal.** Tenant-written text, including server error
  text that may echo it, goes to user-only files in `~/evo-explore/`. The
  refresh token is stored separately from `evo-posture-report`'s, in
  `~/.config/evo-explore/`.
- **Severity explained as the rule's, not the score's.** The Policies dive
  says an issue takes its rule's severity, that no issue does not mean a low
  score, and reads thresholds from the tenant's own rules. Models never get
  severity words, and score bands join "What has no answer".
- **Invented sample data.** `SAMPLES.md` and the example menu no longer carry
  figures from a real tenant.
- **Offline checks.** `--record` saves a live run and `--fixture` replays it
  without a network.

## 0.10.0 — 2026-09-29

Pre-release. Reworks the first run from a report into a conversation.

- **Menu first, not a data dump.** Opens with "Let me take a look at your Evo
  tenant", queries silently, then shows a menu of the areas present — AI
  models, skills, MCP servers and tools, developer machines, repositories,
  policies and issues, AI pentesting — each with a plain description, a
  headline number that says what it counts, and suggested questions drawn from
  the tenant. Ends by asking what to dive into, or all of it.
- **Examples before definitions.** Each dive shows 3 to 5 real rows first and
  explains the fields using those rows. Empty areas fall back to labelled
  sample rows from a demo tenant (new `SAMPLES.md`, names anonymized).
- **Plain language by default.** A translation table replaces field names,
  asset-type slugs and catalogue names on every screen. Breakdowns are written
  as full sentences ("27 found in repositories and 13 installed on machines"),
  never "27 Code, 13 Machines".
- **Prompts, not JSON.** The end-of-dive offer gives plain-language prompts
  to ask yourself. Raw MCP queries are shown only on request, labelled as
  advanced use for scripting, integrations or checking a figure.
- **Clearer asset explanations.** Skills, skill files, MCP servers and
  machines are explained in reader terms. Lopsided sources are called out;
  why skill files appear only from machine scans is stated as unconfirmed.
- **Query discipline additions.** `ILIKE_ANY` matches substrings, so use `=`
  or `IN` for asset types. Retry once on a 503 and never render a failed query
  as an empty area. Built-in policies were confirmed to use score thresholds,
  and the issue split now reads `condition.clauses[]`.

## 0.9.0 — 2026-09-25

Pre-release. Goes to 1.0.0 when it is published somewhere public.

First contact with the Snyk Evo MCP connector.

- **Preflight.** Detects which of 5 gates is blocking — Evo not enabled, MCP
  server not added, wrong regional endpoint, no Evo role, or
  Organization-scoped access — and names who clears each. Asks nothing.
- **Three screens, chosen from the data.** Setup when nothing is connected,
  Partial when a surface is missing, Estate when everything reports. The first
  two matter most: the person most likely to run an introduction is the one who
  just turned Evo on.
- **Never a bare count.** Every number carries what it counts. `298 models` is
  model references found in code, not models in use, and the reader forming
  that impression in the first 30 seconds is the thing this skill exists to
  prevent.
- **Severity is always split by mechanism** — measured score against matched
  name or vendor. A critical raised by a vendor rule is a configuration choice,
  not an exploitable finding.
- **Suggested questions are derived from the tenant**, never a static list, and
  are phrased as mechanism rather than verdict.
- **Names what has no answer** — ownership, change history, exploitability,
  MTTR, SLA compliance, closure rate, runtime beyond 7 days — because the first
  questions a security engineer asks are often in that set.
- **Read-only.** Calls no write tool, stores nothing, publishes nothing.
