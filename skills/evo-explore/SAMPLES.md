# evo-explore — sample data

Example rows to show when the reader's tenant has **no data** in an area, so a
field explanation always has something concrete beside it.

**Every row here is invented.** The table layouts, column meanings and the
contrasts they teach match what Evo returns; the names and numbers come from
no real tenant. Model and vendor names are public products, used only so the
rows read naturally. Their scores here are made up and say nothing about those
models.

**Rules for using this file**

- Use it only when the reader's own tenant has no rows for that area. If they
  have even 1 real row, show their row instead.
- Label it every time, above the table: *"Sample data, invented to show what
  this looks like. Not yours."* Never mix sample rows and real rows in one
  table.
- Never quote a sample number as if it described the reader's estate, and
  never derive a suggested question from it.
- Show the plain-language table. The "Advanced (raw MCP query)" line under
  each block is only for a reader who asks for the raw query.

---

## AI models

Places in code that refer to a model. Each score runs 0 to 1000, and higher
means riskier. Evo defines no "high" cutoff. A dash means "not assessed", which
is not the same as 0.

| Model | Vendor | Writing insecure code | Leaking credentials | Running attacker commands | Exposing sensitive data |
|---|---|---|---|---|---|
| gpt-4o | OpenAI | 512 | 288 | 0 | 610 |
| gpt-4o-mini | OpenAI | 468 | 190 | 0 | 455 |
| gemini-1.5-pro | Google | 377 | 102 | 61 | 330 |
| claude-3-5-haiku | Anthropic | 240 | 35 | 0 | 198 |
| Llama-3.1-8B-Instruct | Meta | 555 | — | — | — |
| stable-diffusion-xl | Stability AI | — | — | — | — |

What to point out: gpt-4o scores 0 for running attacker commands, which is a
measurement. stable-diffusion-xl has no scores at all, which means Evo hasn't
assessed it, not that it is safe. Llama is assessed on one category only.

Advanced (raw MCP query): `query_assets`, `asset_type = model`, fields
`risk_v2_code_generation`, `risk_v2_credentials_secrets`,
`risk_v2_remote_code_execution`, `risk_v2_sensitive_data`, `riskdb_vendor_name`.

## Skills

Instruction packages that coding agents load. Evo scans each skill for problems
and gives a 0 to 1000 score per check.

| Skill | Where it was found | Leaked-secret check | Hidden-characters check | Malicious-code check |
|---|---|---|---|---|
| ticket-triage | Installed on a developer machine | 600 | — | — |
| db-migrate | Installed on a developer machine | 600 | — | — |
| release-notes | Installed on a developer machine | — | — | — |
| code-review | Installed on a developer machine | — | 0 | — |
| test-runner | Found in a repository | — | — | — |

The files inside a skill are listed separately, one row per file:

| Skill | File inside it |
|---|---|
| ticket-triage | SKILL.md |
| ticket-triage | references/labels.md |
| code-review | SKILL.md |
| code-review | scripts/diff.py |

What to point out: the scores and any issues belong to the skill (first
table), not to the files (second table). When a tenant's skill files all come
from machine scans and none from repositories, say so, and say that the reason
is **not confirmed** rather than guessing.

Advanced (raw MCP query): `query_assets`, `asset_type = skill`, fields
`agent_scan_secret_detection_score`, `agent_scan_hidden_unicode_score`,
`agent_scan_malicious_code_score`, `source`. Files come from
`query_related_assets` with `source_asset_type = skill`,
`target_asset_type = skill-file`.

## MCP servers

Servers that give coding agents tools. One row per server, totalled across
every machine it was seen on.

| Server | On the approved list? | Seen running? | Machines | Calls, last 7 days | Blocked, last 7 days | Open issues |
|---|---|---|---|---|---|---|
| browser-tools | No | Yes | 2 | 140 | 0 | 0 |
| 3b9e…07d2 (an ID, not a name) | No | Yes | 1 | 57 | 0 | 0 |
| issue-tracker | Yes | Yes | 3 | 22 | 2 | 0 |
| docs-search | No | Yes | 1 | 6 | 0 | 0 |
| docs-search | No | Yes | 1 | 6 | 0 | 0 |
| local-files | No | No | 1 | 0 | 0 | 1 |

What to point out: 2 rows share the name docs-search and are different
servers, so a name is not a unique key. Some servers report an ID instead of a
name. local-files is installed on a machine but has never been seen running;
"Machines" counts both, so only "Seen running?" shows a server executed.

Advanced (raw MCP query): `query_assets` with `catalogue: mcp_servers`, fields `name`,
`server_id`, `approved`, `agent_guard_seen`, `machine_count`,
`agent_guard_called_count_7d`, `agent_guard_blocked_count_7d`, `total_issues`.

## Developer machines

Machines where Evo's scanner has run. What Evo found on each:

| Machine | MCP servers | Skills | Skill files |
|---|---|---|---|
| dev-workstation-02 | 6 | 9 | 31 |
| dev-laptop-01 | 12 | — | — |
| build-agent-01 | 3 | — | — |
| dev-laptop-03 | — | — | — |

What to point out: one machine holds every skill here. dev-laptop-03 was
scanned but has no servers or skills recorded. Evo knows only the machines
that were scanned, not the whole fleet, and has no owner field for a machine.

Advanced (raw MCP query): `query_related_assets`, `source_asset_type = user-machine`,
grouped by `source_asset_name` and `target_asset_type`.

## Policies and issues

A policy is a rule. An issue is one asset breaking one rule. Each rule works in
one of 2 ways:

| Rule | Made by | Fires when | How it fires | Severity |
|---|---|---|---|---|
| Decision override | Built-in Snyk rule | A model scores 500 or more on "decision override" | Crossed a risk score | high |
| Secret detected in skills | Built-in Snyk rule | A skill scores 600 or more on the leaked-secret check | Crossed a risk score | high |
| Unapproved model vendor | Rule your team wrote | A model has a vendor that is not OpenAI, Anthropic | Matched a name or vendor | high |

Issues those rules raised:

| Rule | Asset | Severity |
|---|---|---|
| Decision override | gpt-4o | high |
| Secret detected in skills | ticket-triage | high |
| Secret detected in skills | db-migrate | high |
| Unapproved model vendor | gemini-1.5-pro | high |
| Unapproved model vendor | stable-diffusion-xl | high |

What to point out: the 2 skills scoring 600 in the Skills table are exactly
the 2 that raise "Secret detected in skills". That links a score to a rule to
an issue. The custom rule gives "high" to a vendor match with no measurement
behind it, including stable-diffusion-xl, which has no scores at all.

Advanced (raw MCP query): rules from `query_policies` (ungrouped rows return
`condition.clauses[]`, `severity`, `user_defined`). Issues from `query_issues`,
fields `policy_name`, `asset_name`, `severity`, `policy_user_defined`.

## AI pentesting

No sample rows. Describe the area in words only: Evo attacks a target you
define, and each run produces findings. Do not invent example rows.
