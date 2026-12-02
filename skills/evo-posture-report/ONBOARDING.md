# evo-posture-report — onboarding

An experimental skill maintained by Snyk's Forward Deployed Engineering team.

## Install the skill

```bash
git clone https://github.com/snyk-labs/evo-skills.git ~/src/evo-skills   # once
ln -s ~/src/evo-skills/skills/evo-posture-report ~/.claude/skills/evo-posture-report
```

## Install the Evo MCP server

Remote-hosted — nothing runs on your machine, and no administrator is needed
for this part.

```bash
claude mcp add --scope user --transport http evo https://evo.snyk.io/mcp/
```

```bash
claude mcp login evo
```

Login opens a browser. The connector runs as you, with your identity and your
permissions. Cursor and Codex are also supported; Cursor takes
`{"mcpServers":{"Evo MCP":{"url":"https://evo.snyk.io/mcp"}}}` and Codex takes
the HTTP transport in `~/.codex/config.toml` followed by `codex mcp login evo`.

**Use your region's endpoint.** The wrong one authenticates against nothing.

| Region | Endpoint |
|---|---|
| Default, SNYK-US-01 | `https://evo.snyk.io/mcp` |
| SNYK-US-02 | `https://evo.us.snyk.io/mcp` |
| SNYK-AU-01 | `https://evo.au.snyk.io/mcp` |
| SNYK-EU-01 | `https://evo.eu.snyk.io/mcp` |

## Get the access — this part needs other people

Installing the connector and being able to read anything are 2 different
things, cleared by 2 different people.

**Evo enabled for your Tenant.** Contact your Snyk account team. A Tenant Admin
cannot do this.

**An Evo role.** A Tenant Admin assigns it at **Tenant → Members** in
app.snyk.io. Joining a tenant gives you Tenant Member, which has no Evo access
at all.

| Tenant role | What the report can cover |
|---|---|
| Tenant Admin | Everything |
| Tenant Member with Evo access | Everything |
| Tenant Viewer with Evo access | Everything |
| Tenant Viewer | Read-only, and only the Organizations you belong to |
| Tenant Member | Nothing |

**Tenant Viewer is the one to watch.** Machine-discovered assets and offensive
security targets carry no Organization, so an Organization-scoped reader cannot
see them at all and the Machines, Skills and MCP tabs come back empty. That is
an access limit, not an empty estate, and the skill says which. If you need
those surfaces, ask for *Tenant Viewer with Evo access* or *Tenant Member with
Evo access*. Evo caches Organization access for 1 minute, so wait a minute
after a role change before re-running.

You do not have to sort any of this out in advance. Run the skill and it names
the gate that is blocking and who clears it.

## What leaves your environment

The skill reads through the connector with your own credentials and calls only
read-only tools. It never writes to Evo and never calls `create_policy` or
`update_policy`.

The **artifact** is the thing that leaves. It is published to claude.ai,
private to you by default, and it contains real tenant contents:

| In the report | Example |
|---|---|
| Repository names and URLs | `github.com/your-org/your-repo` |
| Machine identifiers | asset tags for enrolled developer machines |
| Asset names | models, skills, MCP servers, tools |
| Policy names, descriptions, remediation advice | as written in your tenant |
| Policy editors' names | **suppressed by default** — ask for them if you want them |

Each run also stores its figures alongside the artifact so the next run can
diff. Those stored readings persist and are readable by anyone the artifact is
shared with.

Treat a published report as you would any inventory export.

## Choosing an access level

Ask for the narrowest role that covers what you need to see, not the broadest.
Organization-scoped access (Tenant Viewer) covers Code-discovered assets —
models, datasets, repositories — and for many estates that is most of the
report. Full tenant access adds machine-discovered assets and offensive
security, which carry no Organization and are invisible below it.

The skill tells you which surfaces your access reaches and stamps the level
into the report. Escalate when you need the coverage, not to make the report
look complete.

## First run

Ask for it by name, or with "run the posture report", "report on our Evo data",
"what does our AI estate look like".

Expect 35 to 40 queries, batched into a handful of rounds, and one published
report back. A few minutes.

## What you get

An overview of your AI security posture in Evo, covering inventory, issues and
risk across machines, models, skills, MCP servers and policies. Sortable tables
with severity in every view, plus findings computed across views: policy
contradictions, scored assets sitting below every trigger, evidence mismatches
and coverage splits.

Machines sits second because it sets the denominator. Component inventory comes
from Secure Agent Supply Chain scans, so the Skills and MCP counts describe the
scanned part of the fleet rather than the fleet.

The report keeps no history between runs. It stamps the date it was read and
shows what arrived in the last 7 days, which needs no stored history. It
claims no trend: Evo records no closure event, so a diff built on half the
movement would mislead.

The page carries no live connection. Every figure is read at run time and baked
in, so the link shows the same numbers to everyone who opens it. Re-run the
skill for a fresh read.

## Sharing

The report contains real tenant contents: asset names, machine identifiers,
policy names, and **the names of the people who last edited each custom
policy**, which sits beside policy age because the 2 together are what settle a
contradiction between 2 policies. Treat a published artifact as you would any inventory export, and
check before sharing outside the team that generated it.
