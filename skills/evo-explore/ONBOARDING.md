# evo-explore — onboarding

An experimental skill maintained by Snyk's Forward Deployed Engineering team.

Onboarding for the Snyk Evo MCP connector. Run this one first — it shows you what the server exposes and what you can ask it.

| Skill | Run it when | You get |
|---|---|---|
| **evo-explore** | You have the server connected and want to understand its shape | Your own data to look at in the session, and guiding questions to keep prompting with |
| evo-posture-report | You want reporting for a security review, generated where you work | An overview of your AI security posture, covering inventory, issues and risk |

## Where it runs

Everywhere you can use Claude, in one of 2 ways. The conversation is the same
either way; only how it reads your tenant differs, and the skill picks for you.

| You're in | It reads your tenant with | You need |
|---|---|---|
| Claude Code, Cursor or Codex | A bundled script, `explore.py`. Faster, and uses far fewer tokens | Python 3.8 or later (`python3 --version`). Nothing else to install |
| Claude Desktop, Cowork or claude.ai | The Evo MCP connector | The connector added (below) |

If you're in Claude Code, Cursor or Codex and also have the connector, it uses
the script, and falls back to the connector if the script can't sign in.

## Install the skill

```bash
git clone https://github.com/snyk-labs/evo-skills.git ~/src/evo-skills   # once
```

```bash
ln -s ~/src/evo-skills/skills/evo-explore ~/.claude/skills/evo-explore
```

Symlink rather than copy, so `git pull` keeps it current. The skill is 5
files: `SKILL.md`, `explore.py`, `SAMPLES.md`, this file and the changelog.

## Signing in with the script

The first run opens your browser at Evo's sign-in page. Sign in as yourself;
the script reads with your identity and your permissions, nothing more.

It keeps a **refresh token** so later runs don't ask again, in
`~/.config/evo-explore/token-<region>.json`, readable only by you. It is
separate from `evo-posture-report`'s login, so each skill signs in once. Ask
it not to store a login and it signs in every time; ask it to log out and it
deletes the token. The token never appears on screen, in the agent's context,
or in any output.

## Install the Evo MCP server (for Claude Desktop, Cowork and claude.ai)

Remote-hosted. Nothing runs on your machine, and no administrator is needed for
this part. In Claude Desktop or claude.ai, add it as a custom connector with
the endpoint for your region (below). For Claude Code:

```bash
claude mcp add --scope user --transport http evo https://evo.snyk.io/mcp/
```

```bash
claude mcp login evo
```

Login opens a browser. The connector runs as you, with your identity and your
permissions. Cursor and Codex are also supported: Cursor takes
`{"mcpServers":{"Evo MCP":{"url":"https://evo.snyk.io/mcp"}}}`, Codex takes the
HTTP transport in `~/.codex/config.toml` followed by `codex mcp login evo`.

**Use your region's endpoint.** The wrong one authenticates against nothing.
The script takes the same choice as `--region us-02`, `au` or `eu`; just tell
the agent your region.

| Region | Endpoint |
|---|---|
| Default, SNYK-US-01 | `https://evo.snyk.io/mcp` |
| SNYK-US-02 | `https://evo.us.snyk.io/mcp` |
| SNYK-AU-01 | `https://evo.au.snyk.io/mcp` |
| SNYK-EU-01 | `https://evo.eu.snyk.io/mcp` |

## Getting access — this part needs other people

Signing in and being able to read anything are 2 different things, cleared by
2 different people.

**Evo enabled for your Tenant.** Contact your Snyk account team. A Tenant Admin
cannot do this.

**An Evo role.** A Tenant Admin assigns it at **Tenant → Members** in
app.snyk.io. Joining a tenant gives you Tenant Member, which has no Evo access.

| Tenant role | What you can read |
|---|---|
| Tenant Admin | Everything |
| Tenant Member with Evo access | Everything |
| Tenant Viewer with Evo access | Everything |
| Tenant Viewer | Read-only, and only the Organizations you belong to |
| Tenant Member | Nothing |

Ask for the narrowest role that covers what you need. Tenant Viewer covers
Code-discovered assets — models, datasets, repositories — which for many
estates is most of what there is. Machine-discovered assets and offensive
security carry no Organization and are invisible below full tenant access.

You do not need to sort this out in advance. Run the skill and it names the
gate that is blocking and who clears it.

## What it does with your data

Read-only. It calls no write tool and never touches `create_policy` or
`update_policy`; the script refuses any tool outside its read-only list. It
publishes nothing.

- **With the connector**, it stores nothing. Everything stays in the session.
- **With the script**, it stores 2 things, both readable only by you: the
  refresh token above, and the latest results it fetched, in `~/evo-explore/`.
  Those files contain your tenant's asset, repository, machine and policy
  names. The agent reads them to answer you. Delete the folder whenever you
  like.

If you want something to send to someone, that is `evo-posture-report`, and its
onboarding sets out exactly what the published artifact contains.

## First run

Ask for it by name, or with "show me around", "what's in our Evo tenant", "what
can I ask this thing".

It starts with "Let me take a look at your Evo tenant", runs under 10 queries,
and then shows a short menu: each kind of data in your tenant, one number that
says what it counts, and a couple of questions you could ask about it. You pick
an area, or ask for all of it.

Each deep dive shows a few real rows from your tenant first, then explains what
the columns mean using those rows, then suggests what to ask next. Everything
is in plain language. At the end of a dive it can give you prompts to ask
about that area yourself. The raw MCP queries (JSON) are there if you ask for
them, marked as advanced, for scripting or checking how a number was produced.

## If your tenant is nearly empty

That is the expected case for a new Evo customer and the skill handles it
directly. Rather than a screen of zeros it tells you what each source would
populate and what turning it on involves, in the order that yields the most for
the least. It can also show you what the data looks like using invented sample
rows, clearly labelled as not yours.
