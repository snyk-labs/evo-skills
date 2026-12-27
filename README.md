# Snyk Evo Skills

A curated collection of [Agent Skills](https://agentskills.io) that help AI coding agents (Cursor, Claude Code, Codex, and others) use Snyk Evo.

An agent that opens this repository reads [AGENTS.md](AGENTS.md) first, then the skill it names. [AGENTS.md](AGENTS.md) points at the scan procedure and records the rules that change a scan result.

## Skills

| Skill | What it does |
|-------|--------------|
| [`evo-code-scanning-agent`](skills/evo-code-scanning-agent/SKILL.md) | Runs the Evo Code Scanning Agent (`snyk rift test --experimental`) on a local project, or on an imported SCM target through the REST Test API, optionally with Snyk Code in parallel. Installs the Snyk CLI when it is missing, authenticates with a browser login or an API token, and reports whether the scan found vulnerabilities, found none, or failed. Then builds a Markdown report (HTML on request): a combined risk report (both scanners deduplicated into distinct risks, with a leadership summary and a technical appendix), a CSA-only risk report in the same layout, or the CSA vs SAST comparison. Scripts do the candidates and arithmetic; the agent reviews every decision. |
| [`evo-dependency-firewall`](skills/evo-dependency-firewall/SKILL.md) | Sets up the Evo Dependency Firewall so npm, pip, Go and NuGet installs go through Snyk's registry proxy. Gets a Snyk token (environment, or the Snyk CLI after a one-time login), takes one registry URL from Evo, writes the project or user `.npmrc` (and pip, Go and NuGet config), and verifies it with a request through the registry. Also explains blocked installs and maps each error to its policy and next step. Plain `sh`, no Python. |
| [`evo-explore`](skills/evo-explore/SKILL.md) | Onboarding for the Snyk Evo MCP connector. Shows what data the server exposes and what can be asked of it, using your own tenant. Read-only. |
| [`evo-posture-report`](skills/evo-posture-report/SKILL.md) | Builds an overview of your AI security posture in Evo (inventory, issues and risk across machines, models, skills, MCP servers and policies) from the Evo MCP server. |

## What a scan needs

- A Snyk account whose Organization has Evo code scanning enabled.
- A credential. Set `SNYK_TOKEN` for the agent session, or complete the browser login the skill prints. The region comes from `SNYK_API_URL`, `SNYK_URL`, `SNYK_API` or the CLI's endpoint. When none is set the skill uses US-01 and never asks for your region, unless you name another one. A token from another region needs `SNYK_API`. The skill lists the regional endpoints.
- A Snyk CLI that provides `rift test`. The skill installs the current stable CLI when the command is missing. Snyk CLI 1.1308.4 stable includes it. `--experimental` is required.

## Installing a skill

The quickest way is the [`skills`](https://github.com/vercel-labs/skills) CLI, which installs a skill into the project for whichever agent you use:

```bash
npx skills add snyk-labs/evo-skills --skill evo-code-scanning-agent
```

Swap the `--skill` value for `evo-dependency-firewall`, `evo-explore` or `evo-posture-report` to install those. Run `npx skills add snyk-labs/evo-skills` with no `--skill` to pick from the list.

To install by hand instead, each skill is a self-contained directory under `skills/`. Copy or symlink it into the skills directory of your agent:

| Agent | Project-level | User-level |
|-------|---------------|------------|
| Cursor | `.cursor/skills/` | `~/.cursor/skills/` |
| Claude Code | `.claude/skills/` | `~/.claude/skills/` |
| Codex and others | `.agents/skills/` | `~/.agents/skills/` |

```bash
git clone https://github.com/snyk-labs/evo-skills.git
mkdir -p ~/.cursor/skills
cp -R evo-skills/skills/evo-code-scanning-agent ~/.cursor/skills/
```

Then ask the agent to run a Snyk Evo code scan on the project. The agent follows `SKILL.md`.

You can also point an agent at this repository without copying the skill. [AGENTS.md](AGENTS.md) tells it to use `skills/evo-code-scanning-agent` from this checkout.

## How the code scan works

The procedure is [`skills/evo-code-scanning-agent/SKILL.md`](skills/evo-code-scanning-agent/SKILL.md). The agent does the following:

1. Set `SKILL_DIR` to the absolute path of the directory that contains `SKILL.md`. In this checkout that is `skills/evo-code-scanning-agent`.
2. Run `scripts/install-snyk-cli.sh`. The script prints the `snyk` path on stdout and logs on stderr.
3. Run `scripts/check-snyk-auth.sh`. When the check fails, authenticate with the method `SKILL.md` selects for that machine. A remote agent uses `snyk auth --auth-type=token` or `SNYK_TOKEN`. Plain `snyk auth` only finishes on the user's own machine, because the callback is `127.0.0.1`.
4. Ask the user, one question per message, without recommending an option, and only what their earlier answers leave open: CSA only or CSA + Snyk Code, the report (combined or comparison, asked only when both scanners run), whether the Code Scanning Agent runs from the CLI or the API (for both scanners), and the org, repository and branch. Then, from the project root, run `scripts/run-scans.sh` (`--no-code` for CSA only). It starts the Code Scanning Agent (`snyk rift test --experimental --json`) and Snyk Code (`snyk code test`) at the same time and writes `.snyk-evo/results.json`, `.snyk-evo/snyk-code.sarif` and `.snyk-evo/status.txt`. With `--api-target`, both scanners instead test an SCM target already imported into the org, through `POST /rest/orgs/{org}/tests`, as two tests on the same branch. The script polls both jobs and downloads the findings, converting Snyk Code's to SARIF so the reports read them unchanged.
5. Run `scripts/summarize-results.sh` on `results.json` and report the outcome it prints. `run-scans.sh` does this for you.
6. Build the report the user chose, following [`REPORTS.md`](skills/evo-code-scanning-agent/REPORTS.md): combined risk report, CSA-only risk report, or CSA vs SAST comparison.

`rift test` exits 0 both when it finds vulnerabilities and when it finds none. Exit 0 means the scan ran. The results file decides the outcome:

| Outcome | What the summarizer prints | Meaning |
|---------|----------------------------|---------|
| Findings | `scan outcome: findings` | The `findings` array lists vulnerabilities. |
| Clean | `scan outcome: clean` | The scan finished and `findings` is empty. |
| Failed | `scan outcome: failed` | The scan did not finish. This is not a clean project. |

The CLI prints its report to the console and no longer writes `rift.log` or `fixes.md`. Do not commit `.snyk-evo/` unless you intend to keep it.

Never print, log, or commit `SNYK_TOKEN`.

## Testing

`tests/isolated/run.sh` runs the skill in fresh Docker containers (Ubuntu 24.04, Debian 12, and Alpine 3.20) as a non-root user with no Snyk CLI and no credentials. It checks that the CLI installs from scratch and the checksum matches, that each authentication path behaves as the skill describes, that the documented errors match the real CLI, and that `summarize-results.sh` classifies findings, a clean result, and a failed scan correctly.

```bash
tests/isolated/run.sh                      # all images
tests/isolated/run.sh alpine:3.20          # one image
SNYK_TOKEN=<token> tests/isolated/run.sh   # also run a real authenticated scan
```

`tests/reports/test_grouping.py` tests how Snyk Code results are grouped into vulnerabilities, and that the API conversion keeps the data flows the grouping uses. `tests/api/run.sh` tests the REST API path offline against a mock of the Test API shim: target listing, starting a test, polling with `Retry-After` and the `303` redirect, paginated findings, the Snyk Code request body and its SARIF conversion, the integration check, and `run-scans.sh` running both scanners in API mode.

```bash
sh tests/api/run.sh
python3 tests/reports/test_grouping.py
sh tests/dependency-firewall/run.sh   # evo-dependency-firewall: config edits, token handling, verify (offline, throwaway HOME). Also run it with `bash` (macOS /bin/sh is bash 3.2) and `dash`
```

`skills/evo-code-scanning-agent/evals/juice-shop/run.sh <juice-shop-checkout>` rebuilds all three reports from saved juice-shop results and checks the headline numbers: the comparison against the reference report, and the combined and CSA-only risk counts.

With `SNYK_TOKEN` set, the isolated script scans `tests/fixtures/vulnerable-app` (an intentionally vulnerable fixture), a clean project, and a directory with nothing to scan. Results of authenticated runs are copied to `tests/isolated/out/` (git-ignored). Do not commit that directory.

## Contributing a skill

- One directory per skill under `skills/<skill-name>/`, containing a `SKILL.md` with `name` (matching the directory name) and `description` frontmatter.
- Keep `SKILL.md` focused. Put helper scripts in `scripts/`.
- Add isolated tests that exercise the skill from a clean environment.
- Update [AGENTS.md](AGENTS.md) when a skill changes the steps an agent must run.
- Package a skill for upload with `sh tools/package-skill.sh <skill-name>`. Do not zip the directory by hand: scan output (`.snyk-evo/`) and compiled Python (`__pycache__/`) would ship, and a security scan flags files it cannot read.
