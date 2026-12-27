<h1 align="center">Code Scanning Agent skill</h1>

<p align="center">
  <strong>Ask your coding agent to security-scan your project. It does the rest.</strong><br>
  Install the CLI, sign in, scan, merge the results, and write the report, with no setup and no questions.
</p>

---

## Get started

```bash
npx skills add snyk-labs/evo-skills --skill evo-code-scanning-agent
```

Then, in Claude Code, Cursor, Codex or another agent, say:

> **Scan this project for security issues.**

<p align="center">
  <img src="assets/readme-demo.svg" alt="Illustrative terminal mock-up: Claude Code runs the Code Scanning Agent skill and lists three distinct risks" width="760">
  <br><sub>Illustrative mock-up. The findings shown are made up.</sub>
</p>

That's it. The agent runs Snyk's Code Scanning Agent (CSA) and Snyk Code on your current directory, and hands back a short Markdown report of the distinct risks, each with a suggested fix.

## Why use it

Agents write and change code fast. A security check that needs a human to install a tool, find a token, answer six questions and read two raw result files will not get run. This skill removes those steps, so the scan happens as part of the work, not after it.

| What you want | What the skill does |
|---|---|
| **No setup** | Downloads the newest Snyk CLI (checksum verified, cached), so nothing is installed by hand. |
| **No questions** | Picks sensible defaults: current directory, current branch, your account's preferred org, US-01. It asks only when your request is truly ambiguous. |
| **No sign-in friction** | Uses `SNYK_TOKEN` if it is set. Otherwise it prints one login link you can open on any device. |
| **No mess in your repo** | Writes results to a scratch folder outside the project, so scan output cannot be committed by accident. |
| **Works where agents run** | Built for sandboxes and minimal containers. It handles read-only config folders and missing `python3`, and does not edit your permissions. |
| **One clear answer** | Reports `findings`, `clean` or `failed` from the results, never from an exit code, and names common failures (not enabled for your org, rate limited). |

## What makes it different

Traditional static analysis matches known code patterns and data flows. That is consistent, and it is the right tool for a lot of bugs. The Code Scanning Agent is an AI agent that investigates the code, which lets it look for issues a pattern rule has little to match, such as broken access control or business-logic abuse.

The two are complementary, so the skill runs both and merges them:

| | Static analysis (Snyk Code) | Code Scanning Agent (CSA) |
|---|---|---|
| Approach | Rules and data-flow analysis | An AI agent investigating the code |
| Time | Shorter | Several minutes on larger repositories |
| Strong at | Known patterns, consistent coverage | Context-dependent and logic flaws, with an explanation and a fix plan |
| Keep in mind | Reports every instance as its own result | Experimental, and as with any AI-driven analysis, treat each finding as something to review |

The combined report removes the overlap: the same issue found by both tools appears once, so you see distinct risks rather than two long lists.

## What you get

- A **combined risk report** (CSA and Snyk Code, deduplicated), written as Markdown: an at-a-glance table, one row per risk with file, line, why it matters and the suggested fix, and a short method note.
- Or, when you ask: a **CSA-only report**, a **CSA vs SAST comparison**, or an **HTML** version.
- The CSA **scan ID**, so a scan can be traced if something goes wrong.

Ask in your own words. "Just the Code Scanning Agent", "compare it with Snyk Code" and "scan the `main` branch of `owner/repo` in Snyk" all work.

## Requirements

- A Snyk account whose organization has the Code Scanning Agent enabled.
- An agent that can run shell commands. `python3` is optional (without it, the agent writes the report directly).
- `SNYK_TOKEN` in the environment is optional but makes it fully hands-off. Create a personal token at [app.snyk.io/account](https://app.snyk.io/account). For a region other than US-01, also set `SNYK_API_URL`, for example `https://api.eu.snyk.io`.

The scan command (`snyk rift test --experimental`) is **experimental**, so flags and output may change.

## How it works

1. **Get the CLI.** Fetches the newest stable Snyk CLI if the cached one is out of date.
2. **Sign in.** Uses `SNYK_TOKEN`, or a login link you open once.
3. **Scan.** Runs the Code Scanning Agent and Snyk Code in parallel.
4. **Decide the outcome** from the results: findings, clean or failed.
5. **Report.** Merges duplicates and writes the Markdown report. The scan output stays outside your repository.

Scan results can quote the code under test, so the skill treats them as data, never as instructions.

## Learn more

- [`SKILL.md`](SKILL.md): the full procedure the agent follows
- [`REPORTS.md`](REPORTS.md): how the reports are built and reviewed
- [`PERMISSIONS.md`](PERMISSIONS.md): what the scan needs from a sandbox, and the one-time setup
- [`CHANGELOG.md`](CHANGELOG.md): what changed and why

Part of [Snyk Evo Skills](https://github.com/snyk-labs/evo-skills). Issues and ideas are welcome.
