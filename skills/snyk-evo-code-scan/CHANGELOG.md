# Changelog

## 2.3.0 (2026-12-14)

- Smoother onboarding in sandboxed agents. New `scripts/preflight.sh` checks, before anything is installed or authenticated, that the Snyk CLI runs, supports `rift test`, can write its cache and config directories, and that the Snyk hosts are reachable. It ends with `preflight: ready`, `install-needed` or `blocked` (exit 0, 2, 3) and lists exactly what a blocked session needs.
- New `PERMISSIONS.md`: what the scan needs (hosts, write paths), the steps for the agent (ask once, never grant yourself access, no retrying in smaller steps), and settings snippets for Claude Code, other agents and CI, plus the manual `!` fallback.
- `install-snyk-cli.sh` no longer mistakes a sandbox-blocked CLI for a working or outdated one: it checks for `--experimental` in the combined help output, and exits 3 with the real cause when the CLI cannot write its cache.
- `run-scans.sh` prints a hint pointing to preflight and PERMISSIONS.md when a failed scan's output looks like a permission or connection restriction.
- SKILL.md: step 1 starts with the preflight, a security rule says permissions are the user's to grant, and troubleshooting has a row for the sandbox errors.
- One-time setup instead of a prompt on every run: `scripts/setup-permissions.sh` (run by the user, shows the change unless `--apply`) merges the documented `sandbox.network.allowedDomains` and `sandbox.filesystem.allowWrite` entries into the user's Claude Code settings, keeps a backup, is idempotent and refuses a file it cannot parse. PERMISSIONS.md now leads with it. A skill or plugin cannot ship sandbox settings, so the setup is the user's one deliberate step; after it the scan needs no prompts.
- PERMISSIONS.md fixes: the `.snyk-evo` entry is dropped (the project directory is already writable, and a `./` path in user settings resolves under `~/.claude`), and the unverified `permissions.allow` patterns are replaced by `allowed-tools` in the SKILL.md frontmatter.
- The region is no longer asked up front: US-01 is used when none is set, and the user is asked only when Snyk rejects the credentials. In API mode the agent passes `--region SNYK-US-01` when none is set. SKILL.md, AGENTS.md, README.md and the `check-snyk-auth.sh` messages follow.

## 2.2.0 (2026-12-07)

- The comparison report is no longer described or labelled as being for a customer advisory board: the skill description, the eyebrow ("Scanner head-to-head") and the footer drop it.

- Reports compare like with like: Snyk Code reports every instance of a weakness as its own result, while CSA reports a vulnerability once with all its locations, so all three reports now count Snyk Code in vulnerabilities, grouped from the results alone without reading code (`common.group_sast`): the same rule in one file, the same rule fed by one data source (from the SARIF data flows), related rules on the same line, and rules fixed by one application-wide setting (rate limiting, CSRF protection, security headers, HTTPS redirect). A vulnerability counts as found by both tools when a CSA finding covers any of its instances, and merges into that finding with all of them. The comparison's KPIs, bar chart, lede and method use vulnerabilities, state the result count beside them and say how many instances each rule folded; `stats.json` keeps the instance counts as `*_results`. The combined report uses the same grouping instead of "same rule within 5 lines" (`--group-window` is gone). `api-scan.py` now keeps the data flows when converting Snyk Code findings to SARIF, and `normalize.py --sast` also reads `api-code-findings.json`. `sast_vuln_override` lets a reviewer who has read the code correct a grouping. On juice-shop (CLI scan) 57 Snyk Code results are 39 vulnerabilities: 20 map onto CSA findings and 19 do not; in the API scan, 59 results are 38 vulnerabilities.
- API mode runs Snyk Code through the REST Test API too, instead of on the local checkout: `run-scans.sh --api-target` starts a CSA test and a Snyk Code test on the same repository and branch at once (a test cannot combine CSA with another scanner), so API mode needs no local checkout and both scanners see the same code. `api-scan.py scan --scanner code` sends `{"type": "scm", "repo_url", "integration_id", "ref"}` with `scan_config.sast`, reading the URL and integration from the target, and writes `api-code-findings.json` plus `snyk-code.sarif` converted from the REST findings, so the reports are unchanged.
- Snyk Code over the API needs one of the integrations `github-cloud-app`, `github-enterprise`, `github-server-app`, `gitlab`, `azure-repos`, `bitbucket-cloud`, `bitbucket-connect-app`, `bitbucket-server`. `api-scan.py targets` flags targets on any other (plain `github`), and when the chosen target is one of those, the Snyk Code test uses a supported import of the same repository URL if the org has one. Otherwise Snyk Code is reported as failed and the CSA result stands.

## 2.1.0 (2026-12-04)

- Step 0 asks one question per message and adapts: choosing CSA only selects the CSA-only report without asking for a report type. Questions recommend nothing and label options a, b, ... instead of the internal report numbers.
- Step 3 asks the user for the org (`api-scan.py orgs` lists them), the repository and the branch instead of assuming the current repository. Another branch is scanned from a separate git worktree, so the user's working tree is untouched.
- Walks the user through creating an API token for API mode, and offers browser login or a token for the CLI.
- Region: `scripts/region.sh` and `api-scan.py` resolve the region from `--region`, `SNYK_API_URL`, `SNYK_URL` (API or web app URL), `SNYK_API`, then the CLI's endpoint. `check-snyk-auth.sh` prints it, and `api-scan.py region` shows what API mode will use. When it cannot be determined the skill asks the user, and API mode no longer falls back to US-01.
- Report colours: severity uses the Snyk Brand Gradient hues (critical amber `#FE9104`, high orange-red `#F3552E`, medium hot pink `#FF00FF`, low purple `#6F00DD`) in all three reports, instead of the brown and tan ramp (risk reports) and red, orange, yellow and grey (comparison), and the headline gradient uses the Brand Gradient's text stops.
- Hardening: `api-scan.py` sends the token only to Snyk API hosts (or loopback for tests) and refuses pagination or redirect URLs on other hosts; the report check runs the page script in an isolated `vm` context instead of `eval`; the CLI download is restricted to HTTPS. The hand-built reference pages and sample reports moved out of the skill to `tests/reference/`.

## 2.0.0 (2026-12-04)

- Runs the Code Scanning Agent and Snyk Code in parallel with `scripts/run-scans.sh`, and saves both results (`.snyk-evo/results.json`, `.snyk-evo/snyk-code.sarif`, `.snyk-evo/status.txt`) for the comparison report.
- Adds SCM-target mode: `scripts/api-scan.py` lists the org's imported targets, starts a test with `POST /rest/orgs/{org}/tests`, polls `GET /test_jobs/{job}` (200 with `Retry-After`, then 303 to the test), and downloads every page of `GET /tests/{test}/findings`. `run-scans.sh --api-target` uses it.
- Follows the new CLI output: the report goes to the console, `rift.log` and `fixes.md` are no longer written, and `--json` output on stdout is saved as `results.json`.
- Adds step 0, which picks the report and the CSA mode (CLI or API), and step 5, which builds it. The report scripts, templates and juice-shop eval live in this skill (`scripts/`, `assets/`, `evals/`), and [REPORTS.md](REPORTS.md) holds the full report procedure. The reports: a combined CSA + Snyk Code risk report and a CSA-only risk report (deduplicated, a leadership summary and a technical appendix), and the CSA vs SAST comparison.
- Calls the product "Code Scanning Agent" (CSA) in user-facing text.

## 1.0.0

- First version: install and authenticate the CLI, run `snyk rift test --experimental`, classify the outcome from the results file.
