# Agent instructions

This repository holds Agent Skills for Snyk Evo. It is not an application. The Dependency Firewall skill is separate: for setting up the firewall or a blocked install, read [`skills/evo-dependency-firewall/SKILL.md`](skills/evo-dependency-firewall/SKILL.md) and nothing else here applies. Its rules: never print or commit a token, write it only to a mode-600 file in the home directory, take the registry URL from the user's paste, and never suggest bypassing a block.

The procedure for a scan lives in [`skills/evo-code-scanning-agent/SKILL.md`](skills/evo-code-scanning-agent/SKILL.md). Read that file and follow it. The notes here are the rules that change the result when they are skipped.

## When to scan

Run this skill when the user asks for an Evo code scan, an agentic or AI security scan, `snyk rift`, the Code Scanning Agent, or for Snyk Evo to find security vulnerabilities. To build a report from results that already exist, go straight to step 5 of that skill and [`REPORTS.md`](skills/evo-code-scanning-agent/REPORTS.md).

Scan the project the user names, from its root. Before scanning, confirm the org, repository and branch with the user (step 3 of `SKILL.md`); offer the current repository and branch as options, but do not recommend or assume them. Scan another branch from a separate `git worktree`, never by checking it out in the user's tree. When the user says "this project" and the workspace is some other repository, scan that repository. Do not scan this skills repository unless the user asks. `tests/fixtures/vulnerable-app` is an intentionally vulnerable fixture for the tests. Scan it only when the user asks to exercise the skill. Do not fix it, and do not report its findings as defects in this repository.

## How to scan

Set `SKILL_DIR` to the absolute path of `skills/evo-code-scanning-agent` in this checkout. Use `"$SNYK_BIN"` for every Snyk command after install. The installer puts the binary in `~/.local/bin` and does not add that directory to `PATH`.

1. Install or reuse the CLI. The script prints only the binary path on stdout and logs on stderr. Do not merge the two streams.

   ```bash
   SNYK_BIN="$(sh "$SKILL_DIR/scripts/install-snyk-cli.sh")"
   "$SNYK_BIN" --version
   ```

2. Check authentication.

   ```bash
   sh "$SKILL_DIR/scripts/check-snyk-auth.sh" "$SNYK_BIN"
   ```

   Exit 0 means continue. Exit 1 means not authenticated. Follow the authentication section in `SKILL.md` and pick the method from what is actually available:

   - Region: `check-snyk-auth.sh` prints a `region:` line, resolved from `--region`/`SNYK_REGION`, `SNYK_API_URL`, `SNYK_URL`, `SNYK_API`, then the CLI's endpoint. With none of them set, use US-01 and do not ask. Ask for the region only when Snyk rejects the credentials (a 401, or `region: unknown` with a `reason:` showing the credential was refused), offering `SNYK-US-01`, `SNYK-US-02`, `SNYK-EU-01`, `SNYK-AU-01`, `SNYK-GOV-01` (see `SKILL.md`). Do not guess regions one by one. Set the answer for the session with `export SNYK_API_URL=...` or `--region`, before any browser login. In API mode pass `--region SNYK-US-01` when none is set.
   - `SNYK_TOKEN` is already set: the CLI reads it. If the check returns 401, the token is invalid, expired, or for another region. Ask for the region as above, then re-run the check. If it still fails, ask the user. Do not keep guessing.
   - API mode needs an API token and a browser login is not enough. If the user has none, walk them through creating one (`snyk auth --auth-type=token`, the Auth Token in account settings, or a service account) as described in `SKILL.md`.
   - The user can supply a token: ask them to set `SNYK_TOKEN` for the session. If they hand it to you, `export` it. Never echo it, log it, or write it into the repo, and do not pass it as a command argument.
   - The agent is on the user's own machine: run `"$SNYK_BIN" auth` and show the user the `https://app.snyk.io/oauth2/authorize?...` URL. The callback is `127.0.0.1` on that machine.
   - The agent is remote (cloud agent, container, SSH, CI): run `"$SNYK_BIN" auth --auth-type=token` and show the user the `https://app.snyk.io/login?token=...` URL. `snyk auth` without `--auth-type=token` cannot finish remotely, because the callback never reaches `127.0.0.1`.

   Keep the login process running while the user logs in, and poll every 10–15 seconds for up to 5 minutes. If you cannot authenticate, stop and say what the user needs to provide.

3. From the project root, run the Code Scanning Agent (CSA) and Snyk Code in parallel. The script deletes earlier results first. A scan can take several minutes, so run it in the background or with a long timeout.

   ```bash
   sh "$SKILL_DIR/scripts/run-scans.sh" "$SNYK_BIN" .snyk-evo
   ```

   To scan a repository imported into the org instead of the local directory, pass `--api-target <id|owner/repo|url> --branch <b>`. Both CSA and Snyk Code then run through the REST Test API, as two tests on the same repository and branch, and nothing is read locally. Snyk Code over the API needs the repository imported through a supported integration (not plain `github`); `api-scan.py targets` flags the ones that are not. This uses the REST Test API, which needs `SNYK_TOKEN` (or a token stored by `snyk auth --auth-type=token`). List targets with `python3 "$SKILL_DIR/scripts/api-scan.py" targets --snyk-bin "$SNYK_BIN"`.

4. Classify the run from the results file, not from the exit code. `run-scans.sh` prints this summary and writes `.snyk-evo/status.txt`. To run it alone:

   ```bash
   sh "$SKILL_DIR/scripts/summarize-results.sh" .snyk-evo/results.json "$scan_rc"
   ```

5. Build the report with [`skills/evo-code-scanning-agent/REPORTS.md`](skills/evo-code-scanning-agent/REPORTS.md): the combined risk report (option 1), the CSA-only risk report (option 2, scan with `--no-code`), or the CSA vs SAST comparison (option 3). Unless the user's words settle them, ask before scanning, one question per message, and let each answer decide the next (step 0 of `SKILL.md`). Recommend nothing, and label options a, b, ... rather than the internal report numbers: CSA only or CSA + Snyk Code (CSA only means option 2, so do not ask for a report type), then the report (1 or 3) only for both scanners, then CLI or API. Do not pick defaults silently. Review every decision before rendering. The script's proposals lean toward "CSA only", so an unreviewed report overstates CSA's share and the risk count.

## Rules that change the result

- `rift test` exits 0 when it finds vulnerabilities and when it finds none. Exit 0 means the scan ran. It does not mean the project is clean. Exit 2 means the scan failed, and the results file is empty or missing.
- Report the `scan outcome` line from `summarize-results.sh`: `findings`, `clean`, or `failed`. Never describe `failed` as "no vulnerabilities found". Never describe `clean` as a failure because the exit code was 0.
- `summarize-results.sh` exits 0 when the scan completed, with or without findings, and exits 1 when it did not. Its exit code is not the Snyk CLI exit code.
- The CLI prints its report to the console and no longer writes `rift.log` or `fixes.md`. `--json` prints JSON to stdout; `run-scans.sh` saves it as `.snyk-evo/results.json`. Use that file for locations, descriptions, and fix plans.
- Snyk Code exits 0 (no issues), 1 (issues), 2 (failed) or 3 (no supported files). A Snyk Code failure does not change the CSA outcome. Skip the comparison report and say why.
- In anything written for people, call the product "Code Scanning Agent", then "CSA". "Rift" is an internal name and must not appear in the report.
- Do not commit `.snyk-evo/` or `tests/isolated/out/`.
- Never print, log, or commit `SNYK_TOKEN` or any other credential.
- Do not change code to fix findings unless the user asks. After a requested fix, run the scan again and compare the new outcome.

## What to tell the user

Lead with the outcome. For `findings`, give the count by severity, then each high and critical finding with its title, file and line, why it is exploitable, and the suggested fix. Say where the full results are. Then give Snyk Code's outcome and the path to the comparison report, if you built one. For `failed`, say why, using `.snyk-evo/csa-stderr.txt` and the troubleshooting table in `SKILL.md`, and do not invent a clean result.
