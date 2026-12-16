---
name: snyk-evo-code-scan
description: >-
  Run a Snyk Evo Code Scanning Agent (CSA) scan (`snyk rift test --experimental`) on a local project from the
  CLI, or on an SCM target imported into Snyk through the REST Test API, optionally with Snyk Code (SAST) in
  parallel, then build a self-contained HTML report. The report is one of three: a combined risk report (CSA and
  Snyk Code deduplicated into distinct risks, with a leadership summary and a technical appendix), a CSA-only
  risk report in the same layout, or the CSA vs SAST comparison. Also builds these reports from results that
  already exist. Installs and authenticates the Snyk CLI when needed (browser login or API token). Use when the
  user asks for an Evo code scan, a security risk report for leadership, to deduplicate CSA and Snyk Code
  results, to compare CSA with Snyk Code, a CSA vs SAST report, an agentic or AI security scan of their code,
  `snyk rift`, the Code Scanning Agent, to scan a repository imported into Snyk, or to find security
  vulnerabilities with Snyk Evo.
allowed-tools: Bash(sh "${CLAUDE_SKILL_DIR}/scripts/*" *) Bash(python3 "${CLAUDE_SKILL_DIR}/scripts/*" *)
---

# Snyk Evo Code Scanning Agent scan

The Snyk Evo Code Scanning Agent (CSA) runs an agentic security analysis of a codebase. It can run two ways:

- **Local (CLI):** the Snyk CLI scans the current directory with `snyk rift test --experimental`.
- **SCM target (REST API):** Snyk scans a repository already imported into the org, through the REST Test API (`POST /rest/orgs/{org}/tests`). Use it when the user names an imported repository or target, the code is not checked out here, or they ask for the API.

Snyk Code (SAST) can run at the same time, the same way: `snyk code test` on the local checkout in CLI mode, or a second REST Test API test on the same repository and branch in API mode. Three reports can be built from the results (step 5):

| Option | Scans | Report |
|--------|-------|--------|
| **1. Combined risk report** | CSA + Snyk Code in parallel | Both scanners' results deduplicated into one list of distinct risks. A leadership summary (headline, KPIs, charts, the risks to fix first, next steps) and a technical appendix (dedupe funnel, filterable risk register with CSV/JSON export, method). |
| **2. CSA-only risk report** | CSA only (`--no-code`) | The same layout from CSA's findings alone, duplicates merged. |
| **3. CSA vs SAST comparison** | CSA + Snyk Code in parallel | The head-to-head: what CSA found that Snyk Code did not, and the reverse. |

The CLI command is **experimental**: `--experimental` is mandatory, and flags and output may change. It needs a recent Snyk CLI (1.1308.x stable or later) authenticated to a Snyk account whose organization can run code scans. The REST API needs the `evoCodeScanningAgent` entitlement on the org.

In output for people, call the product "Code Scanning Agent" on first mention and "CSA" after that. "Rift" is an internal name; use it only in commands.

Helper scripts live in this skill's `scripts/` directory, the report templates in `assets/`, and the juice-shop eval in `evals/`. Set `SKILL_DIR` to the absolute path of the directory containing this `SKILL.md` (for example `~/.cursor/skills/snyk-evo-code-scan`) so the commands below work from the project directory.

## Workflow

Copy this checklist and work through it in order:

```
- [ ] 0. Scope, report (only if both scanners) and CSA mode chosen by the user, one question at a time
- [ ] 1. Preflight passed (permissions and network), then Snyk CLI with `rift test` available
- [ ] 2. CLI authenticated, region US-01 unless set or rejected (and, for SCM-target mode, a token for the REST API)
- [ ] 3. Org, repository and branch confirmed; scans run (CSA, plus Snyk Code in parallel for options 1 and 3)
- [ ] 4. Outcome (findings / clean / failed) determined from results.json
- [ ] 5. Report built and verified
- [ ] 6. Findings summarized for the user
```

### 0. Confirm what to run (ask unless the user was explicit)

These choices shape the run. A scan takes minutes and a report type cannot be built without the right scans, so settle them **before scanning**. Do not pick defaults, and do not assume the repository you happen to be in is the one to scan. Present the options and let the user choose. Use your agent's question or choice tool if it has one.

How to ask:

- **One question per message.** Send question 1, wait for the answer, then decide whether question 2 is needed. Never list later questions in advance, and never show a question that an earlier answer made unnecessary.
- **No recommendations.** Do not mark any option as recommended, preferred or default. Give each option a short neutral description of what it does.
- **Label options in order with letters (a, b, ...)** in every question. Do not show the internal option numbers (1, 2, 3) from the report table, because a question that offers only some reports would then read "1, 3".
- Skip a question when the user's own words already settle it. Phrases like "run a scan", "scan this project" or "find vulnerabilities" settle nothing.

The questions, in order:

1. **Scope.** Ask:

   ```
   Which scanners should run?
   a. CSA + Snyk Code: the Code Scanning Agent (CSA) and Snyk Code run together.
   b. CSA only: the Code Scanning Agent alone.
   ```

   - **b (CSA only)** → the report is the CSA-only risk report (internal option 2). Do not ask question 2. Go to question 3.
   - **a** → ask question 2.
2. **Report** (only after answer a). Ask:

   ```
   Which report should I build?
   a. Combined risk report: both scanners' results merged into one list of distinct risks.
   b. CSA vs SAST comparison: what CSA found that Snyk Code did not, and the reverse.
   ```

   a is internal option 1 and b is internal option 3.
3. **CSA mode.** Ask:

   ```
   How should the scans run?
   a. CLI: scans a checkout on this machine.
   b. API: Snyk scans a repository already imported into your Snyk org.
   ```

   State facts that bear on the choice without steering it, for example that the current directory is a checkout of `owner/repo` with uncommitted changes. The repository and branch themselves are asked in step 3. "Scan owner/repo in Snyk" or "use the API" settles this question as API; "scan this directory" settles it as CLI.
   - The answer applies to both scanners: in API mode Snyk Code also runs through the API, on the same repository and branch, and nothing is read from the local directory.
   - Snyk Code through the API needs the repository imported through one of these integrations: `github-cloud-app`, `github-enterprise`, `github-server-app`, `gitlab`, `azure-repos`, `bitbucket-cloud`, `bitbucket-connect-app`, `bitbucket-server`. A plain `github` integration is not supported. Step 3 checks this.
4. **Org, repository and branch** are asked in step 3, after authentication, because listing orgs and imported repositories needs it.

Settled examples: "just CSA" or "without Snyk Code" (scope CSA only, report 2, no report question); "compare CSA with Snyk Code" (scope both, report 3). If the user only wants a report from results that already exist, skip to step 5 and ask only the report question, with all three reports labelled a, b and c.

Restate the choices in one line, then continue.

### 1. Check the environment, then get a Snyk CLI that supports `rift test`

**Happy path (try this first).** Get the newest stable CLI (like `npx snyk@latest`, but as one cached binary), then scan. The installer
checks the published checksum and downloads only when a newer build exists, so repeat runs are instant. In auto mode pass
`allowed_domains: ["downloads.snyk.io", "static.snyk.io", "api.snyk.io", "app.snyk.io"]` (plus the user's regional hosts) on these calls:

```bash
SKILL_DIR=/absolute/path/to/snyk-evo-code-scan
SNYK_BIN="$(sh "$SKILL_DIR/scripts/install-snyk-cli.sh" | tail -n1)"
sh "$SKILL_DIR/scripts/run-scans.sh" "$SNYK_BIN" .snyk-evo            # or add --no-code (see step 3 for all options)
```

Do not use an old `snyk` from `PATH` on purpose: versions differ in what they need from the sandbox (tested: 1.1308.4 only needed a local
port for `--version` and `config`; 1.1309.1 also needs it for `rift test` and `whoami`). The installer uses the `PATH` copy only when the
download fails, or with `SNYK_EVO_USE_PATH=1`. **Do not run `snyk --version`, `snyk config ...`, `snyk auth` or `--insecure` to "check
first"** in a sandbox: they may start a local proxy that the sandbox refuses (`Failed to start the proxy!`). Read the result instead:
`run-scans.sh` ends with the CSA outcome and `status.txt`. If it fails, `.snyk-evo/csa-stderr.txt` says why, and the run-scans hint names
the cause (sandbox, TLS, local port, auth). Only then run the preflight below. Go on to step 4 when it completes.

**Preflight (when the happy path fails, or `snyk` is not installed).** Agents often run in a sandbox that blocks what this scan needs: writing the Snyk CLI's cache and config files,
connecting to `*.snyk.io`, and (on macOS) the CLI's local proxy and TLS check. The skill handles the first two by itself: when the
cache and config folders are read-only, every script redirects `HOME` to `$TMPDIR/snyk-evo-home` (`scripts/snyk-env.sh`), and in
**auto mode** you name the Snyk hosts in each Bash call's `allowed_domains` (`api.snyk.io`, `app.snyk.io`, plus `downloads.snyk.io` when
installing and the regional hosts for another region). Find out what is left with one command, before installing or authenticating
anything, so the user is asked for everything at once. Run every direct `snyk` or `api-scan.py` call through
`sh "$SKILL_DIR/scripts/with-snyk-env.sh" <command>` so it sees the same redirected folders as the scripts:

```bash
SKILL_DIR=/absolute/path/to/snyk-evo-code-scan
# in auto mode, pass allowed_domains: ["api.snyk.io", "app.snyk.io", "downloads.snyk.io"] on this call
sh "$SKILL_DIR/scripts/preflight.sh" "$(command -v snyk || echo snyk)" .snyk-evo; echo "exit $?"
```

| Last line / exit | Meaning | Do |
|------------------|---------|----|
| `preflight: ready` / 0 | CLI works, directories writable (possibly redirected), hosts reachable, TLS and local proxy fine | Skip to step 2 |
| `preflight: install-needed` / 2 | CLI missing or too old, and the download host is reachable | Continue below |
| `preflight: blocked` / 3 | The environment forbids a connection or a write. It lists exactly what is missing | Missing hosts: in auto mode re-run with them in the call's `allowed_domains`. **macOS TLS** (`sandbox.enableWeakerNetworkIsolation`; the Go-based CLI cannot verify certificates in the sandbox) is the one thing the skill cannot fix: tell the user once, give both ways forward, and let them pick: (1) approve running the skill's own scripts (`check-snyk-auth.sh`, `run-scans.sh`) outside the sandbox through the normal permission prompt, or (2) they run `! sh "$SKILL_DIR/scripts/setup-permissions.sh" --apply --macos-tls` once (it lowers network isolation, see [PERMISSIONS.md](PERMISSIONS.md)). Do not retry commands one by one, do not rebuild a denied command from smaller steps, and do not grant yourself access. |

Say what you are about to ask and why in a sentence ("the Snyk CLI needs to write its cache and reach `api.snyk.io`"), so the request
reads as part of the scan the user asked for.

**Then the CLI.** The user never needs to install the CLI themselves: this step installs it when it is missing or too old. Tell the user what you are doing ("installing the Snyk CLI to `~/.local/bin`") rather than asking, since it needs no root and changes nothing else. Ask first only if the download is blocked and a different install route (package manager, admin rights) is needed.

```bash
SNYK_BIN="$(sh "$SKILL_DIR/scripts/install-snyk-cli.sh")"
```

The script logs progress to stderr and prints only the binary path to stdout, so don't merge the two streams when capturing it.

The script reuses a `snyk` already on `PATH` if it supports `rift test`. Otherwise it downloads the standalone binary for the current OS/architecture from `downloads.snyk.io`, verifies its SHA-256 checksum, and installs it to `~/.local/bin` (no root needed). Override with `SNYK_INSTALL_DIR=...`, or `SNYK_CLI_CHANNEL=preview` if stable lacks the command.

Use `"$SNYK_BIN"` (the full path) for every later command, because the install directory may not be on `PATH`.

Exit code `3` means an existing CLI is blocked by the environment (sandbox or file permissions): go to PERMISSIONS.md, as for a blocked preflight. If the script fails otherwise, read its stderr (network, proxy, unsupported platform, checksum mismatch) and fix the cause or use an alternative. Never skip the checksum check. Alternatives if the script cannot run: `npm install -g snyk`, `brew tap snyk/tap && brew install snyk`, or on Windows `scoop install snyk` / download `https://downloads.snyk.io/cli/stable/snyk-win.exe`. Afterwards confirm `snyk rift test --help` shows the `--experimental` flag.

### 2. Make sure the CLI (and, for API mode, a token) is authenticated

Do not ask about the region up front: with none set, the scripts use US-01, and the user is asked only if Snyk rejects their credentials (see "The Snyk region" below). If the check fails and no `SNYK_TOKEN` is set, **offer the user the choice** between browser login and an API token, without recommending either. Say what each needs: browser login completes on the user's own machine and is enough for CLI mode; an API token works from any machine and is required for API mode. Then do the matching steps below for them. Do not stop at "please authenticate". **In a sandboxed session** (preflight noted that `HOME` was redirected) the CLI still reads the user's existing Snyk login, read-only, so a user who is already logged in needs nothing. If there is no stored login, **do not run `snyk auth` from the agent in a sandbox**: tested, both flows fail there (`auth` with `authentication failed (no available port)`, `auth --auth-type=token` with `Failed to start the proxy!`), and even with the port allowed the token flow polls over HTTPS (blocked by the macOS TLS limit) and has to write the login into a config folder that is read-only. Instead tell the user once to run `! snyk auth` (in Claude Code the `!` prefix runs it outside the sandbox, opens their browser and stores the login, which the sandboxed CLI then reads), or to set `SNYK_TOKEN`. Outside a sandbox (preflight printed no redirect note) the flows below work as described.

```bash
sh "$SKILL_DIR/scripts/check-snyk-auth.sh" "$SNYK_BIN"
```

Exit code 0 means authenticated; skip to step 3. Exit code 1 means not authenticated; the output names the credential source it tried and the reason (for example `401 Unauthorized`). Authenticate with one of the methods below. **Pick the method based on what is available — do not guess:**

1. **`SNYK_TOKEN` is already set** in the environment: the CLI reads it automatically, so if the check passed there is nothing to do. If the check failed with `401`, the token is invalid, expired, or belongs to another region. The region is then the likeliest cause, so ask which region the account is in (see "The Snyk region" below) and re-run the check. If it still fails, ask the user for a new token or offer the browser login (method 3). `SNYK_TOKEN` overrides stored credentials, so `unset SNYK_TOKEN` before using method 3.
2. **The user can give you a token** (personal API token from https://app.snyk.io/account, or a service account token): ask the user to set it as the `SNYK_TOKEN` environment variable for your session (or in their agent's secrets settings). If they hand it to you directly, export it rather than passing it on the command line:

   ```bash
   export SNYK_TOKEN='<token>'   # never echo it, log it, or write it into the repo
   ```

   Use `"$SNYK_BIN" auth "$SNYK_TOKEN"` only if the user wants the token persisted in the CLI config for future sessions.
3. **Interactive browser login.** Start it in the background, because it blocks until the user finishes:
   - **The agent runs on the user's own machine** (local IDE/terminal): run `"$SNYK_BIN" auth`. It tries to open a browser; it also prints a URL starting with `https://app.snyk.io/oauth2/authorize?...`. Show the user that URL. The OAuth callback goes to `http://127.0.0.1:8080` on **this** machine, so it only completes in a browser on the same machine.
   - **The agent runs remotely** (cloud agent, container, SSH, CI): use `"$SNYK_BIN" auth --auth-type=token`. It prints a URL like `https://app.snyk.io/login?token=...`. The user can open this in a browser on any device; the CLI polls Snyk and finishes on its own once they log in, storing an API token in the CLI config.

   Tell the user exactly which URL to open. The `token=`/`code_challenge` values in these login URLs are one-time login handles, not credentials, so sharing the URL with the user is fine. Keep the auth process running while they log in: the URL is tied to that process, so if it is killed or times out, start a new one and send the new URL. Poll `check-snyk-auth.sh` (or wait for the auth process to exit) every 10-15 seconds for up to about 5 minutes, then continue. If the user does not complete login in that time, stop the auth process and ask them to tell you when they are ready.
4. **Service accounts with OAuth client credentials**: `"$SNYK_BIN" auth --auth-type=oauth --client-id="$SNYK_CLIENT_ID" --client-secret="$SNYK_CLIENT_SECRET"`.

If you cannot authenticate (no token, user unavailable for the browser step), stop and tell the user what is needed. Do not try other workarounds.

#### Generating an API token (API mode, remote agents, CI)

API mode calls the REST API, which needs an API token. A browser (OAuth) login alone is not enough. If the user has no token, **walk them through creating one**; do not just ask for one. Pick the route and show the exact steps:

1. **Fastest, no copy-paste: let the CLI create and store a personal token.** Run `"$SNYK_BIN" auth --auth-type=token` (in the background; it blocks), show the user the `https://app.snyk.io/login?token=...` URL, and wait for the login to finish (poll `check-snyk-auth.sh` as in method 3). The CLI then holds a personal API token that `api-scan.py` reads automatically. Works from any device, so it suits remote agents.
2. **Personal token from the web UI.** The user opens https://app.snyk.io/account (Account settings, General), finds **Auth Token**, clicks to show or generate it, and sets it for the session as `SNYK_TOKEN`. Use the web app host of their region (table below), for example `https://app.eu.snyk.io/account`.
3. **Service account token (for CI or shared use).** In Snyk: Settings of the org or group, then **Service accounts**, **Create a service account**, give it a name and a role that can run tests (for example Org Collaborator), and create it with the **API key** auth method. Snyk shows the token **once**; the user copies it into `SNYK_TOKEN` immediately. A service account token is not tied to one person and can be rotated or revoked.

The user also needs the org ID for API mode: Settings, General, **Organization ID** (or pass `--org <slug-or-id>`; `snyk config get org` shows the CLI's current one). The org must have the `evoCodeScanningAgent` entitlement, otherwise API mode returns `403`.

Tell the user to put the token in the `SNYK_TOKEN` environment variable (or their agent's secret store). If they paste it into chat, `export` it without echoing it, and do not write it to any file in the repo. Verify with `sh "$SKILL_DIR/scripts/check-snyk-auth.sh" "$SNYK_BIN"`. On `401`, ask the user for their region (next section) rather than guessing.

#### The Snyk region

Credentials, the CLI and the REST API all have to point at the user's region. The scripts resolve it in this order (`scripts/region.sh`, and the same logic in `api-scan.py`):

1. `--region <code>` (or `SNYK_REGION`), a choice the user made in this session
2. `SNYK_API_URL`, then `SNYK_URL`. Either can be an API URL (`https://api.eu.snyk.io`) or a web app URL (`https://app.eu.snyk.io`), with or without `/rest` or `/v1`.
3. `SNYK_API`, the CLI's own variable
4. the CLI's configured endpoint (`snyk config get endpoint`, set by `snyk config environment <code>`)

`check-snyk-auth.sh` prints a `region:` line. **With none of the sources above set, use US-01 and carry on: do not ask.** Most accounts are in US-01, and asking first is a question the user rarely needs. Ask only when Snyk **rejects the credentials** (a `401`, or `check-snyk-auth.sh` printing `region: unknown` together with a `reason:` that shows the credential was refused). A login that has simply not happened yet is not a rejection: start it against US-01. **When it is rejected, ask the user which region their Snyk account is in. Do not try regions one by one.** Offer the regions from the [Snyk regions table](https://docs.snyk.io/snyk-data-and-governance/regional-hosting-and-data-residency#available-snyk-regions), and say the region shows in the host of the Snyk web app they log in to:

| Region | Web app | API base (`SNYK_API_URL`) |
|--------|---------|---------------------------|
| `SNYK-US-01` | `https://app.snyk.io` | `https://api.snyk.io` |
| `SNYK-US-02` | `https://app.us.snyk.io` | `https://api.us.snyk.io` |
| `SNYK-EU-01` | `https://app.eu.snyk.io` | `https://api.eu.snyk.io` |
| `SNYK-AU-01` | `https://app.au.snyk.io` | `https://api.au.snyk.io` |
| `SNYK-GOV-01` | `https://app.snykgov.io` | `https://api.snykgov.io` (the docs table lists no API URL; confirm it with the user) |

Single-tenant (Snyk Private Cloud) users give their own URL as `SNYK_API_URL`. `api-scan.py` refuses hosts outside `*.snyk.io` and `*.snykgov.io`, so ask the user before going further with such a URL.

Apply the answer for this session: `export SNYK_API_URL=<api base>`, or pass `--region <code>` to `run-scans.sh` and `api-scan.py`. The scripts export `SNYK_API` from it, so the CLI and the REST calls use the same region. Do this **before** a browser login: for regions other than US-01, Snyk requires the environment to be set before authenticating. Run `"$SNYK_BIN" config environment <code>` (CLI 1.1293.0 or later) only if the user wants the region saved in the CLI config for later sessions, because it changes their global CLI settings. Re-run `check-snyk-auth.sh` afterwards. `python3 "$SKILL_DIR/scripts/api-scan.py" region --snyk-bin "$SNYK_BIN"` prints what API mode will use. It needs no token, and exits 3 when the region is unknown. API mode does not guess inside the scripts: with no region, `run-scans.sh --api-target` and `api-scan.py` exit with an error. So in API mode pass `--region SNYK-US-01` when no region is set, and ask the user only if that returns a `401`.

### 3. Choose the org, repository and branch, then run the scans

#### Confirm the target with the user

Ask these one per message, in order, and skip any the user's words already settle. Show what you detected as one of the options, labelled a, b, ..., not as a recommendation or a done decision.

1. **Org.** Run `check-snyk-auth.sh` and read `configured org` (when it says `<none>`, the account's preferred org is used). If a token is available, list the orgs the user can reach:

   ```bash
   python3 "$SKILL_DIR/scripts/api-scan.py" orgs --snyk-bin "$SNYK_BIN"
   ```

   Offer that list and say which org is the CLI's configured one, without recommending it. With only a browser login and no API token, the orgs cannot be listed: name the configured or preferred org and ask whether to use it or another (the slug or ID is under Settings, General in Snyk). Pass the choice as `--org <id-or-slug>`. It applies to both scanners and to API mode.
2. **Repository.**
   - **CLI mode:** detect the current repository (`git rev-parse --show-toplevel` and `git remote get-url origin`, when they work) and offer: this repository (name and path), another local path the user gives, or a repository imported into Snyk, which switches CSA to API mode.
   - **API mode:** list the org's imported repositories and ask which one. Prefer the id when names repeat.

     ```bash
     python3 "$SKILL_DIR/scripts/api-scan.py" targets --org <org> --snyk-bin "$SNYK_BIN"
     ```

     The list marks targets whose integration cannot run Snyk Code through the API (`no Snyk Code via API: github`). The same repository is often imported twice, once through `github` and once through a supported integration. Then `api-scan.py` runs CSA on the target chosen and Snyk Code on the supported import of the same repository URL, and logs which one it used. When the scope includes Snyk Code and the repository has no supported import, say so before scanning and offer: CSA only, CLI mode on a local checkout, or going ahead with Snyk Code reported as failed.
3. **Branch.**
   - **CLI mode:** CLI mode scans files on disk, not a branch. Show the current branch (`git branch --show-current`) and whether the tree has uncommitted changes (`git status --porcelain`), and offer: scan the checkout as it is (uncommitted changes included), or scan another branch. For another branch, do not check it out, stash, or reset in the user's working tree. Make a separate worktree for the scan instead, and remove it once the report is built:

     ```bash
     scan_dir="$(mktemp -d "${TMPDIR:-/tmp}/snyk-evo.XXXXXX")/scan"
     git worktree add --detach "$scan_dir" <branch>
     ```
   - **API mode:** ask which branch. When the repository is also checked out here, offer its default branch (`git symbolic-ref --short refs/remotes/origin/HEAD`) and the current branch as choices. Always pass `--branch`. `run-scans.sh` falls back to `main` without it, and the repository may not have a `main`.
   - Both scanners test the same branch. In API mode there is no local checkout to match.

Restate the target in one line (`region / org / repository / branch, scope, mode, report`), then run. Pass `--region <code>` when the user chose the region in this session, and `--region SNYK-US-01` in API mode when none is set.

#### Run the scans in parallel

Run from the root of the chosen repository: `cd` to it, or to `$scan_dir` for another branch. From a worktree, save `project="$PWD"` before the `cd` and pass `"$project/.snyk-evo"` as the out-dir, so the results stay with the user's project. Pass `--org <org>` when the user chose one. The CSA scan takes several minutes on larger repositories, so run this in the background or with a generous timeout (30 minutes or more), and wait for it to finish rather than polling its files.

**CLI mode:**

```bash
sh "$SKILL_DIR/scripts/run-scans.sh" "$SNYK_BIN" .snyk-evo             # options 1 and 3: CSA + Snyk Code
sh "$SKILL_DIR/scripts/run-scans.sh" "$SNYK_BIN" .snyk-evo --no-code   # option 2: CSA only
```

**API mode (SCM target).** List the org's imported targets, then scan one by id, `owner/repo` name, or URL. Both tests start at once: a test cannot combine CSA with another scanner, so CSA and Snyk Code are two tests on the same repository and branch.

```bash
python3 "$SKILL_DIR/scripts/api-scan.py" targets --snyk-bin "$SNYK_BIN"
sh "$SKILL_DIR/scripts/run-scans.sh" "$SNYK_BIN" .snyk-evo --org <org> --api-target <target-id-or-owner/repo> --branch <branch>             # options 1 and 3
sh "$SKILL_DIR/scripts/run-scans.sh" "$SNYK_BIN" .snyk-evo --org <org> --api-target <target-id-or-owner/repo> --branch <branch> --no-code   # option 2
```

Either test can run alone: `api-scan.py scan --scanner csa|code --target <target> --branch <branch>`. The CSA test names the target by id (`snyk_ref`). The Snyk Code test names the repository by URL, SCM integration and branch (`{"type": "scm", "repo_url": ..., "integration_id": ..., "ref": <branch>}` with `scan_config.sast`), which `api-scan.py` reads from the target.

The API calls need a token: `SNYK_TOKEN` (or `SNYK_PAT`), or the API token the CLI stored with `snyk auth --auth-type=token`. An OAuth browser login alone is not enough for the REST API. In that case, ask the user to set `SNYK_TOKEN` for the session. The org comes from `--org`, then `SNYK_ORG_ID`, then `snyk config get org`, and the region as described in "The Snyk region" (step 2): US-01 unless set or rejected.

`run-scans.sh` deletes earlier results first, because a results file left from an earlier run would otherwise be mistaken for the result of a scan that failed. It starts both scanners at once and waits for both. It writes, in `.snyk-evo/`:

| File | Contents |
|------|----------|
| `results.json` | CSA findings: `{"scan_id": ..., "findings": [{title, severity, description, locations, fix_plan}]}`. In API mode it is converted from the REST findings to the same shape, with `test_id` instead of `scan_id`. |
| `api-findings.json` | API mode only: the raw REST findings of the CSA test, every page merged. Descriptions there carry `## Suggested fix` and `## Exploit walkthrough` sections. |
| `api-code-findings.json` | API mode only: the raw REST findings of the Snyk Code test. |
| `csa-stderr.txt` | CSA progress and errors. |
| `snyk-code.sarif`, `snyk-code-console.txt` | Snyk Code results and console output. In API mode the SARIF is converted from the REST findings (rule id, level, CWE, file and line), so the reports read it the same way, and the console file holds `api-scan.py`'s log. |
| `status.txt` | One line per scanner: name, exit code, outcome. |

It prints the CSA summary from `summarize-results.sh` (step 4) followed by `status.txt`. It exits `0` when the CSA scan completed, with or without findings, and `1` when it did not. A Snyk Code failure shows in `status.txt` (`failed` or `no-supported-files`) but does not fail the run.

**What the CLI prints now.** `snyk rift test --experimental` prints its report to the console (`N vulnerabilities found.`, `Scan ID: ...`, then one ` ✗ [SEVERITY] Title` block per finding with `Finding ID`, `Path: file, line N to M`, a description and `Fix:`). It no longer writes `rift.log` or `fixes.md`. `--json` and `--sarif` print machine-readable output to stdout instead, and `run-scans.sh` redirects `--json` to `results.json`. To run the CSA scan alone:

```bash
mkdir -p .snyk-evo && rm -f .snyk-evo/results.json
"$SNYK_BIN" rift test --experimental --json > .snyk-evo/results.json 2> .snyk-evo/csa-stderr.txt
scan_rc=$?
```

Useful flags (check `"$SNYK_BIN" rift test --help` for the current list, since the command is experimental):

| Flag | Purpose |
|------|---------|
| `--org=<org-id-or-slug>` | Use a specific Snyk organization instead of the account's preferred one (`run-scans.sh --org <id>` passes it to both scanners) |
| `--severity-threshold=low\|medium\|high\|critical` | Only report findings at or above this severity |
| `--focus=default\|all` | Which classes of issue to prioritize (`api-scan.py scan --focus` sets the same in API mode) |
| `--json`, `--sarif`, `--html` | Print that format to stdout instead of the console report |
| `--remote-repo-url=<url>` | Set or override the repository URL recorded with the scan |
| `--include-ignores` | Include findings that have been ignored in Snyk |
| `-d` | Debug logging (very verbose; use when diagnosing failures) |

### 4. Decide the outcome from the results file

`run-scans.sh` already runs this. To run it yourself:

```bash
sh "$SKILL_DIR/scripts/summarize-results.sh" .snyk-evo/results.json "$scan_rc"
```

**Do not decide whether the scan found anything from the exit code.** `rift test` returns `0` both when it finds vulnerabilities and when it finds none, so `0` only means the scan ran. It does not follow the usual Snyk convention of `1` for findings (`1` has not been observed; if you see it, treat it like `0` and trust the results file). Observed behavior:

| Situation | Exit code | `results.json` | Console |
|-----------|-----------|----------------|---------|
| Vulnerabilities found | `0` | `{"findings":[...]}` | `N vulnerabilities found.` |
| Clean project | `0` | `{"findings":[]}` | `No vulnerabilities found.` |
| Scan failed (bad token, nothing scannable, ...) | `2` | empty or not written | an `ERROR` block |

`summarize-results.sh` applies these rules and prints `scan outcome: findings`, `clean`, or `failed`. It exits `0` when the scan completed (with or without findings) and `1` when it did not. Its exit code is not the Snyk CLI exit code. Report exactly what it says: never describe a `failed` outcome as "no issues found", and never describe a `clean` outcome as a failure because of the exit code. It uses `jq` or `python3` when installed; otherwise it falls back to `grep` and lists only severity and title, so read `results.json` for locations and details. In API mode a failed or timed-out remote test counts as `failed` the same way. `csa-stderr.txt` says why.

Snyk Code uses the usual convention: `0` no issues, `1` issues found, `2` failure, `3` no supported files. `status.txt` records which one happened.

Add `.snyk-evo/` to `.gitignore` or delete it afterwards unless the user wants it kept. Do not commit scan output unasked.

### 5. Build the report

Build it when the CSA outcome is `findings`. For options 1 and 3, `status.txt` must also show `snyk-code ... findings` or `clean`. If Snyk Code failed, say why from `snyk-code-console.txt` and offer option 2 instead. Skip this step when the CSA scan failed, or when the user asked for a scan and no report. When the user already has results and wants only a report, start here.

**Read [REPORTS.md](REPORTS.md) and follow it.** It has the review rules, the fields you write, and the page structure. In outline:

```bash
R="$SKILL_DIR/scripts"; OUT=.snyk-evo/report
python3 "$R/normalize.py" --csa .snyk-evo/results.json --sast .snyk-evo/snyk-code.sarif --out "$OUT" --repo "$PWD"   # option 2: no --sast
python3 "$R/candidates.py" "$OUT"          # writes decisions.json; review every entry, then add the cards
python3 "$R/aggregate.py" "$OUT"           # options 1 and 2
python3 "$R/render_findings.py" "$OUT"     #   -> security-risks.html or csa-findings.html
python3 "$R/stats.py" "$OUT"               # option 3
python3 "$R/render.py" "$OUT"              #   -> csa-vs-sast.html
python3 "$R/verify.py" "$OUT/<page>.html" "$OUT"
```

In API mode pass `--csa .snyk-evo/api-findings.json`, which keeps the exploit walkthroughs, and `--sast .snyk-evo/api-code-findings.json`, which keeps the data flows used to group Snyk Code results into vulnerabilities. Pass the directory that was scanned as `--repo` (the worktree, if you made one). API mode scans no local directory: pass a local checkout of the same branch as `--repo` if there is one, or leave it out, and the report then shows no code snippets. Run `git worktree remove "$scan_dir"` only after the report is built and verified, because the report reads code snippets from it. The review is the part that needs judgment. Unreviewed duplicate and match proposals lean toward "CSA only", which overstates CSA's share and the risk count. A page built with `--allow-unreviewed` is marked DRAFT. Look at the page in a browser before handing it over, and don't publish it or share it externally unless the user asks.

### 6. Report the results

Lead with the CSA outcome (`findings`, `clean`, or `failed`). If `failed`, say so and why, using `csa-stderr.txt` and the troubleshooting table, instead of reporting results. Then:

- Total CSA findings by severity.
- For each high/critical finding: title, file and line, why it is exploitable, and the suggested fix.
- Snyk Code's outcome and result count (options 1 and 3).
- The path to the report you built and its headline numbers: distinct risks and how many are critical or high (options 1 and 2), or the comparison counts (option 3).
- Where the full results are (`.snyk-evo/results.json`, `.snyk-evo/snyk-code.sarif`, the report HTML).

Only change code to fix findings if the user asks. After fixing, re-run the scans and compare the new outcome.

## Troubleshooting

| Symptom | Cause and fix |
|---------|---------------|
| `open ...snyk-cli/<version>.lock: operation not permitted`, or denied connections to `api.snyk.io` | The agent's sandbox blocks the CLI's cache write or the network. Not a CLI or scan fault. Run `scripts/preflight.sh` (which redirects the cache automatically) and follow PERMISSIONS.md. In auto mode name the Snyk hosts in `allowed_domains`. |
| `Failed to start the proxy!: listen tcp 127.0.0.1:0: bind: operation not permitted` | The CLI starts a local proxy and the sandbox refuses the port. Older builds (1.1308.x) did it only for `--version`, `config` and `auth`; 1.1309.1 does it for `rift test` and `whoami` too. The user's setting is `sandbox.network.allowLocalBinding: true` (`setup-permissions.sh --local-binding`), which keeps the sandbox on. See PERMISSIONS.md. |
| `TLS certificate error (SNYK-CLI-0020)` or `x509 ... OSStatus -26276` on macOS | The sandbox blocks the OS trust service the Go-based CLI uses. A user setting, `sandbox.enableWeakerNetworkIsolation`, with a security trade-off. See PERMISSIONS.md. Do not use `--insecure` unless the user explicitly consents. |
| `Command is experimental (SNYK-CLI-0015)` | Add `--experimental`. |
| `missing Snyk organization UUID — run snyk auth or pass --org` | Usually the CLI is **not authenticated** or the token is invalid. In a **sandbox** it can instead be the org lookup failing on TLS (macOS): check `preflight.sh`, and see PERMISSIONS.md. Run `check-snyk-auth.sh`. If auth is fine, pass `--org=<org-id>` or run `snyk config set org=<org-id>`. |
| `no scannable files found here` (exit `2`, no results file) | The directory has no source files the scan can use: everything was ignored, binary, empty, or over 1 MB. Run from the project root, or check `.gitignore`/`.snykignore`. |
| `Unspecified Error (SNYK-CLI-0000)` with exit `2` | The scan failed; read the detail lines below the error. Bad credentials produce this too, so re-run `check-snyk-auth.sh`. |
| `401 Unauthorized` / `SNYK-0005` | Token invalid, expired, or wrong region. Check the `region:` line of `check-snyk-auth.sh`, ask the user which region the account is in (the first time US-01 was assumed), then re-authenticate. |
| `code scanning is off ... until an admin fixes it` | The organization does not have Snyk Code / Evo code scanning enabled. A Snyk org admin must enable it, or use `--org` for an org where it is enabled. |
| `rift test --help` prints the general CLI help | The CLI is too old. Re-run `install-snyk-cli.sh` with `SNYK_FORCE_INSTALL=1` (or `SNYK_CLI_CHANNEL=preview`). |
| API mode: `401 Unauthorized` | The token is invalid, expired, or for another region (US-01 was assumed). Ask the user which region the account is in and pass `--region` or set `SNYK_API_URL` (for example `https://api.eu.snyk.io`). |
| API mode: `the Snyk region is unknown` | No region came from `--region`, `SNYK_API_URL`, `SNYK_URL`, `SNYK_API` or the CLI endpoint. Re-run with `--region SNYK-US-01`, and ask the user for the region only if that is rejected. |
| API mode: `403 Forbidden` | The org lacks the entitlement for that scanner (`evoCodeScanningAgent` for CSA, Snyk Code for SAST), or the token cannot reach that org. Check `--org`. |
| API mode: `no target matches` | The repository is not imported into this org. Run `api-scan.py targets` and use an id or `owner/repo` from that list. The same repository can be imported more than once, so prefer the id when names repeat. |
| API mode: job still running at timeout | Raise `--timeout`, or fetch the result later with `api-scan.py findings --test <test-id>` (add `--scanner code` for Snyk Code). The job ids are in `.snyk-evo/api-job.json` and `.snyk-evo/api-code-job.json`. |
| API mode: Snyk Code `failed` with "integration, which the Test API cannot run Snyk Code against" | The target was imported through the plain `github` integration and the repository has no import through a supported one. Import it through the GitHub Cloud App or another supported integration, or run Snyk Code in CLI mode on a checkout. The CSA result still stands. |
| `status.txt` shows `snyk-code 2 failed` | Read `snyk-code-console.txt`. A common cause is Snyk Code not being enabled for the org (an org admin enables it in Settings > Snyk Code). |
| `status.txt` shows `snyk-code 3 no-supported-files` | Snyk Code found no files it supports here. Skip the comparison report and say so. |
| `snyk auth` hangs on a remote machine | The OAuth callback cannot reach `127.0.0.1:8080`. Kill it and use `snyk auth --auth-type=token` or `SNYK_TOKEN`. |
| Browser errors such as `Missing X server or $DISPLAY` during `snyk auth` | Harmless on headless machines; use the printed URL. |
| Network or TLS errors | Corporate proxy: set `HTTPS_PROXY`; custom CA: set `NODE_EXTRA_CA_CERTS`. As a last resort, and only with user consent, `--insecure`. |

For deeper diagnosis run the failing command with `-d` and pipe it to `snyk doctor --stdin`.

## Security rules

- Permissions are the user's to grant. When a write or connection is denied, ask once with the full list (PERMISSIONS.md). Do not edit the
  agent's settings or sandbox configuration yourself, do not split a denied command into smaller steps, and do not look for another route
  to the same access. If the user declines, say what could not be done and offer the manual `!` command or CLI-less alternatives.
- Never print, log, or commit `SNYK_TOKEN` or any credential. Don't put tokens directly in command lines that get echoed into transcripts.
- Don't disable TLS verification (`--insecure`) without the user's explicit consent.
- Scan output can contain code snippets from the repository; treat it as sensitive as the code itself.
