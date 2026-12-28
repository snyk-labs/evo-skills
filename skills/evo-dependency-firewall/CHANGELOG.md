# Changelog

## 0.12.0

- No more `<file>.snyk-df-backup` files. They were redundant: the script edits only its own lines, so nothing of yours is overwritten, and on a fresh project the "backup" was a copy of the skill's own output (the file is edited twice per run, and the second edit backed up the first). Earlier runs may have left `.npmrc.snyk-df-backup` in a project; it is safe to delete.

## 0.11.2

- README: add a terminal mock-up (`assets/readme-demo.svg`) of the setup run, in the same style as the Code Scanning Agent skill.

## 0.11.1

- Report wording: teammates' tokens fold into the "commit it" line, and the "Good to know" line drops flags such as `--tenant <id>` in favor of plain words.

## 0.11.0

- The report is now a four-line celebration that states what the firewall does for the user (malware, cooldown). It no longer ends with an undo command; removal is its own documented use case ("Remove it") that runs `configure.sh remove` on request.
- Confirmed on a real tenant: with no `always-auth`, a plain `npm install vercel@latest` reached the registry and the cooldown policy blocked the 69.10.0 release ("Newest allowed version is 69.6.1").

## 0.10.0

- Preflight exits 0 when blocked (`--strict` restores exit 3), so users no longer see a red failed call. It also prints the detected ecosystems and token availability, which replaces the separate `status` call.
- When a login is needed and writes are blocked, the CLI install and the login run as one unsandboxed command: one permission prompt, not two.
- The final report is capped at six short lines. It drops the "host assumed" line when verify passed, says "assumed npm" when no manifest was found, names the tenant only when there are several, and gives the full path for undo. It no longer claims where installs appear in Evo.

## 0.9.0 (2026-12-27)

- npm: `always-auth=true` is no longer written by default. A real project showed `npm warn Unknown project config "always-auth"` on every npm command, because npm 10+ ignores it (it only mattered to Yarn 1 and npm 6 and older). `--always-auth` adds it on request, and a re-run removes the line an earlier version wrote. Installs through the registry worked with it present; that they work without it is expected from how `_authToken` is scoped, and unverified until a test run.
- Sandboxed agents: once the project's `.npmrc` points at `api.snyk.io`, a later `npm install` is blocked by a sandbox that does not allow the host, with an npm `E403` that looks like a policy block. The setup report now says so, BLOCKED-INSTALLS.md has a row that tells the two apart, and PERMISSIONS.md has an "After setup" note.

## 0.8.2 (2026-12-27)

- A real run failed with `allowed_domains applies only to a command that runs in the sandbox`: the agent had added the host list to a call it also ran outside the sandbox. SKILL.md now says the host list is only for sandboxed calls, never combined with an unsandboxed one (which has full network access and needs none).
- `status` printed an empty `detected ecosystems:` for a directory with no manifest; it now says `none`.

## 0.8.1 (2026-12-27)

- Fix: `configure.sh` failed to parse under macOS's default shell (bash 3.2, which is `/bin/sh`) with `command substitution: line 165: syntax error near unexpected token 'newline'`, whenever it read the token from the Snyk CLI, which is the main path after a login. Bash 3.2 cannot parse a `case ... )` written inline inside `$( )`. The lookup is now a function (`cli_token`). A real run had to fall back to `dash`. The tests had never passed `--snyk-bin`, and `sh -n` does not parse command substitutions, so it was missed. New tests use a fake `snyk` for the CLI-token path, and the suite now runs under `sh`, `bash`, `dash` and in Alpine. No other script has the pattern.
- SKILL.md says how to get the login URL: run `auth-headless.sh` as a background task and read its output file for the `login-url:` line, instead of discovering it afterwards.

## 0.8.0 (2026-12-27)

- Fewer asks. A first real run showed two menus before any work: which ecosystem (the directory held only a static HTML file) and whether to run outside the sandbox. Now: with no manifest and no language in the request the agent defaults to npm and says so, and it no longer asks in chat before running outside the sandbox. It states the step in one line and makes the call; the agent's own permission prompt is the approval, so the user is asked once, not twice. A login call is skipped when a token is already available, which leaves one prompt (`configure.sh`).
- PERMISSIONS.md explains how a user who trusts the scripts can skip the prompt through their own settings, and why the skill does not do it for them.

## 0.7.0 (2026-12-27)

- npm: the split is now the default and nothing is asked. The project `./.npmrc` gets `registry=` and `always-auth=true` (no secret, safe to commit); `~/.npmrc` gets the host-scoped `//<host>/.../npm_portable/:_authToken=<token>` line, which npm applies only to a `.npmrc` that names that registry, so the token stays out of the project and no other project is affected. `--scope user` remains for "every project on this machine", used only when the user says so. The exit code 5 (NEEDS scope) is gone.

## 0.6.0 (2026-12-27)

- Sandbox-aware. New `scripts/preflight.sh`, run first, checks in one pass the Snyk hosts (API, app for the login link, downloads when the CLI must be installed), the files the token has to be written to (`~/.npmrc`, `~/.netrc`, the NuGet config) and, when a login may be needed, whether the CLI can open its local port. It prints `needs-hosts:` and `needs-writes:` and ends `preflight: ready` or `blocked`. A test run showed what a sandboxed agent hits: the Snyk hosts denied, then `~/.npmrc` not writable.
- SKILL.md: step 0 says to name the Snyk hosts in `allowed_domains` (auto mode) on every call that talks to Snyk, and what to do when a credential file cannot be written: ask once, run the skill's own scripts outside the sandbox through the permission prompt (which also fixes the CLI's local port), never allowlist the credential files, never edit settings, and offer the `!` command or the `--token-ref env` route if declined. A login that fails on `bind` or `proxy` is re-run outside the sandbox, not retried inside.
- `references/PERMISSIONS.md` explains each limit and what to do about it.
- `configure.sh` now tries `snyk config get api` first even in a redirected sandbox home, falling back to the login this skill stored in its scratch home.

## 0.5.0 (2026-12-27)

- No more asking for what can be inferred. SKILL.md now has the agent decide the ecosystem from the request ("this js project" means npm), then from static signals in the directory, then from its own judgement, and ask only when it truly cannot tell. A general request in a multi-language project sets up every detected ecosystem and says so. Unsupported ecosystems (Maven, Gradle, Cargo) get a plain "not covered", not a menu.
- Detection reads more files: `yarn.lock`, `pnpm-workspace.yaml`, `bun.lockb`, `uv.lock`, `poetry.lock`, `setup.cfg`, `go.work`, `*.fsproj`. Fixed NuGet detection, which required every pattern to match.
- Token: with no token found, the default is to sign the Snyk CLI in with one login link, not to offer a list of ways to authenticate. A user-created token is the fallback when sign-in cannot complete or verify says 401.
- The one remaining question is npm scope (project or user).
- Tests: 44 checks.

## 0.4.0 (2026-12-27)

- NuGet is automated: a user-level `~/.nuget/NuGet/NuGet.Config` that keeps the source name `nuget.org`, as the Evo UI shows. Created only when no such file exists or this skill made it; an existing file is left alone with instructions. `remove` deletes only a file this skill made. Tokens with XML-unsafe characters are refused.
- Go: the proxy URL has no trailing slash (`.../registry/golang,direct`), matching the Evo UI. PyPI and NuGet paths were already as shown there.
- Detection now also finds NuGet projects (`*.csproj`, `*.sln`, `nuget.config`, `Directory.Packages.props`).
- Tests: 37 checks, with a stub `go`.

## 0.3.0 (2026-12-27)

- npm registry path is `registry/npm_portable/` and `always-auth=true` is written, matching a working `.npmrc` from Snyk (the docs page says `npm/`). The host assumption (the region's API host, `api.snyk.io` for US-01) is confirmed by the same file. The pypi, Go and NuGet paths are still the documented ones and are unconfirmed.

## 0.2.0 (2026-12-27)

- Token: `snyk config get api` is tried before any login. The headless login only runs when the CLI holds no token.
- Tenant: no longer needs a pasted URL. `configure.sh` takes the tenant ID from `--tenant`, `SNYK_TENANT_ID` or `SNYK_DF_TENANT_ID`, else from `GET <api>/rest/tenants?version=2025-11-05` (first tenant; its name is printed and a note says when there are several). An explicit tenant now beats a URL found in existing config. A pasted URL is the fallback.
- Host: `--host`, `SNYK_DF_HOST`, else the API host of the region (`SNYK_API_URL`, `SNYK_API`, default `api.snyk.io`). This is an assumption (the docs do not name the host), flagged in the output and in the 404/no-response messages from verify.
- Tests: 29 checks, including tenant discovery and that the token never appears in a `curl` argument.

## 0.1.0 (2026-12-27)

First version.

- Set up the Dependency Firewall for npm (project `.npmrc` or user `~/.npmrc`), pip (`pip.conf` plus `~/.netrc`) and Go (`GOPROXY` plus `~/.netrc`). NuGet, Yarn, uv and Poetry are documented, not automated.
- `scripts/configure.sh` with `status`, `apply`, `verify` and `remove`. The token comes from `SNYK_TOKEN`, `SNYK_PAT` or `snyk config get api`, and is written only to mode-600 files. A pasted registry URL gives the host and tenant for every ecosystem; hosts outside `snyk.io` and `snykgov.io` are refused unless the user confirms. Needs-input cases have distinct exit codes (scope, endpoint, token) so the agent asks only for what is missing.
- The Snyk CLI loop is reused from `evo-code-scanning-agent`: `install-snyk-cli.sh` (reuse a `snyk` on PATH, else a checksummed download), `auth-headless.sh` (one login link, any device), and the sandbox-safe `snyk-env.sh`.
- Blocked-install guide: each npm, pip, NuGet and Go message mapped to its policy and the action, with a rule never to suggest bypassing the firewall.
- Unverified: whether `snyk config get api` yields a token the firewall accepts. The docs do not mention it. `verify` is what proves a token works, and a 401 sends the user to create a PAT or service account token. The result of `verify` has been tested against a stub, not a live tenant.
