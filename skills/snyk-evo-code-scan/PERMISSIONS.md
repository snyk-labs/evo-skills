# Permissions the scan needs

A skill cannot grant itself access, and neither can a plugin: Claude Code's sandbox settings live only in the user's own settings
files. So the scan needs a **one-time setup by the user**, after which every scan runs with no prompts. Run it once, per machine:

```
! sh <skill-dir>/scripts/setup-permissions.sh            # shows what it would change, writes nothing
! sh <skill-dir>/scripts/setup-permissions.sh --apply    # applies it to ~/.claude/settings.json (a backup is kept)
```

(`!` runs the command in the Claude Code session, outside the sandbox. In other agents, run it in a normal terminal.)

Read the rest of this page when `scripts/preflight.sh` prints `preflight: blocked`, or when a scan fails with `operation not
permitted`, `permission denied` or a connection error. These are restrictions of the environment the agent runs in (a command
sandbox, a proxy allowlist, file permissions). They are not scan errors, and retrying the same command will not fix them.

## What the scan needs

| Need | What | Why |
|------|------|-----|
| Network | `*.snyk.io` (US-01; this covers `api.snyk.io` and `app.snyk.io`) | Scan, authentication, REST API |
| Network | the regional hosts when the account is not in US-01: `*.eu.snyk.io`, `*.us.snyk.io`, `*.au.snyk.io`, `*.snykgov.io` | Same, for that region |
| Network | `downloads.snyk.io` (only when the CLI has to be installed or upgraded) | CLI download and checksum |
| Write | the Snyk CLI cache: macOS `~/Library/Caches/snyk`, Linux `~/.cache/snyk` | The CLI takes a lock file there on every command, so without it even `snyk --version` fails |
| Write | the Snyk CLI config: `~/.config/configstore` | `snyk auth` stores credentials there. Other CLIs that use `configstore` keep their settings in the same folder |
| Write | `~/.local/bin` (only when the CLI has to be installed) | Where `install-snyk-cli.sh` puts the binary. Off by default in the setup script (`--allow-install`) because it lets sandboxed commands add programs to a folder on `PATH` |
| Write | `<project>/.snyk-evo` | Scan results and the report. The project directory is already writable, so this needs no setting |
| Read | the project directory | What is scanned |

Observed on a sandboxed Claude Code session: the failures were `open ~/Library/Caches/snyk/snyk-cli/<version>.lock: operation not permitted`
and denied connections to `api.snyk.io:443`. Hosts beyond `*.snyk.io` have not been needed so far; if a run reports another denied
host, add it and tell the skill's maintainers. Nothing here needs root, and none of it reads other credentials (SSH keys, cloud
credentials) or other projects.

## What the setup script changes

It merges these keys into the user's Claude Code settings, keeps every other key, never adds a value twice, and writes a
`.bak` copy first:

```json
{
  "sandbox": {
    "network": { "allowedDomains": ["*.snyk.io", "downloads.snyk.io"] },
    "filesystem": { "allowWrite": ["~/Library/Caches/snyk", "~/.config/configstore"] }
  }
}
```

(Linux uses `~/.cache/snyk`; `--region eu|us|au|gov|all` adds the regional hosts; `--allow-install` adds `~/.local/bin`;
`--file <path>` targets another settings file, for example a project's `.claude/settings.local.json`. In a project file, paths
starting `./` are relative to the project root; in user settings they are relative to `~/.claude`, so the script writes `~/`-prefixed
paths.) These are the documented `sandbox.network.allowedDomains` and `sandbox.filesystem.allowWrite` keys. They apply to child
processes, so they cover the CLI that `run-scans.sh` starts. They do not make anything run outside the sandbox.

Not used on purpose: `sandbox.excludedCommands` matches the command Claude starts (`sh .../run-scans.sh`), not the `snyk` process
inside it, so excluding `snyk *` would not help, and excluding the scripts would run them with full access.

## What the agent does

1. Run `sh "$SKILL_DIR/scripts/preflight.sh" "$SNYK_BIN" .snyk-evo` once, before step 1.
2. `ready` or `install-needed`: carry on. Step 1 installs the CLI.
3. `blocked`: stop. Tell the user the scan needs the one-time setup, give the two commands at the top of this page and what
   preflight listed, in **one** message, and wait. Do not probe other paths or hosts one at a time.
4. After the user says it is done, re-run preflight. Continue only on `ready`. If the setting does not take effect, a new session picks it up.
5. Never edit the agent's own settings or permission files to grant yourself access. Only the user does that.
6. If the agent offers a per-command approval to run outside its sandbox, request it for the skill's own scripts (`preflight.sh`,
   `install-snyk-cli.sh`, `check-snyk-auth.sh`, `run-scans.sh`, `api-scan.py`), one at a time, so the user approves a known command and
   not an ad-hoc one. If it is denied, do not rebuild the same command from smaller steps. Give the user the setup command, or the
   command to run themselves, and wait.

## Other ways to apply it

- **Interactively:** `/sandbox` in Claude Code manages the same restrictions.
- **Other agents (Cursor, Codex, Gemini CLI) and CI:** allow outbound HTTPS to the hosts in the table, and write access to the cache and
  config paths, for the commands the skill runs. In a CI job, give the job the same network egress and a writable `HOME`, and set
  `SNYK_TOKEN` as a secret.
- **An organisation** can distribute the same keys to every developer through Claude Code's managed settings.
- **No settings changes possible:** run the scan yourself and give the agent the results. In Claude Code, type `!` followed by the command:

  ```
  ! sh <skill-dir>/scripts/run-scans.sh snyk .snyk-evo
  ```

  Then ask the agent to build the report from `.snyk-evo/` (step 5 of SKILL.md).

Skills can pre-approve their own Bash commands with `allowed-tools` (this one does), which removes the permission prompts, but that
does not change what the sandbox allows. The settings above do.
