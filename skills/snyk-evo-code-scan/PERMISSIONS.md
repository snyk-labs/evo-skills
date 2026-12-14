# Permissions the scan needs

Read this when `scripts/preflight.sh` prints `preflight: blocked`, or when a scan fails with
`operation not permitted`, `permission denied`, or a connection error. These are restrictions of the
environment the agent runs in (a command sandbox, a proxy allowlist, file permissions). They are not
scan errors, and retrying the same command will not fix them.

## What the scan needs

| Need | What | Why |
|------|------|-----|
| Network | `*.snyk.io` (US-01; this covers `api.snyk.io` and `app.snyk.io`) | Scan, authentication, REST API |
| Network | the regional equivalent when the account is not in US-01: `*.eu.snyk.io`, `*.us.snyk.io`, `*.au.snyk.io`, `*.snykgov.io` | Same, for that region |
| Network | `downloads.snyk.io` (only when the CLI has to be installed or upgraded) | CLI download and checksum |
| Write | the Snyk CLI cache: macOS `~/Library/Caches/snyk`, Linux `~/.cache/snyk` | The CLI takes a lock file there on every command, so without it even `snyk --version` fails |
| Write | the Snyk CLI config: `~/.config/configstore` | `snyk auth` stores credentials there |
| Write | `<project>/.snyk-evo` | Scan results and the report |
| Write | `~/.local/bin` (only when the CLI has to be installed) | Where `install-snyk-cli.sh` puts the binary |
| Read | the project directory | What is scanned |

Observed on a sandboxed Claude Code session: the failures were `open ~/Library/Caches/snyk/snyk-cli/<version>.lock: operation not permitted`
and denied connections to `api.snyk.io:443`. Hosts beyond `*.snyk.io` have not been needed so far; if a run reports another denied
host, add it and tell the skill's maintainers.

Nothing here needs root, and none of it reads other credentials (SSH keys, cloud credentials) or other projects.

## What the agent does

1. Run `sh "$SKILL_DIR/scripts/preflight.sh" "$SNYK_BIN" .snyk-evo` once, before step 1.
2. `ready` or `install-needed`: carry on. Step 1 installs the CLI.
3. `blocked`: stop. Show the user the `needs` block that preflight printed and the snippet for their agent below, in **one**
   message, and ask them to apply it or to approve the scan commands. Do not probe other paths or hosts one at a time.
4. After the user says it is done, re-run preflight. Continue only on `ready`.
5. Never edit the agent's own settings or permission files to grant yourself access. Only the user does that.
6. If the agent offers a per-command approval to run outside its sandbox, request it for the skill's own scripts
   (`preflight.sh`, `install-snyk-cli.sh`, `check-snyk-auth.sh`, `run-scans.sh`, `api-scan.py`), one at a time, so the user approves a known
   command and not an ad-hoc one. If it is denied, do not rebuild the same command from smaller steps. Give the user the snippet,
   or the command to run themselves, and wait.

## Snippets for the user

### Claude Code

Add to `.claude/settings.local.json` (this project only) or `~/.claude/settings.json`. Adjust the region hosts to the account.

```json
{
  "sandbox": {
    "network": {
      "allowedDomains": ["*.snyk.io", "downloads.snyk.io"]
    },
    "filesystem": {
      "allowWrite": [
        "~/Library/Caches/snyk",
        "~/.cache/snyk",
        "~/.config/configstore",
        ".snyk-evo"
      ]
    }
  },
  "permissions": {
    "allow": [
      "Bash(sh */snyk-evo-code-scan/scripts/preflight.sh:*)",
      "Bash(sh */snyk-evo-code-scan/scripts/install-snyk-cli.sh:*)",
      "Bash(sh */snyk-evo-code-scan/scripts/check-snyk-auth.sh:*)",
      "Bash(sh */snyk-evo-code-scan/scripts/run-scans.sh:*)",
      "Bash(python3 */snyk-evo-code-scan/scripts/api-scan.py:*)"
    ]
  }
}
```

The setting names above follow Claude Code's sandbox and permission settings. Check them with `/sandbox` and `/permissions`, because the
names can change between versions. Without the file edit, `/sandbox` manages the same restrictions interactively.

### Other agents (Cursor, Codex, Gemini CLI, CI)

Allow outbound HTTPS to the hosts in the table, and write access to the cache, config and `.snyk-evo` paths, for the commands the skill
runs. In a CI job, give the job the same network egress and a writable `HOME`, and set `SNYK_TOKEN` as a secret.

### No sandbox changes possible

Run the scan yourself and give the agent the results. In Claude Code, type `!` followed by the command so it runs in the session:

```
! sh .claude/skills/snyk-evo-code-scan/scripts/run-scans.sh snyk .snyk-evo
```

Then ask the agent to build the report from `.snyk-evo/` (step 5 of SKILL.md).
