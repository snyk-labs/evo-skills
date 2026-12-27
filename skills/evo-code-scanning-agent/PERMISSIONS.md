# Running the scan in a sandboxed agent

The scan works in a sandboxed agent such as Claude Code's Bash sandbox. A skill cannot grant itself access, and neither can a plugin:
sandbox settings live only in the user's own settings files. So the skill is built to need as little as possible, and to say exactly
what is missing when something is.

## What the skill does by itself (no settings, no prompts)

| Sandbox limit | What the skill does |
|---------------|---------------------|
| The CLI's cache and config folders (`~/Library/Caches/snyk`, `~/.config/configstore`) are read-only | `scripts/snyk-env.sh` checks them and, only when they are not writable, points `HOME` and the `XDG_*` folders at `$TMPDIR/snyk-evo-home`. A normal terminal is untouched and keeps its login. Every script sources it; use `scripts/with-snyk-env.sh <command>` for a direct `snyk` or `api-scan.py` call |
| The CLI writes its config under `~/.config/configstore` | Only the cache needs redirecting. The config folder is left in place and read-only, so the CLI reads the user's existing Snyk login itself (nothing is copied or printed). With no stored login, the user runs `! snyk auth` once (outside the sandbox), or sets `SNYK_TOKEN`: `snyk auth` itself cannot run in the sandbox (OAuth: "no available port"; `--auth-type=token`: proxy bind, then TLS, then a read-only config). `SNYK_EVO_ISOLATE_CONFIG=1` uses an empty config instead |
| Snyk hosts are not on the network allowlist | In auto mode, name the hosts in the Bash call's `allowed_domains` (the classifier reviews them for that one command). Otherwise see the one-time setup |
| The CLI download and `~/.local/bin` | The installer uses `$TMPDIR/snyk-evo-home/bin` when `HOME` is redirected (`SNYK_INSTALL_DIR` overrides) |

Hosts to name: `api.snyk.io` and `app.snyk.io` (US-01), `downloads.snyk.io` when the CLI must be installed, and the regional
hosts (`api.eu.snyk.io`, `api.us.snyk.io`, `api.au.snyk.io`, `api.snykgov.io` and their `app.` twins) for other regions.

This is the same pattern that lets other CLI skills run in a sandbox: redirect the folders the tool writes to a temp folder, and
declare the hosts for the command. It needs no change to the user's settings.

## What the skill cannot work around

The Snyk CLI is a Go program. On macOS one sandbox limit stops every scan, and it is a user setting. A second looks like a blocker but usually is not:

| Symptom | Setting | Trade-off |
|---------|---------|-----------|
| `TLS certificate error (SNYK-CLI-0020)`, or `x509 ... OSStatus -26276` | `sandbox.enableWeakerNetworkIsolation: true` | Lets sandboxed commands reach the macOS trust service. Claude Code documents it as reducing isolation, a possible data-exfiltration path. `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE` and `GODEBUG` do not avoid it (tested). Neither does `--insecure` (see below) |
| `Failed to start the proxy!: ... bind: operation not permitted` | `sandbox.network.allowLocalBinding: true` | Only `snyk --version` and `snyk config` hit this; `rift test`, `code test` and `whoami` do not (tested). The skill no longer probes with them. Needed only if a scan command itself prints it |

The agent must not set these, and `setup-permissions.sh` does not add them unless the user asks. The user decides. Do not use
`--insecure` to get around the TLS error without the user's explicit consent.

**`--insecure` is not a workaround in the sandbox (tested).** With the flag, the CLI starts its own local proxy to skip certificate checks, so
`whoami`, `rift test` and `code test` all fail with `Failed to start the proxy!: ... bind: operation not permitted`. It swaps the TLS
blocker for the port-binding one, so the user would still need `sandbox.network.allowLocalBinding`. It would also send source code over
connections whose certificates are not checked, so the skill does not use it. `enableWeakerNetworkIsolation` keeps verification on.

When TLS is the only blocker there are two ways forward, and the user picks one: (1) approve, through the agent's normal permission prompt, running the skill's own scripts (`check-snyk-auth.sh`, `run-scans.sh`) outside the sandbox, one at a time; if that is denied, do not rebuild the same command from smaller steps; or (2) run `! sh <skill-dir>/scripts/setup-permissions.sh --apply --macos-tls` once.

## One-time setup (the user runs it)

For users who prefer settings to per-command approval, or who are not in auto mode:

```
! sh <skill-dir>/scripts/setup-permissions.sh                                 # shows what it would change, writes nothing
! sh <skill-dir>/scripts/setup-permissions.sh --apply                         # allowedDomains only (*.snyk.io, downloads.snyk.io)
! sh <skill-dir>/scripts/setup-permissions.sh --apply --macos-tls            # also the macOS TLS setting (add --local-binding only if a scan command prints the bind error)
```

(`!` runs the command in the Claude Code session, outside the sandbox. In other agents, run it in a normal terminal.) It merges keys
into `~/.claude/settings.json`, keeps every other key, never adds a value twice, writes a `.bak` copy first, and refuses a file it
cannot parse. Options: `--region eu|us|au|gov|all` adds regional hosts; `--persist-login` also allows writes to the real CLI cache and
`~/.config/configstore`, so a stored login is kept instead of using `SNYK_TOKEN`; `--allow-install` adds `~/.local/bin`; `--file <path>`
targets another settings file. A new session may be needed for the change to apply.

Not used on purpose: `sandbox.excludedCommands` matches the command Claude starts (`sh .../run-scans.sh`), not the `snyk` process inside
it, so excluding `snyk *` would not help, and excluding the scripts would run them with full access.

## What the agent does

1. Run `OUT_DIR="$(sh "$SKILL_DIR/scripts/new-out-dir.sh")"`, then `sh "$SKILL_DIR/scripts/preflight.sh" "$SNYK_BIN" "$OUT_DIR"` once, before step 1. In auto mode, pass the Snyk hosts as the call's `allowed_domains`.
2. `ready` or `install-needed`: carry on.
3. `blocked`: preflight lists what is missing. Missing hosts: in auto mode re-run with them in `allowed_domains`. The two macOS settings, or
   hosts outside auto mode: tell the user, in **one** message, what is needed and why, and give them the setup command. Wait. Do not
   probe other paths or hosts one at a time, and do not rebuild a denied command from smaller steps.
4. After the user says it is done, re-run preflight. Continue only on `ready`.
5. Never edit the agent's own settings or permission files to grant yourself access. Only the user does that.

## Other environments

- **Other agents (Cursor, Codex, Gemini CLI) and CI:** allow outbound HTTPS to the hosts above for the commands the skill runs, give the
  job a writable `HOME`, and set `SNYK_TOKEN` as a secret.
- **An organisation** can distribute the same keys through Claude Code's managed settings.
- **No settings changes possible:** run the scan yourself and give the agent the results. In Claude Code, type `!` and the command:

  ```
  ! sh <skill-dir>/scripts/run-scans.sh snyk "$(sh <skill-dir>/scripts/new-out-dir.sh)"
  ```

  Then ask the agent to build the report from the out-dir the script printed (`out-dir:`) (step 5 of SKILL.md).

Skills can pre-approve their own Bash commands with `allowed-tools` (this one does), which removes the permission prompts but does
not change what the sandbox allows.
