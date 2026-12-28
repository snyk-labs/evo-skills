# Running in a sandboxed agent

A skill cannot grant itself access, and this one never edits the agent's settings. Sandbox settings are the user's. The setup is built to need as little as possible and to say exactly what is missing.

## What `scripts/preflight.sh` checks

| Check | Why |
|---|---|
| `api.snyk.io` (or your region's API host) is reachable | The tenant lookup and the verify request go there |
| `app.snyk.io` is reachable | Only when no token is set: the browser login link |
| `downloads.snyk.io` is reachable | Only when the Snyk CLI has to be installed |
| The token file can be written: `~/.npmrc` (npm), `~/.netrc` (pip, Go), `~/.nuget/NuGet/NuGet.Config` (NuGet) | The token has to be stored somewhere outside the project |
| The Snyk CLI can open a local port | Only a note: `snyk auth` needs one. `SNYK_TOKEN` avoids it |

It prints `needs-hosts:` and `needs-writes:` with what is missing and ends with `preflight: ready` or `preflight: blocked`. It exits 0 either way (a blocked write is information, and a failed call looks like an error to the user); `--strict` exits 3 when blocked. It also prints the detected ecosystems and whether a token is available.

## What to do about each

- **Hosts.** In auto mode the agent names them in the Bash call's `allowed_domains`. Otherwise allow them in the agent's network settings. Regional hosts: `api.eu.snyk.io`, `api.us.snyk.io`, `api.au.snyk.io`, `api.snykgov.io`, and their `app.` twins.
- **Writes.** The agent does not ask in chat: it runs this skill's own scripts with the sandbox disabled for that call, and the agent's permission prompt is where you approve. Do not allowlist `~/.npmrc` or `~/.netrc`: they are credential files. The better trade is to approve running this skill's own scripts outside the sandbox, through the normal permission prompt, for the few commands that need it. Or run it yourself in your terminal:

  ```
  ! sh <skill-dir>/scripts/configure.sh apply --scope user --ecosystem npm
  ```

  (`!` runs a command in the Claude Code session, outside the sandbox. In other agents use a normal terminal.)
- **The CLI's local port** (`bind: operation not permitted`, `no available port`). The setting is `sandbox.network.allowLocalBinding: true`, and it keeps the sandbox on. Without it, run the login outside the sandbox, or set `SNYK_TOKEN`.
- **No settings changes possible.** Set `SNYK_TOKEN` and `SNYK_TENANT_ID`, use `--scope project --token-ref env`, and put `SNYK_TOKEN` in the environment of whatever runs the install. The only file written is the project `.npmrc`, with `${SNYK_TOKEN}` as a reference and no secret.

Other agents (Cursor, Codex, Gemini CLI) and CI: allow outbound HTTPS to the hosts above, give the job a writable home, and set `SNYK_TOKEN` as a secret.

## After setup: installs in a sandboxed agent

Once the project's `.npmrc` points at the registry, every `npm install` an agent runs goes to `api.snyk.io` (or your regional host). A sandbox that does not allow the host fails the first install with an npm `E403` that mentions `allowed_domains`. It looks like a policy block and is not one. In auto mode the agent can re-run it with the host named; to stop it recurring, add the host to your own sandbox network allowlist. The skill does not edit settings.

## To stop being prompted at all (your decision)

The prompt cannot be removed from inside the skill. If you trust this skill's scripts and want no prompt, Claude Code lets you add `configure.sh` and `auth-headless.sh` to `sandbox.excludedCommands` in your own settings, which runs them unsandboxed without asking. The cost is that those scripts then run with full access to your machine, so read them first (they are plain `sh`, under `scripts/`). The skill never edits your settings to do this.
