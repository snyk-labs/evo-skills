<h1 align="center">Dependency Firewall skill</h1>

<p align="center">
  <strong>Ask your coding agent to put a firewall in front of your installs. It does the rest.</strong><br>
  Find the token, write the registry config, check it works, and explain any install it blocks.
</p>

---

## Get started

```bash
npx skills add snyk-labs/evo-skills --skill evo-dependency-firewall
```

Then, in Claude Code, Cursor, Codex or another agent, say:

> **Set up the Snyk Dependency Firewall for this project.**

<p align="center">
  <img src="assets/readme-demo.svg" alt="Illustrative mock-up of Claude Code running the Dependency Firewall skill and confirming that npm installs now go through the firewall" width="720">
  <br><sub>Illustrative mock-up. The login link is made up.</sub>
</p>

The agent detects your package manager, gets a Snyk token, and points `npm install`, `pip install` or `go get` at Snyk's registry proxy. It asks you nothing in the usual case: the registry line goes in the project's `.npmrc` (no secret) and the token in your `~/.npmrc`, so it never lands in the repo. It asks for the registry URL from Evo only if it cannot work out your tenant itself.

## Why use it

Malicious and compromised packages are published every week, and a newly published version is exactly when they do the most damage. The Dependency Firewall sits between your machine and the public registry and applies your policies before a package arrives. Turning it on means editing client config and handling a token. This skill removes that work.

| What you want | What the skill does |
|---|---|
| **No hand-editing config** | Writes `.npmrc` (project or user), `pip.conf`, `GOPROXY` and a user `NuGet.Config` for you, edits only its own lines, leaves no backup files in your project, and replaces rather than duplicates them on a re-run. |
| **No token handling** | Uses `SNYK_TOKEN` if set, then a token the Snyk CLI already stores, and only then signs the CLI in with one login link. The token goes only into a mode-600 file in your home, never into the project, a command line or the chat. |
| **No tenant lookup** | Finds your tenant ID from `SNYK_TENANT_ID`, or from the Snyk tenants API with your token. If that fails, paste any one registry URL from Evo and the skill builds the rest. |
| **A checked result** | Sends a request through the registry with your token and reports `ok`, `401`, `403`, `404` or no response, each with what to do. |
| **Blocked installs explained** | Paste the error. The skill names the policy (cooldown, known malware, known vulnerabilities, unmaintained) and the one next step, and never suggests going around the firewall. |
| **Easy to undo** | `remove` takes its lines back out. |

## What you need

- A Snyk tenant with Evo and Dependency Firewall (open preview). Policies are set by an admin in Evo, under **Application Supply Chain > Policies**.
- A Snyk token: an API token, a [personal access token](https://docs.snyk.io/developer-tools/snyk-api/authentication-for-api/personal-access-tokens-pats), or a service account token for CI. The skill finds one in `SNYK_TOKEN` or in a signed-in Snyk CLI, and helps you create one if neither exists.
- npm, pip, Go or NuGet: the four ecosystems the firewall supports. Yarn, uv and Poetry keep their own config and are documented, not automated.

No Python is required. The scripts are plain `sh`.

## How it works

1. **Look.** `configure.sh status` shows what is detected, which endpoint and token are available, and what already routes through the firewall.
2. **Token.** From the environment, then `snyk config get api`, then a one-time CLI login.
3. **Tenant.** From `SNYK_TENANT_ID`, or the first tenant the API returns (its name is shown). The host is assumed to be your region's API host, and verify checks it. Otherwise, one URL pasted from Evo. Only `snyk.io` and `snykgov.io` hosts are accepted, because the token is sent there.
4. **Apply.** Writes the config, with a `--dry-run` to preview it.
5. **Verify.** One request through the registry, and a plain-language result.

What it does not cover: packages already installed, local caches, virtual environments, and any machine or CI job without this config. See [`references/ECOSYSTEMS.md`](references/ECOSYSTEMS.md).

## Learn more

- [`SKILL.md`](SKILL.md): the full procedure the agent follows
- [`references/BLOCKED-INSTALLS.md`](references/BLOCKED-INSTALLS.md): every blocked-install message and what to do
- [`references/ECOSYSTEMS.md`](references/ECOSYSTEMS.md): what is written for each package manager, and what is not automated
- [`references/CI.md`](references/CI.md): service accounts and pipeline setup
- [`CHANGELOG.md`](CHANGELOG.md)

Part of [Snyk Evo Skills](https://github.com/snyk-labs/evo-skills). Issues and ideas are welcome.
