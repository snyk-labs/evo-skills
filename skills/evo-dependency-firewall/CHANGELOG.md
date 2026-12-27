# Changelog

## 0.1.0 (2026-12-27)

First version.

- Set up the Dependency Firewall for npm (project `.npmrc` or user `~/.npmrc`), pip (`pip.conf` plus `~/.netrc`) and Go (`GOPROXY` plus `~/.netrc`). NuGet, Yarn, uv and Poetry are documented, not automated.
- `scripts/configure.sh` with `status`, `apply`, `verify` and `remove`. The token comes from `SNYK_TOKEN`, `SNYK_PAT` or `snyk config get api`, and is written only to mode-600 files. A pasted registry URL gives the host and tenant for every ecosystem; hosts outside `snyk.io` and `snykgov.io` are refused unless the user confirms. Needs-input cases have distinct exit codes (scope, endpoint, token) so the agent asks only for what is missing.
- The Snyk CLI loop is reused from `evo-code-scanning-agent`: `install-snyk-cli.sh` (reuse a `snyk` on PATH, else a checksummed download), `auth-headless.sh` (one login link, any device), and the sandbox-safe `snyk-env.sh`.
- Blocked-install guide: each npm, pip, NuGet and Go message mapped to its policy and the action, with a rule never to suggest bypassing the firewall.
- Unverified: whether `snyk config get api` yields a token the firewall accepts. The docs do not mention it. `verify` is what proves a token works, and a 401 sends the user to create a PAT or service account token. The result of `verify` has been tested against a stub, not a live tenant.
