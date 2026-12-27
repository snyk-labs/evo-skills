# Blocked installs

The firewall removes blocked versions from the registry's metadata, so most blocks look like "version not found", not "forbidden". The message names the policy. When it does not, the request is in Evo under **Application Supply Chain > Install requests**.

## What each message means

| You see | What happened |
|---|---|
| npm notice `[Snyk Dependency Firewall] Blocked <pkg>@<ver>: it violates your Cooldown policy ... Newest allowed version is <x>.` | A new release was filtered. npm installed the newest allowed one. Nothing to do. |
| `npm error code ETARGET` / `notarget No matching version found for <pkg>@<ver>` (with the notice above it) | The pinned version is blocked. |
| `npm error code ENOVERSIONS` | Every version is blocked. The notice ends "Choose another package or ask your Snyk admin for an exception." |
| `npm ci`: `E403 ... 403 Forbidden - GET .../<pkg>-<ver>.tgz - [Snyk Dependency Firewall] Blocked ...` | The lockfile pins a blocked version. |
| pnpm, bun, Yarn 2+: `ERR_PNPM_FETCH_403` or `ERR_PNPM_NO_MATCHING_VERSION` | Same, with no detail. Read the request in Evo. |
| pip: `No matching distribution found for <pkg>==<ver>` | Pinned version blocked or filtered. |
| NuGet `NU1102` (exact version) or `NU1603` (minimum version replaced) | Blocked by policy. |
| Go: `403 Forbidden ... blocked by Snyk policy: version is younger than the minimum allowed age` | Cooldown. |
| Go: `refused by the upstream module proxy` | Replace the module. Go does not fall back after a 403. |
| npm `E403` mentioning `not in this command's allowed_domains`, or the agent printing `Blocked api.snyk.io` | **Not a policy.** The agent's sandbox blocked the registry host. Re-run that command with the host (`api.snyk.io` or your regional host) in `allowed_domains`, or allow it in your sandbox network settings. No exception or policy change is needed |
| `401` on everything (NuGet `NU1301`) | Token wrong, expired, or the machine was removed from the fleet. Not a policy. |
| `404` for a package that exists | A private or internal package. Use a scoped registry (npm), `extra-index-url` (pip), a private feed (NuGet) or `GOPRIVATE` (Go). |
| `403` with `package temporarily unavailable` | Policy evaluation failed (degraded). Retry in a few minutes. |
| `502` | The public registry is unavailable. Retry. |

Common reasons: "version is known to be malicious", "version was detected as malicious by Snyk", "version is younger than the minimum allowed age", "version is affected by SNYK-... (high), at or above the high threshold", "version could not be checked for known vulnerabilities", "package has not had a release in the last 12 months".

## What to do, by policy

1. **Cooldown.** Use a previous release, or wait: it becomes installable on its own. If it is urgent, an admin can shorten the cooldown, use warn mode, add an exception, or enable the setting that lets a version that fixes a known vulnerability skip the cooldown (it applies only to the exact fix version the advisory names).
2. **Known malware.** Remove or replace the dependency. If it is transitive, update the direct dependency that pulls it in. Waiting does not unblock it. **Escalate it to the security team**: a typosquat may be a typo, but a compromised dependency can affect other projects.
3. **Known vulnerabilities.** Install the newest allowed version, or one that no advisory at or above the threshold affects. If Snyk could not check, retry in a few minutes. If no such version exists, ask an admin to review the minimum severity or add an exception.
4. **Unmaintained package.** Choose a maintained alternative, or ask an admin to review the threshold or add an exception. An older version of the same package does not avoid it.

## Do not

Do not switch to the public registry, delete the firewall config, or install the tarball by URL to get around a block. That defeats the control and, for malware, is the risky path. A block the user disagrees with is a request to the admin: exception list (up to 100 packages, 50 pinned versions each) or a policy change.

## It still installs a vulnerable version

Check that a Known vulnerabilities policy exists and is set to **Block**, not Warn, that the advisory's severity meets the minimum, and that the version was not served from a local or private-repository cache (caches bypass the registry). Policies apply to the next request.

## Policies (admin, in Evo)

Default for npm, PyPI, Go and NuGet: Known malware (Block) and Cooldown (7 days). Known vulnerabilities and Unmaintained package are off by default. Policies are evaluated top to bottom, first Block or Allow wins, one policy of each type per ecosystem.
