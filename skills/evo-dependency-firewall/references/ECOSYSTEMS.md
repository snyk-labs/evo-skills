# Ecosystems

Endpoints (replace `<host>` and `<tenant-id>` with what the URL from Evo contains; `configure.sh` does this for you):

| Ecosystem | Registry URL |
|---|---|
| npm, pnpm, bun | `https://<host>/hidden/tenants/<tenant-id>/registry/npm_portable/` |
| PyPI (pip, uv) | `https://<host>/hidden/tenants/<tenant-id>/registry/pypi/simple/` |
| Go modules | `https://<host>/hidden/tenants/<tenant-id>/registry/golang/` |
| NuGet | `https://<host>/hidden/tenants/<tenant-id>/registry/nuget/v3/index.json` |

Auth: npm uses `Authorization: Bearer <token>`. PyPI, Go and NuGet use HTTP Basic with username `snyk` and the token as the password.

## What `configure.sh` writes

**npm / pnpm / bun**, in `./.npmrc` (project) or `~/.npmrc` (user):

```
registry=https://<host>/hidden/tenants/<tenant-id>/registry/npm_portable/
always-auth=true
//<host>/hidden/tenants/<tenant-id>/registry/npm_portable/:_authToken=<token>     # always in ~/.npmrc, mode 600
```

`always-auth=true` is written too, as in a working file from Snyk. Current npm may warn that it is deprecated; it is harmless. The npm path is `npm_portable/`, as in that file (the docs page says `npm/`). The `_authToken` host and path must match the registry URL exactly, trailing slash included, or every request is a 401.

**pip**, in `pip.conf` (`~/.config/pip/pip.conf` on Linux, `~/Library/Application Support/pip/pip.conf` on macOS, or `PIP_CONFIG_FILE`):

```
[global]
index-url = https://<host>/hidden/tenants/<tenant-id>/registry/pypi/simple/
```

and the credential in `~/.netrc` (pip reads it), so the token is not in a URL in a config file:

```
# snyk-dependency-firewall <host>
machine <host>
login snyk
password <token>
```

**Go**: `go env -w GOPROXY=https://<host>/hidden/tenants/<tenant-id>/registry/golang/,direct` and the same `~/.netrc` entry. Leave `GOSUMDB` at its default; never turn it off. List private modules in `GOPRIVATE`. Do not put `|` in `GOPROXY` or add another proxy. Snyk does not evaluate policies for modules Go fetches directly from origin.

## Not automated

**NuGet.** Keep the source name `nuget.org` and point it at the Snyk URL:

```
dotnet nuget update source nuget.org --source <registry-url> --username snyk --password <token> --store-password-in-clear-text
```

`--password` puts the token on a command line, which is why the script does not run it. Run it yourself, or write a user-level `NuGet.Config` with a `packageSourceCredentials` block. No enabled source may still point at nuget.org, or packages bypass the firewall. For vulnerability warnings add an `auditSources` entry for the same URL. Do not commit credentials.

**Yarn, uv, Poetry** keep their own configuration. uv also reads `UV_DEFAULT_INDEX` (or `UV_INDEX_URL` in older versions). Yarn 1 lockfiles keep download URLs, so a locked blocked version still installs: regenerate through the Snyk registry. `uv sync --frozen` skips the registry; use `uv sync --locked`.

**Private repositories (Artifactory, Nexus, Cloudsmith)** can use the Snyk URL as an upstream, with a bearer token for npm and basic auth `snyk`/token for the rest. Clear their remote cache after connecting, because they keep serving versions a policy later blocks. Details are in the Snyk docs.

## Coverage limits

Not covered: a machine whose client config was removed or overridden, direct access to the public registries, local caches, packages already installed, virtual environments, and ecosystems other than the four above. Roll the config out by fleet management or bake it into CI images, and block direct egress to public registries if you need it enforced.
