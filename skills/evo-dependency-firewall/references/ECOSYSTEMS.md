# Ecosystems

Endpoints (replace `<host>` and `<tenant-id>` with what the URL from Evo contains; `configure.sh` does this for you):

| Ecosystem | Registry URL |
|---|---|
| npm, pnpm, bun | `https://<host>/hidden/tenants/<tenant-id>/registry/npm_portable/` |
| PyPI (pip, uv) | `https://<host>/hidden/tenants/<tenant-id>/registry/pypi/simple/` |
| Go modules | `https://<host>/hidden/tenants/<tenant-id>/registry/golang` |
| NuGet | `https://<host>/hidden/tenants/<tenant-id>/registry/nuget/v3/index.json` |

Auth: npm uses `Authorization: Bearer <token>`. PyPI, Go and NuGet use HTTP Basic with username `snyk` and the token as the password.

## What `configure.sh` writes

**npm / pnpm / bun**, in `./.npmrc` (project) or `~/.npmrc` (user):

```
registry=https://<host>/hidden/tenants/<tenant-id>/registry/npm_portable/
//<host>/hidden/tenants/<tenant-id>/registry/npm_portable/:_authToken=<token>     # always in ~/.npmrc, mode 600
```

`always-auth=true` (shown in the Evo UI example) is not written by default: npm 10 and later warn `Unknown project config "always-auth"` on every command. Only Yarn 1 and npm 6 and older need it, so `configure.sh apply --always-auth` adds it. The npm path is `npm_portable/`, as in the Evo UI (the docs page says `npm/`). The `_authToken` host and path must match the registry URL exactly, trailing slash included, or every request is a 401.

**pip**, in `pip.conf` (`~/.config/pip/pip.conf` on Linux, `~/Library/Application Support/pip/pip.conf` on macOS, or `PIP_CONFIG_FILE`):

```
[global]
index-url = https://<host>/hidden/tenants/<tenant-id>/registry/pypi/simple/
```

The Evo UI shows the token inside the `index-url` (`https://snyk:<token>@<host>/...`). The skill keeps the URL plain and puts the credential in `~/.netrc` (pip reads it), so no token sits in a URL in a config file:

```
# snyk-dependency-firewall <host>
machine <host>
login snyk
password <token>
```

**Go** (as the Evo UI shows it): `go env -w GOPROXY=https://<host>/hidden/tenants/<tenant-id>/registry/golang,direct` and the same `~/.netrc` entry. Leave `GOSUMDB` at its default; never turn it off. List private modules in `GOPRIVATE`. Do not put `|` in `GOPROXY` or add another proxy. Snyk does not evaluate policies for modules Go fetches directly from origin.

**NuGet**, in the user config `~/.nuget/NuGet/NuGet.Config`, created only when no such file exists (or when this skill made it, marked by a comment). An existing file is left alone, because merging XML blindly can drop sources. The file keeps the source name `nuget.org`, so package source mapping and private feeds keep working:

```xml
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://<host>/hidden/tenants/<tenant-id>/registry/nuget/v3/index.json" />
  </packageSources>
  <packageSourceCredentials>
    <nuget.org>
      <add key="Username" value="snyk" />
      <add key="ClearTextPassword" value="<token>" />
    </nuget.org>
  </packageSourceCredentials>
</configuration>
```

`<clear />` removes nuget.org and every inherited source. NuGet queries every source it has, so no enabled source may still name nuget.org, or it installs versions the firewall refuses. The Evo UI offers `dotnet nuget update source nuget.org ... --password <token> --store-password-in-clear-text`; the skill writes the file instead so the token never sits on a command line. dotnet can encrypt a stored password only on Windows, hence the clear text (mode 600 here). Keep the credentials out of a committed `nuget.config`. For vulnerability warnings add an `auditSources` entry for the same URL.

## Not automated

**Yarn, uv, Poetry** keep their own configuration. uv also reads `UV_DEFAULT_INDEX` (or `UV_INDEX_URL` in older versions). Yarn 1 lockfiles keep download URLs, so a locked blocked version still installs: regenerate through the Snyk registry. `uv sync --frozen` skips the registry; use `uv sync --locked`.

**Private repositories (Artifactory, Nexus, Cloudsmith)** can use the Snyk URL as an upstream, with a bearer token for npm and basic auth `snyk`/token for the rest. Clear their remote cache after connecting, because they keep serving versions a policy later blocks. Details are in the Snyk docs.

## Coverage limits

Not covered: a machine whose client config was removed or overridden, direct access to the public registries, local caches, packages already installed, virtual environments, and ecosystems other than the four above. Roll the config out by fleet management or bake it into CI images, and block direct egress to public registries if you need it enforced.
