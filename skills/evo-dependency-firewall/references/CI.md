# CI

1. Create a **service account** in Snyk and copy its token (it is shown once). Tenant Admin, Tenant Member and Tenant Viewer roles can use the registry. A custom role needs `tenant.supplychain.registry.read`; a role with only that permission is the least privilege for a pipeline. Use a separate service account for pipelines.
2. Store it as a CI secret named `SNYK_TOKEN`, available to the repositories that install packages.
3. Write the client config in the job, before the first install step, from `SNYK_TOKEN`. Never print the token, commit it, or bake it into an image layer (use a build secret for `docker build`).
4. Clear package caches the first time you route through the registry. Caches are served without policy evaluation.

## GitHub Actions (npm)

```yaml
- name: Configure the Snyk registry
  env:
    SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
  run: |
    npm config set registry "https://<host>/hidden/tenants/<tenant-id>/registry/npm_portable/"
    npm config set "//<host>/hidden/tenants/<tenant-id>/registry/npm_portable/:_authToken" "${SNYK_TOKEN}"
```

Or commit a project `.npmrc` made with `configure.sh apply --scope project --token-ref env` and set `SNYK_TOKEN` in the job's environment. Runs from forked pull requests get no secrets and fail with 401. Dependabot needs its own secret under Settings > Secrets and variables > Dependabot.

## Other systems

CircleCI: a context or project environment variable (and "Pass secrets to builds from forked pull requests" if forks build). GitLab, Jenkins, Azure Pipelines: masked or secret variables.

pip: `export PIP_INDEX_URL="https://snyk:${SNYK_TOKEN}@<host>/hidden/tenants/<tenant-id>/registry/pypi/simple/"` (persist through `$GITHUB_ENV` or `$BASH_ENV`). Go: `go env -w GOPROXY=<golang-url>,direct`, then append the `machine`/`login snyk`/`password` lines to `~/.netrc` and `chmod 600` it.
