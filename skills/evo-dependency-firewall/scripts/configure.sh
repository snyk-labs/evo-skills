#!/usr/bin/env sh
# Sets up, checks and removes the Snyk Dependency Firewall registry config for npm, pip, Go and NuGet.
#
# Usage: configure.sh <status|apply|verify|remove> [options]
#
#   --ecosystem <list|auto>  npm, pypi, go, nuget (comma separated). Default auto: detected from the project files.
#   --scope <project|user>   npm only. DEFAULT project: the registry line goes in ./.npmrc (safe to commit, no secret) and the
#                            token in ~/.npmrc as a host-scoped //host/path/:_authToken line, which npm applies only to a
#                            .npmrc that names that registry. user: the registry line goes in ~/.npmrc too (every project).
#                            pip and Go are always user-level.
#   --endpoint <url>         Any firewall registry URL copied from Evo (Application Supply Chain > Connections).
#                            The host and tenant ID are read from it, so one paste covers every ecosystem.
#                            Also read from SNYK_DF_ENDPOINT, or SNYK_DF_HOST + SNYK_DF_TENANT_ID, or from a firewall URL
#                            already present in ./.npmrc, ~/.npmrc or pip.conf.
#   --tenant <id>            Tenant ID. Otherwise SNYK_TENANT_ID, SNYK_DF_TENANT_ID, or the first tenant that
#                            GET <api>/rest/tenants returns for the token (its name is printed, so a wrong pick shows).
#   --host <host>            Registry host. Otherwise SNYK_DF_HOST, else the API host of the region (SNYK_API_URL or
#                            SNYK_API, default api.snyk.io), which is an ASSUMPTION that verify confirms.
#   --always-auth            npm: also write always-auth=true. Off by default: npm 10+ warns "Unknown config always-auth" on
#                            every command. Only Yarn 1 and npm 6 and older need it.
#   --token-ref env          npm: write ${SNYK_TOKEN} instead of the token (CI, or a home that cannot be written).
#   --snyk-bin <path>        Snyk CLI, used to read a token stored by `snyk auth --auth-type=token`.
#   --allow-custom-host      Accept a registry host outside *.snyk.io / *.snykgov.io (private deployments).
#   --dry-run                Print what would change, write nothing.
#   --no-verify              apply: skip the request that checks the result.
#
# The token comes from SNYK_TOKEN, SNYK_PAT, then `snyk config get api`. It is never printed, never put on a command line,
# and written only to files made owner-readable (mode 600).
#
# Exit: 0 ok, 1 failed, 3 a write was refused (read-only home or sandbox: do not retry elsewhere, tell the user),
#       4 no ecosystem detected, 5 unused, 6 NEEDS endpoint, 7 NEEDS token, 8 verify rejected the token or endpoint.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
log() { printf '%s\n' "$*" >&2; }

cmd="${1:-status}"; [ $# -gt 0 ] && shift
eco="auto"; scope="project"; endpoint="${SNYK_DF_ENDPOINT:-}"; opt_tenant=""; opt_host=""; tokref=""; alwaysauth=0; snyk_bin="${SNYK_BIN:-}"; custom=0; dry=0; verify=1
while [ $# -gt 0 ]; do
  case "$1" in
    --ecosystem) eco="${2:-}"; shift 2 ;;
    --scope) scope="${2:-}"; shift 2 ;;
    --endpoint) endpoint="${2:-}"; shift 2 ;;
    --tenant) opt_tenant="${2:-}"; shift 2 ;;
    --host) opt_host="${2:-}"; shift 2 ;;
    --always-auth) alwaysauth=1; shift ;;
    --token-ref) tokref="${2:-}"; shift 2 ;;
    --snyk-bin) snyk_bin="${2:-}"; shift 2 ;;
    --allow-custom-host) custom=1; shift ;;
    --dry-run) dry=1; shift ;;
    --no-verify) verify=0; shift ;;
    *) log "unknown option: $1"; exit 1 ;;
  esac
done

# ---- locations (the real HOME: this script never redirects it) ---------------------------------------------------
npmrc_user="${NPM_CONFIG_USERCONFIG:-$HOME/.npmrc}"
npmrc_proj="$PWD/.npmrc"
netrc="$HOME/.netrc"
nugetcfg="$HOME/.nuget/NuGet/NuGet.Config"
if [ -n "${PIP_CONFIG_FILE:-}" ]; then pipconf="$PIP_CONFIG_FILE"
elif [ "$(uname -s)" = Darwin ]; then pipconf="$HOME/Library/Application Support/pip/pip.conf"
else pipconf="${XDG_CONFIG_HOME:-$HOME/.config}/pip/pip.conf"; fi

# ---- endpoint ----------------------------------------------------------------------------------------------------
UUID='[0-9a-fA-F]\{8\}-[0-9a-fA-F]\{4\}-[0-9a-fA-F]\{4\}-[0-9a-fA-F]\{4\}-[0-9a-fA-F]\{12\}'
DF_HOST="${SNYK_DF_HOST:-}"; DF_TENANT="${SNYK_DF_TENANT_ID:-}"; DF_SRC=""

parse_endpoint() { # url -> DF_HOST DF_TENANT
  case "$1" in https://*) ;; *) return 1 ;; esac
  _rest="${1#https://}"; _h="${_rest%%/*}"
  case "$_h" in ""|*@*|*[!A-Za-z0-9.:-]*) return 1 ;; esac
  _t="$(printf '%s' "${_rest#*/}" | sed -n "s#^hidden/tenants/\($UUID\)\(/.*\)\{0,1\}\$#\1#p")"
  [ -n "$_t" ] || return 1
  DF_HOST="$_h"; DF_TENANT="$_t"
}

api_base() { # the REST API base for the user's region
  _b="${SNYK_API_URL:-${SNYK_URL:-${SNYK_API:-https://api.snyk.io}}}"
  printf '%s' "$_b" | sed -E -e 's#/+$##' -e 's#/(rest|v1|api)/*$##' -e 's#://app\.#://api.#'
}

# GET /rest/tenants with the token: sets DF_TENANT to the first tenant. Needs TOKEN.
DF_TENANT_NAME=""; DF_TENANT_COUNT=0; DF_HOST_ASSUMED=0
lookup_tenant() {
  [ -n "$TOKEN" ] && command -v curl >/dev/null 2>&1 || return 1
  _api="$(api_base)"
  case "$_api" in https://*.snyk.io|https://*.snykgov.io) ;; *) [ "$custom" = 1 ] || return 1 ;; esac
  for _sch in token Bearer; do
    _o="$(printf 'header = "Authorization: %s %s"\n' "$_sch" "$TOKEN" | curl -sS --max-time 20 -K - -w '\n%{http_code}' "$_api/rest/tenants?version=2025-11-05" 2>/dev/null)" || continue
    [ "$(printf '%s\n' "$_o" | tail -n1)" = 200 ] || continue
    _body="$(printf '%s\n' "$_o" | sed '$d')"
    _id="$(printf '%s' "$_body" | grep -o '"id" *: *"[0-9a-fA-F-]\{36\}"' | head -n1 | sed 's/.*"\([0-9a-fA-F-]\{36\}\)"/\1/')"
    [ -n "$_id" ] || return 1
    DF_TENANT="$_id"
    DF_TENANT_NAME="$(printf '%s' "$_body" | grep -o '"name" *: *"[^"]*"' | head -n1 | sed 's/.*: *"\(.*\)"/\1/')"
    DF_TENANT_COUNT="$(printf '%s' "$_body" | grep -o '"type" *: *"tenant"' | wc -l | tr -d ' ')"
    return 0
  done
  return 1
}

discover_endpoint() {
  if [ -n "$endpoint" ]; then
    parse_endpoint "$endpoint" || { log "That is not a Dependency Firewall URL. Expected https://<host>/hidden/tenants/<tenant-id>/registry/..."; return 2; }
    DF_SRC="--endpoint"; return 0
  fi
  # An explicit tenant (flag or environment) wins over whatever an existing config already points at.
  for _f in "$npmrc_proj" "$npmrc_user" "$pipconf"; do
    [ -z "${opt_tenant:-${SNYK_TENANT_ID:-$DF_TENANT}}" ] || break
    [ -r "$_f" ] || continue
    _u="$(grep -Eo "https://[A-Za-z0-9.:-]+/hidden/tenants/[0-9a-fA-F-]{36}[^ \"']*" "$_f" 2>/dev/null | head -n1)"
    if [ -n "$_u" ] && parse_endpoint "$_u"; then DF_SRC="existing config ($_f)"; return 0; fi
  done
  # Tenant: --tenant, SNYK_TENANT_ID / SNYK_DF_TENANT_ID, then the tenants API.
  DF_TENANT="${opt_tenant:-${SNYK_TENANT_ID:-$DF_TENANT}}"; _tsrc="environment"
  [ -n "$opt_tenant" ] && _tsrc="--tenant"
  if [ -z "$DF_TENANT" ]; then
    lookup_tenant || return 1
    _tsrc="the tenants API: $DF_TENANT_NAME"
    [ "${DF_TENANT_COUNT:-0}" -gt 1 ] && _tsrc="$_tsrc, the first of $DF_TENANT_COUNT tenants (use --tenant <id> for another)"
  fi
  printf '%s' "$DF_TENANT" | grep -Eq '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' || { log "That tenant ID is not a UUID."; return 2; }
  # Host: --host, SNYK_DF_HOST, else the API host (assumed; verify confirms).
  DF_HOST="${opt_host:-$DF_HOST}"
  if [ -z "$DF_HOST" ]; then DF_HOST="$(api_base | sed 's#^https://##')"; DF_HOST_ASSUMED=1; fi
  DF_SRC="tenant from $_tsrc; host $DF_HOST$([ "$DF_HOST_ASSUMED" = 1 ] && printf ' (assumed: the API host)')"
  return 0
}

check_host() {
  case "$DF_HOST" in
    *.snyk.io|*.snyk.io:443|*.snykgov.io|*.snykgov.io:443) return 0 ;;
  esac
  [ "$custom" = 1 ] && return 0
  log "The host '$DF_HOST' is not a snyk.io or snykgov.io host. The token would be sent there, so this stops."
  log "If it really is your Snyk deployment, confirm with the user and re-run with --allow-custom-host."
  return 1
}

ep_for() { # ecosystem -> registry URL
  _b="https://$DF_HOST/hidden/tenants/$DF_TENANT/registry"
  case "$1" in
    npm) echo "$_b/npm_portable/" ;; pypi) echo "$_b/pypi/simple/" ;;
    go) echo "$_b/golang" ;; nuget) echo "$_b/nuget/v3/index.json" ;;
  esac
}

# ---- token -------------------------------------------------------------------------------------------------------
# The token stored by the Snyk CLI. Kept as a function and called as $(cli_token): bash 3.2 (the macOS /bin/sh) cannot
# parse a `case ... )` written inline inside $( ), and it runs in a subshell so snyk-env.sh never changes this shell's HOME.
cli_token() {
  . "$here/snyk-env.sh"
  # Try the CLI first, even in a redirected sandbox home: on some builds it works. A failure prints an error block
  # (spaces or ERROR), which is never taken for a token.
  _v="$("$snyk_bin" config get api 2>/dev/null </dev/null || true)"
  case "$_v" in *[[:space:]]*|*ERROR*) _v="" ;; esac
  if [ -z "$_v" ] && [ -n "${SNYK_EVO_HOME_REDIRECTED:-}" ]; then
    # `snyk config` needs a local port, which a sandbox may refuse: read the login this skill itself stored in its scratch home.
    _v="$(sed -n 's/.*"api" *: *"\([^"]*\)".*/\1/p' "$HOME/.config/configstore/snyk.json" 2>/dev/null | head -n1)"
  fi
  printf '%s' "$_v"
}

TOKEN=""; TOKEN_SRC=""
resolve_token() {
  if [ -n "${SNYK_TOKEN:-}" ]; then TOKEN="$SNYK_TOKEN"; TOKEN_SRC="SNYK_TOKEN"
  elif [ -n "${SNYK_PAT:-}" ]; then TOKEN="$SNYK_PAT"; TOKEN_SRC="SNYK_PAT"
  elif [ -n "$snyk_bin" ] && [ -x "$snyk_bin" ]; then
    # In a subshell, so a sandbox HOME redirect (snyk-env.sh) never leaks into the config paths above.
    TOKEN="$(cli_token)"
    [ -n "$TOKEN" ] && TOKEN_SRC="the Snyk CLI (snyk config get api)"
  fi
  case "$TOKEN" in *[[:space:]]*) TOKEN=""; TOKEN_SRC="" ;; esac
  [ -n "$TOKEN" ]
}

# ---- file edits --------------------------------------------------------------------------------------------------
refused() { log "blocked: cannot write $1 (read-only home or sandbox). Do not retry another way: tell the user what to run or grant."; exit 3; }

backup_once() { [ -f "$1" ] && [ ! -e "$1.snyk-df-backup" ] && cp -p "$1" "$1.snyk-df-backup" 2>/dev/null; return 0; }

# replace_line <file> <prefix> <newline|-> <mode>: drop lines starting with <prefix>, then append <newline> (unless "-").
replace_line() {
  _f="$1"; _p="$2"; _n="$3"; _m="$4"
  [ "$dry" = 1 ] && { echo "  would edit $_f"; return 0; }
  mkdir -p "$(dirname "$_f")" 2>/dev/null || refused "$_f"
  backup_once "$_f"
  _t="$_f.snyk-df.$$"
  { [ -f "$_f" ] && awk -v p="$_p" 'index($0,p)!=1' "$_f" || :; [ "$_n" = "-" ] || printf '%s\n' "$_n"; } > "$_t" 2>/dev/null || { rm -f "$_t"; refused "$_f"; }
  chmod "$_m" "$_t" 2>/dev/null
  mv "$_t" "$_f" 2>/dev/null || { rm -f "$_t"; refused "$_f"; }
}

netrc_set() { # host token
  [ "$dry" = 1 ] && { echo "  would edit $netrc (machine $1)"; return 0; }
  backup_once "$netrc"
  _t="$netrc.snyk-df.$$"
  { [ -f "$netrc" ] && awk -v m="# snyk-dependency-firewall $1" '$0==m {skip=3; next} skip>0 {skip--; next} {print}' "$netrc" || :
    printf '# snyk-dependency-firewall %s\nmachine %s\nlogin snyk\npassword %s\n' "$1" "$1" "$2"; } > "$_t" 2>/dev/null || { rm -f "$_t"; refused "$netrc"; }
  chmod 600 "$_t" 2>/dev/null
  mv "$_t" "$netrc" 2>/dev/null || { rm -f "$_t"; refused "$netrc"; }
}
netrc_unset() {
  [ -f "$netrc" ] || return 0
  grep -q '^# snyk-dependency-firewall ' "$netrc" || return 0
  _t="$netrc.snyk-df.$$"
  awk '/^# snyk-dependency-firewall /{skip=3; next} skip>0 {skip--; next} {print}' "$netrc" > "$_t" 2>/dev/null && chmod 600 "$_t" && mv "$_t" "$netrc" 2>/dev/null || { rm -f "$_t"; refused "$netrc"; }
  echo "removed the Snyk entry from $netrc"
}

pip_set() { # url
  [ "$dry" = 1 ] && { echo "  would edit $pipconf"; return 0; }
  mkdir -p "$(dirname "$pipconf")" 2>/dev/null || refused "$pipconf"
  backup_once "$pipconf"
  _t="$pipconf.snyk-df.$$"
  { [ -f "$pipconf" ] && cat "$pipconf" || :; } | awk -v url="$1" '
    /^[ \t]*index-url[ \t]*=/ { if (!done) { print "index-url = " url; done=1 } ; next }
    { print }
    /^\[global\][ \t]*$/ && !done { print "index-url = " url; done=1 }
    END { if (!done) { print "[global]"; print "index-url = " url } }' > "$_t" 2>/dev/null || { rm -f "$_t"; refused "$pipconf"; }
  mv "$_t" "$pipconf" 2>/dev/null || { rm -f "$_t"; refused "$pipconf"; }
}

NUGET_MARK="<!-- snyk-dependency-firewall -->"
apply_nuget() {
  _ep="$(ep_for nuget)"
  echo "nuget: nuget.org source -> $_ep"
  case "$TOKEN" in *[\<\>\&\"\']*) echo "  skipped: the token has characters that are not safe in XML"; return 0 ;; esac
  if [ -f "$nugetcfg" ] && ! grep -q "snyk-dependency-firewall" "$nugetcfg"; then
    echo "  skipped: $nugetcfg already exists and was not made by this skill, so it is left alone."
    echo "  To do it by hand: keep the source NAME nuget.org, set its URL to the line above, add"
    echo "  <packageSourceCredentials><nuget.org> Username snyk, ClearTextPassword <token>, and make sure no enabled source still names nuget.org."
    return 0
  fi
  [ "$dry" = 1 ] && { echo "  would write $nugetcfg"; return 0; }
  mkdir -p "$(dirname "$nugetcfg")" 2>/dev/null || refused "$nugetcfg"
  _t="$nugetcfg.snyk-df.$$"
  ( umask 077; printf '<?xml version="1.0" encoding="utf-8"?>\n%s\n<configuration>\n  <packageSources>\n    <clear />\n    <add key="nuget.org" value="%s" />\n  </packageSources>\n  <packageSourceCredentials>\n    <nuget.org>\n      <add key="Username" value="snyk" />\n      <add key="ClearTextPassword" value="%s" />\n    </nuget.org>\n  </packageSourceCredentials>\n</configuration>\n' "$NUGET_MARK" "$_ep" "$TOKEN" > "$_t" ) 2>/dev/null || { rm -f "$_t"; refused "$nugetcfg"; }
  mv "$_t" "$nugetcfg" 2>/dev/null || { rm -f "$_t"; refused "$nugetcfg"; }
  echo "  token: written to $nugetcfg (mode 600). <clear /> drops other inherited sources; nuget.org keeps its name."
}

# ---- ecosystems --------------------------------------------------------------------------------------------------
detect() {
  _l=""
  { [ -f package.json ] || [ -f .npmrc ] || [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ] || [ -f pnpm-lock.yaml ] || [ -f pnpm-workspace.yaml ] || [ -f yarn.lock ] || [ -f bun.lock ] || [ -f bun.lockb ]; } && _l="npm"
  { [ -f requirements.txt ] || [ -f pyproject.toml ] || [ -f setup.py ] || [ -f setup.cfg ] || [ -f Pipfile ] || [ -f uv.lock ] || [ -f poetry.lock ]; } && _l="${_l:+$_l,}pypi"
  { [ -f go.mod ] || [ -f go.work ]; } && _l="${_l:+$_l,}go"
  for _f in ./*.csproj ./*.fsproj ./*.sln ./*.slnx ./nuget.config ./NuGet.Config ./Directory.Packages.props; do
    [ -e "$_f" ] && { _l="${_l:+$_l,}nuget"; break; }
  done
  printf '%s' "$_l"
}

ecosystems() {
  if [ "$eco" = auto ]; then _e="$(detect)"; else _e="$eco"; fi
  printf '%s' "$_e" | tr ',' ' '
}

apply_npm() {
  _ep="$(ep_for npm)"; _auth="${_ep#https:}:_authToken"
  if [ "$scope" = project ]; then _regf="$npmrc_proj"; _rm=644; else _regf="$npmrc_user"; _rm=600; fi
  echo "npm: registry -> $_ep"
  replace_line "$_regf" "registry=" "registry=$_ep" "$_rm" || return 1
  if [ "$alwaysauth" = 1 ]; then replace_line "$_regf" "always-auth=" "always-auth=true" "$_rm"
  else replace_line "$_regf" "always-auth=true" "-" "$_rm"; fi   # also cleans up a line an earlier version wrote
  if [ "$tokref" = env ]; then
    echo "  token: written as \${SNYK_TOKEN} in $_regf (every run needs SNYK_TOKEN set, or npm fails to read its config)"
    replace_line "$_regf" "$_auth=" "$_auth=\${SNYK_TOKEN}" "$_rm"
  else
    echo "  token: written to $npmrc_user (mode 600), never to the project file"
    if [ "$dry" != 1 ]; then replace_line "$npmrc_user" "$_auth=" "$_auth=$TOKEN" 600; else echo "  would edit $npmrc_user"; fi
  fi
}

apply_pypi() {
  _ep="$(ep_for pypi)"
  echo "pypi: index-url -> $_ep"
  pip_set "$_ep"; echo "  token: written to $netrc (mode 600), not to pip.conf"
  netrc_set "$DF_HOST" "$TOKEN"
}

apply_go() {
  _ep="$(ep_for go)"
  command -v go >/dev/null 2>&1 || { echo "go: skipped (the go command is not installed)"; return 0; }
  echo "go: GOPROXY -> $_ep,direct"
  if [ "$dry" = 1 ]; then echo "  would run: go env -w GOPROXY=..."; else go env -w "GOPROXY=$_ep,direct" 2>/dev/null || refused "the Go env file"; fi
  echo "  token: written to $netrc (mode 600)"
  netrc_set "$DF_HOST" "$TOKEN"
  echo "  leave GOSUMDB at its default; list private modules in GOPRIVATE"
}

# ---- verify ------------------------------------------------------------------------------------------------------
probe() { # ecosystem -> prints HTTP code
  _b="$(ep_for "$1")"
  case "$1" in npm) _u="${_b}is-number" ;; pypi) _u="${_b}requests/" ;; go) _u="${_b}/golang.org/x/text/@v/list" ;; nuget) _u="$_b" ;; esac
  command -v curl >/dev/null 2>&1 || { echo "skipped"; return; }
  if [ "$1" = npm ]; then _auth="header = \"Authorization: Bearer $TOKEN\""; else _auth="user = \"snyk:$TOKEN\""; fi
  printf '%s\n' "$_auth" | curl -sS -o /dev/null -w '%{http_code}' --max-time 25 -K - "$_u" 2>/dev/null || echo "000"
}

explain() { # code
  case "$1" in
    200) echo "ok: the registry accepted the token" ;;
    401) echo "rejected (401): the token is invalid, expired, or not valid for this tenant" ;;
    403) echo "403: a policy blocked this probe package, or the token lacks registry access (needs tenant.supplychain.registry.read)" ;;
    404) echo "404: the endpoint path is wrong, check the URL copied from Evo$([ "$DF_HOST_ASSUMED" = 1 ] && printf ' (the host %s was assumed, not read from Evo: ask for the URL)' "$DF_HOST")" ;;
    000) echo "no response: network, proxy or TLS problem reaching $DF_HOST$([ "$DF_HOST_ASSUMED" = 1 ] && printf ' (the host was assumed, not read from Evo: ask for the URL)')" ;;
    skipped) echo "skipped (curl is not installed)" ;;
    *) echo "unexpected HTTP $1" ;;
  esac
}

do_verify() {
  _rc=0
  for _e in $1; do
    _c="$(probe "$_e")"; echo "verify $_e: $(explain "$_c")"
    case "$_c" in 200|skipped) ;; 403) ;; *) _rc=8 ;; esac
  done
  return $_rc
}

# ---- commands ----------------------------------------------------------------------------------------------------
case "$cmd" in
  status)
    echo "project: $PWD"
    _d="$(detect)"; echo "detected ecosystems: ${_d:-none}"
    if resolve_token; then echo "token: available (from $TOKEN_SRC)"; else echo "token: none (set SNYK_TOKEN, or authenticate the Snyk CLI)"; fi
    if discover_endpoint; then echo "endpoint: host=$DF_HOST tenant=$DF_TENANT (from $DF_SRC)"; else echo "endpoint: unknown (needs a URL copied from Evo: Application Supply Chain > Connections)"; fi
    if command -v npm >/dev/null 2>&1; then
      _r="$(npm_config_update_notifier=false npm config get registry 2>/dev/null)"
      case "$_r" in */hidden/tenants/*) echo "npm: routed through the firewall ($_r)" ;; *) echo "npm: NOT routed through the firewall (registry ${_r:-unknown})" ;; esac
    fi
    if [ -f "$pipconf" ] && grep -q '/hidden/tenants/' "$pipconf"; then echo "pip: routed through the firewall ($pipconf)"; else echo "pip: not routed through the firewall"; fi
    if command -v go >/dev/null 2>&1; then
      case "$(go env GOPROXY 2>/dev/null)" in */hidden/tenants/*) echo "go: routed through the firewall" ;; *) echo "go: not routed through the firewall" ;; esac
    fi
    if [ -f "$nugetcfg" ] && grep -q '/hidden/tenants/' "$nugetcfg"; then echo "nuget: routed through the firewall ($nugetcfg)"; else echo "nuget: not routed through the firewall"; fi
    exit 0 ;;

  apply|verify)
    list="$(ecosystems)"
    [ -n "$list" ] || { echo "NEEDS ecosystem: nothing detected in $PWD. Ask which of npm, pypi, go to set up."; exit 4; }
    resolve_token >/dev/null 2>&1
    discover_endpoint; rc=$?
    [ "$rc" = 2 ] && exit 6
    [ "$rc" = 0 ] || { echo "NEEDS endpoint: ask the user to paste a registry URL from Evo (Application Supply Chain > Connections)."; exit 6; }
    check_host || exit 6
    [ -n "$TOKEN" ] || { echo "NEEDS token: no SNYK_TOKEN, SNYK_PAT or CLI-stored API token found."; exit 7; }
    if [ "$cmd" = verify ]; then do_verify "$list"; exit $?; fi
    case " $list " in *" npm "*)
      case "$scope" in project|user) ;; *) echo "scope must be project or user"; exit 1 ;; esac ;;
    esac
    [ "$dry" = 1 ] && echo "dry run: nothing is written"
    echo "endpoint: host=$DF_HOST tenant=$DF_TENANT (from $DF_SRC); token from $TOKEN_SRC"
    for e in $list; do
      case "$e" in npm) apply_npm ;; pypi) apply_pypi ;; go) apply_go ;; nuget) apply_nuget ;; *) log "unknown ecosystem $e" ;; esac
    done
    [ "$dry" = 1 ] && exit 0
    if [ "$verify" = 1 ]; then do_verify "$list"; exit $?; fi
    exit 0 ;;

  remove)
    discover_endpoint >/dev/null 2>&1
    for f in "$npmrc_proj" "$npmrc_user"; do
      [ -f "$f" ] || continue
      if grep -q '/hidden/tenants/' "$f"; then
        [ "$dry" = 1 ] && { echo "would clean $f"; continue; }
        _t="$f.snyk-df.$$"
        awk '!((/\/hidden\/tenants\// && (/^registry=/ || /:_authToken=/)) || /^always-auth=true$/)' "$f" > "$_t" && chmod "$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f")" "$_t" && mv "$_t" "$f" 2>/dev/null || { rm -f "$_t"; refused "$f"; }
        echo "removed the firewall lines from $f (npm falls back to its default registry)"
      fi
    done
    if [ -f "$pipconf" ] && grep -q '/hidden/tenants/' "$pipconf"; then
      [ "$dry" = 1 ] && echo "would clean $pipconf" || {
        _t="$pipconf.snyk-df.$$"; awk '!(/^[ \t]*index-url/ && /\/hidden\/tenants\//)' "$pipconf" > "$_t" && mv "$_t" "$pipconf" 2>/dev/null || { rm -f "$_t"; refused "$pipconf"; }
        echo "removed the firewall index-url from $pipconf"; }
    fi
    [ "$dry" = 1 ] || netrc_unset
    if [ -f "$nugetcfg" ] && grep -q "snyk-dependency-firewall" "$nugetcfg"; then
      [ "$dry" = 1 ] && echo "would delete $nugetcfg" || { rm -f "$nugetcfg" && echo "removed $nugetcfg (it was made by this skill)"; }
    fi
    if command -v go >/dev/null 2>&1; then
      case "$(go env GOPROXY 2>/dev/null)" in */hidden/tenants/*) [ "$dry" = 1 ] || { go env -u GOPROXY && echo "reset GOPROXY"; } ;; esac
    fi
    echo "done. Backups, if any, are next to each file as *.snyk-df-backup."
    exit 0 ;;

  *) log "usage: configure.sh <status|apply|verify|remove> [options]"; exit 1 ;;
esac
