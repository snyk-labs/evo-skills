#!/usr/bin/env sh
# One-shot environment check, run BEFORE anything else, so the agent can ask for every permission it needs once
# instead of finding them one denied command at a time.
#
# Usage: preflight.sh [--snyk-bin <path>] [--ecosystem <list|auto>] [--strict]
#
# Checks, each printed as "ok:", "note:" or "blocked:":
#   - the Snyk API host (and the app host for a browser login, and downloads.snyk.io when the CLI must be installed)
#     is reachable. A sandbox network allowlist shows up here.
#   - the files the setup will write are writable: ~/.npmrc, ~/.netrc, pip.conf, the NuGet config, per ecosystem.
#   - whether the Snyk CLI can start its local login proxy (only when a login may be needed).
#
# Also prints the project's "detected ecosystems:" and "token:" lines (the same as `configure.sh status`), so one call
# answers what to set up and whether a login is needed.
# Last line: "preflight: ready" or "preflight: blocked". Exit 0 either way, because a blocked write is information for
# the agent and not a failure (a red failed call alarms users). With --strict, exit 3 when blocked.
# Before the verdict it prints "needs-hosts: ..." and "needs-writes: ..." with exactly what is missing.
# It writes nothing except empty parent directories and a temporary probe file.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
snyk_bin="${SNYK_BIN:-}"; eco="auto"; strict=0
while [ $# -gt 0 ]; do
  case "$1" in --snyk-bin) snyk_bin="${2:-}"; shift 2 ;; --ecosystem) eco="${2:-}"; shift 2 ;; --strict) strict=1; shift ;; *) shift ;; esac
done

blocked=0; need_hosts=""; need_writes=""
ok()   { printf 'ok:      %s\n' "$*"; }
note() { printf 'note:    %s\n' "$*"; }
bad()  { printf 'blocked: %s\n' "$*"; blocked=1; }
add_host()  { case " $need_hosts " in *" $1 "*) ;; *) need_hosts="$need_hosts $1" ;; esac; }
add_write() { case " $need_writes " in *" $1 "*) ;; *) need_writes="$need_writes $1" ;; esac; }

api="${SNYK_API_URL:-${SNYK_URL:-${SNYK_API:-https://api.snyk.io}}}"
api="$(printf '%s' "$api" | sed -E -e 's#/+$##' -e 's#/(rest|v1|api)/*$##' -e 's#://app\.#://api.#')"
api_host="${api#https://}"; app_host="$(printf '%s' "$api_host" | sed 's/^api\./app./')"

# --- hosts -----------------------------------------------------------------------------------------------------
reach() { # host -> 0 reachable (any HTTP answer), 1 not
  command -v curl >/dev/null 2>&1 || return 0
  _c="$(curl -sS -o /dev/null --max-time 10 -w '%{http_code}' "https://$1/" 2>&1)"
  case "$_c" in *000*|*"CONNECT tunnel failed"*|*"Could not resolve"*|*"refused"*) return 1 ;; esac
  return 0
}
check_host() {
  if reach "$1"; then ok "$1 is reachable ($2)"; else bad "$1 is not reachable ($2): a sandbox network allowlist or a firewall."; add_host "$1"; fi
}
have_token=0
{ [ -n "${SNYK_TOKEN:-}" ] || [ -n "${SNYK_PAT:-}" ]; } && have_token=1
check_host "$api_host" "tenant lookup and verify"
if [ "$have_token" = 0 ]; then
  check_host "$app_host" "browser login link"
  if [ -z "$snyk_bin" ] && ! command -v snyk >/dev/null 2>&1; then check_host downloads.snyk.io "Snyk CLI download"; fi
fi

# --- writes ----------------------------------------------------------------------------------------------------
can_write() { # file
  _d="$(dirname "$1")"; mkdir -p "$_d" 2>/dev/null || return 1
  _p="$_d/.snyk-df-preflight.$$"; { : > "$_p"; } 2>/dev/null || return 1; rm -f "$_p"; return 0
}
list="$eco"
_st="$(sh "$here/configure.sh" status ${snyk_bin:+--snyk-bin "$snyk_bin"} 2>/dev/null </dev/null)"
if [ "$eco" = auto ]; then list="$(printf '%s\n' "$_st" | sed -n 's/^detected ecosystems: //p')"; fi
printf '%s\n' "$_st" | grep -E '^(detected ecosystems|token):' | sed 's/^/info:    /'
case "$list" in none|"") list="npm" ;; esac
for e in $(printf '%s' "$list" | tr ',' ' '); do
  case "$e" in
    npm)   f="${NPM_CONFIG_USERCONFIG:-$HOME/.npmrc}" ;;
    pypi)  f="$HOME/.netrc" ;;
    go)    f="$HOME/.netrc" ;;
    nuget) f="$HOME/.nuget/NuGet/NuGet.Config" ;;
    *) continue ;;
  esac
  if can_write "$f"; then ok "can write $f ($e)"; else bad "cannot write $f ($e): the token has to be stored there."; add_write "$f"; fi
done

# --- local login proxy (only when a login may be needed) ---------------------------------------------------------
if [ "$have_token" = 0 ] && [ -n "$snyk_bin" ] && [ -x "$snyk_bin" ]; then
  out="$( . "$here/snyk-env.sh"; "$snyk_bin" config get api 2>&1 </dev/null )"
  case "$out" in
    *"start the proxy"*|*"bind: operation not permitted"*|*"no available port"*)
      note "the Snyk CLI cannot open a local port here, so 'snyk auth' will fail in this sandbox. It is not a hard block: SNYK_TOKEN works, or the login can be run outside the sandbox after approval." ;;
    *) ok "the Snyk CLI runs" ;;
  esac
fi

[ -z "$need_hosts" ] || echo "needs-hosts:$need_hosts"
[ -z "$need_writes" ] || echo "needs-writes:$need_writes"
if [ "$blocked" = 0 ]; then echo "preflight: ready"; exit 0; fi
echo "preflight: blocked"; [ "$strict" = 1 ] && exit 3; exit 0
