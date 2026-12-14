#!/usr/bin/env sh
# One-shot environment check, run BEFORE installing, authenticating or scanning.
#
# It answers "can this agent session run the scan at all?" in a single command, so the agent can ask
# the user for every permission it needs once, instead of discovering them one denied command at a time.
#
# Usage: preflight.sh [path-to-snyk] [out-dir]     (defaults: `snyk` on PATH, .snyk-evo)
#
# Checks (each prints one line: "ok:", "blocked:" or "note:"):
#   - the Snyk CLI exists and runs (a CLI that cannot open its cache file is reported as blocked)
#   - the CLI supports `rift test`
#   - the directories the CLI and the scan write to are writable
#   - the Snyk hosts the scan talks to are reachable (a sandbox proxy denial shows up as blocked)
#
# Last line is always: "preflight: ready" | "preflight: install-needed" | "preflight: blocked"
# Exit codes: 0 ready, 2 CLI missing or too old (install-snyk-cli.sh fixes it), 3 blocked by the
# environment (sandbox, firewall or file permissions). On 3, read PERMISSIONS.md and ask the user once.
#
# It changes nothing except creating empty cache/config/output directories and a temporary probe file.

set -u

snyk="${1:-snyk}"
out="${2:-.snyk-evo}"
blocked=0
install_needed=0
need_hosts=""
need_dirs=""

ok()   { printf 'ok:      %s\n' "$*"; }
note() { printf 'note:    %s\n' "$*"; }
bad()  { printf 'blocked: %s\n' "$*"; blocked=1; }

add_host() { case " $need_hosts " in *" $1 "*) ;; *) need_hosts="$need_hosts $1" ;; esac; }
add_dir()  { case " $need_dirs " in *" $1 "*) ;; *) need_dirs="$need_dirs $1" ;; esac; }

can_write() {
  mkdir -p "$1" 2>/dev/null || return 1
  probe="$1/.snyk-evo-preflight.$$"
  { : > "$probe"; } 2>/dev/null || return 1
  rm -f "$probe"
  return 0
}

is_denied() { printf '%s' "$1" | grep -qiE 'operation not permitted|permission denied|EPERM|EACCES'; }

# --- Snyk CLI ---------------------------------------------------------------------------------
if ! command -v "$snyk" >/dev/null 2>&1; then
  note "Snyk CLI not found ($snyk). install-snyk-cli.sh will install it to \${SNYK_INSTALL_DIR:-\$HOME/.local/bin}."
  install_needed=1
  add_host downloads.snyk.io
  add_dir "${SNYK_INSTALL_DIR:-$HOME/.local/bin}"
else
  ver_out="$("$snyk" --version 2>&1)"
  if is_denied "$ver_out"; then
    lock="$(printf '%s\n' "$ver_out" | sed -n 's/.*open \(.*\): operation not permitted.*/\1/Ip' | head -n1)"
    bad "the Snyk CLI cannot write its own cache${lock:+ ($lock)}. This is a sandbox or file-permission restriction, not a broken install."
  elif ! ver="$(printf '%s\n' "$ver_out" | grep -Eo '^[0-9]+\.[0-9]+\.[0-9]+[^ ]*' | head -n1)" || [ -z "$ver" ]; then
    detail="$(printf '%s\n' "$ver_out" | grep -v '^ *$' | head -n3 | tr '\n' ' ' | sed 's/  */ /g')"
    bad "the Snyk CLI did not print a version, so it cannot run here${detail:+ (it said: $detail)}"
  else
    ok "Snyk CLI $ver at $(command -v "$snyk")"
    help_out="$("$snyk" rift test --help 2>&1)"
    if printf '%s' "$help_out" | grep -q -- '--experimental'; then
      ok "the CLI supports 'rift test'"
    elif is_denied "$help_out"; then
      bad "the Snyk CLI cannot run 'rift test --help' (permission denied)"
    else
      note "this CLI is too old for 'rift test'. install-snyk-cli.sh will download a newer one."
      install_needed=1
      add_host downloads.snyk.io
      add_dir "${SNYK_INSTALL_DIR:-$HOME/.local/bin}"
    fi
  fi
fi

# --- Directories the scan writes to ------------------------------------------------------------
case "$(uname -s)" in
  Darwin) cache_dir="$HOME/Library/Caches/snyk" ;;
  *)      cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}/snyk" ;;
esac
config_dir="${XDG_CONFIG_HOME:-$HOME/.config}/configstore"

for d in "$cache_dir" "$config_dir" "$out"; do
  if can_write "$d"; then
    ok "writable: $d"
  else
    bad "not writable: $d"
    add_dir "$d"
  fi
done

# --- Network -----------------------------------------------------------------------------------
api="${SNYK_API_URL:-${SNYK_API:-https://api.snyk.io}}"
api="$(printf '%s' "$api" | sed -E -e 's#/+$##' -e 's#/(rest|v1|api)/*$##' -e 's#://app\.#://api.#')"
api_host="$(printf '%s' "$api" | sed -E 's#^[a-z]+://([^/:]+).*#\1#')"
add_host "$api_host"

check_host() {
  url="$1"
  host="$(printf '%s' "$url" | sed -E 's#^[a-z]+://([^/:]+).*#\1#')"
  if ! command -v curl >/dev/null 2>&1; then
    note "curl not found, so reachability of $host was not checked"
    return 0
  fi
  code="$(curl -sS -o /dev/null --max-time 8 -w '%{http_code}' "$url" 2>/dev/null)" || code="000"
  case "$code" in
    000) bad "cannot reach $host (connection refused or blocked by a proxy or sandbox)"; add_host "$host" ;;
    *)   ok "reachable: $host (HTTP $code)" ;;
  esac
}

check_host "$api"
[ "$install_needed" = 1 ] && check_host "https://downloads.snyk.io"
if [ -n "${SNYK_API_URL:-}${SNYK_API:-}${SNYK_URL:-}" ]; then :; else
  note "no Snyk region is set, so the default US-01 host ($api_host) was checked. If the account is in another region, set SNYK_API_URL and re-run."
fi

# --- Verdict -----------------------------------------------------------------------------------
if [ "$blocked" = 1 ]; then
  echo
  echo "To run the scan, this session needs:"
  [ -n "$need_hosts" ] && echo "  network:  $need_hosts   (and app.snyk.io for browser login)"
  [ -n "$need_dirs" ]  && echo "  writable: $need_dirs"
  echo "One-time setup, run by the USER (shows the change without --apply):"
  echo "  ! sh \"$(cd "$(dirname "$0")" && pwd)/setup-permissions.sh\" --apply"
  echo "See PERMISSIONS.md for details. Ask once, with all of it."
  echo "preflight: blocked"
  exit 3
fi
if [ "$install_needed" = 1 ]; then
  echo "preflight: install-needed"
  exit 2
fi
echo "preflight: ready"
exit 0
