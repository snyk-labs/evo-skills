#!/usr/bin/env sh
# One-shot environment check, run BEFORE installing, authenticating or scanning.
#
# It answers "can this agent session run the scan at all?" in a single command, so the agent can ask
# the user for every permission it needs once, instead of discovering them one denied command at a time.
#
# Usage: preflight.sh [path-to-snyk] [out-dir]     (defaults: `snyk` on PATH, the temp folder)
#
# Checks (each prints one line: "ok:", "blocked:" or "note:"):
#   - the Snyk CLI exists and runs (a CLI that cannot open its cache file is reported as blocked)
#   - the CLI supports `rift test`
#   - the directories the CLI and the scan write to are writable (when the CLI's own cache/config folders
#     are read-only, snyk-env.sh redirects HOME to $TMPDIR and this reports it as a note, not a block)
#   - the CLI can complete a TLS connection and start its local proxy (the two sandbox limits that
#     cannot be worked around from inside the skill)
#   - the Snyk hosts the scan talks to are reachable (a sandbox proxy denial shows up as blocked)
#
# Last line is always: "preflight: ready" | "preflight: install-needed" | "preflight: blocked"
# Exit codes: 0 ready, 2 CLI missing or too old (install-snyk-cli.sh fixes it), 3 blocked by the
# environment (sandbox, firewall or file permissions). On 3, read PERMISSIONS.md and ask the user once.
#
# It changes nothing except creating empty cache/config/output directories and a temporary probe file.

set -u

. "$(cd "$(dirname "$0")" && pwd)/snyk-env.sh"

snyk="${1:-snyk}"
out="${2:-${TMPDIR:-/tmp}}"
blocked=0
install_needed=0
cli_ok=0
tls_blocked=0
bind_blocked=0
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
  if [ -n "${SNYK_EVO_HOME_REDIRECTED:-}" ]; then
    # `snyk --version` needs a local port, which a sandbox refuses. The scan commands do not, so only ask them.
    ver_out="unknown"
  else
    ver_out="$("$snyk" --version 2>&1)"
  fi
  if is_denied "$ver_out"; then
    lock="$(printf '%s\n' "$ver_out" | sed -n 's/.*open \(.*\): operation not permitted.*/\1/Ip' | head -n1)"
    bad "the Snyk CLI cannot write its own cache${lock:+ ($lock)}. This is a sandbox or file-permission restriction, not a broken install."
  elif [ "$ver_out" = "unknown" ] || printf '%s' "$ver_out" | grep -qiE 'start the proxy|bind: operation not permitted|listen tcp|TLS certificate|OSStatus'; then
    # `snyk --version` and `snyk config` try to start a local proxy, which a sandbox may refuse. The scan commands
    # (`rift test`, `code test`) do not, so this says nothing about whether the scan can run: check `rift test`.
    help_out="$("$snyk" rift test --help 2>&1)"
    if printf '%s' "$help_out" | grep -q -- '--experimental'; then
      ok "the CLI supports 'rift test' (version not probed: that needs a local port, the scan does not)"
      cli_ok=1
    else
      note "could not read the CLI version here and 'rift test' is not available: install-snyk-cli.sh will install a current one."
      install_needed=1
      add_host downloads.snyk.io
      add_dir "${SNYK_INSTALL_DIR:-$HOME/.local/bin}"
    fi
  elif ! ver="$(printf '%s\n' "$ver_out" | grep -Eo '^[0-9]+\.[0-9]+\.[0-9]+[^ ]*' | head -n1)" || [ -z "$ver" ]; then
    detail="$(printf '%s\n' "$ver_out" | grep -v '^ *$' | head -n3 | tr '\n' ' ' | sed 's/  */ /g')"
    bad "the Snyk CLI did not print a version, so it cannot run here${detail:+ (it said: $detail)}"
  else
    ok "Snyk CLI $ver at $(command -v "$snyk")"
    help_out="$("$snyk" rift test --help 2>&1)"
    if printf '%s' "$help_out" | grep -q -- '--experimental'; then
      ok "the CLI supports 'rift test'"
      cli_ok=1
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

if [ -n "${SNYK_EVO_HOME_REDIRECTED:-}" ]; then
  if [ -n "${SNYK_EVO_USING_REAL_CONFIG:-}" ]; then
    note "the CLI's cache folder is read-only here, so HOME is redirected to $HOME for the scan (automatic, no settings change). The existing Snyk login is still read from its usual place."
  else
    note "the CLI's cache and config folders are read-only here, so HOME is redirected to $HOME for the scan (automatic, no settings change). Authenticate with SNYK_TOKEN: no stored login is visible."
  fi
fi

# --- Directories the scan writes to ------------------------------------------------------------
case "$(uname -s)" in
  Darwin) cache_dir="$HOME/Library/Caches/snyk" ;;
  *)      cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}/snyk" ;;
esac
config_dir="${XDG_CONFIG_HOME:-$HOME/.config}/configstore"

for d in "$cache_dir" "$config_dir" "$out"; do
  if [ "$d" = "$config_dir" ] && [ -n "${SNYK_EVO_USING_REAL_CONFIG:-}" ]; then
    ok "readable (not written): $d"
  elif can_write "$d"; then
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

# --- CLI network path: TLS and local proxy -------------------------------------------------------
# The Snyk CLI is a Go program. It starts a local proxy on 127.0.0.1 and verifies certificates through
# the OS trust service. A sandbox can block either, and nothing the skill does can work around that, so
# say which one it is. The probe makes one unauthenticated request, so it needs no credential.
if [ "$cli_ok" = 1 ] && [ "$blocked" = 0 ]; then
  probe_out="$("$snyk" whoami --experimental 2>&1 </dev/null)"
  if printf '%s' "$probe_out" | grep -qiE 'TLS certificate|x509|certificate (verify|is not)|OSStatus'; then
    bad "the Snyk CLI cannot verify TLS certificates here (sandbox blocks the OS trust service)"
    tls_blocked=1
  elif printf '%s' "$probe_out" | grep -qiE 'start the proxy|bind: operation not permitted|listen tcp'; then
    bad "the Snyk CLI cannot start its local proxy (local port binding is blocked)"
    bind_blocked=1
  else
    ok "the CLI completes a TLS connection and starts its local proxy"
  fi
fi

# --- Verdict -----------------------------------------------------------------------------------
if [ "$blocked" = 1 ]; then
  here="$(cd "$(dirname "$0")" && pwd)"
  echo
  echo "To run the scan, this session needs:"
  [ -n "$need_hosts" ] && echo "  network:  $need_hosts   (and app.snyk.io for browser login)"
  [ -n "$need_dirs" ]  && echo "  writable: $need_dirs"
  [ "$tls_blocked" = 1 ]  && echo "  macOS TLS trust service: sandbox.enableWeakerNetworkIsolation = true (a user setting; it lowers network isolation, see PERMISSIONS.md)"
  [ "$bind_blocked" = 1 ] && echo "  local port binding:      sandbox.network.allowLocalBinding = true (a user setting)"
  echo "Missing hosts: in auto mode, name them in the command's allowed_domains and re-run."
  if [ "$tls_blocked" = 1 ] || [ "$bind_blocked" = 1 ]; then
    echo "TLS / port binding cannot be fixed from inside the skill. Two ways forward, the user picks:"
    echo "  1. Ask the agent's normal approval flow to run the skill's own scripts (run-scans.sh, check-snyk-auth.sh) outside the sandbox. Do not rebuild a denied command."
    echo "  2. The user applies the setting once:  ! sh \"$here/setup-permissions.sh\" --apply --macos-tls"
  else
    echo "One-time setup, run by the USER (shows the change without --apply):"
    echo "  ! sh \"$here/setup-permissions.sh\" --apply"
  fi
  echo "See PERMISSIONS.md. Ask once, with all of it. Never edit settings yourself."
  echo "preflight: blocked"
  exit 3
fi
if [ "$install_needed" = 1 ]; then
  echo "preflight: install-needed"
  exit 2
fi
echo "preflight: ready"
exit 0
