#!/usr/bin/env sh
# Sourced by the other scripts (`. snyk-env.sh`). Makes the Snyk CLI work in a sandboxed agent session
# with no settings changes, the same way a careful agent works around a read-only home directory.
#
# The Snyk CLI writes a lock file and cache under ~/Library/Caches/snyk (macOS) or ~/.cache/snyk, and its
# config under ~/.config/configstore. A sandbox that only allows writes to the project and a temp folder
# denies all of those, and the CLI fails before it does anything. This file checks whether those folders
# are writable. If they are, it changes nothing (a normal terminal keeps its login and cache). If they
# are not, it points HOME and the XDG folders at a scratch folder in $TMPDIR, which the sandbox allows.
#
# Effects when it redirects (and only then):
#   HOME, XDG_CONFIG_HOME, XDG_CACHE_HOME, XDG_DATA_HOME   -> $TMPDIR/snyk-evo-home/...
#   SNYK_INSTALL_DIR (if unset)                            -> $TMPDIR/snyk-evo-home/bin
#   SNYK_EVO_HOME_REDIRECTED=1, SNYK_EVO_REAL_HOME=<the original HOME>
# The config folder is NOT redirected when the user's real Snyk config (~/.config/configstore) exists and
# is readable: the CLI then reads the user's existing Snyk login itself, exactly as it would in a terminal,
# and nothing is copied, printed or written. Set SNYK_EVO_ISOLATE_CONFIG=1 to use an empty config instead
# (then authenticate with SNYK_TOKEN, or `snyk auth --auth-type=token`; the login stays in the scratch folder).
#
# Opt out with SNYK_EVO_NO_REDIRECT=1. Override the folder with SNYK_EVO_HOME=<dir>.
# Nothing here reads, copies or prints a credential.

_snyk_env_writable() {
  mkdir -p "$1" 2>/dev/null || return 1
  _p="$1/.snyk-evo-env.$$"
  { : > "$_p"; } 2>/dev/null || return 1
  rm -f "$_p"
  return 0
}

if [ -z "${SNYK_EVO_HOME_REDIRECTED:-}" ] && [ "${SNYK_EVO_NO_REDIRECT:-0}" != "1" ]; then
  case "$(uname -s)" in
    Darwin) _snyk_cache="$HOME/Library/Caches/snyk" ;;
    *)      _snyk_cache="${XDG_CACHE_HOME:-$HOME/.cache}/snyk" ;;
  esac
  _snyk_cfg="${XDG_CONFIG_HOME:-$HOME/.config}/configstore"

  if ! _snyk_env_writable "$_snyk_cache" || ! _snyk_env_writable "$_snyk_cfg"; then
    _snyk_home="${SNYK_EVO_HOME:-${TMPDIR:-/tmp}/snyk-evo-home}"
    if mkdir -p "$_snyk_home/.config" "$_snyk_home/.cache" "$_snyk_home/.local/share" "$_snyk_home/bin" 2>/dev/null; then
      SNYK_EVO_REAL_HOME="$HOME"
      SNYK_EVO_REAL_XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
      export SNYK_EVO_REAL_HOME SNYK_EVO_REAL_XDG_CONFIG_HOME
      HOME="$_snyk_home"
      XDG_CONFIG_HOME="$_snyk_home/.config"
      _real_cfg="$SNYK_EVO_REAL_XDG_CONFIG_HOME"
      # A login stored here earlier (scripts/auth-headless.sh in a sandbox) wins over the read-only real config.
      if [ "${SNYK_EVO_ISOLATE_CONFIG:-0}" != "1" ] && [ ! -s "$_snyk_home/.config/configstore/snyk.json" ] && [ -d "$_real_cfg/configstore" ] && [ -r "$_real_cfg/configstore" ]; then
        XDG_CONFIG_HOME="$_real_cfg"
        SNYK_EVO_USING_REAL_CONFIG=1
        export SNYK_EVO_USING_REAL_CONFIG
      fi
      XDG_CACHE_HOME="$_snyk_home/.cache"
      XDG_DATA_HOME="$_snyk_home/.local/share"
      export HOME XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME
      [ -n "${SNYK_INSTALL_DIR:-}" ] || SNYK_INSTALL_DIR="$_snyk_home/bin"
      export SNYK_INSTALL_DIR
      SNYK_EVO_HOME_REDIRECTED=1
      export SNYK_EVO_HOME_REDIRECTED
      if [ -n "${SNYK_EVO_USING_REAL_CONFIG:-}" ]; then
        echo "snyk-env: the Snyk cache folder is read-only here, so HOME was redirected to $_snyk_home. Your existing Snyk login (read-only) is still used." >&2
      else
        echo "snyk-env: the Snyk cache and config folders are read-only here, so HOME was redirected to $_snyk_home. Authenticate with SNYK_TOKEN." >&2
      fi
    fi
  fi
  unset _snyk_cache _snyk_cfg _snyk_home _real_cfg
fi

# snyk_config_get <snyk-bin> <key>: print the value of `snyk config get <key>`, or nothing. Some CLI commands
# fail in a sandbox and print an error block on stdout, which must never be mistaken for a value.
# In a sandbox (HOME redirected) it prints nothing without running the CLI: `snyk config` needs a local port there.
snyk_config_get() {
  [ -z "${SNYK_EVO_HOME_REDIRECTED:-}" ] || return 0
  _v="$("$1" config get "$2" 2>/dev/null </dev/null || true)"
  case "$_v" in *[[:space:]]*|*ERROR*|"") _v="" ;; esac
  printf '%s' "$_v"
}

# snyk_version <snyk-bin>: print the CLI version for log lines, or "unknown". `snyk --version` needs a local port,
# which a sandbox refuses, so it is not run when HOME was redirected. Nothing depends on the value.
snyk_version() {
  [ -z "${SNYK_EVO_HOME_REDIRECTED:-}" ] || { printf 'unknown'; return 0; }
  _v="$("$1" --version 2>/dev/null </dev/null | grep -Eo '^[0-9]+\.[0-9]+\.[0-9]+[^ ]*' | head -n1)"
  printf '%s' "${_v:-unknown}"
}
