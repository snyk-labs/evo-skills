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
# Consequence: the user's stored Snyk login in the real home is not visible. Authenticate with SNYK_TOKEN,
# or `snyk auth --auth-type=token` (the login is then kept in the scratch folder for this session).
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
      export SNYK_EVO_REAL_HOME
      HOME="$_snyk_home"
      XDG_CONFIG_HOME="$_snyk_home/.config"
      XDG_CACHE_HOME="$_snyk_home/.cache"
      XDG_DATA_HOME="$_snyk_home/.local/share"
      export HOME XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME
      [ -n "${SNYK_INSTALL_DIR:-}" ] || SNYK_INSTALL_DIR="$_snyk_home/bin"
      export SNYK_INSTALL_DIR
      SNYK_EVO_HOME_REDIRECTED=1
      export SNYK_EVO_HOME_REDIRECTED
      echo "snyk-env: the Snyk cache and config folders are read-only here, so HOME was redirected to $_snyk_home. Authenticate with SNYK_TOKEN." >&2
    fi
  fi
  unset _snyk_cache _snyk_cfg _snyk_home
fi
