#!/usr/bin/env sh
# Installs (or reuses) a Snyk CLI that supports `snyk rift test`.
#
# Prints the absolute path of a usable snyk binary on the last line of stdout.
# Everything else goes to stderr so callers can do: SNYK_BIN="$(install-snyk-cli.sh | tail -n1)"
#
# Environment overrides:
#   SNYK_INSTALL_DIR   where to put the binary (default: $HOME/.local/bin)
#   SNYK_CLI_CHANNEL   stable (default) or preview
#   SNYK_FORCE_INSTALL set to 1 to download even if a usable snyk is already on PATH
#   SNYK_EVO_USE_PATH  set to 1 to reuse a `snyk` already on PATH (default: always use the newest stable standalone build)
#   SNYK_EVO_USE_NPM   set to 1 to fetch snyk@latest from npm instead (its own binary download can fail behind a proxy)
#   SNYK_EVO_NPM_DIR   where the npm copy lives (default: <cache>/snyk-evo/npm; its npm cache sits inside it)
#
# Exit codes: 0 success, 1 unsupported platform / missing tools, 2 download or checksum failure,
# 3 an existing CLI is blocked by the environment (sandbox or file permissions): see preflight.sh.

set -eu

. "$(cd "$(dirname "$0")" && pwd)/snyk-env.sh"

log() { printf '%s\n' "$*" >&2; }

supports_rift() {
  _out="$("$1" rift test --help 2>&1 </dev/null)"
  # Newer CLI builds start a local proxy even for --help. A sandbox refuses the port, so the check cannot tell: treat
  # that as supported (the newest stable build has the command) and let the scan itself report the real problem.
  case "$_out" in *"start the proxy"*) return 0 ;; esac
  printf '%s' "$_out" | grep -q -- '--experimental'
}

# A CLI that cannot write its cache (agent sandbox, read-only home) fails every command, including
# --version. That is not "too old", and downloading another copy would fail the same way, so stop
# with a message that names the real cause instead of reporting a CLI that was never checked.
cli_blocked_by_environment() {
  # In a redirected sandbox `--version` fails on the CLI's local proxy bind, which is not a blocker: skip the probe.
  [ -z "${SNYK_EVO_HOME_REDIRECTED:-}" ] || return 1
  "$1" --version 2>&1 | grep -qiE 'operation not permitted|permission denied|EPERM|EACCES'
}

# Opt-in (SNYK_EVO_USE_NPM=1): `npx snyk@latest` style install. The npm package is a stub that downloads the real binary
# with Node on first run, which aborts behind the Claude Code sandbox proxy (tested), so this is not the default.
# `npx` itself is not used, because every later script needs one stable binary path. This installs snyk@latest into a
# private prefix, with its own npm cache so nothing outside the allowed folders is written (a sandbox denies ~/.npm),
# and reuses it as-is when the registry is unreachable. Set SNYK_EVO_USE_PATH=1 to prefer the `snyk` already on PATH.
npm_install_latest() {
  command -v npm >/dev/null 2>&1 || return 1
  if [ -n "${SNYK_EVO_NPM_DIR:-}" ]; then _nd="$SNYK_EVO_NPM_DIR"
  elif [ -n "${SNYK_EVO_HOME_REDIRECTED:-}" ]; then _nd="$HOME/npm"
  else _nd="${XDG_CACHE_HOME:-$HOME/.cache}/snyk-evo/npm"; fi
  mkdir -p "$_nd" 2>/dev/null || _nd="$(mktemp -d "${TMPDIR:-/tmp}/snyk-evo.XXXXXX")"
  log "Fetching the latest Snyk CLI from npm (snyk@latest) into $_nd ..."
  if npm_config_cache="$_nd/_npmcache" npm install --prefix "$_nd" --no-audit --no-fund --no-update-notifier --loglevel=error snyk@latest >&2 </dev/null; then
    :
  elif [ -x "$_nd/node_modules/.bin/snyk" ]; then
    log "npm could not reach the registry; reusing the copy already installed."
  else
    return 1
  fi
  [ -x "$_nd/node_modules/.bin/snyk" ] || return 1
  NPM_SNYK="$_nd/node_modules/.bin/snyk"
  return 0
}

if [ "${SNYK_EVO_USE_NPM:-0}" = "1" ] && [ "${SNYK_FORCE_INSTALL:-0}" != "1" ]; then
  if npm_install_latest && supports_rift "$NPM_SNYK"; then
    log "Using Snyk CLI $(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$(dirname "$NPM_SNYK")/../snyk/package.json" | head -n1) from npm at $NPM_SNYK"
    printf '%s\n' "$NPM_SNYK"
    exit 0
  fi
  log "npm route unavailable or too old; falling back to a snyk on PATH or the standalone download."
fi

if [ "${SNYK_EVO_USE_PATH:-0}" = "1" ] && [ "${SNYK_FORCE_INSTALL:-0}" != "1" ] && command -v snyk >/dev/null 2>&1; then
  existing="$(command -v snyk)"
  if cli_blocked_by_environment "$existing"; then
    log "$existing exists but cannot run: it is blocked from writing its cache or config (usually an agent sandbox)."
    log "Run scripts/preflight.sh for the list of permissions to request, then see PERMISSIONS.md."
    exit 3
  fi
  if supports_rift "$existing"; then
    log "Using existing Snyk CLI $(snyk_version "$existing") at $existing"
    printf '%s\n' "$existing"
    exit 0
  fi
  log "Found $existing ($(snyk_version "$existing")) but it does not support 'snyk rift test'; installing a newer standalone binary."
fi

channel="${SNYK_CLI_CHANNEL:-stable}"
case "$channel" in
  stable|preview) ;;
  *) log "SNYK_CLI_CHANNEL must be 'stable' or 'preview' (got '$channel')"; exit 1 ;;
esac

os="$(uname -s)"
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch_suffix="" ;;
  aarch64|arm64) arch_suffix="-arm64" ;;
  *) log "Unsupported CPU architecture: $arch"; exit 1 ;;
esac

case "$os" in
  Linux)
    if [ -f /etc/alpine-release ] || (command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl); then
      asset="snyk-alpine${arch_suffix}"
    else
      asset="snyk-linux${arch_suffix}"
    fi
    ;;
  Darwin)
    asset="snyk-macos${arch_suffix}"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    log "Windows detected. Install with PowerShell instead:"
    log "  Invoke-WebRequest -Uri https://downloads.snyk.io/cli/${channel}/snyk-win.exe -OutFile \"\$env:LOCALAPPDATA\\snyk\\snyk.exe\""
    log "or: npm install -g snyk  /  scoop install snyk"
    exit 1
    ;;
  *)
    log "Unsupported operating system: $os"
    exit 1
    ;;
esac

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --proto "=https" --tlsv1.2 --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q --https-only -O "$2" "$1"; }
else
  log "Neither curl nor wget is available. Install one of them, or run: npm install -g snyk"
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
else
  log "No sha256sum or shasum found; cannot verify the download."
  exit 1
fi

install_dir="${SNYK_INSTALL_DIR:-$HOME/.local/bin}"
mkdir -p "$install_dir"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/snyk-evo.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

# When the newest build cannot be fetched (offline, blocked host), use a `snyk` already on PATH rather than stop.
use_path_or_fail() {
  if command -v snyk >/dev/null 2>&1 && supports_rift "$(command -v snyk)"; then
    log "$1; using the snyk already on PATH at $(command -v snyk) (it may not be the newest version)."
    command -v snyk
    exit 0
  fi
  log "$1"
  exit 2
}

base="https://downloads.snyk.io/cli/${channel}"
log "Checking the newest stable Snyk CLI at ${base}/${asset} ..."
fetch "${base}/${asset}.sha256" "$tmp/snyk.sha256" || use_path_or_fail "Could not download the Snyk CLI checksum (is downloads.snyk.io reachable?)"
expected="$(awk '{print $1}' "$tmp/snyk.sha256")"
# Reuse the copy installed earlier when its checksum still matches the newest stable build.
if [ -x "$install_dir/snyk" ] && [ "$(cat "$install_dir/snyk.sha256" 2>/dev/null)" = "$expected" ]; then
  log "Snyk CLI at $install_dir/snyk is already the newest stable build."
  printf '%s\n' "$install_dir/snyk"
  exit 0
fi
fetch "${base}/${asset}" "$tmp/snyk" || use_path_or_fail "Download failed: ${base}/${asset}"
actual="$(sha256 "$tmp/snyk")"
if [ "$expected" != "$actual" ]; then
  log "Checksum mismatch for ${asset}: expected $expected, got $actual"
  exit 2
fi

chmod +x "$tmp/snyk"
mv "$tmp/snyk" "$install_dir/snyk"
printf '%s\n' "$expected" > "$install_dir/snyk.sha256"
bin="$install_dir/snyk"

if ! supports_rift "$bin"; then
  log "Installed $(snyk_version "$bin") but it does not expose 'snyk rift test'. Try SNYK_CLI_CHANNEL=preview."
  exit 2
fi

log "Installed Snyk CLI $(snyk_version "$bin") at $bin (checksum verified)"
case ":$PATH:" in
  *":$install_dir:"*) ;;
  *) log "Note: $install_dir is not on PATH. Use the full path or run: export PATH=\"$install_dir:\$PATH\"" ;;
esac
printf '%s\n' "$bin"
