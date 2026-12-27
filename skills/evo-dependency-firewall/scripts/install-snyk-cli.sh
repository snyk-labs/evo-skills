#!/usr/bin/env sh
# Finds or installs a Snyk CLI. Prints the absolute path of a usable `snyk` on stdout; everything else goes to stderr.
# Only needed when no token is in the environment: the CLI is just the way to get one (`snyk auth --auth-type=token`).
#
# A `snyk` already on PATH is reused (any version works for this skill). Otherwise the newest stable standalone build is
# downloaded from downloads.snyk.io, its SHA-256 checked, and installed to $SNYK_INSTALL_DIR (default ~/.local/bin, no root).
# Exit: 0 ok, 1 unsupported platform or missing tools, 2 download or checksum failure.
set -eu
. "$(cd "$(dirname "$0")" && pwd)/snyk-env.sh"
log() { printf '%s\n' "$*" >&2; }

if command -v snyk >/dev/null 2>&1 && [ "${SNYK_FORCE_INSTALL:-0}" != "1" ]; then
  command -v snyk; exit 0
fi

case "$(uname -m)" in
  x86_64|amd64) sfx="" ;; aarch64|arm64) sfx="-arm64" ;;
  *) log "Unsupported CPU architecture: $(uname -m)"; exit 1 ;;
esac
case "$(uname -s)" in
  Linux) if [ -f /etc/alpine-release ]; then asset="snyk-alpine$sfx"; else asset="snyk-linux$sfx"; fi ;;
  Darwin) asset="snyk-macos$sfx" ;;
  *) log "Unsupported OS $(uname -s). Install the Snyk CLI yourself (https://docs.snyk.io/snyk-cli/install-or-update-the-snyk-cli) or set SNYK_TOKEN."; exit 1 ;;
esac
if command -v curl >/dev/null 2>&1; then fetch() { curl -fsSL --proto "=https" --tlsv1.2 --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then fetch() { wget -q --https-only -O "$2" "$1"; }
else log "Neither curl nor wget is available."; exit 1; fi
if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then sha() { shasum -a 256 "$1" | awk '{print $1}'; }
else log "No sha256sum or shasum: cannot verify the download."; exit 1; fi

dir="${SNYK_INSTALL_DIR:-$HOME/.local/bin}"; mkdir -p "$dir"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/snyk-df.XXXXXX")"; trap 'rm -rf "$tmp"' EXIT
base="https://downloads.snyk.io/cli/stable"
log "Downloading the Snyk CLI ($asset) from downloads.snyk.io ..."
fetch "$base/$asset.sha256" "$tmp/s.sha256" || { log "Could not reach downloads.snyk.io."; exit 2; }
want="$(awk '{print $1}' "$tmp/s.sha256")"
fetch "$base/$asset" "$tmp/snyk" || { log "Download failed: $base/$asset"; exit 2; }
[ "$(sha "$tmp/snyk")" = "$want" ] || { log "Checksum mismatch for $asset; not installing."; exit 2; }
chmod +x "$tmp/snyk"; mv "$tmp/snyk" "$dir/snyk"
log "Installed the Snyk CLI at $dir/snyk (checksum verified)."
printf '%s\n' "$dir/snyk"
