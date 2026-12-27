#!/usr/bin/env sh
# Headless Snyk login: `snyk auth --auth-type=token`. It prints a login URL that the user opens in a browser on ANY device;
# the CLI polls Snyk and stores the login by itself. Nothing is pasted back and no callback port is needed on this machine.
#
# Usage: auth-headless.sh <snyk-bin> [timeout-seconds]      (run it in the BACKGROUND and read its output)
#
# Prints, in order:  "login-url: <url>" as soon as the CLI shows it (give this to the user),
# then "auth: completed" or "auth: failed (...)". It never prints a token.
# It waits for the auth PROCESS to finish, not for `whoami`: in a sandbox `whoami` can fail (TLS) even after a good login.
# In a sandbox (HOME redirected) the login is stored in the scratch folder, which snyk-env.sh then prefers over the
# read-only real config, so the scan scripts pick it up.
#
# Exit: 0 completed, 1 failed or timed out, 2 usage.

set -u
snyk="${1:-}"; timeout="${2:-300}"
[ -n "$snyk" ] || { echo "usage: auth-headless.sh <snyk-bin> [timeout-seconds]" >&2; exit 2; }

SNYK_EVO_ISOLATE_CONFIG=1   # write the new login to the writable scratch config, not the read-only real one
export SNYK_EVO_ISOLATE_CONFIG
. "$(cd "$(dirname "$0")" && pwd)/snyk-env.sh"

log="$(mktemp "${TMPDIR:-/tmp}/snyk-evo-auth.XXXXXX")"
trap 'rm -f "$log"' EXIT
"$snyk" auth --auth-type=token >"$log" 2>&1 </dev/null &
pid=$!

shown=0; waited=0
while kill -0 "$pid" 2>/dev/null; do
  if [ "$shown" = 0 ]; then
    url="$(grep -Eo 'https://[A-Za-z0-9./?=&_%:-]*login\?token=[A-Za-z0-9._%-]+' "$log" | head -n1)"
    if [ -n "$url" ]; then echo "login-url: $url"; shown=1; fi
  fi
  if [ "$waited" -ge "$timeout" ]; then
    kill "$pid" 2>/dev/null
    echo "auth: failed (timed out after ${timeout}s without a completed login; start it again for a new URL)"
    exit 1
  fi
  sleep 2; waited=$((waited + 2))
done
wait "$pid"; rc=$?

if [ "$shown" = 0 ]; then
  url="$(grep -Eo 'https://[A-Za-z0-9./?=&_%:-]*login\?token=[A-Za-z0-9._%-]+' "$log" | head -n1)"
  [ -z "$url" ] || echo "login-url: $url"
fi
if [ "$rc" = 0 ]; then
  echo "auth: completed"
  exit 0
fi
reason="$(grep -E 'ERROR|Failed|bind|proxy|TLS|x509|authentication failed' "$log" | sed 's/^ *//; s/ *$//' | head -n3 | paste -sd ';' -)"
echo "auth: failed (exit $rc${reason:+; $reason})"
exit 1
