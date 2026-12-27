#!/usr/bin/env sh
# Reports whether the Snyk CLI is authenticated, without printing any secret.
#
# Usage: check-snyk-auth.sh [path-to-snyk]   (defaults to `snyk` on PATH)
#
# Also reports the Snyk region (see region.sh): from SNYK_REGION, SNYK_API_URL, SNYK_URL, SNYK_API or
# the CLI's configured endpoint. With none of them set, the CLI uses the US-01 endpoint, so the region
# is US-01 only when that endpoint accepts the credentials; otherwise it prints "region: unknown". Treat that as US-01: never ask the user for the region unless they named another.
#
# Exit codes: 0 authenticated, 1 not authenticated / credentials rejected, 2 snyk not found or bad region.

set -u

. "$(cd "$(dirname "$0")" && pwd)/snyk-env.sh"

snyk="${1:-snyk}"
if ! command -v "$snyk" >/dev/null 2>&1; then
  echo "snyk CLI not found ($snyk). Run install-snyk-cli.sh first." >&2
  exit 2
fi

. "$(cd "$(dirname "$0")" && pwd)/region.sh"
snyk_resolve_region "$snyk" || exit 2

if [ -n "${SNYK_TOKEN:-}" ]; then
  source_desc="SNYK_TOKEN environment variable"
elif [ -n "${SNYK_OAUTH_TOKEN:-}" ]; then
  source_desc="SNYK_OAUTH_TOKEN environment variable"
else
  source_desc="stored CLI config from snyk auth (if any)"
fi

if out="$("$snyk" whoami --experimental 2>&1)" && [ -n "$out" ]; then
  user="$(printf '%s\n' "$out" | tail -n1)"
  echo "authenticated: yes"
  echo "user: $user"
  echo "credential source: $source_desc"
  org="$(snyk_config_get "$snyk" org)"
  echo "configured org: ${org:-<none, the preferred org of the account is used>}"
  if [ -n "$SNYK_REGION_API" ]; then
    echo "region: $SNYK_REGION_CODE (source: $SNYK_REGION_SOURCE)"
    echo "api endpoint: $SNYK_REGION_API"
  else
    echo "region: SNYK-US-01 (source: no region configured, and the default US-01 endpoint accepted the credentials)"
    echo "api endpoint: https://api.snyk.io"
  fi
  exit 0
fi

echo "authenticated: no"
echo "credential source tried: $source_desc"
if [ -n "$SNYK_REGION_API" ]; then
  echo "region: $SNYK_REGION_CODE (source: $SNYK_REGION_SOURCE), api endpoint: $SNYK_REGION_API"
else
  echo "region: unknown (no SNYK_API_URL, SNYK_URL, SNYK_API or CLI endpoint is set; the default US-01 endpoint was tried). US-01 is the default: do not ask the user for the region (a 401 means no valid login, not a wrong region). Only use another region when the user named one."
fi
reason="$(printf '%s\n' "$out" | grep -E 'ERROR|Status:' | sed 's/^ *//; s/ *$//' | paste -sd ';' -)"
[ -n "$reason" ] && echo "reason: $reason"
if [ -n "${SNYK_TOKEN:-}${SNYK_OAUTH_TOKEN:-}" ]; then
  echo "The credential was rejected. Check that it is valid, not expired, and for the region above."
fi
exit 1
