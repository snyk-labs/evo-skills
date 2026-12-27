#!/usr/bin/env sh
# Runs any command with the same environment the skill's scripts use (see snyk-env.sh).
#
# Usage: with-snyk-env.sh <command> [args...]
#   sh "$SKILL_DIR/scripts/with-snyk-env.sh" "$SNYK_BIN" auth --auth-type=token
#   sh "$SKILL_DIR/scripts/with-snyk-env.sh" python3 "$SKILL_DIR/scripts/api-scan.py" orgs --snyk-bin "$SNYK_BIN"
#
# Every Bash call is a fresh shell, so a redirect done in one call is gone in the next. Use this wrapper
# for each direct `snyk` or `api-scan.py` call so they all see the same cache, config and login.

[ $# -gt 0 ] || { echo "usage: with-snyk-env.sh <command> [args...]" >&2; exit 2; }
. "$(cd "$(dirname "$0")" && pwd)/snyk-env.sh"
exec "$@"
