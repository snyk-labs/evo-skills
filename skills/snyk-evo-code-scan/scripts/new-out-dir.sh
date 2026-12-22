#!/usr/bin/env sh
# Creates the scratch folder for one scan's results and prints its absolute path.
#
# Usage: OUT_DIR="$(sh new-out-dir.sh)"
#
# The folder lives under $TMPDIR (or /tmp), never inside the user's repository, so scan output
# (which quotes the code) cannot be committed by accident. It is named after the repository.
# Create it once, then pass the same absolute path to every later script: in a sandbox the
# sandboxed and unsandboxed shells can have different $TMPDIR values, so do not recompute it.
# A `.gitignore` containing `*` is written inside as a safety net, in case the path ends up in a repo.

set -eu
root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
name="$(basename "$root" | tr -c 'A-Za-z0-9._-\n' '-' | cut -c1-40)"
dir="$(mktemp -d "${TMPDIR:-/tmp}/snyk-evo-${name:-scan}.XXXXXX")"
printf '*\n' > "$dir/.gitignore"
printf '%s\n' "$dir"
