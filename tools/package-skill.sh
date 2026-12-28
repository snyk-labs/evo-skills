#!/usr/bin/env sh
# Packages one skill as skills/<name>.zip with only its source files: no scan output (.snyk-evo/),
# no compiled Python (__pycache__/, *.pyc), no hidden or OS files. A security scan cannot read
# binaries such as .pyc and flags them, so they must never ship.
#
# Usage: tools/package-skill.sh [skill-name]   (default: evo-code-scanning-agent)
set -eu
root="$(cd "$(dirname "$0")/.." && pwd)"
name="${1:-evo-code-scanning-agent}"
[ -f "$root/skills/$name/SKILL.md" ] || { echo "no skill at skills/$name" >&2; exit 2; }
zip="$root/skills/$name.zip"
rm -f "$zip"
cd "$root/skills"
find "$name" -type f \
  ! -path '*/.*' ! -path '*/__pycache__/*' ! -name '*.pyc' ! -name '*.zip' \
  | LC_ALL=C sort | zip -q -X "$zip" -@
echo "$zip"
unzip -Z1 "$zip"
# Refuse to leave a package with anything a reviewer cannot read as text.
bad="$(unzip -Z1 "$zip" | grep -Ev '\.(md|sh|py|js|json|html|svg)$' || true)"
[ -z "$bad" ] || { echo "unexpected files in the package:" >&2; echo "$bad" >&2; exit 1; }
