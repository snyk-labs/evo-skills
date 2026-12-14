#!/usr/bin/env sh
# One-time setup, run BY THE USER (never by the agent): lets the scan run in Claude Code's sandbox with
# no prompts, by adding to the user's settings what the Snyk CLI needs.
#
# Usage: setup-permissions.sh [--apply] [--region eu|us|au|gov|all] [--macos-tls] [--local-binding]
#                             [--persist-login] [--allow-install] [--file <settings.json>]
#   (no --apply)      show what would change and write nothing
#   --apply           write it, keeping a .bak copy of the file first
#   --region <r>      also allow that region's Snyk hosts (repeatable). US-01 (*.snyk.io) is always included
#   --macos-tls       macOS only: set sandbox.enableWeakerNetworkIsolation so the Go-based Snyk CLI can verify
#                     TLS certificates. Claude Code documents this as reducing isolation (a possible
#                     exfiltration path through the macOS trust service). Opt-in, never added by default
#   --local-binding   set sandbox.network.allowLocalBinding so the CLI can start its local proxy. This opens
#                     localhost ports to every sandboxed command. Opt-in, never added by default
#   --persist-login   also allow writes to the CLI's real cache and ~/.config/configstore, so a stored Snyk
#                     login is kept. Without it the skill redirects HOME to $TMPDIR (snyk-env.sh) and uses SNYK_TOKEN
#   --allow-install   also allow writes to ~/.local/bin, so install-snyk-cli.sh can put the CLI there
#   --file <path>     settings file to change. Default: ~/.claude/settings.json
#
# What it adds by default (the documented sandbox.network.allowedDomains key): *.snyk.io, downloads.snyk.io
# (+ regional hosts). In auto mode the agent can instead name these hosts in a command's allowed_domains.
# It keeps every other key, never adds a value twice, and refuses to touch a file it cannot parse as JSON.
# See PERMISSIONS.md for why each entry is needed.
#
# Exit codes: 0 ok (or nothing to change), 1 usage error or unparsable settings file, 2 python3 missing.

set -eu

apply=0; install=0; tls=0; bind=0; persist=0; regions=""; file="${HOME}/.claude/settings.json"
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) apply=1 ;;
    --allow-install) install=1 ;;
    --macos-tls) tls=1 ;;
    --local-binding) bind=1 ;;
    --persist-login) persist=1 ;;
    --region) regions="$regions ${2:-}"; shift ;;
    --file) file="${2:-}"; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 1 ;;
  esac
  shift
done

command -v python3 >/dev/null 2>&1 || { echo "python3 is required to edit the settings file safely." >&2; exit 2; }

case "$(uname -s)" in
  Darwin) cache='~/Library/Caches/snyk'; cache_abs="$HOME/Library/Caches/snyk" ;;
  *)      cache='~/.cache/snyk';         cache_abs="${XDG_CACHE_HOME:-$HOME/.cache}/snyk" ;;
esac

SETUP_TLS="$tls" SETUP_BIND="$bind" SETUP_PERSIST="$persist" SETUP_FILE="$file" SETUP_APPLY="$apply" SETUP_INSTALL="$install" SETUP_REGIONS="$regions" SETUP_CACHE="$cache" \
python3 -I - <<'PYEOF'
import json, os, shutil, sys

path = os.path.expanduser(os.environ["SETUP_FILE"])
apply = os.environ["SETUP_APPLY"] == "1"

domains = ["*.snyk.io", "downloads.snyk.io"]
region_hosts = {"eu": "*.eu.snyk.io", "us": "*.us.snyk.io", "au": "*.au.snyk.io", "gov": "*.snykgov.io"}
for r in os.environ["SETUP_REGIONS"].split():
    r = r.lower()
    if r == "all":
        domains += list(region_hosts.values())
    elif r in region_hosts:
        domains.append(region_hosts[r])
    else:
        sys.exit(f"unknown region '{r}': use eu, us, au, gov or all")

writes = []
if os.environ["SETUP_PERSIST"] == "1":
    writes += [os.environ["SETUP_CACHE"], "~/.config/configstore"]
if os.environ["SETUP_INSTALL"] == "1":
    writes.append("~/.local/bin")

if os.path.exists(path):
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        settings = json.loads(text) if text.strip() else {}
    except ValueError as e:
        sys.exit(f"{path} is not plain JSON ({e}). Edit it by hand with the entries in PERMISSIONS.md; nothing was changed.")
    if not isinstance(settings, dict):
        sys.exit(f"{path} does not hold a JSON object; nothing was changed.")
else:
    settings = {}

def add(container, key, values):
    cur = container.get(key)
    if cur is None:
        cur = container[key] = []
    if not isinstance(cur, list):
        sys.exit(f"{key} in {path} is not a list; nothing was changed.")
    added = [v for v in values if v not in cur]
    cur.extend(added)
    return added

sandbox = settings.setdefault("sandbox", {})
if not isinstance(sandbox, dict):
    sys.exit(f"'sandbox' in {path} is not an object; nothing was changed.")
net_added = add(sandbox.setdefault("network", {}), "allowedDomains", domains)
fs_added = add(sandbox.setdefault("filesystem", {}), "allowWrite", writes) if writes else []

flags = []
for env, key in (("SETUP_TLS", "enableWeakerNetworkIsolation"), ("SETUP_BIND", "allowLocalBinding")):
    if os.environ[env] == "1":
        holder = sandbox if key == "enableWeakerNetworkIsolation" else sandbox["network"]
        if holder.get(key) is not True:
            holder[key] = True
            flags.append(key)

print(f"settings file: {path}")
if not net_added and not fs_added and not flags:
    print("already set up: nothing to change.")
    sys.exit(0)
for v in net_added:
    print(f"  + network allowedDomains: {v}")
for v in fs_added:
    print(f"  + filesystem allowWrite:  {v}")
for k in flags:
    print(f"  + {k}: true   (reduces sandbox isolation, see PERMISSIONS.md)")

if not apply:
    print("\nNothing was written. Re-run with --apply to make this change.")
    sys.exit(0)

os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
if os.path.exists(path):
    shutil.copy2(path, path + ".bak")
    print(f"backup: {path}.bak")
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(settings, f, indent=2)
    f.write("\n")
os.replace(tmp, path)
print("written.")
PYEOF

# The folders must exist for the sandbox to allow writes to them on Linux, and are harmless on macOS.
if [ "$apply" = 1 ]; then
  [ "$persist" = 1 ] && mkdir -p "$cache_abs" "${XDG_CONFIG_HOME:-$HOME/.config}/configstore"
  [ "$install" = 1 ] && mkdir -p "$HOME/.local/bin"
  echo "Done. If the sandbox does not pick the change up straight away, start a new Claude Code session, then run scripts/preflight.sh."
fi
exit 0
