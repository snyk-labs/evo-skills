#!/usr/bin/env sh
# Runs the Code Scanning Agent (`snyk rift test --experimental --json`) and Snyk Code
# (`snyk code test --sarif`) at the same time from the project root, and saves both results for
# the comparison report.
#
# Usage: run-scans.sh <snyk-bin> [out-dir] [--no-code] [--org <id>] [--region <code>] [--api-target <id|owner/repo|url> [--branch <b>]]
#   out-dir defaults to a new scratch folder outside the repository (new-out-dir.sh); its path is printed
#
# Writes, in out-dir:
#   results.json          CSA JSON ({"scan_id":..., "findings":[...]})
#   csa-stderr.txt        CSA progress and errors
#   api-findings.json     (API mode) the raw REST findings pages of the CSA test
#   api-code-findings.json (API mode) the raw REST findings pages of the Snyk Code test
#   snyk-code.sarif       Snyk Code SARIF (in API mode, converted from the REST findings)
#   snyk-code-console.txt Snyk Code console output (in API mode, api-scan.py's log)
#   status.txt            one line per scanner: <name> <exit-code> <ok|findings|clean|no-supported-files|failed>
#
# Exit code: 0 when the CSA scan completed (findings or clean), 1 when it did not. A Snyk Code
# failure is reported in status.txt but does not fail the run, because the CSA result stands alone.
# Pass --no-code to skip Snyk Code. With --api-target both scans run remotely on that imported SCM
# target and branch through the REST Test API (api-scan.py, needs SNYK_TOKEN or a stored API token), as
# two tests started together: a test cannot combine CSA with another scanner. Nothing is read from the
# local directory. Snyk Code over the API needs the target's SCM integration to be one api-scan.py lists
# as supported; when it is not, the Snyk Code line in status.txt says failed and the CSA result stands.
# --region SNYK-US-01|SNYK-US-02|SNYK-EU-01|SNYK-AU-01|SNYK-GOV-01 picks the Snyk region for both
# scanners. Without it the region comes from SNYK_API_URL, SNYK_URL, SNYK_API or the CLI's endpoint
# (region.sh). API mode refuses to guess: with no region from any of those it exits 2.

set -u

# Redirect HOME to a writable folder when the CLI's cache and config folders are read-only (sandbox).
. "$(cd "$(dirname "$0")" && pwd)/snyk-env.sh"

snyk="${1:-}"
[ -n "$snyk" ] || { echo "usage: run-scans.sh <snyk-bin> [out-dir] [--no-code] [--org <id>] [--region <code>] [--api-target <target> [--branch <b>]]" >&2; exit 2; }
shift
out=""
case "${1:-}" in --*|'') ;; *) out="$1"; shift ;; esac
run_code=1
api_target=""
branch=""
org=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-code) run_code=0 ;;
    --api-target) api_target="${2:-}"; shift ;;
    --branch) branch="${2:-}"; shift ;;
    --org) org="${2:-}"; shift ;;
    --region) SNYK_REGION="${2:-}"; export SNYK_REGION; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ -n "$api_target" ] && [ -z "$branch" ]; then
  branch="main"
  echo "warning: no --branch given; testing branch 'main'. Pass --branch with the branch the user chose." >&2
fi

[ -n "$out" ] || out="$(sh "$(cd "$(dirname "$0")" && pwd)/new-out-dir.sh")"
mkdir -p "$out"
[ -e "$out/.gitignore" ] || printf '*\n' > "$out/.gitignore" 2>/dev/null || true
echo "out-dir: $out" >&2
# Stale results from an earlier run would be mistaken for this run's output.
rm -f "$out/results.json" "$out/api-findings.json" "$out/api-code-findings.json" "$out/csa-stderr.txt" "$out/snyk-code.sarif" "$out/snyk-code-console.txt" "$out/status.txt"
script_dir="$(cd "$(dirname "$0")" && pwd)"
. "$script_dir/region.sh"
snyk_resolve_region "$snyk" || exit 2
if [ -n "$api_target" ] && [ -z "$SNYK_REGION_API" ]; then
  echo "error: the Snyk region is unknown. Confirm it with the user, then pass --region <code> or set SNYK_API_URL." >&2
  exit 2
fi
[ -n "$SNYK_REGION_API" ] && echo "Snyk region: $SNYK_REGION_CODE ($SNYK_REGION_API, from $SNYK_REGION_SOURCE)" >&2
org_flag=""
[ -n "$org" ] && org_flag="--org=$org"

if [ -z "$api_target" ]; then
  echo "starting Code Scanning Agent scan of this directory (this can take several minutes)" >&2
  # shellcheck disable=SC2086
  "$snyk" rift test --experimental --json $org_flag > "$out/results.json" 2> "$out/csa-stderr.txt" &
else
  echo "starting Code Scanning Agent test of SCM target $api_target ($branch) through the REST API" >&2
  # shellcheck disable=SC2086
  SNYK_API_URL="$SNYK_REGION_API" python3 "$script_dir/api-scan.py" scan --target "$api_target" --branch "$branch" --out "$out" --snyk-bin "$snyk" $org_flag \
    > "$out/csa-stderr.txt" 2>&1 &
fi
csa_pid=$!

code_pid=""
if [ "$run_code" = 1 ] && [ -z "$api_target" ]; then
  echo "starting Snyk Code scan of this directory" >&2
  # shellcheck disable=SC2086
  "$snyk" code test $org_flag --sarif-file-output="$out/snyk-code.sarif" > "$out/snyk-code-console.txt" 2>&1 &
  code_pid=$!
elif [ "$run_code" = 1 ]; then
  echo "starting Snyk Code test of SCM target $api_target ($branch) through the REST API" >&2
  # shellcheck disable=SC2086
  SNYK_API_URL="$SNYK_REGION_API" python3 "$script_dir/api-scan.py" scan --scanner code --target "$api_target" --branch "$branch" --out "$out" --snyk-bin "$snyk" $org_flag \
    > "$out/snyk-code-console.txt" 2>&1 &
  code_pid=$!
fi

wait "$csa_pid"; csa_rc=$?
# api-scan.py exits 1 when the remote test failed; report that the way a failed CLI scan is (2).
[ -n "$api_target" ] && [ "$csa_rc" -ne 0 ] && csa_rc=2
code_rc=""
if [ -n "$code_pid" ]; then
  wait "$code_pid"; code_rc=$?
  # api-scan.py exits 0 when the test completed. Map that to the CLI's codes: 1 findings, 0 clean, 2 failed.
  if [ -n "$api_target" ]; then
    if [ "$code_rc" -ne 0 ]; then
      code_rc=2
    elif python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["runs"][0]["results"] else 1)' "$out/snyk-code.sarif" 2>/dev/null; then
      code_rc=1
    fi
  fi
fi

# `--json` prints JSON on stdout. If anything else got in front of it, keep only the JSON document.
if [ -s "$out/results.json" ] && command -v python3 >/dev/null 2>&1; then
  python3 - "$out/results.json" <<'EOF'
import json, sys
p = sys.argv[1]
text = open(p, encoding="utf-8", errors="replace").read()
try:
    json.loads(text)
except ValueError:
    i = text.find("{")
    if i >= 0:
        try:
            doc = json.loads(text[i:])
            open(p, "w", encoding="utf-8").write(json.dumps(doc, indent=1))
            print("note: removed %d non-JSON bytes in front of the CSA JSON" % i, file=sys.stderr)
        except ValueError:
            pass
EOF
fi
[ -s "$out/results.json" ] || rm -f "$out/results.json"

csa_summary="$(sh "$script_dir/summarize-results.sh" "$out/results.json" "$csa_rc")"
csa_ok=$?
csa_outcome="$(printf '%s\n' "$csa_summary" | sed -n 's/^scan outcome: //p')"
echo "csa $csa_rc $csa_outcome" > "$out/status.txt"

if [ -n "$code_rc" ]; then
  case "$code_rc" in
    0) code_outcome=clean ;;
    1) code_outcome=findings ;;
    3) code_outcome=no-supported-files ;;
    *) code_outcome=failed ;;
  esac
  # Snyk Code writes the SARIF file for 0 and 1; anything else means no usable results.
  if [ "$code_outcome" = clean ] || [ "$code_outcome" = findings ]; then
    [ -s "$out/snyk-code.sarif" ] || code_outcome=failed
  fi
  # Drop results in installed agent tooling (this skill's own scripts live in .agents/ or .claude/), without needing python3.
  if [ "$code_outcome" = findings ]; then
    dropped="$(sh "$script_dir/filter-sarif.sh" "$out/snyk-code.sarif" | sed -n 's/^dropped //p')"
    if [ -n "$dropped" ]; then
      echo "note: left out $dropped Snyk Code results in installed agent tooling (.agents, .claude, node_modules, ...); they are not project code." >&2
      echo "$dropped" > "$out/tooling-dropped.txt"
    fi
  fi
  echo "snyk-code $code_rc $code_outcome" >> "$out/status.txt"
fi

printf '%s\n' "$csa_summary"
echo "---"
cat "$out/status.txt"

# The scan ID lets Snyk support trace a scan. It is in the CLI JSON (scan_id), the API conversion (test_id)
# or, for a failed scan, in the console output. It is an identifier, not a credential.
scan_id=""
if [ -s "$out/results.json" ] && command -v python3 >/dev/null 2>&1; then
  scan_id="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("scan_id") or d.get("test_id") or "")' "$out/results.json" 2>/dev/null)"
fi
[ -n "$scan_id" ] || scan_id="$(sed -n 's/.*[Ss]can ID:[[:space:]]*\([A-Za-z0-9-]*\).*/\1/p' "$out/csa-stderr.txt" 2>/dev/null | head -n 1)"
if [ -n "$scan_id" ]; then
  echo "csa scan id: $scan_id"
  echo "$scan_id" > "$out/scan-id.txt"
fi

# A scan that fails because the environment forbids a file write or a connection is not a scan problem.
# Say so, so the agent asks the user for the permission instead of retrying or debugging the scan.
if [ "$csa_outcome" = "failed" ]; then
  csa_text="$(cat "$out/csa-stderr.txt" "$out/results.json" 2>/dev/null)"
  # Name the common service-side outcomes, so a 403 is not mistaken for a login problem.
  if printf '%s' "$csa_text" | grep -qiE '(^|[^0-9])403([^0-9]|$)|forbidden|not enabled|entitle'; then
    echo "hint: access denied (403). The Code Scanning Agent is probably not enabled for this org, or the token cannot reach it. This is not a login problem: do not re-authenticate. Ask the user to confirm the org has CSA enabled, or to name another org (--org)." >&2
  elif printf '%s' "$csa_text" | grep -qiE '(^|[^0-9])429([^0-9]|$)|rate.?limit|too many requests|concurren'; then
    echo "hint: rate limited. The preview limits concurrent and daily scans per tenant. Wait a minute (see any Retry-After above) and re-run once; if it fails again, stop and tell the user." >&2
  elif printf '%s' "$csa_text" | grep -qiE '(^|[^0-9])50[0234]([^0-9]|$)|bad gateway|service unavailable|gateway timeout|internal server error'; then
    echo "hint: server error from Snyk (5xx). Re-run once; if it fails again, stop and give the user the scan id above (if any) for Snyk support." >&2
  fi
  if cat "$out/csa-stderr.txt" "$out/results.json" "$out/snyk-code-console.txt" 2>/dev/null \
      | grep -qiE 'operation not permitted|permission denied|EPERM|EACCES|connection refused|no such host|proxy|tunnel|dial tcp|ENOTFOUND|ECONNREFUSED|TLS certificate|x509|OSStatus|start the proxy|missing Snyk organization UUID'; then
    echo "hint: the scan failed in a way that looks like a sandbox, proxy or file-permission restriction, not a scan error." >&2
    echo "hint: run scripts/preflight.sh, then see PERMISSIONS.md and ask the user once for what it lists." >&2
    echo "hint: 'missing Snyk organization UUID' in a sandbox usually means the CLI could not look up the org because TLS verification failed (macOS), not that you are logged out. Pass --org <id> to skip the lookup, or see PERMISSIONS.md." >&2
  fi
fi
[ "$csa_ok" = 0 ] || exit 1
exit 0
