#!/usr/bin/env sh
# Offline test of skills/evo-code-scanning-agent/scripts/api-scan.py against tests/api/mock_shim.py.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
skill="$here/../../skills/evo-code-scanning-agent"
port="${PORT:-18765}"
work="$(mktemp -d "${TMPDIR:-/tmp}/snyk-evo-test.XXXXXX")"
python3 "$here/mock_shim.py" "$port" &
pid=$!
trap 'kill $pid 2>/dev/null; wait $pid 2>/dev/null || true; rm -rf "$work"; exit $rc' EXIT
sleep 1
export SNYK_API_URL="http://127.0.0.1:$port" SNYK_ORG_ID="00000000-0000-4000-8000-000000000001"
unset SNYK_API SNYK_PAT || true
rc=1
fail() { echo "FAIL: $*"; exit 1; }

SNYK_TOKEN=wrong python3 "$skill/scripts/api-scan.py" targets 2>"$work/err" && fail "bad token accepted"
grep -q "401" "$work/err" || fail "401 not explained"
grep -q "wrong" "$work/err" && fail "token echoed"
export SNYK_TOKEN=test-token

# Region: never assumed for API mode; SNYK_URL may be a web app URL; codes map to API hosts.
(unset SNYK_API_URL; python3 "$skill/scripts/api-scan.py" targets 2>"$work/region.err") && fail "unknown region accepted"
grep -q "region is unknown" "$work/region.err" || fail "unknown region not explained"
(unset SNYK_API_URL; SNYK_URL=https://app.eu.snyk.io/ python3 "$skill/scripts/api-scan.py" region) | grep -q "SNYK-EU-01" || fail "SNYK_URL web app URL not mapped"
(unset SNYK_API_URL; python3 "$skill/scripts/api-scan.py" region --region au-01) | grep -q "https://api.au.snyk.io" || fail "region code not mapped"
(unset SNYK_API_URL; sh -c '. "$1/scripts/region.sh"; SNYK_URL=https://app.us.snyk.io/rest; export SNYK_URL; snyk_resolve_region false; [ "$SNYK_REGION_CODE" = SNYK-US-02 ] && [ "$SNYK_API" = https://api.us.snyk.io ]' _ "$skill") || fail "region.sh did not resolve SNYK_URL"
echo "region resolution ok"

python3 "$skill/scripts/api-scan.py" targets > "$work/targets.txt"
grep -q "example-owner/mini-app" "$work/targets.txt" || fail "targets not listed"

python3 "$skill/scripts/api-scan.py" scan --target example-owner/mini-app --branch main --out "$work/out" --interval 1 2>"$work/scan.err" || { cat "$work/scan.err"; fail "scan failed"; }
python3 - "$work/out" "$port" <<'PY' || exit 1
import json, sys, urllib.request
out, port = sys.argv[1], sys.argv[2]
r = json.load(open(out + "/results.json"))
assert len(r["findings"]) == 3, r
f = r["findings"][0]
assert f["severity"] == "high" and f["fix_plan"] == "Fix number 1." and f["cwe"] == ["CWE-918"], f
assert f["locations"][0] == {"file_path": "src/routes/network.js", "from_line": 10, "to_line": 12}, f
req = urllib.request.Request("http://127.0.0.1:%s/__seen?version=2024-10-15" % port, headers={"Authorization": "token test-token"})
seen = json.load(urllib.request.urlopen(req))
attrs = seen["post_body"]["data"]["attributes"]
res = attrs["resources"][0]["resource"]
assert seen["post_body"]["data"]["type"] == "tests" and attrs["config"] == {"scan_config": {"rift": {}}}, seen
assert res == {"type": "snyk_ref", "reference_type": "target", "ref_id": "00000000-0000-4000-8000-0000000000aa", "scm_context": {"branch": "main"}}, res
assert len(seen["idempotency"] or "") == 36, seen
print("results.json and POST body ok")
PY
sh "$skill/scripts/summarize-results.sh" "$work/out/results.json" 0 | grep -q "scan outcome: findings" || fail "summarizer did not read API results"
python3 "$here/../../skills/evo-code-scanning-agent/scripts/normalize.py" --csa "$work/out/api-findings.json" --sast "$here/sample.sarif" --out "$work/rep" >/dev/null || fail "report normalize could not read REST findings"
python3 - "$work/rep/normalized.json" <<'PY' || exit 1
import json, sys
n = json.load(open(sys.argv[1]))
f = n["csa"]["findings"][0]
assert n["csa"]["format"] == "rest-api" and f["fix"] == "Fix number 1." and f["exploit"] == "Step 1." and f["desc"].startswith("Body"), f
print("normalize REST ok")
PY
# Snyk Code over the API: the body names the repository by URL and integration; findings become SARIF.
python3 "$skill/scripts/api-scan.py" scan --scanner code --target 00000000-0000-4000-8000-0000000000aa --branch dev --out "$work/code" --interval 1 2>"$work/code.err" || { cat "$work/code.err"; fail "code scan failed"; }
python3 - "$work/code" "$port" <<'PY' || exit 1
import json, sys, urllib.request
out, port = sys.argv[1], sys.argv[2]
req = urllib.request.Request("http://127.0.0.1:%s/__seen?version=2024-10-15" % port, headers={"Authorization": "token test-token"})
body = json.load(urllib.request.urlopen(req))["code_body"]
assert body == {"data": {"type": "tests", "attributes": {
    "resources": [{"type": "base", "resource": {"type": "scm", "repo_url": "https://github.com/example-owner/mini-app",
                                                "integration_id": "00000000-0000-4000-8000-00000000i001", "ref": "dev"}}],
    "config": {"scan_config": {"sast": {}}}}}}, body
run = json.load(open(out + "/snyk-code.sarif"))["runs"][0]
r = run["results"][0]
assert r["ruleId"] == "javascript/Ssrf" and r["level"] == "error", r
assert r["locations"][0]["physicalLocation"] == {"artifactLocation": {"uri": "src/routes/network.js"}, "region": {"startLine": 12, "endLine": 12, "startColumn": 3, "endColumn": 9}}, r
rule = [x for x in run["tool"]["driver"]["rules"] if x["id"] == "javascript/Ssrf"][0]
assert rule["properties"]["cwe"] == ["CWE-918"] and rule["shortDescription"]["text"].startswith("Server-Side"), rule
assert json.load(open(out + "/api-code-findings.json"))["meta"]["count"] == 2
print("Snyk Code API body and SARIF ok")
PY
python3 "$skill/scripts/normalize.py" --csa "$work/out/api-findings.json" --sast "$work/code/snyk-code.sarif" --out "$work/rep2" >/dev/null || fail "normalize could not read API SARIF"
python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["sast"]; assert s["raw"] == 2 and s["results"][1]["excluded"] == "test rule", s' "$work/rep2/normalized.json" || fail "API SARIF not normalized"
# A repository imported twice: Snyk Code uses the import whose integration supports it.
python3 "$skill/scripts/api-scan.py" scan --scanner code --target 00000000-0000-4000-8000-0000000000ac --out "$work/twice" --interval 1 2>"$work/twice.err" || { cat "$work/twice.err"; fail "sibling target not used"; }
grep -q "0000000000ad (gitlab integration)" "$work/twice.err" || { cat "$work/twice.err"; fail "sibling not explained"; }
# A plain github integration cannot run Snyk Code over the API.
python3 "$skill/scripts/api-scan.py" scan --scanner code --target example-owner/other --out "$work/gh" --interval 1 2>"$work/gh.err" && fail "github integration accepted"
grep -q "'github' integration" "$work/gh.err" || { cat "$work/gh.err"; fail "github integration not explained"; }
python3 "$skill/scripts/api-scan.py" targets | grep "example-owner/other " | grep -q "no Snyk Code via API" || fail "targets does not flag github integration"
echo "Snyk Code API ok"

# run-scans.sh in API mode: both scanners through the mock API, in parallel, with no local Snyk Code.
fake="$work/snyk"
cat > "$fake" <<FAKE
#!/usr/bin/env sh
case "\$1 \$2" in
  "code test") echo "local snyk code test must not run in API mode" >&2; exit 9 ;;
  "config get") exit 1 ;;
  *) echo "unexpected: \$*" >&2; exit 9 ;;
esac
FAKE
chmod +x "$fake"
(cd "$work" && sh "$skill/scripts/run-scans.sh" "$fake" "$work/both" --api-target 00000000-0000-4000-8000-0000000000aa --branch main > "$work/both.out" 2>&1) || { cat "$work/both.out"; cat "$work/both/csa-stderr.txt"; fail "run-scans.sh API mode failed"; }
grep -q "^csa 0 findings" "$work/both/status.txt" || { cat "$work/both/status.txt"; fail "csa status"; }
grep -q "^snyk-code 1 findings" "$work/both/status.txt" || { cat "$work/both/status.txt" "$work/both/snyk-code-console.txt"; fail "snyk-code status"; }
[ -s "$work/both/api-findings.json" ] && [ -s "$work/both/api-code-findings.json" ] && [ -s "$work/both/snyk-code.sarif" ] || fail "API outputs missing"
# The target's integration cannot run Snyk Code: CSA still stands, Snyk Code is reported failed.
(cd "$work" && sh "$skill/scripts/run-scans.sh" "$fake" "$work/gh2" --api-target 00000000-0000-4000-8000-0000000000ab --branch main > "$work/gh2.out" 2>&1) || { cat "$work/gh2.out"; fail "CSA should stand when Snyk Code cannot run"; }
grep -q "^snyk-code 2 failed" "$work/gh2/status.txt" || { cat "$work/gh2/status.txt"; fail "unsupported integration not reported as failed"; }
echo "run-scans.sh API mode ok"
echo "PASS"
rc=0
