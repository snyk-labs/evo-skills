#!/usr/bin/env sh
# Removes Snyk Code results that sit in installed agent tooling (.agents, .claude, .cursor, node_modules, ...),
# which are not the user's code, from a SARIF file, in place. Works with python3, node or jq, whichever exists;
# does nothing (exit 0) when none does. Prints "dropped <n>" when it removed results.
#
# Usage: filter-sarif.sh <file.sarif>
set -u
f="${1:-}"
[ -s "$f" ] || exit 0
re='(^|/)(\.agents|\.claude|\.cursor|\.codex|\.gemini|\.windsurf|\.opencode|\.snyk-evo|node_modules)(/|$)'
tmp="$f.tmp.$$"

if command -v python3 >/dev/null 2>&1; then
  python3 -I - "$f" "$re" <<'PY' || exit 0
import json, re, sys
p, rx = sys.argv[1], re.compile(sys.argv[2])
d = json.load(open(p, encoding="utf-8"))
n = 0
for run in d.get("runs", []):
    keep = []
    for r in run.get("results", []):
        uris = [((l.get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri", "") for l in r.get("locations", [])]
        if any(rx.search(u) for u in uris): n += 1
        else: keep.append(r)
    run["results"] = keep
if n:
    json.dump(d, open(p, "w", encoding="utf-8"), indent=1)
    print("dropped %d" % n)
PY
elif command -v node >/dev/null 2>&1; then
  node -e '
const fs=require("fs");const [p,rx]=[process.argv[1],new RegExp(process.argv[2])];
const d=JSON.parse(fs.readFileSync(p,"utf8"));let n=0;
for(const run of d.runs||[]){run.results=(run.results||[]).filter(r=>{
  const bad=(r.locations||[]).some(l=>rx.test(((l.physicalLocation||{}).artifactLocation||{}).uri||""));
  if(bad)n++;return !bad;});}
if(n){fs.writeFileSync(p,JSON.stringify(d,null,1));console.log("dropped "+n);}' "$f" "$re" || exit 0
elif command -v jq >/dev/null 2>&1; then
  before="$(jq '[.runs[].results[]?] | length' "$f" 2>/dev/null)" || exit 0
  jq --arg re "$re" '.runs |= map(.results |= map(select(([.locations[]?.physicalLocation.artifactLocation.uri // ""] | map(test($re)) | any) | not)))' "$f" > "$tmp" 2>/dev/null || { rm -f "$tmp"; exit 0; }
  after="$(jq '[.runs[].results[]?] | length' "$tmp")"
  if [ "$before" != "$after" ]; then mv "$tmp" "$f"; echo "dropped $((before - after))"; else rm -f "$tmp"; fi
fi
exit 0
