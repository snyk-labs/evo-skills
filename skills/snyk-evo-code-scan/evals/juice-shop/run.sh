#!/usr/bin/env sh
# Eval: rebuild the juice-shop reports (CSA vs SAST comparison, combined risk report, CSA-only risk report)
# and compare the headline numbers to the reference.
# Usage: evals/juice-shop/run.sh <juice-shop-checkout> [out-dir]
# The checkout must hold rift-output.json (CSA JSON) and snyk-code-output.json (Snyk Code SARIF).
# decisions.json here holds the reviewed match decisions, so the run is reproducible.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
scripts="$here/../../scripts"
repo="${1:?usage: run.sh <juice-shop-checkout> [out-dir]}"
out="${2:-$(mktemp -d "${TMPDIR:-/tmp}/snyk-evo.XXXXXX")}"
mkdir -p "$out"
python3 "$scripts/normalize.py" --csa "$repo/rift-output.json" --sast "$repo/snyk-code-output.json" --out "$out" --repo "$repo"
cp "$here/decisions.json" "$out/decisions.json"
python3 "$scripts/candidates.py" "$out" > "$out/review-sheet.txt"
python3 "$scripts/stats.py" "$out"
python3 "$scripts/render.py" "$out" --date "December 2026"
python3 "$scripts/verify.py" "$out/csa-vs-sast.html" "$out"
python3 - "$out/stats.json" "$here/expected.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))["stats"]
e = json.load(open(sys.argv[2]))
tol, bad = e.pop("tolerance"), []
e.pop("_comment", None)
for k, want in e.items():
    got = s
    for part in k.split("."):
        got = got[part]
    mark = "ok " if abs(got - want) <= tol else "OFF"
    if mark == "OFF":
        bad.append(k)
    print("%s %-24s got %-4s reference %s" % (mark, k, got, want))
sys.exit(1 if bad else 0)
PY

# Combined risk report from the same reviewed decisions.
python3 "$scripts/aggregate.py" "$out" > "$out/aggregate.txt"
python3 "$scripts/render_findings.py" "$out" --date "December 2026"
python3 "$scripts/verify.py" "$out/security-risks.html" "$out"

# CSA-only risk report: the same CSA review without Snyk Code links.
solo="$out/csa-only"
mkdir -p "$solo"
python3 "$scripts/normalize.py" --csa "$repo/rift-output.json" --out "$solo" --repo "$repo"
python3 - "$here/decisions.json" "$solo/decisions.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for v in d["csa"].values():
    v["cat"], v["snyk"] = "csa", []
# The cards were written for the combined report and mention Snyk Code; let the renderer build its own.
d.pop("top_risks", None)
d.pop("actions", None)
json.dump(d, open(sys.argv[2], "w"), indent=1)
PY
python3 "$scripts/candidates.py" "$solo" > "$solo/review-sheet.txt"
python3 "$scripts/aggregate.py" "$solo" > "$solo/aggregate.txt"
python3 "$scripts/render_findings.py" "$solo" --date "December 2026"
python3 "$scripts/verify.py" "$solo/csa-findings.html" "$solo"

python3 - "$out/issues.json" "$solo/issues.json" "$here/expected-risks.json" <<'PY'
import json, sys
got = {"combined": json.load(open(sys.argv[1]))["stats"], "csa-only": json.load(open(sys.argv[2]))["stats"]}
e = json.load(open(sys.argv[3]))
tol, bad = e.pop("tolerance"), []
e.pop("_comment", None)
for mode, want in e.items():
    for k, w in want.items():
        g = got[mode]
        for part in k.split("."):
            g = g[part]
        ok = abs(g - w) <= tol
        bad += [] if ok else ["%s %s" % (mode, k)]
        print("%s %-9s %-20s got %-4s reference %s" % ("ok " if ok else "OFF", mode, k, g, w))
sys.exit(1 if bad else 0)
PY
echo "PASS: $out/csa-vs-sast.html $out/security-risks.html $solo/csa-findings.html"
