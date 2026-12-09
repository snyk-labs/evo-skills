#!/usr/bin/env python3
"""Propose duplicate CSA findings and CSA-to-Snyk Code matches, and seed the decisions file.

Usage: candidates.py <out-dir> [--window 10]

Reads <out-dir>/normalized.json. Writes <out-dir>/candidates.json and prints a review sheet.
Creates <out-dir>/decisions.json if it does not exist, pre-filled with the proposals and
"reviewed": false on every finding. If it exists, keeps every decision already in it and only
adds findings it does not know yet, so reruns reproduce earlier calls.

The proposals are deliberately conservative: a finding is proposed as "overlap" only when a
Snyk Code result sits within the window AND names the same weakness family. Results nearby that
name a different weakness are listed as "nearby" for the reviewer to judge (they may be "deeper"
or unrelated). The reviewer (the model) makes the final call.
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import IAC_FILE, SEV_RANK, die, dump_json, load_json, risk_category, same_family

STOP = set("a an and the of in on to for via with by from or is are no not without any user users endpoint "
           "route routes allows lets can".split())


def tokens(s):
    return {w for w in re.findall(r"[a-z0-9$]+", (s or "").lower()) if w not in STOP and len(w) > 2}


def distance(line, locs, file):
    best = None
    for l in locs:
        if l["file"] != file or line is None or l["from"] is None:
            continue
        lo, hi = l["from"], l["to"] or l["from"]
        d = 0 if lo <= line <= hi else min(abs(line - lo), abs(line - hi))
        best = d if best is None else min(best, d)
    return best


def seed_matches(f, agree, by_key):
    """Seed only results that name exactly the same weakness; fall back to the family when none do."""
    exact = [i["sast"] for i in agree if by_key[i["sast"]]["wclass"] == f["wclass"]]
    return exact or [i["sast"] for i in agree if i["dist"] is not None and i["dist"] <= 3]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("--window", type=int, default=10)
    a = ap.parse_args()
    norm_path = os.path.join(a.out, "normalized.json")
    if not os.path.exists(norm_path):
        die("run normalize.py first: %s not found" % norm_path)
    N = load_json(norm_path)
    csa = N["csa"]["findings"]
    prod = [r for r in N["sast"]["results"] if not r["excluded"]]
    by_key = {r["key"]: r for r in prod}
    # Snyk Code reports each instance; a vulnerability is every instance of a rule in one file.
    per_vuln = {}
    for r in prod:
        per_vuln[r["vuln"]] = per_vuln.get(r["vuln"], 0) + 1

    # Duplicate candidates: same file, overlapping lines, and same weakness or similar titles.
    dups = []
    for i, x in enumerate(csa):
        for y in csa[i + 1:]:
            near = any(distance(l["from"], y["locations"], l["file"]) is not None and
                       distance(l["from"], y["locations"], l["file"]) <= a.window for l in x["locations"])
            tx, ty = tokens(x["title"]), tokens(y["title"])
            jac = len(tx & ty) / max(1, len(tx | ty))
            same_cls = x["wclass"] is not None and x["wclass"] == y["wclass"]
            strong = jac >= 0.5 or (near and same_cls and jac >= 0.15)
            if strong or (near and (same_cls or jac >= 0.25)):
                keep, drop = sorted([x, y], key=lambda f: (SEV_RANK.get(f["sev"], 9), f["idx"]))
                dups.append({"keep": keep["key"], "drop": drop["key"], "similarity": round(jac, 2), "near": near,
                             "strong": strong})

    # Match candidates.
    cand = {}
    for f in csa:
        near, agree, elsewhere = [], [], []
        for r in prod:
            d = distance(r["line"], f["locations"], r["file"])
            fam = same_family(f["wclass"], r["wclass"])
            item = {"sast": r["key"], "rule": r["rule"], "sev": r["sev"], "dist": d, "vuln": r["vuln"],
                    "instances": per_vuln[r["vuln"]]}
            if d is not None and d <= a.window:
                (agree if fam else near).append(item)
            elif fam and f["wclass"] in ("csrf", "dos", "secret", "crypto") and r["file"] not in f["files"]:
                elsewhere.append(item)  # app-wide rules sometimes point at a different file
        same_file = [r["key"] for r in prod if r["file"] in f["files"]]
        if f["wclass"] == "iac" or (f["files"] and all(IAC_FILE.search(x) for x in f["files"])):
            proposed = "iac"
        elif seed_matches(f, agree, {r["key"]: r for r in prod}):
            proposed = "overlap"
        else:
            proposed = "csa"
        cand[f["key"]] = {"proposed": proposed, "agree": agree, "nearby": near, "same_weakness_elsewhere": elsewhere[:5],
                          "same_file_other": [k for k in same_file if k not in {i["sast"] for i in agree + near}]}

    dump_json({"window": a.window, "duplicates": dups, "matches": cand}, os.path.join(a.out, "candidates.json"))

    # Seed or extend the decisions file.
    dpath = os.path.join(a.out, "decisions.json")
    D = load_json(dpath) if os.path.exists(dpath) else {
        "version": 1,
        "target": {"name": "", "stack": ""},
        "csa": {}, "proofs": [], "sast_group_notes": {}, "sast_group_override": {}, "sast_vuln_override": {},
        "spot_checks": [], "method_notes": [], "summary_notes": {},
    }
    drop_of = {}
    for d in dups:
        if d["strong"] and d["drop"] not in drop_of and d["drop"] != d["keep"]:
            drop_of[d["drop"]] = d["keep"]
    # A kept finding can itself be a duplicate of another (A->B->C): point every duplicate at the end
    # of its chain, and break any cycle by keeping the first finding met.
    for k in list(drop_of):
        seen, t = {k}, drop_of[k]
        while t in drop_of and t not in seen:
            seen.add(t)
            t = drop_of[t]
        if t in seen:
            drop_of.pop(k)
        else:
            drop_of[k] = t
    added = 0
    for f in csa:
        if f["key"] in D["csa"]:
            continue
        c = cand[f["key"]]
        D["csa"][f["key"]] = {
            "title": f["title"], "sev": f["sev"],
            "cat": c["proposed"], "cls": risk_category(f["wclass"]),
            "snyk": seed_matches(f, c["agree"], by_key), "note": "",
            "dup_of": drop_of.get(f["key"]), "reviewed": False,
        }
        added += 1
    dump_json(D, dpath)

    # Review sheet.
    print("Review sheet: %d CSA findings, %d Snyk Code results on application code (%d vulnerabilities), window ±%d lines."
          % (len(csa), len(prod), len(per_vuln), a.window))
    print("A CSA finding that lists any instance of a vulnerability covers all of it in the counts.")
    print("decisions.json: %d new entries added, %d already decided." % (added, len(csa) - added))
    if dups:
        print("\nDUPLICATE CANDIDATES (keep <- drop):")
        for d in dups:
            print("  %s <- %s  sim=%s near=%s%s" % (d["keep"], d["drop"], d["similarity"], d["near"], "  (seeded as dup_of)" if d["strong"] else ""))
    # Same rule still split across vulnerabilities after group_sast: different files, different data
    # sources, so different places to fix. Informational; regroup only after reading the code.
    by_rule = {}
    for r in prod:
        by_rule.setdefault(r["rule_id"], {}).setdefault(r["vuln"], []).append(r)
    spread = {k: v for k, v in by_rule.items() if len(v) > 1}
    if spread:
        print("\nSNYK CODE RULES SPLIT ACROSS VULNERABILITIES (different files and data sources; leave them unless you read the code):")
        for rid, vs in sorted(spread.items(), key=lambda kv: -len(kv[1])):
            print("  %s: %d vulnerabilities, %d results in %s" % (
                rid, len(vs), sum(len(x) for x in vs.values()),
                ", ".join("%s (%s)" % (rs[0]["file"], v) for v, rs in list(vs.items())[:6]) + (" ..." if len(vs) > 6 else "")))
    print()
    for f in sorted(csa, key=lambda f: f["idx"]):
        c = cand[f["key"]]
        dec = D["csa"][f["key"]]
        locs = ", ".join("%s:%s" % (l["file"], l["from"]) for l in f["locations"][:4])
        print("[%s] #%d %s | %s | class=%s -> %s | proposed=%s%s" % (
            f["key"], f["idx"], f["sev"].upper(), f["title"][:110], f["wclass"], dec["cls"], c["proposed"],
            "" if not dec.get("reviewed") else "  (reviewed: %s)" % dec["cat"]))
        print("    at " + locs)
        for label in ("agree", "nearby", "same_weakness_elsewhere"):
            for i in c[label]:
                print("    %-9s %s  (%s, %s, d=%s%s)" % (label[:9], i["sast"], i["rule"], i["sev"], i["dist"],
                                                   ", vuln %s: %d instances" % (i["vuln"], i["instances"]) if i["instances"] > 1 else ""))
        if c["same_file_other"]:
            print("    same-file %s" % ", ".join(c["same_file_other"][:6]))
    print("\nNext: review every entry in %s, set cat/cls/snyk/note/dup_of, then \"reviewed\": true." % dpath)


if __name__ == "__main__":
    main()
