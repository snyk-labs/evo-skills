#!/usr/bin/env python3
"""Compute every number the report shows. The model never does this arithmetic.

Usage: stats.py <out-dir> [--allow-unreviewed]

Reads normalized.json and decisions.json, validates the decisions, writes stats.json and prints
the headline numbers. Snyk Code is counted in vulnerabilities, not instances (common.group_sast:
same rule in one file, same rule from one data source, related rules on one line, app-wide rules),
because CSA reports a vulnerability once with all its locations while Snyk Code reports each instance. A vulnerability counts as matched
when a CSA finding lists any of its instances. The *_results keys keep the instance counts. Exits 1 if a decision is invalid or (without --allow-unreviewed) if any
finding has not been reviewed.
"""
import argparse
import collections
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import SEV_RANK, dump_json
from review import reviewed, vulns

from review import CATS
FRONTEND = re.compile(r"(^|/)(frontend|client|web|ui|public|static|src/app)/|\.(tsx?|jsx|vue|svelte|html)$", re.I)


def sast_group(r):
    w = r["wclass"]
    if w == "xss":
        return "Client-side XSS" if FRONTEND.search(r["file"]) else "Server-side XSS"
    if w == "leak":
        return "Error details leaked"
    if w == "dos":
        return "No rate limiting"
    if w in ("sqli", "nosqli", "cmdi", "code", "path", "upload", "ssrf", "redirect", "xxe", "deser", "proto"):
        return "Injection & path"
    if w in ("crypto", "secret"):
        return "Weak crypto & secrets"
    if w in ("csrf", "authn", "authz"):
        return "Auth & session"
    if w == "input":
        return "Input validation"
    return "Other"


def top_dir(path):
    return path.split("/")[0] if "/" in path else "(root)"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out")
    ap.add_argument("--allow-unreviewed", action="store_true")
    a = ap.parse_args()
    N, D, distinct, prod, unreviewed = reviewed(a.out, a.allow_unreviewed)
    results = N["sast"]["results"]

    by = collections.Counter(x["cat"] for x in distinct)
    sev_all = collections.Counter(x["sev"] for x in distinct)
    sev_only = collections.Counter(x["sev"] for x in distinct if x["cat"] == "csa")
    V = vulns(prod)
    vuln_of = {r["key"]: r["vuln"] for r in prod}
    for x in distinct:
        x["snyk_vulns"] = sorted({vuln_of[s] for s in x["snyk"]})
    matched = sorted({v for x in distinct for v in x["snyk_vulns"]})
    matched_results = sum(len(V[v]) for v in matched)
    matched_findings = [x for x in distinct if x["snyk"]]
    overrides = D.get("sast_group_override") or {}
    unmatched, ugroups = [], collections.Counter()
    for v, rs in V.items():
        if v in matched:
            continue
        r0 = rs[0]
        u = {"vuln": v, "rule": r0["rule"], "rule_id": r0["rule_id"], "file": r0["file"], "line": r0["line"],
             "lines": [r["line"] for r in rs], "instances": len(rs), "keys": [r["key"] for r in rs],
             "sev": min((r["sev"] for r in rs), key=lambda s: SEV_RANK.get(s, 9)), "wclass": r0["wclass"]}
        u["group"] = next((overrides[r["key"]] for r in rs if r["key"] in overrides), None) or overrides.get(v) or sast_group(r0)
        ugroups[u["group"]] += 1
        unmatched.append(u)
    cls = collections.defaultdict(lambda: collections.Counter())
    for x in distinct:
        cls[x["cls"]][x["cat"]] += 1
    excluded = [r for r in results if r["excluded"]]
    csa_dirs = {top_dir(f) for x in distinct for f in x["files"]}
    blind = collections.Counter(top_dir(r["file"]) for r in unmatched if top_dir(r["file"]) not in csa_dirs)
    biggest = max(matched_findings, key=lambda x: (len(x["snyk_vulns"]), len(x["snyk"])), default=None)
    pv = len(V)
    n = len(distinct)

    S = {
        "csa_raw": N["csa"]["raw"], "csa_format": N["csa"]["format"], "csa_scan_id": N["csa"]["scan_id"],
        "csa_dups": N["csa"]["raw"] - n, "csa_distinct": n,
        "cat": {c: by.get(c, 0) for c in CATS},
        "csa_only_pct": round(100 * by.get("csa", 0) / n) if n else 0,
        "no_sast_equivalent": by.get("csa", 0) + by.get("iac", 0),
        "sev_all": dict(sev_all), "sev_csa_only": dict(sev_only),
        "csa_only_crit_high": sev_only.get("critical", 0) + sev_only.get("high", 0),
        "fix_plan_pct": round(100 * sum(1 for x in distinct if (x["fix"] or "").strip()) / n) if n else 0,
        "logic_flaws": sum(1 for x in distinct if x["cls"] in ("Broken access control", "Business logic")),
        "logic_flaws_csa_only": sum(1 for x in distinct if x["cls"] in ("Broken access control", "Business logic") and x["cat"] == "csa"),
        "sast_raw": N["sast"]["raw"], "sast_version": N["sast"]["tool_version"],
        "sast_excluded": len(excluded),
        "sast_excluded_by_reason": dict(collections.Counter(r["excluded"] for r in excluded)),
        "sast_excluded_rules": dict(collections.Counter(r["rule"] for r in excluded).most_common(8)),
        # Snyk Code in vulnerabilities (same rule, same file); *_results are the instance counts.
        "sast_unit": "vulnerability",
        "sast_prod": pv, "sast_prod_results": len(prod),
        "sast_prod_sev": dict(collections.Counter(min((r["sev"] for r in rs), key=lambda s: SEV_RANK.get(s, 9)) for rs in V.values())),
        "sast_instances_grouped": len(prod) - pv,
        "sast_multi_instance": sum(1 for rs in V.values() if len(rs) > 1),
        "sast_matched": len(matched), "sast_matched_results": matched_results,
        "sast_matched_findings": len(matched_findings),
        "sast_unmatched": len(unmatched), "sast_unmatched_results": sum(u["instances"] for u in unmatched),
        "sast_unmatched_groups": dict(ugroups.most_common()),
        "sast_vuln_overrides": len(D.get("sast_vuln_override") or {}),
        "sast_grouping": {k: v for k, v in (N["sast"].get("grouping") or {}).items() if v},
        "sast_flows": bool(N["sast"].get("flows")),
        "by_cls": {k: dict(v) for k, v in cls.items()},
        "csa_blind_dirs": dict(blind.most_common(3)),
        "biggest_consolidation": {"title": biggest["title"], "vulns": len(biggest["snyk_vulns"]),
                                  "results": len(biggest["snyk"])} if biggest else None,
        "unreviewed": len(unreviewed),
    }
    dump_json({"stats": S, "csa": distinct, "sast_unmatched": unmatched}, os.path.join(a.out, "stats.json"))
    print("CSA: %d raw, %d duplicates, %d distinct. csa-only %d, overlap %d, deeper %d, iac %d."
          % (S["csa_raw"], S["csa_dups"], n, S["cat"]["csa"], S["cat"]["overlap"], S["cat"]["deeper"], S["cat"]["iac"]))
    print("CSA-only by severity: %s" % ", ".join("%s=%d" % (k, sev_only[k]) for k in sorted(sev_only, key=lambda s: SEV_RANK.get(s, 9))))
    print("Snyk Code: %d raw, %d excluded, %d on app code = %d vulnerabilities; "
          "%d vulnerabilities (%d results) map onto %d CSA findings; %d vulnerabilities (%d results) unmatched."
          % (S["sast_raw"], S["sast_excluded"], S["sast_prod_results"], S["sast_prod"], S["sast_matched"],
             S["sast_matched_results"], S["sast_matched_findings"], S["sast_unmatched"], S["sast_unmatched_results"]))
    print("Unmatched Snyk Code groups: %s" % ", ".join("%s=%d" % kv for kv in ugroups.most_common()))
    if unreviewed:
        print("warning: %d findings unreviewed; the report will be marked DRAFT." % len(unreviewed))


if __name__ == "__main__":
    main()
