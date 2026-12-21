#!/usr/bin/env python3
"""Deduplicate CSA and Snyk Code results into one list of distinct risks, and compute its numbers.

Usage: aggregate.py <out-dir> [--allow-unreviewed]

Reads normalized.json and the reviewed decisions.json (the same review the head-to-head report uses).
Writes <out-dir>/issues.json and prints the critical and high issues with their ids, for choosing
the "Fix these first" cards.

Deduplication rules, in order:
  1. CSA findings marked dup_of another are merged into it (higher severity wins).
  2. Snyk Code results on test code are excluded.
  3. Snyk Code results are grouped into vulnerabilities from the results alone (common.group_sast:
     same rule in one file, same rule from one data source, related rules on one line, app-wide
     rules), because Snyk Code reports each instance while CSA reports a vulnerability once.
  4. A vulnerability a CSA finding absorbs as `overlap` (same flaw, any of its instances) is merged
     into that CSA finding, with all its instances, which then counts as found by both scanners.
     Severity is CSA's own.
  5. Vulnerabilities linked as `deeper` (same code, a different weakness) stay separate issues,
     linked to the CSA finding: fixing one does not necessarily fix the other.
  6. Every other vulnerability is one Snyk Code-only issue with all its locations.
Without Snyk Code input (CSA-only), only rule 1 applies.
"""
import argparse
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import SEV_RANK, dump_json, risk_category, scrub, short_hash
from review import reviewed, vulns

SEVS = ("critical", "high", "medium", "low")


def top_dir(path):
    parts = path.split("/")
    return "/".join(parts[:2]) if len(parts) > 2 else (parts[0] if len(parts) == 2 else "(root)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("--allow-unreviewed", action="store_true")
    a = ap.parse_args()
    N, D, distinct, prod, unreviewed = reviewed(a.out, a.allow_unreviewed)
    combined = bool(N["sast"].get("present", True))
    by_key = {r["key"]: r for r in prod}
    V = vulns(prod)

    def whole(keys):
        """Every instance of the vulnerabilities these results belong to, in a stable order."""
        vs = []
        for k in keys:
            if by_key[k]["vuln"] not in vs:
                vs.append(by_key[k]["vuln"])
        return [r["key"] for v in vs for r in V[v]]

    issues = []
    absorbed, deeper_links = set(), collections.defaultdict(list)
    for x in distinct:
        merged = [k for k in whole(x["snyk"]) if k not in absorbed] if x["cat"] == "overlap" else []
        absorbed.update(merged)
        if x["cat"] == "deeper":
            for s in x["snyk"]:
                if x["key"] not in deeper_links[by_key[s]["vuln"]]:
                    deeper_links[by_key[s]["vuln"]].append(x["key"])
        locs = [{"file": l.split(":")[0], "line": l.rsplit(":", 1)[1]} for l in x["locations"]]
        issues.append({
            "id": x["key"], "title": scrub(x["title"]), "sev": x["sev"], "cls": x["cls"],
            "sources": ["csa", "snyk-code"] if merged else ["csa"],
            "scope": "iac" if x["cat"] == "iac" else "",
            "files": x["files"], "locations": locs,
            "desc": scrub(x["desc"]), "exploit": scrub(x.get("exploit", "")), "fix": scrub(x["fix"]),
            # A note describes the match to Snyk Code, so it means nothing in a CSA-only report.
            "cwes": [], "note": scrub(x["note"]) if combined else "",
            "sast": [{"key": s, "rule": by_key[s]["rule"], "sev": by_key[s]["sev"], "file": by_key[s]["file"],
                      "line": by_key[s]["line"], "msg": by_key[s]["msg"]} for s in merged],
            "related": [], "csa_dups": len(x["dups"]),
        })
    csa_by_key = {f["key"]: f for f in N["csa"]["findings"]}
    for i in issues:
        i["cwes"] = sorted({c for c in csa_by_key[i["id"]].get("cwes") or []})

    # Vulnerabilities not merged into a CSA finding: one Snyk Code-only issue each, all instances kept.
    groups = [rs for v, rs in V.items() if not any(r["key"] in absorbed for r in rs)]
    grouped_away = sum(len(g) - 1 for g in groups)
    for g in groups:
        r0 = g[0]
        sev = min((r["sev"] for r in g), key=lambda s: SEV_RANK.get(s, 9))
        iid = "s" + short_hash(*[r["key"] for r in g])
        related = sorted(deeper_links.get(r0["vuln"], []))
        files = sorted({r["file"] for r in g})
        issues.append({
            "id": iid, "title": "%s in %s" % (r0["rule"], files[0] if len(files) == 1 else "%d files" % len(files)), "sev": sev,
            "cls": risk_category(r0["wclass"]), "sources": ["snyk-code"], "scope": "",
            "files": files, "locations": [{"file": r["file"], "line": r["line"]} for r in g],
            "desc": r0["msg"], "exploit": "", "fix": "", "cwes": sorted({c for r in g for c in r["cwes"] or []}),
            "note": "", "sast": [{"key": r["key"], "rule": r["rule"], "sev": r["sev"], "file": r["file"], "line": r["line"],
                                   "msg": r["msg"]} for r in g],
            "related": related, "csa_dups": 0,
        })
        for k in related:
            next(i for i in issues if i["id"] == k)["related"].append(iid)

    issues.sort(key=lambda i: (SEV_RANK.get(i["sev"], 9), 0 if len(i["sources"]) > 1 else 1, i["title"]))
    for n, i in enumerate(issues, 1):
        i["ref"] = "R-%03d" % n

    def src(i):
        return "both" if len(i["sources"]) > 1 else i["sources"][0]

    sev = collections.Counter(i["sev"] for i in issues)
    by_source = collections.Counter(src(i) for i in issues)
    sev_source = {s: dict(collections.Counter(src(i) for i in issues if i["sev"] == s)) for s in SEVS}
    cls_source = collections.defaultdict(collections.Counter)
    cls_sev = collections.defaultdict(collections.Counter)
    for i in issues:
        cls_source[i["cls"]][src(i)] += 1
        cls_sev[i["cls"]][i["sev"]] += 1
    files = collections.defaultdict(collections.Counter)
    for i in issues:
        for f in i["files"]:
            files[f][i["sev"]] += 1
    hot = sorted(files.items(), key=lambda kv: (-sum(kv[1].values()), -kv[1].get("critical", 0) - kv[1].get("high", 0), kv[0]))[:8]
    n = len(issues)
    excl = [r for r in N["sast"]["results"] if r["excluded"]]
    S = {
        "mode": "combined" if combined else "csa-only",
        "issues": n, "sev": {s: sev.get(s, 0) for s in SEVS},
        "crit_high": sev.get("critical", 0) + sev.get("high", 0),
        "by_source": {k: by_source.get(k, 0) for k in ("both", "csa", "snyk-code")},
        "sev_source": sev_source,
        "by_cls_source": {k: dict(v) for k, v in cls_source.items()},
        "by_cls_sev": {k: dict(v) for k, v in cls_sev.items()},
        "hotspots": [{"file": f, "sev": dict(c), "total": sum(c.values())} for f, c in hot],
        "with_fix": sum(1 for i in issues if (i["fix"] or "").strip()),
        "csa_raw": N["csa"]["raw"], "csa_dups": N["csa"]["raw"] - len(distinct), "csa_distinct": len(distinct),
        "csa_format": N["csa"]["format"], "csa_scan_id": N["csa"]["scan_id"],
        "sast_raw": N["sast"]["raw"], "sast_tooling_dropped": N["sast"].get("tooling_dropped", 0), "sast_version": N["sast"].get("tool_version"),
        "sast_excluded": len(excl), "sast_excluded_by_reason": dict(collections.Counter(r["excluded"] for r in excl)),
        "sast_prod": len(prod), "sast_merged": len(absorbed), "sast_grouped": grouped_away,
        "sast_issues": sum(1 for i in issues if i["sources"] == ["snyk-code"]),
        "deeper_links": sum(len(v) for v in deeper_links.values()),
        "iac": sum(1 for i in issues if i["scope"] == "iac"),
        "raw_total": N["csa"]["raw"] + N["sast"]["raw"],
        "sast_vulns": len(V), "sast_vulns_merged": sum(1 for rs in V.values() if any(r["key"] in absorbed for r in rs)),
        "sast_grouping": {k: v for k, v in (N["sast"].get("grouping") or {}).items() if v},
        "unreviewed": len(unreviewed),
    }
    S["fix_pct"] = round(100 * S["with_fix"] / n) if n else 0
    # Largest category; ties are listed together so the copy never picks one arbitrarily.
    top_n = max((sum(c.values()) for c in cls_sev.values()), default=0)
    S["top_cls_tied"] = sorted(k for k, c in cls_sev.items() if sum(c.values()) == top_n) if top_n else []
    S["top_cls"] = S["top_cls_tied"][0] if S["top_cls_tied"] else None
    S["top_cls_count"] = top_n
    assert S["csa_distinct"] + S["sast_issues"] == n
    assert S["sast_prod"] == S["sast_merged"] + S["sast_grouped"] + S["sast_issues"]
    dump_json({"stats": S, "issues": issues}, os.path.join(a.out, "issues.json"))

    print("%s report: %d raw results -> %d distinct risks (critical=%d high=%d medium=%d low=%d)."
          % (S["mode"], S["raw_total"], n, *[S["sev"][s] for s in SEVS]))
    print("CSA: %d raw, %d duplicates merged -> %d." % (S["csa_raw"], S["csa_dups"], S["csa_distinct"]))
    if combined:
        print("Snyk Code: %d raw, %d test code excluded, %d on app code = %d vulnerabilities. "
              "%d vulnerabilities (%d results) merged into CSA findings, %d instances grouped -> %d Snyk Code only risks."
              % (S["sast_raw"], S["sast_excluded"], S["sast_prod"], S["sast_vulns"], S["sast_vulns_merged"],
                 S["sast_merged"], S["sast_grouped"], S["sast_issues"]))
        print("By source: both=%d, CSA only=%d, Snyk Code only=%d." % (S["by_source"]["both"], S["by_source"]["csa"], S["by_source"]["snyk-code"]))
    print("\nCritical and high issues (pick 3-5 for decisions.json \"top_risks\"):")
    for i in issues:
        if i["sev"] in ("critical", "high"):
            print("  %s %-6s %-8s [%s] %s  (%s)" % (i["ref"], i["id"], i["sev"], "+".join(i["sources"]), i["title"][:90],
                                                  ", ".join("%s:%s" % (l["file"], l["line"]) for l in i["locations"][:2])))
    if unreviewed:
        print("\nwarning: %d findings unreviewed; the report will be marked DRAFT." % len(unreviewed))


if __name__ == "__main__":
    main()
