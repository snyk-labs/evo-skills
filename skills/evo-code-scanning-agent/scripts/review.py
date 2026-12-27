"""Load normalized.json and decisions.json, validate the review, and merge CSA duplicates.

Shared by every report type, so all of them count the same way.
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import SEV_RANK, die, load_json, sast_vuln_id

CATS = ("csa", "overlap", "deeper", "iac")


def reviewed(out, allow_unreviewed=False):
    """Return (normalized, decisions, distinct CSA findings, Snyk Code results on app code, unreviewed keys)."""
    N = load_json(os.path.join(out, "normalized.json"))
    D = load_json(os.path.join(out, "decisions.json"))
    findings = {f["key"]: f for f in N["csa"]["findings"]}
    results = N["sast"]["results"]
    prod = [r for r in results if not r["excluded"]]
    prod_keys = {r["key"] for r in prod}

    errors, unreviewed = [], []
    # Snyk Code instances -> vulnerabilities (same rule, same file), unless the reviewer regrouped them.
    over = D.get("sast_vuln_override") or {}
    for k in over:
        if k not in prod_keys:
            errors.append("sast_vuln_override: %s is not a Snyk Code result on application code" % k)
    for r in prod:
        r["vuln"] = over.get(r["key"]) or r.get("vuln") or sast_vuln_id(r["rule_id"], r["file"])
    for k, f in findings.items():
        d = D["csa"].get(k)
        if d is None:
            errors.append("%s missing from decisions.json (rerun candidates.py)" % k)
            continue
        if not d.get("reviewed"):
            unreviewed.append(k)
        if d.get("cat") not in CATS:
            errors.append("%s: cat must be one of %s" % (k, ", ".join(CATS)))
        if d.get("dup_of") and d["dup_of"] not in findings:
            errors.append("%s: dup_of %s is not a CSA finding" % (k, d["dup_of"]))
        if d.get("dup_of") and D["csa"].get(d["dup_of"], {}).get("dup_of"):
            errors.append("%s: dup_of points at another duplicate; point it at the kept finding" % k)
        for s in d.get("snyk") or []:
            if s not in prod_keys:
                errors.append("%s: %s is not a Snyk Code result on application code" % (k, s))
        if d.get("cat") in ("overlap", "deeper") and not d.get("snyk") and not d.get("dup_of"):
            errors.append("%s: cat %s needs at least one Snyk Code result" % (k, d["cat"]))
        if d.get("cat") in ("csa", "iac") and d.get("snyk") and not d.get("dup_of"):
            errors.append("%s: cat %s cannot list Snyk Code results; use overlap or deeper" % (k, d["cat"]))
    for p in D.get("proofs") or []:
        if p.get("csa") not in findings:
            errors.append("proof points at unknown finding %s" % p.get("csa"))
    if errors:
        print("decisions.json has problems:", file=sys.stderr)
        for e in errors:
            print("  - " + e, file=sys.stderr)
        sys.exit(1)
    if unreviewed and not allow_unreviewed:
        die("%d findings are not reviewed yet (first: %s). Review them, or pass --allow-unreviewed for a draft."
            % (len(unreviewed), ", ".join(unreviewed[:3])))

    # Merge duplicates into the kept finding: union of files and Snyk results, higher severity.
    groups = collections.defaultdict(list)
    for k in findings:
        groups[D["csa"][k].get("dup_of") or k].append(k)
    distinct = []
    for keep, members in groups.items():
        f, d = findings[keep], D["csa"][keep]
        sev = min((findings[m]["sev"] for m in members), key=lambda s: SEV_RANK.get(s, 9))
        snyk = []
        for m in members:
            for s in D["csa"][m].get("snyk") or []:
                if s not in snyk:
                    snyk.append(s)
        cat = d["cat"]
        if cat == "csa" and snyk:
            cat = "overlap"
        distinct.append({
            "key": keep, "idx": f["idx"], "title": f["title"], "sev": sev, "cat": cat, "cls": d.get("cls") or "Other",
            "files": sorted({x for m in members for x in findings[m]["files"]}),
            "locations": ["%s:%s" % (l["file"], l["from"]) for l in f["locations"]],
            "snyk": snyk, "note": d.get("note", ""), "dups": [m for m in members if m != keep],
            "desc": f["desc"], "fix": f["fix"], "exploit": f.get("exploit", ""),
        })
    distinct.sort(key=lambda x: x["idx"])
    return N, D, distinct, prod, unreviewed


def vulns(prod):
    """Group Snyk Code results by vulnerability: {vuln id: [results, by file and line]}."""
    out = collections.OrderedDict()
    for r in sorted(prod, key=lambda r: (r["rule_id"], r["file"], r["line"] or 0)):
        out.setdefault(r["vuln"], []).append(r)
    return out
