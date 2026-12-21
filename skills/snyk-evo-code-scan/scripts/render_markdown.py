#!/usr/bin/env python3
"""Render a report as Markdown (the default format). HTML is the opt-in alternative (render_findings.py, render.py).

Usage: render_markdown.py <out-dir> [--output report.md] [--date "December 2026"]

Picks the report from what is in <out-dir>:
  issues.json  (aggregate.py)  -> combined risk report or CSA-only risk report: security-risks.md / csa-findings.md
  stats.json   (stats.py)      -> CSA vs SAST comparison: csa-vs-sast.md
Every number comes from those files. The reviewer's words come from decisions.json, exactly as in the HTML reports
(target, top_risks, actions, spot_checks, method_notes, summary_notes). Reviewer text may contain <code>, <b>, <em> and
<span class="path">; those become Markdown. Nothing is rendered as HTML, so scanner text cannot inject markup.
"""
import argparse
import datetime
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json, scrub

SEVS = ("critical", "high", "medium", "low")
SRC_LABEL = {"both": "Both scanners", "csa": "CSA only", "snyk-code": "Snyk Code only"}
CAT_LABEL = {"csa": "CSA only", "overlap": "Both found it", "deeper": "CSA went deeper", "iac": "Cloud and container config"}


def plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def join_list(items):
    items = list(items)
    return ", ".join(items[:-1]) + (" and " if len(items) > 1 else "") + items[-1] if items else ""


def md(text):
    """Reviewer text -> Markdown. Allowed tags become Markdown, every other tag is dropped."""
    t = text or ""
    t = re.sub(r"</?(b|strong)>", "**", t)
    t = re.sub(r"</?(em|i)>", "*", t)
    t = re.sub(r"</?code>", "`", t)
    t = re.sub(r"<[^>]+>", "", t)
    for a, b in (("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&#39;", "'"), ("&quot;", '"'), ("&plusmn;", "+/-"), ("&minus;", "-")):
        t = t.replace(a, b)
    return scrub(t.strip())


def cell(text):
    """One safe table cell: no pipes, no newlines, no raw HTML."""
    t = re.sub(r"\s+", " ", scrub(str(text if text is not None else ""))).strip()
    return t.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return out


def sev_phrase(sev):
    parts = ["%d %s" % (sev[s], s) for s in SEVS if sev.get(s)]
    return join_list(parts) if parts else "none"


def first_sentence(text, limit=260):
    text = re.sub(r"\s+", " ", re.sub(r"[#*`>]", "", text or "")).strip()
    m = re.match(r"(.{40,}?[.!?])\s", text + " ")
    s = m.group(1) if m else text
    return s if len(s) <= limit else s[: limit - 1].rsplit(" ", 1)[0] + "…"


def where(i, limit=3):
    locs = ["%s:%s" % (l["file"], l["line"]) if l.get("line") else l["file"] for l in i["locations"]]
    return ", ".join("`%s`" % x for x in locs[:limit]) + (" +%d more" % (len(locs) - limit) if len(locs) > limit else "")


def findings_report(a, I, D):
    S, issues = I["stats"], I["issues"]
    combined = S["mode"] == "combined"
    n, k, sev, bs = S["issues"], S["crit_high"], S["sev"], S["by_source"]
    by_ref = {i["ref"]: i for i in issues}
    by_id = {i["id"]: i for i in issues}
    target = (D.get("target") or {}).get("name") or "this application"
    stack = (D.get("target") or {}).get("stack") or ""
    warnings = []
    L = []
    if n == 0:
        h1 = "No security risks found in %s" % target
    elif k:
        h1 = "%s in %s, %d to fix first" % (plural(n, "security risk"), target, k)
    else:
        h1 = "%s in %s, none critical or high" % (plural(n, "security risk"), target)
    L.append("# " + h1)
    if S["unreviewed"]:
        L += ["", "> **DRAFT:** %s not reviewed. Numbers may change after review." % plural(S["unreviewed"], "match decision")]
    L.append("")
    meta = ["Application security review", target + ((" (%s)" % stack) if stack else ""), "Scanned " + a.date,
            "CSA %s output" % (S["csa_format"] or "")]
    if S.get("csa_scan_id"):
        meta.append("scan `%s`" % S["csa_scan_id"])
    if combined and S.get("sast_version") not in (None, "", "rest-api"):
        meta.append("Snyk CLI %s" % S["sast_version"])
    L += ["*" + " · ".join(meta) + "*", ""]

    if combined:
        lede = ("The Code Scanning Agent (CSA) and Snyk Code scanned %s at the same time. After removing duplicates and test code, "
                "%d raw results come down to %s: %s." % (target, S["raw_total"], plural(n, "distinct risk"), sev_phrase(sev)))
        if n:
            lede += " Of these, %d %s found by both scanners, %d by CSA alone and %d by Snyk Code alone." % (
                bs["both"], "was" if bs["both"] == 1 else "were", bs["csa"], bs["snyk-code"])
    else:
        lede = "The Code Scanning Agent (CSA) scanned %s and reported %s" % (target, plural(S["csa_raw"], "finding"))
        lede += (". After merging %s, %s remain: %s." % (plural(S["csa_dups"], "duplicate"), plural(n, "distinct risk"), sev_phrase(sev))
                 if S["csa_dups"] else ": %s." % sev_phrase(sev))
    L += [lede, ""]

    # Summary table
    L += ["## At a glance", ""]
    rows = [["Distinct risks", str(n), "from %d raw results, after deduplication" % (S["raw_total"] if combined else S["csa_raw"])],
            ["Critical and high", str(k), "%d critical, %d high" % (sev["critical"], sev["high"])]]
    if combined:
        rows.append(["Found by both scanners", str(bs["both"]), "independent agreement; the most certain risks"])
        rows.append(["Found by one scanner", str(bs["csa"] + bs["snyk-code"]), "%d by CSA only, %d by Snyk Code only" % (bs["csa"], bs["snyk-code"])])
    else:
        tied = S.get("top_cls_tied") or ([S["top_cls"]] if S["top_cls"] else [])
        rows.append(["Largest category", str(S["top_cls_count"]), cell(join_list(tied) or "none")])
        rows.append(["Have a fix plan", "%d%%" % S["fix_pct"], "%d of %d risks" % (S["with_fix"], n)])
    L += table(["", "Count", "Note"], [[cell(c) for c in r] for r in rows]) + [""]
    L += ["Severity: " + ", ".join("%d %s" % (sev[s], s) for s in SEVS) + ".", ""]
    if S["by_cls_sev"]:
        L += ["### By category", ""]
        cat_rows = []
        for c, v in sorted(S["by_cls_sev"].items(), key=lambda kv: -sum(kv[1].values())):
            cat_rows.append([cell(c), str(sum(v.values()))] + [str(v.get(s, 0)) for s in SEVS])
        L += table(["Category", "Risks"] + [s.capitalize() for s in SEVS], cat_rows) + [""]
    if S["hotspots"]:
        L += ["### Files with the most risks", ""]
        L += table(["File", "Risks"], [["`%s`" % cell(h["file"]), str(h["total"])] for h in S["hotspots"]]) + [""]

    # Fix these first
    picked = D.get("top_risks") or []
    if not picked and n:
        warnings.append("decisions.json has no top_risks; using the first critical and high risks with text from the scan")
        picked = [{"issue": i["ref"], "headline": i["title"], "body": first_sentence(i["desc"])}
                  for i in issues if i["sev"] in ("critical", "high")][:4] or \
                 [{"issue": i["ref"], "headline": i["title"], "body": first_sentence(i["desc"])} for i in issues[:3]]
    if picked:
        L += ["## Fix these first", ""]
        for c in picked:
            i = by_ref.get(c.get("issue")) or by_id.get(c.get("issue"))
            if not i:
                die("top_risks names an unknown issue: %s" % c.get("issue"))
            tag = "%s%s" % (i["sev"].upper(), (" · " + SRC_LABEL["both" if len(i["sources"]) > 1 else i["sources"][0]]) if combined else "")
            L += ["### %s (%s)" % (md(c.get("headline") or i["title"]), i["ref"]), "", "**%s** · %s" % (tag, where(i)), "",
                  md(c.get("body") or ""), ""]

    # Next steps
    acts = D.get("actions") or []
    if not acts and n:
        warnings.append("decisions.json has no actions; using generic next steps built from the numbers")
        if k:
            acts.append({"title": "Fix the %s first" % plural(k, "critical or high risk"),
                         "body": "Assign each to the owning team this sprint. The register gives the location, how it can be exploited and the fix."})
        if S["hotspots"]:
            h = S["hotspots"][0]
            acts.append({"title": "Review `%s` as a whole" % h["file"],
                         "body": "It holds %s, more than any other file." % plural(h["total"], "risk")})
        if combined and bs["snyk-code"]:
            acts.append({"title": "Triage the %s found by Snyk Code alone" % plural(bs["snyk-code"], "risk"),
                         "body": "They are pattern matches without a fix plan. Confirm each is reachable before scheduling work."})
        acts.append({"title": "Scan again after the fixes land",
                     "body": "Run the same scans on the fixed branch and compare, to confirm the risks are closed and nothing new appeared."})
    if acts:
        L += ["## What to do next", ""]
        for j, x in enumerate(acts, 1):
            L.append("%d. **%s.** %s" % (j, md(x.get("title")).rstrip("."), md(x.get("body"))))
        L.append("")

    # Register
    L += ["## Risk register", "", "All %s." % plural(n, "risk"), ""]
    if issues:
        hdr = ["Ref", "Severity", "Risk", "Category"] + (["Found by"] if combined else []) + ["Where"]
        reg = []
        for i in issues:
            row = [i["ref"], i["sev"], cell(i["title"]), cell(i["cls"])]
            if combined:
                row.append(SRC_LABEL["both" if len(i["sources"]) > 1 else i["sources"][0]])
            row.append(cell(where(i, 2)))
            reg.append(row)
        L += table(hdr, reg) + [""]
        L += ["### Details", ""]
        for i in issues:
            L += ["#### %s · %s · %s" % (i["ref"], i["sev"].upper(), i["title"]), ""]
            L.append("- **Where:** " + where(i, 6))
            if i.get("cwes"):
                L.append("- **CWE:** " + ", ".join(i["cwes"]))
            L.append("- **Found by:** " + join_list(SRC_LABEL[s] if s in SRC_LABEL else s for s in (["both"] if len(i["sources"]) > 1 else i["sources"])))
            L.append("")
            if i.get("desc"):
                L += [scrub(i["desc"]).strip(), ""]
            if i.get("exploit"):
                L += ["**How it can be exploited**", "", scrub(i["exploit"]).strip(), ""]
            if i.get("fix"):
                L += ["**Fix**", "", scrub(i["fix"]).strip(), ""]
            if i.get("note"):
                L += ["*Reviewer note:* " + md(i["note"]), ""]

    # Method
    L += ["## Method", ""]
    if combined:
        L.append("- Both scans ran in parallel on the same code: CSA from the Snyk CLI or the REST Test API, and Snyk Code with `snyk code test --sarif`.")
    else:
        L.append("- CSA ran from the Snyk CLI or the REST Test API. Snyk Code was not run for this report.")
    L.append("- CSA findings that describe the same flaw were merged and the higher severity kept.")
    if combined:
        L.append("- Snyk Code results were matched to CSA findings by file, line proximity (about +/-10 lines) and weakness class. A script proposed "
                 "candidates and a reviewer confirmed every decision, so matching is heuristic plus review, not ground truth.")
        L.append("- Snyk Code reports each instance as a separate result, so they are grouped into vulnerabilities (same rule in one file, same data "
                 "source, related rules on one line, application-wide settings). A vulnerability a CSA finding covers is merged into it.")
        L.append("- Severity: CSA's own rating of exploitability; Snyk Code's comes from the rule level (error = high, warning = medium, note = low). "
                 "A merged risk keeps CSA's rating.")
        L.append("- Funnel: %d raw results → %s%s%s%s → %s." % (
            S["raw_total"], "%d test-code results excluded" % S["sast_excluded"] if S["sast_excluded"] else "no exclusions",
            ", %d merged into CSA findings" % S["sast_merged"] if S["sast_merged"] else "",
            ", %d grouped instances" % S["sast_grouped"] if S["sast_grouped"] else "",
            ", %d CSA duplicates merged" % S["csa_dups"] if S["csa_dups"] else "", plural(n, "distinct risk")))
    if S.get("sast_tooling_dropped"):
        L.append("- %s under the agent tooling folders (`.agents/`, `.claude/` and similar) %s left out: they are installed tools, not this project's code." % (
            plural(S["sast_tooling_dropped"], "Snyk Code result"), "was" if S["sast_tooling_dropped"] == 1 else "were"))
    if S["sast_excluded"]:
        r = S["sast_excluded_by_reason"]
        parts = []
        if r.get("test rule"):
            parts.append("%d from its `/test` rule variants" % r["test rule"])
        if r.get("test path"):
            parts.append("%d under test, spec or fixture paths" % r["test path"])
        L.append("- %s on test code %s excluded (%s)." % (plural(S["sast_excluded"], "Snyk Code result"),
                                                         "was" if S["sast_excluded"] == 1 else "were", join_list(parts)))
    L.append("- %d of %d risks have a fix plan in the scan output." % (S["with_fix"], n))
    for sc in D.get("spot_checks") or []:
        L.append("- Spot check: " + md(sc))
    for mn in D.get("method_notes") or []:
        L.append("- " + md(mn))
    L += ["", "*Source data: %s, %s. Generated by the Snyk Evo Code Scanning Agent skill.*" % (
        "one scan by each tool" if combined else "one Code Scanning Agent scan", a.date)]
    return L, ("security-risks.md" if combined else "csa-findings.md"), warnings


def comparison_report(a, T, D):
    S, csa, unmatched = T["stats"], T["csa"], T["sast_unmatched"]
    target = (D.get("target") or {}).get("name") or ""
    stack = (D.get("target") or {}).get("stack") or ""
    n, prod, pct = S["csa_distinct"], S["sast_prod"], S["csa_only_pct"]
    L = ["# Code Scanning Agent vs SAST" + ((" · " + target) if target else "")]
    if S["unreviewed"]:
        L += ["", "> **DRAFT:** %s not reviewed yet. Do not share." % plural(S["unreviewed"], "match decision")]
    L += ["", "*%s · Scanned %s*" % (target + ((" (%s)" % stack) if stack else "") if target else "Same application", a.date), ""]
    L += ["We ran the Code Scanning Agent (CSA) and Snyk Code (traditional SAST) on %s. CSA returned %s%s. Snyk Code returned %s on application "
          "code (%s), and %d%% of CSA's findings had no SAST equivalent." % (
              target or "the same application", plural(n, "distinct finding"), " with fix plans" if S["fix_plan_pct"] == 100 else "",
              ("%d %s" % (prod, "vulnerability" if prod == 1 else "vulnerabilities")), plural(S["sast_prod_results"], "instance"), pct), ""]
    L += ["## At a glance", ""]
    L += table(["", "Count"], [
        ["CSA distinct findings", str(n)], ["Found only by CSA", str(S["cat"]["csa"])], ["Found by both", str(S["cat"]["overlap"])],
        ["CSA went deeper on the same code", str(S["cat"]["deeper"])], ["Cloud and container config (Snyk Code does not scan)", str(S["cat"]["iac"])],
        ["Snyk Code vulnerabilities on application code", str(prod)], ["…of which CSA also reported", str(S["sast_matched"])],
        ["…of which only Snyk Code reported", str(S["sast_unmatched"])],
        ["Snyk Code results excluded as test code", str(S["sast_excluded"])]]) + [""]
    L += ["## What CSA found", ""]
    rows = [[cell(x["sev"]), cell(x["title"]), CAT_LABEL.get(x["cat"], x["cat"]), cell(", ".join("`%s`" % f for f in x["files"][:2]))]
            for x in csa]
    L += table(["Severity", "Finding", "Compared with Snyk Code", "Where"], rows) + [""]
    if unmatched:
        L += ["## What only Snyk Code found", ""]
        L += table(["Severity", "Rule", "Where", "Instances", "Group"], [
            [cell(u["sev"]), cell(u["rule"]), "`%s:%s`" % (cell(u["file"]), u["line"]), str(u["instances"]), cell(u["group"])] for u in unmatched]) + [""]
    for key, txt in (D.get("summary_notes") or {}).items():
        if isinstance(txt, str) and txt.strip():
            L += ["- " + md(txt)]
    L += ["", "## Method", "",
          "- Both scans ran on the same code. Snyk Code results are counted as vulnerabilities (same rule in one file, same data source, "
          "related rules on one line), because CSA reports a vulnerability once with all its locations.",
          "- A script proposed which Snyk Code results match a CSA finding and a reviewer confirmed every decision.",
          "- %s on test code were excluded." % plural(S["sast_excluded"], "Snyk Code result"),
          "", "*Generated by the Snyk Evo Code Scanning Agent skill.*"]
    return L, "csa-vs-sast.md", []


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("--output")
    ap.add_argument("--date", default=datetime.date.today().strftime("%B %Y"))
    ap.add_argument("--comparison", action="store_true", help="render the CSA vs SAST comparison (stats.json) even if issues.json exists")
    a = ap.parse_args()
    dpath = os.path.join(a.out, "decisions.json")
    D = load_json(dpath) if os.path.exists(dpath) else {}
    ipath, tpath = os.path.join(a.out, "issues.json"), os.path.join(a.out, "stats.json")
    if os.path.exists(ipath) and not a.comparison:
        L, name, warnings = findings_report(a, load_json(ipath), D)
    elif os.path.exists(tpath):
        L, name, warnings = comparison_report(a, load_json(tpath), D)
    else:
        die("%s has neither issues.json (run aggregate.py) nor stats.json (run stats.py)" % a.out)
    text = "\n".join(L).rstrip() + "\n"
    out = a.output or os.path.join(a.out, name)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(text)
    for w in warnings:
        print("warning: " + w, file=sys.stderr)
    print("wrote " + os.path.abspath(out))


if __name__ == "__main__":
    main()
