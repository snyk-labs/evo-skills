#!/usr/bin/env python3
"""Render the findings report (combined CSA + Snyk Code, or CSA only) from issues.json.

Usage: render_findings.py <out-dir> [--output report.html] [--date "December 2026"]

Reads <out-dir>/issues.json (from aggregate.py) and <out-dir>/decisions.json. Every number in the
copy comes from issues.json. The reviewer's own words come from decisions.json:
  target        {"name": ..., "stack": ...}
  top_risks     [{"issue": "R-001" or an issue id, "headline": ..., "body": ...}]  (3-5 cards)
  actions       [{"title": ..., "body": ...}]                                       (3-4 steps)
  spot_checks, method_notes                                                         (lists of text)
Without top_risks or actions the page falls back to text built from the data and prints a warning,
because those cards read better when someone who looked at the findings writes them.
Reviewer text may use <code>, <b>, <em> and <span class="path">; every other tag is escaped.
"""
import argparse
import datetime
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json, scrub
from render import esc, join_list, plural, rich

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "..", "assets", "findings-template.html")
SEVS = ("critical", "high", "medium", "low")
SRC_LABEL = {"both": "Both scanners", "csa": "CSA only", "snyk-code": "Snyk Code only"}


def src(i):
    return "both" if len(i["sources"]) > 1 else i["sources"][0]


def first_sentence(text, limit=260):
    text = re.sub(r"\s+", " ", re.sub(r"[#*`>]", "", text or "")).strip()
    m = re.match(r"(.{40,}?[.!?])\s", text + " ")
    s = m.group(1) if m else text
    return s if len(s) <= limit else s[: limit - 1].rsplit(" ", 1)[0] + "…"


def kpi(big, label, sub, hero=False):
    return '<div class="kpi%s"><div class="big">%s</div><div class="lbl">%s</div><div class="sub">%s</div></div>' % (
        " hero-kpi" if hero else "", big, label, sub)


def sev_phrase(sev):
    parts = ["%d %s" % (sev[s], s) for s in SEVS if sev.get(s)]
    return join_list(parts) if parts else "none"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("--output")
    ap.add_argument("--date", default=datetime.date.today().strftime("%B %Y"))
    a = ap.parse_args()
    I = load_json(os.path.join(a.out, "issues.json"))
    dpath = os.path.join(a.out, "decisions.json")
    D = load_json(dpath) if os.path.exists(dpath) else {}
    S, issues = I["stats"], I["issues"]
    combined = S["mode"] == "combined"
    n, k, sev, bs = S["issues"], S["crit_high"], S["sev"], S["by_source"]
    by_ref = {i["ref"]: i for i in issues}
    by_id = {i["id"]: i for i in issues}
    target = (D.get("target") or {}).get("name") or "this application"
    stack = (D.get("target") or {}).get("stack") or ""
    warnings = []
    P = {}
    tied = S.get("top_cls_tied") or ([S["top_cls"]] if S["top_cls"] else [])
    P["reg_class"] = "" if combined else "solo"

    P["title"] = esc(("Application security review: %s" if combined else "Code Scanning Agent findings: %s") % target)
    P["draft_banner"] = ('<div class="draft">DRAFT: %s not reviewed. Numbers may change after review.</div>'
                         % plural(S["unreviewed"], "match decision")) if S["unreviewed"] else ""
    P["eyebrow"] = esc("Application security review · %s%s" % (target, (" · " + stack) if stack else ""))
    if n == 0:
        P["h1"] = esc("No security risks found in %s" % target)
    elif k:
        P["h1"] = esc("%s in %s, %d to fix first" % (plural(n, "security risk"), target, k))
    else:
        P["h1"] = esc("%s in %s, none critical or high" % (plural(n, "security risk"), target))

    if combined:
        lede = ("The Code Scanning Agent (CSA) and Snyk Code scanned %s at the same time. After removing duplicates "
                "and test code, %d raw results come down to %s: %s." % (
                    esc(target), S["raw_total"], plural(n, "distinct risk"), sev_phrase(sev)))
        if n:
            lede += " Of these, %d %s found by both scanners, %d by CSA alone and %d by Snyk Code alone." % (
                bs["both"], "was" if bs["both"] == 1 else "were", bs["csa"], bs["snyk-code"])
    else:
        lede = "The Code Scanning Agent (CSA) scanned %s and reported %s" % (esc(target), plural(S["csa_raw"], "finding"))
        lede += (". After merging %s, %s remain: %s." % (plural(S["csa_dups"], "duplicate"), plural(n, "distinct risk"), sev_phrase(sev))
                 if S["csa_dups"] else ": %s." % sev_phrase(sev))
    P["lede"] = lede
    meta = ["Scanned %s" % esc(a.date), "CSA %s output" % esc(S["csa_format"] or "")]
    if S.get("csa_scan_id"):
        meta.append("scan <code>%s</code>" % esc(S["csa_scan_id"]))
    if combined and S.get("sast_version") not in (None, "", "rest-api"):
        meta.append("Snyk CLI %s" % esc(S["sast_version"]))
    P["scan_meta"] = " · ".join(meta)

    # KPI strip
    P["kpi_heading"] = esc("%d of %s %s critical or high" % (k, plural(n, "risk"), "is" if k == 1 else "are")) if n else "Nothing to fix"
    ks = [kpi(str(n), "Distinct risks", "from %d raw results, after deduplication" % (S["raw_total"] if combined else S["csa_raw"]), hero=True),
          kpi(str(k), "Critical and high", "%d critical, %d high" % (sev["critical"], sev["high"]))]
    if combined:
        ks.append(kpi(str(bs["both"]), "Found by both scanners", "independent agreement; the most certain risks"))
        ks.append(kpi(str(bs["csa"] + bs["snyk-code"]), "Found by one scanner",
                      "%d by CSA only, %d by Snyk Code only" % (bs["csa"], bs["snyk-code"])))
    else:
        ks.append(kpi(str(S["top_cls_count"]), "Most common categor%s" % ("ies, each" if len(tied) > 1 else "y"),
                      esc(join_list(tied) or "none")))
        ks.append(kpi("%d<small>%%</small>" % S["fix_pct"], "Have a fix plan",
                      "%d of %d risks come with step-by-step fix guidance" % (S["with_fix"], n)))
    P["kpis"] = "".join(ks)

    # Charts
    if len(tied) > 1:
        P["risk_heading"] = esc("%s are the largest categories, with %s each" % (join_list(tied), plural(S["top_cls_count"], "risk")))
    elif tied:
        P["risk_heading"] = esc("%s is the largest category, with %s" % (tied[0], plural(S["top_cls_count"], "risk")))
    else:
        P["risk_heading"] = "No risks to chart"
    P["risk_lede"] = ("Each bar counts distinct risks after deduplication. Hover or focus a segment to see the risks behind it; "
                      "the register in the technical appendix has every detail.")
    P["capSev"] = ("CSA rates severity by how exploitable it judged the flaw; Snyk Code&#39;s comes from the rule level. "
                   "A risk found by both uses CSA&#39;s rating." if combined else
                   "Severity is CSA&#39;s own rating of how exploitable each flaw is in this code.")
    P["capCat"] = "Categories group weakness classes (CWE and rule families) into areas a leadership audience will recognise."
    P["capHot"] = ("The %s with the most distinct risks. A risk that spans several files counts once in each."
                   % ("file" if len(S["hotspots"]) == 1 else "%d files" % len(S["hotspots"])))

    # Fix these first
    cards = []
    picked = D.get("top_risks") or []
    if not picked and n:
        warnings.append("decisions.json has no top_risks; using the first critical and high risks with text from the scan")
        picked = [{"issue": i["ref"], "headline": i["title"], "body": first_sentence(i["desc"])}
                  for i in issues if i["sev"] in ("critical", "high")][:4] or \
                 [{"issue": i["ref"], "headline": i["title"], "body": first_sentence(i["desc"])} for i in issues[:3]]
    for c in picked:
        i = by_ref.get(c.get("issue")) or by_id.get(c.get("issue"))
        if not i:
            die("top_risks names an unknown issue: %s" % c.get("issue"))
        where = ", ".join("%s:%s" % (l["file"], l["line"]) for l in i["locations"][:2]) + \
            (" +%d" % (len(i["locations"]) - 2) if len(i["locations"]) > 2 else "")
        pills = '<span class="pill sev-%s">%s</span>' % (i["sev"], i["sev"])
        if combined:
            pills += ' <span class="pill src-%s">%s</span>' % (src(i), SRC_LABEL[src(i)])
        cards.append('<div class="risk"><div>%s</div><h3>%s</h3><p>%s</p><div class="where">%s · %s</div></div>' % (
            pills, rich(c.get("headline") or i["title"]), rich(c.get("body") or ""), esc(i["ref"]), esc(where)))
    P["top_section"] = ("""<section><div class="wrap"><div class="sec-head"><div class="eyebrow">Fix these first</div>
<h2>%s</h2><p>Chosen for impact and how easily they can be exploited. The R-number on each card is its entry in the register below.</p></div>
<div class="risks">%s</div></div></section>""" % (esc("The %s to act on now" % ("risk" if len(cards) == 1 else "%d risks" % len(cards))), "".join(cards))
                        if cards else "")

    # Recommended next steps
    acts = D.get("actions") or []
    if not acts and n:
        warnings.append("decisions.json has no actions; using generic next steps built from the numbers")
        if k:
            acts.append({"title": "Fix the %s first" % plural(k, "critical or high risk"),
                         "body": "Assign each to the owning team this sprint. The register gives the location, how it can be exploited and the fix."})
        if S["hotspots"]:
            h = S["hotspots"][0]
            acts.append({"title": "Review <code>%s</code> as a whole" % esc(h["file"]),
                         "body": "It holds %s, more than any other file. One focused review there clears the most risk." % plural(h["total"], "risk")})
        if combined and bs["snyk-code"]:
            acts.append({"title": "Triage the %s found by Snyk Code alone" % plural(bs["snyk-code"], "risk"),
                         "body": "They are pattern matches without a fix plan. Confirm each is reachable before scheduling work."})
        acts.append({"title": "Scan again after the fixes land",
                     "body": "Run the same scans on the fixed branch and compare, to confirm the risks are closed and nothing new appeared."})
    P["actions_section"] = ("""<section><div class="wrap"><div class="sec-head"><div class="eyebrow">Recommended next steps</div>
<h2>What to do next</h2></div><div class="steps">%s</div></div></section>""" % "".join(
        "<div><div><h3>%s</h3><p>%s</p></div></div>" % (rich(x.get("title")), rich(x.get("body"))) for x in acts)) if acts else ""

    # Dedupe funnel
    rows = ['<tr class="head"><td colspan="2">Code Scanning Agent</td></tr>',
            '<tr><td>Findings reported</td><td class="n">%d</td></tr>' % S["csa_raw"]]
    if S["csa_dups"]:
        rows.append('<tr class="sub"><td>Duplicates merged (same flaw reported twice)</td><td class="n">&minus;%d</td></tr>' % S["csa_dups"])
    rows.append('<tr><td>Distinct CSA findings</td><td class="n">%d</td></tr>' % S["csa_distinct"])
    if combined:
        rows += ['<tr class="head"><td colspan="2">Snyk Code</td></tr>',
                 '<tr><td>Results reported</td><td class="n">%d</td></tr>' % S["sast_raw"]]
        if S["sast_excluded"]:
            rows.append('<tr class="sub"><td>On test code, excluded</td><td class="n">&minus;%d</td></tr>' % S["sast_excluded"])
        if S["sast_merged"]:
            rows.append('<tr class="sub"><td>Same flaw as a CSA finding, merged into it (every instance)</td><td class="n">&minus;%d</td></tr>' % S["sast_merged"])
        if S["sast_grouped"]:
            rows.append('<tr class="sub"><td>Further instances of one vulnerability, grouped</td><td class="n">&minus;%d</td></tr>'
                        % S["sast_grouped"])
        rows.append('<tr><td>Risks found by Snyk Code alone</td><td class="n">%d</td></tr>' % S["sast_issues"])
    rows.append('<tr class="total"><td>Distinct risks in this report</td><td class="n">%d</td></tr>' % n)
    P["funnel"] = "".join(rows)
    P["funnel_heading"] = esc("%d raw results, %s" % (S["raw_total"] if combined else S["csa_raw"], plural(n, "distinct risk")))
    P["funnel_lede"] = ("Two scanners often report the same flaw, and one scanner can report a flaw more than once. "
                        "Each step below removes one kind of repeat, so every risk in the register is counted once."
                        if combined else "Each CSA finding is counted once; findings that describe the same flaw are merged.")
    P["register_heading"] = esc("All %s" % plural(n, "risk"))

    # Method
    left = []
    if combined:
        left.append("Both scans ran in parallel on the same code: CSA from the Snyk CLI or the REST Test API, and Snyk Code with "
                    "<code>snyk code test --sarif</code>.")
    else:
        left.append("CSA ran from the Snyk CLI or the REST Test API. Snyk Code was not run for this report.")
    left.append("CSA findings that describe the same flaw were merged and the higher severity kept.")
    if combined:
        left.append("Snyk Code results were matched to CSA findings by file, line proximity (about &plusmn;10 lines) and weakness class. "
                    "A script proposed candidates and a reviewer confirmed every decision, so matching is heuristic plus review, not ground truth.")
        left.append("A Snyk Code result for the same flaw is merged into the CSA finding, which then counts as found by both.")
        if S["deeper_links"]:
            left.append("Where both flagged the same code but named different weaknesses (%s), they stay separate risks, linked in the register, "
                        "because fixing one does not necessarily fix the other." % plural(S["deeper_links"], "link"))
        left.append("Snyk Code reports each instance of a weakness as a separate result, while CSA reports a vulnerability once with "
                    "all its locations. So Snyk Code results are grouped into vulnerabilities from the results alone: the same rule "
                    "in one file, the same rule fed by one data source, related rules on the same line, and rules fixed by one "
                    "application-wide setting (rate limiting, CSRF protection, security headers). A vulnerability a CSA finding "
                    "covers is merged into it with all its instances.")
    right = []
    if combined:
        right.append("CSA severity is CSA&#39;s rating of exploitability in this code. Snyk Code severity is the rule level "
                     "(error = high, warning = medium, note = low). A merged risk keeps CSA&#39;s rating.")
        if S.get("sast_tooling_dropped"):
            right.append("%s under the agent tooling folders (<code>.agents/</code>, <code>.claude/</code> and similar) %s left out: they are installed tools, not this project&#39;s code." % (
                plural(S["sast_tooling_dropped"], "Snyk Code result"), "was" if S["sast_tooling_dropped"] == 1 else "were"))
        if S["sast_excluded"]:
            reasons = S["sast_excluded_by_reason"]
            parts = []
            if reasons.get("test rule"):
                parts.append("%d from its <code>/test</code> rule variants" % reasons["test rule"])
            if reasons.get("test path"):
                parts.append("%d under test, spec or fixture paths" % reasons["test path"])
            right.append("%s on test code %s excluded (%s)." % (plural(S["sast_excluded"], "Snyk Code result"),
                                                                 "was" if S["sast_excluded"] == 1 else "were", join_list(parts)))
        right.append("Fix plans come from CSA. %d of %d risks have one; risks found only by Snyk Code have rule guidance in Snyk instead."
                     % (S["with_fix"], n))
    else:
        right.append("Severity is CSA&#39;s rating of how exploitable each flaw is in this code.")
        right.append("%d of %d risks have a fix plan in the scan output." % (S["with_fix"], n))
    right.append("Categories group weakness classes into families; a finding&#39;s CWE, where CSA gave one, is in the register.")
    for sc in D.get("spot_checks") or []:
        right.append("Spot check: " + rich(sc))
    for mn in D.get("method_notes") or []:
        right.append(rich(mn))
    P["method"] = "<ul>%s</ul><ul>%s</ul>" % ("".join("<li>%s</li>" % x for x in left), "".join("<li>%s</li>" % x for x in right))
    P["footer"] = "Source data: %s, %s. Generated by the Snyk Evo Code Scanning Agent skill." % (
        "one scan by each tool" if combined else "one Code Scanning Agent scan", esc(a.date))

    slug = re.sub(r"[^a-z0-9]+", "-", target.lower()).strip("-") or "app"
    data = {"stats": S, "file": "%s-risk-register" % slug,
            "issues": [{k2: (scrub(v) if isinstance(v, str) else v) for k2, v in i.items()} for i in issues]}
    blob = json.dumps(data, ensure_ascii=False).replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    with open(TEMPLATE, encoding="utf-8") as fh:
        page = fh.read()
    for key, v in P.items():
        page = page.replace("{{%s}}" % key, v)
    left_over = re.findall(r"\{\{[a-zA-Z_]+\}\}", page)
    if left_over:
        die("template placeholders not filled: %s" % ", ".join(sorted(set(left_over))))
    page = scrub(page.replace("__DATA__", blob, 1))
    out = a.output or os.path.join(a.out, "csa-findings.html" if not combined else "security-risks.html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(page)
    for w in warnings:
        print("warning: " + w, file=sys.stderr)
    print("wrote " + os.path.abspath(out))


if __name__ == "__main__":
    main()
