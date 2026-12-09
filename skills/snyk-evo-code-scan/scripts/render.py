#!/usr/bin/env python3
"""Render the self-contained HTML report from stats.json and decisions.json.

Usage: render.py <out-dir> [--output report.html] [--date "December 2026"]

All headline copy is built here from the computed stats; nothing numeric is hard-coded in the
template. Text the reviewer wrote in decisions.json (proof points, group notes, method notes) may
use <code>, <b>, <em> and <span class="path">; every other tag is escaped.
"""
import argparse
import datetime
import html
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import SEV_RANK, TEST_PATH, die, load_json, scrub

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "..", "assets", "template.html")
WORDS = ["No", "One", "Two", "Three", "Four", "Five", "Six"]
ALLOWED = re.compile(r"&lt;(/?)(code|b|em|strong)&gt;|&lt;span class=(?:&quot;|\")path(?:&quot;|\")&gt;|&lt;/span&gt;")


def esc(s):
    return html.escape(scrub(str(s)), quote=True)


def rich(s):
    """Escape, then re-allow a few inline tags."""
    out = html.escape(scrub(str(s or "")), quote=True)

    def back(m):
        t = m.group(0)
        if t.startswith("&lt;span"):
            return '<span class="path">'
        if t == "&lt;/span&gt;":
            return "</span>"
        return "<%s%s>" % (m.group(1), m.group(2))
    return ALLOWED.sub(back, out)


def plural(n, word, pl=None):
    return "%d %s" % (n, word if n == 1 else (pl or word + "s"))


GROUP_WORDS = {
    "same rule, same file": "%s of the same rule in one file",
    "same rule, same data source": "%s of the same rule fed by one data source",
    "same line, related rules": "%s flagging the same line as a related rule",
    "app-wide setting": "%s of rules fixed by one application-wide setting, such as rate limiting or CSRF protection",
}


def grouping_sentence(S, results, vulns):
    if results == vulns:
        return "Every Snyk Code result was a vulnerability of its own."
    g = S.get("sast_grouping") or {}
    parts = [GROUP_WORDS.get(k, "%s: " + k) % plural(v, "further instance") for k, v in g.items()]
    text = ("Snyk Code reports each instance of a weakness (each source-to-sink path) as a separate result, while CSA reports "
            "a vulnerability once with all its locations. To compare like with like, Snyk Code results were grouped into "
            "vulnerabilities from the results alone: %s became %s%s. A vulnerability counts as found by both tools when a "
            "CSA finding covers any of its instances."
            % (plural(results, "result"), vulns_word(vulns), (" (" + "; ".join(parts) + ")") if parts else ""))
    if S.get("sast_vuln_overrides"):
        text += " %s regrouped by hand after reading the code." % plural(S["sast_vuln_overrides"], "result was", "results were")
    if not S.get("sast_flows", True):
        text += " The Snyk Code input had no data flows, so results sharing a data source could not be grouped."
    return text


def vulns_word(n):
    return plural(n, "vulnerability", "vulnerabilities")


def vulns_of(n, results):
    """'12 vulnerabilities (31 results)', or '12 vulnerabilities' when every one is a single result."""
    return vulns_word(n) + ("" if results == n else " (%s)" % plural(results, "result"))


def in_ten(pct):
    n = round(pct / 10)
    if pct == 0:
        return "none"
    if n >= 10 and pct >= 99:
        return "all"
    return "%d in 10" % max(1, n)


def join_list(items):
    items = list(items)
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out")
    ap.add_argument("--output")
    ap.add_argument("--date", default=datetime.date.today().strftime("%B %Y"))
    a = ap.parse_args()
    T = load_json(os.path.join(a.out, "stats.json"))
    D = load_json(os.path.join(a.out, "decisions.json"))
    S, csa, unmatched = T["stats"], T["csa"], T["sast_unmatched"]
    byk = {x["key"]: x for x in csa}
    n, only, prod = S["csa_distinct"], S["cat"]["csa"], S["sast_prod"]
    m, mf, iac, deeper = S["sast_matched"], S["sast_matched_findings"], S["cat"]["iac"], S["cat"]["deeper"]
    # Snyk Code counts are vulnerabilities (same rule, same file); *_results are the raw instances.
    prod_r, m_r = S["sast_prod_results"], S["sast_matched_results"]
    target = (D.get("target") or {}).get("name") or ""
    stack = (D.get("target") or {}).get("stack") or ""
    notes = D.get("summary_notes") or {}
    P = {}

    P["title"] = esc("Code Scanning Agent vs SAST" + (" · " + target if target else ""))
    P["draft_banner"] = ('<div class="draft">DRAFT: %s not reviewed yet. Do not share.</div>' % plural(S["unreviewed"], "match decision"))\
        if S["unreviewed"] else ""

    pct = S["csa_only_pct"]
    if pct >= 50:
        P["h1"] = 'The Code Scanning Agent finds the risks <span class="grad">SAST can&#39;t see.</span>'
    elif only:
        P["h1"] = 'The Code Scanning Agent and SAST see <span class="grad">different risks.</span>'
    else:
        P["h1"] = 'On this code, the Code Scanning Agent and SAST <span class="grad">largely agree.</span>'
    lede = ("We ran Snyk's Code Scanning Agent (CSA) and Snyk Code (traditional SAST) against %s. "
            "CSA returned %s%s. Snyk Code returned %s on application code, and %s of CSA's findings had no SAST equivalent at all."
            % (esc(target) if target else "the same application", plural(n, "distinct finding"),
               " with fix plans" if S["fix_plan_pct"] == 100 else "", vulns_of(prod, prod_r), in_ten(pct)))
    if iac:
        lede += " %s more cover cloud or container configuration, which Snyk Code does not scan." % WORDS[iac] if iac < 7 else \
            " %d more cover cloud or container configuration, which Snyk Code does not scan." % iac
    P["lede"] = lede
    meta = []
    if target:
        meta.append("<span>Target <b>%s</b>%s</span>" % (esc(target), (" (%s)" % esc(stack)) if stack else ""))
    scan = (" , scan %s" % esc(str(S["csa_scan_id"])[:8])).replace(" ,", ",") if S["csa_scan_id"] else ""
    meta.append("<span>Code Scanning Agent <b>%s</b>%s</span>" % (plural(S["csa_raw"], "finding"), scan))
    meta.append("<span>Snyk Code <b>%s%s</b>%s</span>" % (
        ("v%s, " % esc(S["sast_version"])) if S["sast_version"] not in (None, "", "rest-api") else "", vulns_of(prod, prod_r),
        " (test files excluded)" if S["sast_excluded"] else ""))
    P["scan_meta"] = "".join(meta)

    # KPIs
    proofs = [p for p in D.get("proofs") or [] if p.get("csa") in byk]
    hot = [p for p in proofs if byk[p["csa"]]["cat"] == "csa" and byk[p["csa"]]["sev"] in ("critical", "high")]
    so = S["sev_csa_only"]
    if hot:
        sub2 = "Including " + join_list([re.sub(r"<[^>]+>", "", p["headline"]).rstrip(".").lower() for p in hot[:2]]) + "."
        sub2 = esc(sub2)
    else:
        sub2 = "%d critical and %d high severity." % (so.get("critical", 0), so.get("high", 0))
    fixed = sum(1 for x in csa if (x["fix"] or "").strip())
    kpis = [
        ('<div class="kpi hero-kpi"><div class="big num">%d<small> / %d</small></div><div class="lbl">CSA findings SAST missed</div>'
         '<div class="sub">%d%% of CSA&#39;s distinct findings had no matching Snyk Code result.</div></div>') % (only, n, pct),
        ('<div class="kpi"><div class="big num">%d</div><div class="lbl">Critical &amp; high, CSA only</div><div class="sub">%s</div></div>')
        % (S["csa_only_crit_high"], sub2),
        ('<div class="kpi"><div class="big num">%d<small> &rarr; </small>%d</div><div class="lbl">SAST vulnerabilities consolidated</div>'
         '<div class="sub">Where both tools agree, CSA reports %s in place of %s.</div></div>')
        % (m, mf, plural(mf, "finding"), vulns_of(m, m_r).replace(" ", " Snyk Code ", 1)),
        ('<div class="kpi"><div class="big num">%d%%</div><div class="lbl">of CSA findings ship a fix plan</div><div class="sub">%s</div></div>')
        % (S["fix_plan_pct"], "Each one states who can exploit it, how, and what to change." if fixed == n
           else "%d of %d findings include a remediation plan." % (fixed, n)),
    ]
    P["kpis"] = "".join(kpis)
    P["kpi_heading"] = "Fewer results, more real risk" if n < prod else ("Different findings, not just more" if only else "Two views of the same risks")
    P["noise_heading"] = "%s to triage, or %s to fix" % (vulns_word(prod), plural(n, "risk"))
    P["capA"] = ("Both bars count vulnerabilities. Snyk Code reports every instance separately, so its %s are grouped "
                 "into %d, the unit CSA reports in (see Method). %s map onto %s." % (
                     plural(prod_r, "result"), prod, vulns_word(m), plural(mf, "CSA finding"))) if prod_r != prod else \
        "Both bars count vulnerabilities; every Snyk Code result here is a vulnerability of its own. %s map onto %s." % (
            vulns_word(m), plural(mf, "CSA finding"))
    P["titleB"] = "Where the coverage gap is: CSA&#39;s %s by risk category" % plural(n, "finding")
    bc = S["by_cls"]
    shared = sorted(bc, key=lambda k: -(bc[k].get("overlap", 0) + bc[k].get("deeper", 0)))
    shared = [k for k in shared if bc[k].get("overlap", 0) + bc[k].get("deeper", 0) > 0][:1]
    ahead = [k for k in sorted(bc, key=lambda k: -bc[k].get("csa", 0)) if bc[k].get("csa", 0) and k not in shared][:4]
    capB = "SAST matches source-to-sink patterns"
    capB += (", so it overlaps CSA mostly on %s." % esc(shared[0].lower())) if shared else ", and here it matched none of CSA's findings."
    if ahead:
        names = [ahead[0]] + [k.lower() for k in ahead[1:]]
        capB += " %s need reasoning about intent, and that is where CSA pulls ahead." % esc(join_list(names))
    P["capB"] = capB

    # Proof points
    if proofs:
        cards = []
        for p in proofs[:4]:
            f = byk[p["csa"]]
            none = " none" if not f["snyk"] else ""
            cards.append(
                '<article class="proof"><div><span class="pill sev-%s">%s</span></div><h3>%s</h3><p>%s</p>'
                '<div class="vs"><div class="r"><span class="who">CSA</span>%s</div><div class="s%s"><span class="who">Snyk Code</span>%s</div></div></article>'
                % (esc(f["sev"]), esc(f["sev"].capitalize()), rich(p.get("headline") or f["title"]), rich(p.get("body") or ""),
                   rich(p.get("csa_says") or f["title"]), none, rich(p.get("sast_says") or ("No result." if not f["snyk"] else
                                                                                             plural(len(f["snyk"]), "result") + " at this location."))))
        lede_p = esc(notes.get("proofs") or ("Each was spot-checked against the source in this repository." if D.get("spot_checks")
                                              else "Chosen for impact from the CSA findings below."))
        P["proofs_section"] = ('<section><div class="wrap"><div class="sec-head"><div class="eyebrow">Proof points</div>'
                               '<h2>%s findings that change the conversation</h2><p>%s</p></div><div class="proofs">%s</div></div></section>'
                               % (WORDS[len(cards)], lede_p, "".join(cards)))
    else:
        print("warning: no proof points in decisions.json; the section is omitted.", file=sys.stderr)
        P["proofs_section"] = ""

    # Why it matters
    adv = []
    lf, lfo = S["logic_flaws"], S["logic_flaws_csa_only"]
    adv.append(("Finds logic flaws", "%d of CSA&#39;s findings are broken access control, IDOR, or business-logic abuse%s. Pattern rules have nothing to match there."
                % (lf, (", and %d of those had no SAST result" % lfo) if lfo != lf else "")))
    if deeper:
        ex = next((x for x in csa if x["cat"] == "deeper" and x["note"]), None)
        adv.append(("Rates impact correctly", "On %s CSA identified the higher-impact issue%s."
                    % (plural(deeper, "shared code path"), (": " + esc(ex["note"].rstrip("."))) if ex else "")))
    else:
        adv.append(("Rates impact", "Where both tools flagged the same code, they named the same weakness."))
    big = S["biggest_consolidation"]
    if m > mf:
        adv.append(("Consolidates noise", "CSA turned %s into %s%s." % (
            plural(m, "overlapping SAST vulnerability", "overlapping SAST vulnerabilities"), plural(mf, "finding"),
            (", for example %s into one &ldquo;%s&rdquo; finding" % (vulns_of(big["vulns"], big["results"]), esc(big["title"])))
            if big and big["vulns"] > 1 else "")))
    else:
        adv.append(("One finding per risk", "Where both tools agree, the counts are close to one to one."))
    adv.append(("Explains and fixes", "%d%% of findings say who can exploit the weakness and what happens next, then give a concrete remediation plan."
                % S["fix_plan_pct"]))
    P["adv"] = "".join("<div><h3>%s</h3><p>%s</p></div>" % kv for kv in adv)
    P["ledger_heading"] = "All %s, matched against Snyk Code" % plural(n, "CSA finding")

    # Snyk Code only
    gnotes = D.get("sast_group_notes") or {}
    cards = []
    for g, cnt in S["sast_unmatched_groups"].items():
        rs = [r for r in unmatched if r["group"] == g]
        if g in gnotes:
            d = rich(gnotes[g])
        else:
            rules = {}
            for r in rs:
                rules[r["rule"]] = rules.get(r["rule"], 0) + 1
            files = sorted({r["file"].split("/")[-1] for r in rs})
            d = esc("; ".join("%s (%d)" % kv for kv in sorted(rules.items(), key=lambda kv: -kv[1])[:3])) + \
                ". In " + ", ".join("<code>%s</code>" % esc(f) for f in files[:3]) + (" and %d more files" % (len(files) - 3) if len(files) > 3 else "") + "."
        cards.append('<div><div class="c">%d</div><div class="t">%s</div><div class="d">%s</div></div>' % (cnt, esc(g), d))
    P["sonly"] = "".join(cards) or '<div><div class="t">None</div><div class="d">Every Snyk Code result on application code maps onto a CSA finding.</div></div>'
    sl = "%s had no CSA counterpart." % vulns_of(S["sast_unmatched"], S["sast_unmatched_results"]).replace(" ", " Snyk Code ", 1)
    if S["csa_blind_dirs"]:
        d0, c0 = next(iter(S["csa_blind_dirs"].items()))
        sl += " CSA reported nothing under <code>%s/</code>, where Snyk Code had %s." % (
            esc(d0), plural(c0, "unmatched vulnerability", "unmatched vulnerabilities"))
    if notes.get("sast_only"):
        sl += " " + rich(notes["sast_only"])
    sl += " Running both gives the fullest picture."
    P["sonly_lede"] = sl

    # Method
    dups = [x for x in csa if x["dups"]]
    excl = S["sast_excluded"]
    left = [
        "Inputs: the Code Scanning Agent&#39;s %s output (%s) and Snyk Code&#39;s SARIF output (%s)." % (
            {"cli-json": "JSON", "rest-api": "REST API", "sarif": "SARIF", "console": "console"}.get(S["csa_format"], esc(S["csa_format"])),
            plural(S["csa_raw"], "finding"), plural(S["sast_raw"], "raw result")),
        ("%s repeated %s (%s) and %s removed, leaving %d. Merged findings keep the higher severity." % (
            plural(S["csa_dups"], "CSA finding"), "another" if S["csa_dups"] == 1 else "others",
            esc(join_list([x["title"] for x in dups][:4])), "was" if S["csa_dups"] == 1 else "were", n))
        if S["csa_dups"] else "No CSA findings were duplicates.",
        "Each CSA finding was matched to Snyk Code results by file, line proximity (about &plusmn;10 lines) and weakness class. "
        "A script proposed the candidates and a model reviewed every match, so matching is heuristic plus review, not ground truth. "
        "&ldquo;Same code, CSA went deeper&rdquo; means both tools flagged the location but named different weaknesses.",
        grouping_sentence(S, prod_r, prod),
    ]
    csa_in_tests = sum(1 for x in csa if any(TEST_PATH.search(f) for f in x["files"]))
    right = ["Snyk Code levels map as error = High, warning = Medium, note = Low. Severities shown for CSA are CSA&#39;s own."]
    if excl:
        reasons = S["sast_excluded_by_reason"]
        parts = []
        both = reasons.get("test rule") and reasons.get("test path")
        if reasons.get("test rule"):
            parts.append(("%d from " % reasons["test rule"] if both else "") + "its <code>/test</code> rule variants")
        if reasons.get("test path"):
            parts.append(("%d " % reasons["test path"] if both else "") + "under test, spec or fixture paths")
        right.append("%s in test code (%s) %s excluded, leaving %d on application code. %s" % (
            plural(excl, "Snyk Code result"), join_list(parts), "was" if excl == 1 else "were", prod_r,
            "CSA reported nothing in test code." if not csa_in_tests else "%s touched test code." % plural(csa_in_tests, "CSA finding")))
    if iac:
        right.append("%s cover cloud or container configuration. Snyk Code does not scan those files, so they are shown separately, not counted as SAST misses." % plural(iac, "CSA finding"))
    for sc in D.get("spot_checks") or []:
        right.append("Spot check: " + rich(sc))
    for mn in D.get("method_notes") or []:
        right.append(rich(mn))
    P["method"] = "<ul>%s</ul><ul>%s</ul>" % ("".join("<li>%s</li>" % x for x in left), "".join("<li>%s</li>" % x for x in right))
    P["footer"] = "Source data: single scan of each tool, %s." % esc(a.date)

    data = {
        "stats": S,
        "csa": [{k: (scrub(v) if isinstance(v, str) else v) for k, v in x.items() if k in
                 ("key", "title", "sev", "cat", "cls", "files", "snyk", "snyk_vulns", "note", "desc", "fix", "exploit")} for x in csa],
        "snykUnmatched": [{"rule": r["rule"], "sev": r["sev"], "file": r["file"], "line": r["line"], "lines": r["lines"],
                           "instances": r["instances"], "group": r["group"]} for r in unmatched],
    }
    blob = json.dumps(data, ensure_ascii=False).replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    with open(TEMPLATE, encoding="utf-8") as fh:
        page = fh.read()
    for k, v in P.items():
        page = page.replace("{{%s}}" % k, v)
    left_over = re.findall(r"\{\{[a-zA-Z_]+\}\}", page)
    if left_over:
        die("template placeholders not filled: %s" % ", ".join(sorted(set(left_over))))
    page = page.replace("__DATA__", blob, 1)
    page = scrub(page)
    out = a.output or os.path.join(a.out, "csa-vs-sast.html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(page)
    print("wrote " + os.path.abspath(out))


if __name__ == "__main__":
    main()
