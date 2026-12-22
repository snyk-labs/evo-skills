#!/usr/bin/env python3
"""Parse one Code Scanning Agent result and one Snyk Code SARIF file into a single finding shape.

Usage: normalize.py --csa <file> [--sast <snyk-code.sarif>] --out <dir> [--repo <checkout>]

Leave out --sast for a CSA-only report.

CSA input can be any of:
  * CLI JSON (`snyk rift test --experimental --json`): {"scan_id": ..., "findings": [{title, severity, ...}]}
  * REST findings (GET /rest/orgs/{org}/tests/{test}/findings, pages merged): {"data": [{"attributes": {...}}]}
  * SARIF (`--sarif`)
  * The plain console report (`N vulnerabilities found.` ... ` ✗ [HIGH] Title`)

Writes <out>/normalized.json. Prints a one-paragraph summary.
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (IAC_FILE, SARIF_LEVEL, TEST_PATH, TOOLING_PATH, die, dump_json, group_sast, load_json, norm_path, rest_code_to_sarif,
                    rule_class,
                    short_hash, text_class)


def split_sections(desc):
    """REST descriptions carry '## Suggested fix' and '## Exploit walkthrough' sections."""
    parts = re.split(r"\n\s*##\s+", "\n" + (desc or ""))
    body, fix, exploit = parts[0].strip(), "", ""
    for p in parts[1:]:
        head, _, rest = p.partition("\n")
        h = head.strip().lower()
        if "fix" in h or "remediat" in h:
            fix = rest.strip()
        elif "exploit" in h or "walkthrough" in h:
            exploit = rest.strip()
        else:
            body += "\n\n" + head.strip() + "\n" + rest.strip()
    return body, fix, exploit


def loc(file_path, from_line, to_line=None):
    f = norm_path(file_path)
    a = int(from_line) if from_line not in (None, "") else None
    b = int(to_line) if to_line not in (None, "") else a
    return {"file": f, "from": a, "to": b}


def csa_from_cli_json(doc):
    out = []
    for f in doc.get("findings") or []:
        desc, fix, exploit = split_sections(f.get("description", ""))
        out.append({
            "title": f.get("title") or "Untitled finding",
            "sev": (f.get("severity") or "unknown").lower(),
            "desc": desc, "fix": f.get("fix_plan") or f.get("fix") or fix, "exploit": exploit,
            "locations": [loc(l.get("file_path") or l.get("file"), l.get("from_line") or l.get("line"), l.get("to_line"))
                          for l in f.get("locations") or []],
            "cwes": [c for c in (f.get("cwe") or f.get("cwes") or []) if c] if isinstance(f.get("cwe") or f.get("cwes"), list) else [],
            "native_id": f.get("id") or f.get("key"),
        })
    return out


def csa_from_rest(doc):
    out = []
    for item in doc.get("data") or []:
        a = item.get("attributes") or {}
        desc, fix, exploit = split_sections(a.get("description", ""))
        out.append({
            "title": a.get("title") or "Untitled finding",
            "sev": ((a.get("rating") or {}).get("severity") or "unknown").lower(),
            "desc": desc, "fix": fix, "exploit": exploit,
            "locations": [loc(l.get("file_path"), l.get("from_line"), l.get("to_line")) for l in a.get("locations") or []],
            "cwes": [p.get("id") for p in a.get("problems") or [] if (p.get("source") == "cwe" or str(p.get("id", "")).startswith("CWE"))],
            "native_id": a.get("key") or item.get("id"),
        })
    return out


def csa_from_sarif(doc):
    out = []
    for run in doc.get("runs") or []:
        rules = {r.get("id"): r for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []}
        for r in run.get("results") or []:
            rule = rules.get(r.get("ruleId"), {})
            props = r.get("properties") or {}
            title = props.get("title") or (rule.get("shortDescription") or {}).get("text") or r.get("ruleId") or "Untitled finding"
            sev = (props.get("severity") or props.get("security-severity-label") or SARIF_LEVEL.get(r.get("level", "warning"), "medium")).lower()
            desc, fix, exploit = split_sections((r.get("message") or {}).get("text", ""))
            locs = []
            for l in r.get("locations") or []:
                pl = l.get("physicalLocation") or {}
                rg = pl.get("region") or {}
                locs.append(loc((pl.get("artifactLocation") or {}).get("uri"), rg.get("startLine"), rg.get("endLine")))
            fixes = " ".join(((x.get("description") or {}).get("text") or "") for x in r.get("fixes") or []).strip()
            out.append({"title": title, "sev": sev, "desc": desc, "fix": props.get("fix_plan") or fixes or fix, "exploit": exploit,
                        "locations": locs, "cwes": (rule.get("properties") or {}).get("cwe") or [], "native_id": r.get("ruleId")})
    return out


def csa_from_console(text):
    """Parse the plain `snyk rift test --experimental` report."""
    out, cur, mode = [], None, None
    scan_id = None
    for raw in text.splitlines():
        line = raw.rstrip()
        m = re.match(r"\s*Scan ID:\s*(\S+)", line)
        if m and cur is None:
            scan_id = m.group(1)
            continue
        m = re.match(r"\s*[✗x×]\s*\[(\w+)\]\s+(.*)", line)
        if m:
            cur = {"title": m.group(2).strip(), "sev": m.group(1).lower(), "desc": [], "fix": [], "exploit": "",
                   "locations": [], "cwes": [], "native_id": None}
            out.append(cur)
            mode = "head"
            continue
        if cur is None:
            continue
        s = line.strip()
        m = re.match(r"Finding ID:\s*(\S+)", s)
        if m and mode == "head":
            cur["native_id"] = m.group(1)
            continue
        m = re.match(r"Path:\s*(.+?),\s*line\s+(\d+)(?:\s+to\s+(\d+))?$", s)
        if m and mode == "head":
            cur["locations"].append(loc(m.group(1), m.group(2), m.group(3)))
            continue
        if s.startswith("Fix:"):
            mode = "fix"
            cur["fix"].append(s[4:].strip())
            continue
        if not s:
            if mode == "head":
                mode = "desc"
            elif mode in ("desc", "fix"):
                (cur["desc"] if mode == "desc" else cur["fix"]).append("\n")
            continue
        if mode in ("head", "desc"):
            mode = "desc"
            cur["desc"].append(s)
        elif mode == "fix":
            cur["fix"].append(s)

    def join(parts):
        text = " ".join(parts)
        text = re.sub(r"(\w)- (\w)", r"\1-\2", text)  # re-join words the console wrapped at a hyphen
        return re.sub(r"\s*\n\s*", "\n\n", text).strip()

    for f in out:
        f["desc"], f["fix"] = join(f["desc"]), join(f["fix"])
    return out, scan_id


def load_csa(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        import json
        doc = json.loads(text)
        if isinstance(doc, list):
            doc = {"findings": doc}
        if "runs" in doc:
            return csa_from_sarif(doc), "sarif", None
        if "data" in doc and isinstance(doc["data"], list):
            return csa_from_rest(doc), "rest-api", (doc.get("meta") or {}).get("test_id")
        if "findings" in doc:
            return csa_from_cli_json(doc), "cli-json", doc.get("scan_id") or doc.get("test_id")
        die("unrecognised CSA JSON in %s (expected findings, data or runs)" % path)
    findings, scan_id = csa_from_console(text)
    if not findings and "No vulnerabilities found" not in text:
        die("no findings parsed from console output %s; is it the CSA report?" % path)
    return findings, "console", scan_id


def flow_source(r):
    """The first step of the result's data flow (file, line), or None when SARIF has no codeFlows."""
    for cf in r.get("codeFlows") or []:
        for tf in cf.get("threadFlows") or []:
            for step in tf.get("locations") or []:
                pl = (step.get("location") or {}).get("physicalLocation") or {}
                f = norm_path((pl.get("artifactLocation") or {}).get("uri"))
                line = (pl.get("region") or {}).get("startLine")
                if f:
                    return "%s:%s" % (f, line)
    return None


def load_sast(path, repo):
    doc = load_json(path)
    if isinstance(doc.get("data"), list) and not doc.get("runs"):
        # REST findings of a Snyk Code test (api-code-findings.json): convert as api-scan.py does.
        doc = rest_code_to_sarif(doc["data"], (doc.get("meta") or {}).get("test_id"))
    run = (doc.get("runs") or [None])[0]
    if run is None:
        die("%s has no SARIF runs" % path)
    driver = (run.get("tool") or {}).get("driver") or {}
    rules = {r.get("id"): r for r in driver.get("rules") or []}
    results, seen, tooling = [], {}, 0
    for r in run.get("results") or []:
        rid = r.get("ruleId") or "unknown"
        rule = rules.get(rid, {})
        pl = ((r.get("locations") or [{}])[0]).get("physicalLocation") or {}
        f = norm_path((pl.get("artifactLocation") or {}).get("uri"))
        if TOOLING_PATH.search(f):
            tooling += 1   # an installed agent skill or tool config, not the project's code: never part of the report
            continue
        line = (pl.get("region") or {}).get("startLine")
        cwes = (rule.get("properties") or {}).get("cwe") or []
        excluded = None
        if rid.endswith("/test"):
            excluded = "test rule"
        elif TEST_PATH.search(f):
            excluded = "test path"
        key = "%s@%s:%s" % (rid, f, line)
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > 1:
            key += "#%d" % seen[key]
        results.append({
            "key": key, "rule_id": rid, "source": flow_source(r),
            "rule": (rule.get("shortDescription") or {}).get("text") or rule.get("name") or rid,
            "sev": SARIF_LEVEL.get(r.get("level") or (rule.get("defaultConfiguration") or {}).get("level", "warning"), "medium"),
            "file": f, "line": line, "msg": (r.get("message") or {}).get("text", ""),
            "cwes": cwes, "wclass": rule_class(rid, cwes), "excluded": excluded,
            "exists": (os.path.exists(os.path.join(repo, f)) if repo else None),
        })
    # Instances -> vulnerabilities, from the results alone (common.group_sast). Test code is grouped
    # apart so it never joins a vulnerability on application code.
    grouping = {}
    for part in ([r for r in results if not r["excluded"]], [r for r in results if r["excluded"]]):
        ids, folded = group_sast(part)
        for r in part:
            r["vuln"] = ids[r["key"]]
        if part and not part[0]["excluded"]:
            grouping = folded
    return {"source": os.path.basename(path), "tool_version": driver.get("semanticVersion") or driver.get("version"),
            "raw": len(results), "tooling_dropped": tooling, "results": results, "grouping": grouping,
            "flows": sum(1 for r in results if r["source"])}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csa", required=True)
    ap.add_argument("--sast", help="Snyk Code SARIF, or the REST findings of a Snyk Code test (api-code-findings.json); "
                                   "omit for a CSA-only report")
    ap.add_argument("--out", required=True)
    ap.add_argument("--repo", help="checkout the scans ran on, used to confirm locations")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    raw, fmt, scan_id = load_csa(a.csa)
    csa = []
    for i, f in enumerate(raw):
        first = f["locations"][0] if f["locations"] else {"file": "", "from": ""}
        f["key"] = "c" + short_hash(f["title"], first["file"], first["from"])
        f["idx"] = i
        f["files"] = sorted({l["file"] for l in f["locations"] if l["file"]})
        f["wclass"] = "iac" if f["files"] and all(IAC_FILE.search(x) for x in f["files"]) else (
            text_class(f["title"]) or rule_class("", f["cwes"]) or text_class(f["desc"]))
        if a.repo:
            f["missing_files"] = [x for x in f["files"] if not os.path.exists(os.path.join(a.repo, x))]
        csa.append(f)
    keys = [f["key"] for f in csa]
    for f in csa:
        if keys.count(f["key"]) > 1:
            f["key"] += "-%d" % f["idx"]

    if a.sast:
        sast = load_sast(a.sast, a.repo)
        sast["present"] = True
    else:
        sast = {"source": None, "tool_version": None, "raw": 0, "results": [], "present": False}
    out = {"csa": {"source": os.path.basename(a.csa), "format": fmt, "scan_id": scan_id, "raw": len(csa), "findings": csa},
           "sast": sast, "repo": os.path.abspath(a.repo) if a.repo else None}
    dump_json(out, os.path.join(a.out, "normalized.json"))
    excl = sum(1 for r in sast["results"] if r["excluded"])
    if sast["present"]:
        vulns = len({r["vuln"] for r in sast["results"] if not r["excluded"]})
        if sast.get("tooling_dropped"):
            print("Snyk Code: ignored %d results under agent tooling folders (.agents/, .claude/, ...), which are not project code." % sast["tooling_dropped"])
        print("CSA: %d findings (%s). Snyk Code: %d results, %d excluded as test code, %d on application code = "
              "%d vulnerabilities (%s)." % (len(csa), fmt, sast["raw"], excl, sast["raw"] - excl, vulns,
                                            ", ".join("%d %s" % (n, g) for g, n in sast["grouping"].items() if n) or "no repeats"))
        if not sast["flows"]:
            print("note: the Snyk Code input has no data flows (codeFlows), so results sharing a data source were not grouped.")
    else:
        print("CSA: %d findings (%s). No Snyk Code input: CSA-only report." % (len(csa), fmt))
    if a.repo:
        miss = sorted({m for f in csa for m in f.get("missing_files", [])})
        if miss:
            print("warning: CSA locations not found in the checkout: " + ", ".join(miss[:10]))


if __name__ == "__main__":
    main()
