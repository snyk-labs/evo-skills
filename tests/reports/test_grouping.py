#!/usr/bin/env python3
"""Offline test of how Snyk Code results are grouped into vulnerabilities (common.group_sast) and of the
REST-to-SARIF conversion that carries the data flows the grouping needs. Usage: python3 test_grouping.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "skills", "evo-code-scanning-agent", "scripts"))
from common import group_sast, rest_code_to_sarif  # noqa: E402


def r(rule, file, line, wclass, source=None):
    return {"key": "%s@%s:%s" % (rule, file, line), "rule_id": "javascript/" + rule, "file": file, "line": line,
            "wclass": wclass, "source": source}


results = [
    r("NoSqli", "routes/like.js", 15, "nosqli"), r("NoSqli", "routes/like.js", 35, "nosqli"),     # 1 same file
    r("XSS", "app/about.ts", 81, "xss", "svc/feedback.ts:22"),                                    # 2 same source
    r("XSS", "app/admin.ts", 68, "xss", "svc/feedback.ts:22"),
    r("XSS", "app/track.ts", 42, "xss", "svc/track.ts:23"),                                       #   other source
    r("PT", "routes/upload.js", 49, "path"), r("ZipSlip", "routes/upload.js", 49, "path"),        # 3 same line
    r("InsecureHash", "lib/x.js", 21, "crypto"), r("Sqli", "lib/x.js", 21, "sqli"),               #   unrelated
    r("NoRateLimitingForExpensiveWebOperation", "routes/a.js", 11, "dos"),                        # 4 app-wide
    r("NoRateLimitingForExpensiveWebOperation", "routes/b.js", 10, "dos"),
    r("PT", "routes/keyServer.js", 13, "path"), r("PT", "routes/logServer.js", 13, "path"),       #   distinct
]
ids, folded = group_sast(results)
v = {k.split("@")[0].split("/")[-1] + "@" + k.split("@")[1]: i for k, i in ids.items()}
same = lambda a, b: v[a] == v[b]
assert same("NoSqli@routes/like.js:15", "NoSqli@routes/like.js:35")
assert same("XSS@app/about.ts:81", "XSS@app/admin.ts:68") and not same("XSS@app/about.ts:81", "XSS@app/track.ts:42")
assert same("PT@routes/upload.js:49", "ZipSlip@routes/upload.js:49")
assert not same("InsecureHash@lib/x.js:21", "Sqli@lib/x.js:21"), "different weakness families on one line stay apart"
assert same("NoRateLimitingForExpensiveWebOperation@routes/a.js:11", "NoRateLimitingForExpensiveWebOperation@routes/b.js:10")
assert not same("PT@routes/keyServer.js:13", "PT@routes/logServer.js:13"), "same rule in different files stays apart"
assert folded == {"same rule, same file": 1, "same rule, same data source": 1, "same line, related rules": 1, "app-wide setting": 1}, folded
assert len(results) - sum(folded.values()) == len(set(ids.values()))
print("group_sast ok")

item = {"id": "s1", "attributes": {"title": "XSS", "key": "k1", "rating": {"severity": "high"},
        "locations": [{"file_path": "app/about.ts", "from_line": 81, "to_line": 81}],
        "problems": [{"id": "javascript/XSS", "source": "snyk_code_rule"}, {"id": "CWE-79", "source": "cwe"}],
        "evidence": [{"source": "execution_flow", "flow": [{"file_path": "svc/feedback.ts", "from_line": 22, "to_line": 22},
                                                           {"file_path": "app/about.ts", "from_line": 81, "to_line": 81}]}]}}
res = rest_code_to_sarif([item], "t")["runs"][0]["results"][0]
first = res["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]["physicalLocation"]
assert first == {"artifactLocation": {"uri": "svc/feedback.ts"}, "region": {"startLine": 22, "endLine": 22}}, first
print("REST evidence -> SARIF codeFlows ok")
print("PASS")
