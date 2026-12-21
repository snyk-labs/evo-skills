#!/usr/bin/env python3
"""Check a rendered report before anyone looks at it.

Usage: verify.py <report.html|report.md> [<out-dir>]

Checks: no internal project name, no unfilled placeholders, the inline script parses (node --check)
and runs under a DOM stub at desktop and phone width, and the table has one row per item: the ledger
(head-to-head page) matches stats.json, the risk register (findings page) matches issues.json.
Exits 1 on any failure. Visual checks (label collisions, overflow at 375px) still need a browser.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def verify_markdown(path, page, out_dir):
    """Markdown report: no internal name, no placeholders, no raw HTML, and one register row per item."""
    fails = []
    hits = sorted(set(re.findall(r"(?i)\brift\w*", page)))
    if hits:
        fails.append("internal name present: %s" % ", ".join(hits))
    if re.search(r"\{\{[a-zA-Z_]+\}\}|__DATA__", page):
        fails.append("unfilled placeholder")
    if re.search(r"<\s*(script|iframe|object|img|a|div|span|style)\b", page, re.I):
        fails.append("raw HTML tag in the Markdown")
    ipath = os.path.join(out_dir, "issues.json")
    if "## Risk register" in page and os.path.exists(ipath):
        want = json.load(open(ipath))["stats"]["issues"]
        rows = len(re.findall(r"^\| R-\d+ \|", page, re.M))
        if rows != want:
            fails.append("register has %d rows, issues.json has %d" % (rows, want))
    if fails:
        print("FAIL: " + path)
        for f in fails:
            print("  - " + f)
        sys.exit(1)
    print("ok: " + path)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    path = sys.argv[1]
    out_dir = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(path)
    page = open(path, encoding="utf-8").read()
    fails = []
    if path.endswith(".md"):
        return verify_markdown(path, page, out_dir)
    hits = sorted(set(re.findall(r"(?i)\brift\w*", page)))
    if hits:
        fails.append("internal name present: %s" % ", ".join(hits))
    if re.search(r"\{\{[a-zA-Z_]+\}\}|__DATA__", page):
        fails.append("unfilled placeholder")
    scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
    if len(scripts) != 1:
        fails.append("expected one inline script, found %d" % len(scripts))
    node = shutil.which("node")
    findings_page = 'id="register"' in page
    expected, what = None, None
    if findings_page and os.path.exists(os.path.join(out_dir, "issues.json")):
        expected, what = json.load(open(os.path.join(out_dir, "issues.json")))["stats"]["issues"], "distinct risks"
    elif not findings_page and os.path.exists(os.path.join(out_dir, "stats.json")):
        expected, what = json.load(open(os.path.join(out_dir, "stats.json")))["stats"]["csa_distinct"], "distinct CSA findings"
    if node and scripts:
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
            fh.write(scripts[0])
            js = fh.name
        r = subprocess.run([node, "--check", js], capture_output=True, text=True)
        if r.returncode:
            fails.append("node --check failed: " + r.stderr.strip()[:400])
        else:
            for width in (1200, 375):
                r = subprocess.run([node, os.path.join(HERE, "stub.cjs"), js, str(width)], capture_output=True, text=True)
                if r.returncode:
                    fails.append("script threw at %dpx: %s" % (width, r.stderr.strip()[:400]))
                    continue
                res = json.loads(r.stdout.strip().splitlines()[-1])
                print("stub %dpx: %s" % (width, res))
                if res["badAttrs"]:
                    fails.append("NaN/undefined in SVG attributes at %dpx" % width)
                if expected and not all(res["rects"].values()):
                    fails.append("a chart drew nothing at %dpx: %s" % (width, res["rects"]))
                if expected is not None and res["rows"] != expected:
                    fails.append("table rows %s != %s %s" % (res["rows"], what, expected))
        os.unlink(js)
    elif not node:
        print("warning: node not found; script checks skipped")
    if fails:
        for f in fails:
            print("FAIL " + f)
        sys.exit(1)
    print("ok: %s" % path)


if __name__ == "__main__":
    main()
