#!/usr/bin/env python3
"""Run a Code Scanning Agent or Snyk Code test on an imported SCM target through the Snyk REST Test API.

  region                           print the resolved Snyk region and API base (needs no token)
  orgs                             list the orgs the token can reach (id, slug, name)
  targets                          list the org's SCM targets (id, name, url)
  scan --target <id|name|url>      start a test, poll it, download the findings
       [--scanner csa|code]        csa (default): Code Scanning Agent; code: Snyk Code (SAST)
  findings --test <test-id>        download the findings of a test that already ran (takes --scanner)

Common options: --org <org-id> (default $SNYK_ORG_ID, then `snyk config get org`),
--out <dir> (default: a new folder under the temp directory), --snyk-bin <path> (used only to read the org or a stored token).

Credentials: $SNYK_TOKEN, else $SNYK_PAT, else the API token the CLI stored with
`snyk auth --auth-type=token`. The token is sent only in the Authorization header and is never
printed. Region: --region <code>, else $SNYK_REGION, else $SNYK_API_URL, else $SNYK_URL (an API or
web app URL), else $SNYK_API, else the CLI's endpoint (`snyk config get endpoint`). With none of
these the region is unknown and the script exits 2 rather than assume US-01. The base must be an
https Snyk API host (*.snyk.io or *.snykgov.io) or a loopback address for offline tests, and the
token is never sent to any other host, including absolute URLs returned in pagination links.

With --scanner csa, scan/findings write <out>/api-findings.json (raw REST pages merged) and
<out>/results.json in the CLI's {"findings": [...]} shape, so summarize-results.sh and the reports
read it as is. With --scanner code they write <out>/api-code-findings.json (raw) and
<out>/snyk-code.sarif, the SARIF that `snyk code test --sarif-file-output` writes, so the reports
need no API-specific path. A Snyk Code test needs the target's repository URL and SCM integration;
the integration must be one of SAST_INTEGRATIONS (a plain "github" integration is not supported).
Exit codes: 0 test completed (findings or clean), 1 failed, 2 bad usage or configuration.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import rest_code_to_sarif  # noqa: E402

VERSION = "2024-10-15"
UA = "evo-code-scanning-agent-skill"


def die(msg, code=1):
    print("error: " + msg, file=sys.stderr)
    sys.exit(code)


def log(msg):
    print(msg, file=sys.stderr)


def cli_config(snyk_bin, key):
    if not snyk_bin:
        return ""
    try:
        r = subprocess.run([snyk_bin, "config", "get", key], capture_output=True, text=True, timeout=30)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


REGIONS = {
    "SNYK-US-01": "https://api.snyk.io",
    "SNYK-US-02": "https://api.us.snyk.io",
    "SNYK-EU-01": "https://api.eu.snyk.io",
    "SNYK-AU-01": "https://api.au.snyk.io",
    "SNYK-GOV-01": "https://api.snykgov.io",
}


def region_api(code):
    c = code.strip().upper()
    if not c.startswith("SNYK-"):
        c = "SNYK-" + c
    c = {"SNYK-US": "SNYK-US-01", "SNYK-EU": "SNYK-EU-01", "SNYK-AU": "SNYK-AU-01", "SNYK-GOV": "SNYK-GOV-01"}.get(c, c)
    c = re.sub(r"^SNYK-([A-Z]+)(\d\d)$", r"SNYK-\1-\2", c)
    return REGIONS.get(c)


def normalize_base(url):
    u = re.sub(r"/(rest|v1|api)/*$", "", url.strip().rstrip("/"))
    return re.sub(r"^(https?://)app\.", r"\1api.", u)


def region_code(base):
    for code, url in REGIONS.items():
        if url == base:
            return code
    return "custom"


def resolve_region(cli_region, snyk_bin):
    """Return (api_base, source), or (None, None) when the region is not known."""
    code = cli_region or os.environ.get("SNYK_REGION")
    if code:
        base = region_api(code)
        if not base:
            die("unknown region %r (use one of %s)" % (code, ", ".join(REGIONS)), 2)
        return base, "region " + code
    for var in ("SNYK_API_URL", "SNYK_URL", "SNYK_API"):
        if os.environ.get(var):
            return normalize_base(os.environ[var]), var
    ep = cli_config(snyk_bin, "endpoint")
    if ep:
        return normalize_base(ep), "snyk config endpoint"
    return None, None


def allowed_base(base):
    parts = urllib.parse.urlsplit(base)
    host = (parts.hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1"):
        return parts.scheme in ("http", "https")
    return parts.scheme == "https" and (host.endswith(".snyk.io") or host.endswith(".snykgov.io"))


class Api:
    def __init__(self, base, token, org):
        self.base = base.rstrip("/")
        self.token = token
        self.org = org
        self.opener = urllib.request.build_opener(NoRedirect)

    def url(self, path, **params):
        if path.startswith("http"):
            u = path
            here, there = urllib.parse.urlsplit(self.base), urllib.parse.urlsplit(u)
            if (there.scheme, there.netloc) != (here.scheme, here.netloc):
                die("refusing to send the token to %s://%s, which is not the API host %s"
                    % (there.scheme, there.netloc, here.netloc))
        else:
            u = self.base + (path if path.startswith("/") else "/" + path)
        parts = urllib.parse.urlsplit(u)
        q = dict(urllib.parse.parse_qsl(parts.query))
        q.setdefault("version", VERSION)
        q.update({k: str(v) for k, v in params.items()})
        return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(q)))

    def request(self, method, path, body=None, headers=None, **params):
        h = {"Authorization": "token " + self.token, "Accept": "application/vnd.api+json", "User-Agent": UA}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/vnd.api+json"
        h.update(headers or {})
        req = urllib.request.Request(self.url(path, **params), data=data, headers=h, method=method)
        try:
            resp = self.opener.open(req, timeout=60)
            status, hdrs, raw = resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            status, hdrs, raw = e.code, e.headers, e.read()
        except urllib.error.URLError as e:
            die("cannot reach %s: %s" % (self.base, e.reason))
        try:
            doc = json.loads(raw) if raw else {}
        except ValueError:
            doc = {"raw": raw[:500].decode("utf-8", "replace")}
        return status, hdrs, doc

    def check(self, status, doc, what):
        if status in (401,):
            die("%s: 401 Unauthorized. The token is invalid, expired, or for another region (confirm the region; pass --region or set SNYK_API_URL)." % what)
        if status == 403:
            die("%s: 403 Forbidden. The org may lack the entitlement for this scanner (evoCodeScanningAgent for CSA; Snyk Code for SAST), or the token lacks access to org %s. %s"
                % (what, self.org, errors_text(doc)))
        if status == 404:
            die("%s: 404 Not Found. Check the org id and the target or test id. %s" % (what, errors_text(doc)))
        if status >= 400:
            die("%s: HTTP %d. %s" % (what, status, errors_text(doc)))


def errors_text(doc):
    errs = doc.get("errors") if isinstance(doc, dict) else None
    if not errs:
        return ""
    return "; ".join("%s%s" % (e.get("title") or "", (": " + e["detail"]) if e.get("detail") else "") for e in errs)[:400]


def paged(api, path, what, **params):
    items, nxt, pages = [], path, 0
    while nxt:
        status, _, doc = api.request("GET", nxt, **(params if pages == 0 else {}))
        api.check(status, doc, what)
        items.extend(doc.get("data") or [])
        nxt = (doc.get("links") or {}).get("next")
        pages += 1
        if pages > 200:
            die("%s: more than 200 pages; stopping" % what)
    return items


def list_orgs(api):
    out = []
    for o in paged(api, "/rest/orgs", "list orgs", limit=100):
        a = o.get("attributes") or {}
        out.append({"id": o.get("id"), "slug": a.get("slug"), "name": a.get("name"), "group_id": a.get("group_id")})
    return out


# SCM integration types the Test API can run Snyk Code (SAST) against.
SAST_INTEGRATIONS = ("github-cloud-app", "github-enterprise", "github-server-app", "gitlab", "azure-repos",
                     "bitbucket-cloud", "bitbucket-connect-app", "bitbucket-server")


def list_targets(api):
    out = []
    for t in paged(api, "/rest/orgs/%s/targets" % api.org, "list targets", limit=100):
        a = t.get("attributes") or {}
        integ = ((t.get("relationships") or {}).get("integration") or {}).get("data") or {}
        out.append({"id": t.get("id"), "name": a.get("display_name"), "url": a.get("url"),
                    "private": a.get("is_private"), "integration_id": integ.get("id"),
                    "integration": (integ.get("attributes") or {}).get("integration_type")})
    return out


def resolve_target(api, want, need_info=False):
    """Return (target_id, target_info). info is None for a bare id unless need_info is set."""
    is_id = re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", want, re.I)
    if is_id and not need_info:
        return want, None
    w = want.lower().rstrip("/").removesuffix(".git")
    targets = list_targets(api)
    if is_id:
        hits = [t for t in targets if (t["id"] or "").lower() == w]
        if not hits:
            die("no target with id %s in org %s; list them with `api-scan.py targets`" % (want, api.org), 2)
        return hits[0]["id"], sast_sibling(targets, hits[0])
    hits = [t for t in targets if w in ((t["name"] or "").lower(), (t["url"] or "").lower().rstrip("/"))]
    if not hits:
        hits = [t for t in targets if (t["name"] or "").lower().endswith("/" + w)]
    if len(hits) > 1 and need_info:
        sast = [t for t in hits if t["integration"] in SAST_INTEGRATIONS]
        hits = sast if len(sast) == 1 else hits
    if len(hits) != 1:
        names = ", ".join("%s (%s, %s)" % (t["name"] or "?", t["id"], t["integration"] or "no integration")
                          if hits else (t["name"] or t["id"]) for t in (hits or targets)[:15])
        die("%s target%s match %r: %s" % ("no" if not hits else len(hits), "" if len(hits) == 1 else "s", want, names), 2)
    return hits[0]["id"], (sast_sibling(targets, hits[0]) if need_info else hits[0])


def sast_sibling(targets, t):
    """The same repository is often imported twice: once through a plain "github" integration, which
    Snyk Code over the API does not support, and once through a supported one. Use the supported one."""
    if t["integration"] in SAST_INTEGRATIONS or not t["url"]:
        return t
    url = t["url"].lower().rstrip("/").removesuffix(".git")
    alt = [o for o in targets if o["integration"] in SAST_INTEGRATIONS
           and (o["url"] or "").lower().rstrip("/").removesuffix(".git") == url]
    if alt:
        log("target %s uses the %r integration; Snyk Code runs on target %s (%s integration) for the same repository"
            % (t["id"], t["integration"], alt[0]["id"], alt[0]["integration"]))
        return alt[0]
    return t


def csa_body(target_id, branch, focus):
    rift = {"focus": focus} if focus else {}
    return {"data": {"type": "tests", "attributes": {
        "resources": [{"type": "base", "resource": {"type": "snyk_ref", "reference_type": "target",
                                                    "ref_id": target_id, "scm_context": {"branch": branch}}}],
        "config": {"scan_config": {"rift": rift}}}}}


def code_body(info, branch):
    """Snyk Code (SAST) names the repository by URL and SCM integration, not by target id."""
    integ = info.get("integration")
    if not info.get("integration_id") or not info.get("url"):
        die("target %s has no repository URL or SCM integration, which a Snyk Code test needs" % (info.get("name") or info["id"]), 2)
    if integ and integ not in SAST_INTEGRATIONS:
        die("target %s uses the %r integration, which the Test API cannot run Snyk Code against (supported: %s). "
            "Import the repository through a supported integration, or run Snyk Code on a local checkout."
            % (info.get("name") or info["id"], integ, ", ".join(SAST_INTEGRATIONS)), 2)
    return {"data": {"type": "tests", "attributes": {
        "resources": [{"type": "base", "resource": {"type": "scm", "repo_url": info["url"],
                                                    "integration_id": info["integration_id"], "ref": branch}}],
        "config": {"scan_config": {"sast": {}}}}}}


def start_test(api, body):
    status, _, doc = api.request("POST", "/rest/orgs/%s/tests" % api.org, body, {"Idempotency-Key": str(uuid.uuid4())})
    api.check(status, doc, "start test")
    job = (doc.get("data") or {}).get("id")
    if not job:
        die("start test: no job id in the response (HTTP %d)" % status)
    return job


def test_id_from(doc):
    rel = ((doc.get("data") or {}).get("relationships") or {}).get("test") or {}
    return (rel.get("data") or {}).get("id")


def poll(api, job, timeout, interval):
    t0, last = time.time(), None
    while True:
        status, hdrs, doc = api.request("GET", "/rest/orgs/%s/test_jobs/%s" % (api.org, job))
        if status == 303:
            tid = test_id_from(doc)
            loc = hdrs.get("Location") or ""
            if not tid:
                m = re.search(r"/tests/([0-9a-f-]{36})", loc)
                tid = m.group(1) if m else None
            if not tid and loc:
                s2, _, d2 = api.request("GET", loc)
                api.check(s2, d2, "read test")
                tid = (d2.get("data") or {}).get("id")
            if not tid:
                die("job %s finished but no test id was returned" % job)
            return tid
        api.check(status, doc, "poll job")
        st = ((doc.get("data") or {}).get("attributes") or {}).get("status", "unknown")
        tid = test_id_from(doc)
        if st in ("finished", "completed", "complete", "succeeded") and tid:
            return tid
        if st in ("errored", "error", "failed", "cancelled", "canceled"):
            die("job %s ended with status %s. %s" % (job, st, errors_text(doc)))
        if st != last:
            log("job %s: %s (%ds)" % (job, st, time.time() - t0))
            last = st
        if time.time() - t0 > timeout:
            die("job %s still %s after %ds; rerun with `findings --test` once it completes, or raise --timeout" % (job, st, timeout))
        try:
            wait = int(hdrs.get("Retry-After") or interval)
        except ValueError:
            wait = interval
        time.sleep(max(2, min(wait, 60)))


def to_cli_shape(items, test_id):
    findings = []
    for it in items:
        a = it.get("attributes") or {}
        desc = a.get("description") or ""
        fix = ""
        m = re.search(r"\n\s*##\s+Suggested fix\s*\n(.*?)(?=\n\s*##\s|\Z)", desc, re.S | re.I)
        if m:
            fix = m.group(1).strip()
        findings.append({
            "id": a.get("key") or it.get("id"),
            "title": a.get("title"),
            "severity": (a.get("rating") or {}).get("severity"),
            "description": desc,
            "fix_plan": fix,
            "cwe": [p.get("id") for p in a.get("problems") or [] if str(p.get("id", "")).upper().startswith("CWE")],
            "locations": [{k: l.get(k) for k in ("file_path", "from_line", "to_line") if l.get(k) is not None}
                          for l in a.get("locations") or []],
        })
    return {"test_id": test_id, "source": "rest-api", "findings": findings}


# scanner -> (raw findings file, converted file)
OUTPUTS = {"csa": ("api-findings.json", "results.json"), "code": ("api-code-findings.json", "snyk-code.sarif")}


def save_findings(api, test_id, out, scanner="csa"):
    items = paged(api, "/rest/orgs/%s/tests/%s/findings" % (api.org, test_id), "list findings", limit=100)
    raw, conv = OUTPUTS[scanner]
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, raw), "w", encoding="utf-8") as fh:
        json.dump({"data": items, "meta": {"test_id": test_id, "org_id": api.org, "count": len(items)}}, fh, indent=1)
    with open(os.path.join(out, conv), "w", encoding="utf-8") as fh:
        json.dump(to_cli_shape(items, test_id) if scanner == "csa" else rest_code_to_sarif(items, test_id), fh, indent=1)
    print("test %s: %d findings -> %s" % (test_id, len(items), os.path.join(out, conv)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["region", "orgs", "targets", "scan", "findings"])
    ap.add_argument("--region", help="Snyk region: " + ", ".join(REGIONS))
    ap.add_argument("--org")
    ap.add_argument("--target", help="target id, display name (owner/repo) or repository URL")
    ap.add_argument("--scanner", choices=["csa", "code"], default="csa",
                    help="csa: Code Scanning Agent (default); code: Snyk Code (SAST)")
    ap.add_argument("--branch", default="main")
    ap.add_argument("--focus", choices=["default", "all"])
    ap.add_argument("--test")
    ap.add_argument("--out", default=None)
    ap.add_argument("--timeout", type=int, default=3600, help="seconds to wait for the job (default 3600)")
    ap.add_argument("--interval", type=int, default=15)
    ap.add_argument("--snyk-bin")
    ap.add_argument("--json", action="store_true", help="orgs, targets: print JSON")
    a = ap.parse_args()
    if not a.out:
        import tempfile
        a.out = tempfile.mkdtemp(prefix="snyk-evo-", dir=os.environ.get("TMPDIR") or None)
        print("out-dir: %s" % a.out, file=sys.stderr)

    base, source = resolve_region(a.region, a.snyk_bin)
    if a.command == "region":
        if not base:
            print("region: unknown (no --region, SNYK_REGION, SNYK_API_URL, SNYK_URL, SNYK_API or CLI endpoint). "
                  "Confirm the region with the user.")
            sys.exit(3)
        print("region: %s (source: %s)\napi endpoint: %s" % (region_code(base), source, base))
        return
    if not base:
        die("the Snyk region is unknown. Confirm it with the user, then pass --region (%s) or set SNYK_API_URL."
            % ", ".join(REGIONS), 2)
    token = os.environ.get("SNYK_TOKEN") or os.environ.get("SNYK_PAT") or cli_config(a.snyk_bin, "api")
    if not token:
        die("no token: set SNYK_TOKEN (a personal or service account token), or run `snyk auth --auth-type=token` to create and store one. See SKILL.md, \"Generating an API token\".", 2)
    if not allowed_base(base):
        die("API base %s is not a Snyk API host (https://api.snyk.io, https://api.<region>.snyk.io or "
            "https://api.snykgov.io); refusing to send the token there" % base, 2)
    if a.command == "orgs":
        os_ = list_orgs(Api(base, token, ""))
        if a.json:
            print(json.dumps(os_, indent=1))
        else:
            for o in os_:
                print("%s  %-30s %s" % (o["id"], o["slug"] or "", o["name"] or ""))
            if not os_:
                print("the token can reach no orgs")
        return
    org = a.org or os.environ.get("SNYK_ORG_ID") or cli_config(a.snyk_bin, "org")
    if not org:
        die("no org: pass --org <org-id> or set SNYK_ORG_ID", 2)
    api = Api(base, token, org)

    if a.command == "targets":
        ts = list_targets(api)
        if a.json:
            print(json.dumps(ts, indent=1))
        else:
            for t in ts:
                code = "" if (t["integration"] or "") in SAST_INTEGRATIONS else "  (no Snyk Code via API: %s)" % (t["integration"] or "no integration")
                print("%s  %-45s %s%s%s" % (t["id"], t["name"], t["url"] or "", "  (private)" if t["private"] else "", code))
            if not ts:
                print("no SCM targets in org %s" % org)
        return
    if a.command == "findings":
        if not a.test:
            die("findings needs --test <test-id>", 2)
        save_findings(api, a.test, a.out, a.scanner)
        return
    if not a.target:
        die("scan needs --target <id|owner/repo|url>; list them with `api-scan.py targets`", 2)
    code = a.scanner == "code"
    tid, info = resolve_target(api, a.target, need_info=code)
    if code:
        tid = info["id"]
    name = "Snyk Code" if code else "Code Scanning Agent"
    log("%s: target %s%s, branch %s" % (name, tid, (" (%s)" % info["name"]) if info else "", a.branch))
    body = code_body(info, a.branch) if code else csa_body(tid, a.branch, a.focus)
    os.makedirs(a.out, exist_ok=True)
    for stale in OUTPUTS[a.scanner]:
        try:
            os.remove(os.path.join(a.out, stale))
        except FileNotFoundError:
            pass
    job = start_test(api, body)
    log("%s job %s started" % (name, job))
    with open(os.path.join(a.out, "api-code-job.json" if code else "api-job.json"), "w", encoding="utf-8") as fh:
        json.dump({"job_id": job, "target_id": tid, "branch": a.branch, "org_id": org, "scanner": a.scanner}, fh)
    test_id = poll(api, job, a.timeout, a.interval)
    log("%s job %s finished: test %s" % (name, job, test_id))
    save_findings(api, test_id, a.out, a.scanner)


if __name__ == "__main__":
    main()
