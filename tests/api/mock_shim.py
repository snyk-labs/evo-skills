#!/usr/bin/env python3
"""Mock of the Snyk REST Test API shim for testing api-scan.py offline.

Behaves like the documented endpoints: POST /tests -> 202 with a job id; GET /test_jobs/{id} -> 200 with
Retry-After while running, then 303 with a Location header; GET /tests/{id}/findings is paginated
with links.next. Usage: mock_shim.py <port>. Requires the header `Authorization: token test-token`.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

ORG = "00000000-0000-4000-8000-000000000001"
TARGET = "00000000-0000-4000-8000-0000000000aa"
JOB = "00000000-0000-4000-8000-0000000000bb"
TEST = "00000000-0000-4000-8000-0000000000cc"
CODE_JOB = "00000000-0000-4000-8000-0000000000dd"
CODE_TEST = "00000000-0000-4000-8000-0000000000ee"
POLLS = {JOB: 0, CODE_JOB: 0}
# post_body: the last CSA (rift) test body; code_body: the last Snyk Code (sast) test body.
SEEN = {"post_body": None, "code_body": None, "idempotency": None}


def finding(i, sev, title, path, line, cwe):
    return {"id": "f-%d" % i, "type": "findings", "attributes": {
        "component_key": "rift", "finding_type": "rift", "key": "f-%d" % i, "title": title,
        "description": "Body for %s.\n\n## Suggested fix\nFix number %d.\n\n## Exploit walkthrough\nStep %d." % (title, i, i),
        "locations": [{"file_path": path, "from_line": line, "to_line": line + 2, "type": "source"}],
        "problems": [{"id": cwe, "source": "cwe"}], "rating": {"severity": sev}}}


def sast_finding(i, sev, rule, title, path, line, cwe):
    """The shape the live Test API returns for a Snyk Code finding (finding_type sast)."""
    return {"id": "s-%d" % i, "type": "findings", "attributes": {
        "component_key": "Code analysis", "finding_type": "sast", "key": "UNDEFINED-s-%d" % i, "title": title,
        "description": "Unsanitized input flows into %s." % rule,
        "locations": [{"file_path": path, "from_line": line, "to_line": line, "from_column": 3, "to_column": 9, "type": "source"}],
        "problems": [{"id": rule, "name": rule.split("/")[-1], "source": "snyk_code_rule",
                      "default_configuration": {"severity": sev},
                      "short_description": {"markdown": title},
                      "properties": {"cwe": [cwe], "precision": "very-high", "tags": ["javascript"]}},
                     {"id": cwe, "source": "cwe"}],
        "rating": {"severity": sev}}}


CODE_FINDINGS = [sast_finding(1, "high", "javascript/Ssrf", "Server-Side Request Forgery (SSRF)", "src/routes/network.js", 12, "CWE-918"),
                 sast_finding(2, "medium", "javascript/HttpToHttps/test", "Cleartext Transmission", "test/helper.js", 13, "CWE-319")]

FINDINGS = [finding(1, "high", "Unauthenticated SSRF via /rest/proxy/image", "src/routes/network.js", 10, "CWE-918"),
            finding(2, "medium", "Order endpoints lack ownership checks (IDOR)", "src/routes/orders.js", 18, "CWE-639"),
            finding(3, "low", "Stored XSS sink in profile bio", "src/routes/profile.js", 9, "CWE-79")]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, doc, headers=None):
        body = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/vnd.api+json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authed(self):
        if self.headers.get("Authorization") != "token test-token":
            self.send(401, {"errors": [{"title": "Unauthorized"}]})
            return False
        return True

    def do_POST(self):
        if not self.authed():
            return
        u = urlsplit(self.path)
        if u.path == "/rest/orgs/%s/tests" % ORG:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            SEEN["idempotency"] = self.headers.get("Idempotency-Key")
            cfg = body["data"]["attributes"]["config"]["scan_config"]
            if len(cfg) != 1:
                return self.send(400, {"errors": [{"title": "a test runs one scanner"}]})
            sast = "sast" in cfg
            SEEN["code_body" if sast else "post_body"] = body
            job = CODE_JOB if sast else JOB
            POLLS[job] = 0
            self.send(202, {"data": {"id": job, "type": "test_jobs", "attributes": {"status": "pending"}}})
        else:
            self.send(404, {"errors": [{"title": "Not Found"}]})

    def do_GET(self):
        if not self.authed():
            return
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if q.get("version") != ["2024-10-15"]:
            return self.send(400, {"errors": [{"title": "missing version"}]})
        if u.path == "/rest/orgs/%s/targets" % ORG:
            def t(tid, name, private, integ_id, integ):
                return {"id": tid, "type": "target",
                        "attributes": {"display_name": name, "url": "https://github.com/" + name, "is_private": private},
                        "relationships": {"integration": {"data": {"id": integ_id, "type": "integration",
                                                                   "attributes": {"integration_type": integ}}}}}
            return self.send(200, {"data": [
                t(TARGET, "example-owner/mini-app", False, "00000000-0000-4000-8000-00000000i001", "github-enterprise"),
                t("00000000-0000-4000-8000-0000000000ab", "example-owner/other", True, "00000000-0000-4000-8000-00000000i002", "github"),
                # the same repository imported twice: plain github (no Snyk Code via API) and gitlab
                t("00000000-0000-4000-8000-0000000000ac", "example-owner/twice", False, "00000000-0000-4000-8000-00000000i002", "github"),
                t("00000000-0000-4000-8000-0000000000ad", "example-owner/twice", False, "00000000-0000-4000-8000-00000000i003", "gitlab")],
                "links": {}})
        for job, test in ((JOB, TEST), (CODE_JOB, CODE_TEST)):
            if u.path == "/rest/orgs/%s/test_jobs/%s" % (ORG, job):
                POLLS[job] += 1
                if POLLS[job] < 3:
                    return self.send(200, {"data": {"id": job, "type": "test_jobs", "attributes": {"status": "pending" if POLLS[job] == 1 else "started"}}}, {"Retry-After": "1"})
                return self.send(303, {"data": {"id": job, "type": "test_jobs", "attributes": {"status": "finished"},
                                                "relationships": {"test": {"data": {"id": test, "type": "tests"}}}}},
                                 {"Location": "/rest/orgs/%s/tests/%s?version=2024-10-15" % (ORG, test)})
        if u.path == "/rest/orgs/%s/tests/%s/findings" % (ORG, CODE_TEST):
            return self.send(200, {"data": CODE_FINDINGS, "links": {}, "meta": {"count": len(CODE_FINDINGS)}})
        if u.path == "/rest/orgs/%s/tests/%s/findings" % (ORG, TEST):
            limit = int(q.get("limit", ["10"])[0])
            start = int(q.get("starting_after", ["0"])[0])
            limit = min(limit, 2)  # force pagination
            page = FINDINGS[start:start + limit]
            links = {}
            if start + limit < len(FINDINGS):
                links["next"] = "/rest/orgs/%s/tests/%s/findings?version=2024-10-15&limit=%d&starting_after=%d" % (ORG, TEST, limit, start + limit)
            return self.send(200, {"data": page, "links": links, "meta": {"count": len(FINDINGS)}})
        if u.path == "/__seen":
            return self.send(200, SEEN)
        self.send(404, {"errors": [{"title": "Not Found"}]})


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
