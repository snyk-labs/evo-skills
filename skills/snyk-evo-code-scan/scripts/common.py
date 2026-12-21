"""Shared helpers for the CSA vs SAST report scripts. Standard library only."""
import hashlib
import json
import os
import re
import sys

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SARIF_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "low"}

# Display risk categories for CSA findings.
RISK = {
    "authz": "Broken access control",
    "authn": "Authentication",
    "csrf": "Authentication",
    "logic": "Business logic",
    "dos": "Business logic",
    "code": "Code execution",
    "deser": "Code execution",
    "secret": "Crypto & secrets",
    "crypto": "Crypto & secrets",
    "leak": "Data exposure",
    "iac": "Cloud & container config",
    "config": "Security misconfiguration",
}
INJECTION_LIKE = {"xss", "sqli", "nosqli", "cmdi", "path", "ssrf", "redirect", "xxe", "proto", "input", "upload"}
RISK_CATEGORIES = [
    "Broken access control", "Authentication", "Business logic", "Injection & input handling",
    "Code execution", "Crypto & secrets", "Data exposure", "Security misconfiguration", "Cloud & container config", "Other",
]


def risk_category(wclass):
    if wclass in RISK:
        return RISK[wclass]
    if wclass in INJECTION_LIKE:
        return "Injection & input handling"
    return "Other"


# Families decide whether two weakness classes describe "the same flaw".
FAMILY = {
    "sqli": "inj", "nosqli": "inj", "cmdi": "inj", "code": "inj",
    "path": "path", "upload": "path",
    "secret": "crypto", "crypto": "crypto",
    "authn": "auth", "csrf": "auth",
}


def same_family(a, b):
    if not a or not b:
        return False
    return a == b or (FAMILY.get(a, a) == FAMILY.get(b, b))


CWE_CLASS = {
    79: "xss", 80: "xss", 89: "sqli", 943: "nosqli", 77: "cmdi", 78: "cmdi",
    94: "code", 95: "code", 1336: "code", 913: "code", 502: "deser",
    22: "path", 23: "path", 29: "path", 73: "path", 434: "upload",
    918: "ssrf", 601: "redirect", 611: "xxe", 776: "xxe", 1321: "proto", 915: "authz",
    327: "crypto", 328: "crypto", 326: "crypto", 916: "crypto", 759: "crypto", 760: "crypto", 330: "crypto",
    798: "secret", 259: "secret", 321: "secret", 547: "secret",
    287: "authn", 306: "authn", 288: "authn", 290: "authn", 307: "authn", 384: "authn", 613: "authn",
    345: "authn", 347: "authn", 620: "authn", 640: "authn", 521: "authn",
    284: "authz", 285: "authz", 639: "authz", 862: "authz", 863: "authz", 269: "authz", 266: "authz",
    352: "csrf", 400: "dos", 770: "dos", 1333: "dos", 799: "dos",
    200: "leak", 209: "leak", 532: "leak", 497: "leak", 538: "leak", 319: "crypto",
    840: "logic", 841: "logic", 362: "logic", 367: "logic", 20: "input", 1287: "input",
}

# Snyk Code rule-id keywords (checked against the part after the language prefix).
RULE_CLASS = [
    (r"domxss|xss", "xss"), (r"nosqli", "nosqli"), (r"sqli", "sqli"), (r"commandinjection|cmdi", "cmdi"),
    (r"codeinjection|eval", "code"), (r"zipslip|^pt$|pathtraversal", "path"), (r"ssrf", "ssrf"),
    (r"^or$|openredirect", "redirect"), (r"xxe", "xxe"), (r"deseriali", "deser"), (r"prototype", "proto"),
    (r"hash|crypto|cipher|random", "crypto"), (r"hardcoded|secret|password", "secret"),
    (r"csurf|csrf", "csrf"), (r"ratelimit|redos|dos", "dos"), (r"leak|stacktrace", "leak"),
    (r"uncheckedtype|validation", "input"), (r"debug|cors|helmet|xpowered|cookie", "config"), (r"cleartext|http", "crypto"),
]

# Keyword classifier for CSA text. Order matters: the first match wins.
TEXT_CLASS = [
    (r"\bxss\b|cross[- ]site scripting", "xss"),
    (r"no-?sql|\$where|mongo(db)? (query|injection)", "nosqli"),
    (r"sql injection|\bsqli\b", "sqli"),
    (r"command injection|os command|shell injection", "cmdi"),
    (r"debug(ger)? (mode|enabled|is on)|debug=true|werkzeug debugger|verbose errors|permissive cors|missing security headers", "config"),
    (r"remote code execution|\brce\b|code execution|code injection|\beval\b|template injection|\bssti\b|sandbox escape", "code"),
    (r"deseriali", "deser"),
    (r"path traversal|directory traversal|zip ?slip|arbitrary file (read|write)|null[- ]byte", "path"),
    (r"\bssrf\b|server[- ]side request forgery", "ssrf"),
    (r"open redirect", "redirect"),
    (r"\bxxe\b|external entit", "xxe"),
    (r"prototype pollution", "proto"),
    (r"mass assignment|\bidor\b|insecure direct object|ownership|access control|authori[sz]|privilege|role check|"
     r"admin (route|endpoint)|any user'?s|other (users|customers)'?", "authz"),
    (r"\bcsrf\b|cross[- ]site request forgery", "csrf"),
    (r"hard-?coded|default (admin )?(credential|password|account)|seeded .*password|\bsecret\b", "secret"),
    (r"\bmd5\b|sha-?1\b|weak (password )?hash|pbkdf2|\bsalt\b|weak (crypto|cipher)|insecure random", "crypto"),
    (r"plain ?text (card|password|storage)|stored in plain ?text|unencrypted", "leak"),
    (r"authenticat|\blogin\b|password change|current password|\bjwt\b|token forg|session|password reset|\b2fa\b|totp|oauth|brute[- ]force", "authn"),
    (r"denial of service|\bdos\b|memory exhaustion|redos|rate limit|unbounded", "dos"),
    (r"race condition|negative (quantity|amount|price)|business logic|coupon|wallet|quantity|discount|free of charge", "logic"),
    (r"leak|exposure|disclos|exposes|sensitive data", "leak"),
    (r"dockerfile|kubernetes|terraform|helm chart|container image|github actions|ci pipeline", "iac"),
]

IAC_FILE = re.compile(r"(^|/)(dockerfile[^/]*|docker-compose[^/]*\.ya?ml|[^/]+\.tf|[^/]+\.tfvars|chart\.yaml|values\.yaml|"
                      r"\.github/workflows/[^/]+|k8s/[^/]+|kubernetes/[^/]+|[^/]*\.dockerfile)$", re.I)
# Files that belong to the agent's own tooling (installed skills, agent config) or to the scan itself, not to the project.
# Snyk Code scans every file in the checkout, so skills installed under .agents/ or .claude/ would otherwise show up as findings.
TOOLING_PATH = re.compile(r"(^|/)(\.agents|\.claude|\.cursor|\.codex|\.gemini|\.windsurf|\.opencode|\.snyk-evo|node_modules)(/|$)")
TEST_PATH = re.compile(r"(^|/)(test|tests|spec|specs|__tests__|__mocks__|fixtures?|e2e|cypress|testdata)(/|$)|"
                       r"\.(spec|test)\.[a-z0-9]+$|_test\.[a-z0-9]+$", re.I)


def text_class(*texts):
    for t in texts:
        low = (t or "").lower()
        for pat, cls in TEXT_CLASS:
            if re.search(pat, low):
                return cls
    return None


def rule_class(rule_id, cwes):
    for c in cwes or []:
        n = cwe_num(c)
        if n in CWE_CLASS:
            return CWE_CLASS[n]
    tail = (rule_id or "").split("/")[-2 if (rule_id or "").endswith("/test") else -1].lower()
    for pat, cls in RULE_CLASS:
        if re.search(pat, tail):
            return cls
    return None


def cwe_num(s):
    m = re.search(r"(\d+)", str(s))
    return int(m.group(1)) if m else None


def norm_path(p):
    p = (p or "").replace("\\", "/")
    p = re.sub(r"^file://", "", p)
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/") if not os.path.isabs(p) else p


def short_hash(*parts):
    return hashlib.sha1("|".join(str(x) for x in parts).encode()).hexdigest()[:7]


def sast_vuln_id(rule_id, file):
    """Fallback vulnerability id (same rule, same file) for results normalized before group_sast."""
    return "v" + short_hash(rule_id, file)


# Snyk Code rules whose fix is one application-wide setting or middleware, not a change at each place
# they are reported: add a rate limiter, enable CSRF protection, set security headers, redirect to
# HTTPS. All their results in one project are one vulnerability. Matched on the rule name (the part
# after the language), so it holds across languages.
APP_WIDE_RULE = re.compile(r"(^|/)(NoRateLimiting\w*|UseCsurf\w*|\w*Csrf\w*|\w*CSRF\w*|DisablePoweredBy|"
                           r"UseHelmet\w*|\w*Helmet\w*|HttpToHttps)$")

# Why results were folded into one vulnerability, in the order the rules are applied.
GROUP_REASONS = ("same rule, same file", "same rule, same data source", "same line, related rules", "app-wide setting")


def group_sast(results):
    """Group Snyk Code results into vulnerabilities from the results alone (no code needed).

    Snyk Code reports every instance of a weakness (each source-to-sink path) separately; CSA reports
    a vulnerability once with all its locations. Results are joined when:
      1. same rule, same file: instances of one rule in one file;
      2. same rule, same data source: flows that start at the same source line in another file, e.g.
         one unsanitized service response rendered by several components (needs codeFlows);
      3. same line, related rules: two rules flag the same line for the same weakness family, e.g.
         ZipSlip and PT on one write, or two hardcoded-secret rules on one constant;
      4. app-wide setting: every result of an APP_WIDE_RULE in the project (one fix for all).
    Returns ({result key: vulnerability id}, {reason: results folded away by it}); the counts add up
    to len(results) - number of vulnerabilities."""
    parent = {r["key"]: r["key"] for r in results}

    def find(k):
        while parent[k] != k:
            parent[k] = parent[parent[k]]
            k = parent[k]
        return k

    folded = {g: 0 for g in GROUP_REASONS}

    def join(keys, reason):
        keys = list(keys)
        for k in keys[1:]:
            a, b = find(keys[0]), find(k)
            if a != b:
                parent[max(a, b)] = min(a, b)
                folded[reason] += 1

    def by(fn):
        groups = {}
        for r in results:
            v = fn(r)
            if v is not None:
                groups.setdefault(v, []).append(r["key"])
        return groups.values()

    for g in by(lambda r: (r["rule_id"], r["file"])):
        join(g, GROUP_REASONS[0])
    for g in by(lambda r: (r["rule_id"], r["source"]) if r.get("source") else None):
        join(g, GROUP_REASONS[1])
    for g in by(lambda r: (r["file"], r["line"]) if r["line"] is not None else None):
        rs = [x for x in results if x["key"] in set(g)]
        for x in rs:
            same = [y["key"] for y in rs if y["rule_id"] != x["rule_id"] and same_family(x["wclass"], y["wclass"])]
            if same:
                join([x["key"]] + same, GROUP_REASONS[2])
    for g in by(lambda r: r["rule_id"] if APP_WIDE_RULE.search(r["rule_id"].removesuffix("/test")) else None):
        join(g, GROUP_REASONS[3])

    members = {}
    for r in results:
        members.setdefault(find(r["key"]), []).append(r["key"])
    vid = {root: "v" + short_hash(*sorted(ks)) for root, ks in members.items()}
    return {r["key"]: vid[find(r["key"])] for r in results}, folded


SARIF_FROM_SEV = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def code_rule(a):
    """The finding's Snyk Code rule (problems[].source == "snyk_code_rule"), e.g. javascript/Sqli."""
    for p in a.get("problems") or []:
        if (p.get("source") or "").lower() == "snyk_code_rule" and p.get("id"):
            return p
    for p in a.get("problems") or []:
        if p.get("id") and (p.get("source") or "").lower() not in ("cwe", "owasp", "capec"):
            return p
    return {"id": a.get("title") or "unknown"}


def rest_code_to_sarif(items, test_id):
    """The SARIF shape `snyk code test --sarif-file-output` writes, as far as the reports read it."""
    rules, results = {}, []
    for it in items:
        a = it.get("attributes") or {}
        rule = code_rule(a)
        rid = rule["id"]
        sev = ((a.get("rating") or {}).get("severity") or "medium").lower()
        cwes = (rule.get("properties") or {}).get("cwe") or \
            [p.get("id") for p in a.get("problems") or [] if str(p.get("id", "")).upper().startswith("CWE")]
        if rid not in rules:
            short = (rule.get("short_description") or {}).get("markdown") or a.get("title") or rid
            dsev = ((rule.get("default_configuration") or {}).get("severity") or sev).lower()
            rules[rid] = {"id": rid, "name": rule.get("name") or rid, "shortDescription": {"text": short},
                          "defaultConfiguration": {"level": SARIF_FROM_SEV.get(dsev, "warning")},
                          "properties": {"cwe": cwes, "tags": (rule.get("properties") or {}).get("tags") or [],
                                         "precision": (rule.get("properties") or {}).get("precision")}}
        locs = []
        for l in a.get("locations") or []:
            if not l.get("file_path"):
                continue
            region = {k2: l[k1] for k1, k2 in (("from_line", "startLine"), ("to_line", "endLine"),
                                                 ("from_column", "startColumn"), ("to_column", "endColumn"))
                      if l.get(k1) is not None}
            locs.append({"physicalLocation": {"artifactLocation": {"uri": l["file_path"]}, "region": region}})
        res = {"ruleId": rid, "level": SARIF_FROM_SEV.get(sev, "warning"),
               "message": {"text": a.get("description") or a.get("title") or ""},
               "locations": locs[:1], "fingerprints": {"snyk/finding-key": a.get("key") or it.get("id")},
               "properties": {"severity": sev, "title": a.get("title")}}
        # The data flow (source first, sink last), as `snyk code test --sarif` writes it in codeFlows.
        steps = [st for ev in a.get("evidence") or [] if ev.get("source") in (None, "execution_flow")
                 for st in ev.get("flow") or [] if st.get("file_path")]
        if steps:
            res["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": st["file_path"]},
                                                   "region": {"startLine": st.get("from_line"), "endLine": st.get("to_line")}}}}
                for st in steps]}]}]
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "SnykCode", "rules": list(rules.values())}},
        "results": results, "properties": {"test_id": test_id, "source": "rest-api"}}]}


def scrub(text):
    """Never let the internal project name reach the output."""
    if not isinstance(text, str):
        return text
    text = re.sub(r"\bRift's\b", "CSA's", text)
    text = re.sub(r"\bRIFT\b|\bRift\b|\brift\b", "CSA", text)
    return text


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def dump_json(obj, path):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def die(msg, code=1):
    print("error: " + msg, file=sys.stderr)
    sys.exit(code)
