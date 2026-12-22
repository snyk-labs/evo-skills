
# Building the reports

This is step 5 of [SKILL.md](SKILL.md) in full. Follow it after the scans in step 3 have saved their results, or on results that already exist.

Turns one CSA run, and optionally one Snyk Code run on the same code, into a report you can hand to leadership. Scripts do every deterministic step: parsing, candidate matching, deduplication, arithmetic, rendering and checks. You make the judgment calls: which findings are duplicates, which Snyk Code results match which CSA finding, the risk category, and the words on the cards.

| Report | Inputs | Scripts after review | Output |
|--------|--------|----------------------|--------|
| **1. Combined risk report** | CSA + Snyk Code SARIF | `aggregate.py`, `render_markdown.py` (HTML: `render_findings.py`) | `security-risks.md` (or `.html`) |
| **2. CSA-only risk report** | CSA only | `aggregate.py`, `render_markdown.py` (HTML: `render_findings.py`) | `csa-findings.md` (or `.html`) |
| **3. CSA vs SAST comparison** | CSA + Snyk Code SARIF | `stats.py`, `render_markdown.py --comparison` (HTML: `render.py`) | `csa-vs-sast.md` (or `.html`) |

Pick 1 when the user wants the results, 2 when there is no Snyk Code run or they want CSA alone, and 3 when they want to compare the tools. If they have not said, ask. Reports 1 and 3 share the same review, so you can build both from one `decisions.json`.

The audience includes executives, so credibility matters more than the pitch. Never inflate, keep Snyk Code's contribution visible in the combined report, and keep the excluded-test-code count in every page that has Snyk Code input.

## Naming rule

"Rift" is an internal project name and must never appear in the output. Say "Code Scanning Agent" on first mention and "CSA" after that, including in notes you write. Input files may be named `rift-*.json`; don't echo the name. `render.py` rewrites any `Rift` to `CSA`, and `verify.py` fails the page if the word survives.

## Inputs

- **CSA result**, any of: CLI JSON (`snyk rift test --experimental --json`, `{"scan_id", "findings": [...]}`), the REST findings saved by `scripts/api-scan.py` (`api-findings.json`, which keeps the exploit walkthroughs), SARIF, or the plain console report.
- **Snyk Code SARIF** (`snyk code test --sarif-file-output=...`), for reports 1 and 3. Levels map as error = High, warning = Medium, note = Low.
- **Optional: the repository checkout** the scans ran on, used to confirm locations and to spot-check findings.

If the results don't exist yet, run steps 0 to 4 of [SKILL.md](SKILL.md) first. Step 3 runs the scanners (in parallel when Snyk Code is included) and writes `$OUT_DIR/results.json` and `$OUT_DIR/snyk-code.sarif`.

## Output format: Markdown by default

Build the report as **Markdown** unless the user asks for HTML, a web page or something to open in a browser. Markdown is easy to read in the terminal and the editor, review, diff and paste into a ticket or PR. After the review steps below, render it with `python3 "$R/render_markdown.py" "$OUT"` (add `--comparison` for report 3, after `stats.py`), then `python3 "$R/verify.py" "$OUT/<report>.md" "$OUT"`. It reads the same `issues.json`, `stats.json` and `decisions.json` as the HTML renderers, so the review and the numbers do not change. Where the steps below say `render_findings.py` or `render.py`, that is the HTML path: use it only when HTML was asked for (the visual checks in a browser at 375px apply only to HTML).

## Workflow

Set `R` to `$SKILL_DIR/scripts` and `OUT` to a working folder (`"$OUT_DIR/report"` for a scan from step 3, where `OUT_DIR` is the scratch folder outside the repository).

```
- [ ] 1. Normalize the inputs
- [ ] 2. Generate candidates and the decisions file
- [ ] 3. Review every decision (you)
- [ ] 4. Write the cards and notes (you)
- [ ] 5. Compute the numbers
- [ ] 6. Render
- [ ] 7. Verify, then look at the page
- [ ] 8. Hand the report to the user
```

Steps 1 to 3 are the same for every report. From step 4 on, follow **Risk report (1 and 2)** or **Comparison (3)** below.

### 1. Normalize

Reports 1 and 3:

```bash
python3 "$R/normalize.py" --csa "$OUT_DIR/results.json" --sast "$OUT_DIR/snyk-code.sarif" --out "$OUT" --repo "$PWD"
```

This writes `normalized.json`. It excludes Snyk Code test code: rule IDs ending in `/test`, and paths under `test/`, `tests/`, `spec/`, `__tests__/`, `fixtures/`, `e2e/`, `cypress/` or named `*.spec.*` / `*.test.*`. It prints how many it excluded.

Report 2: leave out `--sast`.

```bash
python3 "$R/normalize.py" --csa "$OUT_DIR/results.json" --out "$OUT" --repo "$PWD"
```

### Counting Snyk Code: vulnerabilities, not instances

Snyk Code reports every instance of a weakness (each source-to-sink path) as its own result, while the Code Scanning Agent reports a vulnerability once and lists all its locations. Counting Snyk Code per result would overstate it against CSA, so every report counts **vulnerabilities**. `normalize.py` groups the results from the results alone, without reading the code (`common.group_sast`), joining results when:

1. **Same rule, same file:** instances of one rule in one file.
2. **Same rule, same data source:** flows that start at the same source line, even when they end in different files, for example one unsanitized service response rendered by several components. This needs the data flows (SARIF `codeFlows`; `api-scan.py` carries them over from the REST findings). Without flows the step is skipped, and the pages say so.
3. **Same line, related rules:** two rules flag the same line for the same weakness family, for example ZipSlip and path traversal on one file write, or two hardcoded-secret rules on one constant.
4. **App-wide setting:** rules fixed by one application-wide setting or middleware, such as rate limiting, CSRF protection, `X-Powered-By` and Helmet headers, or HTTP-to-HTTPS redirects (`common.APP_WIDE_RULE`). All their results in a project are one vulnerability.

The same rule in different files, from different data sources, stays separate vulnerabilities: those are different places to fix. A vulnerability counts as found by both tools when a CSA finding lists any of its instances, and in the risk reports a vulnerability merged into a CSA finding brings all its instances with it. The pages give both numbers ("38 vulnerabilities (59 results)") and say how many instances each rule folded. `normalize.py` also accepts the REST findings of a Snyk Code test (`api-code-findings.json`) as `--sast`, so results from older API runs are grouped with their data flows too.

Don't regroup by guesswork. `sast_vuln_override` (step 3) exists for a reviewer who has read the code and wants to correct a grouping, and the method section says how many results were regrouped by hand.

### 2. Candidates

```bash
python3 "$R/candidates.py" "$OUT"
```

It prints a review sheet and creates `$OUT/decisions.json`. Each CSA finding gets an entry with the script's proposal and `"reviewed": false`. If the file already exists, every decision in it is kept, so reruns reproduce earlier calls, and only new findings are added. Read the whole sheet. For each finding it lists:

- `agree`: Snyk Code results within about ±10 lines that name the same weakness family.
- `nearby`: results within ±10 lines that name a different weakness. These are candidates for `deeper`, or are unrelated.
- `same_weakness_elsewhere`: app-wide rules (CSRF middleware, rate limiting, hashing) that point at another file.
- `same-file`: other results in the same file, further away.
- `DUPLICATE CANDIDATES`: CSA pairs that share a place and a weakness. Strong ones are pre-filled as `dup_of`.
- `vuln …: N instances`: the result is one of several instances of the same vulnerability. Listing any one of them in `snyk` covers the whole vulnerability.
- `SNYK CODE RULES SPLIT ACROSS VULNERABILITIES`: rules that are still several vulnerabilities after grouping (different files and data sources). Informational. Leave them unless you have read the code.

The proposals are deliberately cautious about claiming a match, which means they lean toward "CSA only". On the juice-shop eval, 34 of 39 proposals matched the reviewed call, and all five misses were findings the script left as CSA-only that were really `overlap` or `deeper`. One pre-filled duplicate was wrong. **If you skip the review, the report overstates CSA's lead.**

Without Snyk Code input there are no match candidates. Only duplicates need review.

### 3. Review every decision

Edit `$OUT/decisions.json`. For each entry under `csa`:

| Field | Set it to |
|-------|-----------|
| `cat` | `csa`: CSA only. `overlap`: both tools found the same flaw. `deeper`: same code, but CSA found the bigger issue (SAST says "hardcoded secret", CSA says "anyone can forge an admin token"). `iac`: cloud or container config, outside Snyk Code's scope. |
| `snyk` | The Snyk Code result keys (from the sheet) this finding absorbs. Required for `overlap` and `deeper`, empty for `csa` and `iac`. A result should belong to only one finding. |
| `cls` | Risk category: `Broken access control`, `Authentication`, `Business logic`, `Injection & input handling`, `Code execution`, `Crypto & secrets`, `Data exposure`, `Security misconfiguration`, `Cloud & container config`, or `Other`. The keyword classifier is often wrong; fix it. |
| `note` | One line on the match, for example "Snyk Code reports XSS here; CSA found eval() of the username, which is remote code execution". Leave it empty when there's nothing to add. |
| `dup_of` | The key of the finding this one repeats, or `null`. Point at the kept finding, never at another duplicate. Merged findings keep the higher severity, and their files and Snyk Code results are combined. |
| `reviewed` | `true` once you have made the call. |

Decide from the code when it is available: open the file at the line and read both tools' messages. Check every `nearby` result before leaving a finding as `csa`. Also set `target.name` and `target.stack`, for example `"OWASP Juice Shop"` and `"Node.js / Express / Angular"`.

Optional fields:

- `sast_vuln_override` (`{"<sast key>": "<vulnerability label>"}`) corrects the automatic grouping: results given the same label are one vulnerability. Use any label, or another result's `vuln` id to join its group. Only do it after reading the code, never to tune the numbers; the report does not need it. Every key must be a Snyk Code result on application code, or the scripts stop. The method section says how many results were regrouped by hand.
- `sast_group_override` (`{"<sast key or vuln id>": "<group name>"}`) moves an unmatched Snyk Code vulnerability to another group in the comparison page.
- `sast_group_notes` (`{"<group name>": "<one line>"}`) replaces the generated description of a group.

For report 2, set `cat` to `csa` (or `iac`) and leave `snyk` empty; the review is the duplicates, the severity and the category.

## Risk report (1 and 2)

### R4. Cards and notes

Add these to `decisions.json`. They may use `<code>`, `<b>`, `<em>` and `<span class="path">`; everything else is escaped.

- `top_risks`: 3 to 5 cards for "Fix these first", `{"issue": "<R-number or issue id>", "headline": "...", "body": "..."}`. Run `aggregate.py` once first: it prints every critical and high risk with its R-number and id. Prefer ids, which stay stable when the data changes. Pick by impact and exploitability, not by scanner. Write the headline as what an attacker gets ("Anyone can log in as any user"), and the body in two plain sentences: how, and the fix. In report 1, say when only one scanner found it.
- `actions`: 3 or 4 next steps, `{"title": "...", "body": "..."}`. Group by root cause where you can ("put ownership checks on every route" fixes several risks at once), name the hotspot file when one dominates, and end with a rescan.
- `spot_checks` and `method_notes`: as in C4 below. They appear in Method.

Without `top_risks` or `actions` the renderer falls back to the first critical and high risks and generic steps, and prints a warning. That is fine for a first look, not for a page you hand over.

### R5. Deduplicate and count

```bash
python3 "$R/aggregate.py" "$OUT"
```

It validates the decisions, refuses to continue while any are unreviewed (`--allow-unreviewed` builds a page with a DRAFT banner), and writes `$OUT/issues.json`: every distinct risk and every number the page shows. The rules, in order:

1. CSA findings marked `dup_of` are merged into the kept finding; the higher severity wins.
2. Snyk Code results on test code are excluded.
3. Snyk Code results are grouped into vulnerabilities, as described in "Counting Snyk Code" above.
4. A vulnerability a CSA finding absorbs as `overlap` is merged into it with all its instances. The risk then counts as found by both scanners, and keeps CSA's severity.
5. Vulnerabilities linked as `deeper` stay separate risks, linked to the CSA finding in the register, because fixing one does not necessarily fix the other.
6. Every other vulnerability is one Snyk Code-only risk, with all its locations.

It asserts that the counts add up (CSA distinct + Snyk Code only = total). Don't do this arithmetic yourself.

### R6. Render

```bash
python3 "$R/render_findings.py" "$OUT" [--date "December 2026"] [--output path.html]
```

It writes `$OUT/security-risks.html` (report 1) or `$OUT/csa-findings.html` (report 2), chosen from whether Snyk Code input was present. Every headline is built from `issues.json`. Ties for the largest category are named together, never picked arbitrarily.

### R7. Verify

```bash
python3 "$R/verify.py" "$OUT/security-risks.html" "$OUT"
```

The same checks as C7, and the register must have one row per risk in `issues.json`. Then open the page and look at it at desktop width and at 375px: charts, cards, the funnel, a register row expanded, and the filters.

### R8. Hand it back

Give the user the path to the HTML file and a short summary: distinct risks and how many are critical or high, the split by scanner (report 1), the risks on the cards, and the hotspot file. Don't publish the page or share it externally unless the user asks.

### Risk report page structure

The template is `assets/findings-template.html`.

Leadership summary:

1. Hero: "N security risks in <target>, K to fix first", with a lede that walks from raw results to distinct risks.
2. KPIs. Report 1: distinct risks, critical and high, found by both scanners, found by one scanner. Report 2: distinct risks, critical and high, most common category, fix-plan coverage.
3. Where the risk is: risks by severity, by category and by file (hotspots). In report 1 the first two are stacked by scanner (both, CSA only, Snyk Code only). In report 2, and for hotspots, they are stacked by severity.
4. Fix these first: the `top_risks` cards.
5. What to do next: the `actions`.

Technical appendix:

6. Deduplication funnel: each step from raw results to distinct risks, with its count.
7. Risk register: every distinct risk with ref, title, locations, severity, category and scanner. Filters by severity, scanner and category, plus a text search, all remembered in `localStorage`. CSV and JSON download of the filtered rows. Expanding a row shows the description, exploit walkthrough, fix, every location, CWE, the Snyk Code results merged into it, and linked risks on the same code.
8. Method: how the scans ran, the dedupe rules, severity semantics (CSA rates exploitability in this code; Snyk Code's severity is the rule level), exclusions, spot checks and caveats.

In all three reports (comparison, combined and CSA-only), severity uses the Snyk Brand Gradient hues, hottest for the most severe: critical `#FE9104` (amber), high `#F3552E` (orange-red), medium `#FF00FF` (hot pink), low `#6F00DD` (purple). Low purple is under 3:1 on the surface, so low-severity text uses the secondary text colour and every bar carries its count. The headline gradient is the Brand Gradient's text tuning (`#6F00DD → #FF00FF → #F3552E → #FE9104`). Pills carry the severity as text, so it never depends on colour alone.

## Comparison (3)

### C4. Proof points and notes

Add 3 or 4 entries to `proofs`. Pick the most consequential findings where the tools differ, favouring critical and high CSA-only logic and auth flaws:

```json
{"csa": "<key>", "headline": "Log in as any user with one spoofed header",
 "body": "Plain language, no jargon: what an attacker does and what they get.",
 "csa_says": "What CSA reported, with <span class=\"path\">file:line</span>.",
 "sast_says": "What Snyk Code reported at that place, or \"No result.\""}
```

These fields, `sast_group_notes`, `spot_checks` and `method_notes` may use `<code>`, `<b>`, `<em>` and `<span class="path">`. Everything else is escaped.

- `spot_checks`: when the checkout is available, check 3 to 5 CSA-only findings against the code and record one line each, for example `"routes/login.js:32 confirmed: oauth flag skips the password check"`. They appear in Method, and the proof section then says the proof points were spot-checked.
- `method_notes`: caveats, for example that the CSA scan ran on a remote branch while Snyk Code scanned the local working copy (CLI mode with a mixed setup), that Snyk Code over the API ran on a different import of the same repository, or that the app is deliberately vulnerable.
- `summary_notes.sast_only`: one sentence where CSA did worse on some axis, for example client-side XSS. Say it plainly.

### C5. Stats

```bash
python3 "$R/stats.py" "$OUT"
```

This validates the decisions and refuses to continue while any finding is unreviewed. It computes every number the page shows: distinct findings, CSA-only by severity, overlap and deeper counts, how many Snyk Code vulnerabilities (and results) map onto how many CSA findings, unmatched Snyk Code vulnerabilities by group, and exclusions. `sast_prod`, `sast_matched` and `sast_unmatched` count vulnerabilities; the `*_results` keys count instances. Don't do this arithmetic yourself. `--allow-unreviewed` renders a draft with a "DRAFT, do not share" banner, for a quick look only.

### C6. Render

```bash
python3 "$R/render.py" "$OUT" [--date "December 2026"] [--output path.html]
```

This writes `$OUT/csa-vs-sast.html`. Every headline sentence is built from `stats.json`, and the hero changes with the result. When fewer than half of CSA's findings are CSA-only, it says the tools "see different risks" instead of claiming CSA finds what SAST can't.

### C7. Verify

```bash
python3 "$R/verify.py" "$OUT/csa-vs-sast.html" "$OUT"
```

It fails when the internal name appears, a placeholder is left unfilled, the inline script fails `node --check`, or the script throws or draws NaN under a DOM stub at 1200px and 375px. It also fails when the ledger row count differs from the distinct finding count. Then open the page in a browser and look at it. Check for label collisions in both charts, text overflowing a card, and horizontal scroll at 375px width. Hover a bar to check its tooltip, and expand a ledger row.

### C8. Hand it back

Give the user the path to the HTML file and a short summary: the headline numbers from `stats.py`, the proof points you chose, and anything where Snyk Code did better. Don't publish the page or share it externally unless the user asks.

### Comparison page structure

The template is `assets/template.html`. The hand-built original is kept outside the skill, in the repository's `tests/reference/`. The sections are:

1. Hero: the eyebrow "Scanner head-to-head", a headline and a lede built from the numbers.
2. The headline: four KPIs (CSA findings SAST missed, critical and high CSA-only, SAST vulnerabilities consolidated, fix-plan coverage).
3. Signal vs noise: "N vulnerabilities to triage, or M risks to fix" (both bars count vulnerabilities), with a bar chart of what each scanner hands your team, and CSA findings by risk category as stacked bars (`deeper` drawn as hatching over the CSA colour).
4. Proof points.
5. Why it matters: finds logic flaws, rates impact, consolidates noise, explains and fixes.
6. Full ledger: every distinct CSA finding with its Snyk Code match, a filter remembered in `localStorage`, and expandable details.
7. For completeness: Snyk Code vulnerabilities with no CSA counterpart, grouped by class, with any directory CSA reported nothing in.
8. Method: inputs, exclusions, how matching was done, spot checks and caveats.

## Visual rules

Dark theme only, with the Snyk brand fonts Geist and Geist Mono and surface `#0B0613`. Colours: CSA `#A36BFF`, both `#E04F9E`, Snyk Code `#E0703A`, infra and config `#2FA7C9`, neutral `#4A4258`. These were validated for colour-blind safety on that surface. If you change any of them, re-run the dataviz skill's `validate_palette.js`. Charts are hand-built SVG with a tooltip on every mark and no chart library. They redraw to the container width, and the ledger stacks at phone width, so the page has no horizontal scroll at 375px.

## Not built yet

Comparing several CSA runs (new findings, findings that did not reappear, severity changes, a union count) is not implemented. The hand-built version is in the repository's `tests/reference/` (`build2.py`, `template2.html`) for when it's needed.

## Eval

```bash
sh evals/juice-shop/run.sh /path/to/juice-shop [out-dir]
```

It rebuilds all three reports from `rift-output.json` and `snyk-code-output.json` in a juice-shop checkout, using the reviewed decisions in `evals/juice-shop/decisions.json`. It passes when the numbers are within 2 of the reference:

- Comparison: 39 distinct CSA findings (27 CSA-only, 9 overlap, 3 deeper), and 57 Snyk Code results after exclusions, of which 29 map onto 12 CSA findings and 28 are unmatched.
- Combined risk report: 247 raw results become 73 distinct risks: 9 found by both, 30 by CSA only and 34 by Snyk Code only, 30 critical or high.
- CSA-only risk report: 41 findings become 39 distinct risks, 21 critical or high.
