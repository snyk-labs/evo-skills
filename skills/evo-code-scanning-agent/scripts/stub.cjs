// Minimal DOM stub: runs the report's inline script under Node and counts what it drew.
// Usage: node stub.cjs <script.js> [viewport-width]
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync(process.argv[2], 'utf8');
const vw = Number(process.argv[3] || 1200);
function mk(tag) {
  return { tag, children: [], attrs: {}, style: {}, dataset: {}, hidden: false, className: '', clientWidth: Math.min(vw, 1200) - 90,
    set textContent(v) { this._t = v; }, get textContent() { return this._t; },
    set innerHTML(v) { this.children = []; if (v) { this.children.push(mk('span'), mk('span')); } },
    get options() { return this.children; }, appendChild(c) { this.children.push(c); return c; }, append(...c) { this.children.push(...c); },
    setAttribute(k, v) { this.attrs[k] = v; }, addEventListener() {}, getBoundingClientRect() { return { left: 0, top: 0 }; },
    get firstChild() { return this.children[0] || mk('x'); }, get lastChild() { return this.children.at(-1) || mk('x'); } };
}
const byId = {};
// The report's script runs in a separate V8 context that sees only these stand-ins (no require, process or fs).
const sandbox = {
  document: { getElementById: id => byId[id] || (byId[id] = mk(id)), createElement: mk, createElementNS: (n, t) => mk(t), createTextNode: t => ({ t }) },
  window: { innerWidth: vw, addEventListener() {} },
  localStorage: { getItem() { return null; }, setItem() {} },
  console: { log() {}, warn() {}, error() {} },
};
vm.runInNewContext(code, sandbox, { filename: 'report-inline.js', timeout: 10000 });
const count = (n, t) => (n.tag === t ? 1 : 0) + (n.children || []).reduce((a, c) => a + count(c, t), 0);
const nan = (n) => Object.values(n.attrs || {}).some(v => typeof v === 'number' ? !isFinite(v) : /NaN|undefined/.test(String(v))) || (n.children || []).some(nan);
// Count what each page type drew: the head-to-head page (ledger, chartA, chartB) or the findings page (register, chartSev, chartCat, chartHot).
const findings = 'register' in byId;
const charts = findings ? ['chartSev', 'chartCat', 'chartHot'] : ['chartA', 'chartB'];
const rects = Object.fromEntries(charts.map(c => [c, count(byId[c], 'rect')]));
const rowsBox = findings ? byId.register : byId.ledger;
const out = { page: findings ? 'findings' : 'head-to-head', rows: rowsBox.children.length / 2, rects,
  filters: findings ? byId.fSev.children.length : byId.filters.children.length, badAttrs: charts.some(c => nan(byId[c])) };
console.log(JSON.stringify(out));
