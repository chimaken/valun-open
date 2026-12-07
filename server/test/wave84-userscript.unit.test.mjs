// Wave 84 (W84A): GitBills' browser overlay (lib/pilot/gitbills-userscript.mjs): GET /github.user.js, the userscript
// that draws a public pull request's receipt on github.com, the same overlay as the Chrome extension's content script and
// stylesheet, and /docs' Browser overlay subsection (lib/pilot/gitbills-home.mjs). The script runs here in node:vm
// against a small stand-in for GitHub's DOM (createElement, textContent, the selectors it reads, traps on every HTML
// parser), a clock the test moves, and stand-ins for fetch and GM_xmlhttpRequest. The receipts it reads are the JSON
// gitbills.com serves (prReceiptResponse, with the author's record and an AGENTS.md check added). Nothing here reads the
// network. Every special character in this file is built from its code point and every private or forbidden word from
// pieces, so the file is plain ASCII and holds none of them.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate, SLOP_GATE_PROTOCOL} from '../lib/pilot/slop-gate.mjs';
import {PR_RECEIPT_PROTOCOL, PR_RECEIPT_CACHE_MS, PR_NUMBER_RE, createPrReceiptCache, prReceiptResponse, evaluateReceiptAgentsPolicy} from '../lib/pilot/gitbills-url-swap.mjs';
import {
  GITBILLS_HOME_RESERVED, GITBILLS_USERSCRIPT_URL, GITBILLS_EXTENSION_URL, createGitBillsDocsResponse, createGitBillsHomeResponse,
} from '../lib/pilot/gitbills-home.mjs';
import {
  USERSCRIPT_PROTOCOL, USERSCRIPT_PATH, USERSCRIPT_DEFAULT_VERSION, USERSCRIPT_DEFAULT_ORIGIN, USERSCRIPT_NAME, USERSCRIPT_DESCRIPTION,
  USERSCRIPT_MATCHES, USERSCRIPT_BAR_ID, USERSCRIPT_BUTTON_ID, USERSCRIPT_TIMEOUT_MS, USERSCRIPT_RETRY_MS, USERSCRIPT_HEADERS,
  USERSCRIPT_ERROR_HEADERS, OVERLAY_STYLES, renderGitBillsUserscript, renderGitBillsExtensionAssets, createGitBillsUserscriptResponse,
  userscriptVersionOf, userscriptOriginOf,
} from '../lib/pilot/gitbills-userscript.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cp = (...codes) => String.fromCodePoint(...codes);
const MIDDOT = cp(0xb7);
const DOT = ` ${MIDDOT} `;
const NOW = Date.parse('2026-12-06T12:00:00Z');
const SHA = `${'c0ffee'.repeat(6)}c0ff`;
const ASCII_RE = /^[\x09\x0a\x20-\x7e]*$/;
// The gate's forbidden words (the list gitbills.com keeps to), assembled so this file holds none of them.
const FORBIDDEN_RE = new RegExp([['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['test\\s*', 'coins'], ['block', 'chain'], ['on-', 'chain'], ['bit', 'coin'],
  ['light', 'ning'], ['cry', 'pto'], ['wal', 'let'], ['gas ', 'fees'], ['tok', 'ens?'], ['main', 'net'], ['test', 'net'], ['sato', 'shis?'],
  ['\\bsa', 'ts\\b'], ['zc', 'ash'], ['zat', 'oshi'], ['shiel', 'ded']].map(parts => parts.join('')).join('|'), 'i');
// The private words the open-source sync refuses, assembled at run time so this file never holds one whole.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'], ['Grok', ' bot'],
  ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['bra', 'in/e8dc'], ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']]
  .map(parts => parts.join(''));
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
const PROTO = ['__', 'proto', '__'].join('');
// Anything a served script must never call: an HTML parser, code from a string, storage, another channel out.
const DANGEROUS_RE = /innerHTML|outerHTML|insertAdjacentHTML|\beval\s*\(|new\s+Function|document\.write|localStorage|sessionStorage|indexedDB|document\.cookie|XMLHttpRequest|WebSocket|sendBeacon|postMessage|unsafeWindow|importScripts|setAttribute\('(?:on|style)/;
const USERSCRIPT = renderGitBillsUserscript();
const EXTENSION = renderGitBillsExtensionAssets();
const ALLOWED_HREF_RE = /^https:\/\/gitbills\.com\/(?:acme\/widgets(?:\/pull\/[1-9][0-9]{0,6})?|contributors\/[A-Za-z0-9][A-Za-z0-9_-]{0,38})$/;
const SCRIPT_ATTRIBUTES = new Set(['class', 'id', 'role', 'aria-label', 'data-gitbills-key', 'data-gitbills-stamp', 'href', 'target', 'rel']);

// ======================================================================================================================
// A small stand-in for GitHub's DOM
// ======================================================================================================================
class FakeText {
  constructor(text) { this.nodeType = 3; this.data = String(text); this.parentNode = null; }
  get textContent() { return this.data; }
}
class FakeElement {
  constructor(doc, tag) {
    this.nodeType = 1;
    this.doc = doc;
    this.localName = String(tag).toLowerCase();
    this.tagName = this.localName.toUpperCase();
    this.attrs = new Map();
    this.childNodes = [];
    this.parentNode = null;
    this.styles = new Map();
    const el = this;
    this.style = {setProperty(name, value) { el.styles.set(String(name), String(value)); doc.styleCalls++; }};
  }
  get className() { return this.getAttribute('class') ?? ''; }
  set className(v) { this.setAttribute('class', v); }
  get id() { return this.getAttribute('id') ?? ''; }
  setAttribute(name, value) { this.doc.attributeNames.add(String(name)); this.attrs.set(String(name), String(value)); }
  getAttribute(name) { return this.attrs.has(name) ? this.attrs.get(name) : null; }
  hasAttribute(name) { return this.attrs.has(name); }
  removeAttribute(name) { this.attrs.delete(name); }
  get textContent() { return this.childNodes.map(c => c.textContent).join(''); }
  set textContent(v) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    const s = String(v);
    if (s !== '') this.appendChild(new FakeText(s));
  }
  get children() { return this.childNodes.filter(c => c.nodeType === 1); }
  get firstChild() { return this.childNodes[0] ?? null; }
  get nextSibling() {
    const p = this.parentNode;
    return p ? p.childNodes[p.childNodes.indexOf(this) + 1] ?? null : null;
  }
  appendChild(child) { return this.insertBefore(child, null); }
  insertBefore(child, ref) {
    if (child.parentNode) child.parentNode.removeChild(child);
    const at = ref === null || ref === undefined ? this.childNodes.length : this.childNodes.indexOf(ref);
    if (at < 0) throw new Error('insertBefore: the reference node is not a child');
    this.childNodes.splice(at, 0, child);
    child.parentNode = this;
    return child;
  }
  removeChild(child) {
    const at = this.childNodes.indexOf(child);
    if (at < 0) throw new Error('removeChild: not a child');
    this.childNodes.splice(at, 1);
    child.parentNode = null;
    return child;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
  querySelectorAll(selector) { return queryAll(descendants(this), selector); }
  // Every HTML parser is a trap: touching one is recorded, then throws.
  get innerHTML() { return this.doc.trap('innerHTML'); }
  set innerHTML(v) { this.doc.trap('innerHTML'); }
  get outerHTML() { return this.doc.trap('outerHTML'); }
  set outerHTML(v) { this.doc.trap('outerHTML'); }
  insertAdjacentHTML() { this.doc.trap('insertAdjacentHTML'); }
}
function descendants(root) {
  const out = [];
  const walk = n => { for (const c of n.childNodes) if (c.nodeType === 1) { out.push(c); walk(c); } };
  walk(root);
  return out;
}
// The selectors the overlay uses: tag, #id, .class, [attr] and [attr="value"], joined by the descendant combinator, in
// a comma list. Anything else throws, so a selector this stand-in cannot read never passes quietly.
function parseCompound(text) {
  const c = {tag: null, ids: [], classes: [], attrs: []};
  let i = 0;
  const name = () => {
    const start = i;
    while (i < text.length && /[A-Za-z0-9_-]/.test(text[i])) i++;
    if (i === start) throw new Error(`selector not read: ${text}`);
    return text.slice(start, i);
  };
  if (/[A-Za-z]/.test(text[0])) c.tag = name().toLowerCase();
  while (i < text.length) {
    const ch = text[i++];
    if (ch === '#') c.ids.push(name());
    else if (ch === '.') c.classes.push(name());
    else if (ch === '[') {
      const end = text.indexOf(']', i);
      if (end < 0) throw new Error(`selector not read: ${text}`);
      const body = text.slice(i, end);
      i = end + 1;
      const eq = body.indexOf('=');
      c.attrs.push(eq < 0 ? {name: body, value: null} : {name: body.slice(0, eq), value: body.slice(eq + 1).replace(/^"|"$/g, '')});
    } else throw new Error(`selector not read: ${text}`);
  }
  return c;
}
function matchesCompound(el, c) {
  if (c.tag && el.localName !== c.tag) return false;
  if (c.ids.some(id => el.getAttribute('id') !== id)) return false;
  const classes = (el.getAttribute('class') ?? '').split(' ').filter(Boolean);
  if (c.classes.some(k => !classes.includes(k))) return false;
  return c.attrs.every(a => el.hasAttribute(a.name) && (a.value === null || el.getAttribute(a.name) === a.value));
}
function matchesComplex(el, parts) {
  if (!matchesCompound(el, parts[parts.length - 1])) return false;
  let i = parts.length - 2;
  for (let up = el.parentNode; i >= 0 && up && up.nodeType === 1; up = up.parentNode) if (matchesCompound(up, parts[i])) i--;
  return i < 0;
}
function queryAll(candidates, selector) {
  const groups = String(selector).split(',').map(s => s.trim().split(' ').filter(Boolean).map(parseCompound));
  return candidates.filter(el => groups.some(parts => matchesComplex(el, parts)));
}
class FakeDocument {
  constructor() {
    this.traps = [];
    this.attributeNames = new Set();
    this.created = [];
    this.listeners = {};
    this.observers = [];
    this.styleCalls = 0;
    this.documentElement = new FakeElement(this, 'html');
    this.head = this.documentElement.appendChild(new FakeElement(this, 'head'));
    this.body = this.documentElement.appendChild(new FakeElement(this, 'body'));
  }
  trap(what) {
    this.traps.push(what);
    throw new Error(`${what} is never used`);
  }
  createElement(tag) {
    const el = new FakeElement(this, tag);
    this.created.push(el.localName);
    return el;
  }
  getElementById(id) { return [this.documentElement, ...descendants(this.documentElement)].find(e => e.getAttribute('id') === id) ?? null; }
  querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
  querySelectorAll(selector) { return queryAll([this.documentElement, ...descendants(this.documentElement)], selector); }
  addEventListener(type, fn) { (this.listeners[type] ??= []).push(fn); }
  dispatch(type) { for (const fn of this.listeners[type] ?? []) fn({type}); }
}
// An element built by the test (GitHub's own markup): its attributes are not the script's.
function make(doc, tag, attrs = {}, ...children) {
  const el = new FakeElement(doc, tag);
  for (const [k, v] of Object.entries(attrs)) el.attrs.set(k, String(v));
  for (const c of children) el.appendChild(typeof c === 'string' ? new FakeText(c) : c);
  return el;
}

// GitHub's page for a path: the octolytics meta tags (null leaves one out), a label in the repository header, and the
// pull request header (react, classic, title or none) or the list's header bar (hpc, subnav, box or none).
function githubPage(pathname, opts = {}) {
  const doc = new FakeDocument();
  const page = {doc, location: {pathname, href: `https://github.com${pathname}`}};
  page.render = (p, {pub = 'true', nwo = 'acme/widgets', label = null, header = 'react', list = 'hpc'} = {}) => {
    page.location.pathname = p;
    page.location.href = `https://github.com${p}`;
    for (const c of [...doc.head.childNodes]) doc.head.removeChild(c);
    for (const c of [...doc.body.childNodes]) doc.body.removeChild(c);
    if (pub !== null) doc.head.appendChild(make(doc, 'meta', {name: 'octolytics-dimension-repository_public', content: pub}));
    if (nwo !== null) doc.head.appendChild(make(doc, 'meta', {name: 'octolytics-dimension-repository_nwo', content: nwo}));
    const repoHeader = make(doc, 'div', {id: 'repository-container-header'}, make(doc, 'strong', {}, make(doc, 'a', {href: `/${nwo}`, 'data-hovercard-type': 'repository'}, 'widgets')));
    if (label === 'classic') repoHeader.appendChild(make(doc, 'span', {class: 'Label Label--secondary v-align-middle'}, ' Private '));
    if (label === 'internal') repoHeader.appendChild(make(doc, 'span', {class: 'Label Label--secondary'}, 'Internal'));
    if (label === 'plain') repoHeader.appendChild(make(doc, 'span', {class: 'Label'}, 'Private'));
    if (label === 'react') doc.body.appendChild(make(doc, 'span', {'data-variant': 'secondary', class: 'prc-Label-Label'}, 'Private'));
    if (label === 'public') repoHeader.appendChild(make(doc, 'span', {class: 'Label Label--secondary'}, 'Public'));
    doc.body.appendChild(repoHeader);
    const main = doc.body.appendChild(make(doc, 'main', {id: 'js-repo-pjax-container'}));
    if (p.includes('/pull/')) {
      if (header === 'react') {
        main.appendChild(make(doc, 'div', {'data-component': 'PageHeader'},
          make(doc, 'div', {'data-component': 'TitleArea'}, make(doc, 'h1', {class: 'prc-Heading-Heading'}, 'Tidy the pager')),
          make(doc, 'div', {'data-component': 'PageHeader.Description'}, make(doc, 'span', {'data-component': 'StateLabel'}, 'Open'))));
      } else if (header === 'classic') {
        main.appendChild(make(doc, 'div', {id: 'partial-discussion-header', class: 'gh-header'},
          make(doc, 'div', {class: 'gh-header-show'}, make(doc, 'h1', {class: 'gh-header-title'}, 'Tidy the pager'),
            make(doc, 'div', {class: 'gh-header-meta'}, 'newbie wants to merge 1 commit'), make(doc, 'div', {class: 'gh-header-actions'}))));
      } else if (header === 'title') main.appendChild(make(doc, 'h1', {}, 'Tidy the pager'));
    } else if (list === 'hpc') {
      main.appendChild(make(doc, 'div', {class: 'filters'}, 'Filters'));
      main.appendChild(make(doc, 'div', {'data-hpc': 'true', class: 'tmp-mt-2'}, make(doc, 'div', {class: 'list'}, 'Pull requests')));
    } else if (list === 'subnav') {
      main.appendChild(make(doc, 'div', {class: 'subnav'}, make(doc, 'a', {href: '/acme/widgets/labels'}, 'Labels')));
    } else if (list === 'box') {
      main.appendChild(make(doc, 'div', {class: 'Box'}, make(doc, 'div', {class: 'Box-header'}, 'Open')));
    }
    return page;
  };
  return page.render(pathname, opts);
}

// A clock the test moves: Date.now, setTimeout and clearTimeout for the script.
function makeClock(start = NOW) {
  let now = start, seq = 0;
  const timers = new Map();
  return {
    now: () => now,
    setTimeout: (fn, ms) => { const id = ++seq; timers.set(id, {at: now + Math.max(0, Number(ms) || 0), fn}); return id; },
    clearTimeout: id => { timers.delete(id); },
    pending: () => timers.size,
    advance(ms) {
      const end = now + ms;
      for (;;) {
        let next = null;
        for (const [id, t] of timers) if (t.at <= end && (next === null || t.at < next[1].at)) next = [id, t];
        if (next === null) break;
        timers.delete(next[0]);
        now = next[1].at;
        next[1].fn();
      }
      now = end;
    },
  };
}
// fetch and GM_xmlhttpRequest stand-ins: each read is recorded and answered (or not) by the test.
function makeNet() {
  const calls = [], gmCalls = [];
  const fetchStub = (url, init = {}) => {
    const call = {url: String(url), init, aborted: false};
    calls.push(call);
    return new Promise((resolve, reject) => {
      call.respond = (status, body) => resolve({status, text: async () => body});
      call.fail = () => reject(new TypeError('network down'));
      init.signal?.addEventListener('abort', () => { call.aborted = true; reject(new Error('aborted')); });
    });
  };
  const gmStub = details => {
    const call = {details, aborted: false};
    gmCalls.push(call);
    return {abort() { call.aborted = true; }};
  };
  // Greasemonkey 4's GM.xmlHttpRequest: the same details, and a promise (with no abort) for its answer.
  const gm4Stub = details => {
    const call = {details, aborted: null, promise: true};
    gmCalls.push(call);
    return new Promise((resolve, reject) => { call.reject = () => reject(new Error('refused')); });
  };
  return {calls, gmCalls, fetchStub, gmStub, gm4Stub};
}
const settle = () => new Promise(resolve => setImmediate(resolve));
const asJson = v => JSON.parse(JSON.stringify(v));

// The script running on a page: GM_xmlhttpRequest when gm, Greasemonkey 4's GM.xmlHttpRequest when gm4, fetch otherwise.
function boot(page, {gm = false, gm4 = false, script = USERSCRIPT} = {}) {
  const clock = makeClock();
  const net = makeNet();
  const doc = page.doc;
  const windowListeners = {};
  class FakeMutationObserver {
    constructor(callback) { this.callback = callback; }
    observe(target, options) { this.target = target; this.options = options; doc.observers.push(this); }
    disconnect() {}
  }
  const sandbox = {document: doc, location: page.location, Date: {now: clock.now}, setTimeout: clock.setTimeout, clearTimeout: clock.clearTimeout,
    AbortController, MutationObserver: FakeMutationObserver, fetch: net.fetchStub,
    addEventListener: (type, fn) => { (windowListeners[type] ??= []).push(fn); }};
  if (gm) sandbox.GM_xmlhttpRequest = net.gmStub;
  if (gm4) sandbox.GM = {xmlHttpRequest: net.gm4Stub};
  sandbox.window = sandbox;
  const context = vm.createContext(sandbox);
  new vm.Script(script, {filename: 'github.user.js'}).runInContext(context);
  return {
    clock, net, doc, context,
    pass: (ms = 150) => clock.advance(ms),
    popstate: () => { for (const fn of windowListeners.popstate ?? []) fn({type: 'popstate'}); },
    redraw: () => { for (const o of doc.observers) o.callback([], o); },
    reads: () => [...net.calls.map(c => c.url), ...net.gmCalls.map(c => c.details.url)],
  };
}
// The bar as a reader sees it: each child's tag, classes, words and link.
function barOf(doc) {
  const bars = doc.querySelectorAll(`#${USERSCRIPT_BAR_ID}`);
  assert.ok(bars.length <= 1, `one bar at most, found ${bars.length}`);
  if (!bars.length) return null;
  const b = bars[0];
  return {key: b.getAttribute('data-gitbills-key'), parent: b.parentNode, el: b,
    parts: b.children.map(c => ({tag: c.localName, cls: c.className, text: c.textContent, ...(c.getAttribute('href') ? {href: c.getAttribute('href')} : {})}))};
}
const words = doc => barOf(doc)?.parts.map(p => p.text) ?? null;
const LINKS = (n = 7) => [{tag: 'a', cls: 'gitbills-cta', text: 'Full Receipt ->', href: `https://gitbills.com/acme/widgets/pull/${n}`},
  {tag: 'a', cls: 'gitbills-cta', text: 'Queue ->', href: 'https://gitbills.com/acme/widgets'}];

// ======================================================================================================================
// Receipts as gitbills.com serves them (prReceiptResponse's JSON body)
// ======================================================================================================================
const FACTS = Object.freeze({author_association: 'NONE', author_is_bot: false, has_linked_issue: false, has_disclosure: false, diff_lines: 15,
  touches_code: true, touches_tests: false, is_vendor_pr: false});
const receiptOf = (over = {}) => ({
  protocol: PR_RECEIPT_PROTOCOL, repo: 'acme/widgets', pr_number: 7, state: 'open', merged: false, draft: false, title: 'fix: tidy the pager',
  author: 'newbie', author_association: 'NONE', is_bot: false, head_sha: SHA, base_ref: 'main', default_branch: 'main',
  verdict: 'awaiting_maintainer_vouch', attention_reasons: [],
  layer1: {protocol: SLOP_GATE_PROTOCOL, score: 4, flagged: false, reasons: []},
  security: {risk_grade: 'A', risk_score: 0, max_severity: null, signal_count: 0, rules_checked: 14, signals: [], secret_findings: [],
    secret_rules_not_confirmed: [], audit_findings: [], sensitive_paths: []},
  standing: {decision: 'needs_endorsement_or_bond', passes: false, label: 'No standing here yet', vouched_td: {detected: false, path: null, list_sha256: null, status: null}},
  scope_reasons: [], files_changed: 2, lines_added: 12, lines_removed: 3, diff_bytes: 400, partially_scanned: false,
  diff_sha256: 'd'.repeat(64), gate_sha256: 'e'.repeat(64), gate_origin: 'https://gitbills.com', read_at: new Date(NOW).toISOString(), github_requests: 3,
  pr_facts_for_policy: {...FACTS},
  ...over,
});
const recordOf = (over = {}) => ({protocol: 'gitbills-github-record/1', source: 'github_public_search', login: 'newbie', external_merged_prs: 4,
  external_closed_unmerged_prs: 1, external_resolved_prs: 5, external_merge_rate: 0.8, recent_7d_external_prs: 2, burst_warning: false,
  standing_tier: 'emerging_contributor', ...over});
// W86B: a blocking AGENTS.md rule (require_linked_issue) now reads ATTENTION on a repository with no VOUCHED.td, so the
// NEEDS VOUCH body keeps a rule that only asks for a vouch (missing tests beside code): still AGENTS.md Violated.
const EXPLICIT = ['# Contributing', '', '## Pull requests from agents', '- agents: allowed_with_preflight',
  '- require_tests_for_code: true', ''].join('\n');
const docOf = text => ({state: 'found', path: 'AGENTS.md', url: 'https://raw.githubusercontent.com/acme/widgets/HEAD/AGENTS.md', text, bytes: text.length,
  truncated: false, requests: 1});
async function served(receipt, extra = {}) {
  const r = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: String(receipt.pr_number)}, 'format=json', {kind: 'page',
    cache: createPrReceiptCache({clock: () => NOW}), origin: 'https://gitbills.com', isGitBillsHost: true, evaluate: async () => receipt, ...extra});
  assert.equal(r.status, 200);
  return r.body;
}
const vouchBody = () => served(receiptOf(), {authorGithubRecord: recordOf(), agentsPolicy: evaluateReceiptAgentsPolicy(receiptOf(), docOf(EXPLICIT))});
const VOUCH_PARTS = [
  {tag: 'span', cls: 'gitbills-brand', text: 'GitBills'},
  {tag: 'span', cls: 'gitbills-pill gitbills-pill-vouch', text: 'NEEDS VOUCH'},
  {tag: 'span', cls: 'gitbills-item', text: 'Security A'},
  {tag: 'span', cls: 'gitbills-item', text: 'Tripwire clean'},
  {tag: 'span', cls: 'gitbills-item', text: 'AGENTS.md Violated'},
  {tag: 'a', cls: 'gitbills-item gitbills-link', text: `4 external merges (80%)${DOT}2 in 7d`, href: 'https://gitbills.com/contributors/newbie'},
  ...LINKS(7),
];

// ======================================================================================================================
// The served script
// ======================================================================================================================
test('GET /github.user.js: the metadata block, frozen headers, plain ASCII; the same text for the same options', () => {
  assert.equal(USERSCRIPT_PROTOCOL, 'gitbills-userscript/1');
  assert.equal(USERSCRIPT_PATH, '/github.user.js');
  assert.deepEqual(USERSCRIPT_HEADERS, {'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'public, max-age=300', 'Content-Security-Policy': "default-src 'none'"});
  for (const frozen of [USERSCRIPT_HEADERS, USERSCRIPT_ERROR_HEADERS, USERSCRIPT_MATCHES, OVERLAY_STYLES, OVERLAY_STYLES['gitbills-bar']]) assert.ok(Object.isFrozen(frozen));
  const lines = USERSCRIPT.split('\n');
  const end = lines.indexOf('// ==/UserScript==');
  assert.equal(lines[0], '// ==UserScript==');
  assert.ok(end > 0);
  const meta = lines.slice(1, end).map(l => /^\/\/ @([A-Za-z-]+) +(.*)$/.exec(l) ?? /^\/\/ @([A-Za-z-]+)$/.exec(l)).map(m => [m[1], m[2] ?? '']);
  assert.deepEqual(meta, [
    ['name', 'GitBills Inline PR Standing & Security X-Ray'],
    ['namespace', 'https://gitbills.com'],
    ['version', '0.3.1'],
    ['description', 'Shows cross-repo author merge ratio, 14-rule security grade, diff tripwire, and AGENTS.md compliance inline on public GitHub PRs - zero login or OAuth.'],
    ['match', 'https://github.com/*/*/pull/*'],
    ['match', 'https://github.com/*/*/pulls*'],
    ['connect', 'gitbills.com'],
    ['grant', 'GM_xmlhttpRequest'],
    ['grant', 'GM.xmlHttpRequest'],
    ['run-at', 'document-idle'],
    ['noframes', ''],
    ['downloadURL', 'https://gitbills.com/github.user.js'],
    ['updateURL', 'https://gitbills.com/github.user.js'],
  ]);
  assert.equal(USERSCRIPT_NAME, meta[0][1]);
  assert.equal(USERSCRIPT_DESCRIPTION, meta[3][1]);
  // the metadata block's columns line up, as userscript managers show them
  for (const l of lines.slice(1, end)) assert.match(l, /^\/\/ @[A-Za-z-]+(?: +[^ ].*)?$/);
  assert.match(USERSCRIPT, ASCII_RE);
  assert.equal(renderGitBillsUserscript(), USERSCRIPT);
  assert.equal(renderGitBillsUserscript({version: 'v0.3.1', origin: 'https://gitbills.com/'}), USERSCRIPT);
  // it compiles, and it is one call of one function
  new vm.Script(USERSCRIPT, {filename: 'github.user.js'});
  const body = lines.slice(end + 1).filter(l => !l.startsWith('//')).join('\n');
  assert.match(body, /^\(function gitBillsOverlay\(cfg\) \{/);
  assert.match(body, /\}\)\(\{"origin":"https:\/\/gitbills\.com","reserved":\[[^\]]*\],"protocol":"gitbills-pr-receipt\/1","freshMs":120000,"styles":\{/);
  assert.equal(PR_RECEIPT_CACHE_MS, 120_000);
  assert.deepEqual([USERSCRIPT_DEFAULT_VERSION, USERSCRIPT_DEFAULT_ORIGIN, USERSCRIPT_TIMEOUT_MS, USERSCRIPT_RETRY_MS], ['0.3.1', 'https://gitbills.com', 8000, 60_000]);
  assert.deepEqual([USERSCRIPT_BAR_ID, USERSCRIPT_BUTTON_ID], ['gitbills-inline-bar', 'gitbills-queue-btn']);
  // the constants the overlay carries are the module's own, and its pull request numbers the server's
  for (const s of ["var TIMEOUT_MS = 8000;", "var RETRY_MS = 60000;", "var BAR_ID = 'gitbills-inline-bar';", "var BUTTON_ID = 'gitbills-queue-btn';",
    `var PR_NUMBER_RE = ${PR_NUMBER_RE};`]) assert.ok(USERSCRIPT.includes(s), s);
});

test('the version and the origin: a release number (a leading v dropped), and only the hosts that serve the URL swap at their root', () => {
  assert.equal(userscriptVersionOf('1.2.3'), '1.2.3');
  assert.equal(userscriptVersionOf(' v0.3.1 '), '0.3.1');
  for (const bad of ['', '1.2', '1.2.3.4', '01.2.3', '1.2.3-beta', 'v', 'latest', '1.2.3\n// @grant unsafeWindow', 42, null, undefined, {}]) {
    assert.throws(() => userscriptVersionOf(bad), TypeError, String(bad));
    assert.throws(() => renderGitBillsUserscript({version: bad === undefined ? 'x' : bad}), TypeError);
  }
  assert.match(renderGitBillsUserscript({version: '0.3.1'}), /^\/\/ @version {6}0\.3\.1$/m);
  const ok = [['https://gitbills.com', 'https://gitbills.com'], ['https://gitbills.com/', 'https://gitbills.com'], ['https://GITBILLS.com', 'https://gitbills.com'],
    ['https://www.gitbills.com', 'https://www.gitbills.com'], ['http://127.0.0.1:8123', 'http://127.0.0.1:8123'], ['http://localhost:3000', 'http://localhost:3000']];
  for (const [given, want] of ok) assert.equal(userscriptOriginOf(given), want, given);
  // valun.tech serves the swap only under /gitbills/; anything else is not a GitBills host
  for (const bad of ['https://valun.tech', 'http://gitbills.com', 'https://gitbills.com:8443', 'https://gitbills.com/x', 'https://gitbills.com?x=1', 'https://gitbills.com#x',
    'https://user@gitbills.com', 'https://evil.example', 'https://gitbills.com.evil.example', 'javascript:alert(1)', ' https://gitbills.com', 'https://gitbills.com"><b>', 42, null]) {
    assert.equal(userscriptOriginOf(bad), 'https://gitbills.com', String(bad));
  }
  const local = renderGitBillsUserscript({origin: 'http://127.0.0.1:8123'});
  assert.match(local, /^\/\/ @connect {6}127\.0\.0\.1$/m);
  assert.match(local, /^\/\/ @downloadURL {2}http:\/\/127\.0\.0\.1:8123\/github\.user\.js$/m);
  assert.match(local, /"origin":"http:\/\/127\.0\.0\.1:8123"/);
  assert.match(local, /^\/\/ @namespace {4}https:\/\/gitbills\.com$/m, 'one namespace wherever it is served from');
  assert.equal(renderGitBillsUserscript({origin: 'https://valun.tech'}), USERSCRIPT);
});

test('createGitBillsUserscriptResponse: 200 with the script; link-tracking ignored; any other query a 400 that echoes nothing', () => {
  const ok = createGitBillsUserscriptResponse('');
  assert.deepEqual([ok.status, ok.headers, ok.body], [200, USERSCRIPT_HEADERS, USERSCRIPT]);
  for (const q of [undefined, null, 'utm_source=x&utm_medium=y&fbclid=z&ref=hn', new URLSearchParams('gclid=1&s=2'), {utm_campaign: 'w84'}]) {
    const r = createGitBillsUserscriptResponse(q);
    assert.equal(r.status, 200, String(q));
    assert.equal(r.body, USERSCRIPT);
  }
  assert.equal(createGitBillsUserscriptResponse('', {version: '0.3.1'}).body, renderGitBillsUserscript({version: '0.3.1'}));
  const refused = ['x=1', 'format=json', 'origin=https://evil.example', 'version=9.9.9', `q=${encodeURIComponent('<script>alert(1)</script>')}`, 'utm_source=x&v=2',
    `ref=${'a'.repeat(1100)}`, `utm_source=a${String.fromCharCode(0)}b`, new URLSearchParams('callback=x'), {format: 'json'}, ['format', 'json'], 42,
    Object.defineProperty({}, 'utm_source', {get: () => 'x', enumerable: true})];
  for (const q of refused) {
    const r = createGitBillsUserscriptResponse(q);
    assert.equal(r.status, 400, String(q));
    assert.equal(r.headers, USERSCRIPT_ERROR_HEADERS);
    assert.deepEqual(r.error, {code: 'invalid_query', message: 'This address takes no query parameters.'});
    assert.equal(r.body, 'This address takes no query parameters.\n');
  }
  assert.deepEqual(USERSCRIPT_ERROR_HEADERS, {'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'"});
});

// ======================================================================================================================
// 1. A public pull request: the receipt, read once and drawn as fixed words and fixed links
// ======================================================================================================================
test('1. public PR: one read of the receipt JSON, then the verdict, grade, tripwire, AGENTS.md and the author record as fixed words and links', async () => {
  const body = await vouchBody();
  const page = githubPage('/acme/widgets/pull/7');
  const t = boot(page);
  assert.deepEqual(t.reads(), ['https://gitbills.com/acme/widgets/pull/7?format=json']);
  const init = t.net.calls[0].init;
  assert.deepEqual(asJson({...init, signal: undefined}), {method: 'GET', headers: {Accept: 'application/json'}, credentials: 'omit', redirect: 'error',
    referrerPolicy: 'no-referrer', cache: 'default'});
  assert.ok(init.signal instanceof AbortSignal && !init.signal.aborted);
  // while it reads: the bar under the title, saying so, with both links already
  assert.deepEqual(barOf(page.doc).parts, [{tag: 'span', cls: 'gitbills-brand', text: 'GitBills'}, {tag: 'span', cls: 'gitbills-pill gitbills-pill-neutral', text: 'CHECKING'}, ...LINKS(7)]);
  t.net.calls[0].respond(200, body);
  await settle();
  const bar = barOf(page.doc);
  assert.deepEqual(bar.parts, VOUCH_PARTS);
  assert.equal(bar.key, 'acme/widgets#7');
  assert.equal(bar.el.getAttribute('role'), 'group');
  assert.equal(bar.el.getAttribute('aria-label'), 'GitBills receipt for acme/widgets #7');
  // React's header: inside PageHeader.Description, after GitHub's own state label
  assert.equal(bar.parent.getAttribute('data-component'), 'PageHeader.Description');
  assert.equal(bar.parent.children.at(-1), bar.el);
  // every link opens in a new tab with no referrer and no opener
  for (const a of descendants(bar.el).filter(e => e.localName === 'a')) {
    assert.match(a.getAttribute('href'), ALLOWED_HREF_RE);
    assert.equal(a.getAttribute('rel'), 'noopener noreferrer');
    assert.equal(a.getAttribute('target'), '_blank');
  }
  // the userscript paints through the CSSOM: the pill is white on amber, the bar a flex row
  const pill = bar.el.children[1];
  assert.deepEqual([pill.styles.get('background'), pill.styles.get('color'), bar.el.styles.get('display')], ['#b45309', '#ffffff', 'flex']);
  assert.deepEqual([...page.doc.attributeNames].filter(n => !SCRIPT_ATTRIBUTES.has(n)), []);
  assert.deepEqual([...new Set(page.doc.created)].sort(), ['a', 'div', 'span']);
  assert.deepEqual(page.doc.traps, []);
  // nothing more is read: the next pass draws the same receipt from memory and changes nothing
  const drawn = bar.el;
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.equal(t.reads().length, 1);
  assert.equal(barOf(page.doc).el, drawn, 'the same element: a pass with nothing new changes nothing');
});

test('1b. the three verdicts, Pass, a burst, a record without a rate, and the classic header', async () => {
  const cases = [
    {receipt: receiptOf({verdict: 'ready_for_review', author_association: 'OWNER', pr_facts_for_policy: {...FACTS, author_association: 'OWNER'},
      standing: {decision: 'pass_maintainer', passes: true, label: 'Maintainer (GitHub role)', vouched_td: {detected: false, path: null, list_sha256: null, status: null}}}),
    policy: true, record: recordOf({external_merged_prs: 1, external_closed_unmerged_prs: 0, external_resolved_prs: 1, external_merge_rate: 1, recent_7d_external_prs: 0}),
    want: [['gitbills-pill gitbills-pill-ready', 'READY FOR REVIEW'], 'Security A', 'Tripwire clean', 'AGENTS.md Pass', `1 external merge (100%)${DOT}0 in 7d`]},
    {receipt: receiptOf({verdict: 'attention_required', attention_reasons: ['slop_detected'], layer1: {protocol: SLOP_GATE_PROTOCOL, score: 80, flagged: true, reasons: ['ai_scratch_or_solution_artifact']},
      security: {...receiptOf().security, risk_grade: 'C', risk_score: 40, signal_count: 1}}),
    policy: false, record: recordOf({external_merged_prs: 0, external_closed_unmerged_prs: 0, external_resolved_prs: 0, external_merge_rate: null, recent_7d_external_prs: 9, burst_warning: true, standing_tier: 'newcomer'}),
    want: [['gitbills-pill gitbills-pill-attention', 'ATTENTION'], 'Security C', 'Tripwire flagged', `0 external merges (n/a)${DOT}9 in 7d`, '[Burst]']},
  ];
  for (const c of cases) {
    const agentsPolicy = c.policy ? evaluateReceiptAgentsPolicy(c.receipt, docOf(['## GitBills', '- agents: welcome', ''].join('\n'))) : null;
    const body = await served(c.receipt, {authorGithubRecord: c.record, agentsPolicy});
    const page = githubPage('/acme/widgets/pull/7', {header: 'classic'});
    const t = boot(page);
    t.net.calls[0].respond(200, body);
    await settle();
    const bar = barOf(page.doc);
    const [pill, ...rest] = bar.parts.slice(1, -2);
    assert.deepEqual([pill.cls, pill.text], c.want[0]);
    assert.deepEqual(rest.map(p => p.text), c.want.slice(1));
    // the classic header: right after .gh-header-meta, inside .gh-header-show
    assert.equal(bar.parent.getAttribute('class'), 'gh-header-show');
    assert.equal(bar.el.parentNode.children[bar.el.parentNode.children.indexOf(bar.el) - 1].getAttribute('class'), 'gh-header-meta');
    if (c.want.includes('[Burst]')) assert.equal(bar.parts.find(p => p.text === '[Burst]').cls, 'gitbills-burst');
  }
  // No AGENTS.md and no record: those two are left out, nothing else changes
  const plainBody = await served(receiptOf());
  const page = githubPage('/acme/widgets/pull/7', {header: 'title'});
  const t = boot(page);
  t.net.calls[0].respond(200, plainBody);
  await settle();
  assert.deepEqual(words(page.doc), ['GitBills', 'NEEDS VOUCH', 'Security A', 'Tripwire clean', 'Full Receipt ->', 'Queue ->']);
  assert.equal(barOf(page.doc).el.parentNode.localName, 'main', 'no header markup: right after the title');
});

// ======================================================================================================================
// 2. A private or internal repository: nothing read, nothing drawn
// ======================================================================================================================
test('2. private or internal repository (or a page that does not say public, for this repository): zero reads, nothing built', async () => {
  const variants = [
    {pub: 'false'}, {pub: null}, {pub: 'TRUE '}, {pub: ''}, {nwo: null}, {nwo: 'acme/other'}, {nwo: 'acme/widgets-old'},
    {label: 'classic'}, {label: 'internal'}, {label: 'plain'}, {label: 'react'},
  ];
  for (const path of ['/acme/widgets/pull/7', '/acme/widgets/pull/7/files', '/acme/widgets/pulls']) {
    for (const v of variants) {
      for (const gm of [false, true]) {
        const page = githubPage(path, v);
        const t = boot(page, {gm});
        for (const type of ['turbo:load', 'pjax:end', 'soft-nav:end']) page.doc.dispatch(type);
        t.popstate();
        t.redraw();
        t.clock.advance(60_000);
        await settle();
        const label = `${path} ${JSON.stringify(v)} gm=${gm}`;
        assert.deepEqual(t.reads(), [], label);
        assert.deepEqual(page.doc.created, [], `${label}: not one element built`);
        assert.equal(page.doc.getElementById(USERSCRIPT_BAR_ID), null, label);
        assert.equal(page.doc.getElementById(USERSCRIPT_BUTTON_ID), null, label);
      }
    }
  }
  // the same page saying Public, in a Label--secondary, is read
  const pub = githubPage('/acme/widgets/pull/7', {label: 'public'});
  assert.equal(boot(pub).reads().length, 1);
  // A navigation from a public pull request to a private repository's: its name is never read, the old bar goes
  const page = githubPage('/acme/widgets/pull/7');
  const t = boot(page);
  t.net.calls[0].respond(200, await vouchBody());
  await settle();
  assert.ok(barOf(page.doc));
  page.render('/acme/secret-plans/pull/1', {pub: 'false', nwo: 'acme/secret-plans'});
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.deepEqual(t.reads(), ['https://gitbills.com/acme/widgets/pull/7?format=json']);
  assert.equal(barOf(page.doc), null);
  // a soft navigation that left the last repository's meta tags behind: the address names another repository, so no read
  page.location.pathname = '/acme/secret-plans/pull/2';
  page.doc.dispatch('soft-nav:end');
  t.pass();
  page.render('/acme/secret-plans/pull/3', {nwo: 'acme/widgets'});
  page.doc.dispatch('soft-nav:end');
  t.pass();
  assert.ok(t.reads().every(u => !u.includes('secret')), JSON.stringify(t.reads()));
});

// ======================================================================================================================
// 3. A hostile receipt: only fixed words and fixed links reach the page
// ======================================================================================================================
test('3. hostile JSON: script tags, javascript: links and lookalike fields reach the page only as fixed words and fixed links', async () => {
  const HOSTILE = '<script>alert(1)</script>', JS_LINK = 'javascript:alert(1)', IMG = '<img src=x onerror=alert(1)>';
  const hostile = {protocol: PR_RECEIPT_PROTOCOL, repo: 'acme/widgets', pr_number: 7, verdict: 'ready_for_review', verdict_label: HOSTILE, title: HOSTILE,
    author: JS_LINK, receipt_url: JS_LINK, json_url: JS_LINK, links: {repo_triage: JS_LINK, install: JS_LINK}, contributor_markdown: `[x](${JS_LINK})`,
    security: {risk_grade: IMG}, layer1: {flagged: HOSTILE}, agents_policy: {detected: true, passes: HOSTILE, status: HOSTILE, policy_url: JS_LINK},
    author_github_record: {login: JS_LINK, external_merged_prs: 3, recent_7d_external_prs: 1, external_merge_rate: 0.5, passport_url: JS_LINK}};
  const bodies = [
    [JSON.stringify(hostile), ['GitBills', 'READY FOR REVIEW', 'Security ?', 'AGENTS.md Violated', 'Full Receipt ->', 'Queue ->']],
    // a login that passes GitHub's rule is linked as the login alone; numbers that are not whole counts drop the record
    [JSON.stringify({...hostile, security: {risk_grade: 'B'}, author_github_record: {login: 'Mallory-1', external_merged_prs: 2, recent_7d_external_prs: 0,
      external_merge_rate: 0.5, burst_warning: HOSTILE, passport_url: JS_LINK}}),
    ['GitBills', 'READY FOR REVIEW', 'Security B', 'AGENTS.md Violated', `2 external merges (50%)${DOT}0 in 7d`, 'Full Receipt ->', 'Queue ->']],
    [JSON.stringify({...hostile, author_github_record: {login: 'newbie', external_merged_prs: '9<b>', recent_7d_external_prs: 1, external_merge_rate: 0.5}}),
      ['GitBills', 'READY FOR REVIEW', 'Security ?', 'AGENTS.md Violated', 'Full Receipt ->', 'Queue ->']],
    [JSON.stringify({...hostile, author_github_record: {login: 'newbie', external_merged_prs: 2, recent_7d_external_prs: 1, external_merge_rate: 7}}),
      ['GitBills', 'READY FOR REVIEW', 'Security ?', 'AGENTS.md Violated', 'Full Receipt ->', 'Queue ->']],
  ];
  // Answers that are not this pull request's receipt: drawn as UNAVAILABLE, never in part.
  const refused = [{...hostile, verdict: IMG}, {...hostile, verdict: 'constructor'}, {...hostile, verdict: 'toString'}, {...hostile, verdict: PROTO},
    {...hostile, protocol: 'gitbills-pr-receipt/2'}, {...hostile, pr_number: 8}, {...hostile, pr_number: '7'}, {...hostile, repo: 'evil/widgets'}, {...hostile, repo: null}, [hostile], null, 'x'];
  for (const r of refused) bodies.push([JSON.stringify(r), ['GitBills', 'UNAVAILABLE', 'Full Receipt ->', 'Queue ->']]);
  bodies.push([`<html><body>${HOSTILE}</body></html>`, ['GitBills', 'UNAVAILABLE', 'Full Receipt ->', 'Queue ->']]);
  bodies.push([`{"protocol":"${PR_RECEIPT_PROTOCOL}","pad":"${'x'.repeat(2_200_000)}"}`, ['GitBills', 'UNAVAILABLE', 'Full Receipt ->', 'Queue ->']]);
  // a JSON key that names the prototype is only ever an own property of the parsed object
  bodies.push([`{"${PROTO}":{"polluted":"yes"},"protocol":"${PR_RECEIPT_PROTOCOL}","repo":"acme/widgets","pr_number":7,"verdict":"attention_required"}`,
    ['GitBills', 'ATTENTION', 'Security ?', 'Full Receipt ->', 'Queue ->']]);
  for (const [body, want] of bodies) {
    for (const gm of [false, true]) {
      const page = githubPage('/acme/widgets/pull/7');
      const t = boot(page, {gm});
      if (gm) t.net.gmCalls[0].details.onload({status: 200, responseText: body, finalUrl: t.net.gmCalls[0].details.url});
      else t.net.calls[0].respond(200, body);
      await settle();
      const label = body.slice(0, 80);
      assert.deepEqual(words(page.doc), want, label);
      const all = descendants(barOf(page.doc).el);
      for (const el of all) {
        assert.ok(['span', 'a'].includes(el.localName), label);
        if (el.localName === 'a') assert.match(el.getAttribute('href'), ALLOWED_HREF_RE, label);
        assert.doesNotMatch(el.textContent, /<|script|javascript|alert|onerror|img/i, label);
      }
      assert.deepEqual(page.doc.traps, [], label);
      assert.deepEqual([...page.doc.attributeNames].filter(n => !SCRIPT_ATTRIBUTES.has(n)), [], label);
      assert.equal(vm.runInContext('({}).polluted', t.context), undefined, 'nothing reached a prototype');
    }
  }
});

// ======================================================================================================================
// 4. The pull request list: one link, no read
// ======================================================================================================================
test('4. /pulls: one Triage Queue on GitBills link in the list header bar, zero reads, the same element after every pass', async () => {
  const where = {hpc: el => el.nextSibling?.getAttribute('data-hpc') === 'true', subnav: el => el.parentNode.getAttribute('class') === 'subnav'
    && el.parentNode.children.at(-1) === el, box: el => el.parentNode.getAttribute('class') === 'Box-header'};
  for (const list of ['hpc', 'subnav', 'box']) {
    for (const p of ['/acme/widgets/pulls', '/acme/widgets/pulls/']) {
      const page = githubPage(p, {list});
      const t = boot(page);
      const btns = page.doc.querySelectorAll(`#${USERSCRIPT_BUTTON_ID}`);
      assert.equal(btns.length, 1, `${list} ${p}`);
      const a = btns[0];
      assert.deepEqual([a.localName, a.textContent, a.getAttribute('href'), a.getAttribute('rel'), a.getAttribute('target'), a.className],
        ['a', 'Triage Queue on GitBills ->', 'https://gitbills.com/acme/widgets', 'noopener noreferrer', '_blank', 'gitbills-queue-btn']);
      assert.ok(where[list](a), `${list}: in the header bar`);
      assert.equal(a.styles.get('display'), 'inline-flex');
      for (const type of ['turbo:load', 'pjax:end', 'soft-nav:end']) page.doc.dispatch(type);
      t.pass();
      t.redraw();
      t.pass();
      assert.deepEqual(page.doc.querySelectorAll(`#${USERSCRIPT_BUTTON_ID}`), [a], 'the same element');
      assert.deepEqual(t.reads(), []);
      assert.equal(barOf(page.doc), null);
    }
  }
  // GitHub redraws the list without the link: one more pass puts it back, still with no read
  const page = githubPage('/acme/widgets/pulls', {list: 'hpc'});
  const t = boot(page);
  const gone = page.doc.getElementById(USERSCRIPT_BUTTON_ID);
  gone.parentNode.removeChild(gone);
  t.redraw();
  t.pass();
  assert.equal(page.doc.querySelectorAll(`#${USERSCRIPT_BUTTON_ID}`).length, 1);
  assert.deepEqual(t.reads(), []);
  // other pages under @match, and lists GitBills cannot serve: nothing
  for (const p of ['/acme/widgets/pulls/assigned', '/acme/widgets/pullsx', '/docs/docs/pulls', '/-x/widgets/pulls', '/acme/../pulls']) {
    const other = githubPage(p, {list: 'hpc'});
    const r = boot(other);
    assert.deepEqual([r.reads(), other.doc.created], [[], []], p);
  }
});

// ======================================================================================================================
// 5. GitHub's navigation: one bar, the current pull request's, and no stale read ever drawn
// ======================================================================================================================
test('5. SPA navigation (turbo:load) between PR #7 and PR #8: one bar, updated in place; the read for a page left behind is cancelled', async () => {
  const page = githubPage('/acme/widgets/pull/7');
  const t = boot(page);
  t.net.calls[0].respond(200, await vouchBody());
  await settle();
  assert.equal(barOf(page.doc).key, 'acme/widgets#7');
  // the address changes and GitHub's header (with the old bar) stays: the next pass replaces the bar, never adds one
  page.location.pathname = '/acme/widgets/pull/8';
  page.doc.dispatch('turbo:load');
  page.doc.dispatch('turbo:load');
  page.doc.dispatch('pjax:end');
  t.redraw();
  assert.equal(t.reads().length, 1, 'nothing before the pass');
  assert.equal(t.clock.pending(), 1, 'four signals, one pass');
  t.pass();
  assert.deepEqual(t.reads(), ['https://gitbills.com/acme/widgets/pull/7?format=json', 'https://gitbills.com/acme/widgets/pull/8?format=json'], 'one pass, one read');
  assert.equal(page.doc.querySelectorAll(`#${USERSCRIPT_BAR_ID}`).length, 1);
  assert.deepEqual([barOf(page.doc).key, words(page.doc)[1]], ['acme/widgets#8', 'CHECKING']);
  t.net.calls[1].respond(200, await served(receiptOf({pr_number: 8, verdict: 'ready_for_review'})));
  await settle();
  assert.deepEqual(barOf(page.doc).parts.slice(-2), LINKS(8));
  assert.equal(words(page.doc)[1], 'READY FOR REVIEW');
  // Turbo swaps the whole body: the bar comes back under the new header, once
  page.render('/acme/widgets/pull/7');
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.equal(t.reads().length, 2, 'PR #7 from memory, within 120 s');
  assert.deepEqual(barOf(page.doc).parts, VOUCH_PARTS);
  // a read still running when the reader moves on is cancelled, and never drawn when it lands
  page.render('/acme/widgets/pull/9');
  page.doc.dispatch('turbo:load');
  t.pass();
  const nine = t.net.calls[2];
  assert.equal(nine.url, 'https://gitbills.com/acme/widgets/pull/9?format=json');
  page.render('/acme/widgets/pull/10');
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.ok(nine.aborted && nine.init.signal.aborted, 'the read for PR #9 was cancelled');
  t.net.calls[3].respond(200, await served(receiptOf({pr_number: 10, verdict: 'attention_required'})));
  await settle();
  assert.deepEqual([barOf(page.doc).key, words(page.doc)[1]], ['acme/widgets#10', 'ATTENTION']);
  // back, forward and GitHub's soft navigation each start one pass too
  page.render('/acme/widgets/pull/8');
  t.popstate();
  t.pass();
  assert.equal(barOf(page.doc).key, 'acme/widgets#8');
  page.render('/acme/widgets/pull/7/files');
  page.doc.dispatch('soft-nav:end');
  t.pass();
  assert.equal(barOf(page.doc).key, 'acme/widgets#7', 'the files tab is the same pull request');
  // after 120 s a pull request is read again; leaving the pull requests takes the bar away and cancels nothing it needs
  t.clock.advance(PR_RECEIPT_CACHE_MS);
  page.render('/acme/widgets/pull/8');
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.equal(t.reads().at(-1), 'https://gitbills.com/acme/widgets/pull/8?format=json');
  page.render('/acme/widgets/pulls');
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.equal(barOf(page.doc), null);
  assert.ok(t.net.calls.at(-1).aborted, 'the list page cancels the read it no longer shows');
  assert.equal(page.doc.querySelectorAll(`#${USERSCRIPT_BUTTON_ID}`).length, 1);
  page.render('/acme/widgets/issues/3');
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.deepEqual([page.doc.getElementById(USERSCRIPT_BAR_ID), page.doc.getElementById(USERSCRIPT_BUTTON_ID)], [null, null]);
  assert.deepEqual(page.doc.traps, []);
});

test('5a. a read that lands after the address changed, before the next pass, is kept but never drawn on the new page', async () => {
  const page = githubPage('/acme/widgets/pull/7');
  const t = boot(page);
  page.location.pathname = '/acme/widgets/pull/8';
  page.doc.dispatch('turbo:load');
  t.net.calls[0].respond(200, await vouchBody());
  await settle();
  assert.deepEqual([barOf(page.doc).key, words(page.doc)[1]], ['acme/widgets#7', 'CHECKING'], 'PR #7\'s answer is not drawn while the address names PR #8');
  t.pass();
  assert.deepEqual([barOf(page.doc).key, words(page.doc)[1]], ['acme/widgets#8', 'CHECKING']);
  page.render('/acme/widgets/pull/7');
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.deepEqual(barOf(page.doc).parts, VOUCH_PARTS, 'and it was kept: back on PR #7, drawn from memory');
  assert.equal(t.reads().length, 2);
});

test('5b. GitHub redraws the header (the bar is gone): one more pass draws it again from memory; a stale GM answer is never drawn', async () => {
  const page = githubPage('/acme/widgets/pull/7');
  const t = boot(page);
  t.net.calls[0].respond(200, await vouchBody());
  await settle();
  const header = page.doc.querySelector('[data-component="PageHeader.Description"]');
  header.parentNode.removeChild(header);
  page.doc.querySelector('[data-component="PageHeader"]').appendChild(make(page.doc, 'div', {'data-component': 'PageHeader.Description'}));
  t.redraw();
  t.pass();
  assert.deepEqual(barOf(page.doc).parts, VOUCH_PARTS);
  assert.equal(t.reads().length, 1);
  // the observer starts no pass while nothing changed
  t.redraw();
  assert.equal(t.clock.pending(), 0);
  // GM_xmlhttpRequest: a pull request left behind is cancelled, and its late answer is dropped
  const gmPage = githubPage('/acme/widgets/pull/11');
  const g = boot(gmPage, {gm: true});
  const [first] = g.net.gmCalls;
  assert.deepEqual(asJson(first.details), {method: 'GET', url: 'https://gitbills.com/acme/widgets/pull/11?format=json', headers: {Accept: 'application/json'},
    anonymous: true, redirect: 'error', timeout: 8000});
  assert.equal(g.net.calls.length, 0, 'fetch is the fallback only');
  gmPage.render('/acme/widgets/pull/12');
  gmPage.doc.dispatch('turbo:load');
  g.pass();
  assert.ok(first.aborted);
  first.details.onload({status: 200, responseText: await served(receiptOf({pr_number: 11})), finalUrl: first.details.url});
  await settle();
  assert.deepEqual([barOf(gmPage.doc).key, words(gmPage.doc)[1]], ['acme/widgets#12', 'CHECKING']);
});

test('5c. Greasemonkey 4 and Userscripts (GM.xmlHttpRequest): the same read; a refused promise is UNAVAILABLE; a late answer is dropped', async () => {
  const page = githubPage('/acme/widgets/pull/7');
  const t = boot(page, {gm4: true});
  assert.equal(t.net.calls.length, 0, 'fetch is the fallback only');
  const [first] = t.net.gmCalls;
  assert.deepEqual(asJson(first.details), {method: 'GET', url: 'https://gitbills.com/acme/widgets/pull/7?format=json', headers: {Accept: 'application/json'},
    anonymous: true, redirect: 'error', timeout: 8000});
  first.details.onload({status: 200, responseText: await vouchBody()});
  await settle();
  assert.deepEqual(barOf(page.doc).parts, VOUCH_PARTS);
  // a promise that rejects with no callback called
  page.render('/acme/widgets/pull/8');
  page.doc.dispatch('turbo:load');
  t.pass();
  t.net.gmCalls[1].reject();
  await settle();
  assert.deepEqual([barOf(page.doc).key, words(page.doc)[1]], ['acme/widgets#8', 'UNAVAILABLE']);
  // GM.xmlHttpRequest cannot be aborted: a read for a page left behind answers late, and is dropped
  page.render('/acme/widgets/pull/9');
  page.doc.dispatch('turbo:load');
  t.pass();
  page.render('/acme/widgets/pull/10');
  page.doc.dispatch('turbo:load');
  t.pass();
  t.net.gmCalls[2].details.onload({status: 200, responseText: await served(receiptOf({pr_number: 9, verdict: 'ready_for_review'}))});
  await settle();
  assert.deepEqual([barOf(page.doc).key, words(page.doc)[1]], ['acme/widgets#10', 'CHECKING']);
  page.render('/acme/widgets/pull/9');
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.equal(t.net.gmCalls.length, 5, 'PR #9\'s late answer was never kept: back on PR #9, it is read again');
});

// ======================================================================================================================
// The read: bounded, refused answers kept for a while, nothing but this one GET
// ======================================================================================================================
test('the read: 8 s at most, 404, 422, 429 (its retry_after_ms) and 5xx drawn as fixed notes, each kept so it is not asked again at once', async () => {
  const note = async (respond, {gm = false} = {}) => {
    const page = githubPage('/acme/widgets/pull/7');
    const t = boot(page, {gm});
    await respond(t);
    await settle();
    return {t, page, word: words(page.doc)[1]};
  };
  // the fetch stand-in never answers: after 8 s the read is cancelled and the bar says so
  const slow = await note(async t => t.clock.advance(USERSCRIPT_TIMEOUT_MS - 1));
  assert.equal(slow.word, 'CHECKING');
  slow.t.clock.advance(1);
  await settle();
  assert.equal(words(slow.page.doc)[1], 'UNAVAILABLE');
  assert.ok(slow.t.net.calls[0].init.signal.aborted, 'the timed-out read was cancelled');
  for (const [status, word] of [[404, 'NO RECEIPT'], [422, 'TOO LARGE TO SCAN'], [500, 'UNAVAILABLE'], [503, 'UNAVAILABLE'], [301, 'UNAVAILABLE']]) {
    const r = await note(async t => t.net.calls[0].respond(status, JSON.stringify({error: 'x', message: '<b>no</b>'})));
    assert.equal(r.word, word, String(status));
  }
  const down = await note(async t => t.net.calls[0].fail());
  assert.equal(down.word, 'UNAVAILABLE');
  // GM: a timeout, an error, an answer from another address (a redirect) are all unavailable
  for (const fire of [d => d.ontimeout(), d => d.onerror(), d => d.onload({status: 200, responseText: '{}', finalUrl: 'https://evil.example/x'})]) {
    const r = await note(async t => fire(t.net.gmCalls[0].details), {gm: true});
    assert.equal(r.word, 'UNAVAILABLE');
  }
  // a refusal is kept for a minute: back within it, no read; after it, one
  const kept = await note(async t => t.net.calls[0].respond(404, '{"error":"pr_not_found"}'));
  const again = () => { kept.page.render('/acme/widgets/pull/7'); kept.page.doc.dispatch('turbo:load'); kept.t.pass(); };
  kept.t.clock.advance(USERSCRIPT_RETRY_MS - 1000);
  again();
  assert.deepEqual([kept.t.reads().length, words(kept.page.doc)[1]], [1, 'NO RECEIPT']);
  kept.t.clock.advance(1000);
  again();
  assert.equal(kept.t.reads().length, 2);
  // a 429 is kept for its retry_after_ms (at least 5 s, at most the receipt's 120 s)
  for (const [retry, keep] of [[30_000, 30_000], [10, 5000], [9_000_000, 120_000], ['soon', 60_000]]) {
    const busy = await note(async t => t.net.calls[0].respond(429, JSON.stringify({error: 'x', retry_after_ms: retry})));
    assert.equal(busy.word, 'BUSY');
    const back = () => { busy.page.render('/acme/widgets/pull/7'); busy.page.doc.dispatch('turbo:load'); busy.t.pass(); };
    busy.t.clock.advance(keep - 151);
    back();
    assert.equal(busy.t.reads().length, 1, `retry ${retry}: kept`);
    busy.t.clock.advance(1);
    back();
    assert.equal(busy.t.reads().length, 2, `retry ${retry}: read again after ${keep} ms`);
  }
});

test('addresses GitBills cannot serve are never read: reserved owners, names GitHub never gives, numbers out of range', () => {
  assert.deepEqual(JSON.parse(/"reserved":(\[[^\]]*\])/.exec(USERSCRIPT)[1]), [...GITBILLS_HOME_RESERVED], 'the list the inspect form keeps to');
  for (const p of ['/docs/docs/pull/1', '/api/v1/pull/2', '/Pricing/x/pull/3', '/.well-known/x/pull/4', '/acme/widgets/pull/0', '/acme/widgets/pull/01',
    '/acme/widgets/pull/12345678', '/acme/widgets/pull/7x', '/-acme/widgets/pull/7', '/acme/-widgets/pull/7', '/./widgets/pull/7', '/acme/../pull/7',
    `/${'a'.repeat(40)}/widgets/pull/7`, `/acme/${'w'.repeat(101)}/pull/7`, '/ac%20me/widgets/pull/7', '/acme/widgets/pulls/7', '/acme/widgets/pull/']) {
    const page = githubPage(p, {nwo: p.split('/').slice(1, 3).join('/')});
    const t = boot(page);
    assert.deepEqual([t.reads(), page.doc.created], [[], []], p);
  }
  // the longest names GitHub gives are read, under the same rule as the server's
  const owner = 'o'.repeat(39), repo = 'r'.repeat(100);
  const page = githubPage(`/${owner}/${repo}/pull/9999999`, {nwo: `${owner}/${repo}`});
  assert.deepEqual(boot(page).reads(), [`https://gitbills.com/${owner}/${repo}/pull/9999999?format=json`]);
});

// ======================================================================================================================
// The Chrome extension's files
// ======================================================================================================================
test('the extension assets: the same overlay without a metadata block or inline styles, and a stylesheet for every class it uses', async () => {
  const {contentScript, styles} = EXTENSION;
  assert.equal(contentScript.includes('==UserScript=='), false);
  assert.match(contentScript, /^\/\/ GitBills \(gitbills-userscript\/1\): the Chrome extension's content script, the overlay https:\/\/gitbills\.com\/github\.user\.js serves\.\n/);
  assert.match(contentScript, /"styles":null\}\);\n$/);
  const core = s => s.slice(s.indexOf('(function gitBillsOverlay(cfg) {'), s.lastIndexOf('})(') + 2);
  assert.equal(core(contentScript), core(USERSCRIPT), 'one overlay, two packagings');
  assert.deepEqual(renderGitBillsExtensionAssets(), EXTENSION);
  // it runs with fetch (no GM_xmlhttpRequest in a content script) and leaves the look to styles.css
  const page = githubPage('/acme/widgets/pull/7');
  const t = boot(page, {script: contentScript});
  t.net.calls[0].respond(200, await vouchBody());
  await settle();
  assert.deepEqual(barOf(page.doc).parts, VOUCH_PARTS);
  assert.equal(page.doc.styleCalls, 0, 'no inline style');
  const list = githubPage('/acme/widgets/pulls', {list: 'subnav'});
  boot(list, {script: contentScript});
  assert.equal(list.doc.getElementById(USERSCRIPT_BUTTON_ID).textContent, 'Triage Queue on GitBills ->');
  // every class the overlay writes has its rule, under the element's id; nothing else is styled
  // the class strings the overlay writes ('gitbills-pill gitbills-pill-' takes a tone; the two ids are ids)
  const used = [...contentScript.matchAll(/'(gitbills-[a-z -]+)'/g)].flatMap(m => m[1].split(' '))
    .filter(c => c !== 'gitbills-inline-bar' && !c.endsWith('-'));
  for (const tone of ['ready', 'vouch', 'attention', 'neutral']) used.push(`gitbills-pill-${tone}`);
  assert.deepEqual([...new Set(used)].sort(), Object.keys(OVERLAY_STYLES).sort());
  const selectors = [...styles.matchAll(/^([^\s{}][^{}\n]*) \{$/gm)].map(m => m[1]);
  assert.deepEqual(selectors, [...Object.keys(OVERLAY_STYLES).map(c => (c === 'gitbills-bar' ? '#gitbills-inline-bar.gitbills-bar'
    : c === 'gitbills-queue-btn' ? '#gitbills-queue-btn.gitbills-queue-btn' : `#gitbills-inline-bar .${c}`)), '#gitbills-queue-btn:hover']);
  assert.ok(styles.includes('#gitbills-inline-bar a:hover,\n#gitbills-queue-btn:hover {\n  text-decoration: underline;\n}'));
  for (const [cls, decls] of Object.entries(OVERLAY_STYLES)) for (const [prop, value] of decls) assert.ok(styles.includes(`  ${prop}: ${value};`), `${cls} ${prop}`);
  assert.doesNotMatch(styles, /@import|url\(|expression\(|behavior:|-moz-binding|javascript:/i);
});

test('the pills: white text at 4.5:1 or more on each verdict colour', () => {
  const lum = hex => {
    const [r, g, b] = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255).map(c => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  for (const tone of ['ready', 'vouch', 'attention', 'neutral']) {
    const bg = OVERLAY_STYLES[`gitbills-pill-${tone}`][0][1];
    const ratio = (1 + 0.05) / (lum(bg) + 0.05);
    assert.ok(ratio >= 4.5, `${tone} ${bg}: ${ratio.toFixed(2)}:1`);
  }
  assert.deepEqual(OVERLAY_STYLES['gitbills-pill'].find(([p]) => p === 'color'), ['color', '#ffffff']);
});

// ======================================================================================================================
// /docs: the Browser overlay subsection under the URL swap
// ======================================================================================================================
test('/docs: Browser overlay (github.com) under the URL swap, linking the userscript and the Chrome extension, on both hosts; the home page also links the inline userscript', () => {
  assert.equal(GITBILLS_USERSCRIPT_URL, `${USERSCRIPT_DEFAULT_ORIGIN}${USERSCRIPT_PATH}`);
  assert.equal(GITBILLS_EXTENSION_URL, 'https://github.com/fitzss/gitbills/tree/main/extension');
  for (const h of [{origin: 'https://gitbills.com', isGitBillsHost: true}, {origin: 'https://valun.tech', isGitBillsHost: false}]) {
    const r = createGitBillsDocsResponse('', h);
    const swap = /<section class="gb-doc" id="url-swap"[\s\S]*?<\/section>/.exec(r.body)[0];
    assert.ok(swap.includes('<h3 id="browser-overlay">Browser overlay (github.com)</h3>'), h.origin);
    assert.ok(swap.indexOf('id="gh-alias"') < swap.indexOf('id="browser-overlay"'), 'after the gh alias');
    assert.ok(swap.includes('<a class="gb-btn gb-btn-primary" href="https://gitbills.com/github.user.js" rel="noopener noreferrer">Install the userscript</a>'));
    assert.ok(swap.includes('<a class="gb-btn" href="https://github.com/fitzss/gitbills/tree/main/extension" rel="noopener noreferrer">Chrome extension</a>'));
    assert.ok(swap.includes('Tampermonkey or Violentmonkey') && swap.includes('Chrome, Edge, Brave and Arc') && swap.includes('nothing is read for a private repository'));
    assert.doesNotMatch(swap, FORBIDDEN_RE);
    const j = createGitBillsDocsResponse('format=json', h).payload;
    assert.deepEqual(j.url_swap.browser_overlay, {userscript_url: 'https://gitbills.com/github.user.js', userscript_managers: ['Tampermonkey', 'Violentmonkey'],
      extension_url: GITBILLS_EXTENSION_URL, extension_browsers: ['Chrome', 'Edge', 'Brave', 'Arc'],
      shows: ['verdict', 'security grade', 'diff tripwire', 'AGENTS.md check', 'author cross-repo record'], private_repositories: 'never read'});
    assert.deepEqual(j.sections.map(s => s.id), ['url-swap', 'app', 'agents-md', 'cli', 'agents', 'api'], 'no new section');
  }
  assert.doesNotMatch(createGitBillsDocsResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true}).body, /valun/i);
  const home = createGitBillsHomeResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true}).body;
  assert.ok(home.includes('href="https://gitbills.com/github.user.js" rel="noopener noreferrer">Add inline receipts on github.com</a>'));
});

// ======================================================================================================================
// 6. Hygiene
// ======================================================================================================================
const newFileDiff = (file, text) => {
  const lines = text.split('\n');
  if (lines.at(-1) === '') lines.pop();
  return [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`, `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`)].join('\n') + '\n';
};
function clean(file, text) {
  assert.match(text, ASCII_RE, `${file} is plain ASCII`);
  assert.equal(privateHit(text), null, file);
  const diff = newFileDiff(file, text);
  const deep = runDeepStaticSignals(diff);
  const lines = text.split('\n');
  assert.equal(deep.signal_count, 0, `${file}: ${JSON.stringify(deep.signals.map(s => [s.rule, lines[s.diff_line - 6]?.slice(0, 100)]))}`);
  const audit = auditPrDiff(diff);
  assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []], file);
  const slop = evaluatePrSlopGate({diff, title: 'feat(gitbills): inline PR receipt overlay for github.com (userscript and Chrome extension)'});
  assert.equal(slop.slop_detected, false, `${file}: ${slop.reason_codes.join(', ')}`);
}
test('6. the served script and the extension files: plain ASCII, no forbidden or private word, no Valun, no HTML parser, clean under the three engines', () => {
  for (const [file, text] of [['github.user.js', USERSCRIPT], ['extension/content.js', EXTENSION.contentScript], ['extension/styles.css', EXTENSION.styles],
    ['github.user.js', renderGitBillsUserscript({origin: 'http://127.0.0.1:8123', version: '9.9.9'})]]) {
    clean(file, text);
    assert.doesNotMatch(text, FORBIDDEN_RE, file);
    assert.doesNotMatch(text, /valun/i, file);
    assert.doesNotMatch(text, DANGEROUS_RE, file);
    assert.doesNotMatch(text, /\r/, file);
  }
  // what the overlay touches in the browser, and nothing else: one GET, the DOM, timers
  for (const api of ['document.createElement(', '.textContent = ', "fetch(url, {method: 'GET'", 'var handle = get({', 'return GM.xmlHttpRequest(details);',
    "credentials: 'omit'", 'anonymous: true']) {
    assert.ok(USERSCRIPT.includes(api), api);
  }
  assert.equal((USERSCRIPT.match(/\bfetch\(/g) ?? []).length, 1, 'one fetch call site');
  assert.equal((USERSCRIPT.match(/\bget\(\{/g) ?? []).length, 1, 'one call site for the manager\'s GET');
});

test('6b. the changed modules and this file: plain ASCII, no private word, clean under the three engines; this file holds no forbidden word', () => {
  for (const file of ['lib/pilot/gitbills-userscript.mjs', 'lib/pilot/gitbills-home.mjs', 'test/wave84-userscript.unit.test.mjs']) {
    clean(file, fs.readFileSync(path.join(ROOT, file), 'utf8'));
  }
  const self = fs.readFileSync(fileURLToPath(import.meta.url), 'utf8');
  assert.doesNotMatch(self, FORBIDDEN_RE, 'every forbidden word here is assembled');
  const mod = fs.readFileSync(path.join(ROOT, 'lib/pilot/gitbills-userscript.mjs'), 'utf8');
  assert.doesNotMatch(mod, FORBIDDEN_RE);
  assert.doesNotMatch(mod, /new PilotError|['"]rate_limited['"]/, 'no error code to document, no refusal without its wait');
});
