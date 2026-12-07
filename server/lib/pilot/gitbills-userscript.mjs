// GitBills' browser overlay (Wave 84, gitbills-userscript/1): a public pull request's GitBills receipt, inline on
// github.com, as a userscript (Tampermonkey, Violentmonkey, Userscripts) and as the Chrome extension's content script.
//   GET /github.user.js  createGitBillsUserscriptResponse (USERSCRIPT_HEADERS): renderGitBillsUserscript's script, its
//                        metadata block first. Link-tracking parameters are ignored; any other query is a 400.
//   renderGitBillsExtensionAssets: the same overlay as fitzss/gitbills extension/content.js (no metadata block; with
//                        no GM API there, it reads with fetch) and extension/styles.css (OVERLAY_STYLES as a
//                        stylesheet), so both run one code.
//
// What the overlay does, on github.com:
//   /<owner>/<repo>/pull/<number>[/...]  reads <origin>/<owner>/<repo>/pull/<number>?format=json, the receipt's public
//       JSON (Access-Control-Allow-Origin *), once: with the manager's GM_xmlhttpRequest or GM.xmlHttpRequest, else
//       fetch (github.com's CSP lets an extension's content script fetch it, never a page script); 8 seconds at most,
//       kept in memory for PR_RECEIPT_CACHE_MS (120 s) per pull request, a refusal for a minute (a 429 for its
//       retry_after_ms). It draws one bar, #gitbills-inline-bar, under the title: the verdict (READY FOR REVIEW, NEEDS
//       VOUCH or ATTENTION), the security grade, the diff tripwire, the AGENTS.md check when the repository has one,
//       the author's cross-repo record (linked to their standing page), and links to the receipt and the queue.
//   /<owner>/<repo>/pulls  one link, #gitbills-queue-btn, to the repository's triaged queue. No request at all.
//   GitHub's navigation (turbo:load, pjax:end, soft-nav:end, popstate, and the page's own redraws) is followed,
//   coalesced into one pass per 150 ms; a read for a page left behind is cancelled and never drawn.
// What it never does:
//   - read anything for a repository GitHub's page does not call public, for this very repository: its
//     octolytics-dimension-repository_public meta must say true and its octolytics-dimension-repository_nwo meta must
//     name the address's owner/repo, and no Private or Internal label may show. Otherwise nothing is read and nothing
//     drawn, so a private repository's name never leaves the browser.
//   - build an element from text: createElement and textContent only, no HTML parser and no code from a string.
//   - write an address from the receipt's words: every link is the origin and the address's validated owner,
//     repository and number, or a login checked against GitHub's own rule.
//   - keep anything: no storage, no cookies (the request is anonymous), nothing sent but the read; never in a frame.
//
// Wiring (the release integrator's, lib/http.mjs): GET /github.user.js and GET /gitbills/github.user.js on both hosts,
// createGitBillsUserscriptResponse(url.searchParams) with the default origin: the overlay reads the URL swap at the root
// of gitbills.com, which valun.tech serves only under /gitbills/.
import {GITBILLS_HOME_RESERVED} from './gitbills-home.mjs';
import {PR_RECEIPT_CACHE_MS, PR_RECEIPT_PROTOCOL} from './gitbills-url-swap.mjs';
import {DEEP_STATIC_RULE_IDS} from './tab-clearing.mjs';

export const USERSCRIPT_PROTOCOL = 'gitbills-userscript/1';
export const USERSCRIPT_PATH = '/github.user.js';
export const USERSCRIPT_DEFAULT_VERSION = '0.3.0';
export const USERSCRIPT_DEFAULT_ORIGIN = 'https://gitbills.com';
export const USERSCRIPT_NAME = 'GitBills Inline PR Standing & Security X-Ray';
export const USERSCRIPT_DESCRIPTION = `Shows cross-repo author merge ratio, ${DEEP_STATIC_RULE_IDS.length}-rule security grade, diff tripwire, and AGENTS.md `
  + 'compliance inline on public GitHub PRs - zero login or OAuth.';
export const USERSCRIPT_MATCHES = Object.freeze(['https://github.com/*/*/pull/*', 'https://github.com/*/*/pulls*']);
export const USERSCRIPT_BAR_ID = 'gitbills-inline-bar';
export const USERSCRIPT_BUTTON_ID = 'gitbills-queue-btn';
// How long one read may take, and how long a refusal is kept before the same pull request is read again.
export const USERSCRIPT_TIMEOUT_MS = 8000;
export const USERSCRIPT_RETRY_MS = 60_000;

export const USERSCRIPT_HEADERS = Object.freeze({
  'Content-Type': 'text/javascript; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=300',
  'Content-Security-Policy': "default-src 'none'",
});
export const USERSCRIPT_ERROR_HEADERS = Object.freeze({
  'Content-Type': 'text/plain; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
  'Content-Security-Policy': "default-src 'none'",
});

const deepFreeze = o => {
  for (const v of Object.values(o)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
};
// The overlay's look, one list of declarations per class: the userscript sets them on each element through the CSSOM
// (GitHub's CSP never blocks that, and the script loads no stylesheet), and the extension ships them as styles.css.
// Colours are GitHub's own variables (light and dark themes), with light-theme fallbacks; the pills are white on a
// fixed colour, 4.5:1 or more in either theme.
export const OVERLAY_STYLES = deepFreeze({
  'gitbills-bar': [['display', 'flex'], ['flex-wrap', 'wrap'], ['align-items', 'center'], ['gap', '6px 10px'], ['margin', '8px 0'],
    ['padding', '6px 10px'], ['border', '1px solid var(--borderColor-default, #d1d9e0)'], ['border-radius', '6px'],
    ['background', 'var(--bgColor-muted, #f6f8fa)'], ['color', 'var(--fgColor-default, #1f2328)'], ['font-size', '12px'], ['line-height', '20px']],
  'gitbills-brand': [['font-weight', '600']],
  'gitbills-pill': [['display', 'inline-block'], ['padding', '0 8px'], ['border-radius', '999px'], ['color', '#ffffff'], ['font-size', '11px'],
    ['font-weight', '600'], ['letter-spacing', '0.02em']],
  'gitbills-pill-ready': [['background', '#047857']],
  'gitbills-pill-vouch': [['background', '#b45309']],
  'gitbills-pill-attention': [['background', '#be123c']],
  'gitbills-pill-neutral': [['background', '#57606a']],
  'gitbills-item': [['color', 'var(--fgColor-muted, #59636e)']],
  'gitbills-link': [['color', 'var(--fgColor-accent, #0969da)'], ['text-decoration', 'none']],
  'gitbills-burst': [['color', 'var(--fgColor-danger, #d1242f)'], ['font-weight', '600']],
  'gitbills-cta': [['color', 'var(--fgColor-accent, #0969da)'], ['font-weight', '600'], ['text-decoration', 'none']],
  'gitbills-queue-btn': [['display', 'inline-flex'], ['align-items', 'center'], ['margin', '0 8px 8px 0'], ['padding', '3px 12px'],
    ['border', '1px solid var(--borderColor-default, #d1d9e0)'], ['border-radius', '6px'], ['background', 'var(--bgColor-default, #ffffff)'],
    ['color', 'var(--fgColor-accent, #0969da)'], ['font-size', '14px'], ['font-weight', '600'], ['line-height', '20px'], ['text-decoration', 'none']],
});

// ------------------------------------------------------------------------------------------------ the overlay
/**
 * The overlay itself, run as it is in the browser: the script carries this function's source and calls it with cfg
 * ({origin, reserved, protocol, freshMs, styles}). It references nothing outside its parameter.
 */
function gitBillsOverlay(cfg) {
  'use strict';
  var ORIGIN = cfg.origin;
  var RESERVED = cfg.reserved;
  var PROTOCOL = cfg.protocol;
  var STYLES = cfg.styles;
  var FRESH_MS = cfg.freshMs;
  var BAR_ID = 'gitbills-inline-bar';
  var BUTTON_ID = 'gitbills-queue-btn';
  var TIMEOUT_MS = 8000;
  var RETRY_MS = 60000;
  var PASS_MS = 150;
  var MAX_ENTRIES = 64;
  var MAX_CHARS = 2097152;
  var MAX_MISSES = 40;
  var OWNER_RE = /^[A-Za-z0-9_.-]{1,39}$/;
  var REPO_RE = /^[A-Za-z0-9_.-]{1,100}$/;
  var PR_NUMBER_RE = /^[1-9][0-9]{0,6}$/;
  var LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$/;
  var GRADE_RE = /^[A-F]$/;
  var PR_PATH_RE = /^\/([^/]+)\/([^/]+)\/pull\/([^/]+)(?:\/[^?#]*)?$/;
  var PULLS_PATH_RE = /^\/([^/]+)\/([^/]+)\/pulls\/?$/;
  var VERDICTS = {
    ready_for_review: {label: 'READY FOR REVIEW', tone: 'ready'},
    awaiting_maintainer_vouch: {label: 'NEEDS VOUCH', tone: 'vouch'},
    attention_required: {label: 'ATTENTION', tone: 'attention'}
  };
  var NOTES = {loading: 'CHECKING', not_found: 'NO RECEIPT', too_large: 'TOO LARGE TO SCAN', busy: 'BUSY', unavailable: 'UNAVAILABLE'};
  var DOT = ' ' + String.fromCharCode(0xb7) + ' ';
  var cache = new Map();
  var inflight = null;
  var timer = null;
  var watched = null;
  var lastPath = null;
  var misses = 0;
  var stamps = 0;

  function has(o, key) { return Object.prototype.hasOwnProperty.call(o, key); }
  function plainObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
  function whole(n) { return typeof n === 'number' && n >= 0 && n <= 1e9 && Math.floor(n) === n; }
  function validName(s, re) { return re.test(s) && s !== '.' && s !== '..' && s.charAt(0) !== '-'; }
  function repoOf(owner, repo) {
    if (!validName(owner, OWNER_RE) || !validName(repo, REPO_RE) || RESERVED.indexOf(owner.toLowerCase()) !== -1) return null;
    var slug = (owner + '/' + repo).toLowerCase();
    return {owner: owner, repo: repo, slug: slug};
  }
  // The pull request an address names, or null.
  function prOf(path) {
    var m = PR_PATH_RE.exec(path);
    if (!m || !PR_NUMBER_RE.test(m[3])) return null;
    var r = repoOf(m[1], m[2]);
    if (!r) return null;
    r.number = Number(m[3]);
    r.key = r.slug + '#' + m[3];
    return r;
  }
  // The repository whose pull request list an address names, or null.
  function pullsOf(path) {
    var m = PULLS_PATH_RE.exec(path);
    var r = m ? repoOf(m[1], m[2]) : null;
    if (r) r.key = r.slug;
    return r;
  }

  // ---------- the page must say public, for this very repository ----------
  function metaContent(name) {
    var tag = document.querySelector('meta[name="' + name + '"]');
    var value = tag ? tag.getAttribute('content') : null;
    return typeof value === 'string' ? value.trim() : null;
  }
  function isPublic(r) {
    if (metaContent('octolytics-dimension-repository_public') !== 'true') return false;
    var nwo = metaContent('octolytics-dimension-repository_nwo');
    if (nwo === null || nwo.toLowerCase() !== r.slug) return false;
    var labels = document.querySelectorAll('.Label--secondary, [data-variant="secondary"], #repository-container-header .Label');
    for (var i = 0; i < labels.length; i++) {
      var text = String(labels[i].textContent || '').trim();
      if (text === 'Private' || text === 'Internal') return false;
    }
    return true;
  }

  // ---------- the addresses: the origin and validated parts only ----------
  function receiptUrl(r) { return ORIGIN + '/' + encodeURIComponent(r.owner) + '/' + encodeURIComponent(r.repo) + '/pull/' + r.number; }
  function queueUrl(r) { return ORIGIN + '/' + encodeURIComponent(r.owner) + '/' + encodeURIComponent(r.repo); }
  function standingUrl(login) { return ORIGIN + '/contributors/' + encodeURIComponent(login); }

  // ---------- the read ----------
  function failure(code, keepMs) { return {state: 'error', code: code, keepMs: keepMs || RETRY_MS}; }
  function parse(text) {
    try { return JSON.parse(text); } catch (e) { return null; }
  }
  function waitOf(text) {
    var data = typeof text === 'string' && text.length <= 4096 ? parse(text) : null;
    var ms = plainObject(data) ? data.retry_after_ms : null;
    return whole(ms) ? Math.min(Math.max(ms, 5000), FRESH_MS) : RETRY_MS;
  }
  function recordOf(rec) {
    if (!plainObject(rec) || typeof rec.login !== 'string' || !LOGIN_RE.test(rec.login)) return null;
    var rate = rec.external_merge_rate;
    if (!whole(rec.external_merged_prs) || !whole(rec.recent_7d_external_prs)) return null;
    if (rate !== null && !(typeof rate === 'number' && rate >= 0 && rate <= 1)) return null;
    return {login: rec.login, merged: rec.external_merged_prs, rate: rate, recent: rec.recent_7d_external_prs, burst: rec.burst_warning === true};
  }
  // The receipt as validated values only: nothing the pull request or the response wrote is ever shown as it came.
  function viewOf(data, r) {
    if (!plainObject(data) || data.protocol !== PROTOCOL || data.pr_number !== r.number) return null;
    if (typeof data.repo !== 'string' || data.repo.toLowerCase() !== r.slug) return null;
    if (typeof data.verdict !== 'string' || !has(VERDICTS, data.verdict)) return null;
    var sec = plainObject(data.security) ? data.security : {};
    var l1 = plainObject(data.layer1) ? data.layer1 : {};
    var ap = plainObject(data.agents_policy) && data.agents_policy.detected === true ? data.agents_policy : null;
    return {
      verdict: data.verdict,
      grade: typeof sec.risk_grade === 'string' && GRADE_RE.test(sec.risk_grade) ? sec.risk_grade : null,
      tripwire: typeof l1.flagged === 'boolean' ? l1.flagged : null,
      agents: ap ? ap.passes === true : null,
      record: recordOf(data.author_github_record)
    };
  }
  function outcome(status, text, r) {
    if (status === 200) {
      var view = typeof text === 'string' && text.length <= MAX_CHARS ? viewOf(parse(text), r) : null;
      return view ? {state: 'done', view: view, keepMs: FRESH_MS} : failure('unavailable');
    }
    if (status === 404) return failure('not_found');
    if (status === 422) return failure('too_large');
    if (status === 429) return failure('busy', waitOf(text));
    return failure('unavailable');
  }
  // The userscript manager's cross-origin GET: GM_xmlhttpRequest (Tampermonkey, Violentmonkey), else the promise-style
  // GM.xmlHttpRequest (Greasemonkey 4, Userscripts for Safari), else null.
  function managerGet() {
    if (typeof GM_xmlhttpRequest === 'function') return GM_xmlhttpRequest;
    if (typeof GM === 'object' && GM !== null && typeof GM.xmlHttpRequest === 'function') return function (details) { return GM.xmlHttpRequest(details); };
    return null;
  }
  // One GET: the manager's where it grants one, else fetch (the receipt's JSON allows any origin; github.com's CSP
  // lets a content script's fetch through, not a page script's). done gets {status, text}, or null when the read failed
  // or took longer than TIMEOUT_MS; never after the returned function cancels it.
  function request(url, done) {
    var finished = false;
    var cancel = null;
    var guard = null;
    function finish(value) {
      if (finished) return;
      finished = true;
      if (guard !== null) clearTimeout(guard);
      done(value);
    }
    guard = setTimeout(function () {
      guard = null;
      if (cancel) cancel();
      finish(null);
    }, TIMEOUT_MS);
    try {
      var get = managerGet();
      if (get) {
        var handle = get({
          method: 'GET', url: url, headers: {Accept: 'application/json'}, anonymous: true, redirect: 'error', timeout: TIMEOUT_MS,
          onload: function (res) {
            var moved = res && typeof res.finalUrl === 'string' && res.finalUrl !== '' && res.finalUrl !== url;
            finish(res && !moved ? {status: res.status, text: res.responseText} : null);
          },
          onerror: function () { finish(null); },
          ontimeout: function () { finish(null); }
        });
        if (handle && typeof handle.then === 'function') handle.then(null, function () { finish(null); });
        cancel = function () { if (handle && typeof handle.abort === 'function') handle.abort(); };
      } else if (typeof fetch === 'function') {
        var ctl = typeof AbortController === 'function' ? new AbortController() : null;
        cancel = function () { if (ctl) ctl.abort(); };
        fetch(url, {method: 'GET', headers: {Accept: 'application/json'}, credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer',
          cache: 'default', signal: ctl ? ctl.signal : undefined})
          .then(function (res) { return res.text().then(function (text) { return {status: res.status, text: text}; }); })
          .then(function (value) { finish(value); }, function () { finish(null); });
      } else {
        finish(null);
      }
    } catch (e) {
      finish(null);
    }
    return function () {
      if (finished) return;
      finished = true;
      if (guard !== null) clearTimeout(guard);
      if (cancel) cancel();
    };
  }

  // ---------- what is kept: in memory only, per pull request ----------
  function remember(key, result) {
    result.stamp = String(++stamps);
    result.at = Date.now();
    cache.delete(key);
    cache.set(key, result);
    if (cache.size > MAX_ENTRIES) cache.delete(cache.keys().next().value);
  }
  function recall(key) {
    var hit = cache.get(key);
    if (!hit) return null;
    var age = Date.now() - hit.at;
    if (age >= 0 && age < hit.keepMs) return hit;
    cache.delete(key);
    return null;
  }
  function stop() {
    if (!inflight) return;
    var cancel = inflight.cancel;
    inflight = null;
    cancel();
  }
  function load(r) {
    if (inflight && inflight.key === r.key) return;
    stop();
    var mine = {key: r.key, cancel: null};
    inflight = mine;
    mine.cancel = request(receiptUrl(r) + '?format=json', function (value) {
      if (inflight === mine) inflight = null;
      remember(r.key, value === null ? failure('unavailable') : outcome(value.status, value.text, r));
      var now = prOf(String(location.pathname || ''));
      if (now && now.key === r.key && isPublic(now)) showPr(now);
    });
  }

  // ---------- the elements: createElement and textContent only ----------
  function paint(el, classes) {
    if (!STYLES) return;
    var names = classes.split(' ');
    for (var i = 0; i < names.length; i++) {
      if (!has(STYLES, names[i])) continue;
      var decls = STYLES[names[i]];
      for (var j = 0; j < decls.length; j++) el.style.setProperty(decls[j][0], decls[j][1]);
    }
  }
  function node(tag, classes, text) {
    var el = document.createElement(tag);
    el.className = classes;
    paint(el, classes);
    if (text !== undefined) el.textContent = text;
    return el;
  }
  function link(text, href, classes) {
    var a = node('a', classes, text);
    a.setAttribute('href', href);
    a.setAttribute('target', '_blank');
    a.setAttribute('rel', 'noopener noreferrer');
    return a;
  }
  function recordText(rec) {
    var rate = rec.rate === null ? 'n/a' : Math.round(rec.rate * 100) + '%';
    return rec.merged + (rec.merged === 1 ? ' external merge' : ' external merges') + ' (' + rate + ')' + DOT + rec.recent + ' in 7d';
  }
  function bar(r, result) {
    var el = node('div', 'gitbills-bar');
    el.setAttribute('id', BAR_ID);
    el.setAttribute('role', 'group');
    el.setAttribute('aria-label', 'GitBills receipt for ' + r.owner + '/' + r.repo + ' #' + r.number);
    el.setAttribute('data-gitbills-key', r.key);
    el.setAttribute('data-gitbills-stamp', result.stamp || 'loading');
    el.appendChild(node('span', 'gitbills-brand', 'GitBills'));
    if (result.state === 'done') {
      var v = result.view;
      var verdict = VERDICTS[v.verdict];
      el.appendChild(node('span', 'gitbills-pill gitbills-pill-' + verdict.tone, verdict.label));
      el.appendChild(node('span', 'gitbills-item', 'Security ' + (v.grade || '?')));
      if (v.tripwire !== null) el.appendChild(node('span', 'gitbills-item', v.tripwire ? 'Tripwire flagged' : 'Tripwire clean'));
      if (v.agents !== null) el.appendChild(node('span', 'gitbills-item', v.agents ? 'AGENTS.md Pass' : 'AGENTS.md Violated'));
      if (v.record) {
        el.appendChild(link(recordText(v.record), standingUrl(v.record.login), 'gitbills-item gitbills-link'));
        if (v.record.burst) el.appendChild(node('span', 'gitbills-burst', '[Burst]'));
      }
    } else {
      el.appendChild(node('span', 'gitbills-pill gitbills-pill-neutral', has(NOTES, result.code) ? NOTES[result.code] : NOTES.unavailable));
    }
    el.appendChild(link('Full Receipt ->', receiptUrl(r), 'gitbills-cta'));
    el.appendChild(link('Queue ->', queueUrl(r), 'gitbills-cta'));
    return el;
  }
  function clear(id) {
    for (var i = 0; i < 16; i++) {
      var old = document.getElementById(id);
      if (!old || !old.parentNode) return;
      old.parentNode.removeChild(old);
    }
  }
  function place(spot, el) {
    if (spot.mode === 'after') spot.node.parentNode.insertBefore(el, spot.node.nextSibling);
    else if (spot.mode === 'before') spot.node.parentNode.insertBefore(el, spot.node);
    else spot.node.appendChild(el);
  }
  // Under the title: the classic header's meta line, its header, the React header's description, or the title itself.
  function barSpot() {
    var n = document.querySelector('.gh-header-meta');
    if (n && n.parentNode) return {node: n, mode: 'after'};
    n = document.querySelector('.gh-header-show');
    if (n) return {node: n, mode: 'append'};
    n = document.querySelector('[data-component="PageHeader.Description"]');
    if (n) return {node: n, mode: 'append'};
    n = document.querySelector('main h1');
    if (n && n.parentNode) return {node: n, mode: 'after'};
    return null;
  }
  // The pull request list's header bar: the classic subnav, above the React list, or the classic box header.
  function buttonSpot() {
    var n = document.querySelector('.subnav');
    if (n) return {node: n, mode: 'append'};
    n = document.querySelector('[data-hpc]');
    if (n && n.parentNode) return {node: n, mode: 'before'};
    n = document.querySelector('.Box-header');
    if (n) return {node: n, mode: 'append'};
    return null;
  }
  function draw(r, result) {
    var spot = barSpot();
    clear(BAR_ID);
    if (!spot) {
      if (++misses > MAX_MISSES) watched = null;
      return;
    }
    misses = 0;
    place(spot, bar(r, result));
  }

  // ---------- one pass over the page ----------
  function showPr(r) {
    if (!isPublic(r)) {
      stop();
      clear(BAR_ID);
      return;
    }
    if (inflight && inflight.key !== r.key) stop();
    watched = BAR_ID;
    var have = document.getElementById(BAR_ID);
    var same = have && have.getAttribute('data-gitbills-key') === r.key;
    var known = recall(r.key);
    if (known) {
      if (!(same && have.getAttribute('data-gitbills-stamp') === known.stamp)) draw(r, known);
      return;
    }
    if (!same) draw(r, {state: 'loading', code: 'loading'});
    load(r);
  }
  function showButton(r) {
    if (!isPublic(r)) {
      clear(BUTTON_ID);
      return;
    }
    watched = BUTTON_ID;
    var have = document.getElementById(BUTTON_ID);
    if (have && have.getAttribute('data-gitbills-key') === r.key) return;
    clear(BUTTON_ID);
    var spot = buttonSpot();
    if (!spot) {
      if (++misses > MAX_MISSES) watched = null;
      return;
    }
    misses = 0;
    var a = link('Triage Queue on GitBills ->', queueUrl(r), 'gitbills-queue-btn');
    a.setAttribute('id', BUTTON_ID);
    a.setAttribute('data-gitbills-key', r.key);
    place(spot, a);
  }
  function run() {
    timer = null;
    var path = String(location.pathname || '');
    if (path !== lastPath) misses = 0;
    lastPath = path;
    watched = null;
    var pr = prOf(path);
    var list = pr ? null : pullsOf(path);
    if (!pr) {
      stop();
      clear(BAR_ID);
    }
    if (!list) clear(BUTTON_ID);
    if (pr) showPr(pr);
    else if (list) showButton(list);
  }
  function schedule() {
    if (timer !== null) return;
    timer = setTimeout(run, PASS_MS);
  }

  document.addEventListener('turbo:load', schedule);
  document.addEventListener('pjax:end', schedule);
  document.addEventListener('soft-nav:end', schedule);
  window.addEventListener('popstate', schedule);
  // GitHub redraws parts of a page without navigating: a new address, or the bar or button gone, means one more pass.
  if (typeof MutationObserver === 'function' && document.body) {
    new MutationObserver(function () {
      if (timer !== null) return;
      if (String(location.pathname || '') !== lastPath || (watched !== null && !document.getElementById(watched))) schedule();
    }).observe(document.body, {childList: true, subtree: true});
  }
  run();
}

// ------------------------------------------------------------------------------------------------ the scripts
const SEMVER_RE = /^v?((?:0|[1-9][0-9]{0,3})\.(?:0|[1-9][0-9]{0,3})\.(?:0|[1-9][0-9]{0,3}))$/;
const OVERLAY_HOSTS = new Set(['gitbills.com', 'www.gitbills.com']);
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost']);

/** A version as the metadata block writes it (x.y.z; a leading v is dropped), or a TypeError. */
export function userscriptVersionOf(version) {
  const m = typeof version === 'string' ? SEMVER_RE.exec(version.trim()) : null;
  if (!m) throw new TypeError('version must be a release number such as 0.2.0');
  return m[1];
}
/**
 * The origin the overlay reads and links to: gitbills.com (or www.gitbills.com) over https, or a loopback name over
 * http or https for a test server, with no path, query or credentials; anything else is https://gitbills.com. These
 * are the hosts that serve the URL swap at their root.
 */
export function userscriptOriginOf(origin) {
  if (typeof origin !== 'string' || origin.length > 200 || /[\s\\<>"'`]/.test(origin)) return USERSCRIPT_DEFAULT_ORIGIN;
  try {
    const u = new URL(origin);
    const named = OVERLAY_HOSTS.has(u.hostname) && u.protocol === 'https:' && !u.port;
    const local = LOOPBACK_HOSTS.has(u.hostname) && (u.protocol === 'http:' || u.protocol === 'https:');
    if ((named || local) && !u.username && !u.password && u.pathname === '/' && !u.search && !u.hash && !origin.endsWith('?') && !origin.endsWith('#')) {
      return u.origin;
    }
  } catch { /* fall back */ }
  return USERSCRIPT_DEFAULT_ORIGIN;
}
function overlayConfig(origin, styles) {
  return {origin, reserved: [...GITBILLS_HOME_RESERVED], protocol: PR_RECEIPT_PROTOCOL, freshMs: PR_RECEIPT_CACHE_MS, styles};
}
const overlayCall = cfg => `(${gitBillsOverlay.toString()})(${JSON.stringify(cfg)});\n`;
const ABOUT = [
  `// GitBills (${USERSCRIPT_PROTOCOL}): a public pull request's GitBills receipt, inline on github.com.`,
  '// It reads the receipt only for a repository GitHub\'s page calls public (never a private or internal one), builds every',
  '// element with createElement and textContent, and keeps nothing.',
];

/**
 * GET /github.user.js: the userscript. version: the @version (x.y.z, default 0.2.0; a TypeError otherwise); origin: the
 * GitBills host it reads (userscriptOriginOf; default https://gitbills.com). Plain ASCII; the same text for the same
 * options.
 */
export function renderGitBillsUserscript({version = USERSCRIPT_DEFAULT_VERSION, origin = USERSCRIPT_DEFAULT_ORIGIN} = {}) {
  const v = userscriptVersionOf(version);
  const site = userscriptOriginOf(origin);
  const meta = [
    '// ==UserScript==',
    `// @name         ${USERSCRIPT_NAME}`,
    '// @namespace    https://gitbills.com',
    `// @version      ${v}`,
    `// @description  ${USERSCRIPT_DESCRIPTION}`,
    ...USERSCRIPT_MATCHES.map(m => `// @match        ${m}`),
    `// @connect      ${new URL(site).hostname}`,
    '// @grant        GM_xmlhttpRequest',
    '// @grant        GM.xmlHttpRequest',
    '// @run-at       document-idle',
    '// @noframes',
    `// @downloadURL  ${site}${USERSCRIPT_PATH}`,
    `// @updateURL    ${site}${USERSCRIPT_PATH}`,
    '// ==/UserScript==',
  ];
  return `${[...meta, ...ABOUT].join('\n')}\n${overlayCall(overlayConfig(site, OVERLAY_STYLES))}`;
}

// The stylesheet: one rule per class of OVERLAY_STYLES, each under its element's id so GitHub's own rules give way.
const STYLE_SELECTORS = deepFreeze({
  'gitbills-bar': '#gitbills-inline-bar.gitbills-bar',
  'gitbills-queue-btn': '#gitbills-queue-btn.gitbills-queue-btn',
});
function overlayCss() {
  const rules = Object.entries(OVERLAY_STYLES).map(([cls, decls]) => {
    const selector = STYLE_SELECTORS[cls] ?? `#gitbills-inline-bar .${cls}`;
    return `${selector} {\n${decls.map(([prop, value]) => `  ${prop}: ${value};`).join('\n')}\n}`;
  });
  return [`/* GitBills (${USERSCRIPT_PROTOCOL}): the bar under a pull request's title and the link above its list, on github.com. */`,
    ...rules, '#gitbills-inline-bar a:hover,\n#gitbills-queue-btn:hover {\n  text-decoration: underline;\n}', ''].join('\n');
}
/**
 * The Chrome extension's files (fitzss/gitbills extension/): contentScript, the same overlay with no metadata block and
 * no inline styles (it reads with fetch), and styles, the stylesheet its manifest injects. origin as above.
 */
export function renderGitBillsExtensionAssets({origin = USERSCRIPT_DEFAULT_ORIGIN} = {}) {
  const site = userscriptOriginOf(origin);
  const about = [`// GitBills (${USERSCRIPT_PROTOCOL}): the Chrome extension's content script, the overlay ${site}${USERSCRIPT_PATH} serves.`,
    ...ABOUT.slice(1)];
  return {contentScript: `${about.join('\n')}\n${overlayCall(overlayConfig(site, null))}`, styles: overlayCss()};
}

// ------------------------------------------------------------------------------------------------ the response
const TRACKING_PARAM_RE = /^(?:utm_[a-z_]{1,32}|fbclid|gclid|msclkid|mc_[ce]id|ref|ref_src|s)$/;
const QUERY_MAX = 1024;
const QUERY_HELP = 'This address takes no query parameters.';
const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const ownDataKeys = o => Reflect.ownKeys(o).every(k => typeof k === 'string' && Object.hasOwn(Object.getOwnPropertyDescriptor(o, k), 'value'));
// Whether a query holds link-tracking parameters only (their values unread): a string, URLSearchParams or a plain object.
function onlyTracking(query) {
  if (query === undefined || query === null || query === '') return true;
  let keys;
  if (typeof query === 'string') {
    if (query.length > QUERY_MAX || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) return false;
    keys = [...new URLSearchParams(query).keys()];
  } else if (query instanceof URLSearchParams) {
    if (query.toString().length > QUERY_MAX) return false;
    keys = [...query.keys()];
  } else if (plain(query) && ownDataKeys(query)) {
    keys = Object.keys(query);
  } else return false;
  return keys.every(key => TRACKING_PARAM_RE.test(key));
}

/**
 * GET /github.user.js (and /gitbills/github.user.js): {status: 200, headers: USERSCRIPT_HEADERS, body} with the
 * userscript, or {status: 400, headers: USERSCRIPT_ERROR_HEADERS, body, error: {code: 'invalid_query', message}} for a
 * query with anything but link-tracking parameters (fixed words, nothing echoed). Options as renderGitBillsUserscript.
 */
export function createGitBillsUserscriptResponse(query, {version = USERSCRIPT_DEFAULT_VERSION, origin = USERSCRIPT_DEFAULT_ORIGIN} = {}) {
  if (!onlyTracking(query)) {
    return {status: 400, headers: USERSCRIPT_ERROR_HEADERS, body: `${QUERY_HELP}\n`, error: {code: 'invalid_query', message: QUERY_HELP}};
  }
  return {status: 200, headers: USERSCRIPT_HEADERS, body: renderGitBillsUserscript({version, origin})};
}
