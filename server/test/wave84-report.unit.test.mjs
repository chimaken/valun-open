// Wave 84B: GET /report on gitbills.com and GET /gitbills/report on valun.tech (lib/pilot/gitbills-report.mjs).
//   - the page on both hosts: GitBills' header and footer, /site.css then /gitbills-home.css, canonical and og tags, a
//     strict policy (no script, no inline style, no event handler, forms to this origin only), the word budget;
//   - ?format=json: the same content as data, for any origin, protocol gitbills-report/1;
//   - the query: format at most once, link-tracking parameters ignored, anything else a 400 that echoes nothing;
//   - every figure against EMPIRICAL_STUDY_DATA, /study's own interval and the home page's evidence;
//   - the two forms, submitted as a browser would, answered by the routes they name (the home page's q=, the
//     directory's user=) on both hosts, with and without the network;
//   - the made-up authors drawn through the receipts' own rules; the dated queue facts pinned;
//   - hygiene: plain ASCII, no forbidden or private word, clean under the three engines.
// The forbidden and private words checked for here are assembled at run time, so this file holds none whole. Plain ASCII.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {
  REPORT_PROTOCOL, GITBILLS_REPORT_PATHS, GITBILLS_USERSCRIPT_URL, REPORT_CSP, REPORT_META_CSP, REPORT_HEADERS, REPORT_JSON_HEADERS,
  REPORT_ERROR_HEADERS, REPORT_JSON_ERROR_HEADERS, REPORT_MAX_WORDS, REPORT_SECTIONS, QUEUE_PRESSURE, EXAMPLE_AUTHORS,
  createGitBillsReportResponse, parseGitBillsReportQuery,
} from '../lib/pilot/gitbills-report.mjs';
import {EMPIRICAL_STUDY_DATA, createStudyResponse} from '../lib/pilot/gitbills-study.mjs';
import {createGitBillsHomeResponse, GITBILLS_AGENTS_SNIPPET, GITBILLS_APP_INSTALL_URL, GITBILLS_MCP_COMMAND, GITBILLS_UVX_PREFLIGHT_COMMAND}
  from '../lib/pilot/gitbills-home.mjs';
import {createStandingStore, createStandingResponse, buildGitHubPublicRecord, STANDING_TIER_RULES, MAX_ADVERSE_RATE, CIRCUIT_BREAKER_MIN_RESOLVED}
  from '../lib/pilot/gitbills-standing.mjs';
import {APP_PERMISSIONS} from '../lib/pilot/gitbills-app-install.mjs';
import {matchUrlSwapPath} from '../lib/pilot/gitbills-url-swap.mjs';
import {renderGitBillsTopHeader, renderGitBillsFooter, productNav} from '../lib/pilot/product-nav.mjs';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {LOCAL} from '../lib/environment.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const D = EMPIRICAL_STUDY_DATA;
const C1 = D.cohort1_balanced_benchmark;
const C3 = D.cohort3_blind_holdout;
const HOSTS = Object.freeze([
  {name: 'gitbills.com', origin: 'https://gitbills.com', isGitBillsHost: true, prefix: '', path: '/report', home: '/', contributors: '/contributors'},
  {name: 'valun.tech', origin: 'https://valun.tech', isGitBillsHost: false, prefix: '/gitbills', path: '/gitbills/report', home: '/gitbills/overview',
    contributors: '/gitbills/contributors'},
]);
const joined = parts => parts.map(p => p.join(''));
// The gate's forbidden words, with W77's stricter three.
const FORBIDDEN_RE = new RegExp(joined([['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['test\\s*co', 'ins'], ['block', 'chain'], ['on-', 'chain'],
  ['bit', 'coin'], ['light', 'ning'], ['cry', 'pto'], ['wal', 'let'], ['gas f', 'ees'], ['to', 'kens?'], ['main', 'net'], ['test', 'net'],
  ['sato', 'shis?'], ['\\bsa', 'ts\\b'], ['z', 'cash'], ['zato', 'shi'], ['shiel', 'ded']]).join('|'), 'i');
// The private words the open-source sync refuses.
const PRIVATE_WORDS = joined([['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']]);
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
const ASCII_RE = /^[\x09\x0a\x20-\x7e]*$/;

const page = (h, query = '', extra = {}) => createGitBillsReportResponse(query, {origin: h.origin, isGitBillsHost: h.isGitBillsHost, ...extra});
const mainOf = html => /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)?.[1] ?? '';
const ENTITIES = {amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'", middot: '.', rsquo: "'", ldquo: '"', rdquo: '"', rarr: '->'};
// What a reader sees in <main>: keepCodeWhole's spans and break hints dropped, other tags a space, the entities read back.
const seen = html => mainOf(html).replace(/<span class="nw">|<\/span>|<wbr>/g, '').replace(/<[^>]+>/g, ' ')
  .replace(/&([a-z]+|#39);/g, (m, name) => ENTITIES[name] ?? m).replace(/\s+/g, ' ').trim();
const wordCount = text => text.split(' ').filter(w => /[A-Za-z0-9]/.test(w)).length;
const attrs = tag => Object.fromEntries([...tag.matchAll(/([a-z-]+)="([^"]*)"/g)].map(m => [m[1], m[2]]));
const formsOf = html => [...html.matchAll(/<form\b[^>]*>[\s\S]*?<\/form>/g)].map(m => {
  const [open] = /^<form\b[^>]*>/.exec(m[0]);
  return {attrs: attrs(open), inputs: [...m[0].matchAll(/<input\b[^>]*>/g)].map(i => attrs(i[0])), buttons: [...m[0].matchAll(/<button\b[^>]*>/g)].map(b => attrs(b[0]))};
});
const hrefsOf = html => [...html.matchAll(/<a\b[^>]*>/g)].map(m => attrs(m[0]));

// ======================================================================================================================
// The page
// ======================================================================================================================
test('W84B /report on both hosts: GitBills header and footer, the home stylesheets, canonical and og tags, four sections in order', () => {
  for (const h of HOSTS) {
    const r = page(h);
    const html = r.body;
    assert.equal(r.status, 200, h.name);
    assert.deepEqual(r.headers, REPORT_HEADERS, h.name);
    assert.ok(html.startsWith('<!doctype html>\n<html lang="en">'), h.name);
    assert.ok(html.includes(`<meta http-equiv="Content-Security-Policy" content="${REPORT_META_CSP.replace(/'/g, '&#39;')}">`), `${h.name}: the meta policy`);
    // The home pages' styles, in their order, and nothing else.
    const sheets = [...html.matchAll(/<link rel="stylesheet" href="([^"]+)">/g)].map(m => m[1]);
    assert.deepEqual(sheets, ['/site.css', '/gitbills-home.css'], h.name);
    assert.ok(html.includes('<body class="gb gb-report-page">'), h.name);
    assert.ok(html.includes(renderGitBillsTopHeader('/report', {isGitBillsHost: h.isGitBillsHost})), `${h.name}: the GitBills header`);
    assert.ok(html.includes(renderGitBillsFooter({isGitBillsHost: h.isGitBillsHost})), `${h.name}: the GitBills footer`);
    const canonical = `${h.origin}${h.path}`;
    for (const tag of [`<link rel="canonical" href="${canonical}">`, `<meta property="og:url" content="${canonical}">`,
      `<meta property="og:image" content="${h.origin}/og/gitbills.png">`, `<meta name="twitter:image" content="${h.origin}/og/gitbills.png">`,
      '<meta property="og:type" content="article">', '<meta name="twitter:card" content="summary_large_image">',
      '<meta property="og:title" content="Why Diff-Only Checks Missed 50 of 50 Rejected Pull Requests">',
      '<title>Why Diff-Only Checks Missed 50 of 50 Rejected Pull Requests &middot; GitBills</title>']) {
      assert.ok(html.includes(tag), `${h.name}: ${tag}`);
    }
    assert.equal(r.payload.canonical_url, canonical, h.name);
    assert.equal(r.payload.path, h.path, h.name);
    assert.equal(r.payload.path, GITBILLS_REPORT_PATHS[h.isGitBillsHost ? 'gitbills' : 'valun'], h.name);
    assert.doesNotMatch(html, /name="robots"/, `${h.name}: the report is indexed`);
    // The tab icon: GitBills' own mark on gitbills.com, which names Valun nowhere.
    if (h.isGitBillsHost) {
      assert.ok(html.includes('<link rel="icon" href="data:image/svg+xml,'), h.name);
      assert.doesNotMatch(html, /valun/i, 'gitbills.com names no Valun');
    } else assert.ok(html.includes('<link rel="icon" href="/favicon.svg" type="image/svg+xml">'), h.name);
    // h1, then the four numbered sections in order, each labelled by its own heading.
    const text = seen(html);
    assert.ok(text.includes('Why Diff-Only Checks Missed 50 of 50 Rejected Pull Requests'), h.name);
    const at = REPORT_SECTIONS.map(s => html.indexOf(`<section class="gb-doc" id="${s.id}" aria-labelledby="${s.id}-title">`));
    assert.ok(at.every((v, i) => v > html.indexOf('<h1 id="gb-report-title">') && (i === 0 || v > at[i - 1])), `${h.name}: ${at.join(' ')}`);
    assert.deepEqual(REPORT_SECTIONS.map(s => s.id), ['blind-spot', 'holdout', 'lockout', 'try']);
    for (const title of ['1. The GitHub blind spot: FIRST_TIME_CONTRIBUTOR', '2. What happened in our 100-PR blind holdout and 352-evaluation benchmark',
      '3. Why repositories started locking out newcomers (and the better way)', '4. Try it now: zero install, zero login']) {
      assert.ok(text.includes(title), `${h.name}: ${title}`);
    }
  }
});

test('W84B the lede, word for word, and the page links its evidence', () => {
  for (const h of HOSTS) {
    const r = page(h);
    const text = seen(r.body);
    const lede = 'Code generation dropped to near-zero cost, but maintainer review didn\'t. Across busy open-source repositories, GitHub still labels both a '
      + '90%-merge veteran engineer and a 40-PR-a-week slop bot with the exact same word: FIRST_TIME_CONTRIBUTOR .';
    assert.ok(text.includes(lede), h.name);
    assert.equal(r.payload.lede, lede.replace(' .', '.'), h.name);
    assert.ok(r.body.includes('<p class="gb-lede">'), h.name);
    const links = hrefsOf(mainOf(r.body)).map(a => a.href);
    for (const href of ['/study', '/study?format=json', `${h.path}?format=json`]) assert.ok(links.includes(href), `${h.name}: ${href}`);
  }
});

test('W84B strict policy: no script, no inline style, no event handler, forms to this origin; outside links open without a referrer', () => {
  const directives = Object.fromEntries(REPORT_CSP.split(';').map(d => d.trim().split(/\s+/)).map(([k, ...v]) => [k, v.join(' ')]));
  assert.deepEqual(directives, {'default-src': "'none'", 'script-src': "'none'", 'style-src': "'self'", 'img-src': "'self' data:", 'font-src': "'self'",
    'connect-src': "'none'", 'object-src': "'none'", 'base-uri': "'none'", 'frame-ancestors': "'none'", 'form-action': "'self'"});
  assert.doesNotMatch(REPORT_CSP, /unsafe/);
  assert.equal(REPORT_META_CSP, REPORT_CSP.replace(" frame-ancestors 'none';", ''));
  assert.doesNotMatch(REPORT_META_CSP, /frame-ancestors/);
  for (const h of HOSTS) {
    for (const r of [page(h), page(h, 'format=nope')]) {
      const html = r.body;
      assert.doesNotMatch(html, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=|javascript:|<iframe|<object|<embed|<img\b|<base\b/i, h.name);
      assert.ok(r.headers['Content-Security-Policy'] === REPORT_CSP && r.headers['X-Content-Type-Options'] === 'nosniff'
        && r.headers['Referrer-Policy'] === 'no-referrer', h.name);
      for (const f of formsOf(html)) {
        assert.equal(f.attrs.method, 'get', h.name);
        assert.match(f.attrs.action, /^\/(?!\/)/, `${h.name}: a form posts to this origin only`);
      }
    }
    for (const a of hrefsOf(page(h).body)) {
      if (/^https?:/.test(a.href)) assert.equal(a.rel, 'noopener noreferrer', `${h.name}: ${a.href}`);
      else assert.match(a.href, /^(?:\/(?!\/)|#)/, `${h.name}: ${a.href}`);
    }
    // Every id once; every label, aria-labelledby and in-page link names one that exists.
    const html = page(h).body;
    const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map(m => m[1]);
    assert.equal(new Set(ids).size, ids.length, `${h.name}: ${ids.join(' ')}`);
    const refs = [...html.matchAll(/\s(?:for|aria-labelledby)="([^"]+)"/g)].map(m => m[1]).concat([...html.matchAll(/href="#([^"]+)"/g)].map(m => m[1]));
    for (const ref of refs) assert.ok(ids.includes(ref), `${h.name}: #${ref}`);
  }
});

test('W84B the word budget: <main> stays under 950 words on both hosts, and is plain ASCII', () => {
  assert.equal(REPORT_MAX_WORDS, 950);
  for (const h of HOSTS) {
    const html = page(h).body;
    const words = wordCount(seen(html));
    assert.ok(words > 600 && words <= REPORT_MAX_WORDS, `${h.name}: ${words} words`);
    assert.match(mainOf(html), ASCII_RE, `${h.name}: <main> is plain ASCII`);
  }
});

// ======================================================================================================================
// JSON
// ======================================================================================================================
test('W84B ?format=json: the same content as data, for any origin, in plain ASCII', () => {
  for (const h of HOSTS) {
    for (const query of ['format=json', new URLSearchParams([['format', 'json']]), {format: ' json '}, 'format=json&utm_source=hn']) {
      const r = page(h, query);
      assert.equal(r.status, 200, h.name);
      assert.deepEqual(r.headers, REPORT_JSON_HEADERS, h.name);
      assert.equal(r.headers['Access-Control-Allow-Origin'], '*');
      assert.equal(r.headers['Content-Type'], 'application/json; charset=utf-8');
      assert.match(r.body, ASCII_RE, h.name);
      const body = JSON.parse(r.body);
      assert.deepEqual(body, JSON.parse(JSON.stringify(r.payload)), h.name);
      assert.deepEqual([body.protocol, body.page, body.brand, body.origin, body.path, body.canonical_url, body.json_url, body.og_image_url, body.persisted],
        [REPORT_PROTOCOL, 'report', 'GitBills', h.origin, h.path, `${h.origin}${h.path}`, `${h.origin}${h.path}?format=json`, `${h.origin}/og/gitbills.png`, false]);
      assert.equal(REPORT_PROTOCOL, 'gitbills-report/1');
      assert.equal(body.headline, 'Why Diff-Only Checks Missed 50 of 50 Rejected Pull Requests');
      assert.deepEqual(body.sections.map(s => s.id), REPORT_SECTIONS.map(s => s.id));
      assert.doesNotMatch(r.body, /`/, 'the JSON carries plain text, no markup');
    }
  }
  // The HTML and the JSON of one host carry one payload.
  const h = HOSTS[0];
  assert.deepEqual(page(h).payload, page(h, 'format=json').payload);
});

// ======================================================================================================================
// The query
// ======================================================================================================================
test('W84B the query: format at most once; link-tracking parameters ignored, unread', () => {
  const plainPage = page(HOSTS[0]).body;
  for (const query of [undefined, null, '', {}, 'format=html', 'format=', {format: 'html'}, new URLSearchParams(),
    'utm_source=hn&utm_medium=social&utm_campaign=launch', 'ref=producthunt', 'fbclid=abc&gclid=def&msclkid=ghi', 's=20&si=xyz',
    'twclid=1&igshid=2&ttclid=3&li_fat_id=4&mc_cid=5&mc_eid=6&_hsenc=7&_hsmi=8&trk=9&ref_src=twsrc', 'format=html&utm_content=footer']) {
    const r = page(HOSTS[0], query);
    assert.equal(r.status, 200, JSON.stringify(query));
    assert.equal(r.body, plainPage, `${JSON.stringify(query)}: the same page`);
  }
  assert.deepEqual(parseGitBillsReportQuery('format=json&utm_source=x'), {format: 'json'});
  assert.deepEqual(parseGitBillsReportQuery(''), {format: null});
});

test('W84B a query it cannot take: 400 invalid_query with fixed words that echo nothing, HTML or JSON as asked, never kept', () => {
  const marker = 'zq9marker';
  const html400 = [`${marker}=1`, `format=${marker}`, 'format=html&format=html', 'format=xml', `q=${marker}/repo`, `user=${marker}`, 'page=2',
    `format=html&${marker}=x`, `a${'b'.repeat(1100)}=1`, 'format=html%00', ['format', 'html'], 42, {format: 1}, {format: ['json']},
    Object.create({format: 'json'}), Object.defineProperty({}, 'format', {get: () => 'json', enumerable: true}), new Map([['format', 'json']])];
  for (const h of HOSTS) {
    for (const query of html400) {
      const r = page(h, query);
      assert.equal(r.status, 400, `${h.name}: ${String(query).slice(0, 40)}`);
      assert.deepEqual(r.headers, REPORT_ERROR_HEADERS);
      assert.equal(r.headers['Cache-Control'], 'no-store');
      assert.deepEqual([r.payload, r.error], [null, {code: 'invalid_query', message: 'Use only format=html or format=json, at most once.'}]);
      assert.ok(!r.body.includes(marker), 'nothing of the query is echoed');
      assert.ok(r.body.includes('<meta name="robots" content="noindex">'), h.name);
      assert.ok(r.body.includes(`<a class="gb-btn gb-btn-primary" href="${h.path}">Open the report</a>`), h.name);
      assert.ok(r.body.includes(renderGitBillsTopHeader('/report', {isGitBillsHost: h.isGitBillsHost})), h.name);
      assert.match(mainOf(r.body), ASCII_RE);
    }
    // Any format value that reads json asks for the refusal as JSON, as the home page answers it.
    for (const query of [`format=json&${marker}=1`, 'format=json&format=json', 'format=html&format=json', 'format=%20json%20&q=x', {format: 'json', q: marker}]) {
      const r = page(h, query);
      assert.deepEqual([r.status, r.headers, JSON.parse(r.body)], [400, REPORT_JSON_ERROR_HEADERS,
        {error: 'invalid_query', message: 'Use only format=html or format=json, at most once.'}], `${h.name}: ${JSON.stringify(query)}`);
      assert.ok(!r.body.includes(marker));
    }
  }
  assert.throws(() => parseGitBillsReportQuery('format=pdf'), err => err.code === 'invalid_query' && err.status === 400);
});

test('W84B origin and App options: a bad origin falls back to the host\'s own; a valid App slug names the install link, any other the public App', () => {
  for (const h of HOSTS) {
    for (const origin of [undefined, '', '   ', 'javascript:alert(1)', 'https://evil.example/path', 'https://user:pw@gitbills.com', 'ftp://gitbills.com', 42]) {
      const r = createGitBillsReportResponse('format=json', {origin, isGitBillsHost: h.isGitBillsHost});
      assert.equal(r.payload.canonical_url, `${h.origin}${h.path}`, `${h.name}: ${String(origin)}`);
    }
    const local = createGitBillsReportResponse('', {origin: 'http://localhost:8080', isGitBillsHost: h.isGitBillsHost});
    assert.equal(local.payload.canonical_url, `http://localhost:8080${h.path}`);
    assert.ok(local.body.includes(`<span class="gb-inspect-prefix" aria-hidden="true">localhost:8080${h.prefix}/</span>`), h.name);
  }
  const installUrl = app => createGitBillsReportResponse('format=json', {app}).payload.adopt.app_install_url;
  assert.equal(installUrl(null), GITBILLS_APP_INSTALL_URL);
  assert.equal(GITBILLS_APP_INSTALL_URL, 'https://github.com/apps/gitbills-pr-gate/installations/new');
  assert.equal(installUrl({appSlug: 'gitbills-pr-gate-staging'}), 'https://github.com/apps/gitbills-pr-gate-staging/installations/new');
  assert.equal(installUrl({app_slug: 'another-app'}), 'https://github.com/apps/another-app/installations/new');
  for (const appSlug of ['Bad Slug', '../evil', '', 7, `${joined([['wal', 'let']])[0]}-gate`, `x${'a'.repeat(120)}`]) {
    assert.equal(installUrl({appSlug}), GITBILLS_APP_INSTALL_URL, String(appSlug));
  }
  const html = createGitBillsReportResponse('', {app: {appSlug: 'gitbills-pr-gate-staging'}}).body;
  assert.ok(html.includes('href="https://github.com/apps/gitbills-pr-gate-staging/installations/new" rel="noopener noreferrer">Install GitHub App</a>'));
});

// ======================================================================================================================
// The evidence
// ======================================================================================================================
test('W84B every study figure is EMPIRICAL_STUDY_DATA\'s, the interval /study\'s, and the home page agrees', () => {
  const r = page(HOSTS[0], 'format=json');
  const e = r.payload.evidence, h = e.blind_holdout;
  assert.equal(C3.maintainer_rejected_prs - C3.layer1.rejected_caught, C3.diff_structure.passed_diff_check.rejected, 'missed = passed');
  assert.deepEqual([h.rejected_missed_by_diff_only_check, h.rejected_passed_diff_only_check, h.rejected_prs], [50, 50, 50]);
  const pairs = [
    [h.prs, C3.total_prs], [h.merged_prs, C3.merged_prs], [h.rejected_prs, C3.maintainer_rejected_prs], [h.repos, C3.distinct_oss_repos],
    [h.languages, C3.languages.length], [h.gate_version, C3.gate_version], [h.scored_once, C3.scored_once], [h.rule_changes, C3.rule_changes],
    [h.selection_fixed_before_fetch, C3.selection_fixed_before_fetch], [h.rejected_passed_diff_only_check, C3.diff_structure.passed_diff_check.rejected],
    [h.merged_passed_diff_only_check, C3.diff_structure.passed_diff_check.merged], [h.merged_flagged, C3.layer1.merged_flagged],
    [h.rejected_caught, C3.layer1.rejected_caught], [h.standing_default_settings.rejected_paused, C3.layer2.default_settings.rejected_paused],
    [h.standing_default_settings.rejected_blocked, C3.layer2.default_settings.rejected_blocked],
    [h.standing_default_settings.rejected_from_outside_team, C3.layer2.non_collaborator_rejected_prs],
    [h.standing_default_settings.merged_paused, C3.layer2.default_settings.merged_paused],
    [h.standing_default_settings.merged_from_outside_team, C3.layer2.non_collaborator_merged_prs],
    [h.standing_default_settings.merged_collaborators_passed, C3.layer2.default_settings.merged_collaborators_passed],
    [h.standing_live_scan_settings.rejected_paused, C3.layer2.live_scan_settings.rejected_paused],
    [h.standing_live_scan_settings.rejected_returning_contributors_passed, C3.layer2.live_scan_settings.rejected_returning_contributors_passed],
    [h.same_digest.matching, C3.determinism.matching], [h.same_digest.total, C3.determinism.total],
    [e.tuned_cohorts.pr_evaluations, D.scope.tuned_cohorts.pr_evaluations], [e.tuned_cohorts.distinct_prs, D.scope.tuned_cohorts.distinct_prs],
    [e.tuned_cohorts.repos, D.scope.tuned_cohorts.distinct_oss_repos], [e.balanced_benchmark.prs, C1.total_prs],
    [e.balanced_benchmark.rejected_prs, C1.maintainer_rejected_prs], [e.balanced_benchmark.repos, C1.distinct_oss_repos],
    [e.balanced_benchmark.rejected_passed_diff_only_check_v0916, C1.diff_structure.passed_diff_check.v0916.rejected],
    [e.layer1.protocol, C3.layer1.protocol], [e.layer1.llm_calls, C3.layer1.llm_calls], [e.layer1.js_p50_ms, C1.layer1.latency_ms.js_p50],
    [e.layer1.js_p95_ms, C1.layer1.latency_ms.js_p95], [e.layer1.latency_measured_on, C1.layer1.latency_ms.measured_on],
    [e.layer1.latency_sample_prs, C1.total_prs], [e.layer1.fork_safe, D.honesty.fork_safe], [e.layer1.executes_pr_code, D.honesty.executes_untrusted_pr_code],
    [e.study.pr_evaluations, D.scope.pr_evaluations], [e.study.distinct_prs, D.scope.distinct_prs], [e.study.repos, D.scope.distinct_oss_repos],
    [e.study.llm_calls, D.scope.llm_calls], [e.study.github_writes, D.scope.github_writes], [e.study_protocol, 'gitbills-study/1'],
  ];
  pairs.forEach(([got, want], i) => assert.deepEqual(got, want, `pair ${i}`));
  assert.deepEqual(h.median_lines_added, C3.diff_structure.median_lines_added);
  assert.deepEqual(h.median_files_changed, C3.diff_structure.median_files_changed);
  assert.deepEqual(h.median_diff_bytes, C3.diff_structure.median_diff_bytes);
  assert.deepEqual(h.prs_adding_real_test_assertions, C3.diff_structure.prs_adding_real_test_assertions);
  assert.deepEqual(h.same_digest.runtimes, C3.determinism.runtimes);
  assert.deepEqual(h.same_digest.digest_fields, C3.determinism.digest_fields);
  // /study's own 95% Wilson interval for 0 of 50 false flags.
  const study = createStudyResponse('format=json').payload.derived;
  assert.equal(h.merged_flagged_ci95_upper_pct, study.cohort3_layer1_v0918.false_flag_rate_ci95_pct[1]);
  assert.equal(h.merged_flagged_ci95_upper_pct, 7.1);
  // The home page's lede reads the same holdout.
  const home = createGitBillsHomeResponse('format=json').payload.evidence;
  assert.deepEqual([home.blind_holdout_prs, home.rejected_prs, home.rejected_passed_diff_only_check, home.repos], [h.prs, h.rejected_prs,
    h.rejected_passed_diff_only_check, h.repos]);
  assert.deepEqual([e.source_url, e.source_json_url], ['https://gitbills.com/study', 'https://gitbills.com/study?format=json']);
});

test('W84B the page states the figures as the data has them, and the cost of standing beside its catch', () => {
  for (const h of HOSTS) {
    const text = seen(page(h).body);
    for (const s of [
      'We tuned a deterministic diff check on 352 evaluations of 349 public pull requests in 63 repositories, then tested it blind: 100 pull requests '
        + '(50 merged, 50 closed unmerged by a maintainer) from 25 repositories it had never seen, picked by a rule fixed before fetching any, and scored once with no rule changes.',
      'Blind holdout . v0.9.18 . scored once',
      'Passed the diff-only check 50 of 50 50 of 50', 'Median lines added +21 +35', 'Median files changed 2 2',
      'Added real test assertions 17 of 50 24 of 50', 'Paused by standing (outside the team) 40 of 40 50 of 50',
      'The check flagged 0 of 50 merged pull requests and caught 0 of 50 rejected ones (95% upper bound on its false-flag rate: 7.1%).',
      'Real rejections fail on intent, architecture fit or broken behavior: none of that shows in a static patch.',
      'In our 200-PR balanced benchmark, 91 of 100 rejected pull requests passed it too (v0.9.16).',
      'with no vouches on file, it paused all 50 rejected pull requests and all 40 merged ones from outside each team',
      'Pairing cross-repo merge history with advisory commit-pinned vouches lets veterans stand out on PR #1 while giving newcomers a fair path; nothing fails or closes.',
      'Layer 1 reads a diff in a 0.35 ms median on Node.js (1.23 ms p95 over the benchmark\'s 200 PRs), with no checkout, no code execution and 0 LLM calls.',
      'The server and both open-source clients gave identical digests on 100 of 100 holdout PRs.',
      'Measured read-only on public data by the team that builds GitBills.',
      'The method and the errors we found: /study', 'The method, the cohorts and the exhibits: /study',
    ]) assert.ok(text.includes(s), `${h.name}: ${s}`);
    // /study publishes its figures, cohorts and exhibits, not a list of every pull request: the page claims no more.
    assert.doesNotMatch(text, /every miss|every PR, rule/i, h.name);
  }
});

test('W84B section 1: two made-up authors drawn through the receipts\' own rules; GitHub shows them the same', () => {
  const [a, b] = EXAMPLE_AUTHORS;
  const now = Date.parse('2026-12-06T00:00:00Z');
  const ra = buildGitHubPublicRecord('example-a', {mergedTotal: 18, closedUnmergedTotal: 2, recent7dTotal: 1, now});
  const rb = buildGitHubPublicRecord('example-b', {mergedTotal: 1, closedUnmergedTotal: 34, recent7dTotal: 40, now});
  assert.deepEqual([a.external_merge_rate, a.burst_warning, a.standing_tier], [ra.external_merge_rate, ra.burst_warning, ra.standing_tier]);
  assert.deepEqual([b.external_merge_rate, b.burst_warning, b.standing_tier], [rb.external_merge_rate, rb.burst_warning, rb.standing_tier]);
  assert.deepEqual([a.external_merge_rate, a.burst_warning, a.standing_tier], [0.9, false, 'proven_contributor']);
  assert.deepEqual([b.external_merge_rate, b.burst_warning, b.standing_tier], [0.0286, true, 'high_volume_low_merge']);
  assert.ok(b.recent_7d_external_prs >= STANDING_TIER_RULES.burst_min_prs_7d && b.external_merge_rate < STANDING_TIER_RULES.low_merge_rate);
  assert.deepEqual(a.github_shows, b.github_shows, 'GitHub shows both the same');
  assert.deepEqual(a.github_shows, {author_association: 'FIRST_TIME_CONTRIBUTOR', diff: '+42/-18', ci: 'green'});
  for (const h of HOSTS) {
    const r = page(h);
    const text = seen(r.body);
    assert.ok(text.includes('Illustration: two made-up authors, drawn with the receipts\' own rules'), h.name);
    assert.ok(text.includes('Author A FIRST_TIME_CONTRIBUTOR . +42/-18 . CI green 18 external merges / 2 closed unmerged (90%) . 1 PR in 7d '), h.name);
    assert.ok(text.includes('Author B FIRST_TIME_CONTRIBUTOR . +42/-18 . CI green 1 external merge / 34 closed unmerged (3%) . 40 PRs in 7d . Burst warning '), h.name);
    assert.equal(text.split('Burst warning').length - 1, 1, `${h.name}: only Author B carries the warning`);
    assert.ok(text.includes('(15 or more in 7 days, under 25% merged)'), h.name);
    assert.ok(text.includes('It informs a reviewer and closes nothing.'), h.name);
    assert.ok(r.body.includes('<code>git<del>hub</del>.com/owner/repo/pull/42</code>') && r.body.includes('<code>git<ins>bills</ins>.com/owner/repo/pull/42</code>'), h.name);
    // The lede's two figures are the two authors'.
    assert.ok(r.payload.lede.includes(`${Math.round(a.external_merge_rate * 100)}%-merge veteran`) && r.payload.lede.includes(`${b.recent_7d_external_prs}-PR-a-week`));
    assert.equal(r.payload.blind_spot.illustration, true);
    assert.equal(r.payload.blind_spot.changes_verdict, false);
    assert.deepEqual(r.payload.blind_spot.burst_rule, {min_prs_7d: 15, merge_rate_below: 0.25});
    assert.deepEqual(r.payload.blind_spot.authors.map(x => x.gitbills_shows), ['18 external merges / 2 closed unmerged (90%) - 1 PR in 7d',
      '1 external merge / 34 closed unmerged (3%) - 40 PRs in 7d - Burst warning']);
    assert.ok(!JSON.stringify(r.payload).includes('example-'), 'no login of the made-up authors is shown');
  }
});

test('W84B section 3: the dated queue facts and quoted rules, each queue linked on this host; the better way in the product\'s own terms', () => {
  assert.equal(QUEUE_PRESSURE.as_of, '2026-12-06');
  assert.deepEqual(QUEUE_PRESSURE.largest_queues.map(q => [q.repo, q.open_prs]),
    [['BerriAI/litellm', 4500], ['openclaw/openclaw', 4032], ['anomalyco/opencode', 1272], ['vercel/ai', 1240]]);
  assert.deepEqual(QUEUE_PRESSURE.rules.map(r => [r.repo, r.open_prs, r.kind]), [
    ['openclaw/openclaw', 4032, 'per_author_cap'], ['pydantic/pydantic-ai', 772, 'prior_permission'], ['mastra-ai/mastra', 292, 'prior_permission'],
    ['langchain-ai/langgraph', 137, 'prior_permission'], ['modelcontextprotocol/python-sdk', 122, 'prior_permission']]);
  for (const h of HOSTS) {
    const r = page(h);
    const text = seen(r.body);
    for (const s of [
      'On December 6, 2026, BerriAI/litellm had 4,500 open pull requests, openclaw/openclaw 4,032, anomalyco/opencode 1,272 and vercel/ai 1,240.',
      'openclaw/openclaw 4,032 "We cap at 20 open PRs per author." Past the cap, a PR is auto-closed.',
      'pydantic/pydantic-ai 772 "Unassigned PRs may be auto-closed."',
      'mastra-ai/mastra 292 "This repository disabled pull requests for outside contributors."',
      'langchain-ai/langgraph 137 "PRs without prior approval will be closed."',
      'modelcontextprotocol/python-sdk 122 Outside PRs are "only reviewed when a maintainer has assigned you the linked issue, and others are closed automatically."',
      'But four of the five turn on prior permission', 'Only the per-author cap reads behavior.',
    ]) assert.ok(text.includes(s), `${h.name}: ${s}`);
    // Each repository opens its own queue on this host, a path the URL swap answers.
    for (const rule of QUEUE_PRESSURE.rules) {
      const href = `${h.prefix}/${rule.repo}`;
      assert.ok(r.body.includes(`<a href="${href}">`), `${h.name}: ${href}`);
      const m = matchUrlSwapPath(href, {isGitBillsHost: h.isGitBillsHost});
      assert.deepEqual([m?.kind, `${m?.owner}/${m?.repo}`], ['repo', rule.repo], `${h.name}: ${href}`);
    }
    assert.deepEqual(r.payload.queue_pressure.rules.map(x => x.gitbills_queue_url), QUEUE_PRESSURE.rules.map(x => `${h.origin}${h.prefix}/${x.repo}`));
    // The better way: the snippet the home page shows, and the breaker's own numbers.
    assert.ok(r.body.includes(`<pre class="gb-snippet"><code>${GITBILLS_AGENTS_SNIPPET}</code></pre>`), h.name);
    assert.deepEqual(r.payload.better_way.co_sign_breaker, {min_judged: CIRCUIT_BREAKER_MIN_RESOLVED, max_rejected_pct: Math.round(MAX_ADVERSE_RATE * 100)});
    assert.deepEqual([CIRCUIT_BREAKER_MIN_RESOLVED, MAX_ADVERSE_RATE], [3, 0.22]);
    for (const s of ['Once 3 or more of their co-signs are judged, more than 22% rejected as slop ends their co-signing for good.',
      '/gitbills vouch <sha> --scout', '/gitbills vouch <sha>', 'One maintainer comment passes one exact commit. A new push needs a new vouch.',
      'fails the check until a maintainer vouches for its commit. Nothing is closed.']) assert.ok(text.includes(s), `${h.name}: ${s}`);
  }
});

test('W84B section 4: the adoption links name what exists and what each one asks for', () => {
  assert.deepEqual({...APP_PERMISSIONS}, {metadata: 'read', contents: 'read', pull_requests: 'write', checks: 'write', issues: 'read'},
    'the page says the App reads code, metadata and issues and writes pull request comments and checks');
  assert.deepEqual([GITBILLS_UVX_PREFLIGHT_COMMAND, GITBILLS_MCP_COMMAND, GITBILLS_USERSCRIPT_URL],
    ['uvx gitbills preflight', 'uvx gitbills mcp', 'https://gitbills.com/github.user.js']);
  for (const h of HOSTS) {
    const r = page(h);
    const text = seen(r.body);
    for (const s of ['uvx gitbills preflight', 'uvx gitbills mcp', 'gh extension install fitzss/gh-bills', 'Tampermonkey or Violentmonkey',
      'It reads code, metadata and issues, and writes pull request comments and checks.']) assert.ok(text.includes(s), `${h.name}: ${s}`);
    assert.ok(r.body.includes('<a class="gb-btn" href="https://gitbills.com/github.user.js" rel="noopener noreferrer">Install the userscript</a>'), h.name);
    assert.ok(r.body.includes('<a class="gb-btn" href="https://github.com/fitzss/gitbills/tree/main/extension" rel="noopener noreferrer">Chrome extension</a>'), h.name);
    assert.ok(r.body.includes(`<a class="gb-btn gb-btn-primary" href="${GITBILLS_APP_INSTALL_URL}" rel="noopener noreferrer">Install GitHub App</a>`), h.name);
    assert.deepEqual(r.payload.adopt.app_permissions, {...APP_PERMISSIONS});
  }
});

// ======================================================================================================================
// The forms
// ======================================================================================================================
test('W84B the two forms: plain GETs to the home page\'s q= and the directory\'s user=, the limits those routes keep', () => {
  const homeQ = formsOf(createGitBillsHomeResponse('').body)[0].inputs.find(i => i.name === 'q');
  const directoryUser = formsOf(createStandingResponse({store: createStandingStore()}).body)[0].inputs.find(i => i.name === 'user');
  for (const h of HOSTS) {
    const r = page(h);
    const forms = formsOf(r.body);
    assert.equal(forms.length, 2, h.name);
    const [inspect, contributor] = forms;
    assert.deepEqual([inspect.attrs.method, inspect.attrs.action, inspect.attrs.role], ['get', h.home, 'search'], h.name);
    assert.deepEqual([contributor.attrs.method, contributor.attrs.action, contributor.attrs.role], ['get', h.contributors, 'search'], h.name);
    assert.deepEqual(inspect.inputs.map(i => [i.name, i.type, i.maxlength]), [['q', 'text', homeQ.maxlength]], h.name);
    assert.deepEqual(contributor.inputs.map(i => [i.name, i.type, i.maxlength]), [['user', 'text', directoryUser.maxlength]], h.name);
    assert.deepEqual([homeQ.maxlength, directoryUser.maxlength], ['300', '40']);
    for (const f of forms) assert.deepEqual(f.buttons.map(b => b.type), ['submit'], h.name);
    assert.deepEqual(r.payload.try_it.inspect, {method: 'GET', action: h.home, field: 'q', accepts: ['owner/repo', 'owner/repo#123', 'https://github.com/owner/repo/pull/123'],
      samples: [{label: 'fastapi/fastapi', path: `${h.prefix}/fastapi/fastapi`, url: `${h.origin}${h.prefix}/fastapi/fastapi`},
        {label: 'vitejs/vite#24292', path: `${h.prefix}/vitejs/vite/pull/24292`, url: `${h.origin}${h.prefix}/vitejs/vite/pull/24292`}]});
    assert.deepEqual(r.payload.try_it.contributor, {method: 'GET', action: h.contributors, field: 'user', accepts: ['username', '@username']});
    // The routes answer what the forms send: a 302 to the swapped address, and to the passport.
    const inspectAt = q => createGitBillsHomeResponse(new URLSearchParams([['q', q]]), {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
    assert.deepEqual([inspectAt('fastapi/fastapi').status, inspectAt('fastapi/fastapi').location], [302, `${h.prefix}/fastapi/fastapi`]);
    assert.equal(inspectAt('vitejs/vite#24292').location, `${h.prefix}/vitejs/vite/pull/24292`);
    assert.equal(inspectAt('https://github.com/vitejs/vite/pull/24292').location, `${h.prefix}/vitejs/vite/pull/24292`);
    const lookup = user => createStandingResponse({query: new URLSearchParams([['user', user]]), store: createStandingStore(), origin: h.origin,
      isGitBillsHost: h.isGitBillsHost});
    assert.deepEqual([lookup('@octo-dev').status, lookup('@octo-dev').headers.Location], [302, `${h.contributors}/octo-dev`]);
    assert.equal(lookup('octo-dev').headers.Location, `${h.contributors}/octo-dev`);
    // The sample pills are swap paths this host answers.
    for (const s of r.payload.try_it.inspect.samples) {
      assert.ok(r.body.includes(`<a class="gb-pill" href="${s.path}">`), `${h.name}: ${s.path}`);
      assert.ok(matchUrlSwapPath(s.path, {isGitBillsHost: h.isGitBillsHost}), `${h.name}: ${s.path}`);
    }
  }
});

function startServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
  });
}
const stopServer = server => new Promise(resolve => server.close(resolve));
function get(port, reqPath, host) {
  return new Promise((resolve, reject) => {
    const r = http.request({hostname: '127.0.0.1', port, method: 'GET', path: reqPath, headers: {Host: host}}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8')}));
    });
    r.on('error', reject);
    r.end();
  });
}
function stubPilot() {
  return {s: {participants: {}, deals: {}, bills: {}, counters: {}, bonds: {}, endorsements: {}, tab_vouchers: {}, deep_audit_jobs: {}},
    generation: 1, mode: 'off', saves: 0, now: () => Date.now(), save() { this.saves++; }, byHandle: () => null, byPubkey: () => null};
}

test('W84B over HTTP: each form, submitted as a browser sends it, is answered by its route on both hosts, with and without the network', async () => {
  const calls = [];
  const github = async url => {
    calls.push(String(url));
    return new Response(JSON.stringify({message: 'Not Found'}), {status: 404, headers: {'content-type': 'application/json'}});
  };
  const offline = await startServer(createHandler({service: {}, mcp: {}, cfg: {fetchImpl: github}, publicDir: PUBLIC_DIR, pilotRoutes: null}));
  const routes = createPilotRoutes({pilot: stubPilot(), cfg: {pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 10_000,
    fetchImpl: github}});
  const network = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  try {
    for (const [name, {port}] of [['offline', offline], ['network', network]]) {
      for (const h of HOSTS) {
        const [inspect, contributor] = formsOf(page(h).body);
        const submit = (form, value) => get(port, `${form.attrs.action}?${new URLSearchParams([[form.inputs[0].name, value]])}`, h.name);
        // A local server keeps / for its own landing; the valun.tech form never posts there.
        if (!(LOCAL && inspect.attrs.action === '/')) {
          for (const [value, want] of [['fastapi/fastapi', '/fastapi/fastapi'], ['vitejs/vite#24292', '/vitejs/vite/pull/24292'],
            ['https://github.com/vitejs/vite/pull/24292', '/vitejs/vite/pull/24292']]) {
            const r = await submit(inspect, value);
            assert.deepEqual([r.status, r.headers.location], [302, `${h.prefix}${want}`], `${name} ${h.name}: ${value}`);
          }
          const bad = await submit(inspect, 'not a repository');
          assert.equal(bad.status, 400, `${name} ${h.name}`);
        }
        for (const value of ['@octo-dev', 'octo-dev']) {
          const r = await submit(contributor, value);
          assert.deepEqual([r.status, r.headers.location, r.headers['cache-control']], [302, `${h.contributors}/octo-dev`, 'no-store'], `${name} ${h.name}: ${value}`);
        }
        const bad = await submit(contributor, 'https://evil.example');
        assert.deepEqual([bad.status, bad.headers.location], [400, undefined], `${name} ${h.name}`);
      }
    }
    assert.equal(calls.length, 0, 'the forms\' answers read nothing from GitHub');
  } finally {
    await stopServer(offline.server);
    await stopServer(network.server);
  }
});

// ======================================================================================================================
// Hygiene
// ======================================================================================================================
test('W84B words: no forbidden word on gitbills.com, none on valun.tech outside Valun\'s own nav, none in the JSON; no private word anywhere', () => {
  assert.ok(FORBIDDEN_RE.test(joined([['to', 'ken']])[0]) && FORBIDDEN_RE.test(joined([['wal', 'let']])[0]) && !FORBIDDEN_RE.test('co-sign, vouch, standing'));
  for (const h of HOSTS) {
    for (const query of ['', 'format=nope']) {
      const html = page(h, query).body;
      const nav = productNav('/report');
      assert.doesNotMatch(h.isGitBillsHost ? html : html.split(nav).join(''), FORBIDDEN_RE, `${h.name}: ${query}`);
      assert.equal(privateHit(html), null, `${h.name}: ${query}`);
    }
    const json = page(h, 'format=json').body;
    assert.doesNotMatch(json, FORBIDDEN_RE, h.name);
    assert.equal(privateHit(json), null, h.name);
  }
});

test('W84B source hygiene: the module and this test are plain ASCII, hold no forbidden or private word, and are clean under all three engines', () => {
  const files = ['lib/pilot/gitbills-report.mjs', 'test/wave84-report.unit.test.mjs'];
  for (const file of files) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.match(text, ASCII_RE, `${file} is plain ASCII`);
    assert.equal(privateHit(text), null, file);
    assert.doesNotMatch(text, FORBIDDEN_RE, `${file}: every forbidden word here is assembled`);
    const lines = text.split('\n');
    if (lines.at(-1) === '') lines.pop();
    const diff = [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`, `@@ -0,0 +1,${lines.length} @@`,
      ...lines.map(l => `+${l}`)].join('\n') + '\n';
    const deep = runDeepStaticSignals(diff);
    assert.equal(deep.signal_count, 0, `${file}: ${JSON.stringify(deep.signals.map(s => [s.rule, lines[s.diff_line - 6]?.slice(0, 100)]))}`);
    const audit = auditPrDiff(diff);
    assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []], file);
    const slop = evaluatePrSlopGate({diff, title: 'feat(gitbills): /report, a field report on diff-only checks with its live tools'});
    assert.equal(slop.slop_detected, false, `${file}: ${slop.reason_codes.join(', ')}`);
  }
});
