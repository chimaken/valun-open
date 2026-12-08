// Wave 83 (W83A): GitBills' slimmer main nav (lib/pilot/product-nav.mjs: five links, the dropped pages kept in the front
// door's footer); the PR receipt's three-second gist (lib/pilot/gitbills-url-swap.mjs: one line under the title, the
// checks first, the hashes folded away, no Valun word on gitbills.com); the receipt's optional additions (the author's
// cross-repo GitHub record, and an AGENTS.md check made from booleans the receipt keeps instead of the pull request's
// text); the repository policy shield (lib/pilot/gitbills-agents-policy.mjs: GET /badge/policy/<owner>/<repo>.svg and its
// README line); and /docs' GitHub CLI alias and shield line (lib/pilot/gitbills-home.mjs). Nothing here reads the
// network: GitHub, raw.githubusercontent.com and the standing reader are stand-ins. Every special character in this
// file is built from its code point and every private or forbidden word from pieces, so the file is plain ASCII and
// holds none of them.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {PilotError} from '../lib/pilot/core.mjs';
import {createHandler} from '../lib/http.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate, SLOP_GATE_PROTOCOL} from '../lib/pilot/slop-gate.mjs';
import {GATE_EVAL_PROTOCOL} from '../lib/pilot/gate-eval.mjs';
import {PRODUCT_NAV, GITBILLS_NAV, gitBillsNav, renderGitBillsTopHeader, renderGitBillsFooter} from '../lib/pilot/product-nav.mjs';
import {
  PR_RECEIPT_PROTOCOL, PR_RECEIPT_HEADERS, RESERVED_FIRST_SEGMENTS, createPrReceiptCache, prReceiptResponse, prReceiptOfflineResponse,
  evaluatePublicPrReceipt, evaluateReceiptAgentsPolicy,
} from '../lib/pilot/gitbills-url-swap.mjs';
import {
  POLICY_BADGE_PREFIX, AGENTS_POLICY_BADGE_HEADERS, AGENTS_POLICY_BADGE_STATES, AGENTS_POLICY_MAX_PATHS, matchAgentsPolicyBadgePath,
  renderAgentsPolicyBadgeSvg, createAgentsPolicyBadgeResponse, createAgentsPolicyCache, createAgentsPolicyResponse, policyBadgeMarkdown,
  parseAgentsMdPolicy, evaluatePrAgainstAgentsPolicy, agentsPolicyTextFacts, agentsPolicyPathFacts,
} from '../lib/pilot/gitbills-agents-policy.mjs';
import {
  GITBILLS_GH_ALIAS_COMMAND, GITBILLS_HOME_RESERVED, createGitBillsHomeResponse, createGitBillsDocsResponse, createGitBillsPricingResponse,
} from '../lib/pilot/gitbills-home.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const cp = (...codes) => String.fromCodePoint(...codes);
const MIDDOT = cp(0xb7);
const DOT = ` ${MIDDOT} `;
const NOW = Date.parse('2026-12-06T12:00:00Z');
const SHA = `${'c0ffee'.repeat(6)}c0ff`;
const BASE_SHA = 'b'.repeat(40);
// The gate's forbidden words (the list gitbills.com's pages keep to), assembled so this file holds none of them.
const FORBIDDEN_RE = new RegExp([['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['test\\s*', 'coins'], ['block', 'chain'], ['on-', 'chain'], ['bit', 'coin'],
  ['light', 'ning'], ['cry', 'pto'], ['wal', 'let'], ['gas ', 'fees'], ['tok', 'ens?'], ['main', 'net'], ['test', 'net'], ['sato', 'shis?'],
  ['\\bsa', 'ts\\b'], ['zc', 'ash'], ['zat', 'oshi'], ['shiel', 'ded']].map(parts => parts.join('')).join('|'), 'i');
// The private words the open-source sync refuses, assembled at run time so this file never holds one whole.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'], ['Grok', ' bot'],
  ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']]
  .map(parts => parts.join(''));
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
const PROTO = ['__', 'proto', '__'].join('');
// A fixture as a failure message names it, even one whose getter throws.
const shown = v => {
  try { return String(JSON.stringify(v)).slice(0, 120); } catch { return '(a value JSON cannot write)'; }
};
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
// The page as a reader copies it: keepCodeWhole's no-wrap spans and line-break hints, inside inline code only.
const unwrapped = html => html.replace(/<code\b([^>]*)>([\s\S]*?)<\/code>/g, (all, attrs, inner) => `<code${attrs}>${inner.replace(/<span class="nw">|<\/span>|<wbr>/g, '')}</code>`);
const mainOf = html => /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)?.[1] ?? '';
const ENTITIES = {'&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'", '&middot;': MIDDOT, '&rarr;': cp(0x2192), '&rsquo;': cp(0x2019), '&mdash;': cp(0x2014)};
const words = html => unwrapped(html).replace(/<\/?(?:code|a|b|strong|em|span|wbr|del|ins)\b[^>]*>/g, '').replace(/<[^>]+>/g, ' ')
  .replace(/&[a-z0-9#]+;/g, e => ENTITIES[e] ?? e).replace(/\s+/g, ' ').trim();
const HOSTS = Object.freeze([
  {name: 'gitbills.com', isGitBillsHost: true, origin: 'https://gitbills.com', prefix: ''},
  {name: 'valun.tech', isGitBillsHost: false, origin: 'https://valun.tech', prefix: '/gitbills'},
]);

// ---------- a receipt as evaluatePublicPrReceipt returns it, and what a caller may add to it ----------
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
const READY = () => receiptOf({verdict: 'ready_for_review', author_association: 'OWNER',
  standing: {decision: 'pass_maintainer', passes: true, label: 'Maintainer (GitHub role)', vouched_td: {detected: false, path: null, list_sha256: null, status: null}}});
const ATTENTION = () => receiptOf({verdict: 'attention_required', attention_reasons: ['security_signal'],
  security: {risk_grade: 'C', risk_score: 40, max_severity: 'high', signal_count: 1, rules_checked: 14,
    signals: [{rule: 'shell_command_interpolation', severity: 'high', file: 'src/run.js', remediation: 'Pass arguments as an array.'}],
    secret_findings: [], secret_rules_not_confirmed: [], audit_findings: [], sensitive_paths: []}});
const BLOCKED = () => receiptOf({author: null, verdict: 'attention_required', attention_reasons: ['vouched_td_policy'],
  standing: {decision: 'blocked_by_vouched_td_policy', passes: false, label: 'Blocked by repository VOUCHED.td policy',
    vouched_td: {detected: true, path: '.github/VOUCHED.td', list_sha256: 'f'.repeat(64), status: 'blocked_by_policy'}}});
const INPUT = Object.freeze({owner: 'acme', repo: 'widgets', number: '7'});
const answer = (receipt, {h = HOSTS[0], query = '', kind = 'page', ...extra} = {}) =>
  prReceiptResponse(INPUT, query, {kind, cache: createPrReceiptCache({clock: () => NOW}), origin: h.origin, isGitBillsHost: h.isGitBillsHost,
    evaluate: async () => receipt, ...extra});
const TIERS = ['proven_contributor', 'emerging_contributor', 'high_volume_low_merge', 'newcomer'];
const recordOf = (over = {}) => ({protocol: 'gitbills-github-record/1', source: 'github_public_search', login: 'newbie', external_merged_prs: 4,
  external_closed_unmerged_prs: 1, external_resolved_prs: 5, external_merge_rate: 0.8, recent_7d_external_prs: 2, burst_warning: false,
  standing_tier: 'emerging_contributor', ...over});

// ---------- AGENTS.md files, as fetchDefaultBranchAgentsMd answers for them ----------
const EXPLICIT = ['# Contributing', '', '## Pull requests from agents', '- agents: allowed_with_preflight', '- require_linked_issue: true',
  '- require_tests_for_code: true', '- max_open_prs_per_author: 2', ''].join('\n');
const STRICT = ['## GitBills', '- require_linked_issue: true', '- require_disclosure: true', '- require_tests_for_code: true', ''].join('\n');
const SMALL_DIFFS = ['## GitBills', '- max_diff_lines: 10', ''].join('\n');
const PROSE = ['# Agents', '', 'Please open an issue first, and run the tests before you open a pull request.', ''].join('\n');
const PLAIN = ['# Agents', '', 'This repository builds with pnpm.', ''].join('\n');
const docOf = (text, filePath = 'AGENTS.md') => ({state: 'found', path: filePath, url: `https://raw.githubusercontent.com/acme/widgets/HEAD/${filePath}`,
  text, bytes: text.length, truncated: false, requests: 1});

// ---------- a GitHub API stand-in for one pull request ----------
const API = 'https://api.github.com';
const fileDiff = (file, lines) => [`diff --git a/${file} b/${file}`, 'new file mode 100644', 'index 0000000..3333333', '--- /dev/null', `+++ b/${file}`,
  `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`), ''].join('\n');
const CODE_DIFF = fileDiff('src/pager.js', ['export const pageSize = n => Math.max(1, n);']);
const TEST_DIFF = fileDiff('test/pager.test.js', ["import {pageSize} from '../src/pager.js';", 'assert.equal(pageSize(0), 1);']);
const DOCS_DIFF = fileDiff('README.md', ['# Widgets', 'The pager shows ten rows.']);
function fakeGithub({title, body, diff, login = 'newbie', assoc = 'NONE'}) {
  const calls = [];
  const meta = {number: 7, state: 'open', title, body, draft: false, author_association: assoc, created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-05T11:00:00Z', merged: false, merged_at: null, user: {login, type: login.endsWith('[bot]') ? 'Bot' : 'User'},
    base: {ref: 'main', sha: BASE_SHA, repo: {full_name: 'acme/widgets', private: false, visibility: 'public', default_branch: 'main'}},
    head: {ref: 'patch', sha: SHA, repo: {full_name: 'fork/widgets', private: false}}};
  const fetchImpl = async (url, opts = {}) => {
    const u = String(url);
    calls.push(u);
    if (u === `${API}/repos/acme/widgets/pulls/7`) return new Response(JSON.stringify(meta), {status: 200, headers: {'Content-Type': 'application/json'}});
    if (u === `${API}/repos/acme/widgets/compare/${BASE_SHA}...${SHA}` && opts.headers?.Accept === 'application/vnd.github.diff') return new Response(diff, {status: 200});
    return new Response('{"message":"Not Found"}', {status: 404});
  };
  return {calls, fetchImpl};
}

// ---------- the shield: <svg>, <title>, <rect> and <text> only, every attribute value a constant or a number ----------
const BADGE_ATTRS = new Set(['xmlns', 'width', 'height', 'viewBox', 'role', 'aria-label', 'x', 'y', 'fill', 'font-family', 'font-size', 'text-anchor', 'shape-rendering']);
function badgeParts(svg) {
  assert.ok(svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg" ') && svg.endsWith('</svg>\n'), 'one svg element');
  for (const [, name, attrs] of svg.matchAll(/<([a-zA-Z]+)\b([^>]*)>/g)) {
    assert.ok(['svg', 'title', 'rect', 'text'].includes(name), name);
    for (const [, key, value] of attrs.matchAll(/([a-zA-Z-]+)="([^"]*)"/g)) {
      assert.ok(BADGE_ATTRS.has(key), `${name} ${key}`);
      if (['width', 'height', 'x', 'y', 'font-size'].includes(key)) assert.match(value, /^[0-9]+(?:\.[0-9]+)?$/, `${key}=${value}`);
      if (key === 'fill') assert.match(value, /^#[0-9a-f]{6}$/, value);
    }
  }
  assert.doesNotMatch(svg, /<script|<style|<image|<a\b|foreignObject|href|\son[a-z]+=|javascript:/i);
  return {
    title: /<title>([^<]*)<\/title>/.exec(svg)[1],
    texts: [...svg.matchAll(/<text [^>]*>([^<]*)<\/text>/g)].map(m => m[1]),
    fills: [...svg.matchAll(/<rect [^>]*fill="(#[0-9a-f]{6})"/g)].map(m => m[1]),
  };
}
// White text's contrast on a fill (WCAG 2 relative luminance).
function contrastOnWhite(hex) {
  const channel = i => {
    const c = parseInt(hex.slice(1 + 2 * i, 3 + 2 * i), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  const luminance = 0.2126 * channel(0) + 0.7152 * channel(1) + 0.0722 * channel(2);
  return 1.05 / (luminance + 0.05);
}

// ---------- HTTP: the handler without the network ----------
function withHandler(fn) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(createHandler({service: {}, mcp: {}, cfg: {trustFlyClientIp: false}, publicDir: PUBLIC_DIR, pilotRoutes: null}));
    server.listen(0, '127.0.0.1', async () => {
      try { resolve(await fn(server.address().port)); } catch (error) { reject(error); } finally { server.close(); }
    });
  });
}
function req(port, reqPath, {host = 'gitbills.com'} = {}) {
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
// A seeded generator (mulberry32), so every fuzz run is the same run.
function seeded(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ======================================================================================================================
// The nav: five links, the dropped pages one click away
// ======================================================================================================================
test('GITBILLS_NAV: Home, Triage, Standing, Credit, Docs and Install, frozen; each marks itself current, the dropped pages mark none', () => {
  assert.deepEqual(GITBILLS_NAV, [['/', 'Home'], ['/triage', 'Triage'], ['/contributors', 'Standing'], ['/credit', 'Credit'], ['/docs', 'Docs'], ['/app', 'Install']]);
  assert.ok(Object.isFrozen(GITBILLS_NAV) && GITBILLS_NAV.every(Object.isFrozen));
  for (const [href, label] of GITBILLS_NAV) {
    const html = gitBillsNav(href);
    assert.equal(html.split(DOT).length, 6, href);
    assert.ok(html.includes(`<a href="${href}" aria-current="page">${label}</a>`), href);
    assert.equal((html.match(/aria-current/g) ?? []).length, 1, href);
  }
  for (const dropped of ['/radar', '/study', '/pricing']) {
    assert.equal((gitBillsNav(dropped).match(/aria-current/g) ?? []).length, 0, dropped);
    assert.ok(!gitBillsNav('').includes(`href="${dropped}"`), dropped);
  }
  assert.equal(gitBillsNav('/docs'), GITBILLS_NAV.map(([href, label]) => `<a href="${href}"${href === '/docs' ? ' aria-current="page"' : ''}>${label}</a>`).join(DOT));
  // No repository name can shadow a nav page: the URL swap and the inspect form never read one as an owner.
  for (const [href] of GITBILLS_NAV.slice(1)) {
    assert.ok(RESERVED_FIRST_SEGMENTS.includes(href.slice(1)) && GITBILLS_HOME_RESERVED.includes(href.slice(1)), href);
  }
  assert.equal(PRODUCT_NAV.length, 14, 'valun.tech keeps its own nav');
  assert.doesNotMatch(gitBillsNav(''), FORBIDDEN_RE);
  assert.doesNotMatch(gitBillsNav(''), /valun/i);
  assert.equal(renderGitBillsTopHeader('/triage'), `<header class="top gb-top"><a class="brand gb-brand" href="/">GitBills</a><nav aria-label="Main">${gitBillsNav('/triage')}</nav></header>`);
});

test('the front door footer keeps /pricing, /radar and /study one click away, on both hosts, on all three front-door pages', () => {
  const hrefs = html => [...html.matchAll(/<a href="([^"]+)"/g)].map(m => m[1]);
  const gb = renderGitBillsFooter();
  const vt = renderGitBillsFooter({isGitBillsHost: false});
  assert.deepEqual(hrefs(gb), ['/docs', '/report', '/pricing', '/triage', '/check', '/policy', '/contributors', '/credit', '/verify', '/app', 'https://github.com/fitzss/gitbills', 'https://x.com/gitbills']);
  assert.deepEqual(hrefs(vt), ['/gitbills/docs', '/gitbills/report', '/gitbills/pricing', '/radar', '/study', '/gitbills/contributors', '/app', 'https://github.com/fitzss/gitbills', 'https://x.com/gitbills']);
  assert.ok(gb.includes(`<p>GitBills${DOT}Standing for pull requests. Free for open source.</p>`));
  assert.doesNotMatch(gb, /valun/i);
  assert.match(fs.readFileSync(path.join(ROOT, 'lib/pilot/product-nav.mjs'), 'utf8'), /^[\x09\x0a\x20-\x7e]*$/, 'the separator is built from its code point');
  for (const h of HOSTS) {
    for (const [make, current] of [[createGitBillsHomeResponse, '/'], [createGitBillsDocsResponse, '/docs'], [createGitBillsPricingResponse, '/pricing']]) {
      const html = make('', {origin: h.origin, isGitBillsHost: h.isGitBillsHost}).body;
      assert.ok(html.includes(renderGitBillsTopHeader(current, {isGitBillsHost: h.isGitBillsHost})), `${h.name} ${current}: the header`);
      assert.ok(html.includes(renderGitBillsFooter({isGitBillsHost: h.isGitBillsHost})), `${h.name} ${current}: the footer`);
    }
  }
});

test('served: /radar, /study and /pricing stay live on gitbills.com, in the five-link nav with nothing marked current', async () => {
  await withHandler(async port => {
    for (const p of ['/radar', '/study', '/pricing', '/docs', '/']) {
      const r = await req(port, p);
      assert.equal(r.status, 200, p);
      assert.ok(r.text.includes(`<nav aria-label="Main">${gitBillsNav(p)}</nav>`), `${p}: the five links`);
      const current = [...r.text.matchAll(/<a href="([^"]+)" aria-current="page">/g)].map(m => m[1]);
      assert.deepEqual(current, ['/', '/docs'].includes(p) ? [p] : [], p);
    }
    // Their valun.tech forms are as before.
    for (const p of ['/radar', '/study', '/gitbills/pricing']) assert.equal((await req(port, p, {host: 'valun.tech'})).status, 200, `valun.tech ${p}`);
  });
});

// ======================================================================================================================
// The receipt: the gist in three seconds
// ======================================================================================================================
test('receipt page: the gist line under the title, the checks next, the paste box, then the hashes folded into <details>', async () => {
  for (const h of HOSTS) {
    const r = await answer(receiptOf(), {h});
    const html = unwrapped(r.body);
    assert.deepEqual([r.status, r.headers], [200, PR_RECEIPT_HEADERS]);
    const head = /<header class="bill-head">([\s\S]*?)<\/header>/.exec(html)[1];
    const gist = `<p class="small"><a href="https://github.com/acme/widgets/pull/7" rel="noopener noreferrer">github.com/acme/widgets/pull/7</a>`
      + `${DOT}open${DOT}by <a href="${h.prefix}/contributors/newbie">@newbie</a>${DOT}+12/-3 in 2 files</p>`;
    assert.ok(head.endsWith(`<p class="ref">fix: tidy the pager</p>\n${gist}\n`), h.name);
    // The order a maintainer reads in: verdict, gist, checks, vouch, paste box, the folded hashes, next.
    const order = ['id="receipt-verdict"', '<p class="small">', 'id="checks-head"', 'id="vouch-head"', 'id="share-head"', '<details class="receipt-details">',
      'id="facts-head"', 'id="next-head"'].map(s => html.indexOf(s));
    assert.ok(order.every((at, i) => at > 0 && (i === 0 || at > order[i - 1])), `${h.name}: ${order.join(', ')}`);
    assert.ok(html.includes('<section aria-labelledby="facts-head">\n<details class="receipt-details">\n<summary id="facts-head">Receipt audit hashes &amp; metadata</summary>\n<dl class="facts">'));
    const facts = /<dl class="facts">([\s\S]*?)<\/dl>/.exec(html)[1];
    assert.deepEqual([...facts.matchAll(/<dt>([^<]+)<\/dt>/g)].map(m => m[1]), ['Pull request', 'Author', 'Head commit', 'Diff', 'Diff sha256', 'Gate sha256', 'Read']);
    assert.ok(facts.includes(`<code>${'e'.repeat(64)}</code>`) && facts.includes(`<code>${SHA}</code>`) && facts.includes('<code>newbie</code>'));
    assert.ok(html.includes('<h2 id="checks-head">Three checks</h2>'));
    assert.equal((html.match(/<li class="badge">/g) ?? []).length, 3);
    assert.equal((html.match(/<details/g) ?? []).length, 1);
    assert.doesNotMatch(r.body, /<script|<style|\sstyle=|\son[a-z]+=|javascript:/i);
    assert.equal(r.payload.author_github_record, null);
    assert.equal(r.payload.agents_policy, null);
  }
  // A draft, a merged and a closed pull request say so in the gist; a bot's login is shown, unlinked (no standing page).
  for (const [over, state] of [[{draft: true}, 'open (draft)'], [{merged: true, state: 'closed'}, 'merged'], [{state: 'closed'}, 'closed']]) {
    assert.ok((await answer(receiptOf(over))).body.includes(`github.com/acme/widgets/pull/7</a>${DOT}${state}${DOT}by `), state);
  }
  const bot = (await answer(receiptOf({author: 'renovate[bot]', is_bot: true}), {authorGithubRecord: recordOf({login: 'renovate[bot]'})}));
  assert.ok(bot.body.includes(`${DOT}by @renovate[bot]${DOT}+12/-3 in 2 files</p>`));
  assert.ok(!bot.body.includes('/contributors/renovate') && bot.payload.author_github_record === null);
  // A bot's login has no standing page, so its record is never even looked up.
  let looked = 0;
  await answer(receiptOf({author: 'renovate[bot]', is_bot: true}), {authorGithubRecord: () => { looked++; return null; }});
  assert.equal(looked, 0);
});

test('a slow addition: the page waits at most additionsWaitMs for it, then is drawn without it; what came in time is kept', async () => {
  const never = () => new Promise(() => {});
  const late = value => () => new Promise(resolve => setTimeout(resolve, 200, value));
  const policy = evaluateReceiptAgentsPolicy(receiptOf(), docOf(EXPLICIT));
  const started = Date.now();
  const r = await answer(receiptOf(), {query: 'format=json', additionsWaitMs: 25, authorGithubRecord: never, agentsPolicy: late(policy)});
  assert.ok(Date.now() - started < 190, 'drawn before the late one answered');
  assert.deepEqual([r.status, r.payload.author_github_record, r.payload.agents_policy], [200, null, null]);
  // One in time, one late: the one in time is shown.
  const mixed = await answer(receiptOf(), {query: 'format=json', additionsWaitMs: 100, authorGithubRecord: async () => recordOf(), agentsPolicy: never});
  assert.deepEqual([mixed.payload.author_github_record?.login, mixed.payload.agents_policy], ['newbie', null]);
  // A wait it cannot take is the default; a quick answer is shown all the same.
  for (const additionsWaitMs of [0, -1, 1.5, 'x', 1e9, null]) {
    const quick = await answer(receiptOf(), {query: 'format=json', additionsWaitMs, authorGithubRecord: async () => recordOf()});
    assert.equal(quick.payload.author_github_record?.login, 'newbie', String(additionsWaitMs));
  }
});

test('gitbills.com: no word of a receipt page or a refusal names Valun (the footer says what the engines are); valun.tech keeps the protocols', async () => {
  for (const receipt of [receiptOf(), READY(), ATTENTION(), BLOCKED()]) {
    const gb = await answer(receipt);
    assert.doesNotMatch(gb.body, /valun/i, receipt.verdict);
    assert.ok(gb.body.includes(`<footer class="foot"><p>${PR_RECEIPT_PROTOCOL}${DOT}gate: deterministic${DOT}Layer 1: diff tripwire${DOT}audit: gitbills-pr-audit/1${DOT}14 security rules${DOT}`));
    assert.equal(/<dt>Gate sha256<\/dt><dd>([\s\S]*?)<\/dd>/.exec(unwrapped(gb.body))[1], `<code>${'e'.repeat(64)}</code>`);
    const vt = await answer(receipt, {h: HOSTS[1]});
    assert.ok(vt.body.includes(`gate: ${GATE_EVAL_PROTOCOL}${DOT}Layer 1: ${SLOP_GATE_PROTOCOL}${DOT}audit: gitbills-pr-audit/1`));
    assert.ok(unwrapped(vt.body).includes(`<code>${'e'.repeat(64)}</code> (${GATE_EVAL_PROTOCOL})`));
  }
  // The JSON keeps the engines' protocols on both hosts.
  assert.equal(JSON.parse((await answer(receiptOf(), {query: 'format=json'})).body).engines.gate, GATE_EVAL_PROTOCOL);
  // Every refusal, an invalid address and the offline answer on gitbills.com.
  const refused = async error => prReceiptResponse(INPUT, '', {cache: createPrReceiptCache({clock: () => NOW}), evaluate: async () => { throw error; }});
  for (const [code, status] of [['pr_not_found', 404], ['diff_too_large', 422], ['github_rate_limited', 429], ['github_fetch_failed', 502]]) {
    const r = await refused(new PilotError(code, 'x', status));
    assert.equal(r.status, status, code);
    assert.doesNotMatch(r.body, /valun/i, code);
  }
  const invalid = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '0'}, '', {cache: createPrReceiptCache(), evaluate: async () => receiptOf()});
  assert.equal(invalid.status, 400);
  assert.doesNotMatch(invalid.body, /valun/i);
  const offline = prReceiptOfflineResponse(INPUT, '');
  assert.equal(offline.status, 503);
  assert.doesNotMatch(offline.body, /valun/i);
});

test('a VOUCHED.td policy block names no author: no gist byline, no standing link, no cross-repo record asked for or shown', async () => {
  let asked = 0;
  const lookup = () => { asked++; return recordOf(); };
  for (const h of HOSTS) {
    for (const query of ['', 'format=json']) {
      const r = await answer(BLOCKED(), {h, query, authorGithubRecord: lookup});
      assert.ok(!r.body.includes('newbie') && !r.body.includes('/contributors/') && !r.body.includes('Cross-repo'), `${h.name} ${query}`);
      assert.deepEqual([r.payload.author, r.payload.author_github_record], [null, null]);
    }
    const page = (await answer(BLOCKED(), {h})).body;
    assert.ok(page.includes(`github.com/acme/widgets/pull/7</a>${DOT}open${DOT}+12/-3 in 2 files</p>`), 'the gist without a byline');
    assert.ok(page.includes('<dt>Author</dt><dd>unknown'));
  }
  assert.equal(asked, 0, 'the record is never asked for');
  assert.equal((await answer(BLOCKED(), {query: 'format=json', authorGithubRecord: recordOf()})).payload.author_github_record, null, 'nor shown when given');
});

// ======================================================================================================================
// The author's cross-repo record
// ======================================================================================================================
test('author_github_record: a record of the same login (any case) shows in the standing card and the JSON, as a value or a function', async () => {
  for (const h of HOSTS) {
    const calls = [];
    const lookup = async (receipt, ref) => { calls.push([receipt.author, ref.display, ref.number]); return recordOf({login: 'NewBie'}); };
    const want = {login: 'newbie', external_merged_prs: 4, external_closed_unmerged_prs: 1, external_resolved_prs: 5, external_merge_rate: 0.8,
      recent_7d_external_prs: 2, burst_warning: false, standing_tier: 'emerging_contributor', passport_url: `${h.origin}${h.prefix}/contributors/newbie`};
    const page = await answer(receiptOf(), {h, authorGithubRecord: lookup});
    assert.ok(page.body.includes(`<span class="small">Cross-repo GitHub: <strong>4 external merges</strong> (80% of 5 resolved)${DOT}2 opened in 7d`
      + `${DOT}<a href="${h.prefix}/contributors/newbie">standing</a></span></li>`), h.name);
    assert.deepEqual(page.payload.author_github_record, want);
    const json = await answer(receiptOf(), {h, query: 'format=json', authorGithubRecord: lookup});
    assert.deepEqual(JSON.parse(json.body).author_github_record, want);
    assert.deepEqual(calls, [['newbie', 'acme/widgets', 7], ['newbie', 'acme/widgets', 7]]);
    assert.deepEqual((await answer(receiptOf(), {h, query: 'format=json', authorGithubRecord: recordOf()})).payload.author_github_record, want);
    assert.match(json.body, /^[\x20-\x7e]+$/);
  }
  // A burst, and a login with nothing resolved yet.
  const burst = (await answer(receiptOf(), {authorGithubRecord: recordOf({external_merged_prs: 1, external_closed_unmerged_prs: 9, external_resolved_prs: 10,
    external_merge_rate: 0.1, recent_7d_external_prs: 22, burst_warning: true, standing_tier: 'high_volume_low_merge'})})).body;
  assert.ok(burst.includes(`<strong>1 external merge</strong> (10% of 10 resolved)${DOT}22 opened in 7d${DOT}<strong class="verdict-flagged">burst warning</strong>`));
  const none = (await answer(receiptOf(), {authorGithubRecord: recordOf({external_merged_prs: 0, external_closed_unmerged_prs: 0, external_resolved_prs: 0,
    external_merge_rate: null, recent_7d_external_prs: 0, standing_tier: 'newcomer'})})).body;
  assert.ok(none.includes(`Cross-repo GitHub: <strong>0 external merges</strong>${DOT}0 opened in 7d${DOT}<a href="/contributors/newbie">standing</a>`));
  // The honest note says whose counts they are.
  assert.ok(burst.includes('Cross-repo counts come from public GitHub search, not App receipts.'));
});

test('the additions are asked for a page or its JSON only, never kept: not for a card, a refusal or an invalid address; what throws is left out', async () => {
  let asked = 0;
  const lookup = () => { asked++; return recordOf(); };
  const policy = () => { asked++; return evaluateReceiptAgentsPolicy(receiptOf(), docOf(EXPLICIT)); };
  for (const kind of ['svg', 'png']) assert.equal((await answer(receiptOf(), {kind, authorGithubRecord: lookup, agentsPolicy: policy})).status, 200, kind);
  const refusal = await prReceiptResponse(INPUT, '', {cache: createPrReceiptCache(), evaluate: async () => { throw new PilotError('pr_not_found', 'x', 404); },
    authorGithubRecord: lookup, agentsPolicy: policy});
  assert.equal(refusal.status, 404);
  const invalid = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: 'x'}, '', {cache: createPrReceiptCache(), evaluate: async () => receiptOf(),
    authorGithubRecord: lookup, agentsPolicy: policy});
  assert.equal(invalid.status, 400);
  assert.equal(asked, 0);
  // One cache entry, three answers: the additions belong to the answer that asked, never to the entry.
  const cache = createPrReceiptCache({clock: () => NOW});
  const opts = {cache, origin: 'https://gitbills.com', evaluate: async () => receiptOf()};
  const added = await prReceiptResponse(INPUT, 'format=json', {...opts, authorGithubRecord: lookup, agentsPolicy: policy});
  const plainAnswer = await prReceiptResponse(INPUT, 'format=json', opts);
  assert.ok(added.payload.author_github_record && added.payload.agents_policy);
  assert.deepEqual([plainAnswer.payload.author_github_record, plainAnswer.payload.agents_policy], [null, null]);
  // Neither changes the vouch or anything else the receipt says. W86B: with no VOUCHED.td in the repository, the
  // additions may change the verdict the answer shows (here a blocking AGENTS.md rule reads ATTENTION) and with it the
  // paste line; the entry's own verdict stays, as the plain answer after it shows.
  const W86_FIELDS = ['verdict', 'verdict_label', 'attention_reasons', 'standing', 'contributor_markdown'];
  const without = payload => Object.fromEntries(Object.entries(payload).filter(([k]) => !['author_github_record', 'agents_policy', ...W86_FIELDS].includes(k)));
  const rest = without(added.payload), restPlain = without(plainAnswer.payload);
  assert.deepEqual(rest, restPlain);
  assert.deepEqual([added.payload.verdict, added.payload.attention_reasons, plainAnswer.payload.verdict, plainAnswer.payload.attention_reasons],
    ['attention_required', ['agents_md_policy'], 'awaiting_maintainer_vouch', []]);
  assert.deepEqual(added.payload.standing, plainAnswer.payload.standing, 'the standing is the repository\'s own');
  assert.equal(added.payload.vouch_command, `/gitbills vouch ${SHA}`, 'the vouch line stays');
  assert.ok(!('pr_facts_for_policy' in rest), 'the facts are kept for the check, never shown');
  const pngA = await prReceiptResponse(INPUT, null, {...opts, kind: 'png', authorGithubRecord: lookup});
  const pngB = await prReceiptResponse(INPUT, null, {...opts, kind: 'png'});
  assert.ok(pngA.body.equals(pngB.body), 'the card is the same');
  // A function that throws, rejects or hands back nothing usable is left out; the page is the page without it.
  const boom = () => { throw new Error('boom'); };
  for (const bad of [boom, async () => boom(), () => Promise.reject(new Error('x')), () => undefined, async () => null, 'x', 42]) {
    const r = await answer(receiptOf(), {query: 'format=json', authorGithubRecord: bad, agentsPolicy: bad});
    assert.deepEqual([r.status, r.payload.author_github_record, r.payload.agents_policy], [200, null, null], String(bad));
  }
});

test('author_github_record fuzz: another login, a count that is not one, figures that do not add up or a hostile value is never shown', async () => {
  const getterTrap = {...recordOf()};
  Object.defineProperty(getterTrap, 'login', {get() { throw new Error('getter'); }, enumerable: true});
  const refused = [
    recordOf({login: 'someone-else'}), recordOf({login: 'newbie2'}), recordOf({login: ' newbie'}), recordOf({login: 42}), recordOf({login: null}),
    recordOf({login: 'x'.repeat(40)}), recordOf({protocol: 'gitbills-github-record/2'}), recordOf({external_merged_prs: -1}),
    recordOf({external_merged_prs: 4.5}), recordOf({external_merged_prs: '4'}), recordOf({external_merged_prs: NaN}),
    recordOf({external_merged_prs: 2e9, external_resolved_prs: 2e9 + 1}), recordOf({external_resolved_prs: 6}), recordOf({external_merge_rate: 0.5}),
    recordOf({external_merge_rate: '80%'}), recordOf({external_merge_rate: null}), recordOf({recent_7d_external_prs: Infinity}),
    recordOf({burst_warning: 'no'}), recordOf({standing_tier: 'legend'}), recordOf({standing_tier: '<script>alert(1)</script>'}),
    recordOf({external_closed_unmerged_prs: undefined}), null, 'newbie', 42, [recordOf()], new Map(Object.entries(recordOf())),
    Object.create(recordOf()), JSON.parse(`{"${PROTO}": ${JSON.stringify(recordOf())}}`), getterTrap,
  ];
  for (const record of refused) {
    for (const h of HOSTS) {
      const r = await answer(receiptOf(), {h, query: 'format=json', authorGithubRecord: record});
      assert.equal(r.payload.author_github_record, null, `${h.name}: ${shown(record)}`);
    }
    const page = (await answer(receiptOf(), {authorGithubRecord: record})).body;
    assert.ok(!page.includes('Cross-repo') && !page.includes('<script'), shown(record));
  }
  // An inherited field completes nothing: a polluted prototype never makes a partial record whole.
  const inherited = {external_merged_prs: 4, external_closed_unmerged_prs: 1, external_resolved_prs: 5, external_merge_rate: 0.8,
    recent_7d_external_prs: 2, burst_warning: false, standing_tier: 'emerging_contributor'};
  try {
    for (const [k, v] of Object.entries(inherited)) Object.prototype[k] = v;
    assert.equal((await answer(receiptOf(), {query: 'format=json', authorGithubRecord: {login: 'newbie'}})).payload.author_github_record, null);
  } finally {
    for (const k of Object.keys(inherited)) delete Object.prototype[k];
  }
  // Seeded: one field of a good record changed to a hostile value or dropped; whatever is shown adds up and is the author's.
  const rand = seeded(83);
  const pick = list => list[Math.floor(rand() * list.length)];
  const VALUES = [-1, 0, 1, 3, 4, 5, 0.8, 0.79, 0.81, 1.5, 1e10, NaN, Infinity, '4', '', '<img src=x onerror=alert(1)>', null, undefined, true, false,
    [], {}, 'NEWBIE', 'newbie', 'neWbie', 'newbie ', 'emerging_contributor', 'newcomer', 'legend', 'gitbills-github-record/1'];
  let kept = 0;
  for (let i = 0; i < 400; i++) {
    const record = recordOf();
    const key = pick(Object.keys(record));
    if (rand() < 0.15) delete record[key];
    else record[key] = pick(VALUES);
    const r = await answer(receiptOf(), {query: 'format=json', authorGithubRecord: record});
    const v = r.payload.author_github_record;
    assert.match(r.body, /^[\x20-\x7e]+$/);
    if (v === null) continue;
    kept++;
    const label = `${key}=${String(record[key])}`;
    assert.equal(v.login, 'newbie', label);
    for (const k of ['external_merged_prs', 'external_closed_unmerged_prs', 'external_resolved_prs', 'recent_7d_external_prs']) assert.ok(Number.isSafeInteger(v[k]) && v[k] >= 0, label);
    assert.equal(v.external_resolved_prs, v.external_merged_prs + v.external_closed_unmerged_prs, label);
    assert.equal(v.external_merge_rate, v.external_resolved_prs ? Math.round((v.external_merged_prs / v.external_resolved_prs) * 10_000) / 10_000 : null, label);
    assert.ok(TIERS.includes(v.standing_tier) && typeof v.burst_warning === 'boolean', label);
    assert.equal(v.passport_url, 'https://gitbills.com/contributors/newbie');
  }
  assert.ok(kept > 40 && kept < 400, `shown ${kept} of 400`);
});

// ======================================================================================================================
// The AGENTS.md check
// ======================================================================================================================
test('agentsPolicyTextFacts and agentsPolicyPathFacts: what the text and the paths say, as the evaluator and the GitHub App read them', () => {
  const said = pr => ({...agentsPolicyTextFacts(pr)});
  assert.deepEqual(said({title: 'fix: pager (#12)'}), {hasLinkedIssue: true, hasAgentDisclosure: false});
  assert.deepEqual(said({body: 'Closes acme/widgets#3'}), {hasLinkedIssue: true, hasAgentDisclosure: false});
  assert.deepEqual(said({body: 'See GH-41.'}), {hasLinkedIssue: true, hasAgentDisclosure: false});
  assert.deepEqual(said({body: 'https://github.com/acme/widgets/issues/9'}), {hasLinkedIssue: true, hasAgentDisclosure: false});
  assert.deepEqual(said({title: 'abc#12', body: '&#12;'}), {hasLinkedIssue: false, hasAgentDisclosure: false});
  assert.deepEqual(said({body: 'AI-assisted change.'}), {hasLinkedIssue: false, hasAgentDisclosure: true});
  assert.deepEqual(said({body: 'Co-authored-by: helper'}), {hasLinkedIssue: false, hasAgentDisclosure: true});
  for (const odd of [null, undefined, 42, 'x', [], {title: 12, body: ['#1']}, Object.create({title: '#1'})]) {
    assert.deepEqual(said(odd), {hasLinkedIssue: false, hasAgentDisclosure: false}, String(odd));
  }
  assert.ok(Object.isFrozen(agentsPolicyTextFacts({})));
  // The text is read to the evaluator's own bounds: an issue past 1,024 title or 65,536 body characters is not seen.
  assert.equal(agentsPolicyTextFacts({title: `${'x'.repeat(1030)} #12`}).hasLinkedIssue, false);
  assert.equal(agentsPolicyTextFacts({body: `${'x '.repeat(40_000)}#12`}).hasLinkedIssue, false);
  const touched = paths => ({...agentsPolicyPathFacts(paths)});
  assert.deepEqual(touched(['src/a.js']), {touchesCode: true, touchesTests: false});
  assert.deepEqual(touched(['src/types.d.ts', 'docs/a.md', 'README.md']), {touchesCode: false, touchesTests: false});
  assert.deepEqual(touched(['test/a.js']), {touchesCode: false, touchesTests: true});
  assert.deepEqual(touched(['pkg/pager_test.go', 'lib/x.rb']), {touchesCode: true, touchesTests: true});
  assert.deepEqual(touched(['src/__tests__/a.ts']), {touchesCode: false, touchesTests: true});
  assert.deepEqual(touched(['Src/Main.PY']), {touchesCode: true, touchesTests: false}, 'any case');
  for (const odd of [null, 'src/a.js', 42, {}, [null, 42, {}]]) assert.deepEqual(touched(odd), {touchesCode: false, touchesTests: false}, String(odd));
  const many = [...Array.from({length: AGENTS_POLICY_MAX_PATHS}, (_, i) => `docs/p${i}.md`), 'src/late.js'];
  assert.deepEqual(touched(many), {touchesCode: false, touchesTests: false}, 'past the bound nothing is read');
  // Given as booleans, the facts stand for the text; anything else, and the text decides.
  const strict = parseAgentsMdPolicy(STRICT, {path: 'AGENTS.md'});
  const codes = pr => evaluatePrAgainstAgentsPolicy(strict, pr).violations.map(v => v.code);
  assert.deepEqual(codes({title: '#12', hasLinkedIssue: false}), ['missing_linked_issue']);
  assert.deepEqual(codes({title: 'no issue', hasLinkedIssue: true}), []);
  assert.deepEqual(codes({title: '#12', hasLinkedIssue: 'no'}), []);
  assert.deepEqual(codes({title: '#1', authorIsBot: true, hasAgentDisclosure: true}), []);
  assert.deepEqual(codes({title: '#1', authorIsBot: true, body: 'AI-assisted', hasAgentDisclosure: false}), ['missing_agent_disclosure']);
  assert.deepEqual(codes({title: '#1', authorIsBot: true, body: 'AI-assisted'}), []);
});

test('pr_facts_for_policy: evaluatePublicPrReceipt keeps what the title, body and paths say as booleans, never the text, with no extra read', async () => {
  const MARK = 'zq-body-marker-7781';
  const cases = [
    {title: 'fix: pager (#12)', body: `Short fix. ${MARK}`, diff: CODE_DIFF, want: {has_linked_issue: true, has_disclosure: false, touches_code: true, touches_tests: false}},
    {title: 'feat: pager', body: `AI-assisted. Closes acme/widgets#3 ${MARK}`, diff: `${CODE_DIFF}${TEST_DIFF}`,
      want: {has_linked_issue: true, has_disclosure: true, touches_code: true, touches_tests: true}},
    {title: 'docs: readme', body: MARK, diff: DOCS_DIFF, want: {has_linked_issue: false, has_disclosure: false, touches_code: false, touches_tests: false}},
    {title: 'chore: bump', body: `Agent-authored. ${MARK}`, diff: CODE_DIFF, login: 'helper[bot]',
      want: {author_is_bot: true, has_linked_issue: false, has_disclosure: true, touches_code: true}},
  ];
  const strict = parseAgentsMdPolicy(STRICT, {path: 'AGENTS.md'});
  for (const c of cases) {
    const gh = fakeGithub(c);
    const receipt = await evaluatePublicPrReceipt(null, {owner: 'acme', name: 'widgets', number: 7}, {fetchImpl: gh.fetchImpl, now: NOW});
    const f = receipt.pr_facts_for_policy;
    assert.deepEqual(Object.keys(f), ['author_association', 'author_is_bot', 'has_linked_issue', 'has_disclosure', 'diff_lines', 'touches_code', 'touches_tests', 'is_vendor_pr']);
    for (const [k, v] of Object.entries(c.want)) assert.equal(f[k], v, `${c.title}: ${k}`);
    assert.equal(f.diff_lines, receipt.lines_added + receipt.lines_removed);
    assert.ok(Object.values(f).every(v => typeof v === 'boolean' || typeof v === 'number' || v === 'NONE'), 'booleans and counts only');
    assert.ok(!JSON.stringify(receipt).includes(MARK), 'the body is never kept');
    assert.deepEqual([receipt.github_requests, gh.calls.length], [4, 4], 'metadata, diff and the two VOUCHED.td paths: nothing more');
    // The check from the kept facts is the check from the text itself.
    const fromFacts = evaluateReceiptAgentsPolicy(receipt, strict).check;
    const fromText = evaluatePrAgainstAgentsPolicy(strict, {authorAssociation: 'NONE', authorIsBot: f.author_is_bot, title: c.title, body: c.body,
      diffLines: f.diff_lines, ...agentsPolicyPathFacts(auditPrDiff(c.diff).paths)});
    assert.deepEqual(fromFacts, fromText, c.title);
  }
});

test('agents_policy: a fourth card, Passed, Needs vouch or Violated with the rule codes, linked to the repository\'s policy page', async () => {
  const violated = evaluateReceiptAgentsPolicy(receiptOf(), docOf(EXPLICIT));
  assert.equal(violated.policy.source, 'explicit_section');
  assert.deepEqual(violated.check.violations.map(v => v.code), ['missing_linked_issue', 'missing_tests_for_code']);
  for (const h of HOSTS) {
    const r = await answer(receiptOf(), {h, agentsPolicy: violated});
    const html = unwrapped(r.body);
    assert.ok(html.includes('<h2 id="checks-head">Four checks</h2>'));
    assert.equal((html.match(/<li class="badge">/g) ?? []).length, 4);
    assert.ok(html.includes('<li class="badge"><span class="label">AGENTS.md Policy</span><span class="value verdict-flagged">Violated</span><span class="small">'
      + `Missed in <code>AGENTS.md</code>: <code>missing_linked_issue</code>, <code>missing_tests_for_code</code>${DOT}not checked here: `
      + `<code>max_open_prs_per_author</code>${DOT}<a href="${h.prefix}/policy/acme/widgets">policy</a></span></li>`), h.name);
    assert.deepEqual(r.payload.agents_policy, {detected: true, path: 'AGENTS.md', source: 'explicit_section', policy_sha256: violated.policy.policy_sha256,
      status: 'blocked_policy', passes: false, violation_codes: ['missing_linked_issue', 'missing_tests_for_code'], exempt: null,
      not_evaluated: ['max_open_prs_per_author'], policy_url: `${h.origin}${h.prefix}/policy/acme/widgets`});
    assert.ok(html.includes(h.isGitBillsHost
      ? 'Policy read from <code>AGENTS.md</code> on the default branch.'
      : 'The AGENTS.md check reads <code>AGENTS.md</code> on the default branch'));
  }
  // As a function of (receipt, ref): evaluateReceiptAgentsPolicy over a file read for that repository.
  const seen = [];
  const lookup = async (receipt, ref) => { seen.push(ref.display); return evaluateReceiptAgentsPolicy(receipt, docOf(EXPLICIT, '.github/AGENTS.md')); };
  const viaFn = await answer(receiptOf(), {query: 'format=json', agentsPolicy: lookup});
  assert.deepEqual([seen, viaFn.payload.agents_policy.path, viaFn.payload.agents_policy.status], [['acme/widgets'], '.github/AGENTS.md', 'blocked_policy']);
  // Passed: an issue named and a test touched.
  const passing = receiptOf({pr_facts_for_policy: {...FACTS, has_linked_issue: true, touches_tests: true}});
  const passed = await answer(passing, {agentsPolicy: evaluateReceiptAgentsPolicy(passing, docOf(EXPLICIT))});
  assert.ok(unwrapped(passed.body).includes(`<span class="value verdict-clean">Passed</span><span class="small">Meets every rule in <code>AGENTS.md</code>${DOT}not checked here:`));
  assert.equal(passed.payload.agents_policy.passes, true);
  // Needs vouch: over the changed-lines limit, in the page's plain colour.
  const big = await answer(receiptOf(), {agentsPolicy: evaluateReceiptAgentsPolicy(receiptOf(), docOf(SMALL_DIFFS))});
  assert.ok(unwrapped(big.body).includes(`<span class="value">Needs vouch</span><span class="small">Missed in <code>AGENTS.md</code>: <code>max_diff_lines_exceeded</code>${DOT}<a href="/policy/acme/widgets">policy</a>`));
  // A maintainer passes every rule, and nothing is left unchecked for them.
  const owner = receiptOf({author_association: 'OWNER', pr_facts_for_policy: {...FACTS, author_association: 'OWNER'}});
  const exempt = await answer(owner, {agentsPolicy: evaluateReceiptAgentsPolicy(owner, docOf(EXPLICIT))});
  assert.ok(unwrapped(exempt.body).includes(`<span class="value verdict-clean">Passed</span><span class="small">Maintainers pass every rule in <code>AGENTS.md</code>${DOT}<a href="/policy/acme/widgets">policy</a>`));
  assert.deepEqual([exempt.payload.agents_policy.exempt, exempt.payload.agents_policy.not_evaluated], ['maintainer', []]);
  // Prose only, or prose rules: advice, the defaults apply (a vendor's pull request still waits for a vouch).
  for (const [text, source] of [[PLAIN, 'prose_only'], [PROSE, 'inferred_prose']]) {
    const check = evaluateReceiptAgentsPolicy(receiptOf(), docOf(text));
    assert.equal(check.policy.source, source);
    const r = await answer(receiptOf(), {agentsPolicy: check});
    assert.ok(unwrapped(r.body).includes(`<span class="value verdict-clean">Passed</span><span class="small"><code>AGENTS.md</code> sets no rules for agents: the defaults apply${DOT}`), source);
    const vendor = receiptOf({pr_facts_for_policy: {...FACTS, is_vendor_pr: true}});
    const held = await answer(vendor, {agentsPolicy: evaluateReceiptAgentsPolicy(vendor, docOf(text))});
    assert.ok(unwrapped(held.body).includes(`<span class="value">Needs vouch</span><span class="small">Missed (default rules): <code>vendor_pr_requires_vouch</code>`), source);
  }
  // No file: no card, three checks, and the key is null.
  const absent = evaluateReceiptAgentsPolicy(receiptOf(), {state: 'absent', path: null, url: null, status: 404, requests: 2});
  assert.deepEqual([absent.policy.present, absent.check], [false, null]);
  const r = await answer(receiptOf(), {agentsPolicy: absent});
  assert.ok(r.body.includes('<h2 id="checks-head">Three checks</h2>') && !r.body.includes('AGENTS.md Policy') && r.payload.agents_policy === null);
  // A policy the routes' cache already holds is read as it is.
  const parsed = parseAgentsMdPolicy(EXPLICIT, {path: 'AGENTS.md'});
  assert.deepEqual(evaluateReceiptAgentsPolicy(receiptOf(), parsed), violated);
});

test('agents_policy fuzz: a check made against another policy, a status that is not its violations\', an unknown code or no file is never shown', async () => {
  const good = evaluateReceiptAgentsPolicy(receiptOf(), docOf(EXPLICIT));
  const other = evaluateReceiptAgentsPolicy(receiptOf(), docOf(SMALL_DIFFS));
  const forged = [
    {policy: good.policy, check: other.check}, {policy: good.policy, check: {...good.check, status: 'pass'}},
    {policy: good.policy, check: {...good.check, status: 'needs_vouch'}}, {policy: good.policy, check: {...good.check, violations: [{code: 'made_up'}]}},
    {policy: good.policy, check: {...good.check, violations: [...good.check.violations, good.check.violations[0]]}},
    {policy: good.policy, check: {...good.check, violations: 'missing_linked_issue'}}, {policy: good.policy, check: {...good.check, protocol: 'x'}},
    {policy: {...good.policy, path: 'docs/AGENTS.md'}, check: good.check}, {policy: {...good.policy, source: 'default'}, check: good.check},
    {policy: {...good.policy, present: false}, check: good.check}, {policy: {...good.policy, protocol: 'x'}, check: good.check},
    {policy: {...good.policy, policy_sha256: 'F'.repeat(64)}, check: {...good.check, policy_sha256: 'F'.repeat(64)}},
    {policy: {...good.policy, source: '<script>'}, check: good.check}, {policy: good.policy, check: null}, {policy: null, check: good.check},
    {policy: good.policy}, {check: good.check}, null, 'x', 42, [good], Object.create(good), JSON.parse(`{"${PROTO}": {"policy": {}, "check": {}}}`),
  ];
  for (const value of forged) {
    const r = await answer(receiptOf(), {query: 'format=json', agentsPolicy: value});
    assert.equal(r.payload.agents_policy, null, shown(value));
    assert.ok(!(await answer(receiptOf(), {agentsPolicy: value})).body.includes('AGENTS.md Policy'));
  }
  // What evaluateReceiptAgentsPolicy cannot read is null: GitHub not answering, a file at another path, a receipt without its facts.
  for (const doc of [{state: 'limited', status: 429, requests: 1}, {state: 'unavailable', status: null, requests: 1}, {state: 'found', path: 'docs/AGENTS.md', text: EXPLICIT},
    {state: 'found', path: 'AGENTS.md', text: 42}, null, 'AGENTS.md', [], Object.create(docOf(EXPLICIT))]) {
    assert.equal(evaluateReceiptAgentsPolicy(receiptOf(), doc), null, shown(doc));
  }
  for (const receipt of [null, {}, {...receiptOf(), pr_facts_for_policy: undefined}, {...receiptOf(), pr_facts_for_policy: 'x'}, Object.create(receiptOf())]) {
    assert.equal(evaluateReceiptAgentsPolicy(receipt, docOf(EXPLICIT)), null);
  }
  // Facts of the wrong type are no facts: nothing counts that is not exactly true, or a whole number.
  const odd = receiptOf({pr_facts_for_policy: {author_association: 42, author_is_bot: 'yes', has_linked_issue: 1, has_disclosure: 'true', diff_lines: -5,
    touches_code: 1, touches_tests: 'no', is_vendor_pr: {}}});
  assert.deepEqual(evaluateReceiptAgentsPolicy(odd, docOf(EXPLICIT)).check.violations.map(v => v.code), ['missing_linked_issue']);
});

// ======================================================================================================================
// The policy shield
// ======================================================================================================================
test('matchAgentsPolicyBadgePath: /badge/policy/<owner>/<repo>.svg, the names as GitHub writes them, and nothing else', () => {
  assert.equal(POLICY_BADGE_PREFIX, '/badge/policy/');
  assert.deepEqual(matchAgentsPolicyBadgePath('/badge/policy/acme/widgets.svg'), {owner: 'acme', repo: 'widgets'});
  assert.deepEqual(matchAgentsPolicyBadgePath('/badge/policy/Acme-Co/my.repo_2.svg'), {owner: 'Acme-Co', repo: 'my.repo_2'});
  assert.deepEqual(matchAgentsPolicyBadgePath('/badge/policy/acme/x.svg.svg'), {owner: 'acme', repo: 'x.svg'});
  for (const p of ['/badge/policy/acme/widgets', '/badge/policy/acme/widgets.SVG', '/badge/policy/acme.svg', '/badge/policy/acme/widgets/extra.svg',
    '/badge/policy//widgets.svg', '/badge/policy/acme/.svg', '/badge/policy/../widgets.svg', '/badge/policy/acme/...svg', '/badge/policy/./x.svg',
    '/badge/policy/acme%2Fx/widgets.svg', '/badge/policy/acme/wid%67ets.svg', '/badge/policy/ac me/widgets.svg', '/Badge/policy/acme/widgets.svg',
    '/badge/policy/acme/widgets.svg?x=1', `/badge/policy/${'a'.repeat(40)}/x.svg`, `/badge/policy/a/${'b'.repeat(101)}.svg`, '/badge/triage/acme/widgets.svg',
    'badge/policy/acme/widgets.svg', '/badge/policy/', '/badge/policy/.svg', '', null, 42, `/badge/policy/a/${'b'.repeat(300)}.svg`]) {
    assert.equal(matchAgentsPolicyBadgePath(p), null, String(p));
  }
});

test('renderAgentsPolicyBadgeSvg: four fixed shields, sandboxed SVG, white text at 4.5:1 or more; any other status is the live queue', () => {
  assert.deepEqual(Object.keys(AGENTS_POLICY_BADGE_STATES), ['enforced', 'active', 'live_queue', 'invalid']);
  const want = {enforced: ['AGENTS.md enforced', '#047857'], active: ['AGENTS.md active', '#047857'], live_queue: ['live PR queue', '#1d4ed8'], invalid: ['invalid repo', '#4b5563']};
  for (const [status, [text, fill]] of Object.entries(want)) {
    const parts = badgeParts(renderAgentsPolicyBadgeSvg({status}));
    assert.deepEqual(parts, {title: `GitBills: ${text}`, texts: ['GitBills', text], fills: ['#1e293b', fill]}, status);
    assert.ok(contrastOnWhite(fill) >= 4.5 && contrastOnWhite('#1e293b') >= 4.5, status);
    assert.doesNotMatch(renderAgentsPolicyBadgeSvg({status}), FORBIDDEN_RE);
    assert.doesNotMatch(renderAgentsPolicyBadgeSvg({status}), /valun/i);
  }
  const queue = renderAgentsPolicyBadgeSvg({status: 'live_queue'});
  assert.equal(renderAgentsPolicyBadgeSvg(), queue);
  for (const odd of [undefined, null, 'enforced', 42, [], {status: 'nope'}, {status: PROTO}, {status: 'constructor'}, {status: 'toString'}, {status: 7},
    Object.create({status: 'enforced'})]) {
    assert.equal(renderAgentsPolicyBadgeSvg(odd), queue, shown(odd));
  }
  assert.ok(Object.isFrozen(AGENTS_POLICY_BADGE_HEADERS) && Object.isFrozen(AGENTS_POLICY_BADGE_STATES.enforced));
  assert.deepEqual(AGENTS_POLICY_BADGE_HEADERS, {'Content-Type': 'image/svg+xml; charset=utf-8', 'Content-Security-Policy': "default-src 'none'; style-src 'none'; sandbox",
    'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=300'});
});

test('the policy shield: enforced for a section GitBills reads, active for prose, the live queue otherwise; 400 for a name it cannot take', async () => {
  const shield = (doc, repo = 'acme/widgets') => createAgentsPolicyBadgeResponse(repo, {cache: createAgentsPolicyCache({clock: () => NOW}), fetchDoc: async () => doc});
  for (const [doc, status] of [[docOf(EXPLICIT), 'enforced'], [docOf(EXPLICIT, '.github/AGENTS.md'), 'enforced'], [docOf(SMALL_DIFFS), 'enforced'],
    // Prose rules are advice, never enforced (the GitHub App applies a section only): the shield says active, not enforced.
    [docOf(PROSE), 'active'], [docOf(PLAIN), 'active'], [{state: 'absent', path: null, url: null, status: 404, requests: 2}, 'live_queue'],
    [docOf(''), 'live_queue']]) {
    const r = await shield(doc);
    assert.deepEqual([r.status, r.headers, r.body], [200, AGENTS_POLICY_BADGE_HEADERS, renderAgentsPolicyBadgeSvg({status})], `${doc.path} ${status}`);
  }
  assert.equal(parseAgentsMdPolicy(PROSE).source, 'inferred_prose');
  // GitHub not answering, or a reader handing back something else: the live queue, kept a minute.
  const queue = renderAgentsPolicyBadgeSvg({status: 'live_queue'});
  for (const doc of [{state: 'limited', status: 429, requests: 1}, {state: 'unavailable', status: null, requests: 1}, null, 'x', [],
    {state: 'found', path: 'x/AGENTS.md', text: 'a'}, {state: 'found', path: 'AGENTS.md', text: 7}]) {
    const r = await shield(doc);
    assert.deepEqual([r.status, r.headers['Cache-Control'], r.headers['Content-Security-Policy'], r.body], [200, 'public, max-age=60', "default-src 'none'; style-src 'none'; sandbox", queue],
      shown(doc));
  }
  const thrown = await createAgentsPolicyBadgeResponse('acme/widgets', {cache: createAgentsPolicyCache(), fetchDoc: async () => { throw new Error('network'); }});
  assert.deepEqual([thrown.status, thrown.body], [200, queue]);
  // A name the policy routes would refuse: the 400 shield, never kept, with no read.
  let reads = 0;
  const counting = async () => { reads++; return docOf(EXPLICIT); };
  for (const bad of ['acme', 'acme/widgets/x', '../widgets', 'acme/..', 'ac me/x', 'acme/wid%67ets', '', null, 42, ['acme', 'widgets'], {owner: 'acme'},
    {owner: 'a/b', repo: 'c'}, {owner: 'acme', repo: 7}, `${'a'.repeat(40)}/x`]) {
    const r = await createAgentsPolicyBadgeResponse(bad, {cache: createAgentsPolicyCache(), fetchDoc: counting});
    assert.deepEqual([r.status, r.headers['Cache-Control'], r.body], [400, 'no-store', renderAgentsPolicyBadgeSvg({status: 'invalid'})], shown(bad));
  }
  assert.equal(reads, 0);
  // The path matcher's {owner, repo} reads as owner/repo; the shield never holds the repository's name.
  const named = await createAgentsPolicyBadgeResponse(matchAgentsPolicyBadgePath('/badge/policy/zq-distinct-owner/zq-distinct-repo.svg'),
    {cache: createAgentsPolicyCache(), fetchDoc: async (owner, repo, ref) => { assert.deepEqual([owner, repo, ref], ['zq-distinct-owner', 'zq-distinct-repo', 'HEAD']); return docOf(EXPLICIT); }});
  assert.deepEqual([named.status, named.body], [200, renderAgentsPolicyBadgeSvg({status: 'enforced'})]);
  assert.ok(!named.body.includes('zq-distinct'));
});

test('the shield shares the policy routes\' cache: one read for the page, its JSON and the shield; budgets on a miss only', async () => {
  const cache = createAgentsPolicyCache({clock: () => NOW});
  let docReads = 0;
  const admits = [];
  const fetchDoc = async () => { docReads++; return docOf(EXPLICIT); };
  const admit = a => { admits.push(a); };
  const first = await createAgentsPolicyBadgeResponse('acme/widgets', {cache, fetchDoc, admit});
  const again = await createAgentsPolicyBadgeResponse({owner: 'Acme', repo: 'Widgets'}, {cache, fetchDoc, admit});
  assert.deepEqual([first.body, again.body], [renderAgentsPolicyBadgeSvg({status: 'enforced'}), renderAgentsPolicyBadgeSvg({status: 'enforced'})]);
  assert.deepEqual([docReads, admits], [1, [{invalid: false}]]);
  // The policy page and its JSON answer from the shield's read, as the policy routes keep it.
  const noRead = async () => { throw new Error('no second read'); };
  const page = await createAgentsPolicyResponse({repoParam: 'acme/widgets', format: 'json', cache, fetchImpl: noRead});
  assert.deepEqual([page.status, page.payload.policy.source, page.payload.file.path, page.payload.read.github_reads], [200, 'explicit_section', 'AGENTS.md', 1]);
  const html = await createAgentsPolicyResponse({repoParam: 'acme/widgets', cache, fetchImpl: noRead});
  assert.ok(html.status === 200 && html.body.includes('EXECUTABLE POLICY'));
  // And the other way round: a page's read serves the shield.
  const cache2 = createAgentsPolicyCache({clock: () => NOW});
  let raw = 0;
  const page2 = await createAgentsPolicyResponse({repoParam: 'acme/widgets', format: 'json', cache: cache2,
    fetchImpl: async () => { raw++; return new Response(EXPLICIT, {status: 200}); }});
  assert.equal(page2.status, 200);
  const shield2 = await createAgentsPolicyBadgeResponse('acme/widgets', {cache: cache2, fetchDoc: noRead});
  assert.deepEqual([raw, shield2.body], [1, renderAgentsPolicyBadgeSvg({status: 'enforced'})]);
  // A budget's refusal: the live queue, no-store, Retry-After; nothing read, nothing kept.
  const over = () => { throw new PilotError('rate_limited', 'Too many reads.', 429, {retry_after_ms: 4500}); };
  const limited = await createAgentsPolicyBadgeResponse('acme/other', {cache, fetchDoc, admit: over});
  assert.deepEqual([limited.status, limited.headers['Cache-Control'], limited.headers['Retry-After'], limited.body], [429, 'no-store', '5', renderAgentsPolicyBadgeSvg()]);
  assert.equal(docReads, 1);
  assert.equal((await createAgentsPolicyBadgeResponse('acme/other', {cache, fetchDoc})).status, 200, 'the refusal kept nothing');
  // Before a 400 the budget is asked too ({invalid: true}); its refusal wins.
  const asked = [];
  assert.equal((await createAgentsPolicyBadgeResponse('acme', {cache, fetchDoc, admit: a => asked.push(a)})).status, 400);
  assert.deepEqual(asked, [{invalid: true}]);
  assert.equal((await createAgentsPolicyBadgeResponse('acme', {cache, fetchDoc, admit: over})).status, 429);
  // Anything else a budget throws is thrown; what is not a cache or a reader is refused.
  await assert.rejects(createAgentsPolicyBadgeResponse('acme/third', {cache, fetchDoc, admit: () => { throw new TypeError('bug'); }}), TypeError);
  await assert.rejects(createAgentsPolicyBadgeResponse('acme/widgets', {cache: {}, fetchDoc}), TypeError);
  await assert.rejects(createAgentsPolicyBadgeResponse('acme/fourth', {cache: createAgentsPolicyCache(), fetchDoc: 'x'}), TypeError);
});

test('policyBadgeMarkdown: the shield linked to the live queue, gitbills.com by default and /gitbills/ on valun.tech; owner/repo only', () => {
  assert.equal(policyBadgeMarkdown('acme/widgets'), '[![PR Policy: GitBills](https://gitbills.com/badge/policy/acme/widgets.svg)](https://gitbills.com/acme/widgets)');
  assert.equal(policyBadgeMarkdown('acme/widgets', 'https://valun.tech'),
    '[![PR Policy: GitBills](https://valun.tech/badge/policy/acme/widgets.svg)](https://valun.tech/gitbills/acme/widgets)');
  for (const origin of ['https://evil.example/x', 'javascript:alert(1)', 42, null, 'http://gitbills.com', ' ']) {
    assert.ok(policyBadgeMarkdown('acme/widgets', origin).startsWith('[![PR Policy: GitBills](https://gitbills.com/badge/policy/acme/widgets.svg)](https://gitbills.com/'), String(origin));
  }
  for (const repo of ['acme', 'a/b/c', 'acme/widgets)](https://evil.example', '../x', 'a/..', '', null, 42, 'a b/c', 'acme/wid%67ets']) {
    assert.throws(() => policyBadgeMarkdown(repo), TypeError, String(repo));
  }
});

// ======================================================================================================================
// /docs
// ======================================================================================================================
test('/docs: the gh alias under the URL swap and the README shield under AGENTS.md, each with a Copy button, on both hosts', () => {
  // gh splits an alias as a shell does and drops the backslash of a \n inside double quotes, so the template holds no
  // space, quote or backslash: one pair of double quotes reads the same in bash, zsh, PowerShell and cmd.
  assert.equal(GITBILLS_GH_ALIAS_COMMAND, 'gh alias set bills "repo view --json nameWithOwner --template https://gitbills.com/{{.nameWithOwner}}{{println}}"');
  assert.doesNotMatch(GITBILLS_GH_ALIAS_COMMAND, /[\\'`$]/);
  assert.equal(GITBILLS_GH_ALIAS_COMMAND.split('"').length, 3);
  const template = GITBILLS_GH_ALIAS_COMMAND.split('--template ')[1].slice(0, -1);
  assert.equal(template, 'https://gitbills.com/{{.nameWithOwner}}{{println}}');
  assert.doesNotMatch(template, /\s|#/);
  const md = policyBadgeMarkdown('owner/repo');
  for (const h of HOSTS) {
    const r = createGitBillsDocsResponse('', {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
    const html = unwrapped(r.body);
    const copy = s => `data-copy="${esc(s)}"`;
    const swap = /<section class="gb-doc" id="url-swap"[\s\S]*?<\/section>/.exec(html)[0];
    assert.ok(swap.includes(`<code>${esc(GITBILLS_GH_ALIAS_COMMAND)}</code><button class="gb-copy" type="button" ${copy(GITBILLS_GH_ALIAS_COMMAND)} hidden>Copy</button>`), h.name);
    assert.ok(swap.includes('<code>gh bills</code>') && swap.includes('<code>/pull/123</code>') && swap.includes('bash, zsh, PowerShell and cmd'));
    const agents = /<section class="gb-doc" id="agents-md"[\s\S]*?<\/section>/.exec(html)[0];
    assert.ok(agents.includes(`<code>${esc(md)}</code><button class="gb-copy" type="button" ${copy(md)} hidden>Copy</button>`), h.name);
    assert.ok(agents.indexOf(copy(md)) < agents.indexOf('<caption>The eight directives</caption>'));
    assert.ok(agents.includes('<code>AGENTS.md enforced</code>') && agents.includes('<code>AGENTS.md active</code>'));
    const j = createGitBillsDocsResponse('format=json', {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
    assert.deepEqual(j.payload.url_swap.gh_alias, {command: GITBILLS_GH_ALIAS_COMMAND, run: 'gh bills', prints: 'https://gitbills.com/owner/repo',
      pull_request: 'Add /pull/123 for that pull request\'s receipt.'});
    assert.deepEqual(j.payload.agents_md.badge, {svg_url: 'https://gitbills.com/badge/policy/owner/repo.svg', markdown: md,
      says: ['AGENTS.md enforced', 'AGENTS.md active', 'live PR queue']});
    assert.ok(j.payload.apis.some(a => a.method === 'GET' && a.url === 'https://gitbills.com/badge/policy/owner/repo.svg'));
    assert.match(j.body, /^[\x20-\x7e]+$/);
    assert.doesNotMatch(j.body, FORBIDDEN_RE);
    // valun.tech's header is Valun's own product nav (its private-coin page among the links): its main content keeps to the words.
    assert.doesNotMatch(h.isGitBillsHost ? r.body : mainOf(r.body), FORBIDDEN_RE, h.name);
  }
  assert.deepEqual(Object.values(AGENTS_POLICY_BADGE_STATES).slice(0, 3).map(s => s.text), ['AGENTS.md enforced', 'AGENTS.md active', 'live PR queue'],
    'the words /docs names are the shield\'s own');
  assert.doesNotMatch(createGitBillsDocsResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true}).body, /valun/i);
});

test('the home page stays under 620 words and names no Valun on gitbills.com', () => {
  const home = createGitBillsHomeResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true}).body;
  const n = words(mainOf(home)).split(' ').filter(w => /[A-Za-z0-9]/.test(w)).length;
  assert.ok(n < 620 && n > 120, `${n} words`);
  assert.doesNotMatch(home, /valun/i);
  assert.ok(home.includes(`<nav aria-label="Main">${gitBillsNav('/')}</nav>`));
});

// ======================================================================================================================
// Hygiene
// ======================================================================================================================
test('the changed modules and tests: plain ASCII, no private word, clean under the three engines; this file holds no forbidden word', () => {
  const files = ['lib/pilot/product-nav.mjs', 'lib/pilot/gitbills-url-swap.mjs', 'lib/pilot/gitbills-agents-policy.mjs', 'lib/pilot/gitbills-home.mjs',
    'test/wave74-rt-hardening.unit.test.mjs', 'test/wave76-app-install-and-triage-badge.unit.test.mjs', 'test/wave77-oss-radar.unit.test.mjs',
    'test/wave78-gitbills-home-and-png.unit.test.mjs', 'test/wave83-xray-nav.unit.test.mjs'];
  for (const file of files) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.match(text, /^[\x09\x0a\x20-\x7e]*$/, `${file} is plain ASCII`);
    assert.equal(privateHit(text), null, file);
    const lines = text.split('\n');
    if (lines.at(-1) === '') lines.pop();
    const diff = [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`, `@@ -0,0 +1,${lines.length} @@`,
      ...lines.map(l => `+${l}`)].join('\n') + '\n';
    const deep = runDeepStaticSignals(diff);
    assert.equal(deep.signal_count, 0, `${file}: ${JSON.stringify(deep.signals.map(s => [s.rule, lines[s.diff_line - 6]?.slice(0, 100)]))}`);
    const audit = auditPrDiff(diff);
    assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []], file);
    const slop = evaluatePrSlopGate({diff, title: 'feat(gitbills): five-link nav, receipt gist, cross-repo record, AGENTS.md shield'});
    assert.equal(slop.slop_detected, false, `${file}: ${slop.reason_codes.join(', ')}`);
  }
  assert.doesNotMatch(fs.readFileSync(fileURLToPath(import.meta.url), 'utf8'), FORBIDDEN_RE, 'every forbidden word here is assembled');
});
