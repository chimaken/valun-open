// Wave 85E: camo-safe shields, a Retry-After on every 429, and the gh and editor extensions on /docs and /app.
//   - the per-address read budget's refusal over real HTTP servers (lib/http.mjs createHandler over lib/pilot/http.mjs
//     createPilotRoutes, pilotIpReadLimitPerMinute: 1): every page, script and JSON read answers 429 with Retry-After
//     (retry_after_ms in whole seconds) and Cache-Control: no-store, with CORS on a public read, never on a credentialed one;
//   - every README badge and SVG card over that budget, GET and HEAD, answers 429 as a valid SVG shield, never JSON: the
//     busy shield where the refusal reached the shared error path (/badge/standing among them), the policy and triage
//     shields' own 429 words where they answer it themselves; a fresh cached shield is still served free;
//   - the shared error path on its own, against a stand-in for the network's routes, and the legacy desk's own 429;
//   - /docs#gh-extension, /docs#editor-extension and /app's Path 3: gh extension install fitzss/gh-bills and the status-bar
//     extension for VS Code, Cursor and Windsurf, plain ASCII, no forbidden or private word, the home page untouched;
//   - the changed modules and this file: plain ASCII, no private word, clean under the three engines.
// Every private or forbidden word in this file is assembled from pieces, so the file is plain ASCII and holds none whole.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {BUSY_BADGE_TEXT, busyBadge, createHandler, retryAfterSeconds} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {PilotError} from '../lib/pilot/core.mjs';
import {BADGE_HEADERS, renderBadge} from '../lib/pilot/badges.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {renderAgentsPolicyBadgeSvg} from '../lib/pilot/gitbills-agents-policy.mjs';
import {TRIAGE_BADGE_COLORS, createAppInstallResponse, renderTriageBadgeSvg,
  GITBILLS_GH_EXTENSION_INSTALL_COMMAND as HUB_GH_EXTENSION_INSTALL_COMMAND, GITBILLS_GH_EXTENSION_REPO as HUB_GH_EXTENSION_REPO} from '../lib/pilot/gitbills-app-install.mjs';
import {GITBILLS_AGENTS_SNIPPET, GITBILLS_GH_ALIAS_COMMAND, GITBILLS_GH_ALIAS_DELETE_COMMAND, GITBILLS_GH_EXTENSION_INSTALL_COMMAND, GITBILLS_GH_EXTENSION_REPO,
  GITBILLS_GH_EXTENSION_URL, GITBILLS_VSCODE_EXTENSION_PATH, GITBILLS_VSCODE_EXTENSION_URL, createGitBillsDocsResponse, createGitBillsHomeResponse}
  from '../lib/pilot/gitbills-home.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const ASCII_RE = /^[\t\n -~]*$/;
const BACKSLASH = String.fromCharCode(92);
// The gate's forbidden words, with W77's stricter three, assembled so this file holds none of them.
const FORBIDDEN_RE = new RegExp([['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['test\\s*', 'coins'], ['block', 'chain'], ['on-', 'chain'], ['bit', 'coin'],
  ['light', 'ning'], ['cry', 'pto'], ['wal', 'let'], ['gas ', 'fees'], ['tok', 'ens?'], ['main', 'net'], ['test', 'net'], ['sato', 'shis?'],
  ['\\bsa', 'ts\\b'], ['zc', 'ash'], ['zat', 'oshi'], ['shiel', 'ded']].map(parts => parts.join('')).join('|'), 'i');
// The words the open-source sync refuses (scripts/ops/sync-open.py LEAKS and ADDED_LEAKS), assembled.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'], ['Grok', ' bot'],
  ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['exchange', '_debt'], ['two-phase', ' rule'], ['report pri', 'vately'], ['h-hu', 'ghes'],
  ['fitzdoud', '@'], ['anti', 'gravity'], ['C:/Users/', 'fitzd'], ['C:', BACKSLASH, 'Users', BACKSLASH, 'fitzd'], ['/mnt/c/Users/', 'fitzd'],
  ['/home/', 'fitzd']].map(parts => parts.join(''));
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
const SVG_TYPE = 'image/svg+xml; charset=utf-8';
const JSON_TYPE = 'application/json; charset=utf-8';
const BADGE_CSP = "default-src 'none'; style-src 'none'; sandbox";
const SECONDS_RE = /^[1-9][0-9]*$/;
// The legacy desk's write header, assembled: its last word is on the gate's list.
const DESK_HEADER = ['X-Valun-', 'To', 'ken'].join('');
// The page as a reader copies it: keepCodeWhole's no-wrap spans and line-break hints dropped.
const unwrapped = html => html.replace(/<span class="nw">|<\/span>|<wbr>/g, '');
const mainOf = html => /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)?.[1] ?? '';
const sectionOf = (html, id) => new RegExp(`<section class="gb-doc" id="${id}"[\\s\\S]*?</section>`).exec(html)?.[0] ?? '';
const copyLineOf = text => `<code>${text}</code><button class="gb-copy" type="button" data-copy="${text}" hidden>Copy</button>`;
const HOSTS = Object.freeze([{host: 'gitbills.com', isGitBillsHost: true, origin: 'https://gitbills.com'},
  {host: 'valun.tech', isGitBillsHost: false, origin: 'https://valun.tech'}]);

// ---------- GitHub, stood in for: acme/widgets commits GitBills' AGENTS.md section; a search is GitHub's 422 (no record);
// any other read is a 404, so a triage finds no repository. Each read is kept. ----------
function github() {
  const calls = [];
  const answer = (status, body) => new Response(body, {status, headers: {'content-type': 'application/json; charset=utf-8'}});
  const fake = async url => {
    const u = String(url);
    calls.push(u);
    if (/^https:\/\/raw\.githubusercontent\.com\/acme\/widgets\/[^/]+\/AGENTS\.md$/.test(u)) return new Response(`# Agents\n\n${GITBILLS_AGENTS_SNIPPET}\n`, {status: 200});
    if (u.startsWith('https://api.github.com/search/')) return answer(422, '{"message":"Validation Failed"}');
    return answer(404, '{"message":"Not Found"}');
  };
  fake.calls = calls;
  return fake;
}

// ---------- the servers ----------
function stubPilot() {
  return {s: {participants: {}, deals: {}, bills: {}, counters: {}, bonds: {}, endorsements: {}, tab_vouchers: {}, deep_audit_jobs: {}},
    generation: 1, mode: 'off', saves: 0, now: () => Date.now(), save() { this.saves++; }, byHandle: () => null, byPubkey: () => null};
}
const listen = handler => new Promise(resolve => {
  const server = http.createServer(handler);
  server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
});
const close = server => new Promise(resolve => server.close(resolve));
// The network's routes behind the real handler: one read a minute for each address, every other budget wide open, GitHub
// the stand-in above. The handler trusts Fly-Client-IP, so a test speaks for as many client addresses as it needs.
async function network(cfg = {}) {
  const api = github();
  const routes = createPilotRoutes({pilot: stubPilot(), cfg: {pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 1,
    pilotGateUrlLimitPerMinute: 10_000, pilotPrReceiptLimitPerMinute: 10_000, pilotPrReceiptIpLimitPerMinute: 10_000, pilotAnonGithubReadsPerHour: 1_000_000,
    fetchImpl: api, githubStandingFetch: api, agentsPolicyFetch: api, ...cfg}});
  const {server, port} = await listen(createHandler({service: {}, mcp: {}, cfg: {trustFlyClientIp: true}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  return {server, port, api};
}
let addressSeq = 10;
const freshAddress = () => `198.51.100.${addressSeq++}`;
function call(port, method, reqPath, {host = 'gitbills.com', ip = '203.0.113.5', headers = {}, body = null} = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: {Host: host, 'Fly-Client-IP': ip, ...headers}}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks), text = raw.toString('utf8');
        let parsed = null;
        try { parsed = JSON.parse(text); } catch { /* not JSON */ }
        resolve({status: res.statusCode, headers: res.headers, raw, text, json: parsed});
      });
    });
    r.on('error', reject);
    r.end(body ?? undefined);
  });
}
// What every SVG shield is: one <svg> of <title>/<rect>/<text>, nothing that runs or loads.
function assertShield(r, what) {
  assert.match(r.text, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" [^>]*role="img"[^>]*>[\s\S]*<\/svg>\n$/, what);
  assert.doesNotMatch(r.text, /<script|<foreignObject|<image|<a\b|\shref=|\sstyle\s*=|\son[a-z]+\s*=/i, what);
}
// A refusal's headers, as every 429 here gives them: when to retry in whole seconds, and never kept.
function assertRefusal(r, what) {
  assert.equal(r.status, 429, what);
  assert.match(r.headers['retry-after'] ?? '', SECONDS_RE, `${what}: Retry-After`);
  assert.equal(r.headers['cache-control'], 'no-store', `${what}: Cache-Control`);
}

// ======================================================================================================================
// 1. Every page, script and JSON read over the per-address read budget: Retry-After, no-store and (public) CORS
// ======================================================================================================================
// The routes whose refusal is thrown to lib/http.mjs's shared error path (about 37 handlers spend readBudget first),
// and W84-RT's own (the userscript, the report and the front door), which answers the same: the JSON every budget gives.
const SHARED_ROUTES = Object.freeze([
  ['gitbills.com', '/study'], ['gitbills.com', '/study?format=json'], ['gitbills.com', '/app'], ['gitbills.com', '/app?format=json'],
  ['gitbills.com', '/radar'], ['gitbills.com', '/radar?format=json'], ['gitbills.com', '/contributors/alice'], ['gitbills.com', '/contributors/alice?format=json'],
  ['gitbills.com', '/contributors'], ['gitbills.com', '/policy'], ['gitbills.com', '/policy/acme/widgets'], ['gitbills.com', '/api/v1/policy/acme/widgets'],
  ['gitbills.com', '/api/v1/standing/alice'], ['gitbills.com', '/triage'], ['gitbills.com', '/check'], ['gitbills.com', '/acme/widgets'],
  ['gitbills.com', '/github.user.js'], ['gitbills.com', '/report'], ['gitbills.com', '/report?format=json'], ['gitbills.com', '/docs'], ['gitbills.com', '/'],
  ['gitbills.com', '/pilot/v1/gitbills/app-info'], ['gitbills.com', '/pilot/v1/gitbills/work-bills'],
  ['valun.tech', '/study'], ['valun.tech', '/app'], ['valun.tech', '/radar'], ['valun.tech', '/contributors/alice'], ['valun.tech', '/policy'],
  ['valun.tech', '/github.user.js'], ['valun.tech', '/gitbills/github.user.js'], ['valun.tech', '/gitbills/report'], ['valun.tech', '/gitbills/docs'],
]);
// The pages that draw their own refusal (an HTML page, the feed's Atom): Retry-After and no-store all the same.
const OWN_ROUTES = Object.freeze([['valun.tech', '/gitbills/audit'], ['valun.tech', '/gitbills/scan'], ['valun.tech', '/gitbills/topup'], ['valun.tech', '/gitbills/feed.xml']]);

test('W85E over the read budget (pilotIpReadLimitPerMinute: 1): /study, /app, /radar, /contributors/alice, /policy, /github.user.js, /report and the rest answer 429 with Retry-After, no-store and CORS', async () => {
  const net = await network();
  try {
    for (const [host, p] of SHARED_ROUTES) {
      const what = `${host} ${p}`;
      const ip = freshAddress();
      assert.notEqual((await call(net.port, 'GET', p, {host, ip})).status, 429, `${what}: the one read`);
      const over = await call(net.port, 'GET', p, {host, ip});
      assertRefusal(over, what);
      assert.deepEqual([over.headers['content-type'], over.headers['access-control-allow-origin']], [JSON_TYPE, '*'], what);
      assert.deepEqual(Object.keys(over.json ?? {}).sort(), ['error', 'message', 'retry_after_ms'], `${what}: the refusal every budget gives`);
      assert.deepEqual([over.json.error, over.json.message], ['rate_limited', 'too many requests; slow down'], what);
      assert.ok(Number.isInteger(over.json.retry_after_ms) && over.json.retry_after_ms > 50_000 && over.json.retry_after_ms <= 60_000, `${what}: ${over.json.retry_after_ms}`);
      assert.equal(over.headers['retry-after'], String(Math.ceil(over.json.retry_after_ms / 1000)), `${what}: Retry-After is retry_after_ms, in seconds`);
      const head = await call(net.port, 'HEAD', p, {host, ip});
      assertRefusal(head, `${what} HEAD`);
      assert.deepEqual([head.text, head.headers['content-type'], head.headers['access-control-allow-origin']], ['', JSON_TYPE, '*'], `${what} HEAD`);
      assert.equal(Number(head.headers['content-length']), Buffer.byteLength(over.text), `${what} HEAD: the GET's length`);
    }
    for (const [host, p] of OWN_ROUTES) {
      const ip = freshAddress();
      assert.notEqual((await call(net.port, 'GET', p, {host, ip})).status, 429, `${host} ${p}: the one read`);
      const over = await call(net.port, 'GET', p, {host, ip});
      assertRefusal(over, `${host} ${p}`);
      assert.notEqual(over.headers['content-type'], JSON_TYPE, `${host} ${p}: its own page`);
    }
  } finally {
    await close(net.server);
  }
});

test('W85E a refusal sent with a credential carries no CORS header, on a page or under /pilot/v1, and still says when to retry', async () => {
  const net = await network();
  try {
    for (const [p, headers] of [['/study', {Authorization: 'Bearer zq-not-a-real-one'}], ['/contributors/alice', {[DESK_HEADER]: 'zq'}],
      ['/pilot/v1/gitbills/work-bills', {Authorization: 'Bearer zq-not-a-real-one'}]]) {
      const ip = freshAddress();
      await call(net.port, 'GET', p, {ip, headers});
      const over = await call(net.port, 'GET', p, {ip, headers});
      assertRefusal(over, p);
      assert.equal(over.headers['access-control-allow-origin'], undefined, `${p}: no CORS with a credential`);
      assert.equal(over.json?.error, 'rate_limited', p);
    }
  } finally {
    await close(net.server);
  }
});

// ======================================================================================================================
// 2. Every README badge and SVG card over the read budget: a valid SVG shield, never JSON
// ======================================================================================================================
// The badges and cards a refusal reaches the shared error path from (their handler spends the budget before it draws),
// and those that answer it themselves (policy, triage, repo, xray, pr, the cards that catch it): all of them SVG.
const IMAGE_ROUTES = Object.freeze(['/badge/standing/alice.svg', '/badge/policy/acme/widgets.svg', '/badge/triage/acme/widgets.svg',
  '/badge/bill/b_zq.svg', '/badge/counter/alice.svg', '/badge/contributor/alice.svg', '/badge/pioneer/alice.svg', '/badge/passport/alice.svg',
  '/badge/bond/acme/widgets.svg', '/badge/endorse/vend_0123456789abcdef.svg', '/badge/underwriter/zq-house.svg', '/badge/underwriter/-bad-.svg',
  '/badge/repo/acme/widgets.svg', '/badge/xray/acme/widgets.svg', '/badge/pr/acme/widgets/7.svg',
  '/og/endorse/vend_0123456789abcdef.svg', '/og/pioneer/alice.svg', '/og/bill/b_zq.svg', '/og/repo/acme/widgets.svg', '/og/contributor/alice.svg',
  '/og/xray/acme/widgets.svg', '/og/pr/acme/widgets/7.svg']);

test('W85E over the read budget: /badge/standing, /badge/policy and /badge/triage (GET and HEAD) answer 429 as an SVG shield with Retry-After and no-store, never JSON', async () => {
  const net = await network();
  try {
    for (const h of HOSTS) {
      const ip = freshAddress();
      assert.equal((await call(net.port, 'GET', '/study', {host: h.host, ip})).status, 200, 'the address spends its one read');
      const reads = net.api.calls.length;
      const want = {
        '/badge/standing/alice.svg': busyBadge({isGitBillsHost: h.isGitBillsHost}),
        '/badge/policy/acme/widgets.svg': renderAgentsPolicyBadgeSvg({status: 'live_queue'}),
        '/badge/triage/acme/widgets.svg': renderTriageBadgeSvg({tone: 'neutral', text: 'unavailable', color: TRIAGE_BADGE_COLORS.neutral}, {isGitBillsHost: h.isGitBillsHost}),
      };
      for (const [p, body] of Object.entries(want)) {
        const what = `${h.host} ${p}`;
        const r = await call(net.port, 'GET', p, {host: h.host, ip});
        assertRefusal(r, what);
        assert.equal(r.headers['content-type'], SVG_TYPE, what);
        assert.equal(r.text, body, `${what}: the shield's own 429 words`);
        assertShield(r, what);
        assert.equal(r.headers['content-security-policy'], BADGE_CSP, what);
        assert.equal(r.headers['x-content-type-options'], 'nosniff', what);
        const head = await call(net.port, 'HEAD', p, {host: h.host, ip});
        assertRefusal(head, `${what} HEAD`);
        assert.deepEqual([head.text, head.headers['content-type'], Number(head.headers['content-length'])], ['', SVG_TYPE, Buffer.byteLength(body)], `${what} HEAD`);
        assert.equal(head.headers['content-security-policy'], BADGE_CSP, `${what} HEAD`);
      }
      assert.equal(net.api.calls.length, reads, 'over the budget, nothing is read from GitHub');
    }
    // The standing badge's shield is the busy one, by host.
    assert.equal(busyBadge({isGitBillsHost: true}), renderBadge('GitBills', BUSY_BADGE_TEXT));
    assert.equal(busyBadge({isGitBillsHost: false}), renderBadge('Valun', BUSY_BADGE_TEXT));
    assert.ok(busyBadge().includes('aria-label="GitBills: busy, retry soon"'));
  } finally {
    await close(net.server);
  }
});

test('W85E over the read budget: every README badge and SVG card is an SVG 429 (Retry-After, no-store), never JSON, on both hosts', async () => {
  const net = await network();
  try {
    for (const h of HOSTS) {
      const ip = freshAddress();
      assert.equal((await call(net.port, 'GET', '/study', {host: h.host, ip})).status, 200);
      for (const p of IMAGE_ROUTES) {
        for (const method of ['GET', 'HEAD']) {
          const what = `${h.host} ${method} ${p}`;
          const r = await call(net.port, method, p, {host: h.host, ip});
          assertRefusal(r, what);
          assert.equal(r.headers['content-type'], SVG_TYPE, `${what}: never JSON`);
          if (method === 'GET') assertShield(r, what);
          else assert.equal(r.text, '', what);
        }
      }
    }
    // The shared error path's shield, on the routes that throw their refusal: the busy one for the host.
    for (const h of HOSTS) {
      const ip = freshAddress();
      await call(net.port, 'GET', '/study', {host: h.host, ip});
      for (const p of ['/badge/standing/alice.svg', '/badge/bill/b_zq.svg', '/badge/endorse/vend_0123456789abcdef.svg', '/og/pioneer/alice.svg']) {
        assert.equal((await call(net.port, 'GET', p, {host: h.host, ip})).text, busyBadge({isGitBillsHost: h.isGitBillsHost}), `${h.host} ${p}`);
      }
    }
  } finally {
    await close(net.server);
  }
});

test('W85E a hot shield is never refused: a cached standing, policy or triage shield is served free over the budget; a HEAD keeps nothing', async () => {
  // W85-RT F-4: a standing badge's render is kept only once it holds the public GitHub record it wanted, so GitHub here
  // answers each login's searches (a record of zeros, drawn as GitBills' own zero counts) instead of the 422 above.
  const zeroRecords = async () => new Response('{"total_count":0,"incomplete_results":false,"items":[]}', {status: 200,
    headers: {'content-type': 'application/json; charset=utf-8'}});
  const net = await network({publicCacheMs: 60_000, githubStandingFetch: zeroRecords});
  try {
    // /badge/standing: a GET's render is kept, then served to the address over its budget, its HEAD the same length.
    const a = freshAddress();
    const first = await call(net.port, 'GET', '/badge/standing/alice.svg', {ip: a});
    assert.deepEqual([first.status, first.headers['content-type']], [200, SVG_TYPE]);
    const again = await call(net.port, 'GET', '/badge/standing/alice.svg', {ip: a});
    assert.deepEqual([again.status, again.text, again.headers['cache-control']], [200, first.text, first.headers['cache-control']], 'from the cache, free');
    const head = await call(net.port, 'HEAD', '/badge/standing/alice.svg', {ip: a});
    assert.deepEqual([head.status, head.text, Number(head.headers['content-length'])], [200, '', first.raw.length]);
    const other = await call(net.port, 'GET', '/badge/standing/bob.svg', {ip: a});
    assertRefusal(other, 'another login, over the budget');
    assert.equal(other.text, busyBadge());
    // A HEAD reads no GitHub record, so its render is never kept for a GET.
    const b = freshAddress();
    assert.equal((await call(net.port, 'HEAD', '/badge/standing/carol.svg', {ip: b})).status, 200);
    assert.equal((await call(net.port, 'GET', '/badge/standing/carol.svg', {ip: b})).status, 429, 'nothing kept from the HEAD');
    assert.equal((await call(net.port, 'GET', '/badge/standing/carol.svg', {ip: freshAddress()})).status, 200);
    assert.equal((await call(net.port, 'GET', '/badge/standing/carol.svg', {ip: b})).status, 200, 'a GET\'s render, free');
    // /badge/policy: the policy's outcome cache.
    const d = freshAddress();
    const policy = await call(net.port, 'GET', '/badge/policy/acme/widgets.svg', {ip: d});
    assert.deepEqual([policy.status, policy.text], [200, renderAgentsPolicyBadgeSvg({status: 'enforced'})]);
    assert.deepEqual([(await call(net.port, 'GET', '/badge/policy/acme/widgets.svg', {ip: d})).status], [200]);
    assert.equal((await call(net.port, 'GET', '/badge/policy/acme/other.svg', {ip: d})).text, renderAgentsPolicyBadgeSvg({status: 'live_queue'}));
    // /badge/triage: GitHub has no acme/widgets here, a 404 kept ten minutes: served again with no budget spent.
    const e = freshAddress();
    const triage = await call(net.port, 'GET', '/badge/triage/acme/widgets.svg', {ip: e});
    assert.deepEqual([triage.status, triage.headers['content-type']], [404, SVG_TYPE]);
    const triaged = net.api.calls.length;
    assert.deepEqual([(await call(net.port, 'GET', '/badge/triage/acme/widgets.svg', {ip: e})).status, net.api.calls.length], [404, triaged], 'from the cache, no read');
    assertRefusal(await call(net.port, 'GET', '/badge/triage/acme/other.svg', {ip: e}), 'a miss over the budget');
  } finally {
    await close(net.server);
  }
});

// ======================================================================================================================
// 3. The shared error path on its own, and the legacy desk's own 429
// ======================================================================================================================
async function withStandIn(error, fn) {
  const thrower = () => { throw error(); };
  const routes = Object.assign(() => { throw error(); }, {studyPage: thrower, standingBadge: thrower, endorseOg: thrower, contributorsPage: thrower});
  const {server, port} = await listen(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  try { await fn(port); } finally { await close(server); }
}
const refusal = ms => () => new PilotError('rate_limited', 'too many requests; slow down', 429, ms === undefined ? {} : {retry_after_ms: ms});

test('W85E retryAfterSeconds: retry_after_ms in whole seconds, at least 1, a minute when it names none', () => {
  for (const [ms, want] of [[1, '1'], [999, '1'], [1000, '1'], [1001, '2'], [1500, '2'], [59_001, '60'], [60_000, '60'], [3_600_000, '3600'],
    [undefined, '60'], [null, '60'], [0, '60'], [-5, '60'], [Number.NaN, '60'], [Number.POSITIVE_INFINITY, '60'], ['30000', '60'], [{}, '60']]) {
    assert.equal(retryAfterSeconds(ms), want, String(ms));
  }
});

test('W85E the shared error path: a thrown 429 says when (Retry-After from retry_after_ms), is never kept, and is CORS only on a public read', async () => {
  for (const [ms, want] of [[1000, '1'], [1500, '2'], [59_001, '60'], [undefined, '60'], [0, '60']]) {
    await withStandIn(refusal(ms), async port => {
      for (const [p, headers, cors] of [['/study', {}, '*'], ['/study', {Authorization: 'Bearer zq'}, undefined], ['/contributors/alice', {[DESK_HEADER]: 'zq'}, undefined],
        ['/pilot/v1/zq', {}, '*'], ['/pilot/v1/zq', {Authorization: 'Bearer zq'}, undefined], ['/admin/gitbills/paid-orders', {}, undefined]]) {
        const r = await call(port, 'GET', p, {headers});
        assert.deepEqual([r.status, r.headers['retry-after'], r.headers['cache-control'], r.headers['content-type']], [429, want, 'no-store', JSON_TYPE], `${p} ${ms}`);
        assert.equal(r.headers['access-control-allow-origin'], cors, `${p} ${JSON.stringify(headers)}`);
        assert.deepEqual(r.json, {error: 'rate_limited', message: 'too many requests; slow down', ...(ms === undefined ? {} : {retry_after_ms: ms})}, 'the body as it was');
      }
      // A write is never CORS here, and its refusal says when too.
      const post = await call(port, 'POST', '/pilot/v1/zq', {headers: {'Content-Type': 'application/json'}, body: '{}'});
      assert.deepEqual([post.status, post.headers['retry-after'], post.headers['cache-control'], post.headers['access-control-allow-origin']], [429, want, 'no-store', undefined]);
    });
  }
});

test('W85E the shared error path: a 429 on an SVG address is the busy shield (badge CSP, Retry-After, no-store), the host\'s label, GET and HEAD', async () => {
  await withStandIn(refusal(4500), async port => {
    for (const h of HOSTS) {
      for (const p of ['/badge/standing/alice.svg', '/og/endorse/vend_0123456789abcdef.svg']) {
        const what = `${h.host} ${p}`;
        const r = await call(port, 'GET', p, {host: h.host});
        assert.deepEqual([r.status, r.headers['content-type'], r.headers['retry-after'], r.headers['cache-control']], [429, SVG_TYPE, '5', 'no-store'], what);
        assert.deepEqual([r.headers['content-security-policy'], r.headers['x-content-type-options'], r.headers['referrer-policy']],
          [BADGE_HEADERS['Content-Security-Policy'], 'nosniff', 'no-referrer'], what);
        assert.equal(r.text, busyBadge({isGitBillsHost: h.isGitBillsHost}), what);
        assert.ok(r.text.includes(`aria-label="${h.isGitBillsHost ? 'GitBills' : 'Valun'}: busy, retry soon"`), what);
        assertShield(r, what);
        assert.equal(r.headers['access-control-allow-origin'], undefined, `${what}: an image needs no CORS`);
        const head = await call(port, 'HEAD', p, {host: h.host});
        assert.deepEqual([head.status, head.text, head.headers['content-type'], Number(head.headers['content-length']), head.headers['retry-after']],
          [429, '', SVG_TYPE, Buffer.byteLength(r.text), '5'], `${what} HEAD`);
      }
    }
  });
  // Only a refusal changed: any other error on these addresses is answered as before, with no Retry-After.
  await withStandIn(() => new PilotError('not_found', 'no such thing', 404), async port => {
    for (const p of ['/badge/standing/alice.svg', '/study', '/pilot/v1/zq']) {
      const r = await call(port, 'GET', p);
      assert.deepEqual([r.status, r.headers['retry-after']], [404, undefined], p);
    }
  });
});

test('W85E every 429 the server sends carries Retry-After and no-store, whichever route sent it: the legacy desk\'s own refusal too', async () => {
  const service = {createParticipant: async () => ({id: 'p-0001'})};
  const {server, port} = await listen(createHandler({service, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: null}));
  try {
    const post = () => call(port, 'POST', '/api/participants', {headers: {'Content-Type': 'application/json'}, body: '{}'});
    for (let i = 0; i < 120; i++) assert.equal((await post()).status, 201, `write ${i + 1}`);
    const over = await post();
    assertRefusal(over, 'the desk');
    assert.equal(over.headers['retry-after'], '60', 'a minute: the desk names no wait');
    assert.deepEqual([over.json, over.headers['access-control-allow-origin']], [{error: 'too many changes from this address; try again in a few minutes'}, undefined]);
  } finally {
    await close(server);
  }
});

// ======================================================================================================================
// 4. /docs and /app: the gh extension and the editor extension
// ======================================================================================================================
test('W85E the gh extension\'s names: fitzss/gh-bills and its install command, the same from both modules', () => {
  assert.deepEqual([GITBILLS_GH_EXTENSION_REPO, GITBILLS_GH_EXTENSION_INSTALL_COMMAND, GITBILLS_GH_EXTENSION_URL, GITBILLS_GH_ALIAS_DELETE_COMMAND],
    ['fitzss/gh-bills', 'gh extension install fitzss/gh-bills', 'https://github.com/fitzss/gh-bills', 'gh alias delete bills']);
  assert.deepEqual([HUB_GH_EXTENSION_REPO, HUB_GH_EXTENSION_INSTALL_COMMAND], [GITBILLS_GH_EXTENSION_REPO, GITBILLS_GH_EXTENSION_INSTALL_COMMAND]);
  assert.deepEqual([GITBILLS_VSCODE_EXTENSION_PATH, GITBILLS_VSCODE_EXTENSION_URL], ['integrations/vscode', 'https://github.com/fitzss/gitbills/tree/main/integrations/vscode']);
  // The zero-install alias stays, word for word (W83).
  assert.equal(GITBILLS_GH_ALIAS_COMMAND, 'gh alias set bills "repo view --json nameWithOwner --template https://gitbills.com/{{.nameWithOwner}}{{println}}"');
});

test('W85E /docs#gh-extension under the gh alias and /docs#editor-extension under the CLI, each command copyable, in the JSON too, on both hosts', () => {
  const commands = ['gh bills', 'gh bills 123', 'gh bills prove -- pytest', 'gh bills preflight', 'gh bills standing LOGIN'];
  for (const h of HOSTS) {
    const r = createGitBillsDocsResponse('', {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
    const html = unwrapped(r.body);
    const swap = sectionOf(html, 'url-swap');
    // In order: the alias, then the extension, then the browser overlay.
    const [alias, ext, overlay] = ['id="gh-alias"', 'id="gh-extension"', 'id="browser-overlay"'].map(s => swap.indexOf(s));
    assert.ok(alias > 0 && alias < ext && ext < overlay, `${h.host}: ${alias} ${ext} ${overlay}`);
    assert.ok(swap.includes(copyLineOf(GITBILLS_GH_ALIAS_COMMAND.replaceAll('"', '&quot;'))), `${h.host}: the alias stays`);
    const part = swap.slice(swap.lastIndexOf('<h3', ext), overlay);
    assert.ok(part.startsWith('<h3 id="gh-extension">GitHub CLI extension</h3>'), h.host);
    assert.ok(part.includes(copyLineOf('gh extension install fitzss/gh-bills')), `${h.host}: the install line`);
    for (const c of commands) assert.ok(part.includes(copyLineOf(c)), `${h.host}: ${c}`);
    assert.ok(part.includes('<a href="https://github.com/fitzss/gh-bills" rel="noopener noreferrer"><code>fitzss/gh-bills</code></a>'), h.host);
    assert.ok(part.includes('Run <code>gh alias delete bills</code> first: gh will not install an extension over an alias of the same name.'), h.host);
    const cli = sectionOf(html, 'cli');
    const editor = /<p id="editor-extension">[\s\S]*?<\/p>/.exec(cli)?.[0] ?? '';
    for (const s of ['In VS Code, Cursor or Windsurf:', `<a href="${GITBILLS_VSCODE_EXTENSION_URL}" rel="noopener noreferrer"><code>integrations/vscode</code></a> of <code>fitzss/gitbills</code>`,
      'status bar', '<code>gh bills preflight</code>', '<a href="#gh-extension">the gh extension</a>']) assert.ok(editor.includes(s), `${h.host}: ${s}`);
    assert.ok(cli.indexOf('id="editor-extension"') < cli.indexOf('The Action runs the same checks'), 'before the Action');
    // The JSON says the same.
    const j = createGitBillsDocsResponse('format=json', {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
    assert.match(j.body, /^[\x20-\x7e]+$/);
    assert.deepEqual(j.payload.url_swap.gh_extension, {repo: 'fitzss/gh-bills', url: 'https://github.com/fitzss/gh-bills', install: 'gh extension install fitzss/gh-bills',
      commands: [
        {command: 'gh bills', does: 'The current repository\'s open pull requests, triaged (gh bills owner/repo for another).'},
        {command: 'gh bills 123', does: 'Pull request 123: its security grade, AGENTS.md check and its author\'s cross-repo record.'},
        {command: 'gh bills preflight', does: 'The offline security, slop and AGENTS.md checks on your branch, before you open a pull request.'},
        {command: 'gh bills prove -- pytest', does: 'Detached-worktree execution proof: test must fail on base and pass on HEAD.'},
        {command: 'gh bills standing LOGIN', does: 'A contributor\'s public record across repositories.'}],
      after_alias: {command: 'gh alias delete bills', why: 'gh will not install an extension over an alias of the same name.'}});
    assert.deepEqual(j.payload.cli.editor_extension, {editors: ['VS Code', 'Cursor', 'Windsurf'], repository: 'fitzss/gitbills', path: 'integrations/vscode',
      url: GITBILLS_VSCODE_EXTENSION_URL, does: 'Runs the preflight when you switch branches or commit, and shows its verdict in the status bar.'});
    assert.deepEqual(Object.keys(j.payload.cli), ['needs', 'uvx', 'commands', 'editor_extension'], 'one key more under cli');
    assert.deepEqual(j.payload.sections.map(s => s.id), ['url-swap', 'app', 'agents-md', 'cli', 'agents', 'api'], 'no new section');
    assert.deepEqual(j.payload.url_swap.gh_alias.command, GITBILLS_GH_ALIAS_COMMAND);
    // Nothing forbidden or private; on gitbills.com no Valun at all. What this wave added is plain ASCII (the shared nav
    // and the title keep their middle dot), and so is the whole JSON.
    for (const text of [r.body, j.body]) assert.equal(privateHit(text), null, h.host);
    for (const text of [part, editor, j.body]) assert.match(text, ASCII_RE, h.host);
    assert.doesNotMatch(h.isGitBillsHost ? r.body : mainOf(r.body), FORBIDDEN_RE, h.host);
    assert.doesNotMatch(j.body, FORBIDDEN_RE, h.host);
    if (h.isGitBillsHost) assert.doesNotMatch(r.body, /valun/i);
  }
});

test('W85E /app Path 3 on gitbills.com: gh extension install fitzss/gh-bills beside uvx gitbills preflight and uvx gitbills mcp; valun.tech as it was; the home page untouched', () => {
  const r = createAppInstallResponse('repo=acme/widgets', {origin: 'https://gitbills.com', isGitBillsHost: true});
  const html = unwrapped(r.body);
  const t = r.payload.paths[2];
  assert.equal(t.gh_extension_command, 'gh extension install fitzss/gh-bills');
  const at = c => html.indexOf(`<pre class="bill-cmd"><code>${c}</code></pre>`);
  const [preflight, mcp, ext, triage] = ['uvx gitbills preflight', 'uvx gitbills mcp', 'gh extension install fitzss/gh-bills', 'uvx gitbills triage acme/widgets'].map(at);
  assert.ok(preflight > 0 && preflight < mcp && mcp < ext && ext < triage, `${preflight} ${mcp} ${ext} ${triage}`);
  assert.ok(html.includes('Its <code>gh bills</code> extension triages a queue, checks a pull request and runs the same preflight in your terminal (<a href="/docs#gh-extension">its commands</a>):'));
  assert.doesNotMatch(html, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i, 'still no script and no inline style');
  const j = createAppInstallResponse('format=json', {origin: 'https://gitbills.com', isGitBillsHost: true});
  assert.equal(JSON.parse(j.body).paths[2].gh_extension_command, 'gh extension install fitzss/gh-bills');
  // Path 3's section, as this wave changed it, and the JSON: plain ASCII (the shared nav keeps its middle dot).
  const path3 = /<section class="section" aria-labelledby="triage-head">[\s\S]*?<\/section>/.exec(html)?.[0] ?? '';
  assert.ok(path3.includes('gh extension install fitzss/gh-bills'));
  for (const text of [path3, j.body]) assert.match(text, ASCII_RE);
  for (const text of [r.body, j.body]) {
    assert.doesNotMatch(text, FORBIDDEN_RE);
    assert.equal(privateHit(text), null);
  }
  // valun.tech keeps fitzss/valun-open's paths: no gh extension there.
  const vt = createAppInstallResponse('format=json', {origin: 'https://valun.tech', isGitBillsHost: false});
  assert.ok(!Object.hasOwn(vt.payload.paths[2], 'gh_extension_command'));
  assert.ok(!createAppInstallResponse('', {origin: 'https://valun.tech', isGitBillsHost: false}).body.includes('gh-bills'));
  // The front door names neither extension.
  for (const home of [createGitBillsHomeResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true}), createGitBillsHomeResponse('format=json')]) {
    assert.doesNotMatch(home.body, /gh-bills|gh extension|integrations\/vscode|VS Code/, 'the home page keeps its words');
  }
});

// ======================================================================================================================
// 5. Hygiene
// ======================================================================================================================
test('W85E hygiene: the changed modules and this file are plain ASCII, hold no private word, and are clean under the three engines', t => {
  const pilotHttp = fs.readFileSync(path.join(ROOT, 'lib/pilot/http.mjs'), 'utf8');
  const from = pilotHttp.indexOf('  // W85E: a fresh render in the public read cache');
  const to = pilotHttp.indexOf('\n  handle.standingPng =', from);
  assert.ok(from > 0 && to > from, 'the standing badge\'s handler is where this file looks for it');
  const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
  const sources = [['lib/http.mjs', read('lib/http.mjs')], ['lib/pilot/http.mjs (W85E)', pilotHttp.slice(from, to)],
    ['lib/pilot/gitbills-home.mjs', read('lib/pilot/gitbills-home.mjs')], ['lib/pilot/gitbills-app-install.mjs', read('lib/pilot/gitbills-app-install.mjs')],
    ['test/wave76-app-install-and-triage-badge.unit.test.mjs', read('test/wave76-app-install-and-triage-badge.unit.test.mjs')],
    ['test/wave85-camo-429-and-gh-ext.unit.test.mjs', fs.readFileSync(fileURLToPath(import.meta.url), 'utf8')]];
  for (const [file, text] of sources) {
    assert.match(text, ASCII_RE, `${file} is plain ASCII`);
    assert.equal(privateHit(text), null, file);
    const lines = text.split('\n');
    if (lines.at(-1) === '') lines.pop();
    const name = file.split(' ')[0];
    const diff = [`diff --git a/${name} b/${name}`, 'new file mode 100644', '--- /dev/null', `+++ b/${name}`, `@@ -0,0 +1,${lines.length} @@`,
      ...lines.map(l => `+${l}`)].join('\n') + '\n';
    const deep = runDeepStaticSignals(diff);
    assert.equal(deep.signal_count, 0, `${file}: ${JSON.stringify(deep.signals.map(s => [s.rule, lines[s.diff_line - 6]?.slice(0, 100)]))}`);
    const audit = auditPrDiff(diff);
    assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []], file);
    const slop = evaluatePrSlopGate({diff, title: 'fix(gitbills): camo-safe 429 shields, Retry-After on every 429, and the gh extension on /docs and /app'});
    assert.equal(slop.slop_detected, false, `${file}: ${slop.reason_codes.join(', ')}`);
  }
  assert.equal(privateHit(pilotHttp), null, 'lib/pilot/http.mjs holds no private word');
  assert.doesNotMatch(fs.readFileSync(fileURLToPath(import.meta.url), 'utf8'), FORBIDDEN_RE, 'every forbidden word here is assembled');
  // The publishing script's own lists, when this copy has it.
  const script = path.join(ROOT, 'scripts', 'ops', 'sync-open.py');
  if (!fs.existsSync(script)) { t.skip('the publishing script is not part of this copy'); return; }
  const py = fs.readFileSync(script, 'utf8');
  const leaks = [...(/^LEAKS = \[([^\]]*)\]/m.exec(py)?.[1] ?? '').matchAll(/'((?:[^'\\]|\\.)*)'/g)].map(m => m[1].replace(/\\\\/g, '\\'));
  const added = [...(/^ADDED_LEAKS = \[([\s\S]*?)^\]/m.exec(py)?.[1] ?? '').matchAll(/r'((?:[^'\\]|\\.)*)'/g)].map(m => new RegExp(m[1], 'i'));
  assert.ok(leaks.length >= 8 && added.length >= 8, `the lists were read: ${leaks.length}, ${added.length}`);
  for (const [file, text] of sources) {
    for (const word of leaks) assert.ok(!text.includes(word), `${file} holds a private word`);
    for (const re of added) assert.doesNotMatch(text, re, file);
  }
});
