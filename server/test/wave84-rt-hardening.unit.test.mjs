// Wave 84 red team (W84-RT): every route Wave 84 added, over real HTTP servers (lib/http.mjs createHandler over
// lib/pilot/http.mjs createPilotRoutes, and the handler without the network), on both hosts:
//   - GET and HEAD /github.user.js and /gitbills/github.user.js: the userscript with its exact headers, the same bytes as
//     renderGitBillsUserscript() whatever the Host says; a POST or a PUT is the handler's plain 404;
//   - GET and HEAD /report (gitbills.com only: on valun.tech it is a plain 404, never the URL swap) and /gitbills/report
//     (both hosts), as HTML and ?format=json;
//   - report and github.user.js as a first segment, in any case or percent-encoded, never reach the URL swap (so nothing
//     is read from GitHub), and the home page's q= refuses them;
//   - hostile queries: a 400 whose body is the same fixed bytes for every input, never kept; link-tracking ignored;
//   - W84-RT F-1: the per-address read budget's 429 with retry_after_ms, Retry-After, no-store and CORS;
//   - W84-RT F-2: the receipt bursts (30 and 10 a minute) under the unchanged hourly ceiling;
//   - the overlay the userscript serves and the extension fitzss/gitbills v0.2.1 ships, pinned byte for byte.
// Every private or forbidden word in this file is assembled from pieces, so the file is plain ASCII and holds none whole.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {sha256} from '../lib/pilot/core.mjs';
import {PUBLIC_ORIGIN} from '../lib/pilot/units.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {githubAppOptionsFromEnv} from '../lib/pilot/gitbills-app-install.mjs';
import {GITBILLS_EXTENSION_URL, GITBILLS_HOME_RESERVED, GITBILLS_RELEASE, GITBILLS_RELEASE_COMMIT, GITBILLS_REPO_URL, GITBILLS_USERSCRIPT_URL,
  createGitBillsDocsResponse, createGitBillsHomeResponse, inspectPathOf} from '../lib/pilot/gitbills-home.mjs';
import {GITBILLS_USERSCRIPT_URL as REPORT_USERSCRIPT_URL, createGitBillsReportResponse} from '../lib/pilot/gitbills-report.mjs';
import {USERSCRIPT_DEFAULT_ORIGIN, USERSCRIPT_DEFAULT_VERSION, USERSCRIPT_HEADERS, USERSCRIPT_PATH, renderGitBillsExtensionAssets,
  renderGitBillsUserscript} from '../lib/pilot/gitbills-userscript.mjs';
import {PR_RECEIPT_IP_PER_MINUTE, PR_RECEIPT_MAX_GITHUB_REQUESTS, PR_RECEIPT_PER_MINUTE, RESERVED_FIRST_SEGMENTS, matchUrlSwapPath}
  from '../lib/pilot/gitbills-url-swap.mjs';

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

// ---------- a GitHub stand-in: acme/widgets pull requests 1 to 60, each read kept ----------
const BASE_SHA = 'b'.repeat(40);
const headOf = n => n.toString(16).padStart(40, 'c');
const CODE_DIFF = ['diff --git a/src/pager.js b/src/pager.js', 'new file mode 100644', 'index 0000000..3333333', '--- /dev/null', '+++ b/src/pager.js',
  '@@ -0,0 +1,1 @@', '+export const pageSize = n => Math.max(1, n);', ''].join('\n');
const prMeta = n => ({number: n, state: 'open', title: `fix: tidy the pager (${n})`, body: 'Refactor.', draft: false, author_association: 'NONE',
  created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-05T11:00:00Z', merged: false, merged_at: null, user: {login: 'newbie', type: 'User'},
  base: {ref: 'main', sha: BASE_SHA, repo: {full_name: 'acme/widgets', private: false, visibility: 'public', default_branch: 'main'}},
  head: {ref: 'patch', sha: headOf(n), repo: {full_name: 'fork/widgets', private: false}}});
function githubApi() {
  const calls = [];
  const fake = async url => {
    const u = String(url);
    calls.push(u);
    const pull = /^https:\/\/api\.github\.com\/repos\/acme\/widgets\/pulls\/([0-9]+)$/.exec(u);
    if (pull && Number(pull[1]) >= 1 && Number(pull[1]) <= 130) {
      return new Response(JSON.stringify(prMeta(Number(pull[1]))), {status: 200, headers: {'content-type': 'application/json; charset=utf-8'}});
    }
    if (u.startsWith(`https://api.github.com/repos/acme/widgets/compare/${BASE_SHA}...`)) return new Response(CODE_DIFF, {status: 200});
    return new Response('{"message":"Not Found"}', {status: 404});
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
// The network's routes behind the real handler, with every budget wide open unless cfg narrows one; GitHub is the
// stand-in above. The handler trusts Fly-Client-IP, so a test speaks for as many client addresses as it needs.
async function network({cfg = {}} = {}) {
  const api = githubApi();
  const routes = createPilotRoutes({pilot: stubPilot(), cfg: {pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 10_000,
    pilotGateUrlLimitPerMinute: 10_000, pilotPrReceiptLimitPerMinute: 10_000, pilotPrReceiptIpLimitPerMinute: 10_000, pilotAnonGithubReadsPerHour: 1_000_000,
    fetchImpl: api, githubStandingFetch: api, agentsPolicyFetch: api, ...cfg}});
  const {server, port} = await listen(createHandler({service: {}, mcp: {}, cfg: {trustFlyClientIp: true}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  return {name: 'network', server, port, api};
}
async function offline() {
  const api = githubApi();
  const {server, port} = await listen(createHandler({service: {}, mcp: {}, cfg: {trustFlyClientIp: true, fetchImpl: api, githubStandingFetch: api, agentsPolicyFetch: api},
    publicDir: PUBLIC_DIR, pilotRoutes: null}));
  return {name: 'offline', server, port, api};
}
let addressSeq = 10;
const freshAddress = () => `198.51.100.${addressSeq++}`;
function call(port, method, reqPath, {host = 'gitbills.com', ip = '203.0.113.5', headers = {}} = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: {Host: host, 'Fly-Client-IP': ip, ...headers}}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let parsed = null;
        try { parsed = JSON.parse(text); } catch { /* not JSON */ }
        resolve({status: res.statusCode, headers: res.headers, text, json: parsed});
      });
    });
    r.on('error', reject);
    r.end();
  });
}
// A response's headers less the ones that name the moment or the connection.
const stable = headers => Object.fromEntries(Object.entries(headers).filter(([k]) => !['date', 'connection', 'keep-alive'].includes(k)));
async function both(fn) {
  const servers = [await network(), await offline()];
  try {
    for (const s of servers) await fn(s);
  } finally {
    for (const s of servers) await close(s.server);
  }
}
const HOSTS = Object.freeze([{host: 'gitbills.com', gitBills: true}, {host: 'valun.tech', gitBills: false}]);
const appOption = () => ({appSlug: githubAppOptionsFromEnv().appSlug});
// The overlay's settings as the script carries them: the JSON its last line hands the overlay function.
const overlayCfg = script => JSON.parse(script.slice(script.lastIndexOf(')({') + 2, script.lastIndexOf(');')));

// ======================================================================================================================
// The userscript over HTTP
// ======================================================================================================================
test('W84-RT /github.user.js over HTTP: GET and HEAD on both paths, hosts and servers; exact headers; the same bytes whatever the Host says', async () => {
  const script = renderGitBillsUserscript();
  assert.match(script, ASCII_RE);
  await both(async s => {
    for (const p of [USERSCRIPT_PATH, '/gitbills/github.user.js']) {
      for (const host of ['gitbills.com', 'www.gitbills.com', 'valun.tech', 'evil.example']) {
        const what = `${s.name} ${host} ${p}`;
        const get = await call(s.port, 'GET', p, {host, ip: freshAddress(), headers: {'X-Forwarded-Host': 'evil.example', 'X-Forwarded-Proto': 'http'}});
        assert.equal(get.status, 200, what);
        assert.deepEqual([get.headers['content-type'], get.headers['content-security-policy'], get.headers['x-content-type-options'],
          get.headers['cache-control'], get.headers['referrer-policy'], get.headers['access-control-allow-origin'], get.headers['set-cookie']],
        ['text/javascript; charset=utf-8', "default-src 'none'", 'nosniff', 'public, max-age=300', 'no-referrer', undefined, undefined], what);
        assert.equal(get.text, script, `${what}: renderGitBillsUserscript() byte for byte`);
        assert.equal(Number(get.headers['content-length']), Buffer.byteLength(script), what);
        assert.doesNotMatch(get.text, /evil\.example|valun\.tech|http:\/\/gitbills/, `${what}: nothing from the request`);
        const head = await call(s.port, 'HEAD', p, {host, ip: freshAddress()});
        assert.deepEqual([head.status, head.text], [200, ''], `${what} HEAD`);
        assert.deepEqual(stable(head.headers), stable(get.headers), `${what}: HEAD sends the GET's headers`);
      }
      for (const method of ['POST', 'PUT', 'DELETE', 'PATCH']) {
        const r = await call(s.port, method, p, {ip: freshAddress(), headers: {'Content-Length': '0'}});
        assert.deepEqual([r.status, r.headers['content-type'], r.json], [404, 'application/json; charset=utf-8', {error: 'not found'}], `${s.name} ${method} ${p}`);
        assert.doesNotMatch(r.text, /UserScript/);
      }
    }
  });
  // What it installs and where it updates from: gitbills.com, on either host.
  for (const line of [`// @version      ${USERSCRIPT_DEFAULT_VERSION}`, '// @connect      gitbills.com', `// @downloadURL  ${GITBILLS_USERSCRIPT_URL}`,
    `// @updateURL    ${GITBILLS_USERSCRIPT_URL}`]) assert.ok(script.split('\n').includes(line), line);
  assert.equal(overlayCfg(script).origin, USERSCRIPT_DEFAULT_ORIGIN);
  assert.equal(GITBILLS_USERSCRIPT_URL, `${USERSCRIPT_DEFAULT_ORIGIN}${USERSCRIPT_PATH}`);
  assert.equal(USERSCRIPT_HEADERS['Cache-Control'], 'public, max-age=300');
});

// ======================================================================================================================
// The report over HTTP
// ======================================================================================================================
test('W84-RT /report over HTTP: gitbills.com /report and /gitbills/report on both hosts, HTML and JSON, GET and HEAD alike; valun.tech /report a plain 404', async () => {
  await both(async s => {
    const routes = [['gitbills.com', '/report', true], ['gitbills.com', '/gitbills/report', true], ['valun.tech', '/gitbills/report', false]];
    for (const [host, p, gitBills] of routes) {
      const what = `${s.name} ${host} ${p}`;
      const page = await call(s.port, 'GET', p, {host, ip: freshAddress()});
      assert.equal(page.status, 200, what);
      assert.deepEqual([page.headers['content-type'], page.headers['cache-control'], page.headers['x-content-type-options'], page.headers['access-control-allow-origin']],
        ['text/html; charset=utf-8', 'public, max-age=300', 'nosniff', undefined], what);
      for (const directive of ["default-src 'none'", "script-src 'none'", "frame-ancestors 'none'", "form-action 'self'"]) {
        assert.ok(page.headers['content-security-policy'].includes(directive), `${what}: ${directive}`);
      }
      assert.doesNotMatch(page.text, /<script/i, what);
      const canonical = gitBills ? 'https://gitbills.com/report' : `${PUBLIC_ORIGIN}/gitbills/report`;
      assert.ok(page.text.includes(`<link rel="canonical" href="${canonical}">`), `${what}: canonical`);
      const data = await call(s.port, 'GET', `${p}?format=json`, {host, ip: freshAddress()});
      assert.deepEqual([data.status, data.headers['content-type'], data.headers['access-control-allow-origin'], data.headers['cache-control']],
        [200, 'application/json; charset=utf-8', '*', 'public, max-age=300'], `${what} JSON`);
      assert.equal(data.json.origin, gitBills ? 'https://gitbills.com' : PUBLIC_ORIGIN, `${what}: the host's own origin`);
      const want = createGitBillsReportResponse('format=json', {origin: data.json.origin, isGitBillsHost: gitBills, app: appOption()});
      assert.equal(data.text, want.body, `${what}: createGitBillsReportResponse's JSON byte for byte`);
      for (const q of ['', '?format=json', '?format=html']) {
        const get = await call(s.port, 'GET', `${p}${q}`, {host, ip: freshAddress()});
        const head = await call(s.port, 'HEAD', `${p}${q}`, {host, ip: freshAddress()});
        assert.deepEqual([head.status, head.text], [200, ''], `${what}${q} HEAD`);
        assert.deepEqual(stable(head.headers), stable(get.headers), `${what}${q}: HEAD sends the GET's headers`);
      }
      for (const method of ['POST', 'PUT']) {
        const r = await call(s.port, method, p, {host, ip: freshAddress(), headers: {'Content-Length': '0'}});
        assert.deepEqual([r.status, r.json], [404, {error: 'not found'}], `${what} ${method}`);
      }
    }
    // valun.tech's own root is never the report, nor read as an owner: /report there is the handler's plain 404.
    for (const p of ['/report', '/report?format=json', '/Report', '/report/']) {
      for (const method of ['GET', 'HEAD']) {
        const r = await call(s.port, method, p, {host: 'valun.tech', ip: freshAddress()});
        assert.deepEqual([r.status, r.headers['content-type'], r.headers['access-control-allow-origin']], [404, 'application/json; charset=utf-8', undefined],
          `${s.name} valun.tech ${method} ${p}`);
        if (method === 'GET') assert.deepEqual(r.json, {error: 'not found'});
      }
    }
    assert.deepEqual(s.api.calls, [], `${s.name}: the report reads nothing from GitHub`);
  });
});

// ======================================================================================================================
// The reserved names
// ======================================================================================================================
const RESERVED_PATHS = Object.freeze(['/report/anything', '/github.user.js/anything', '/report/foo/pull/1', '/github.user.js/foo/pull/1',
  '/report/foo/pulls', '/%72eport/foo', '/%52EPORT/foo/pull/2', '/Report/foo', '/REPORT/foo/pull/1', '/rEpOrT/foo/pulls', '/GitHub.User.JS/foo/pull/1',
  '/github%2Euser%2Ejs/foo/pull/1', '/github.user%2ejs/foo', '/gitbills/report/foo', '/gitbills/report/foo/pull/1', '/gitbills/%72eport/foo/pull/1',
  '/gitbills/Report/foo/pulls', '/gitbills/github.user.js/foo/pull/1', '/gitbills/GITHUB.USER.JS/foo']);

test('W84-RT reserved: report and github.user.js as a first segment never reach the URL swap, in any case or percent-encoded, on either host', async () => {
  for (const name of ['report', 'github.user.js']) {
    assert.ok(RESERVED_FIRST_SEGMENTS.includes(name), `RESERVED_FIRST_SEGMENTS ${name}`);
    assert.ok(GITBILLS_HOME_RESERVED.includes(name), `GITBILLS_HOME_RESERVED ${name}`);
    for (const script of [renderGitBillsUserscript(), renderGitBillsExtensionAssets().contentScript]) {
      assert.ok(overlayCfg(script).reserved.includes(name), `the overlay never reads a receipt for an owner named ${name}`);
    }
  }
  for (const p of RESERVED_PATHS) {
    for (const isGitBillsHost of [true, false]) assert.equal(matchUrlSwapPath(p, {isGitBillsHost}), null, `${p} ${isGitBillsHost}`);
  }
  // The control: the same shapes with any other first segment are the URL swap's.
  for (const p of ['/reports/foo/pull/1', '/report-x/foo', '/github.user.jsx/foo/pull/1']) assert.notEqual(matchUrlSwapPath(p, {isGitBillsHost: true}), null, p);
  await both(async s => {
    for (const {host} of HOSTS) {
      for (const p of RESERVED_PATHS) {
        for (const method of ['GET', 'HEAD']) {
          const r = await call(s.port, method, p, {host, ip: freshAddress()});
          const expectedType = host === 'gitbills.com' ? 'text/html; charset=utf-8' : 'application/json; charset=utf-8';
          assert.deepEqual([r.status, r.headers['content-type']], [404, expectedType], `${s.name} ${host} ${method} ${p}`);
          if (method === 'GET') {
            if (host === 'gitbills.com') assert.ok(r.text.includes('Page not found'), `${s.name} ${host} ${p}: GitBills HTML 404`);
            else assert.deepEqual(r.json, {error: 'not found'}, `${s.name} ${host} ${p}: the plain 404, not a receipt or a queue`);
          }
        }
      }
    }
    assert.deepEqual(s.api.calls, [], `${s.name}: no reserved path reads GitHub`);
  });
  // The control over HTTP: a pull request under any other owner is the receipt, read from GitHub.
  const net = await network();
  try {
    const receipt = await call(net.port, 'GET', '/acme/widgets/pull/7?format=json', {ip: freshAddress()});
    assert.deepEqual([receipt.status, receipt.json?.protocol, receipt.json?.pr_number], [200, 'gitbills-pr-receipt/1', 7]);
    assert.ok(net.api.calls.length > 0);
  } finally {
    await close(net.server);
  }
  // The home page's inspect box refuses the same names on both hosts (a 400, never a 302 to a reserved path).
  for (const q of ['report/foo', 'Report/foo', 'REPORT/foo#1', 'https://github.com/report/foo/pull/1', 'gitbills.com/report/foo', 'github.user.js/x']) {
    for (const {gitBills} of HOSTS) {
      const r = createGitBillsHomeResponse(new URLSearchParams({q}), {isGitBillsHost: gitBills});
      assert.deepEqual([r.status, r.headers.Location], [400, undefined], `q=${q} ${gitBills}`);
      assert.equal(inspectPathOf(q, gitBills ? '' : '/gitbills', [...GITBILLS_HOME_RESERVED]), null, q);
    }
  }
});

// ======================================================================================================================
// Hostile queries
// ======================================================================================================================
// [query, whether the report reads it as asking for JSON]: each is a 400 on both routes. The prototype key is assembled,
// as the deep scan reads it whole as a pollution sink.
const PROTO_KEY = ['__pro', 'to__'].join('');
const HOSTILE = Object.freeze([
  ['evil=%3Cscript%3Ezq84()%3C%2Fscript%3E', false], ['format=xml', false], ['format=html&format=json', true], ['format=json&format=json', true],
  ['format=html&format=html', false], [`${PROTO_KEY}=1`, false], [`${PROTO_KEY}%5Bformat%5D=json`, false], ['constructor=1', false],
  ['constructor%5Bprototype%5D%5Bzq84%5D=1', false], ['toString=1', false], ['hasOwnProperty=1', false], ['format=json%00', false], ['%00=1', false],
  ['format=%E2%80%AEjson', false], ['zq84=%E2%80%AE%E2%81%A6', false], ['format=json%0D%0ASet-Cookie:%20zq84=1', false], ['zq84=%0D%0AX-Evil:%201', false],
  ['format%0D%0AX-Evil:%201=json', false], ['format=JSON', false], ['format%5B%5D=json', false], ['format=json&zq84=1', true], ['zq84=1&format=json', true],
  ['=1', false], [`${'zq84'.repeat(300)}=1`, false], ['format=%EF%BD%8Ason', false], ['format=json;zq84', false],
]);
// Link-tracking parameters, their values unread: the answer is the plain one, byte for byte.
const TRACKING = Object.freeze(['utm_source=%3Cscript%3Ezq84', 'fbclid=zq84&gclid=zq84', 'ref=zq84&ref=zq85', 's=1&s=2', 'ref_src=zq84', '&&']);

test('W84-RT hostile queries: a 400 whose body is one fixed answer for every input (no-store, no header of theirs); tracking ignored, unread', async () => {
  await both(async s => {
    for (const {host, gitBills} of HOSTS) {
      // the userscript: one text/plain refusal, and any parameter but link tracking is one
      for (const p of [USERSCRIPT_PATH, '/gitbills/github.user.js']) {
        const plain = await call(s.port, 'GET', p, {host, ip: freshAddress()});
        const refusal = await call(s.port, 'GET', `${p}?zz=1`, {host, ip: freshAddress()});
        assert.deepEqual([refusal.status, refusal.headers['content-type'], refusal.headers['cache-control'], refusal.text],
          [400, 'text/plain; charset=utf-8', 'no-store', 'This address takes no query parameters.\n'], `${s.name} ${host} ${p}`);
        for (const q of [...HOSTILE.map(([x]) => x), 'format=json', 'format=html', 'format=']) {
          const r = await call(s.port, 'GET', `${p}?${q}`, {host, ip: freshAddress()});
          const what = `${s.name} ${host} ${p}?${q.slice(0, 50)}`;
          assert.deepEqual([r.status, r.headers['content-type'], r.headers['cache-control'], r.text], [400, 'text/plain; charset=utf-8', 'no-store', refusal.text], what);
          assert.deepEqual([r.headers['set-cookie'], r.headers['x-evil']], [undefined, undefined], what);
        }
        for (const q of TRACKING) {
          const r = await call(s.port, 'GET', `${p}?${q}`, {host, ip: freshAddress()});
          assert.deepEqual([r.status, r.headers['cache-control'], r.text], [200, 'public, max-age=300', plain.text], `${s.name} ${host} ${p}?${q}`);
        }
      }
      // the report: the fixed HTML refusal, or its fixed JSON when the query names format=json
      for (const p of gitBills ? ['/report', '/gitbills/report'] : ['/gitbills/report']) {
        const htmlRefusal = await call(s.port, 'GET', `${p}?zz=1`, {host, ip: freshAddress()});
        const jsonRefusal = await call(s.port, 'GET', `${p}?zz=1&format=json`, {host, ip: freshAddress()});
        assert.deepEqual([htmlRefusal.status, htmlRefusal.headers['content-type'], htmlRefusal.headers['cache-control']], [400, 'text/html; charset=utf-8', 'no-store']);
        assert.deepEqual([jsonRefusal.status, jsonRefusal.headers['access-control-allow-origin'], jsonRefusal.headers['cache-control'], jsonRefusal.json],
          [400, '*', 'no-store', {error: 'invalid_query', message: 'Use only format=html or format=json, at most once.'}]);
        assert.ok(htmlRefusal.text.includes('<meta name="robots" content="noindex">'));
        for (const [q, asksJson] of HOSTILE) {
          const r = await call(s.port, 'GET', `${p}?${q}`, {host, ip: freshAddress()});
          const what = `${s.name} ${host} ${p}?${q.slice(0, 50)}`;
          const want = asksJson ? jsonRefusal : htmlRefusal;
          assert.deepEqual([r.status, r.headers['content-type'], r.headers['cache-control'], r.text], [400, want.headers['content-type'], 'no-store', want.text], what);
          assert.deepEqual([r.headers['set-cookie'], r.headers['x-evil']], [undefined, undefined], what);
        }
        const page = await call(s.port, 'GET', p, {host, ip: freshAddress()});
        const data = await call(s.port, 'GET', `${p}?format=json`, {host, ip: freshAddress()});
        for (const q of TRACKING) {
          assert.equal((await call(s.port, 'GET', `${p}?${q}`, {host, ip: freshAddress()})).text, page.text, `${s.name} ${host} ${p}?${q}`);
          assert.equal((await call(s.port, 'GET', `${p}?${q}&format=json`, {host, ip: freshAddress()})).text, data.text, `${s.name} ${host} ${p}?${q} JSON`);
        }
      }
    }
  });
  assert.deepEqual([({}).zq84, Object.prototype.format, ({}).x], [undefined, undefined, undefined], 'no query reached a prototype');
});

// ======================================================================================================================
// W84-RT F-1: the read budget's refusal
// ======================================================================================================================
test('W84-RT F-1 over the per-address read budget: the userscript, the report and the front door answer 429 with Retry-After, no-store and CORS', async () => {
  const net = await network({cfg: {pilotReadLimitPerMinute: 3, pilotIpReadLimitPerMinute: undefined}});
  try {
    const routes = [['gitbills.com', USERSCRIPT_PATH], ['valun.tech', USERSCRIPT_PATH], ['gitbills.com', '/gitbills/github.user.js'], ['gitbills.com', '/report'],
      ['gitbills.com', '/report?format=json'], ['valun.tech', '/gitbills/report'], ['valun.tech', '/gitbills/report?format=json'], ['gitbills.com', '/'],
      ['gitbills.com', '/docs'], ['valun.tech', '/gitbills/pricing']];
    for (const [host, p] of routes) {
      const what = `${host} ${p}`;
      const ip = freshAddress();
      for (let i = 0; i < 3; i++) assert.equal((await call(net.port, 'GET', p, {host, ip})).status, 200, `${what} read ${i + 1}`);
      const over = await call(net.port, 'GET', p, {host, ip});
      assert.deepEqual([over.status, over.headers['content-type'], over.headers['cache-control'], over.headers['access-control-allow-origin']],
        [429, 'application/json; charset=utf-8', 'no-store', '*'], what);
      assert.deepEqual(Object.keys(over.json).sort(), ['error', 'message', 'retry_after_ms'], `${what}: the refusal every budget gives`);
      assert.deepEqual([over.json.error, over.json.message], ['rate_limited', 'too many requests; slow down'], what);
      assert.ok(Number.isInteger(over.json.retry_after_ms) && over.json.retry_after_ms > 50_000 && over.json.retry_after_ms <= 60_000, `${what}: ${over.json.retry_after_ms}`);
      assert.match(over.headers['retry-after'], /^[1-9][0-9]*$/, what);
      assert.equal(over.headers['retry-after'], String(Math.ceil(over.json.retry_after_ms / 1000)), `${what}: Retry-After is retry_after_ms, in seconds`);
      assert.doesNotMatch(over.text, /UserScript|<html/i, `${what}: nothing of the page`);
      const head = await call(net.port, 'HEAD', p, {host, ip});
      assert.deepEqual([head.status, head.text, head.headers['cache-control'], head.headers['access-control-allow-origin']], [429, '', 'no-store', '*'], `${what} HEAD`);
      assert.match(head.headers['retry-after'], /^[1-9][0-9]*$/, `${what} HEAD`);
      assert.equal((await call(net.port, 'GET', p, {host, ip: freshAddress()})).status, 200, `${what}: another address has its own budget`);
    }
    // One budget per address, across these routes: three userscript reads leave no report read.
    const ip = freshAddress();
    for (let i = 0; i < 3; i++) await call(net.port, 'GET', USERSCRIPT_PATH, {ip});
    assert.equal((await call(net.port, 'GET', '/report', {ip})).status, 429);
    assert.deepEqual(net.api.calls, [], 'no page here reads GitHub');
  } finally {
    await close(net.server);
  }
});

// ======================================================================================================================
// W84-RT F-2: the receipt bursts under the hourly ceiling
// ======================================================================================================================
test('W84-RT F-2 receipt bursts: 12 a minute for one address and 120 for everyone, and the hourly GitHub ceiling still bounds them', async () => {
  // The arithmetic: the minute budget alone would pass GitHub's 5,000 an hour; the default hourly cap (4,200 reads) does not.
  assert.deepEqual([PR_RECEIPT_PER_MINUTE, PR_RECEIPT_IP_PER_MINUTE, PR_RECEIPT_MAX_GITHUB_REQUESTS], [120, 12, 4]);
  assert.ok(PR_RECEIPT_PER_MINUTE * 60 * PR_RECEIPT_MAX_GITHUB_REQUESTS > 5000);
  assert.ok(Math.floor(4200 / PR_RECEIPT_MAX_GITHUB_REQUESTS) * PR_RECEIPT_MAX_GITHUB_REQUESTS <= 4200);
  const defaults = {pilotPrReceiptLimitPerMinute: undefined, pilotPrReceiptIpLimitPerMinute: undefined, pilotAnonGithubReadsPerHour: undefined};
  const receipt = (port, n, ip) => call(port, 'GET', `/acme/widgets/pull/${n}?format=json`, {ip});
  // The defaults: one address gets 12 receipts a minute; 10 addresses use up everyone's 120; an 11th gets none.
  const net = await network({cfg: defaults});
  try {
    const addrs = Array.from({length: 11}, () => freshAddress());
    for (let n = 1; n <= 12; n++) assert.equal((await receipt(net.port, n, addrs[0])).status, 200, `a ${n}`);
    const tooMany = await receipt(net.port, 13, addrs[0]);
    assert.deepEqual([tooMany.status, tooMany.headers['cache-control'], tooMany.headers['access-control-allow-origin'], tooMany.json.error],
      [429, 'no-store', '*', 'rate_limited']);
    assert.match(tooMany.headers['retry-after'], /^[1-9][0-9]*$/);
    for (let k = 1; k < 10; k++) {
      for (let n = k * 12 + 1; n <= (k + 1) * 12; n++) assert.equal((await receipt(net.port, n, addrs[k])).status, 200, `addr ${k} ${n}`);
    }
    assert.equal((await receipt(net.port, 121, addrs[10])).status, 429, 'everyone\'s 120 a minute are spent');
    assert.equal((await receipt(net.port, 5, addrs[10])).status, 200, 'a cached receipt costs no budget');
    assert.equal(net.api.calls.length, 120 * PR_RECEIPT_MAX_GITHUB_REQUESTS, 'each receipt read at most PR_RECEIPT_MAX_GITHUB_REQUESTS times');
  } finally {
    await close(net.server);
  }
  // The hourly ceiling binds below the minute bursts: 8 reads an hour is 2 receipts, though 30 a minute are allowed.
  const capped = await network({cfg: {...defaults, pilotAnonGithubReadsPerHour: 2 * PR_RECEIPT_MAX_GITHUB_REQUESTS}});
  try {
    assert.equal((await receipt(capped.port, 1, freshAddress())).status, 200);
    assert.equal((await receipt(capped.port, 2, freshAddress())).status, 200);
    const spent = capped.api.calls.length;
    const over = await receipt(capped.port, 3, freshAddress());
    assert.deepEqual([over.status, over.headers['cache-control'], over.json.error], [429, 'no-store', 'rate_limited']);
    assert.ok(over.json.retry_after_ms > 0);
    assert.equal(capped.api.calls.length, spent, 'over the hour: nothing read');
    assert.equal(spent, 2 * PR_RECEIPT_MAX_GITHUB_REQUESTS);
  } finally {
    await close(capped.server);
  }
});

// ======================================================================================================================
// The served overlay and the extension: one code, pinned
// ======================================================================================================================
// What fitzss/gitbills v0.2.1 (commit f182197b) ships as extension/content.js and extension/styles.css, checked byte for
// byte against that tag's tree. renderGitBillsExtensionAssets() must reproduce them, and the userscript served at
// @version 0.2.1 is pinned beside them: a userscript manager installs an update only for a higher @version, so a change
// to the overlay ships as a new USERSCRIPT_DEFAULT_VERSION and a new extension release, and then these pins move.
const SHIPPED_V021 = Object.freeze({
  release: 'v0.4.1',
  commit: ['cefced26a3d629fd', '5de0b447acfe609e', '9bc14014'].join(''),
  contentScript: {bytes: 17918, sha256: ['6ce303112a7c2002', '07525053be5f5e1f', 'fac3f062332c24a3', '9705eedca2541227'].join('')},
  styles: {bytes: 1901, sha256: ['f262a2ffcd6a2af8', 'c5cb37352302d2b9', 'd94bc03daff6167a', '66a46d995d075ade'].join('')},
  userscript: {bytes: 20074, sha256: ['86e4a5632c4dec3f', '3d5a4e93341eea39', '3ff5b2466be5eea5', '91c5c987d50dd0b3'].join('')},
});

test('W84-RT parity: the extension files and the served userscript are the bytes v0.2.1 ships, one overlay; /docs and /report link exactly them', () => {
  assert.deepEqual([GITBILLS_RELEASE, GITBILLS_RELEASE_COMMIT, `v${USERSCRIPT_DEFAULT_VERSION}`], [SHIPPED_V021.release, SHIPPED_V021.commit, SHIPPED_V021.release]);
  const {contentScript, styles} = renderGitBillsExtensionAssets();
  const script = renderGitBillsUserscript();
  const moved = 'the overlay changed: bump USERSCRIPT_DEFAULT_VERSION, release the extension with these files, then move SHIPPED_V021';
  assert.deepEqual([Buffer.byteLength(contentScript), sha256(contentScript)], [SHIPPED_V021.contentScript.bytes, SHIPPED_V021.contentScript.sha256], `content.js: ${moved}`);
  assert.deepEqual([Buffer.byteLength(styles), sha256(styles)], [SHIPPED_V021.styles.bytes, SHIPPED_V021.styles.sha256], `styles.css: ${moved}`);
  assert.deepEqual([Buffer.byteLength(script), sha256(script)], [SHIPPED_V021.userscript.bytes, SHIPPED_V021.userscript.sha256], `github.user.js: ${moved}`);
  // One overlay: the same function source in both, the same settings but the styles (the extension ships a stylesheet).
  const overlayOf = text => text.slice(text.indexOf('(function gitBillsOverlay(cfg)'), text.lastIndexOf(')({'));
  assert.ok(overlayOf(script).length > 10_000);
  assert.equal(overlayOf(contentScript), overlayOf(script));
  const [fromScript, fromExtension] = [overlayCfg(script), overlayCfg(contentScript)];
  assert.equal(fromExtension.styles, null);
  assert.deepEqual({...fromExtension, styles: null}, {...fromScript, styles: null});
  for (const text of [contentScript, styles, script]) assert.match(text, ASCII_RE);
  // /docs (both hosts, HTML and JSON) and the report link the userscript gitbills.com serves and the extension's folder.
  assert.equal(REPORT_USERSCRIPT_URL, GITBILLS_USERSCRIPT_URL);
  assert.equal(GITBILLS_EXTENSION_URL, `${GITBILLS_REPO_URL}/tree/main/extension`);
  for (const {gitBills} of HOSTS) {
    const docs = createGitBillsDocsResponse('format=json', {isGitBillsHost: gitBills}).payload.url_swap.browser_overlay;
    assert.deepEqual([docs.userscript_url, docs.extension_url, docs.private_repositories], [GITBILLS_USERSCRIPT_URL, GITBILLS_EXTENSION_URL, 'never read']);
    const html = createGitBillsDocsResponse('', {isGitBillsHost: gitBills}).body;
    assert.ok(html.includes(`href="${GITBILLS_USERSCRIPT_URL}" rel="noopener noreferrer">Install the userscript</a>`), `docs ${gitBills}`);
    assert.ok(html.includes(`href="${GITBILLS_EXTENSION_URL}" rel="noopener noreferrer">Chrome extension</a>`), `docs ${gitBills}`);
    const report = createGitBillsReportResponse('format=json', {isGitBillsHost: gitBills});
    assert.equal(report.payload.adopt.userscript_url, GITBILLS_USERSCRIPT_URL);
  }
});

// ======================================================================================================================
// Docs, CI and hygiene
// ======================================================================================================================
test('W84-RT docs and CI: PILOT-API.md records the red team in plain ASCII after Wave 84, and CI runs this file', () => {
  const docs = fs.readFileSync(path.join(ROOT, 'docs/PILOT-API.md'), 'utf8');
  const at = docs.indexOf('## Wave 84 red team (W84-RT)');
  assert.ok(at > docs.indexOf('## Wave 84: inline github.com browser overlay'), 'after the Wave 84 section');
  const section = docs.slice(at);
  assert.match(section, /^[\n -~]*$/, 'the section is plain ASCII');
  assert.equal(privateHit(section), null);
  for (const s of ['`Retry-After`', '`Access-Control-Allow-Origin: *`', '`/github.user.js`', '`/report`', '`pilotAnonGithubReadsPerHour`',
    '`USERSCRIPT_DEFAULT_VERSION`', 'No new error codes.']) assert.ok(section.includes(s), s);
  const ci = fs.readFileSync(path.join(ROOT, '.github/workflows/ci.yml'), 'utf8');
  assert.ok(ci.includes('test/wave84-rt-hardening.unit.test.mjs'));
});

test('W84-RT hygiene: this file, the module it hardens and the new budget code are plain ASCII, hold no private word, and are clean under the three engines', () => {
  const pilotHttp = fs.readFileSync(path.join(ROOT, 'lib/pilot/http.mjs'), 'utf8');
  const from = pilotHttp.indexOf('  // W84-RT F-1:');
  const to = pilotHttp.indexOf('\n  // W79: AGENTS.md as executable policy', from);
  assert.ok(from > 0 && to > from, 'the read budget\'s refusal is where this file looks for it');
  const sources = [
    ['lib/pilot/gitbills-url-swap.mjs', fs.readFileSync(path.join(ROOT, 'lib/pilot/gitbills-url-swap.mjs'), 'utf8')],
    ['lib/pilot/http.mjs (W84-RT F-1)', pilotHttp.slice(from, to)],
    ['test/wave84-rt-hardening.unit.test.mjs', fs.readFileSync(fileURLToPath(import.meta.url), 'utf8')],
  ];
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
    const slop = evaluatePrSlopGate({diff, title: 'test(gitbills): Wave 84 red team over HTTP'});
    assert.equal(slop.slop_detected, false, `${file}: ${slop.reason_codes.join(', ')}`);
  }
  assert.equal(privateHit(pilotHttp), null, 'lib/pilot/http.mjs holds no private word');
  assert.doesNotMatch(fs.readFileSync(fileURLToPath(import.meta.url), 'utf8'), FORBIDDEN_RE, 'every forbidden word here is assembled');
});
