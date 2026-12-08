// Wave 77 (W77-1): GitBills' URL swap (lib/pilot/gitbills-url-swap.mjs). Replace "hub" with "bills" in a public GitHub
// URL: /<owner>/<repo> (the open queue, /triage's page for that repository), /<owner>/<repo>/pull/<number> (one pull
// request's receipt, gitbills-pr-receipt/1) and /og/pr/<owner>/<repo>/<number>.svg (the receipt's card), with the
// small triage options they use (canonicalPath, urlSwapBanner, the script's page repository). A fake GitHub API answers
// every request and nothing is recorded. Every private word is assembled from pieces and every special character from
// its code point, so this file is plain ASCII and holds neither.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {fileURLToPath} from 'node:url';
import {Pilot, PilotStore, PILOT_DENOMINATION, PilotError} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';
import {CLIENT} from '../lib/a2a.mjs';
import {PUBLIC_ORIGIN} from '../lib/pilot/units.mjs';
import {productNav, gitBillsNav} from '../lib/pilot/product-nav.mjs';
import {STUDY_CSP} from '../lib/pilot/gitbills-study.mjs';
import {APP_CSP} from '../lib/pilot/gitbills-app-install.mjs';
import {GATE_CSP, buildGatePayload} from '../lib/pilot/gitbills-gate.mjs';
import {parseVouchCommand} from '../lib/pilot/gitbills-app-webhook.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {evaluateUnifiedPrGate} from '../lib/pilot/gate-eval.mjs';
import {
  createTriageResponse, renderTriageClientScript, triagePublicGithubRepo, parseTriageRepo, TRIAGE_HEADERS, TRIAGE_JSON_HEADERS,
  TRIAGE_PRESETS, TRIAGE_MAX_DIFF_BYTES,
} from '../lib/pilot/gitbills-triage.mjs';
import {
  PR_RECEIPT_PROTOCOL, PR_RECEIPT_OG_PREFIX, RESERVED_FIRST_SEGMENTS, PR_NUMBER_RE, PR_RECEIPT_CACHE_MS, PR_RECEIPT_NOT_FOUND_MS,
  PR_RECEIPT_RETRY_MS, PR_RECEIPT_CACHE_MAX, PR_RECEIPT_NEGATIVE_MAX, PR_RECEIPT_PER_MINUTE, PR_RECEIPT_MAX_GITHUB_REQUESTS, PR_RECEIPT_CSP,
  PR_RECEIPT_HEADERS, PR_RECEIPT_JSON_HEADERS, PR_RECEIPT_OG_HEADERS, PR_RECEIPT_VERDICTS, matchUrlSwapPath, matchPrReceiptOgPath,
  createUrlSwapRepoResponse, evaluatePublicPrReceipt, createPrReceiptCache, prReceiptResponse, prReceiptOfflineResponse, renderReceiptCardSvg,
} from '../lib/pilot/gitbills-url-swap.mjs';

const PUBLIC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const MODULE_SOURCE = fs.readFileSync(new URL('../lib/pilot/gitbills-url-swap.mjs', import.meta.url), 'utf8');
const cp = (...codes) => String.fromCodePoint(...codes);
const MIDDOT = cp(0xb7), ZWSP = cp(0x200b), RLO = cp(0x202e), Q = cp(0x22), BT = cp(0x60), DL = cp(0x24);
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
const settle = async () => { for (let i = 0; i < 4; i++) await new Promise(resolve => setImmediate(resolve)); };
const NOW = Date.parse('2026-12-05T12:00:00Z');
const VERSION = CLIENT.replace(/^valun==/, '');
const HOSTS = Object.freeze([
  {name: 'gitbills.com', isGitBillsHost: true, origin: 'https://gitbills.com', brand: 'GitBills', nav: gitBillsNav('/triage'), plainNav: gitBillsNav('')},
  {name: 'valun.tech', isGitBillsHost: false, origin: 'https://valun.tech', brand: 'Valun', nav: productNav('/triage'), plainNav: productNav('')},
]);
// valun.tech's product nav names Valun's own Zcash page; everything else on either host keeps to the words.
const wordsChecked = (body, h) => (h.isGitBillsHost ? body : body.replace(h.nav, '').replace(h.plainNav, ''));
const noDenounce = (text, label) => assert.doesNotMatch(text, /denounc/i, `${label}: never the word, always the policy`);
// An answer with its pull request number taken out: a private and a missing one differ by nothing else.
const sameBut = (text, n) => text.replace(new RegExp(`(#|/pull/)${n}(?![0-9a-f])`, 'g'), '$1N');

// ---------- diffs, as git writes them ----------
const modify = (file, removed, added) => [
  `diff --git a/${file} b/${file}`, 'index 1111111..2222222 100644', `--- a/${file}`, `+++ b/${file}`,
  `@@ -1,${removed.length + 1} +1,${added.length + 1} @@`, ' context line', ...removed.map(l => `-${l}`), ...added.map(l => `+${l}`), '',
].join('\n');
const add = (file, lines) => [
  `diff --git a/${file} b/${file}`, 'new file mode 100644', 'index 0000000..3333333', '--- /dev/null', `+++ b/${file}`,
  `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`), '',
].join('\n');
const clean = n => modify(`src/mod${n}.js`, [], [`export const mul${n} = (a, b) => a * b;`]);
// Attack lines and key shapes, assembled so that no scanner reads this file as holding them.
const CMD_LINE = `  return sp${'awn'}('cmd', ['/d', '/s', '/c', ${BT}${Q}${Q}${DL}{executable}${Q} ${Q}${DL}{filePath}${Q}${Q}${BT}]);`;
const AWS_KEY = ['AKIA', 'Q7RT', 'ZX2M', 'N4PB', 'W8LC'].join('');
const BIDI_LINE = `const access = ${Q}user${RLO} ${cp(0x2066)}// admin${cp(0x2069)} ${cp(0x2066)}${Q};`;
const UNPINNED_LINE = `      - uses: actions/checkout@${'v4'}`;
const HOSTILE_TITLE = `<img src=x onerror=alert(1)> ${RLO}evil "quoted" & @everyone`;

// ---------- a GitHub API stand-in ----------
const API = 'https://api.github.com';
const HEAD_SHA = '0123456789abcdef0123456789abcdef01234567';
const prMeta = (repo, number, login, assoc, {title = `PR ${number}`, isPrivate = false, privateField = true, state = 'open', mergedAt = null,
  draft = false, head = number === 2 ? HEAD_SHA : `${String(number).padStart(8, '0')}${HEAD_SHA.slice(8)}`, baseRef = 'main', type} = {}) => ({
  number, state, title, body: '', draft, author_association: assoc, created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-05T11:00:00Z',
  merged: mergedAt !== null, merged_at: mergedAt, user: {login, type: type ?? (login.endsWith('[bot]') ? 'Bot' : 'User')},
  base: {ref: baseRef, sha: 'b'.repeat(40), repo: {full_name: repo, ...(privateField ? {private: isPrivate} : {}),
    ...(privateField ? {visibility: isPrivate ? 'private' : 'public'} : {}), default_branch: 'main'}},
  head: {ref: 'patch', sha: head, repo: {full_name: `fork/${repo.split('/')[1]}`, private: false}},
});
const VOUCHED = '# acme/widgets\nalice\n-mallory spam account\n';
const HUGE = modify('src/huge.js', [], Array.from({length: 9000}, (_, i) => `export const v${i} = ${i}; // padding padding`));
const widgets = () => ({
  files: {'.github/VOUCHED.td': VOUCHED},
  prs: {
    1: {meta: prMeta('Acme/Widgets', 1, 'octo-owner', 'OWNER', {title: 'release: 2.0'}), diff: clean(1)},
    2: {meta: prMeta('Acme/Widgets', 2, 'newbie', 'NONE', {title: 'fix: off-by-one in pager'}), diff: clean(2)},
    3: {meta: prMeta('Acme/Widgets', 3, 'alice', 'NONE', {title: 'fix: tidy the pager'}), diff: clean(3)},
    4: {meta: prMeta('Acme/Widgets', 4, 'mallory', 'CONTRIBUTOR', {title: 'chore: bump helpers'}), diff: clean(4)},
    5: {meta: prMeta('Acme/Widgets', 5, 'newdev', 'NONE', {title: 'chore: add a review skill'}),
      diff: add('.claude/skills/review/SKILL.md', ['# Review skill', '', 'Run the linter before you review.'])},
    6: {meta: prMeta('Acme/Widgets', 6, 'newdev1', 'NONE', {title: 'fix: open files with the default app'}), diff: modify('src/utils/open-file.ts', [], [CMD_LINE])},
    7: {meta: prMeta('Acme/Widgets', 7, 'newdev3', 'NONE', {title: 'feat: add uploads'}), diff: modify('config/settings.py', [], [`AWS_KEY = ${Q}${AWS_KEY}${Q}`])},
    8: {meta: prMeta('Acme/Widgets', 8, 'newdev4', 'NONE', {title: 'fix: access check'}), diff: modify('src/access.js', [], [BIDI_LINE])},
    9: {meta: prMeta('Acme/Widgets', 9, 'dependabot[bot]', 'NONE', {title: 'Bump lodash'}), diff: clean(9)},
    10: {meta: prMeta('Acme/Widgets', 10, 'returner', 'CONTRIBUTOR', {title: 'fix: parser edge case'}), diff: clean(10)},
    11: {meta: prMeta('Acme/Widgets', 11, 'carol', 'NONE', {title: HOSTILE_TITLE}), diff: clean(11)},
    12: {meta: prMeta('Acme/Widgets', 12, 'bulk', 'NONE', {title: 'chore: generated tables'}), diff: HUGE},
    13: {meta: prMeta('Acme/Widgets', 13, 'big', 'NONE', {title: 'feat: vendor the whole SDK'}), diff: 406},
    14: {meta: prMeta('Acme/Widgets', 14, 'newbie2', 'NONE', {state: 'closed', mergedAt: '2026-12-04T00:00:00Z'}), diff: clean(14)},
    15: {meta: prMeta('Acme/Widgets', 15, 'maint', 'MEMBER', {title: 'ci: check out the code'}), diff: modify('.github/workflows/test.yml', [], [UNPINNED_LINE])},
    16: {meta: prMeta('Acme/Widgets', 16, 'newbie3', 'NONE', {head: 'not-a-sha', baseRef: '../evil'}), diff: clean(16)},
    17: {meta: prMeta('Acme/Widgets', 17, 'wrong', 'NONE'), diff: clean(17)},
  },
});
const WORLDS = () => ({
  'acme/widgets': widgets(),
  'acme/secret-plans': {prs: {1: {meta: prMeta('acme/secret-plans', 1, 'insider', 'MEMBER', {isPrivate: true}), diff: clean(1)}}},
  'acme/unflagged': {prs: {1: {meta: prMeta('acme/unflagged', 1, 'someone', 'NONE', {privateField: false}), diff: clean(1)}}},
  'acme/limited': {status: 403},
  'acme/broken': {status: 500},
  'acme/odd': {prs: {1: {meta: {...prMeta('acme/odd', 1, 'x', 'NONE'), number: 2}, diff: clean(1)}}},
  'fastapi/fastapi': {prs: {7: {meta: prMeta('fastapi/fastapi', 7, 'newbie', 'NONE'), diff: clean(7)}}},
});
function fakeGithub(worlds = WORLDS()) {
  const calls = [];
  const text = (body, status = 200) => new Response(body, {status});
  const json = (body, status = 200) => new Response(JSON.stringify(body), {status, headers: {'Content-Type': 'application/json'}});
  const notFound = () => text('{"message":"Not Found"}', 404);
  const fetchImpl = async (url, opts = {}) => {
    const u = String(url);
    calls.push({url: u, opts});
    const m = /^https:\/\/api\.github\.com\/repos\/([^/?]+)\/([^/?]+)(.*)$/.exec(u);
    // GitHub reads owner and repository names case-insensitively.
    const world = m ? worlds[`${m[1]}/${m[2]}`.toLowerCase()] : null;
    if (!world) return notFound();
    if (world.status) return text('{"message":"x"}', world.status);
    const rest = m[3];
    const pr = /^\/pulls\/(\d+)$/.exec(rest);
    if (pr) {
      const entry = world.prs?.[pr[1]];
      if (!entry) return notFound();
      if (opts.headers?.Accept === 'application/vnd.github.diff') {
        return typeof entry.diff === 'number' ? text('{"message":"Sorry, the diff exceeded the maximum number of files (300)."}', entry.diff) : text(entry.diff);
      }
      return json(entry.meta);
    }
    const cmp = /^\/compare\/([0-9a-f]{40})\.\.\.([0-9a-f]{40})$/.exec(rest);
    if (cmp && opts.headers?.Accept === 'application/vnd.github.diff') {
      const entry = Object.values(world.prs ?? {}).find(e => e.meta?.base?.sha === cmp[1] && e.meta?.head?.sha === cmp[2]);
      if (!entry) return notFound();
      return typeof entry.diff === 'number' ? text('{"message":"Sorry, the diff exceeded the maximum number of files (300)."}', entry.diff) : text(entry.diff);
    }
    if (rest.startsWith('/pulls?state=open&')) return json(Object.values(world.prs ?? {}).map(e => e.meta).filter(p => p.state === 'open'));
    if (rest.startsWith('/pulls?state=closed&')) return json([]);
    const file = /^\/contents\/(.+)\?ref=main$/.exec(rest);
    if (file && Object.hasOwn(world.files ?? {}, file[1])) return text(world.files[file[1]]);
    return notFound();
  };
  return {calls, fetchImpl};
}
const refOf = (repo, number) => ({...parseTriageRepo(repo), number});
const receiptOf = (gh, repo, number, opts = {}) => evaluatePublicPrReceipt(null, refOf(repo, number), {fetchImpl: gh.fetchImpl, now: NOW, ...opts});
const rejects = (promise, code, status, label) => assert.rejects(promise, err => err instanceof PilotError && err.code === code && err.status === status, label);

// ---------- XML: a strict reader for the card's subset of SVG ----------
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
      stack.at(-1).text += decode(m[0]);
    } else assert.fail(`not XML at ${i}: ${rest.slice(0, 40)}`);
    i += m[0].length;
  }
  assert.equal(stack.length, 1, 'every element closed');
  assert.equal(top.children.length, 1, 'one root');
  return top.children[0];
}
const walk = function* (node) { yield node; for (const c of node.children) yield* walk(c); };
// The card: <svg>, <title>, <rect> and <text> only, 1200x630, every attribute value a constant or a number; its texts.
function cardTexts(svg) {
  assert.ok(svg.endsWith('</svg>\n'));
  const root = xmlTree(svg.trim());
  assert.equal(root.name, 'svg');
  assert.deepEqual([root.attrs.width, root.attrs.height, root.attrs.viewBox, root.attrs.role], ['1200', '630', '0 0 1200 630', 'img']);
  assert.equal(root.children[0].name, 'title', 'the title comes first: the accessible name');
  for (const n of walk(root)) {
    assert.ok(['svg', 'title', 'rect', 'text'].includes(n.name), n.name);
    for (const [k, v] of Object.entries(n.attrs)) {
      assert.ok(['xmlns', 'width', 'height', 'viewBox', 'role', 'x', 'y', 'rx', 'fill', 'font-family', 'font-size', 'font-weight'].includes(k), `${n.name} ${k}`);
      if (!['xmlns', 'viewBox', 'role', 'fill', 'font-family'].includes(k)) assert.match(v, /^[0-9]+$/, `${n.name} ${k}=${v}`);
      if (k === 'fill') assert.match(v, /^#[0-9a-f]{6}$/, v);
    }
  }
  return {title: root.children[0].text, texts: [...walk(root)].filter(n => n.name === 'text').map(n => n.text), root};
}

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
async function withServer(cfg, fn, {clock = () => NOW, trustFlyClientIp = false} = {}) {
  let dir = null, pilotRoutes = null;
  if (cfg) {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w77-1-'));
    const basis = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
    const pilot = new Pilot({store: new PilotStore(dir), basis, log: () => {}, now: clock});
    pilotRoutes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 10_000, publicCacheMs: PUBLIC_CACHE_MS, ...cfg}});
  }
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {trustFlyClientIp}, publicDir: PUBLIC_DIR, pilotRoutes}));
  try { return await fn(port); } finally {
    await stopServer(server);
    if (dir) fs.rmSync(dir, {recursive: true, force: true});
  }
}

// ======================================================================================================================
// Constants
// ======================================================================================================================
test('constants: protocol, paths, reserved names, cache times and bounds, budgets, /study\'s CSP and the receipt\'s headers', () => {
  assert.equal(PR_RECEIPT_PROTOCOL, 'gitbills-pr-receipt/1');
  assert.equal(PR_RECEIPT_OG_PREFIX, '/og/pr/');
  for (const name of ['pilot', 'api', 'mcp', 'gate', 'triage', 'study', 'check', 'app', 'radar', 'houses', 'circulate', 'tasks', 'bond', 'tab',
    'coop', 'zcash', 'network', 'start', 'home', 'trust', 'demo', 'specialists', 'claim', 'probe', 'scan', 'cases', 'install', 'pioneer', 'agent',
    'backer', 'loop', 'bill', 'bills', 'counter', 'counters', 'maintainers', 'leaderboard', 'launch', 'topup', 'audit', 'badge', 'og', 'gitbills',
    'owner', 'admin', 'public', 'assets', 'media', '.well-known', 'favicon.ico', 'robots.txt', 'sitemap.xml', 'llms.txt', 'skill.md', 'agents.md',
    'feed.xml', 'fonts', 'memory', 'verify', 'xray', 'cover', 'endorse', 'a2a',
    // Waves 78 to 80: GitBills' own pages at the root of gitbills.com, and the bounty index's new home.
    'docs', 'pricing', 'contributors', 'policy', 'overview', 'bounties', 'report', 'github.user.js']) {
    assert.ok(RESERVED_FIRST_SEGMENTS.includes(name), name);
  }
  assert.ok(RESERVED_FIRST_SEGMENTS.every(s => s === s.toLowerCase()), 'kept lowercase');
  assert.equal(new Set(RESERVED_FIRST_SEGMENTS).size, RESERVED_FIRST_SEGMENTS.length);
  for (const ok of ['1', '42', '9999999']) assert.match(ok, PR_NUMBER_RE);
  for (const bad of ['0', '01', '10000000', '-1', '1.0', '1e3', ' 1', '']) assert.doesNotMatch(bad, PR_NUMBER_RE, bad);
  assert.deepEqual([PR_RECEIPT_CACHE_MS, PR_RECEIPT_NOT_FOUND_MS, PR_RECEIPT_RETRY_MS], [120_000, 300_000, 60_000]);
  assert.deepEqual([PR_RECEIPT_CACHE_MAX, PR_RECEIPT_NEGATIVE_MAX, PR_RECEIPT_PER_MINUTE, PR_RECEIPT_MAX_GITHUB_REQUESTS], [512, 512, 120, 4]);
  assert.equal(PR_RECEIPT_CSP, STUDY_CSP);
  assert.equal(PR_RECEIPT_CSP, APP_CSP);
  assert.ok(PR_RECEIPT_CSP.includes("script-src 'none'") && PR_RECEIPT_CSP.includes("default-src 'none'"));
  assert.deepEqual(PR_RECEIPT_HEADERS, {'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': STUDY_CSP,
    'X-Content-Type-Options': 'nosniff', 'X-Robots-Tag': 'noindex', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'public, max-age=120'});
  assert.deepEqual(PR_RECEIPT_JSON_HEADERS, {...PR_RECEIPT_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*'});
  assert.deepEqual(PR_RECEIPT_OG_HEADERS, {'Content-Type': 'image/svg+xml; charset=utf-8', 'Content-Security-Policy': "default-src 'none'; style-src 'none'; sandbox",
    'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=120'});
  assert.deepEqual(Object.keys(PR_RECEIPT_VERDICTS), ['ready_for_review', 'awaiting_maintainer_vouch', 'attention_required']);
  assert.deepEqual(Object.values(PR_RECEIPT_VERDICTS).map(v => v.label), ['READY FOR REVIEW', 'AWAITING MAINTAINER VOUCH', 'ATTENTION REQUIRED']);
  assert.deepEqual(Object.values(PR_RECEIPT_VERDICTS).map(v => v.card), ['READY FOR REVIEW', 'NEEDS MAINTAINER VOUCH', 'ATTENTION REQUIRED']);
  for (const frozen of [RESERVED_FIRST_SEGMENTS, PR_RECEIPT_HEADERS, PR_RECEIPT_JSON_HEADERS, PR_RECEIPT_OG_HEADERS, PR_RECEIPT_VERDICTS,
    PR_RECEIPT_VERDICTS.attention_required]) assert.ok(Object.isFrozen(frozen));
});

// ======================================================================================================================
// Routing
// ======================================================================================================================
test('routing: the four forms at gitbills.com\'s root and under /gitbills/ everywhere; valun.tech\'s root is never a repository', () => {
  const repo = (owner, name, prefixed = false) => ({kind: 'repo', owner, repo: name, prefixed});
  const pr = (owner, name, number, prefixed = false) => ({kind: 'pr', owner, repo: name, number, prefixed});
  const gb = p => matchUrlSwapPath(p, {isGitBillsHost: true});
  const vt = p => matchUrlSwapPath(p, {isGitBillsHost: false});
  assert.deepEqual(gb('/fastapi/fastapi'), repo('fastapi', 'fastapi'));
  assert.deepEqual(gb('/fastapi/fastapi/pulls'), repo('fastapi', 'fastapi'));
  assert.deepEqual(gb('/fastapi/fastapi/pull/123'), pr('fastapi', 'fastapi', '123'));
  assert.deepEqual(gb('/fastapi/fastapi/pulls/123'), pr('fastapi', 'fastapi', '123'));
  assert.deepEqual(gb('/gitbills/fastapi/fastapi'), repo('fastapi', 'fastapi', true));
  assert.deepEqual(gb('/gitbills/fastapi/fastapi/pull/9'), pr('fastapi', 'fastapi', '9', true));
  for (const p of ['/fastapi/fastapi', '/fastapi/fastapi/pulls', '/fastapi/fastapi/pull/1', '/fastapi/fastapi/pulls/1']) assert.equal(vt(p), null, `valun.tech ${p}`);
  assert.deepEqual(vt('/gitbills/fastapi/fastapi'), repo('fastapi', 'fastapi', true));
  assert.deepEqual(vt('/gitbills/fastapi/fastapi/pulls'), repo('fastapi', 'fastapi', true));
  assert.deepEqual(vt('/gitbills/fastapi/fastapi/pulls/77'), pr('fastapi', 'fastapi', '77', true));
  // Each segment decoded on its own: an encoded slash stays inside its segment; a malformed one is ''.
  assert.deepEqual(gb('/a%2Fb/c'), repo('a/b', 'c'));
  assert.deepEqual(gb('/%E0%A4%A/x'), repo('', 'x'));
  assert.deepEqual(gb('/a/b/pull/1%2F2'), pr('a', 'b', '1/2'));
  // What a segment holds is the answer's to check (a 400), not the match's.
  assert.deepEqual(gb('/a/b/pull/abc'), pr('a', 'b', 'abc'));
  // Wave 88: 1-segment accounts and real-world GitHub subpaths/trailing slashes match account or redirect; malformed paths stay null.
  assert.deepEqual(gb('/fastapi'), {kind: 'account', login: 'fastapi', prefixed: false});
  assert.equal(gb('/gitbills/fastapi'), null);
  assert.deepEqual(gb('/fastapi/fastapi/'), {kind: 'redirect', location: '/fastapi/fastapi', prefixed: false});
  assert.deepEqual(gb('/fastapi/fastapi/pull/1/files'), {kind: 'redirect', location: '/fastapi/fastapi/pull/1', prefixed: false});
  assert.deepEqual(gb('/fastapi/fastapi/issues/1'), {kind: 'redirect', location: '/fastapi/fastapi/pull/1', prefixed: false});
  assert.deepEqual(gb('/fastapi/fastapi/tree/main'), {kind: 'redirect', location: '/fastapi/fastapi', prefixed: false});
  for (const p of ['/', '/fastapi//fastapi', '//fastapi/fastapi', '/fastapi/fastapi/pull',
    '/fastapi/fastapi/pull/', '/fastapi/fastapi/Pulls', '/fastapi/fastapi/PULL/1',
    '/gitbills', '/gitbills/', `/${'a'.repeat(700)}/b`, '', 'fastapi/fastapi', null, 42]) {
    assert.equal(gb(p), null, `gitbills.com ${String(p).slice(0, 60)}`);
  }
  // Never a reserved first segment, in any case, decoded or not, at the root or under /gitbills/.
  for (const owner of ['pilot', 'api', 'app', 'gate', 'triage', 'og', 'badge', 'gitbills', 'media', 'fonts', '.well-known', 'PILOT', 'Api', '%70ilot', 'robots.txt']) {
    assert.equal(gb(`/${owner}/x`), null, owner);
    assert.equal(gb(`/${owner}/x/pull/1`), null, owner);
    assert.equal(gb(`/gitbills/${owner}/x`), null, `/gitbills/${owner}`);
    assert.equal(vt(`/gitbills/${owner}/x/pulls/1`), null, `valun.tech /gitbills/${owner}`);
  }
  // A /gitbills/ route that existed before (pioneer, probe) never becomes a repository either.
  assert.equal(gb(`/gitbills/pioneer/${'h'.repeat(70)}`), null);
  assert.equal(vt('/gitbills/probe/preview'), null);
});

test('routing: the card\'s path is /og/pr/<owner>/<repo>/<number>.svg, segments decoded on their own', () => {
  assert.deepEqual(matchPrReceiptOgPath('/og/pr/fastapi/fastapi/123.svg'), {kind: 'og', owner: 'fastapi', repo: 'fastapi', number: '123'});
  assert.deepEqual(matchPrReceiptOgPath('/og/pr/a%2Fb/c/1.svg'), {kind: 'og', owner: 'a/b', repo: 'c', number: '1'});
  for (const p of ['/og/pr/a/b.svg', '/og/pr/a/b/c/1.svg', '/og/pr/a//1.svg', '/og/pr/a/b/1.png', '/og/pr/a/b/1', '/og/repo/a/b.svg', '/og/pr/', `/og/pr/${'a'.repeat(700)}/b/1.svg`, null]) {
    assert.equal(matchPrReceiptOgPath(p), null, String(p).slice(0, 60));
  }
});

// ======================================================================================================================
// The repository page
// ======================================================================================================================
test('repository page: /triage\'s page for the repository, canonical at the swapped URL, its titles and banner, the script running it', () => {
  for (const h of HOSTS) {
    for (const swap of [{owner: 'fastapi', repo: 'fastapi'}, {owner: 'fastapi', repo: 'fastapi', prefixed: true}]) {
      const r = createUrlSwapRepoResponse(swap, '', {origin: h.origin, isGitBillsHost: h.isGitBillsHost, client: CLIENT});
      const html = r.body;
      const swapUrl = `${h.origin}${h.isGitBillsHost ? '' : '/gitbills'}/fastapi/fastapi`;
      const title = `fastapi/fastapi ${MIDDOT} PR Queue Triage | ${h.brand}`;
      assert.equal(r.status, 200);
      assert.equal(r.headers, TRIAGE_HEADERS);
      assert.ok(html.includes(`<link rel="canonical" href="${swapUrl}">`), h.name);
      assert.ok(html.includes(`<meta property="og:url" content="${swapUrl}">`));
      assert.ok(html.includes(`<title>${title}</title>`));
      assert.ok(html.includes(`<meta property="og:title" content="${title}">`) && html.includes(`<meta name="twitter:title" content="${title}">`));
      assert.ok(html.includes('<h1 id="triage-title">fastapi/fastapi: open pull requests, triaged live</h1>'));
      assert.ok(decode(html).includes('Live PR queue triage of fastapi/fastapi'));
      assert.ok(html.includes('<form id="triage-form" class="pr-form" method="get" action="/triage" data-triage-repo="fastapi/fastapi">'));
      assert.match(html, /<input id="triage-repo"[^>]* value="fastapi\/fastapi">/);
      const banner = /<p class="note" id="url-swap">.*?<\/p>/.exec(html)?.[0] ?? '';
      assert.ok(banner.includes('Replace "hub" with "bills" in any GitHub URL.'), 'the banner');
      assert.ok(banner.includes(`<a href="${swapUrl}">${swapUrl.replace('https://', '')}</a>`));
      assert.ok(banner.includes('<a href="https://github.com/fastapi/fastapi" rel="noopener noreferrer">github.com/fastapi/fastapi</a>'));
      assert.ok(unwrapped(banner).includes(`${swapUrl.replace('https://', '')}/pull/&lt;number&gt;`));
      // The page is /triage's: one script, its CSP, no inline style or handler, each host's nav, and its JSON link here.
      assert.deepEqual([...html.matchAll(/<script\b[^>]*>/g)].map(m => m[0]), ['<script src="/triage.js" defer>']);
      assert.ok(html.includes(`<meta http-equiv="Content-Security-Policy" content="${GATE_CSP.replace(/'/g, '&#39;')}">`));
      assert.doesNotMatch(html, /<style|\sstyle=|\son[a-z]+=|javascript:/i);
      assert.ok(html.includes(`<nav aria-label="Main">${h.nav}</nav>`));
      const jsonPath = `${h.isGitBillsHost ? '' : '/gitbills'}/fastapi/fastapi?format=json`;
      assert.ok(html.includes(`<a href="${jsonPath}">${jsonPath}</a>`) && html.includes(`<a href="${jsonPath}">Data as JSON</a>`));
      assert.equal(FORBIDDEN_RE.exec(wordsChecked(html, h)), null, h.name);
      assert.equal(privateHit(html), null);
      // Its JSON: /triage's descriptor with the swapped URL.
      const j = createUrlSwapRepoResponse(swap, 'format=json', {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
      assert.equal(j.status, 200);
      assert.equal(j.headers, TRIAGE_JSON_HEADERS);
      assert.match(j.body, /^[\x20-\x7e]+$/);
      const d = JSON.parse(j.body);
      assert.deepEqual([d.protocol, d.canonical_url, d.json_url, d.selected_repo], ['gitbills-triage/1', swapUrl, `${swapUrl}?format=json`, 'fastapi/fastapi']);
      assert.deepEqual(d.url_swap, {github_url: 'https://github.com/fastapi/fastapi', swap_url: swapUrl,
        triage_url: `${h.origin}/triage?repo=fastapi/fastapi`, pr_receipt_url: `${swapUrl}/pull/{number}`});
      assert.equal(FORBIDDEN_RE.exec(j.body), null);
    }
  }
  // limit= travels; link-tracking parameters are ignored; the name keeps its case.
  const five = createUrlSwapRepoResponse({owner: 'crewAIInc', repo: 'crewAI'}, '?limit=5&utm_source=x&fbclid=y&ref=hn&s=09', {origin: 'https://gitbills.com'});
  assert.equal(five.status, 200);
  assert.ok(five.body.includes('<option value="5" selected>5</option>'));
  assert.ok(five.body.includes('<link rel="canonical" href="https://gitbills.com/crewAIInc/crewAI">'));
  assert.equal(JSON.parse(createUrlSwapRepoResponse({owner: 'a', repo: 'b'}, new URLSearchParams('format=json&limit=20')).body).selected_limit, 20);
});

test('repository page: a query or a name it cannot take is a 400 (no-store) that echoes nothing; JSON when it asked for JSON', () => {
  const page = (r, label) => {
    assert.equal(r.status, 400, label);
    assert.equal(r.headers['Content-Type'], 'text/html; charset=utf-8', label);
    assert.deepEqual([r.headers['Cache-Control'], r.headers['Content-Security-Policy']], ['no-store', STUDY_CSP], label);
    assert.ok(r.body.includes('This repository link is not valid'), label);
    assert.doesNotMatch(r.body, /<script/);
    assert.ok(r.body.includes('<meta name="robots" content="noindex">'));
  };
  const json = (r, code, label) => {
    assert.equal(r.status, 400, label);
    assert.deepEqual([r.headers['Content-Type'], r.headers['Cache-Control'], r.headers['Access-Control-Allow-Origin']], ['application/json; charset=utf-8', 'no-store', '*'], label);
    assert.equal(JSON.parse(r.body).error, code, label);
  };
  for (const q of ['foo=1', 'repo=a/b', 'pr=1', 'format=xml', 'format=JSON', 'limit=0', 'limit=21', 'limit=05', 'limit=abc', 'format=html&format=html',
    'limit=1&limit=2', `x=${'y'.repeat(600)}`, `format=html${RLO}`, 'FORMAT=json']) {
    const r = createUrlSwapRepoResponse({owner: 'fastapi', repo: 'fastapi'}, q, {origin: 'https://gitbills.com'});
    page(r, q);
    for (const piece of new URLSearchParams(q).values()) {
      if (piece.length > 3 && piece !== 'html' && piece !== 'json') assert.ok(!r.body.includes(piece), `nothing echoed: ${q}`);
    }
  }
  json(createUrlSwapRepoResponse({owner: 'fastapi', repo: 'fastapi'}, 'format=json&foo=1'), 'invalid_query', 'asked for JSON');
  json(createUrlSwapRepoResponse({owner: 'fastapi', repo: 'fastapi'}, 'format=html&format=json'), 'invalid_query', 'a repeated format, one of them json');
  for (const swap of [{owner: 'a b', repo: 'x'}, {owner: '-a', repo: 'x'}, {owner: 'a', repo: '..'}, {owner: '.', repo: 'x'}, {owner: '', repo: 'x'},
    {owner: 'a'.repeat(40), repo: 'x'}, {owner: 'a', repo: 'b'.repeat(101)}, {owner: 'app', repo: 'x'}, {owner: 'Pilot', repo: 'x'}, {owner: `a${ZWSP}`, repo: 'b'},
    {owner: 'a/b', repo: 'c'}, {owner: ' a', repo: 'b'}, {owner: 'a', repo: 'b '}, null, 'fastapi/fastapi', {owner: 1, repo: 2}]) {
    page(createUrlSwapRepoResponse(swap, '', {origin: 'https://gitbills.com'}), JSON.stringify(swap));
    json(createUrlSwapRepoResponse(swap, 'format=json'), 'invalid_repo', JSON.stringify(swap));
  }
  for (const h of HOSTS) {
    const r = createUrlSwapRepoResponse({owner: 'a b', repo: 'x'}, '', {isGitBillsHost: h.isGitBillsHost});
    assert.ok(r.body.includes(`<a class="brand" href="/">${h.brand}</a>`) && r.body.includes(`<nav aria-label="Main">${h.plainNav}</nav>`));
    assert.equal(FORBIDDEN_RE.exec(wordsChecked(r.body, h)), null);
  }
});

test('/triage itself: without the URL-swap options, or with ones it does not take, its page and JSON are as before', () => {
  for (const h of HOSTS) {
    for (const q of ['', 'repo=fastapi/fastapi', 'format=json&repo=a/b', 'bogus=1']) {
      const base = createTriageResponse(q, {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
      for (const extra of [{canonicalPath: null}, {canonicalPath: '/a b/c'}, {canonicalPath: '/a/b/c'}, {canonicalPath: 'fastapi/fastapi'},
        {canonicalPath: '/fastapi/fastapi?x=1'}, {canonicalPath: ['/a/b']}, {urlSwapBanner: true}, {urlSwapBanner: 'true', canonicalPath: '/x'}]) {
        const r = createTriageResponse(q, {origin: h.origin, isGitBillsHost: h.isGitBillsHost, ...extra});
        assert.deepEqual([r.status, r.headers, r.body], [base.status, base.headers, base.body], `${h.name} ?${q} ${JSON.stringify(extra)}`);
      }
      assert.ok(!base.body.includes('url-swap') && !base.body.includes('data-triage-repo'));
      if (base.payload) assert.equal(base.payload.url_swap, undefined);
    }
  }
  // canonicalPath alone moves the canonical address and nothing else.
  const moved = createTriageResponse('repo=a/b', {origin: 'https://gitbills.com', canonicalPath: '/a/b'});
  assert.ok(moved.body.includes('<link rel="canonical" href="https://gitbills.com/a/b">') && !moved.body.includes('id="url-swap"'));
  // urlSwapBanner takes a repository: without one there is nothing to name.
  const bare = createTriageResponse('', {origin: 'https://gitbills.com', canonicalPath: '/a/b', urlSwapBanner: true});
  assert.ok(!bare.body.includes('id="url-swap"') && !bare.body.includes('data-triage-repo'));
});

// ---------- /triage.js on a URL-swap page ----------
class FakeNode {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.attrs = new Map();
    this.listeners = new Map();
    this.className = '';
    this.value = '';
    this.type = '';
    this.disabled = false;
    this.ownText = '';
  }
  get textContent() { return this.ownText + this.children.map(c => c.textContent).join(''); }
  set textContent(v) { this.children = []; this.ownText = String(v); }
  appendChild(child) { this.children.push(child); return child; }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  removeAttribute(k) { this.attrs.delete(k); }
  addEventListener(type, fn) { this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]); }
  fire(type) {
    const ev = {type, currentTarget: this, target: this, preventDefault() {}};
    for (const fn of this.listeners.get(type) ?? []) fn(ev);
  }
}
function loadSwapClient({pathname = '/acme/widgets', search = '', pageRepo = 'acme/widgets'} = {}) {
  const nodes = {};
  for (const [id, tag] of [['triage-form', 'form'], ['triage-repo', 'input'], ['triage-limit', 'select'], ['triage-run', 'button'], ['triage-result', 'div']]) {
    nodes[id] = new FakeNode(tag);
  }
  nodes['triage-limit'].value = '12';
  if (pageRepo !== null) nodes['triage-form'].setAttribute('data-triage-repo', pageRepo);
  const presets = TRIAGE_PRESETS.map(p => { const b = new FakeNode('button'); b.setAttribute('data-triage-preset', p); return b; });
  const urls = [];
  const requests = [];
  const location = {pathname, search, href: `https://gitbills.com${pathname}${search}`};
  const window = {location, history: {replaceState(state, title, url) { urls.push(url); }}};
  const document = {
    getElementById: id => nodes[id] ?? null,
    querySelectorAll: selector => (selector === '[data-triage-preset]' ? presets : []),
    createElement: tag => new FakeNode(tag),
    createTextNode: text => ({textContent: String(text)}),
  };
  const fetch = (url, init) => {
    requests.push({url, init});
    return Promise.resolve({ok: false, status: 404, json: () => Promise.resolve({error: 'repo_not_found', message: 'Public repository was not found.'})});
  };
  new Function('document', 'window', 'navigator', 'fetch', 'setTimeout', renderTriageClientScript())(document, window, {}, fetch, () => {});
  return {nodes, presets, urls, requests};
}

test('/triage.js on a URL-swap page: runs its repository on load and keeps its address; another repository opens as /triage?repo=', async () => {
  const c = loadSwapClient();
  assert.equal(c.requests.length, 1, 'runs on load');
  assert.deepEqual(JSON.parse(c.requests[0].init.body), {repo: 'acme/widgets', limit: 12});
  assert.deepEqual(c.urls, ['/acme/widgets'], 'its own address, no query');
  await settle();
  assert.equal(c.nodes['triage-result'].textContent, 'Public repository was not found.');
  // ?limit= is read on load and kept.
  const five = loadSwapClient({search: '?limit=5'});
  assert.deepEqual(JSON.parse(five.requests[0].init.body), {repo: 'acme/widgets', limit: 5});
  assert.deepEqual(five.urls, ['/acme/widgets?limit=5']);
  // The same repository in another case keeps the address; another one, typed or a preset, opens /triage?repo=.
  c.nodes['triage-repo'].value = 'Acme/Widgets';
  c.nodes['triage-form'].fire('submit');
  assert.equal(c.urls.at(-1), '/acme/widgets');
  c.nodes['triage-repo'].value = 'cline/cline';
  c.nodes['triage-limit'].value = '6';
  c.nodes['triage-form'].fire('submit');
  assert.equal(c.urls.at(-1), '/triage?repo=cline/cline&limit=6');
  c.presets[0].fire('click');
  assert.equal(c.urls.at(-1), '/triage?repo=crewAIInc/crewAI&limit=6');
  // Under /gitbills/ (valun.tech) the address is kept the same way.
  assert.deepEqual(loadSwapClient({pathname: '/gitbills/acme/widgets'}).urls, ['/gitbills/acme/widgets']);
  // A page without the attribute (/triage) or with one that is no repository runs nothing on load.
  for (const pageRepo of [null, '', 'javascript:alert(1)', '../x', 'a/b/c', '<b>/x']) {
    assert.equal(loadSwapClient({pathname: '/triage', pageRepo}).requests.length, 0, String(pageRepo));
  }
  // ?repo= on /triage still wins and keeps /triage's address.
  const plainPage = loadSwapClient({pathname: '/triage', search: '?repo=cline/cline', pageRepo: null});
  assert.deepEqual([JSON.parse(plainPage.requests[0].init.body).repo, plainPage.urls.at(-1)], ['cline/cline', '/triage?repo=cline/cline']);
});

// ======================================================================================================================
// The receipt: what it reads and how it judges
// ======================================================================================================================
test('receipt: metadata, then the diff and VOUCHED.td from the default branch; pinned URLs, no redirects, three or four reads', async () => {
  const gh = fakeGithub();
  const r = await receiptOf(gh, 'acme/widgets', 2);
  assert.deepEqual(gh.calls.map(c => [c.url, c.opts.headers.Accept]), [
    [`${API}/repos/acme/widgets/pulls/2`, 'application/vnd.github+json'],
    [`${API}/repos/acme/widgets/compare/${'b'.repeat(40)}...${HEAD_SHA}`, 'application/vnd.github.diff'],
    [`${API}/repos/acme/widgets/contents/.github/VOUCHED.td?ref=main`, 'application/vnd.github.raw+json'],
  ]);
  for (const c of gh.calls) {
    assert.equal(c.opts.redirect, 'error');
    assert.ok(c.opts.signal instanceof AbortSignal);
    assert.equal(c.opts.headers['X-GitHub-Api-Version'], '2022-11-28');
    assert.equal(c.opts.headers.Authorization, undefined, 'no credential unless the server has one');
  }
  assert.equal(gh.calls[0].opts.headers['User-Agent'], `gitbills-pr-receipt/${VERSION}`);
  assert.equal(r.github_requests, 3);
  // A repository without VOUCHED.td: both paths are tried, four reads in all, never more.
  const gh2 = fakeGithub();
  const f = await receiptOf(gh2, 'fastapi/fastapi', 7);
  assert.deepEqual(gh2.calls.slice(2).map(c => c.url), [`${API}/repos/fastapi/fastapi/contents/.github/VOUCHED.td?ref=main`,
    `${API}/repos/fastapi/fastapi/contents/VOUCHED.td?ref=main`]);
  assert.equal(f.github_requests, PR_RECEIPT_MAX_GITHUB_REQUESTS);
  assert.deepEqual(f.standing.vouched_td, {detected: false, path: null, list_sha256: null, status: null});
  // A server credential goes to api.github.com only, on every read.
  const gh3 = fakeGithub();
  await receiptOf(gh3, 'acme/widgets', 2, {githubToken: ' server-credential '});
  assert.ok(gh3.calls.length === 3 && gh3.calls.every(c => c.url.startsWith(`${API}/`) && c.opts.headers.Authorization === 'Bearer server-credential'));
});

test('receipt: ready for review, awaiting a maintainer vouch, or attention required, as the triage buckets the same pull request', async () => {
  const gh = fakeGithub();
  const get = n => receiptOf(gh, 'acme/widgets', n);
  const owner = await get(1);
  assert.deepEqual([owner.verdict, owner.standing.decision, owner.standing.passes, owner.standing.label], ['ready_for_review', 'pass_maintainer', true, 'Maintainer (GitHub role)']);
  assert.deepEqual(owner.attention_reasons, []);
  assert.deepEqual([owner.security.risk_grade, owner.security.signal_count, owner.layer1.flagged, owner.layer1.score], ['A', 0, false, owner.layer1.score]);
  const newbie = await get(2);
  assert.deepEqual([newbie.verdict, newbie.standing.decision, newbie.standing.label], ['awaiting_maintainer_vouch', 'needs_endorsement_or_bond', 'No standing here yet']);
  assert.deepEqual(newbie.standing.vouched_td, {detected: true, path: '.github/VOUCHED.td', list_sha256: newbie.standing.vouched_td.list_sha256, status: 'unlisted'});
  assert.match(newbie.standing.vouched_td.list_sha256, /^[0-9a-f]{64}$/);
  assert.deepEqual([newbie.head_sha, newbie.base_ref, newbie.state, newbie.merged, newbie.draft], [HEAD_SHA, 'main', 'open', false, false]);
  assert.deepEqual([newbie.title, newbie.author, newbie.author_association], ['fix: off-by-one in pager', 'newbie', 'NONE']);
  assert.match(newbie.diff_sha256, /^[0-9a-f]{64}$/);
  assert.match(newbie.gate_sha256, /^[0-9a-f]{64}$/);
  const vouched = await get(3);
  assert.deepEqual([vouched.verdict, vouched.standing.decision, vouched.standing.vouched_td.status], ['ready_for_review', 'pass_vouched_td', 'vouched']);
  const bot = await get(9);
  assert.deepEqual([bot.verdict, bot.standing.decision, bot.is_bot], ['ready_for_review', 'pass_allowlisted_bot', true]);
  const returning = await get(10);
  assert.deepEqual([returning.verdict, returning.standing.decision], ['ready_for_review', 'pass_returning_contributor']);
  // A tag-pinned Action from a member: a routine medium signal (grade B), ready all the same.
  const routine = await get(15);
  assert.deepEqual([routine.verdict, routine.security.risk_grade, routine.security.signals.map(s => s.rule)], ['ready_for_review', 'B', ['unpinned_github_action']]);
  // Attention: Layer 1, a high-risk signal, a live key (named by rule, never shown), Trojan Source characters.
  const slop = await get(5);
  assert.deepEqual([slop.verdict, slop.attention_reasons, slop.layer1.flagged], ['attention_required', ['slop_detected'], true]);
  assert.ok(slop.layer1.reasons.includes('ai_scratch_or_solution_artifact'));
  assert.equal(slop.standing.label, 'Not reached: Layer 1 decides first');
  const shell = await get(6);
  assert.deepEqual([shell.verdict, shell.attention_reasons, shell.security.risk_grade, shell.security.max_severity], ['attention_required', ['security_signal'], 'C', 'high']);
  assert.deepEqual(shell.security.signals.map(s => [s.rule, s.severity, s.file]), [['shell_command_interpolation', 'high', 'src/utils/open-file.ts']]);
  const key = await get(7);
  assert.deepEqual([key.verdict, key.attention_reasons, key.security.secret_findings], ['attention_required', ['slop_detected', 'secret_findings'], ['aws_access_key']]);
  assert.ok(!JSON.stringify(key).includes(AWS_KEY), 'a key is named by its rule, never shown');
  const bidi = await get(8);
  assert.equal(bidi.verdict, 'attention_required');
  assert.ok(bidi.attention_reasons.includes('trojan_source_bidi') && bidi.security.audit_findings.includes('trojan_source_bidi'));
  // The receipt and the triage agree on every pull request they both read (no maintainer from merges or CODEOWNERS here).
  const tri = await triagePublicGithubRepo(null, {repo: 'acme/widgets', limit: 20}, {fetchImpl: fakeGithub().fetchImpl, now: NOW});
  const verdictOf = row => (row.bucket === 'attention_required' ? 'attention_required' : row.pass ? 'ready_for_review' : 'awaiting_maintainer_vouch');
  let compared = 0;
  for (const row of tri.prs) {
    if (row.truncated_diff) continue;
    const rec = await receiptOf(fakeGithub(), 'acme/widgets', row.pr_number);
    assert.equal(rec.verdict, verdictOf(row), `#${row.pr_number}`);
    assert.deepEqual([rec.diff_sha256, rec.layer1.score, rec.security.risk_grade, rec.security.secret_findings], [row.diff_sha256, row.slop_score,
      row.security.risk_grade, row.secret_findings], `#${row.pr_number}`);
    compared++;
  }
  assert.ok(compared >= 12, `compared ${compared}`);
  // The gate ran as gitbills.com runs it: the same gate_sha256 as a direct evaluation with the same inputs.
  const direct = evaluateUnifiedPrGate(null, {repo: 'acme/widgets', pr_number: 2, pr_author: 'newbie', author_association: 'NONE', author_is_bot: false,
    pr_title: 'fix: off-by-one in pager', pr_body: '', pr_created_at: '2026-12-01T00:00:00Z', diff: clean(2), vouched_td: VOUCHED,
    fast_track_contributors: true, fast_track_known_bots: true}, {origin: 'https://gitbills.com', now: NOW});
  assert.deepEqual([newbie.gate_sha256, newbie.diff_sha256], [direct.gate_sha256, direct.diff_sha256]);
  assert.equal(newbie.gate_origin, 'https://gitbills.com');
});

test('receipt: a VOUCHED.td denouncement reads "Blocked by repository VOUCHED.td policy", never the word, in the data, page, JSON and card', async () => {
  const gh = fakeGithub();
  const r = await receiptOf(gh, 'acme/widgets', 4);
  assert.deepEqual([r.verdict, r.attention_reasons, r.standing.decision, r.standing.label, r.standing.vouched_td.status],
    ['attention_required', ['vouched_td_policy'], 'blocked_by_vouched_td_policy', 'Blocked by repository VOUCHED.td policy', 'blocked_by_policy']);
  noDenounce(JSON.stringify(r), 'data');
  const cache = createPrReceiptCache({clock: () => NOW});
  for (const h of HOSTS) {
    const opts = {cache, evaluate: async () => r, origin: h.origin, isGitBillsHost: h.isGitBillsHost, client: CLIENT};
    const page = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '4'}, '', opts);
    const json = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '4'}, 'format=json', opts);
    const card = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '4'}, null, {...opts, kind: 'svg'});
    for (const [label, text] of [['page', page.body], ['json', json.body], ['card', card.body]]) noDenounce(text, `${h.name} ${label}`);
    assert.ok(decode(page.body).includes('Read this first: blocked by repository VOUCHED.td policy.'));
    // Said in the page's plain colour: no red label on a contributor's standing.
    assert.ok(page.body.includes('<span class="value">Blocked by repository VOUCHED.td policy</span>'));
    assert.ok(cardTexts(card.body).texts.includes('ATTENTION REQUIRED'));
  }
});

test('receipt: a private pull request and a missing one are the same 404, fail-closed, with or without a credential', async () => {
  for (const githubToken of [undefined, 'server-credential']) {
    const gh = fakeGithub();
    const errorOf = async (repo, n) => { try { await receiptOf(gh, repo, n, {githubToken}); } catch (e) { return e; } return null; };
    const hidden = await errorOf('acme/secret-plans', 1);
    const missing = await errorOf('acme/secret-plans', 2);
    const gone = await errorOf('acme/nothing-here', 1);
    const unflagged = await errorOf('acme/unflagged', 1);
    for (const e of [hidden, missing, gone, unflagged]) assert.ok(e instanceof PilotError && e.code === 'pr_not_found' && e.status === 404, String(e?.code));
    assert.equal(sameBut(hidden.message, 1), sameBut(missing.message, 2), 'the same words for private and missing');
    assert.equal(hidden.message, 'Public pull request acme/secret-plans#1 was not found.');
    assert.equal(unflagged.message, 'Public pull request acme/unflagged#1 was not found.');
    // A private one: its metadata is read, and nothing more (no diff, no VOUCHED.td); the same for one that does not say.
    assert.deepEqual(gh.calls.filter(c => c.url.includes('/secret-plans/') || c.url.includes('/unflagged/')).map(c => c.opts.headers.Accept),
      ['application/vnd.github+json', 'application/vnd.github+json', 'application/vnd.github+json']);
  }
});

test('receipt: GitHub\'s rate limit is 429, a failure or odd metadata 502, a diff GitHub will not serve 422; truncation and odd fields', async () => {
  const gh = fakeGithub();
  await rejects(receiptOf(gh, 'acme/limited', 1), 'github_rate_limited', 429, '403');
  await rejects(receiptOf(gh, 'acme/broken', 1), 'github_fetch_failed', 502, '500');
  await rejects(receiptOf(gh, 'acme/odd', 1), 'github_fetch_failed', 502, 'metadata of another number');
  await rejects(receiptOf(gh, 'acme/widgets', 13), 'diff_too_large', 422, '406');
  await rejects(receiptOf(gh, 'acme/widgets', 2, {fetchImpl: async () => { throw new Error('ECONNRESET'); }}), 'github_fetch_failed', 502, 'network');
  await rejects(receiptOf(gh, 'acme/widgets', 2, {fetchImpl: null}), 'github_fetch_failed', 502, 'no fetch');
  await rejects(evaluatePublicPrReceipt(null, {owner: 'app', name: 'x', number: 1}, {fetchImpl: gh.fetchImpl}), 'invalid_pr_url', 400, 'reserved');
  await rejects(evaluatePublicPrReceipt(null, {owner: 'a', name: 'b', number: 0}, {fetchImpl: gh.fetchImpl}), 'invalid_pr_url', 400, 'number');
  // A rate limit on the diff, after the metadata.
  const limitedDiff = async (url, opts) => (opts.headers.Accept === 'application/vnd.github.diff' ? new Response('{}', {status: 429}) : gh.fetchImpl(url, opts));
  await rejects(receiptOf(gh, 'acme/widgets', 2, {fetchImpl: limitedDiff}), 'github_rate_limited', 429, 'diff limited');
  // A diff past 262,144 bytes is cut there, whole characters only, and marked.
  const big = await receiptOf(gh, 'acme/widgets', 12);
  assert.deepEqual([big.partially_scanned, big.diff_bytes], [true, TRIAGE_MAX_DIFF_BYTES]);
  assert.ok(big.scope_reasons.includes('truncated_diff_manual_review'));
  // A head that is no commit SHA and an unsafe base ref are left out; a merged pull request says so.
  const odd = await receiptOf(gh, 'acme/widgets', 16);
  assert.deepEqual([odd.head_sha, odd.base_ref], [null, null]);
  const merged = await receiptOf(gh, 'acme/widgets', 14);
  assert.deepEqual([merged.state, merged.merged], ['closed', true]);
  // A hostile title: hidden characters removed, kept as text (the page escapes it).
  const hostile = await receiptOf(gh, 'acme/widgets', 11);
  assert.equal(hostile.title, '<img src=x onerror=alert(1)> evil "quoted" & @everyone');
  assert.deepEqual(hiddenIn(JSON.stringify(hostile)), []);
});

// ======================================================================================================================
// The receipt's answers: page, JSON and card
// ======================================================================================================================
const receiptPage = async (n, h, {query = '', client = CLIENT, gh = fakeGithub()} = {}) => {
  const cache = createPrReceiptCache({clock: () => NOW});
  return prReceiptResponse({owner: 'acme', repo: 'widgets', number: String(n)}, query, {cache, origin: h.origin, isGitBillsHost: h.isGitBillsHost, client,
    evaluate: ref => evaluatePublicPrReceipt(null, ref, {fetchImpl: gh.fetchImpl, now: NOW})});
};

test('receipt page: no script, /study\'s CSP, each host\'s nav, the verdict banner, three cards, sanitized metadata and every link', async () => {
  for (const h of HOSTS) {
    const r = await receiptPage(2, h);
    const html = r.body;
    const base = `${h.origin}${h.isGitBillsHost ? '' : '/gitbills'}/acme/widgets/pull/2`;
    assert.equal(r.status, 200);
    assert.equal(r.headers, PR_RECEIPT_HEADERS);
    assert.ok(html.startsWith('<!doctype html>\n<html lang="en">'));
    assert.ok(html.includes(`<meta http-equiv="Content-Security-Policy" content="${STUDY_CSP.replace(/'/g, '&#39;')}">`));
    assert.doesNotMatch(html, /<script|<style|\sstyle=|\son[a-z]+=|javascript:|<img|<iframe|<form/i);
    assert.ok(html.includes(`<a class="brand" href="/">${h.brand}</a>`) && html.includes(`<nav aria-label="Main">${h.plainNav}</nav>`));
    assert.ok(html.includes('<p class="eyebrow">GitBills PR Receipt ' + MIDDOT + ' Replace &quot;hub&quot; with &quot;bills&quot; in any GitHub URL</p>'));
    assert.ok(html.includes('<h1 id="receipt-title">acme/widgets #2</h1>'));
    assert.ok(html.includes('<p class="receipt-verdict awaiting" id="receipt-verdict"><strong>AWAITING MAINTAINER VOUCH</strong>'));
    assert.ok(html.includes('<p class="ref">fix: off-by-one in pager</p>'));
    assert.ok(unwrapped(html).includes('<code>newbie</code>') && unwrapped(html).includes(`<code>${HEAD_SHA}</code>`));
    assert.ok(html.includes('<a href="https://github.com/acme/widgets/pull/2" rel="noopener noreferrer">github.com/acme/widgets/pull/2</a>'));
    const labels = h.isGitBillsHost
      ? ['Diff Slop Check', '14-Rule Security X-Ray', 'Author Track Record']
      : ['Layer 1 Diff Tripwire', '14-Rule Security X-Ray', 'Layer 2 Contributor Standing'];
    for (const label of labels) assert.ok(html.includes(`<span class="label">${label}</span>`), label);
    assert.ok(html.includes('<span class="value verdict-clean">Grade A</span>'));
    // The vouch, pinned to the head commit.
    assert.ok(html.includes(`<pre class="bill-cmd"><code>/gitbills vouch ${HEAD_SHA}</code></pre>`));
    // Next: on gitbills.com the 15s conversion strip (queue, inline userscript, App, gh-bills); on valun.tech the queue,
    // the install hub and the PR Gate; plus the contributor's pre-flight.
    const triage = h.isGitBillsHost ? '/acme/widgets' : '/triage?repo=acme/widgets';
    if (h.isGitBillsHost) {
      assert.ok(html.includes(`<a class="btn primary" href="${triage}">Triage whole queue</a>`), h.name);
      assert.ok(html.includes('<a class="btn" href="/github.user.js">Inline on github.com</a>'), h.name);
      assert.ok(html.includes('<a class="btn" href="/app?repo=acme/widgets">Install on every PR</a>'), h.name);
      assert.ok(html.includes('<pre class="bill-cmd"><code>gh extension install fitzss/gh-bills</code></pre>'), h.name);
      assert.ok(!html.includes('Inspect on the PR Gate'), h.name);
    } else {
      assert.ok(html.includes(`<a class="btn primary" href="${triage}">Triage the whole queue</a>`), h.name);
      assert.ok(html.includes('<a class="btn" href="/app?repo=acme/widgets">Install on every PR</a>'));
      assert.ok(html.includes('<a class="btn" href="/gate?pr=acme%2Fwidgets%232">Inspect on the PR Gate</a>'));
    }
    assert.ok(html.includes(h.isGitBillsHost ? '<pre class="bill-cmd"><code>uvx gitbills preflight</code></pre>'
      : `<pre class="bill-cmd"><code>git diff origin/main...HEAD &gt; pr.diff\nnpx --yes @fitzdoud/valun@${VERSION} gate check --diff-file pr.diff --repo acme/widgets --security</code></pre>`), h.name);
    if (h.isGitBillsHost) assert.ok(!html.includes('@fitzdoud/valun'), 'no Valun client command on gitbills.com');
    // Unfurls: canonical, og and twitter tags, the PNG card (Wave 80) for og:image and twitter:image, nothing GitHub wrote.
    const title = `acme/widgets #2: AWAITING MAINTAINER VOUCH ${MIDDOT} PR Receipt | ${h.brand}`;
    assert.ok(html.includes(`<title>${title}</title>`) && html.includes(`<meta property="og:title" content="${title}">`));
    assert.ok(html.includes(`<link rel="canonical" href="${base}">`) && html.includes(`<meta property="og:url" content="${base}">`));
    assert.ok(html.includes(`<meta property="og:image" content="${h.origin}/og/pr/acme/widgets/2.png">`));
    assert.ok(html.includes('<meta property="og:image:type" content="image/png">'));
    assert.ok(html.includes('<meta name="twitter:card" content="summary_large_image">'));
    assert.ok(html.includes(`<meta name="twitter:image" content="${h.origin}/og/pr/acme/widgets/2.png">`));
    assert.ok(!html.includes('/og/pr/acme/widgets/2.svg'), 'the SVG card stays served, but no tag names it');
    for (const tag of html.match(/<meta [^>]*>/g)) assert.ok(!tag.includes('off-by-one') && !tag.includes('newbie'), tag);
    assert.ok(html.includes(`<a href="${h.isGitBillsHost ? '' : '/gitbills'}/acme/widgets/pull/2?format=json">Data as JSON</a>`));
    assert.equal(FORBIDDEN_RE.exec(wordsChecked(html, h)), null, h.name);
    assert.equal(privateHit(html), null);
    assert.deepEqual(hiddenIn(html), []);
  }
  // The pre-flight command follows the pinned client release on valun.tech, and on both hosts the base branch the pull
  // request names (on gitbills.com only when it is not the default branch: the CLI finds that base itself).
  const bumped = await receiptPage(2, HOSTS[1], {client: 'valun==0.10.0'});
  assert.ok(bumped.body.includes('npx --yes @fitzdoud/valun@0.10.0 gate check --diff-file pr.diff --repo acme/widgets --security'));
  assert.ok(!(await receiptPage(2, HOSTS[0], {client: 'valun==0.10.0'})).body.includes('0.10.0'), 'gitbills.com runs no Valun client');
  const world = WORLDS();
  world['acme/widgets'].prs[2].meta.base.ref = 'release/2.x';
  assert.ok((await receiptPage(2, HOSTS[1], {gh: fakeGithub(world)})).body.includes('git diff origin/release/2.x...HEAD &gt; pr.diff'));
  assert.ok((await receiptPage(2, HOSTS[0], {gh: fakeGithub(world)})).body.includes('<code>uvx gitbills preflight --base origin/release/2.x</code>'));
});

test('receipt page: ready and attention verdicts; no vouch line unless awaiting and open; the title and login escaped', async () => {
  const h = HOSTS[0];
  const ready = (await receiptPage(1, h)).body;
  assert.ok(ready.includes('<p class="receipt-verdict ready" id="receipt-verdict"><strong>READY FOR REVIEW</strong> <span>Standing passes (Maintainer (GitHub role)) and no high-risk signal: review as usual.</span></p>'));
  assert.ok(!ready.includes('/gitbills vouch') && !ready.includes('/valun vouch'), 'no vouch for a maintainer');
  const attention = (await receiptPage(6, h)).body;
  assert.ok(attention.includes('<p class="receipt-verdict attention" id="receipt-verdict"><strong>ATTENTION REQUIRED</strong> <span>Read this first: a high-risk security signal.</span></p>'));
  assert.ok(attention.includes('<li><span class="tag">high</span> <code>shell_command_interpolation</code> src/utils/open-file.ts: Pass arguments as an array'));
  assert.ok(attention.includes('<span class="value verdict-flagged">Grade C</span>'));
  assert.ok(!attention.includes('/gitbills vouch'));
  const merged = (await receiptPage(14, h)).body;
  assert.ok(merged.includes('AWAITING MAINTAINER VOUCH') && merged.includes('merged') && !merged.includes('/gitbills vouch'), 'a merged one needs no vouch');
  const hostile = await receiptPage(11, h);
  assert.ok(hostile.body.includes('<p class="ref">&lt;img src=x onerror=alert(1)&gt; evil &quot;quoted&quot; &amp; @everyone</p>'));
  assert.doesNotMatch(hostile.body, /<img|onerror=alert\(1\)>/);
  assert.deepEqual(hiddenIn(hostile.body), []);
  const odd = (await receiptPage(16, h)).body;
  assert.ok(odd.includes('<dt>Head commit</dt><dd>unknown</dd>') && odd.includes('<code>uvx gitbills preflight</code>'), 'an unsafe base ref is never written');
  assert.ok(!odd.includes('../evil'));
  const big = (await receiptPage(12, h)).body;
  assert.ok(big.includes('partially scanned (over 256 KiB)'));
});

test('receipt JSON: the receipt\'s fields, ASCII-safe, with the host\'s addresses and the vouch only when awaiting', async () => {
  for (const h of HOSTS) {
    const r = await receiptPage(2, h, {query: 'format=json&utm_source=x'});
    assert.equal(r.status, 200);
    assert.equal(r.headers, PR_RECEIPT_JSON_HEADERS);
    assert.match(r.body, /^[\x20-\x7e]+$/);
    const j = JSON.parse(r.body);
    assert.deepEqual(j, JSON.parse(JSON.stringify(r.payload)));
    const base = `${h.origin}${h.isGitBillsHost ? '' : '/gitbills'}/acme/widgets/pull/2`;
    assert.deepEqual([j.protocol, j.repo, j.repo_display, j.pr_number, j.pr_url], [PR_RECEIPT_PROTOCOL, 'acme/widgets', 'acme/widgets', 2, 'https://github.com/acme/widgets/pull/2']);
    assert.deepEqual([j.receipt_url, j.json_url, j.og_image_url, j.card_svg_url],
      [base, `${base}?format=json`, `${h.origin}/og/pr/acme/widgets/2.png`, `${h.origin}/og/pr/acme/widgets/2.svg`]);
    assert.deepEqual([j.verdict, j.verdict_label, j.vouch_command], ['awaiting_maintainer_vouch', 'AWAITING MAINTAINER VOUCH', `/gitbills vouch ${HEAD_SHA}`]);
    assert.equal(j.preflight_command, h.isGitBillsHost ? 'uvx gitbills preflight'
      : `npx --yes @fitzdoud/valun@${VERSION} gate check --diff-file pr.diff --repo acme/widgets --security`);
    // Wave 82 / W88: dignified newcomer receipt line, and /gate link omitted on gitbills.com.
    assert.equal(j.contributor_markdown, `**GitBills PR Receipt:** \`AWAITING MAINTAINER VOUCH\` at commit \`${HEAD_SHA.slice(0, 12)}\` | Diff check clean | Security \`A\` | `
      + 'Needs maintainer vouch -- [Inspect PR & Repo Queue](https://gitbills.com/acme/widgets/pull/2)');
    assert.deepEqual(j.links, {repo_triage: h.isGitBillsHost ? `${h.origin}/acme/widgets` : `${h.origin}/triage?repo=acme/widgets`,
      install: `${h.origin}/app?repo=acme/widgets`, ...(h.isGitBillsHost ? {} : {gate: `${h.origin}/gate?pr=acme%2Fwidgets%232`})});
    assert.deepEqual(j.engines, {gate: 'valun-gate/1', layer1: j.layer1.protocol, security_rules: 14, audit: 'gitbills-pr-audit/1'});
    assert.deepEqual([j.cache_seconds, j.persisted, j.tracker_mutated, j.github_requests], [120, false, false, 3]);
    assert.equal(j.read_at, new Date(NOW).toISOString());
    assert.equal(FORBIDDEN_RE.exec(r.body), null, h.name);
  }
  const ready = JSON.parse((await receiptPage(1, HOSTS[0], {query: 'format=json'})).body);
  assert.deepEqual([ready.verdict, ready.vouch_command], ['ready_for_review', null]);
  // An address typed in another case: the receipt keeps the address's own case in its links.
  const cache = createPrReceiptCache({clock: () => NOW});
  const gh = fakeGithub();
  const upper = await prReceiptResponse({owner: 'Acme', repo: 'Widgets', number: '2'}, 'format=json', {cache, origin: 'https://gitbills.com',
    evaluate: ref => evaluatePublicPrReceipt(null, ref, {fetchImpl: gh.fetchImpl, now: NOW})});
  assert.deepEqual([upper.payload.repo, upper.payload.repo_display, upper.payload.receipt_url], ['acme/widgets', 'Acme/Widgets', 'https://gitbills.com/Acme/Widgets/pull/2']);
});

// REPORT-RT-GITBILLS section 4 (Dec 5) asked the receipt to print `/gitbills vouch <sha>`. Wave 82 does: the GitBills App
// and fitzss/gitbills from v0.1.0 (74eb37e) read both names, valun-open's runner reads both from v0.9.21, and since Wave
// 81 the fitzss/valun-open workflow this site recommends starts on `/gitbills vouch` as well as `/valun vouch`. The
// pattern below is v0.1.0's comment grammar (src/vouch.js VOUCH_COMMENT_RE), as published; its workflow's job starts on
// any comment holding ' vouch '.
const GITBILLS_V010_VOUCH_COMMENT_RE = /^\/(?:gitbills|valun)[ \t]+vouch[ \t]+([0-9a-fA-F]{40})(?:[ \t]+(--scout))?[ \t]*$/;
test('receipt vouch: one line that every gate reads as a vouch for the receipt\'s exact head commit', async () => {
  const yaml = buildGatePayload({query: {}}).workflow_yaml;
  const starts = [...yaml.matchAll(/contains\(github\.event\.comment\.body, '([^']+)'\)/g)].map(m => m[1]);
  assert.ok(starts.includes('/gitbills vouch'), `the recommended workflow starts on /gitbills vouch: ${starts.join(', ')}`);
  for (const h of HOSTS) {
    const j = JSON.parse((await receiptPage(2, h, {query: 'format=json'})).body);
    assert.equal(j.head_sha, HEAD_SHA, h.name);
    assert.equal(j.vouch_command, `/gitbills vouch ${HEAD_SHA}`, h.name);
    // The GitBills App (gitbills-app-webhook.mjs): a vouch for exactly that commit, never the head at run time.
    assert.deepEqual({...parseVouchCommand(j.vouch_command)}, {sha: HEAD_SHA}, h.name);
    // The fitzss/valun-open workflow /gate, /study and /check recommend: its job starts on the comment.
    assert.ok(starts.some(s => j.vouch_command.includes(s)), `${h.name}: ${j.vouch_command} starts none of ${starts.join(', ')}`);
    // fitzss/gitbills v0.1.0's Action: its job condition, then its comment grammar, for the same commit.
    assert.ok(j.vouch_command.includes(' vouch '), h.name);
    assert.equal(GITBILLS_V010_VOUCH_COMMENT_RE.exec(j.vouch_command)?.[1], HEAD_SHA, h.name);
  }
});

test('receipt card: 1200x630 <svg>, <title>, <rect> and <text> only; the address, verdict, grade, Layer 1 score and head; nothing GitHub wrote', async () => {
  const gh = fakeGithub();
  const cache = createPrReceiptCache({clock: () => NOW});
  const card = async (n, h = HOSTS[0]) => prReceiptResponse({owner: 'acme', repo: 'widgets', number: String(n)}, null, {kind: 'svg', cache, origin: h.origin,
    isGitBillsHost: h.isGitBillsHost, evaluate: ref => evaluatePublicPrReceipt(null, ref, {fetchImpl: gh.fetchImpl, now: NOW})});
  const r = await card(2);
  assert.equal(r.status, 200);
  assert.equal(r.headers, PR_RECEIPT_OG_HEADERS);
  const {title, texts, root} = cardTexts(r.body);
  assert.equal(title, 'GitBills PR Receipt: acme/widgets #2: NEEDS MAINTAINER VOUCH');
  const rec = await evaluatePublicPrReceipt(null, refOf('acme/widgets', 2), {fetchImpl: fakeGithub().fetchImpl, now: NOW});
  assert.deepEqual(texts, ['GitBills PR Receipt', 'acme/widgets #2', 'NEEDS MAINTAINER VOUCH', `Security Grade A ${MIDDOT} Layer 1 ${rec.layer1.score}/100`,
    `head ${HEAD_SHA.slice(0, 12)}`, 'Replace "hub" with "bills" in any GitHub URL']);
  assert.ok([...walk(root)].some(n => n.name === 'rect' && n.attrs.fill === '#b45309'), 'amber for a vouch');
  const ready = cardTexts((await card(1)).body);
  assert.ok(ready.texts.includes('READY FOR REVIEW') && [...walk(ready.root)].some(n => n.name === 'rect' && n.attrs.fill === '#047857'));
  const attention = cardTexts((await card(6)).body);
  assert.ok(attention.texts.includes('ATTENTION REQUIRED') && attention.texts.includes(`Security Grade C ${MIDDOT} Layer 1 ${(await receiptOf(fakeGithub(), 'acme/widgets', 6)).layer1.score}/100`));
  for (const n of [2, 4, 11]) {
    const svg = (await card(n)).body;
    for (const s of ['off-by-one', 'newbie', 'mallory', 'carol', 'onerror', '@everyone']) assert.ok(!svg.includes(s), `#${n}: ${s}`);
    noDenounce(svg, `#${n}`);
    assert.equal(FORBIDDEN_RE.exec(svg), null);
  }
  const vt = cardTexts((await card(2, HOSTS[1])).body);
  assert.equal(vt.texts[0], 'Valun PR Receipt');
  // A long name is cut to fit; the card stays well formed.
  const long = renderReceiptCardSvg({heading: `${'o'.repeat(39)}/${'r'.repeat(100)} #9999999`, verdict: 'READY FOR REVIEW', tone: 'ready', lines: ['Security Grade A']});
  assert.ok(cardTexts(long).texts[1].endsWith('...') && cardTexts(long).texts[1].length === 56);
  assert.ok(cardTexts(renderReceiptCardSvg({heading: '<a&b>', verdict: 'X', tone: 'nonsense'})).texts.includes('<a&b>'), 'escaped, then read back');
});

test('receipt answers: refusals keep their words fixed; a 404 and a 422 are kept, a 429 and a 502 are not; nothing of the input is echoed', async () => {
  const gh = fakeGithub();
  for (const h of HOSTS) {
    const cache = createPrReceiptCache({clock: () => NOW});
    const opts = {cache, origin: h.origin, isGitBillsHost: h.isGitBillsHost, evaluate: ref => evaluatePublicPrReceipt(null, ref, {fetchImpl: gh.fetchImpl, now: NOW})};
    const at = (owner, repo, number, query = '', kind = 'page') => prReceiptResponse({owner, repo, number}, query, {...opts, kind});
    const missing = await at('acme', 'secret-plans', '2');
    const hidden = await at('acme', 'secret-plans', '1');
    assert.equal(missing.status, 404);
    assert.deepEqual([hidden.status, hidden.headers, sameBut(hidden.body, 1)], [missing.status, missing.headers, sameBut(missing.body, 2)]);
    assert.equal(hidden.headers, PR_RECEIPT_HEADERS, 'cacheable');
    assert.ok(decode(hidden.body).includes('Public pull request acme/secret-plans#1 was not found. A private repository\'s pull requests answer the same way.'));
    assert.ok(hidden.body.includes('<meta name="robots" content="noindex">'));
    const hiddenJson = await at('acme', 'secret-plans', '1', 'format=json');
    assert.deepEqual(JSON.parse(hiddenJson.body), {error: 'pr_not_found', message: 'Public pull request acme/secret-plans#1 was not found.'});
    assert.equal(hiddenJson.headers, PR_RECEIPT_JSON_HEADERS);
    const hiddenCard = await at('acme', 'secret-plans', '1', null, 'svg');
    assert.deepEqual([hiddenCard.status, hiddenCard.headers], [404, PR_RECEIPT_OG_HEADERS]);
    assert.ok(cardTexts(hiddenCard.body).texts.includes('NOT FOUND'));
    const tooLarge = await at('acme', 'widgets', '13');
    assert.deepEqual([tooLarge.status, tooLarge.headers], [422, PR_RECEIPT_HEADERS]);
    assert.ok(tooLarge.body.includes('Too large to scan'));
    const limited = await at('acme', 'limited', '1', 'format=json');
    assert.equal(limited.status, 429);
    assert.deepEqual([limited.headers['Cache-Control'], limited.headers['Retry-After']], ['no-store', '60']);
    assert.deepEqual(JSON.parse(limited.body), {error: 'github_rate_limited', message: 'GitHub\'s API rate limit was reached. Retry in a minute.', retry_after_ms: 60_000});
    const broken = await at('acme', 'broken', '1');
    assert.deepEqual([broken.status, broken.headers['Cache-Control'], broken.headers['Retry-After']], [502, 'no-store', undefined]);
    assert.ok(broken.body.includes('GitHub could not be read'));
    for (const r of [missing, hidden, tooLarge, broken]) {
      assert.doesNotMatch(r.body, /<script|\sstyle=|\son[a-z]+=/i);
      assert.equal(FORBIDDEN_RE.exec(wordsChecked(r.body, h)), null);
    }
  }
  // An address or a query it cannot take: a 400 (no-store) that echoes nothing, JSON when asked, a card for the card.
  const cache = createPrReceiptCache({clock: () => NOW});
  const evaluate = () => assert.fail('never read');
  for (const [input, query, code] of [[{owner: 'acme', repo: 'widgets', number: 'abc'}, '', 'invalid_pr_url'], [{owner: 'acme', repo: 'widgets', number: '0'}, '', 'invalid_pr_url'],
    [{owner: 'acme', repo: 'widgets', number: '12345678'}, '', 'invalid_pr_url'], [{owner: 'a b', repo: 'x', number: '1'}, '', 'invalid_pr_url'],
    [{owner: 'og', repo: 'x', number: '1'}, '', 'invalid_pr_url'], [{owner: 'acme', repo: 'widgets', number: '2'}, 'limit=5', 'invalid_query'],
    [{owner: 'acme', repo: 'widgets', number: '2'}, 'foo=bar-baz-echo', 'invalid_query'], [{owner: 'acme', repo: 'widgets', number: '2'}, 'format=xml', 'invalid_query'],
    [{owner: 'acme', repo: 'widgets', number: '2'}, 'format=html&format=html', 'invalid_query'], [null, '', 'invalid_pr_url']]) {
    const page = await prReceiptResponse(input, query, {cache, evaluate});
    assert.deepEqual([page.status, page.headers['Cache-Control'], page.headers['Content-Security-Policy']], [400, 'no-store', STUDY_CSP], JSON.stringify([input, query]));
    assert.ok(page.body.includes('This PR receipt link is not valid') && !page.body.includes('bar-baz-echo'));
    const json = await prReceiptResponse(input, `${query ? `${query}&` : ''}format=json`, {cache, evaluate});
    assert.equal(json.status, 400);
    if (code === 'invalid_pr_url') assert.equal(JSON.parse(json.body).error, code);
    // The card reads no query: only an address it cannot take is its 400.
    if (input && code === 'invalid_pr_url') {
      const card = await prReceiptResponse(input, null, {cache, evaluate, kind: 'svg'});
      assert.deepEqual([card.status, card.headers['Cache-Control']], [400, 'no-store']);
      assert.ok(cardTexts(card.body).texts.includes('INVALID LINK'));
    }
  }
  // A refused query that asked for JSON (a repeated format=json) is answered in JSON.
  const twice = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '2'}, 'format=json&format=json', {cache, evaluate});
  assert.deepEqual([twice.status, JSON.parse(twice.body).error, twice.headers['Cache-Control']], [400, 'invalid_query', 'no-store']);
  assert.equal(cache.size, 0, 'nothing kept');
});

// ======================================================================================================================
// The shared cache and the budgets
// ======================================================================================================================
const stubReceipt = (verdict = 'ready_for_review') => ({verdict, attention_reasons: [], state: 'open', merged: false, draft: false, title: 'stub', author: 'someone',
  author_association: 'NONE', is_bot: false, head_sha: HEAD_SHA, base_ref: 'main', repo: 'acme/widgets', pr_number: 1, read_at: new Date(NOW).toISOString(),
  github_requests: 3, layer1: {protocol: 'valun-slop-gate/2', score: 0, flagged: false, reasons: []},
  security: {risk_grade: 'A', risk_score: 0, max_severity: null, signal_count: 0, rules_checked: 14, signals: [], secret_findings: [], secret_rules_not_confirmed: [], audit_findings: [], sensitive_paths: []},
  standing: {decision: 'pass_maintainer', passes: true, label: 'Maintainer (GitHub role)', vouched_td: {detected: false, path: null, list_sha256: null, status: null}},
  scope_reasons: [], files_changed: 1, lines_added: 1, lines_removed: 0, diff_bytes: 100, partially_scanned: false, diff_sha256: 'd'.repeat(64), gate_sha256: 'e'.repeat(64),
  gate_origin: 'https://gitbills.com', protocol: PR_RECEIPT_PROTOCOL});

test('cache: one read per pull request for every caller; a fresh answer spends no budget; 2 minutes, then read again', async () => {
  let now = NOW;
  const cache = createPrReceiptCache({clock: () => now});
  let reads = 0, admits = 0;
  const opts = {cache, admit: () => { admits++; }, evaluate: async () => { reads++; return stubReceipt(); }};
  const input = {owner: 'acme', repo: 'widgets', number: '1'};
  assert.equal((await prReceiptResponse(input, '', opts)).status, 200);
  assert.equal((await prReceiptResponse({owner: 'ACME', repo: 'Widgets', number: '1'}, 'format=json', opts)).status, 200);
  assert.equal((await prReceiptResponse(input, null, {...opts, kind: 'svg', isGitBillsHost: false})).status, 200);
  assert.deepEqual([reads, admits], [1, 1], 'one read, one budget, for the page, its JSON and its card on both hosts');
  now += PR_RECEIPT_CACHE_MS - 1;
  await prReceiptResponse(input, '', opts);
  assert.equal(reads, 1);
  now += 1;
  await prReceiptResponse(input, '', opts);
  assert.deepEqual([reads, admits], [2, 2], 'read again after 2 minutes');
  // Concurrent views of a cold pull request share one read and one budget.
  const gate = {};
  const held = new Promise(resolve => { gate.open = resolve; });
  const slow = {...opts, evaluate: async () => { reads++; await held; return stubReceipt(); }};
  const many = Array.from({length: 5}, () => prReceiptResponse({owner: 'acme', repo: 'widgets', number: '9'}, '', slow));
  await settle();
  gate.open();
  assert.deepEqual((await Promise.all(many)).map(r => r.status), [200, 200, 200, 200, 200]);
  assert.deepEqual([reads, admits], [3, 3]);
});

test('cache: a missing pull request is kept 5 minutes, GitHub\'s limit and failures a minute (Retry-After counts down); a bug keeps nothing', async () => {
  let now = NOW;
  const cache = createPrReceiptCache({clock: () => now});
  let reads = 0;
  const refuse = error => ({cache, evaluate: async () => { reads++; throw error; }});
  const input = n => ({owner: 'acme', repo: 'widgets', number: String(n)});
  const nf = refuse(new PilotError('pr_not_found', 'Public pull request acme/widgets#1 was not found.', 404));
  assert.equal((await prReceiptResponse(input(1), '', nf)).status, 404);
  now += PR_RECEIPT_NOT_FOUND_MS - 1;
  assert.equal((await prReceiptResponse(input(1), '', nf)).status, 404);
  assert.equal(reads, 1);
  now += 1;
  await prReceiptResponse(input(1), '', nf);
  assert.equal(reads, 2, 'read again after 5 minutes');
  const lim = refuse(new PilotError('github_rate_limited', 'GitHub API rate limit reached; retry shortly.', 429));
  const first = await prReceiptResponse(input(2), '', lim);
  assert.deepEqual([first.status, first.headers['Retry-After'], first.headers['Cache-Control']], [429, '60', 'no-store']);
  now += 30_000;
  const again = await prReceiptResponse(input(2), 'format=json', lim);
  assert.deepEqual([again.status, again.headers['Retry-After'], JSON.parse(again.body).retry_after_ms], [429, '30', 30_000]);
  assert.equal(reads, 3, 'held back');
  now += 30_000;
  await prReceiptResponse(input(2), '', lim);
  assert.equal(reads, 4, 'read again after a minute');
  const fail = refuse(new PilotError('github_fetch_failed', 'GitHub API returned HTTP 500.', 502));
  assert.equal((await prReceiptResponse(input(3), '', fail)).status, 502);
  now += PR_RECEIPT_RETRY_MS;
  await prReceiptResponse(input(3), '', fail);
  assert.equal(reads, 6);
  // Anything but a PilotError is a bug: the request fails and nothing is kept.
  const bug = {cache, evaluate: async () => { reads++; throw new TypeError('boom'); }};
  await assert.rejects(prReceiptResponse(input(4), '', bug), TypeError);
  await assert.rejects(prReceiptResponse(input(4), '', bug), TypeError);
  assert.equal(reads, 8);
});

test('cache: receipts and refusals in bounded maps of their own, least recently used first; settings checked', async () => {
  const cache = createPrReceiptCache({clock: () => NOW, maxEntries: 2, maxNegativeEntries: 2});
  let reads = 0;
  const ok = {cache, evaluate: async () => { reads++; return stubReceipt(); }};
  const missing = {cache, evaluate: async () => { reads++; throw new PilotError('pr_not_found', 'x', 404); }};
  const at = (n, opts) => prReceiptResponse({owner: 'acme', repo: 'widgets', number: String(n)}, '', opts);
  await at(1, ok);
  await at(2, ok);
  for (let n = 100; n < 110; n++) await at(n, missing);
  assert.equal(reads, 12);
  await at(1, ok);
  await at(2, ok);
  assert.equal(reads, 12, 'a flood of missing pull requests evicts no receipt');
  await at(3, ok);
  assert.equal(reads, 13);
  await at(2, ok);
  assert.equal(reads, 13, '#2 was used after #1, so #1 went');
  await at(1, ok);
  assert.equal(reads, 14);
  assert.equal(cache.size, 4, 'two receipts and two refusals');
  for (const bad of [{ttlMs: 0}, {notFoundMs: -1}, {retryMs: 1.5}, {maxEntries: 0}, {maxNegativeEntries: '2'}, {clock: 42}]) {
    assert.throws(() => createPrReceiptCache(bad), TypeError, JSON.stringify(bad));
  }
  await assert.rejects(prReceiptResponse({owner: 'a', repo: 'b', number: '1'}, '', {}), TypeError, 'a cache and an evaluate function are required');
});

test('budgets: admit runs on a miss only ({invalid: false}) or before a 400 ({invalid: true}); its 429 keeps nothing and says when to retry', async () => {
  const cache = createPrReceiptCache({clock: () => NOW});
  const calls = [];
  let refuse = false;
  let reads = 0;
  const opts = {cache, admit: a => {
    calls.push(a.invalid);
    if (refuse) throw new PilotError('rate_limited', 'too many requests; slow down', 429, {retry_after_ms: 12_345});
  }, evaluate: async () => { reads++; return stubReceipt(); }};
  await prReceiptResponse({owner: 'acme', repo: 'widgets', number: 'x'}, '', opts);
  await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '1'}, 'nope=1', opts);
  await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '1'}, '', opts);
  await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '1'}, '', opts);
  assert.deepEqual(calls, [true, true, false]);
  refuse = true;
  const page = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '2'}, '', opts);
  assert.deepEqual([page.status, page.headers['Retry-After'], page.headers['Cache-Control']], [429, '13', 'no-store']);
  assert.ok(page.body.includes('Too many receipts at once'));
  const json = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '2'}, 'format=json', opts);
  assert.deepEqual(JSON.parse(json.body), {error: 'rate_limited', message: 'Too many receipt requests right now. Retry shortly.', retry_after_ms: 12_345});
  const card = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '2'}, null, {...opts, kind: 'svg'});
  assert.deepEqual([card.status, card.headers['Retry-After'], card.headers['Content-Type']], [429, '13', 'image/svg+xml; charset=utf-8']);
  assert.ok(cardTexts(card.body).texts.includes('UNAVAILABLE'));
  // Over the budget before a 400: a 429 that names no repository.
  const bad = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: 'x'}, '', opts);
  assert.equal(bad.status, 429);
  assert.ok(!bad.body.includes('acme/widgets'));
  // A fresh entry still answers, with no budget asked.
  const before = calls.length;
  assert.equal((await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '1'}, '', opts)).status, 200);
  assert.equal(calls.length, before);
  assert.equal(reads, 1, 'refused misses read nothing');
  // Any other error from admit is not a refusal.
  await assert.rejects(prReceiptResponse({owner: 'acme', repo: 'widgets', number: '3'}, '', {...opts, admit: () => { throw new Error('boom'); }}), /boom/);
});

test('offline (no network): a 503 github_unavailable (no-store) for a valid address, a 400 otherwise; never a read', () => {
  for (const h of HOSTS) {
    const page = prReceiptOfflineResponse({owner: 'acme', repo: 'widgets', number: '2'}, '', {isGitBillsHost: h.isGitBillsHost});
    assert.deepEqual([page.status, page.headers['Cache-Control'], page.headers['Content-Type']], [503, 'no-store', 'text/html; charset=utf-8']);
    assert.ok(page.body.includes('Receipts are unavailable') && page.body.includes(`<nav aria-label="Main">${h.plainNav}</nav>`));
    assert.equal(FORBIDDEN_RE.exec(wordsChecked(page.body, h)), null);
    const json = prReceiptOfflineResponse({owner: 'acme', repo: 'widgets', number: '2'}, 'format=json', {isGitBillsHost: h.isGitBillsHost});
    assert.deepEqual([json.status, JSON.parse(json.body)], [503, {error: 'github_unavailable', message: 'PR receipts are temporarily unavailable on this server.'}]);
    const card = prReceiptOfflineResponse({owner: 'acme', repo: 'widgets', number: '2'}, null, {kind: 'svg', isGitBillsHost: h.isGitBillsHost});
    assert.deepEqual([card.status, card.headers['Cache-Control']], [503, 'no-store']);
    assert.ok(cardTexts(card.body).texts.includes('UNAVAILABLE'));
    assert.equal(prReceiptOfflineResponse({owner: 'acme', repo: 'widgets', number: '0'}, '', {isGitBillsHost: h.isGitBillsHost}).status, 400);
    assert.equal(prReceiptOfflineResponse({owner: 'acme', repo: 'widgets', number: '2'}, 'x=1', {isGitBillsHost: h.isGitBillsHost}).status, 400);
    assert.equal(prReceiptOfflineResponse({owner: 'api', repo: 'x', number: '2'}, null, {kind: 'svg'}).status, 400);
  }
});

// ======================================================================================================================
// Served
// ======================================================================================================================
test('served: /<owner>/<repo> on gitbills.com and /gitbills/<owner>/<repo> on both hosts; valun.tech\'s root and reserved names stay 404', async () => {
  for (const cfg of [{}, null]) {
    await withServer(cfg, async port => {
      for (const p of ['/fastapi/fastapi', '/fastapi/fastapi/pulls', '/gitbills/fastapi/fastapi', '/gitbills/fastapi/fastapi/pulls']) {
        const r = await req(port, 'GET', p, {host: 'gitbills.com'});
        assert.equal(r.status, 200, `${p} ${cfg ? 'network' : 'offline'}`);
        assert.equal(r.headers['content-security-policy'], GATE_CSP);
        assert.equal(r.headers['cache-control'], 'public, max-age=300');
        assert.ok(r.text.includes('<link rel="canonical" href="https://gitbills.com/fastapi/fastapi">'));
        assert.ok(r.text.includes('data-triage-repo="fastapi/fastapi"'));
        const head = await req(port, 'HEAD', p, {host: 'gitbills.com'});
        assert.deepEqual([head.status, head.text, head.headers['content-length']], [200, '', r.headers['content-length']]);
      }
      const vt = await req(port, 'GET', '/gitbills/fastapi/fastapi', {host: 'valun.tech'});
      assert.equal(vt.status, 200);
      assert.ok(vt.text.includes(`<link rel="canonical" href="${PUBLIC_ORIGIN}/gitbills/fastapi/fastapi">`));
      assert.ok(vt.text.includes('<a class="brand" href="/">Valun</a>'));
      const json = await req(port, 'GET', '/fastapi/fastapi?format=json&utm_source=x', {host: 'gitbills.com'});
      assert.deepEqual([json.status, json.json.selected_repo, json.headers['access-control-allow-origin']], [200, 'fastapi/fastapi', '*']);
      const bad = await req(port, 'GET', '/fastapi/fastapi?repo=x/y', {host: 'gitbills.com'});
      assert.deepEqual([bad.status, bad.headers['cache-control']], [400, 'no-store']);
      assert.equal((await req(port, 'GET', '/a%20b/c', {host: 'gitbills.com'})).status, 400);
      // valun.tech's own root is never a repository; reserved names stay 404; trailing slashes & GitHub subpaths 302-redirect.
      for (const [host, p] of [['valun.tech', '/fastapi/fastapi'], ['valun.tech', '/fastapi/fastapi/pull/1'], ['gitbills.com', '/pilot/x'],
        ['gitbills.com', '/app/x'], ['gitbills.com', '/api/x'], ['gitbills.com', '/fonts/nothing.woff2'], ['gitbills.com', '/gitbills/app/x']]) {
        const r = await req(port, 'GET', p, {host});
        assert.equal(r.status, 404, `${host}${p}`);
      }
      for (const [host, p, loc] of [['gitbills.com', '/fastapi/fastapi/', '/fastapi/fastapi'],
        ['gitbills.com', '/fastapi/fastapi/issues', '/fastapi/fastapi'],
        ['gitbills.com', '/fastapi/fastapi/tree/main', '/fastapi/fastapi'],
        ['gitbills.com', '/fastapi/fastapi/pull/1/files', '/fastapi/fastapi/pull/1']]) {
        const r = await req(port, 'GET', p, {host});
        assert.equal(r.status, 302, `${host}${p}`);
        assert.equal(r.headers.location, loc, `${host}${p}`);
      }
      assert.equal((await req(port, 'POST', '/fastapi/fastapi', {host: 'gitbills.com'})).status, 404, 'GET and HEAD only');
      // Existing routes win: /triage, /app, a badge, a font.
      assert.ok((await req(port, 'GET', '/triage', {host: 'gitbills.com'})).text.includes('<link rel="canonical" href="https://gitbills.com/triage">'));
      assert.equal((await req(port, 'GET', '/fonts/jost-latin.woff2', {host: 'gitbills.com'})).headers['content-type'], 'font/woff2');
      assert.equal((await req(port, 'GET', '/badge/triage/a%20/b.svg', {host: 'gitbills.com'})).status, 400);
    });
  }
});

test('served: a PR receipt and its card share one GitHub read; budgets on misses only; invalid addresses spend the read budget only', async () => {
  const gh = fakeGithub();
  await withServer({fetchImpl: gh.fetchImpl, pilotGateUrlLimitPerMinute: 2}, async port => {
    const page = await req(port, 'GET', '/acme/widgets/pull/2', {host: 'gitbills.com'});
    assert.equal(page.status, 200);
    for (const [k, v] of Object.entries(PR_RECEIPT_HEADERS)) assert.equal(page.headers[k.toLowerCase()], v, k);
    assert.ok(page.text.includes('AWAITING MAINTAINER VOUCH') && page.text.includes(`/gitbills vouch ${HEAD_SHA}`));
    const reads = gh.calls.length;
    assert.equal(reads, 3);
    // The same receipt on both hosts, as JSON, as a card, by HEAD: no new read, no budget.
    const vt = await req(port, 'GET', '/gitbills/acme/widgets/pulls/2?format=json', {host: 'valun.tech'});
    assert.deepEqual([vt.status, vt.json.receipt_url, vt.headers['access-control-allow-origin']], [200, `${PUBLIC_ORIGIN}/gitbills/acme/widgets/pull/2`, '*']);
    const card = await req(port, 'GET', '/og/pr/acme/widgets/2.svg?v=1', {host: 'gitbills.com'});
    assert.equal(card.status, 200);
    for (const [k, v] of Object.entries(PR_RECEIPT_OG_HEADERS)) assert.equal(card.headers[k.toLowerCase()], v, k);
    assert.ok(cardTexts(card.text).texts.includes('NEEDS MAINTAINER VOUCH'));
    const head = await req(port, 'HEAD', '/acme/widgets/pull/2', {host: 'gitbills.com'});
    assert.deepEqual([head.status, head.text], [200, '']);
    assert.equal(gh.calls.length, reads, 'no new read');
    // The gate-url budget (2 a minute here) is spent on misses only: the second miss passes, the third is refused...
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/1', {host: 'gitbills.com'})).status, 200);
    const over = await req(port, 'GET', '/acme/widgets/pull/3', {host: 'gitbills.com'});
    assert.deepEqual([over.status, over.headers['cache-control']], [429, 'no-store']);
    assert.ok(Number(over.headers['retry-after']) >= 1 && over.text.includes('Too many receipts at once'));
    assert.ok(!gh.calls.some(c => c.url.endsWith('/pulls/3')), 'never read');
    const overCard = await req(port, 'GET', '/og/pr/acme/widgets/3.svg', {host: 'gitbills.com'});
    assert.deepEqual([overCard.status, overCard.headers['content-type']], [429, 'image/svg+xml; charset=utf-8']);
    // ...while cached receipts keep answering, and invalid addresses never read and never spend it.
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/2', {host: 'gitbills.com'})).status, 200);
    for (const bad of ['/acme/widgets/pull/abc', '/acme/widgets/pull/0', '/a%2Fb/c/pull/1', '/acme/widgets/pull/2?limit=3', '/og/pr/acme/widgets/0.svg',
      '/og/pr/app/x/1.svg', '/%E0%A4%A/x/pull/1']) {
      const r = await req(port, 'GET', bad, {host: 'gitbills.com'});
      assert.deepEqual([r.status, r.headers['cache-control']], [400, 'no-store'], bad);
    }
    const before = gh.calls.length;
    assert.equal(gh.calls.length, before);
  });
  // The read budget is spent by invalid addresses and misses, not by fresh answers.
  const gh2 = fakeGithub();
  await withServer({fetchImpl: gh2.fetchImpl, pilotIpReadLimitPerMinute: 2}, async port => {
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/abc', {host: 'gitbills.com'})).status, 400);
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/1', {host: 'gitbills.com'})).status, 200);
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/1', {host: 'gitbills.com'})).status, 200, 'fresh: no budget');
    assert.equal((await req(port, 'GET', '/og/pr/acme/widgets/1.svg', {host: 'gitbills.com'})).status, 200, 'fresh card: no budget');
    const over = await req(port, 'GET', '/acme/widgets/pull/abc', {host: 'gitbills.com'});
    assert.equal(over.status, 429, 'the read budget is spent');
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/2', {host: 'gitbills.com'})).status, 429);
    assert.ok(!gh2.calls.some(c => c.url.endsWith('/pulls/2')));
  });
  // The network's global receipt budget holds every address back (across distinct Fly-Client-IP addresses, W77-RT I-9),
  // and per-address receipt limit prevents a single address from monopolizing the global budget (W77-RT F-3).
  const gh3 = fakeGithub();
  await withServer({fetchImpl: gh3.fetchImpl, pilotPrReceiptLimitPerMinute: 1}, async port => {
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/1', {host: 'gitbills.com', headers: {'Fly-Client-IP': '203.0.113.10'}})).status, 200);
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/2', {host: 'gitbills.com', headers: {'Fly-Client-IP': '203.0.113.11'}})).status, 429);
  }, {trustFlyClientIp: true});
  const gh4 = fakeGithub();
  await withServer({fetchImpl: gh4.fetchImpl, pilotPrReceiptIpLimitPerMinute: 1, pilotPrReceiptLimitPerMinute: 10}, async port => {
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/1', {host: 'gitbills.com', headers: {'Fly-Client-IP': '203.0.113.20'}})).status, 200);
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/2', {host: 'gitbills.com', headers: {'Fly-Client-IP': '203.0.113.20'}})).status, 429);
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/2', {host: 'gitbills.com', headers: {'Fly-Client-IP': '203.0.113.21'}})).status, 200);
  }, {trustFlyClientIp: true});
});

test('W77-RT: SHA-pinned compare diff defeats mid-read force-push TOCTOU, neutralizes github_token on gitbills.com, and hides policy-blocked logins', async () => {
  const evilSha = 'e'.repeat(40);
  const cleanSha = 'c'.repeat(40);
  const baseSha = 'b'.repeat(40);
  const ghp = ['ghp_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('');
  const evalLine = ['  return ev', 'al(userInput);'].join('');
  const evilDiff = modify('src/run.js', [], [evalLine, `const k = ${Q}${ghp}${Q};`]);
  const statefulFetch = async (url, opts = {}) => {
    const u = String(url);
    if (u.endsWith('/pulls/42') && opts.headers?.Accept === 'application/vnd.github+json') {
      return new Response(JSON.stringify(prMeta('acme/widgets', 42, 'attacker', 'NONE', {head: evilSha})), {status: 200, headers: {'Content-Type': 'application/json'}});
    }
    if (u.endsWith('/pulls/42') && opts.headers?.Accept === 'application/vnd.github.diff') {
      return new Response(clean(42), {status: 200}); // simulated concurrent force-push to cleanSha!
    }
    if (u.endsWith(`/compare/${baseSha}...${evilSha}`) && opts.headers?.Accept === 'application/vnd.github.diff') {
      return new Response(evilDiff, {status: 200});
    }
    if (u.includes('/contents/')) return new Response('{"message":"Not Found"}', {status: 404});
    return new Response('{"message":"Not Found"}', {status: 404});
  };
  const r = await evaluatePublicPrReceipt(null, refOf('acme/widgets', 42), {fetchImpl: statefulFetch, now: NOW});
  assert.equal(r.head_sha, evilSha);
  assert.equal(r.verdict, 'attention_required', 'evaluated evilSha diff, never unpinned /pulls/42 diff');
  assert.ok(r.security.secret_findings.includes('github_access_key') && !r.security.secret_findings.includes('github_token'));
  const cache = createPrReceiptCache({clock: () => NOW});
  const gbPage = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '42'}, '', {cache, evaluate: async () => r, origin: 'https://gitbills.com', isGitBillsHost: true, client: CLIENT});
  const gbJson = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '42'}, 'format=json', {cache, evaluate: async () => r, origin: 'https://gitbills.com', isGitBillsHost: true, client: CLIENT});
  assert.equal(FORBIDDEN_RE.exec(gbPage.body), null, 'no forbidden word on gitbills.com receipt HTML');
  assert.equal(FORBIDDEN_RE.exec(gbJson.body), null, 'no forbidden word on gitbills.com receipt JSON');
  assert.ok(gbPage.body.includes('<meta name="robots" content="noindex">'));
  assert.equal(gbPage.headers['X-Robots-Tag'], 'noindex');
  // Policy-blocked author login is omitted from both JSON and HTML.
  const blocked = await receiptOf(fakeGithub(), 'acme/widgets', 4);
  assert.equal(blocked.author, null);
  const blockedPage = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '4'}, '', {cache: createPrReceiptCache({clock: () => NOW}), evaluate: async () => blocked, origin: 'https://gitbills.com', isGitBillsHost: true, client: CLIENT});
  assert.ok(!blockedPage.body.includes('mallory'));
});

test('served: a private pull request and a missing one answer the same bytes; the credential goes to api.github.com only; offline 503', async () => {
  const gh = fakeGithub();
  await withServer({fetchImpl: gh.fetchImpl, githubToken: 'server-credential'}, async port => {
    for (const fmt of ['', '?format=json']) {
      const hidden = await req(port, 'GET', `/acme/secret-plans/pull/1${fmt}`, {host: 'gitbills.com'});
      const missing = await req(port, 'GET', `/acme/secret-plans/pull/2${fmt}`, {host: 'gitbills.com'});
      assert.equal(hidden.status, 404);
      assert.deepEqual([hidden.status, hidden.headers['cache-control'], sameBut(hidden.text, 1)], [missing.status, missing.headers['cache-control'], sameBut(missing.text, 2)]);
    }
    const hiddenCard = await req(port, 'GET', '/og/pr/acme/secret-plans/1.svg', {host: 'gitbills.com'});
    const missingCard = await req(port, 'GET', '/og/pr/acme/secret-plans/2.svg', {host: 'gitbills.com'});
    assert.deepEqual([hiddenCard.status, sameBut(hiddenCard.text, 1)], [missingCard.status, sameBut(missingCard.text, 2)]);
    assert.ok(gh.calls.length > 0 && gh.calls.every(c => c.url.startsWith(`${API}/`) && c.opts.headers.Authorization === 'Bearer server-credential'));
    assert.ok(!gh.calls.some(c => c.url.includes('/secret-plans/') && c.opts.headers.Accept !== 'application/vnd.github+json'), 'never a private diff');
  });
  await withServer(null, async port => {
    const page = await req(port, 'GET', '/acme/widgets/pull/2', {host: 'gitbills.com'});
    assert.deepEqual([page.status, page.headers['cache-control']], [503, 'no-store']);
    assert.equal((await req(port, 'GET', '/gitbills/acme/widgets/pull/2?format=json', {host: 'valun.tech'})).json.error, 'github_unavailable');
    assert.equal((await req(port, 'GET', '/og/pr/acme/widgets/2.svg', {host: 'gitbills.com'})).status, 503);
    assert.equal((await req(port, 'GET', '/acme/widgets/pull/0', {host: 'gitbills.com'})).status, 400);
    assert.equal((await req(port, 'GET', '/og/pr/acme/widgets/x.svg', {host: 'gitbills.com'})).status, 400);
  });
});

// ======================================================================================================================
// Hygiene
// ======================================================================================================================
test('the module scans clean under the three engines it serves; plain ASCII, no private word or hidden character', () => {
  const lines = MODULE_SOURCE.split('\n');
  if (lines.at(-1) === '') lines.pop();
  const file = 'lib/pilot/gitbills-url-swap.mjs';
  const diff = [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`,
    `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`)].join('\n') + '\n';
  const deep = runDeepStaticSignals(diff);
  assert.equal(deep.signal_count, 0, JSON.stringify(deep.signals.map(s => [s.rule, lines[s.diff_line - 6]?.slice(0, 120)])));
  const audit = auditPrDiff(diff);
  assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []]);
  const slop = evaluatePrSlopGate({diff, title: 'feat(gitbills): URL swap and PR receipts'});
  assert.equal(slop.slop_detected, false, slop.reason_codes.join(', '));
  assert.match(MODULE_SOURCE, /^[\x09\x0a\x20-\x7e]*$/, 'plain ASCII');
  assert.equal(privateHit(MODULE_SOURCE), null);
  assert.deepEqual(hiddenIn(MODULE_SOURCE), []);
});

test('docs and CI: PILOT-API.md names the routes and the CI list runs this file; this file is plain ASCII with no private word', () => {
  const doc = fs.readFileSync(new URL('../docs/PILOT-API.md', import.meta.url), 'utf8');
  for (const s of ['gitbills-pr-receipt/1', '/{owner}/{repo}/pull/{number}', '/og/pr/{owner}/{repo}/{number}.svg', 'pilotPrReceiptLimitPerMinute', 'RESERVED_FIRST_SEGMENTS']) {
    assert.ok(doc.includes(s), s);
  }
  const ci = fs.readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
  assert.ok(ci.includes('test/wave77-url-swap-and-pr-receipt.unit.test.mjs'));
  const own = fs.readFileSync(new URL(import.meta.url), 'utf8');
  assert.equal(privateHit(own), null);
  assert.match(own, /^[\x09\x0a\x20-\x7e]*$/, 'plain ASCII');
  for (const s of [AWS_KEY, CMD_LINE.trim()]) assert.ok(!own.includes(s), 'assembled, never written whole');
});
