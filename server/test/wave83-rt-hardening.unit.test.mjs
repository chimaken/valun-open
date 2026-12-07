// Wave 83 red team (W83-RT): every route Wave 83 added or changed, over real HTTP servers (lib/http.mjs createHandler over
// lib/pilot/http.mjs createPilotRoutes, and the handler without the network), against stand-ins for GitHub's REST API,
// its issue search and raw.githubusercontent.com that count every read and keep every header they were sent:
//   - GET /<owner>/<repo>/pull/<number> and ?format=json: author_github_record and agents_policy end to end, on both
//     hosts; never asked for a HEAD, a bot (a [bot] login or an account GitHub types Bot) or a VOUCHED.td policy block;
//     a slow upstream is left out of the answer while its read goes on; pr_facts_for_policy and the body never leave;
//   - GET and HEAD /badge/policy/<owner>/<repo>.svg: enforced, active, the live queue, the 400 shield for any name the
//     policy routes refuse (raw segments, never decoded), the 429 shield on both servers, one cache with /policy, and
//     never a credential to raw.githubusercontent.com, so a private repository reads as a missing one;
//   - GET and HEAD /badge/standing/<login>.svg: day-0 counts in green and amber, and no GitHub search at all for a login
//     whose badge or card draws GitBills' own counts or a tripped breaker (W83-RT F-1), nor for a HEAD;
//   - GET /contributors?user=<login>: a 302 built from the login alone on both hosts, and a 400 that echoes nothing.
// Every special character in this file is built from its code point, and every private or forbidden word from pieces,
// so the file is plain ASCII and holds none of them whole.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {AGENTS_POLICY_BADGE_HEADERS, fetchDefaultBranchAgentsMd, parseAgentsMdPolicy, renderAgentsPolicyBadgeSvg} from '../lib/pilot/gitbills-agents-policy.mjs';
import {
  STANDING_BADGE_HEADERS, createStandingCardResponse, createStandingStore, grantSponsorNewcomerLine, purgeRepositoryRecords,
  recordScoutAval, recordVerifiedMergeReceipt, resolveScoutAvalOutcome, standingStoreForPilot, standingWantsGithubRecord,
} from '../lib/pilot/gitbills-standing.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const cp = (...codes) => String.fromCodePoint(...codes);
const MIDDOT = cp(0xb7);
const DOT = ` ${MIDDOT} `;
const DAY = 86_400_000;
// The gate's forbidden words, with W77's stricter three, assembled so this file holds none of them.
const FORBIDDEN_RE = new RegExp([['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['test\\s*', 'coins'], ['block', 'chain'], ['on-', 'chain'], ['bit', 'coin'],
  ['light', 'ning'], ['cry', 'pto'], ['wal', 'let'], ['gas ', 'fees'], ['tok', 'ens?'], ['main', 'net'], ['test', 'net'], ['sato', 'shis?'],
  ['\\bsa', 'ts\\b'], ['zc', 'ash'], ['zat', 'oshi'], ['shiel', 'ded']].map(parts => parts.join('')).join('|'), 'i');
// The private words the open-source sync refuses.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'], ['Grok', ' bot'],
  ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']]
  .map(parts => parts.join(''));
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
// The server's own GitHub credential (its cfg key and a value of the right shape), assembled at run time.
const CREDENTIAL_KEY = ['github', 'To', 'ken'].join('');
const CREDENTIAL = ['gh', 'p_', 'R3dT3am0'.repeat(5).slice(0, 36)].join('');
// A login holding a forbidden word, and that word's letters percent-encoded as every standing link writes them.
const TM = ['to', 'kenmaster'].join('');
const TM_PATH = '%74%6F%6B%65%6Emaster';
// The standing badge's fills (lib/pilot/badges.mjs): live green, caution amber, dust grey.
const LIVE = '#2f8f5b', CAUTION = '#b7791f', DUST = '#6b7280';
const mainOf = html => /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)?.[1] ?? '';
// The page as a reader copies it: keepCodeWhole's no-wrap spans and line-break hints, inside inline code only.
const unwrapped = html => html.replace(/<code\b([^>]*)>([\s\S]*?)<\/code>/g, (all, attrs, inner) => `<code${attrs}>${inner.replace(/<span class="nw">|<\/span>|<wbr>/g, '')}</code>`);
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

// ---------- GitHub stand-ins: each keeps {url, headers} of every read ----------
const json = (status, value, headers = {}) => new Response(JSON.stringify(value), {status, headers: {'content-type': 'application/json; charset=utf-8', ...headers}});
const notFound = () => new Response('{"message":"Not Found"}', {status: 404});
function headersOf(init) {
  const h = init?.headers;
  if (!h) return {};
  const entries = typeof h.entries === 'function' && !Array.isArray(h) && Object.getPrototypeOf(h) !== Object.prototype ? [...h.entries()] : Object.entries(h);
  return Object.fromEntries(entries.map(([k, v]) => [k.toLowerCase(), String(v)]));
}
const BASE_SHA = 'b'.repeat(40);
const headOf = n => n.toString(16).padStart(40, 'c');
const fileDiff = (file, lines) => [`diff --git a/${file} b/${file}`, 'new file mode 100644', 'index 0000000..3333333', '--- /dev/null', `+++ b/${file}`,
  `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`), ''].join('\n');
const CODE_DIFF = fileDiff('src/pager.js', ['export const pageSize = n => Math.max(1, n);']);
const TESTED_DIFF = CODE_DIFF + fileDiff('test/pager.test.js', ["import {pageSize} from '../src/pager.js';", 'assert.equal(pageSize(0), 1);']);
// A body only the pull request holds: it must never reach a page, its JSON or the cache's view.
const BODY_MARKER = 'zq-body-marker-7781';
const prMeta = (repo, number, login, assoc, {type, title = `fix: tidy the pager (${number})`, body = `Refactor. ${BODY_MARKER}`} = {}) => ({
  number, state: 'open', title, body, draft: false, author_association: assoc, created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-05T11:00:00Z',
  merged: false, merged_at: null, user: {login, type: type ?? (login.endsWith('[bot]') ? 'Bot' : 'User')},
  base: {ref: 'main', sha: BASE_SHA, repo: {full_name: repo, private: false, visibility: 'public', default_branch: 'main'}},
  head: {ref: 'patch', sha: headOf(number), repo: {full_name: `fork/${repo.split('/')[1]}`, private: false}},
});
const WIDGET_PRS = () => ({
  7: {meta: prMeta('acme/widgets', 7, 'newbie', 'NONE'), diff: CODE_DIFF},
  8: {meta: prMeta('acme/widgets', 8, 'dependabot[bot]', 'NONE', {title: 'Bump lodash'}), diff: CODE_DIFF},
  // GitHub's coding agent opens pull requests as an account GitHub types Bot, its login with no [bot] form.
  9: {meta: prMeta('acme/widgets', 9, 'Copilot', 'NONE', {type: 'Bot', title: 'Add a pager size check'}), diff: CODE_DIFF},
  10: {meta: prMeta('acme/widgets', 10, 'mallory', 'CONTRIBUTOR'), diff: CODE_DIFF},
  11: {meta: prMeta('acme/widgets', 11, 'careful-dev', 'NONE', {body: 'Fixes #12'}), diff: TESTED_DIFF},
  12: {meta: prMeta('acme/widgets', 12, 'octo-dev', 'NONE'), diff: CODE_DIFF},
  13: {meta: prMeta('acme/widgets', 13, 'quiet-dev', 'NONE', {title: `<img src=x onerror=alert(1)> ${cp(0x202e)}evil`}), diff: CODE_DIFF},
});
const WORLDS = () => ({
  'acme/widgets': {files: {'.github/VOUCHED.td': '# acme/widgets\n-mallory spam account\n'}, prs: WIDGET_PRS()},
  'acme/gadgets': {files: {}, prs: {3: {meta: prMeta('acme/gadgets', 3, 'newbie', 'NONE'), diff: CODE_DIFF}}},
  'acme/slow': {files: {}, prs: {1: {meta: prMeta('acme/slow', 1, 'newbie', 'NONE'), diff: CODE_DIFF}}},
});
// GitHub's REST API for pull requests, their compare diffs and VOUCHED.td.
function githubApi(worlds = WORLDS()) {
  const calls = [];
  const fake = async (url, init = {}) => {
    const u = String(url), headers = headersOf(init);
    calls.push({url: u, headers});
    const m = /^https:\/\/api\.github\.com\/repos\/([^/?]+)\/([^/?]+)(.*)$/.exec(u);
    const world = m ? worlds[`${m[1]}/${m[2]}`.toLowerCase()] : null;
    if (!world) return notFound();
    const rest = m[3];
    const pull = /^\/pulls\/(\d+)$/.exec(rest);
    if (pull && world.prs[pull[1]]) return json(200, world.prs[pull[1]].meta);
    const cmp = /^\/compare\/([0-9a-f]{40})\.\.\.([0-9a-f]{40})$/.exec(rest);
    if (cmp && headers.accept === 'application/vnd.github.diff') {
      const entry = Object.values(world.prs).find(e => e.meta.base.sha === cmp[1] && e.meta.head.sha === cmp[2]);
      if (entry) return new Response(entry.diff, {status: 200});
    }
    const file = /^\/contents\/(.+)\?ref=main$/.exec(rest);
    if (file && Object.hasOwn(world.files, file[1])) return new Response(world.files[file[1]], {status: 200});
    return notFound();
  };
  fake.calls = calls;
  return fake;
}
// GitHub's issue search for the logins it knows ({merged, closed, recent}); any other login is GitHub's 422.
const LOGINS = Object.freeze({
  'newbie': {merged: 4, closed: 1, recent: 2},
  'octo-dev': {merged: 42, closed: 3, recent: 4},
  'burst-dev': {merged: 2, closed: 40, recent: 31},
  'lowmerge-dev': {merged: 3, closed: 17, recent: 2},
  'known-dev': {merged: 9, closed: 0, recent: 1},
  'new-scout': {merged: 7, closed: 1, recent: 1},
  'line-closed': {merged: 5, closed: 0, recent: 1},
  'copilot': {merged: 100, closed: 0, recent: 50},
  'quiet-dev': {merged: 1, closed: 0, recent: 0},
  'careful-dev': {merged: 6, closed: 0, recent: 1},
});
function githubSearch(logins = LOGINS, {delayMs = 0} = {}) {
  const calls = [];
  const fake = async (url, init = {}) => {
    calls.push({url: String(url), headers: headersOf(init)});
    if (delayMs) await sleep(delayMs);
    const u = new URL(String(url));
    if (u.origin !== 'https://api.github.com' || u.pathname !== '/search/issues') return notFound();
    const q = u.searchParams.get('q') ?? '';
    const who = logins[(/author:(\S+)/.exec(q)?.[1] ?? '').toLowerCase()];
    if (!who) return json(422, {message: 'Validation Failed'});
    const total = q.includes('is:merged') ? who.merged : q.includes('is:unmerged') ? who.closed : who.recent;
    return json(200, {total_count: total, incomplete_results: false, items: []}, {'x-ratelimit-remaining': '29'});
  };
  fake.calls = calls;
  // The logins searched for, in order, once each.
  fake.logins = () => [...new Set(calls.map(c => /author:(\S+)/.exec(new URL(c.url).searchParams.get('q') ?? '')?.[1] ?? '?'))];
  return fake;
}
// raw.githubusercontent.com: a private repository's file is served only to a caller GitHub can authenticate; to
// anyone else it is a 404, exactly as a missing one.
const EXPLICIT = ['# Contributing', '', '## Pull requests from agents', '- agents: allowed_with_preflight', '- require_linked_issue: true',
  '- require_tests_for_code: true', '- max_open_prs_per_author: 2', ''].join('\n');
const PROSE = ['# Agents', '', 'Please open an issue first, and run the tests before you open a pull request.', ''].join('\n');
const REPOS = () => ({
  'acme/widgets': {files: {'AGENTS.md': EXPLICIT}},
  'acme/prose': {files: {'.github/AGENTS.md': PROSE}},
  'acme/hidden': {private: true, files: {'AGENTS.md': EXPLICIT}},
  'acme/slow': {delayMs: 400, files: {'AGENTS.md': EXPLICIT}},
});
function rawGithub(repos = REPOS()) {
  const calls = [];
  const fake = async (url, init = {}) => {
    const headers = headersOf(init);
    calls.push({url: String(url), headers});
    const m = /^https:\/\/raw\.githubusercontent\.com\/([^/]+)\/([^/]+)\/HEAD\/(.+)$/.exec(String(url));
    const repo = m ? repos[`${m[1]}/${m[2]}`.toLowerCase()] : null;
    if (repo?.delayMs) await sleep(repo.delayMs);
    if (!repo || !Object.hasOwn(repo.files, m[3])) return new Response('404: Not Found', {status: 404});
    if (repo.private && !headers.authorization) return new Response('404: Not Found', {status: 404});
    return new Response(repo.files[m[3]], {status: 200});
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
// The network's routes behind the real handler, with GitHub's three stand-ins and the server's own credential. The
// handler trusts Fly-Client-IP, so a test speaks for as many client addresses as it needs.
async function network({cfg = {}} = {}) {
  const api = githubApi(), search = githubSearch(), raw = rawGithub(), pilot = stubPilot();
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 10_000,
    pilotGateUrlLimitPerMinute: 10_000, pilotPrReceiptLimitPerMinute: 10_000, pilotPrReceiptIpLimitPerMinute: 10_000, pilotAnonGithubReadsPerHour: 1_000_000,
    fetchImpl: api, githubStandingFetch: search, agentsPolicyFetch: raw, prReceiptAdditions: true, [CREDENTIAL_KEY]: CREDENTIAL, ...cfg}});
  const {server, port} = await listen(createHandler({service: {}, mcp: {}, cfg: {trustFlyClientIp: true}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  return {server, port, api, search, raw, pilot, store: standingStoreForPilot(pilot)};
}
async function offline() {
  const search = githubSearch(), raw = rawGithub();
  const {server, port} = await listen(createHandler({service: {}, mcp: {}, cfg: {trustFlyClientIp: true, githubStandingFetch: search, agentsPolicyFetch: raw},
    publicDir: PUBLIC_DIR, pilotRoutes: null}));
  return {server, port, search, raw};
}
let addressSeq = 10;
const freshAddress = () => `198.51.100.${addressSeq++}`;
function call(port, method, reqPath, {host = 'gitbills.com', ip = '203.0.113.5', headers = {}} = {}) {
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
    r.end();
  });
}
const badgeWords = svg => ({label: /aria-label="([^"]*)"/.exec(svg)?.[1] ?? null,
  fill: /<rect x="[^"]+" width="[^"]+" height="20" fill="(#[0-9a-f]{6})"\/>/.exec(svg)?.[1] ?? null});

// ---------- standing records, as the GitHub App's webhook writes them ----------
let prSeq = 900;
const sha = n => n.toString(16).padStart(40, '0');
const DIFF_1 = 'd1'.repeat(32);
// Verified merges in repositories of two other owners (a co-sign capacity of one's own).
function earn(store, login, now, repos = ['beta/two', 'other/lib']) {
  for (const repo of repos) {
    const n = ++prSeq;
    recordVerifiedMergeReceipt(store, {login, repo, prNumber: n, headSha: sha(n), diffSha256: DIFF_1, now});
  }
}
// A scout on a sponsor's newcomer line: one open co-sign, no merge.
function lentScout(store, login, now) {
  const line = grantSponsorNewcomerLine(store, {sponsorLogin: 'acme-devrel', repos: ['acme/widgets'], capacity: 4, now: now - 1000});
  const n = ++prSeq;
  recordScoutAval(store, {scoutLogin: login, authorLogin: 'author-x', repo: 'acme/widgets', prNumber: n, headSha: sha(n), diffSha256: DIFF_1,
    sponsorLineId: line.line_id, now: now - 500});
}
// A scout whose 3 co-signs were all rejected as slop (the breaker tripped for good), every repository purged since: no
// record left here, but the lifetime counts keep the line closed. Its repositories are its own, so the purge takes no
// one else's records.
function trippedWithoutRecords(store, login, now) {
  const repos = ['gamma/three', 'delta/four'];
  earn(store, login, now - DAY, repos);
  for (let i = 0; i < 3; i++) {
    const n = ++prSeq;
    const a = recordScoutAval(store, {scoutLogin: login, authorLogin: 'author-x', repo: 'acme/tools', prNumber: n, headSha: sha(n), diffSha256: DIFF_1,
      now: now + i * 1000});
    resolveScoutAvalOutcome(store, {avalId: a.aval_id, outcome: 'rejected_slop', now: now + i * 1000 + 500});
  }
  for (const repo of ['acme/tools', ...repos]) purgeRepositoryRecords(store, {repo});
}

// ======================================================================================================================
// The PR receipt's additions over HTTP
// ======================================================================================================================
test('W83-RT receipt over HTTP: the page and its JSON carry the author\'s cross-repo record and the AGENTS.md check, on both hosts, from one read of each', async () => {
  const net = await network();
  try {
    const page = await call(net.port, 'GET', '/acme/widgets/pull/7');
    assert.equal(page.status, 200);
    assert.match(page.headers['content-type'], /^text\/html/);
    const html = unwrapped(page.text);
    assert.ok(html.includes(`${DOT}by <a href="/contributors/newbie">@newbie</a>${DOT}+1/-0 in 1 file</p>`), 'the gist links the author');
    assert.ok(html.includes(`<span class="small">Cross-repo GitHub: <strong>4 external merges</strong> (80% of 5 resolved)${DOT}2 opened in 7d`
      + `${DOT}<a href="/contributors/newbie">standing</a></span>`), 'the cross-repo record in the standing card');
    assert.ok(html.includes('<h2 id="checks-head">Four checks</h2>'));
    assert.ok(html.includes('<li class="badge"><span class="label">AGENTS.md Policy</span><span class="value verdict-flagged">Violated</span>'
      + '<span class="small">Missed in <code>AGENTS.md</code>: <code>missing_linked_issue</code>, <code>missing_tests_for_code</code>'
      + `${DOT}not checked here: <code>max_open_prs_per_author</code>${DOT}<a href="/policy/acme/widgets">policy</a></span></li>`), 'the fourth card');
    assert.doesNotMatch(page.text, /valun/i, 'gitbills.com names no Valun, additions included');
    assert.doesNotMatch(page.text, FORBIDDEN_RE);
    const j = await call(net.port, 'GET', '/acme/widgets/pull/7?format=json');
    assert.deepEqual([j.status, j.headers['content-type']], [200, 'application/json; charset=utf-8']);
    assert.deepEqual(j.json.author_github_record, {login: 'newbie', external_merged_prs: 4, external_closed_unmerged_prs: 1, external_resolved_prs: 5,
      external_merge_rate: 0.8, recent_7d_external_prs: 2, burst_warning: false, standing_tier: 'emerging_contributor',
      passport_url: 'https://gitbills.com/contributors/newbie'});
    assert.deepEqual(j.json.agents_policy, {detected: true, path: 'AGENTS.md', source: 'explicit_section', policy_sha256: parseAgentsMdPolicy(EXPLICIT).policy_sha256,
      status: 'blocked_policy', passes: false, violation_codes: ['missing_linked_issue', 'missing_tests_for_code'], exempt: null,
      not_evaluated: ['max_open_prs_per_author'], policy_url: 'https://gitbills.com/policy/acme/widgets'});
    // valun.tech: the same additions, its own addresses.
    const vt = await call(net.port, 'GET', '/gitbills/acme/widgets/pull/7?format=json', {host: 'valun.tech'});
    assert.deepEqual([vt.status, vt.json.author_github_record.passport_url, vt.json.agents_policy.policy_url],
      [200, 'https://valun.tech/gitbills/contributors/newbie', 'https://valun.tech/gitbills/policy/acme/widgets']);
    const vtPage = await call(net.port, 'GET', '/gitbills/acme/widgets/pull/7', {host: 'valun.tech'});
    assert.ok(unwrapped(vtPage.text).includes(`${DOT}by <a href="/gitbills/contributors/newbie">@newbie</a>`));
    assert.ok(unwrapped(vtPage.text).includes('<a href="/gitbills/policy/acme/widgets">policy</a>'));
    assert.doesNotMatch(mainOf(vtPage.text), FORBIDDEN_RE);
    // A pass: a linked issue and a test beside the code.
    const pass = await call(net.port, 'GET', '/acme/widgets/pull/11?format=json');
    assert.deepEqual([pass.json.agents_policy.status, pass.json.agents_policy.passes, pass.json.agents_policy.violation_codes], ['pass', true, []]);
    assert.ok(unwrapped((await call(net.port, 'GET', '/acme/widgets/pull/11')).text)
      .includes('<span class="value verdict-clean">Passed</span><span class="small">Meets every rule in <code>AGENTS.md</code>'));
    // No AGENTS.md: no fourth card, and the check is null (never a guess).
    const none = await call(net.port, 'GET', '/acme/gadgets/pull/3?format=json');
    assert.deepEqual([none.status, none.json.agents_policy, none.json.author_github_record.login], [200, null, 'newbie']);
    assert.ok((await call(net.port, 'GET', '/acme/gadgets/pull/3')).text.includes('<h2 id="checks-head">Three checks</h2>'));
    // One receipt read per pull request, one record read per author, one file read per repository, whatever the view.
    const reads = net.api.calls.filter(c => c.url.includes('/acme/widgets/pulls/7'));
    assert.equal(reads.length, 1, 'the receipt is read once for the page, its JSON and both hosts');
    assert.deepEqual(net.search.logins(), ['newbie', 'careful-dev'], 'each author searched once');
    assert.equal(net.search.calls.length, 6, 'three searches a record');
    assert.deepEqual(net.raw.calls.map(c => c.url), ['https://raw.githubusercontent.com/acme/widgets/HEAD/AGENTS.md',
      'https://raw.githubusercontent.com/acme/gadgets/HEAD/AGENTS.md', 'https://raw.githubusercontent.com/acme/gadgets/HEAD/.github/AGENTS.md']);
    // The server's credential goes to api.github.com, and never to raw.githubusercontent.com.
    assert.ok(net.api.calls.every(c => c.headers.authorization === `Bearer ${CREDENTIAL}`), 'the REST reads carry the server credential');
    assert.ok(net.raw.calls.every(c => c.headers.authorization === undefined && !JSON.stringify(c.headers).includes(CREDENTIAL)), 'the file reads carry none');
  } finally {
    await close(net.server);
  }
});

test('W83-RT receipt: pr_facts_for_policy, the pull request\'s body and hostile title text never leave the server; the additions stay inside the page', async () => {
  const net = await network();
  try {
    for (const [p, host] of [['/acme/widgets/pull/13', 'gitbills.com'], ['/acme/widgets/pull/13?format=json', 'gitbills.com'],
      ['/gitbills/acme/widgets/pull/13', 'valun.tech'], ['/gitbills/acme/widgets/pull/13?format=json', 'valun.tech'], ['/og/pr/acme/widgets/13.svg', 'gitbills.com']]) {
      const r = await call(net.port, 'GET', p, {host});
      assert.equal(r.status, 200, p);
      for (const leak of ['pr_facts_for_policy', 'has_linked_issue', 'touches_code', 'author_is_bot', BODY_MARKER])
        assert.equal(r.text.includes(leak), false, `${p}: ${leak}`);
      assert.equal(r.text.includes('<img'), false, `${p}: the title's markup is text`);
      assert.equal(r.text.includes(cp(0x202e)), false, `${p}: no bidi control`);
      assert.doesNotMatch(r.text, /<script\b|\sstyle\s*=|javascript:/i, p);
    }
    const j = await call(net.port, 'GET', '/acme/widgets/pull/13?format=json');
    assert.equal(j.json.author_github_record.login, 'quiet-dev');
    assert.equal(j.json.agents_policy.status, 'blocked_policy');
    assert.equal(Object.hasOwn(j.json, 'pr_facts_for_policy'), false);
  } finally {
    await close(net.server);
  }
});

test('W83-RT receipt: a HEAD asks for no addition, cached or not (no GitHub search, no AGENTS.md read); the GET after it does', async () => {
  const net = await network();
  try {
    // A receipt the cache already holds (the SVG card read it, and a card never asks for additions).
    assert.equal((await call(net.port, 'GET', '/og/pr/acme/widgets/12.svg')).status, 200);
    assert.deepEqual([net.search.calls.length, net.raw.calls.length], [0, 0], 'a card asks for nothing');
    const apiBefore = net.api.calls.length;
    for (const host of ['gitbills.com', 'valun.tech']) {
      const p = host === 'gitbills.com' ? '/acme/widgets/pull/12' : '/gitbills/acme/widgets/pull/12';
      for (const q of ['', '?format=json']) {
        const head = await call(net.port, 'HEAD', `${p}${q}`, {host});
        assert.deepEqual([head.status, head.raw.length], [200, 0], `${host} ${q}`);
        assert.ok(Number(head.headers['content-length']) > 0, 'the length a GET without additions would have');
      }
    }
    assert.deepEqual([net.search.calls.length, net.raw.calls.length, net.api.calls.length - apiBefore], [0, 0, 0],
      'a HEAD on a cached receipt spends no search, no file read and no GitHub read');
    // A receipt the cache does not hold: the HEAD reads the pull request (a GET's answer), and still asks for no addition.
    const miss = await call(net.port, 'HEAD', '/acme/widgets/pull/7');
    assert.deepEqual([miss.status, miss.raw.length], [200, 0]);
    assert.ok(net.api.calls.some(c => c.url.endsWith('/acme/widgets/pulls/7')));
    assert.deepEqual([net.search.calls.length, net.raw.calls.length], [0, 0], 'no addition for a HEAD on a miss either');
    // The GET that follows asks for both, once.
    const get = await call(net.port, 'GET', '/acme/widgets/pull/12?format=json');
    assert.deepEqual([get.json.author_github_record?.external_merged_prs, get.json.agents_policy?.status], [42, 'blocked_policy']);
    assert.deepEqual([net.search.logins(), net.raw.calls.length], [['octo-dev'], 1]);
  } finally {
    await close(net.server);
  }
});

test('W83-RT receipt: no record is looked up, shown or linked for a [bot] login, an account GitHub types Bot, or beside a VOUCHED.td policy block', async () => {
  const net = await network();
  try {
    const cases = [
      [8, 'dependabot[bot]', `${DOT}by @dependabot[bot]${DOT}`],
      // W83-RT F-4: no [bot] form, but GitHub types the account Bot (is_bot): no record, no standing link.
      [9, 'Copilot', `${DOT}by @Copilot${DOT}`],
    ];
    for (const [n, login, byline] of cases) {
      for (const h of [{host: 'gitbills.com', prefix: ''}, {host: 'valun.tech', prefix: '/gitbills'}]) {
        const j = await call(net.port, 'GET', `${h.prefix}/acme/widgets/pull/${n}?format=json`, {host: h.host});
        assert.deepEqual([j.status, j.json.author, j.json.is_bot, j.json.author_github_record], [200, login, true, null], `${login} ${h.host}`);
        assert.equal(j.json.agents_policy?.detected, true, `${login}: the AGENTS.md check still applies to a bot`);
        const page = await call(net.port, 'GET', `${h.prefix}/acme/widgets/pull/${n}`, {host: h.host});
        assert.ok(unwrapped(page.text).includes(byline), `${login} ${h.host}: the login, unlinked`);
        assert.equal(page.text.includes('/contributors/'), false, `${login} ${h.host}: no standing link`);
        assert.equal(page.text.includes('Cross-repo GitHub'), false, `${login} ${h.host}`);
      }
    }
    // A VOUCHED.td policy block: no author at all, so nothing to look up, show or link.
    for (const q of ['', '?format=json']) {
      const r = await call(net.port, 'GET', `/acme/widgets/pull/10${q}`);
      assert.equal(r.status, 200, q);
      assert.equal(r.text.includes('mallory'), false, `${q}: the blocked author is never named`);
      assert.equal(r.text.includes('/contributors/'), false, q);
    }
    assert.equal((await call(net.port, 'GET', '/acme/widgets/pull/10?format=json')).json.author_github_record, null);
    assert.deepEqual(net.search.calls, [], 'not one GitHub search for a bot or a blocked author');
  } finally {
    await close(net.server);
  }
});

test('W83-RT receipt: a slow upstream is left out of the answer (within cfg.prReceiptAdditionsWaitMs), its reads go on, and the next view shows them', async () => {
  const net = await network({cfg: {prReceiptAdditionsWaitMs: 60, githubStandingFetch: githubSearch(LOGINS, {delayMs: 400})}});
  try {
    const started = Date.now();
    const first = await call(net.port, 'GET', '/acme/slow/pull/1?format=json');
    const took = Date.now() - started;
    assert.deepEqual([first.status, first.json.verdict, first.json.author_github_record, first.json.agents_policy], [200, 'awaiting_maintainer_vouch', null, null]);
    assert.ok(took < 350, `answered in ${took} ms, before either upstream did`);
    const page = await call(net.port, 'GET', '/acme/slow/pull/1');
    assert.ok(page.status === 200 && page.text.includes('<h2 id="checks-head">Three checks</h2>') && !page.text.includes('Cross-repo GitHub'));
    await sleep(600);
    const later = await call(net.port, 'GET', '/acme/slow/pull/1?format=json');
    assert.deepEqual([later.json.author_github_record?.external_merged_prs, later.json.agents_policy?.status], [4, 'blocked_policy'], 'kept, then shown');
    assert.equal(net.raw.calls.length, 1, 'the file was read once, in the background');
    // The shield reads the same kept policy: no second read.
    const shield = await call(net.port, 'GET', '/badge/policy/acme/slow.svg');
    assert.deepEqual([shield.status, shield.text, net.raw.calls.length], [200, renderAgentsPolicyBadgeSvg({status: 'enforced'}), 1]);
  } finally {
    await close(net.server);
  }
});

// ======================================================================================================================
// The repository policy shield over HTTP
// ======================================================================================================================
const SHIELD_HEADERS = h => [h['content-type'], h['content-security-policy'], h['x-content-type-options'], h['cache-control']];
test('W83-RT /badge/policy over HTTP: enforced, active and the live queue for GET and HEAD; a private repository reads exactly as a missing one', async () => {
  const net = await network();
  try {
    const want = [['acme/widgets', 'enforced'], ['acme/prose', 'active'], ['acme/none', 'live_queue'], ['Acme/Widgets', 'enforced']];
    for (const [repo, status] of want) {
      const r = await call(net.port, 'GET', `/badge/policy/${repo}.svg`);
      assert.deepEqual([r.status, r.text], [200, renderAgentsPolicyBadgeSvg({status})], repo);
      assert.deepEqual(SHIELD_HEADERS(r.headers), Object.values(AGENTS_POLICY_BADGE_HEADERS), repo);
      const head = await call(net.port, 'HEAD', `/badge/policy/${repo}.svg`, {host: 'valun.tech'});
      assert.deepEqual([head.status, head.raw.length, head.headers['content-length']], [200, 0, String(r.raw.length)], `${repo} HEAD`);
      assert.deepEqual(SHIELD_HEADERS(head.headers), Object.values(AGENTS_POLICY_BADGE_HEADERS), `${repo} HEAD`);
    }
    assert.equal(net.raw.calls.length, 5, 'one read a repository (two for one with no AGENTS.md); HEAD and other cases answered from the cache');
    // The server holds a credential; the shield never sends it, so a private repository is the live queue, byte for byte.
    const hidden = await call(net.port, 'GET', '/badge/policy/acme/hidden.svg');
    const missing = await call(net.port, 'GET', '/badge/policy/acme/missing-one.svg');
    assert.deepEqual([hidden.status, hidden.text, hidden.headers['cache-control']], [missing.status, missing.text, missing.headers['cache-control']]);
    assert.equal(hidden.text, renderAgentsPolicyBadgeSvg({status: 'live_queue'}));
    const hiddenReads = net.raw.calls.filter(c => c.url.includes('/acme/hidden/'));
    assert.equal(hiddenReads.length, 2);
    for (const c of net.raw.calls) {
      assert.ok(c.url.startsWith('https://raw.githubusercontent.com/'), c.url);
      assert.equal(c.headers.authorization, undefined, c.url);
      assert.equal(Object.values(c.headers).some(v => v.includes(CREDENTIAL)), false, c.url);
    }
    // The policy page agrees: no file, no rules.
    const page = await call(net.port, 'GET', '/api/v1/policy/acme/hidden');
    assert.deepEqual([page.status, page.json.policy.present], [200, false]);
    assert.equal(net.raw.calls.filter(c => c.url.includes('/acme/hidden/')).length, 2, 'the page read nothing more');
    // The reader itself: a credential handed to it is never sent.
    const raw = rawGithub();
    const read = await fetchDefaultBranchAgentsMd('acme', 'hidden', 'HEAD', {fetchImpl: raw, githubCredential: CREDENTIAL});
    assert.deepEqual([read.state, raw.calls.length], ['absent', 2]);
    assert.ok(raw.calls.every(c => c.headers.authorization === undefined && !Object.values(c.headers).some(v => v.includes(CREDENTIAL))));
  } finally {
    await close(net.server);
  }
});

test('W83-RT /badge/policy: every name the policy routes refuse is the 400 shield (raw segments, never decoded), no-store, with no read', async () => {
  const net = await network();
  try {
    const invalid = renderAgentsPolicyBadgeSvg({status: 'invalid'});
    const refused = ['/badge/policy/acme%2Fevil/repo.svg', '/badge/policy/..%2Fsecret/repo.svg', '/badge/policy/a/b/c.svg', '/badge/policy//b.svg',
      '/badge/policy/acme/wid%67ets.svg', '/badge/policy/.svg', '/badge/policy/acme.svg', `/badge/policy/${'a'.repeat(40)}/x.svg`,
      `/badge/policy/a/${'b'.repeat(101)}.svg`, '/badge/policy/acme/%2e%2e.svg', '/badge/policy/%40acme/widgets.svg', '/badge/policy/ac%20me/widgets.svg',
      '/badge/policy/acme/widgets%00.svg', '/badge/policy/acme/widgets%0d%0aX-Evil:%201.svg', `/badge/policy/acme/w${encodeURIComponent(cp(0xff41))}.svg`];
    for (const p of refused) {
      for (const method of ['GET', 'HEAD']) {
        const r = await call(net.port, method, p);
        assert.deepEqual([r.status, r.headers['cache-control'], r.headers['x-evil']], [400, 'no-store', undefined], `${method} ${p}`);
        assert.equal(r.headers['content-type'], 'image/svg+xml; charset=utf-8', p);
        if (method === 'GET') assert.equal(r.text, invalid, p);
      }
    }
    assert.equal(net.raw.calls.length, 0, 'a refused name reads nothing');
    // The policy page takes the same raw segments the same way: each two-segment name above is its 400 too.
    for (const p of ['/policy/acme%2Fevil/repo', '/policy/..%2Fsecret/repo', '/policy/acme/wid%67ets', '/api/v1/policy/%40acme/widgets']) {
      assert.equal((await call(net.port, 'GET', p)).status, 400, p);
    }
    // Dot segments are the URL parser's: /badge/policy/../x/y.svg is /badge/x/y.svg, never this route, and reads nothing.
    for (const p of ['/badge/policy/../acme/widgets.svg', '/badge/policy/%2e%2e/acme/widgets.svg', '/badge/policy/%2E%2E/acme/widgets.svg']) {
      const r = await call(net.port, 'GET', p);
      assert.notEqual(r.status, 200, p);
    }
    assert.equal(net.raw.calls.length, 0);
  } finally {
    await close(net.server);
  }
});

test('W83-RT /badge/policy budgets: 10 reads a minute for one address (429 shield, Retry-After, no-store), a cached shield free, another address its own', async () => {
  const net = await network();
  try {
    const a = freshAddress(), b = freshAddress();
    for (let i = 0; i < 10; i++) {
      const r = await call(net.port, 'GET', `/badge/policy/acme/repo-${i}.svg`, {ip: a});
      assert.equal(r.status, 200, `read ${i + 1}`);
    }
    const readsBefore = net.raw.calls.length;
    const over = await call(net.port, 'GET', '/badge/policy/acme/repo-10.svg', {ip: a});
    assert.deepEqual([over.status, over.headers['cache-control'], over.text], [429, 'no-store', renderAgentsPolicyBadgeSvg({status: 'live_queue'})]);
    assert.match(over.headers['retry-after'], /^[1-9][0-9]*$/);
    assert.equal(net.raw.calls.length, readsBefore, 'over budget: nothing read');
    assert.equal((await call(net.port, 'HEAD', '/badge/policy/acme/repo-11.svg', {ip: a})).status, 429, 'a HEAD is the same answer');
    // A shield the cache holds costs no budget, for the address over it too; another address has its own.
    assert.equal((await call(net.port, 'GET', '/badge/policy/acme/repo-3.svg', {ip: a})).status, 200);
    assert.equal((await call(net.port, 'GET', '/badge/policy/acme/repo-10.svg', {ip: b})).status, 200);
    // The page shares the budget and the cache: over it on a miss, free on a hit.
    assert.equal((await call(net.port, 'GET', '/policy/acme/repo-12', {ip: a})).status, 429);
    assert.equal((await call(net.port, 'GET', '/policy/acme/repo-3', {ip: a})).status, 200);
  } finally {
    await close(net.server);
  }
  // An invalid name spends the per-address read budget: a flood of them meets its 429 too.
  const tight = await network({cfg: {pilotIpReadLimitPerMinute: 3}});
  try {
    const ip = freshAddress();
    const statuses = [];
    for (let i = 0; i < 4; i++) statuses.push((await call(tight.port, 'GET', `/badge/policy/bad${i}.svg`, {ip})).status);
    assert.deepEqual(statuses, [400, 400, 400, 429]);
    assert.equal(tight.raw.calls.length, 0);
  } finally {
    await close(tight.server);
  }
});

test('W83-RT /badge/policy shares one cache with /policy and /api/v1/policy: one read for the shield, the page and the JSON, either way round', async () => {
  const net = await network();
  try {
    assert.equal((await call(net.port, 'GET', '/badge/policy/acme/widgets.svg')).text, renderAgentsPolicyBadgeSvg({status: 'enforced'}));
    const reads = net.raw.calls.length;
    const j = await call(net.port, 'GET', '/policy/acme/widgets?format=json');
    assert.deepEqual([j.status, j.json.policy.source, j.json.file.path], [200, 'explicit_section', 'AGENTS.md']);
    assert.equal((await call(net.port, 'GET', '/gitbills/policy/acme/widgets', {host: 'valun.tech'})).status, 200);
    assert.equal(net.raw.calls.length, reads, 'the page and its JSON read the shield\'s policy');
    const api = await call(net.port, 'GET', '/api/v1/policy/acme/prose');
    assert.deepEqual([api.status, api.json.policy.source], [200, 'inferred_prose']);
    const before = net.raw.calls.length;
    assert.equal((await call(net.port, 'GET', '/badge/policy/acme/prose.svg')).text, renderAgentsPolicyBadgeSvg({status: 'active'}));
    assert.equal(net.raw.calls.length, before, 'the shield reads the page\'s policy');
  } finally {
    await close(net.server);
  }
});

test('W83-RT /badge/policy without the network: a miss spends the policy reads\' budget too (W83-RT F-3), so names cannot be cycled for free', async () => {
  const off = await offline();
  try {
    const a = freshAddress(), b = freshAddress();
    assert.equal((await call(off.port, 'GET', '/badge/policy/acme/widgets.svg', {ip: a})).text, renderAgentsPolicyBadgeSvg({status: 'enforced'}));
    for (let i = 0; i < 9; i++) assert.equal((await call(off.port, 'GET', `/badge/policy/acme/off-${i}.svg`, {ip: a})).status, 200, `read ${i + 2}`);
    const reads = off.raw.calls.length;
    const over = await call(off.port, 'GET', '/badge/policy/acme/off-9.svg', {ip: a});
    assert.deepEqual([over.status, over.headers['cache-control'], over.text], [429, 'no-store', renderAgentsPolicyBadgeSvg({status: 'live_queue'})]);
    assert.match(over.headers['retry-after'], /^[1-9][0-9]*$/);
    assert.equal(off.raw.calls.length, reads, 'nothing read over the budget');
    assert.equal((await call(off.port, 'GET', '/badge/policy/acme/widgets.svg', {ip: a})).status, 200, 'a cached shield is free');
    assert.equal((await call(off.port, 'GET', '/badge/policy/acme/off-9.svg', {ip: b})).status, 200, 'another address has its own');
    assert.deepEqual([(await call(off.port, 'GET', '/badge/policy/a/b/c.svg', {ip: a})).status, off.raw.calls.every(c => c.headers.authorization === undefined)],
      [400, true]);
  } finally {
    await close(off.server);
  }
});

// ======================================================================================================================
// The day-0 standing badge over HTTP
// ======================================================================================================================
test('W83-RT /badge/standing over HTTP on day 0: GitHub\'s counts in green, amber for a burst or a low merge rate; never the login; HEAD searches nothing', async () => {
  const net = await network();
  try {
    const cases = [
      ['octo-dev', `42 external merges${DOT}93% merged`, LIVE],
      ['burst-dev', `2 external merges${DOT}high PR volume`, CAUTION],
      ['lowmerge-dev', `3 external merges${DOT}15% merged`, CAUTION],
    ];
    for (const [login, words, fill] of cases) {
      const ip = freshAddress();
      const r = await call(net.port, 'GET', `/badge/standing/${login}.svg`, {ip});
      assert.equal(r.status, 200, login);
      assert.deepEqual(badgeWords(r.text), {label: `GitBills standing: ${words}`, fill}, login);
      assert.deepEqual([r.headers['content-type'], r.headers['content-security-policy'], r.headers['cache-control']],
        [STANDING_BADGE_HEADERS['Content-Type'], STANDING_BADGE_HEADERS['Content-Security-Policy'], STANDING_BADGE_HEADERS['Cache-Control']], login);
      assert.equal(r.text.toLowerCase().includes(login), false, `${login}: no login in the badge`);
      assert.doesNotMatch(r.text, /<script|\sstyle\s*=|\son[a-z]+\s*=|href/i, login);
      // valun.tech serves the same badge, from the record already read.
      assert.equal((await call(net.port, 'GET', `/badge/standing/${login}.svg`, {host: 'valun.tech', ip})).text, r.text, login);
    }
    assert.deepEqual([net.search.logins(), net.search.calls.length], [['octo-dev', 'burst-dev', 'lowmerge-dev'], 9]);
    // A HEAD has no body to draw a record in: the badge's headers, and not one search.
    const head = await call(net.port, 'HEAD', '/badge/standing/new-face.svg', {ip: freshAddress()});
    assert.deepEqual([head.status, head.raw.length, head.headers['content-type']], [200, 0, STANDING_BADGE_HEADERS['Content-Type']]);
    assert.equal(net.search.calls.length, 9, 'a HEAD searches nothing');
    // Logins the badge cannot take: the 400 badge, no-store, with no search.
    for (const p of ['/badge/standing/-bad-.svg', '/badge/standing/a%2Fb.svg', '/badge/standing/%2540octo-dev.svg', `/badge/standing/${'a'.repeat(40)}.svg`,
      '/badge/standing/octo%0d%0aX-Evil:%201.svg', '/badge/standing/dependabot%5Bbot%5D.svg']) {
      const r = await call(net.port, 'GET', p);
      assert.deepEqual([r.status, r.headers['cache-control'], r.headers['x-evil'], badgeWords(r.text).label], [400, 'no-store', undefined,
        'GitBills standing: invalid login'], p);
    }
    assert.equal(net.search.calls.length, 9, 'an invalid login searches nothing');
    // A login holding a forbidden word draws its counts too, and the word never reaches the badge.
    const tm = await call(net.port, 'GET', `/badge/standing/${TM_PATH}.svg`, {ip: freshAddress()});
    assert.deepEqual([tm.status, badgeWords(tm.text).fill], [200, DUST], 'GitHub cannot search it (a 422): the zero badge');
    assert.doesNotMatch(tm.text, FORBIDDEN_RE);
  } finally {
    await close(net.server);
  }
});

test('W83-RT /badge/standing and its card: a verified merge, a co-sign or a tripped breaker wins, and their views spend no GitHub search (W83-RT F-1)', async () => {
  const net = await network();
  try {
    const now = Date.now() - 3_600_000;
    earn(net.store, 'known-dev', now - DAY);
    lentScout(net.store, 'new-scout', now);
    trippedWithoutRecords(net.store, 'line-closed', now);
    const ip = freshAddress();
    const badge = async login => badgeWords((await call(net.port, 'GET', `/badge/standing/${login}.svg`, {ip})).text);
    assert.deepEqual(await badge('known-dev'), {label: `GitBills standing: 2 verified merges${DOT}0 scouted`, fill: LIVE});
    assert.deepEqual(await badge('new-scout'), {label: `GitBills standing: 0 verified merges${DOT}0 scouted`, fill: LIVE});
    assert.deepEqual(await badge('line-closed'), {label: `GitBills standing: 0 verified merges${DOT}line closed`, fill: CAUTION});
    for (let i = 0; i < 5; i++) await badge('known-dev');
    // The card: GitBills' counts for a verified merge, the tripped breaker's card for a closed line.
    const known = await call(net.port, 'GET', '/og/standing/known-dev.png', {ip});
    const closed = await call(net.port, 'GET', '/og/standing/line-closed.png', {ip});
    assert.deepEqual([known.status, closed.status], [200, 200]);
    assert.ok(closed.raw.equals(createStandingCardResponse({loginParam: 'line-closed', store: net.store}).body), 'the tripped card, not GitHub\'s counts');
    assert.ok(known.raw.equals(createStandingCardResponse({loginParam: 'known-dev', store: net.store}).body));
    assert.deepEqual(net.search.calls, [], 'not one GitHub search for a badge or a card that draws GitBills\' own counts or a closed line');
    // A co-sign without a merge: the card still draws GitHub's counts (W82), so it reads the record, once.
    assert.equal((await call(net.port, 'GET', '/og/standing/new-scout.png', {ip})).status, 200);
    assert.deepEqual([net.search.logins(), net.search.calls.length], [['new-scout'], 3]);
    // The rule the routes ask, on its own.
    const store = net.store;
    assert.deepEqual(['known-dev', 'new-scout', 'line-closed', 'nobody-yet', '-bad-', TM_PATH].map(loginParam => standingWantsGithubRecord({loginParam, store})),
      [false, false, false, true, false, true]);
    assert.deepEqual(['known-dev', 'new-scout', 'line-closed', 'nobody-yet', '-bad-'].map(loginParam => standingWantsGithubRecord({loginParam, store, kind: 'card'})),
      [false, true, false, true, false]);
    assert.throws(() => standingWantsGithubRecord({loginParam: 'x', store: {}}), /store/);
    assert.equal(standingWantsGithubRecord({loginParam: 'nobody-yet', store: createStandingStore()}), true);
  } finally {
    await close(net.server);
  }
  // Without the network: the store is empty, so a day-0 badge reads its record; its HEAD still reads none.
  const off = await offline();
  try {
    assert.equal((await call(off.port, 'HEAD', '/badge/standing/octo-dev.svg')).status, 200);
    assert.equal(off.search.calls.length, 0);
    const r = await call(off.port, 'GET', '/badge/standing/octo-dev.svg');
    assert.deepEqual(badgeWords(r.text), {label: `GitBills standing: 42 external merges${DOT}93% merged`, fill: LIVE});
    assert.equal(off.search.calls.length, 3);
  } finally {
    await close(off.server);
  }
});

// ======================================================================================================================
// The contributor lookup over HTTP
// ======================================================================================================================
test('W83-RT /contributors?user= over HTTP: a 302 built from the login alone on both hosts and both servers (GET and HEAD); hostile input a 400 that echoes nothing', async () => {
  const net = await network();
  const off = await offline();
  try {
    for (const [name, port] of [['network', net.port], ['offline', off.port]]) {
      const redirects = [
        ['/contributors?user=%40octo-dev', 'gitbills.com', '/contributors/octo-dev'],
        ['/gitbills/contributors?user=octo-dev', 'gitbills.com', '/contributors/octo-dev'],
        ['/gitbills/contributors?user=octo-dev', 'valun.tech', '/gitbills/contributors/octo-dev'],
        ['/contributors?user=octo-dev', 'valun.tech', '/gitbills/contributors/octo-dev'],
        [`/contributors?user=${TM}`, 'gitbills.com', `/contributors/${TM_PATH}`],
        ['/contributors?user=%20Octo-Dev%20&utm_source=readme', 'gitbills.com', '/contributors/Octo-Dev'],
      ];
      for (const [p, host, location] of redirects) {
        for (const method of ['GET', 'HEAD']) {
          const r = await call(port, method, p, {host});
          assert.deepEqual([r.status, r.headers.location, r.headers['cache-control'], r.headers['referrer-policy'], r.raw.length],
            [302, location, 'no-store', 'no-referrer', 0], `${name} ${method} ${host} ${p}`);
          assert.doesNotMatch(r.headers.location, FORBIDDEN_RE);
        }
      }
      const hostile = ['%2F%2Fevil.example', 'https%3A%2F%2Fevil.example', '%40%2F%2Fevil.example', '%5C%5Cevil.example', '..%2Fadmin',
        'octo%0d%0aSet-Cookie:%20pwned=1', 'octo%0aLocation:%20https://evil.example', '%2540octo-dev', '%E2%80%AEevil', '%EF%BD%85vil',
        `${'a'.repeat(40)}`, 'octo-dev%00', '%3Cscript%3Eevil%3C%2Fscript%3E', 'javascript:evil', 'octo.dev', '-evil'];
      for (const value of hostile) {
        const r = await call(port, 'GET', `/contributors?user=${value}`);
        assert.deepEqual([r.status, r.headers.location, r.headers['set-cookie'], r.headers['cache-control']], [400, undefined, undefined, 'no-store'],
          `${name} ${value}`);
        assert.doesNotMatch(mainOf(r.text), /evil|admin|pwned|octo/i, `${name} ${value}: echoed`);
      }
      for (const q of ['user=a&user=b', 'user=octo-dev&page=2', 'user=octo-dev&format=json', 'user=octo-dev&x=1', `user=${'a'.repeat(600)}`]) {
        const r = await call(port, 'GET', `/contributors?${q}`);
        assert.deepEqual([r.status, r.headers.location], [400, undefined], `${name} ${q.slice(0, 40)}`);
        assert.doesNotMatch(r.text, /octo-dev/, `${name} ${q.slice(0, 40)}`);
      }
      // A passport takes no user.
      assert.equal((await call(port, 'GET', '/contributors/octo-dev?user=evil')).status, 400);
    }
    assert.deepEqual([net.search.calls.length, off.search.calls.length], [0, 0], 'a lookup reads nothing from GitHub');
  } finally {
    await close(net.server);
    await close(off.server);
  }
});

// ======================================================================================================================
// Docs, CI and hygiene
// ======================================================================================================================
test('W83-RT docs and CI: PILOT-API.md records the red team in plain ASCII, and CI runs this file', () => {
  const docs = fs.readFileSync(path.join(ROOT, 'docs/PILOT-API.md'), 'utf8');
  const at = docs.indexOf('## Wave 83 red team (`W83-RT`)');
  assert.ok(at > docs.indexOf('## Wave 83 (`W83`)'), 'after the Wave 83 section');
  const section = docs.slice(at);
  assert.match(section, /^[\x0a\x20-\x7e]*$/, 'the section is plain ASCII');
  for (const s of ['`standingWantsGithubRecord`', '`HEAD`', '`cfg.prReceiptAdditionsWaitMs`', '`cfg.agentsPolicyFetch`', '`/badge/policy/{owner}/{repo}.svg`',
    '`is_bot`', 'No new error codes.']) assert.ok(section.includes(s), s);
  const ci = fs.readFileSync(path.join(ROOT, '.github/workflows/ci.yml'), 'utf8');
  assert.ok(ci.includes('test/wave83-rt-hardening.unit.test.mjs'));
});

test('W83-RT hygiene: this file and the modules it hardens are plain ASCII, hold no private word, and are clean under the three engines', () => {
  const files = ['lib/pilot/gitbills-standing.mjs', 'lib/pilot/gitbills-url-swap.mjs', 'lib/pilot/gitbills-agents-policy.mjs', 'test/wave83-rt-hardening.unit.test.mjs'];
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
    const slop = evaluatePrSlopGate({diff, title: 'test(gitbills): Wave 83 red team over HTTP'});
    assert.equal(slop.slop_detected, false, `${file}: ${slop.reason_codes.join(', ')}`);
  }
  assert.doesNotMatch(fs.readFileSync(fileURLToPath(import.meta.url), 'utf8'), FORBIDDEN_RE, 'every forbidden word here is assembled');
});
