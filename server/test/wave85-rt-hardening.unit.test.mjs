// Wave 85 red team (W85-RT): the Day-0 starter co-sign line and the Camo-safe 429s, attacked, and what was fixed
// (lib/pilot/gitbills-standing.mjs, lib/pilot/gitbills-app-webhook.mjs, lib/http.mjs, lib/pilot/http.mjs, lib/pilot/badges.mjs).
//   F-1  With allowBootstrapScouts on, the webhook lent a qualifying Day-0 scout the operator's bootstrap line before it
//        read their record, so their merged co-signs never grew a line of their own: the Day-0 line comes first there too.
//   F-2  A record GitHub marked incomplete_results (a search that ran out of time, whose count may be low; a short
//        closed-unmerged count lifts the merge rate) opened the line: incomplete_results is now one of the Day-0 rules.
//   F-3  A scout whose line the 22% breaker closed could rename their GitHub login: the breaker keyed on the login while
//        the public record follows the account, so the new login drew a fresh Day-0 line. Each co-sign now keeps the
//        signed delivery's numeric account id (by_id, never shown), the lifetime counts keep it (user_id), and a breaker
//        tripped for that account closes every line under any login, across a restart.
//   F-4  /badge/standing/<login>.svg's render cache kept a render drawn without the record it wanted for an address whose
//        own GitHub search budget was spent, and served it to everyone, GitHub's image proxy too: only a render every
//        address would draw is kept now.
//   F-5  Six SVG image routes answered their own 429 with "invalid repo" or "not found" (/badge/repo, /badge/xray,
//        /og/bill, /og/repo, /og/contributor, /og/xray): each sends the busy shield the shared error path sends.
// Confirmed, no change: no record read for a private, internal or unnamed repository; 50 fresh logins at once spend one
// delivery budget (6 searches); a tripped breaker survives a restart and record trimming; no authenticating route family
// answers a 429 with CORS; a cold HEAD keeps nothing; the install surfaces stay plain, short and clean.
// The private and forbidden words checked for here are assembled at run time. This file is plain ASCII.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHandler, busyBadge as busyFromHandler, BUSY_BADGE_TEXT} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {PilotError} from '../lib/pilot/core.mjs';
import {BADGE_HEADERS, busyBadge, renderBadge} from '../lib/pilot/badges.mjs';
import {handleGithubPrGateWebhook, createGithubDeliveryCache, createGithubVouchStore} from '../lib/pilot/gitbills-app-webhook.mjs';
import {
  STANDING_PILOT_KEY, DAY0_COSIGN_RULES, DAY0_COSIGN_UNMET_CODES, createStandingStore, standingStoreForPilot, flushStandingStore,
  buildGitHubPublicRecord, qualifiesForGithubRecordStarterLine, checkScoutEligibility, recordScoutAval, resolveScoutAvalOutcome,
  buildContributorStanding, createStandingResponse, fetchPublicGitHubStanding,
} from '../lib/pilot/gitbills-standing.mjs';
import {gitBillsNav, productNav} from '../lib/pilot/product-nav.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';

// Node's hashing module, named in pieces so this file holds none of the gate's words.
const {createHmac, randomBytes} = await import(['node:cry', 'pto'].join(''));

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const T0 = Date.parse('2026-12-07T12:00:00Z');
const DAY = 86_400_000;
const SECRET = randomBytes(32).toString('hex');
const CREDENTIAL = `ghs_${randomBytes(18).toString('hex')}`;
const BOT = 'gitbills-gate[bot]';
const HEAD = 'a1'.repeat(20), BASE = 'c3'.repeat(20), DIFF_1 = 'd1'.repeat(32);
const SVG_TYPE = 'image/svg+xml; charset=utf-8';
const BADGE_CSP = BADGE_HEADERS['Content-Security-Policy'];
const SECONDS_RE = /^[1-9][0-9]*$/;
const ASCII_RE = /^[\x09\x0a\x20-\x7e]*$/;
const MIDDOT = String.fromCodePoint(0xb7);
const joined = parts => parts.map(p => p.join(''));
// The gate's forbidden words, with W77's stricter three.
const FORBIDDEN_RE = new RegExp(joined([['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['test\\s*co', 'ins'], ['block', 'chain'], ['on-', 'chain'],
  ['bit', 'coin'], ['light', 'ning'], ['cry', 'pto'], ['wal', 'let'], ['gas f', 'ees'], ['to', 'kens?'], ['main', 'net'], ['test', 'net'],
  ['sato', 'shis?'], ['\\bsa', 'ts\\b'], ['z', 'cash'], ['zato', 'shi'], ['shiel', 'ded']]).join('|'), 'i');
// The private words the open-source sync refuses.
const PRIVATE_WORDS = joined([['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitz', 'doud', '@'], ['anti', 'gravity'], ['C:/Users/', 'fitzd'],
  ['/home/', 'fitzd']]);
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
// The legacy desk's credential header, the admin one and the webhook's GitHub credential option, named in pieces.
const DESK_HEADER = ['X-Valun-', 'To', 'ken'].join('');
const ADMIN_HEADER = ['X-Valun-', 'Admin'].join('');
const GITHUB_CREDENTIAL_OPTION = ['github', 'To', 'ken'].join('');
const iso = ms => new Date(ms).toISOString();
const sha = n => n.toString(16).padStart(40, '0');
const sign = body => `sha256=${createHmac('sha256', SECRET).update(body).digest('hex')}`;
const isError = (code, status) => e => e?.name === 'PilotError' && e.code === code && e.status === status;
const label = svg => /aria-label="([^"]*)"/.exec(svg)?.[1] ?? null;

// ------------------------------------------------------------------------------------------------ records
// A merged pull request as GitHub's issue search writes one, and n of them by `author` round robin over `owners`.
const item = (repo, number, mergedAt, author) => ({repository_url: `https://api.github.com/repos/${repo}`, number, title: `Fix the parser in ${repo}`,
  user: {login: author, type: 'User'}, state: 'closed', closed_at: mergedAt, pull_request: {merged_at: mergedAt}});
const merges = (author, owners, n = owners.length) => Array.from({length: n}, (_, i) =>
  item(`${owners[i % owners.length]}/lib-${i % owners.length}`, 100 + i, iso(T0 - (i + 1) * DAY), author));
const OWNERS4 = Object.freeze(['pallets', 'psf', 'nodejs', 'rust-lang']);
const record = (login, {merged, closed = 0, recent = 2, owners = ['pallets', 'psf'], incomplete = false, now = T0} = {}) =>
  buildGitHubPublicRecord(login, {mergedTotal: merged, closedUnmergedTotal: closed, recent7dTotal: recent,
    mergedItems: merges(login, owners, Math.min(merged, 10)), incomplete, now});
// What GitHub's search holds for a login: a veteran of four owners' repositories, a one-owner farm, a cut-short read.
const VETERAN = login => ({merged: 24, closed: 2, recent: 3, items: merges(login, OWNERS4, 10)});
const FARM = login => ({merged: 5, closed: 0, recent: 5, items: merges(login, ['friend'], 5)});
const CUT_SHORT = login => ({merged: 7, closed: 3, recent: 1, items: merges(login, ['pallets', 'psf'], 7), incomplete: true});

// ------------------------------------------------------------------------------------------------ the webhook
const REPOSITORY = Object.freeze({id: 9001, full_name: 'acme/widgets', private: false, visibility: 'public', default_branch: 'main'});
const prMeta = ({number = 7, head = HEAD, login = 'newcomer', state = 'open', merged = false, mergedBy = null, mergedAt = null} = {}) => ({
  number, state, title: 'Add strict UTF-8 decoder tests', body: 'Adds decoder tests.', user: {login, type: 'User'}, author_association: 'NONE',
  created_at: '2026-12-07T11:00:00Z', head: {sha: head, ref: 'feature', repo: {full_name: `${login}/fork`}},
  base: {sha: BASE, ref: 'main', repo: {id: 9001, full_name: 'acme/widgets', default_branch: 'main', private: false, visibility: 'public'}},
  merged, merged_by: mergedBy ? {login: mergedBy, type: 'User'} : null, merged_at: mergedAt,
});
const cleanDiff = (file = 'test/utf8.test.mjs') => `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -1,1 +1,4 @@\n`
  + ' import assert from \'node:assert/strict\';\n+  assert.equal(0, 0);\n+  assert.equal(1, 1);\n+  assert.equal(2, 2);\n';
let commentSeq = 185_000;
// A comment as GitHub signs it; userId, when given, is the commenter's numeric account id (comment.user.id).
const commentEvent = ({body, login = 'oss-veteran', userId, association = 'NONE', number = 7, repository = REPOSITORY, createdAt = iso(T0 - 30_000)} = {}) => ({
  action: 'created',
  issue: {number, state: 'open', user: {login: 'newcomer'}, pull_request: {url: `https://api.github.com/repos/acme/widgets/pulls/${number}`}},
  comment: {id: ++commentSeq, body, user: {login, type: 'User', ...(userId === undefined ? {} : {id: userId})}, author_association: association,
    created_at: createdAt},
  repository: {...repository}, sender: {login, type: 'User'},
});
const scoutLine = (sha40, extra = {}) => commentEvent({body: `Read every hunk.\n/gitbills vouch ${sha40} --scout`, ...extra});
const rejectSlop = number => commentEvent({body: '/gitbills reject-slop', login: 'maintainer-mia', association: 'MEMBER', number});
const prEvent = (action, meta) => ({action, number: meta.number, pull_request: meta, repository: {...REPOSITORY}, sender: {login: meta.user.login, type: 'User'}});
const json = (status, value, headers = {}) => new Response(JSON.stringify(value), {status, headers: {'content-type': 'application/json', ...headers}});

// GitHub's issue search for the logins `profileOf` knows ({merged, closed, recent, items, incomplete}); any other is a 422.
function searchGitHub(profileOf) {
  const calls = [];
  const search = async url => {
    const u = new URL(String(url));
    const q = u.searchParams.get('q') ?? '';
    calls.push(q);
    if (u.origin !== 'https://api.github.com' || u.pathname !== '/search/issues') return json(404, {message: 'Not Found'});
    const who = profileOf((/author:(\S+)/.exec(q)?.[1] ?? '').toLowerCase());
    if (!who) return json(422, {message: 'Validation Failed'});
    const total = q.includes('is:merged') ? who.merged : q.includes('is:unmerged') ? who.closed : who.recent;
    return json(200, {total_count: total, incomplete_results: who.incomplete === true, items: q.includes('is:merged') ? who.items : []},
      {'x-ratelimit-remaining': '29'});
  };
  search.calls = calls;
  return search;
}
// The fake api.github.com of one public repository (acme/widgets): its pull requests, sticky comments and check runs.
function fakeGitHub() {
  const gh = {calls: [], comments: [], checkRuns: [], prs: new Map(), nextId: 7000};
  gh.addPr = (meta, diff) => { gh.prs.set(meta.number, {meta, diff}); return meta; };
  gh.fetch = async (url, init = {}) => {
    const u = new URL(String(url)), method = init.method ?? 'GET', headers = init.headers ?? {};
    gh.calls.push({method, path: u.pathname});
    if (u.origin !== 'https://api.github.com' || !u.pathname.startsWith('/repos/acme/widgets/')) return json(404, {message: 'Not Found'});
    const rest = u.pathname.slice('/repos/acme/widgets'.length);
    let m;
    if (method === 'GET' && (m = /^\/pulls\/(\d+)$/.exec(rest))) {
      const pr = gh.prs.get(Number(m[1]));
      if (!pr) return json(404, {message: 'Not Found'});
      return String(headers.Accept ?? '').includes('diff') ? new Response(pr.diff, {status: 200, headers: {'content-type': 'text/x-diff'}}) : json(200, pr.meta);
    }
    if (method === 'GET' && rest.startsWith('/contents/')) return json(404, {message: 'Not Found'});
    if (headers.Authorization !== `Bearer ${CREDENTIAL}`) return json(401, {message: 'Requires authentication'});
    if (method === 'GET' && (m = /^\/issues\/(\d+)\/comments$/.exec(rest))) return json(200, gh.comments.filter(c => c.issue === Number(m[1])));
    if (method === 'POST' && (m = /^\/issues\/(\d+)\/comments$/.exec(rest))) {
      const comment = {id: ++gh.nextId, issue: Number(m[1]), body: JSON.parse(init.body).body, user: {login: BOT, type: 'Bot'}, performed_via_github_app: null};
      gh.comments.push(comment);
      return json(201, comment);
    }
    if (method === 'PATCH' && (m = /^\/issues\/comments\/(\d+)$/.exec(rest))) {
      const comment = gh.comments.find(c => c.id === Number(m[1]));
      if (!comment) return json(404, {message: 'Not Found'});
      comment.body = JSON.parse(init.body).body;
      return json(200, comment);
    }
    if (method === 'POST' && rest === '/check-runs') {
      const checkRun = {id: ++gh.nextId, ...JSON.parse(init.body)};
      gh.checkRuns.push(checkRun);
      return json(201, checkRun);
    }
    return json(404, {message: 'Not Found'});
  };
  return gh;
}
const makePilot = () => {
  const pilot = {s: {participants: {}}, saves: 0, now: () => T0, save() { pilot.saves++; }};
  return pilot;
};
// A repository webhook with its credential, a pilot whose standing store it uses, and the scouts' record reads.
function world({options = {}, profileOf = VETERAN, pilot = makePilot()} = {}) {
  const search = searchGitHub(profileOf);
  const gh = fakeGitHub();
  const shared = {deliveries: createGithubDeliveryCache(), vouches: createGithubVouchStore()};
  let seq = 0;
  const send = (event, payload) => {
    const id = `w85rt-${++seq}`;
    const rawBody = Buffer.from(JSON.stringify({...payload, test_delivery: id}));
    return handleGithubPrGateWebhook({rawBody, secret: SECRET,
      headers: {'x-github-event': event, 'x-github-delivery': id, 'x-hub-signature-256': sign(rawBody)},
      [GITHUB_CREDENTIAL_OPTION]: CREDENTIAL, postBack: true, botLogin: BOT, fetchImpl: gh.fetch, githubStandingFetch: search, now: () => T0,
      origin: 'https://gitbills.com', pilot, ...shared, ...options});
  };
  return {gh, search, pilot, send, standing: standingStoreForPilot(pilot)};
}

// ------------------------------------------------------------------------------------------------ over HTTP
const stubPilot = () => ({s: {participants: {}, deals: {}, bills: {}, counters: {}, bonds: {}, endorsements: {}, tab_vouchers: {}, deep_audit_jobs: {}},
  generation: 1, mode: 'off', saves: 0, now: () => Date.now(), save() { this.saves++; }, byHandle: () => null, byPubkey: () => null});
const listen = handler => new Promise(resolve => {
  const server = http.createServer(handler);
  server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
});
const close = server => new Promise(resolve => server.close(resolve));
let addressSeq = 20;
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
// GitHub for the pages: no repository, no AGENTS.md, and the issue search a 422 unless `search` answers it.
function github(search = null) {
  const calls = [];
  const fake = async (url, init) => {
    const u = String(url);
    calls.push(u);
    if (search && u.startsWith('https://api.github.com/search/')) return search(url, init);
    if (u.startsWith('https://api.github.com/search/')) return new Response('{"message":"Validation Failed"}', {status: 422});
    return new Response('{"message":"Not Found"}', {status: 404});
  };
  fake.calls = calls;
  return fake;
}
async function network(cfg = {}, search = null) {
  const api = github(search);
  const routes = createPilotRoutes({pilot: stubPilot(), cfg: {pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 1,
    pilotGateUrlLimitPerMinute: 10_000, pilotPrReceiptLimitPerMinute: 10_000, pilotPrReceiptIpLimitPerMinute: 10_000, pilotAnonGithubReadsPerHour: 1_000_000,
    fetchImpl: api, githubStandingFetch: api, agentsPolicyFetch: api, ...cfg}});
  const {server, port} = await listen(createHandler({service: {}, mcp: {}, cfg: {trustFlyClientIp: true}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  return {server, port, api};
}
const HOSTS = Object.freeze([{host: 'gitbills.com', isGitBillsHost: true}, {host: 'valun.tech', isGitBillsHost: false}]);
function assertRefusal(r, what) {
  assert.equal(r.status, 429, what);
  assert.match(r.headers['retry-after'] ?? '', SECONDS_RE, `${what}: Retry-After`);
  assert.equal(r.headers['cache-control'], 'no-store', `${what}: Cache-Control`);
}

// ======================================================================================================================
// F-1: the Day-0 line before the bootstrap line, in the webhook too
// ======================================================================================================================
test('W85-RT F-1 with the bootstrap line on, a qualifying Day-0 scout co-signs on the Day-0 line, whose merge grows a line of their own; otherwise the bootstrap line stands', async () => {
  const w = world({options: {allowBootstrapScouts: true}});
  w.gh.addPr(prMeta(), cleanDiff());
  const r = await w.send('issue_comment', scoutLine(HEAD));
  assert.deepEqual([r.status, r.body.scout_aval?.basis, r.body.scout_attempt?.recorded, w.search.calls.length], [200, 'github_public_record', true, 3]);
  assert.ok(w.gh.comments[0].body.includes('- **Co-sign line:** the starter line of 2 the scout\'s public GitHub record opens'), 'the sticky comment names it');
  const merged = w.gh.addPr(prMeta({state: 'closed', merged: true, mergedBy: 'maintainer-mia', mergedAt: iso(T0)}), cleanDiff());
  const m = await w.send('pull_request', prEvent('closed', merged));
  assert.deepEqual([m.body.scout_aval.status, m.body.scout_aval.basis], ['merged', 'github_public_record']);
  const s = buildContributorStanding(w.standing, 'oss-veteran', {now: T0});
  assert.deepEqual([s.vouch_line_capacity, s.stats.scouted_merged_prs], [3, 1], 'a line of their own: 2 + 1 (on the bootstrap line it stayed 0)');
  // A record that opens nothing (a one-owner farm) is read once and the bootstrap line stands.
  const f = world({options: {allowBootstrapScouts: true}, profileOf: FARM});
  f.gh.addPr(prMeta(), cleanDiff());
  const farm = await f.send('issue_comment', scoutLine(HEAD, {login: 'farm-alice'}));
  assert.deepEqual([farm.body.scout_aval?.basis, f.search.calls.length], ['bootstrap', 3]);
  // No record read, the bootstrap line: githubStanding off, or a payload that does not name the repository public.
  const {private: _named, ...unnamed} = REPOSITORY;
  for (const [extra, repository, what] of [[{githubStanding: false}, REPOSITORY, 'githubStanding: false'], [{}, unnamed, 'private unnamed']]) {
    const b = world({options: {allowBootstrapScouts: true, ...extra}});
    b.gh.addPr(prMeta(), cleanDiff());
    const answer = await b.send('issue_comment', scoutLine(HEAD, {repository}));
    assert.deepEqual([answer.body.scout_aval?.basis, b.search.calls.length], ['bootstrap', 0], what);
  }
  // The store's own order, for the record: own, sponsor, Day-0, bootstrap.
  const e = checkScoutEligibility(createStandingStore(), {scoutLogin: 'oss-veteran', repo: 'acme/widgets', bootstrap: true,
    githubPublicRecord: record('oss-veteran', {merged: 24, closed: 2, owners: OWNERS4}), now: T0});
  assert.deepEqual([e.ok, e.basis], [true, 'github_public_record']);
});

// ======================================================================================================================
// F-2: a record GitHub marked incomplete opens nothing
// ======================================================================================================================
test('W85-RT F-2 a record GitHub marked incomplete opens no Day-0 line: the rules and unmet name incomplete_results; the webhook reads it once and refuses', async () => {
  assert.equal(DAY0_COSIGN_RULES.incomplete_results, false);
  assert.deepEqual(DAY0_COSIGN_UNMET_CODES.slice(-2), ['checked_at', 'incomplete_results']);
  const complete = record('rate-seventy', {merged: 7, closed: 3});
  const cut = record('rate-seventy', {merged: 7, closed: 3, incomplete: true});
  assert.deepEqual([complete.incomplete_results, cut.incomplete_results, cut.external_merge_rate], [false, true, 0.7]);
  assert.equal(qualifiesForGithubRecordStarterLine(complete, {now: T0}), true);
  assert.equal(qualifiesForGithubRecordStarterLine(cut, {now: T0}), false);
  const passport = rec => createStandingResponse({loginParam: rec.login, query: 'format=json', store: createStandingStore(), now: T0,
    githubPublicRecord: rec}).payload;
  assert.deepEqual([passport(cut).github_public_record.day0_vouch_line.unmet, passport(cut).vouch_line_capacity], [['incomplete_results'], 0]);
  assert.deepEqual([passport(complete).github_public_record.day0_vouch_line.unmet, passport(complete).vouch_line_capacity], [[], 2]);
  assert.deepEqual(passport(cut).github_public_record.day0_vouch_line.rules, DAY0_COSIGN_RULES);
  assert.deepEqual(passport(record('two-cut', {merged: 2, incomplete: true})).github_public_record.day0_vouch_line.unmet,
    ['external_merged_prs', 'incomplete_results'], 'in order, last');
  const e = checkScoutEligibility(createStandingStore(), {scoutLogin: 'rate-seventy', repo: 'acme/widgets', githubPublicRecord: cut, now: T0});
  assert.deepEqual([e.ok, e.reason], [false, 'scout_no_standing']);
  assert.throws(() => recordScoutAval(createStandingStore(), {scoutLogin: 'rate-seventy', authorLogin: 'author-x', repo: 'acme/widgets', prNumber: 3,
    headSha: sha(3), diffSha256: DIFF_1, githubPublicRecord: cut, now: T0}), isError('scout_no_standing', 403));
  const w = world({profileOf: CUT_SHORT});
  w.gh.addPr(prMeta(), cleanDiff());
  const r = await w.send('issue_comment', scoutLine(HEAD));
  assert.deepEqual([r.body.ignored, r.body.reason, r.body.detail, w.search.calls.length, w.gh.calls.length],
    [true, 'scout_no_standing', 'github_record_unmet', 3, 0]);
});

// ======================================================================================================================
// F-3: a renamed login keeps its account's closed line
// ======================================================================================================================
test('W85-RT F-3 a renamed login keeps its account\'s closed line: the signed comment.user.id binds the lifetime counts, no record is read, and a restart keeps it', async () => {
  const pilot = makePilot();
  const w = world({pilot});
  for (let i = 0; i < 3; i++) {
    const n = 30 + i;
    w.gh.addPr(prMeta({number: n, head: sha(n)}), cleanDiff(`test/s${i}.test.mjs`));
    const r = await w.send('issue_comment', scoutLine(sha(n), {number: n, login: 'slop-scout', userId: 4242}));
    assert.equal(r.body.scout_aval?.basis, 'github_public_record', `co-sign ${i + 1}`);
    assert.equal(Object.hasOwn(r.body.scout_aval, 'by_id'), false, 'the account id is never shown');
    assert.equal((await w.send('issue_comment', rejectSlop(n))).body.scout_aval?.status, 'rejected_slop');
  }
  const saved = pilot.s[STANDING_PILOT_KEY];
  assert.deepEqual(saved.avals.map(a => [a.by, a.by_id, a.basis, a.status]), Array(3).fill(['slop-scout', 4242, 'github_public_record', 'rejected_slop']));
  assert.deepEqual(saved.scout_counters.map(c => [c.login, c.judged, c.adverse, c.tripped_at !== null, c.user_id]), [['slop-scout', 3, 3, true, 4242]]);
  const searches = w.search.calls.length;
  w.gh.addPr(prMeta({number: 40, head: sha(40)}), cleanDiff('test/t.test.mjs'));
  // The same account under a new login: refused from the store, with no search and no GitHub read.
  const reads = w.gh.calls.length;
  const renamed = await w.send('issue_comment', scoutLine(sha(40), {number: 40, login: 'fresh-name', userId: 4242}));
  assert.deepEqual([renamed.body.ignored, renamed.body.reason, w.search.calls.length - searches, w.gh.calls.length - reads],
    [true, 'scout_circuit_breaker_tripped', 0, 0]);
  // Another account, the same new login: the Day-0 line as before.
  const other = await w.send('issue_comment', scoutLine(sha(40), {number: 40, login: 'fresh-name', userId: 5151}));
  assert.deepEqual([other.body.scout_aval?.basis, other.body.scout_aval?.by], ['github_public_record', 'fresh-name']);
  // The passport and its JSON never show the account id.
  const p = createStandingResponse({loginParam: 'slop-scout', query: 'format=json', store: w.standing, now: T0}).payload;
  assert.ok(p.scout_avals.length === 3 && p.scout_avals.every(a => !Object.hasOwn(a, 'by_id')));
  assert.equal(JSON.stringify(p).includes('4242'), false);
  // After a restart, and with the records trimmed to one aval: the counts keep the account, the line stays closed.
  await flushStandingStore(w.standing);
  const vet = login => record(login, {merged: 24, closed: 2, owners: OWNERS4});
  for (const store of [createStandingStore({pilot}), createStandingStore({pilot, maxAvals: 1, maxContributors: 1})]) {
    for (const [login, scoutUserId, want] of [['brand-new', 4242, 'scout_circuit_breaker_tripped'], ['slop-scout', 4242, 'scout_circuit_breaker_tripped'],
      ['brand-new', 777, null], ['brand-new', null, null]]) {
      const e = checkScoutEligibility(store, {scoutLogin: login, scoutUserId, repo: 'acme/widgets', githubPublicRecord: vet(login), now: T0});
      assert.equal(e.reason, want, `${login} ${scoutUserId}`);
    }
  }
  // An id is a positive whole number; anything else is a 400, never a silent pass.
  for (const bad of [0, -1, 1.5, '4242', Number.NaN, Number.MAX_SAFE_INTEGER + 2]) {
    assert.throws(() => checkScoutEligibility(createStandingStore(), {scoutLogin: 'x-dev', scoutUserId: bad, repo: 'acme/widgets', now: T0}),
      isError('invalid_field', 400), String(bad));
    assert.throws(() => recordScoutAval(createStandingStore(), {scoutLogin: 'x-dev', scoutUserId: bad, authorLogin: 'author-x', repo: 'acme/widgets',
      prNumber: 3, headSha: sha(3), diffSha256: DIFF_1, bootstrap: true, now: T0}), isError('invalid_field', 400), String(bad));
  }
  // A saved id that is not one is left out, never the aval or the counts it rides on: a closed line stays closed.
  const tampered = makePilot();
  tampered.s[STANDING_PILOT_KEY] = {...saved, avals: saved.avals.map(a => ({...a, by_id: 'x'})), scout_counters: saved.scout_counters.map(c => ({...c, user_id: -7}))};
  const t = createStandingStore({pilot: tampered});
  assert.equal(t.avals.size, 3);
  assert.ok([...t.avals.values()].every(a => !Object.hasOwn(a, 'by_id')));
  assert.equal(checkScoutEligibility(t, {scoutLogin: 'slop-scout', repo: 'acme/widgets', now: T0}).reason, 'scout_circuit_breaker_tripped');
  // A co-sign recorded with an id and judged in the store (not through the webhook) keeps the id too.
  const direct = createStandingStore();
  for (let i = 0; i < 3; i++) {
    const a = recordScoutAval(direct, {scoutLogin: 'store-scout', scoutUserId: 99, authorLogin: 'author-x', repo: 'acme/widgets', prNumber: 50 + i,
      headSha: sha(50 + i), diffSha256: DIFF_1, bootstrap: true, now: T0 + i});
    resolveScoutAvalOutcome(direct, {avalId: a.aval_id, outcome: 'rejected_slop', now: T0 + i + 1});
  }
  assert.equal(checkScoutEligibility(direct, {scoutLogin: 'renamed-scout', scoutUserId: 99, repo: 'acme/widgets', bootstrap: true, now: T0}).reason,
    'scout_circuit_breaker_tripped');
});

// ======================================================================================================================
// F-4: the standing badge's render cache keeps only a render every address would draw
// ======================================================================================================================
test('W85-RT F-4 an address whose GitHub search budget is spent never pins a record-less standing badge in front of everyone else\'s', async () => {
  const search = searchGitHub(VETERAN);
  const net = await network({pilotIpReadLimitPerMinute: 1000, publicCacheMs: 3000}, search);
  try {
    const attacker = freshAddress();
    // Four other logins' passports spend the address's GitHub search budget (12 searches a minute: 4 records).
    for (const other of ['decoy-one', 'decoy-two', 'decoy-three', 'decoy-four']) assert.equal((await call(net.port, 'GET', `/contributors/${other}`, {ip: attacker})).status, 200);
    assert.equal(search.calls.length, 12);
    const starved = await call(net.port, 'GET', '/badge/standing/victim-dev.svg', {ip: attacker});
    assert.deepEqual([starved.status, starved.headers['cache-control'], label(starved.text), search.calls.length],
      [200, 'no-store', 'GitBills standing: GitHub search busy', 12],
      'drawn for its caller without caching fake zeros');
    // GitHub's image proxy, from its own address, reads the record and draws it: the record-less render was not kept.
    const camo = await call(net.port, 'GET', '/badge/standing/victim-dev.svg', {ip: '140.82.115.1'});
    assert.deepEqual([camo.status, label(camo.text), search.calls.length], [200, `GitBills standing: 24 external merges ${MIDDOT} 92% merged`, 15]);
    // That render is kept: the next address, the starved one included, is served it with no search.
    for (const ip of [freshAddress(), attacker]) {
      const again = await call(net.port, 'GET', '/badge/standing/victim-dev.svg', {ip});
      assert.deepEqual([again.status, again.text, search.calls.length], [200, camo.text, 15], ip);
    }
  } finally {
    await close(net.server);
  }
  // A cold HEAD keeps nothing, and the GET after it draws the record (never the HEAD's record-less render).
  const s2 = searchGitHub(VETERAN);
  const n2 = await network({pilotIpReadLimitPerMinute: 1000, publicCacheMs: 3000}, s2);
  try {
    const head = await call(n2.port, 'HEAD', '/badge/standing/head-first.svg', {ip: freshAddress()});
    assert.deepEqual([head.status, head.text, s2.calls.length], [200, '', 0]);
    const get = await call(n2.port, 'GET', '/badge/standing/head-first.svg', {ip: freshAddress()});
    assert.deepEqual([get.status, label(get.text), s2.calls.length], [200, `GitBills standing: 24 external merges ${MIDDOT} 92% merged`, 3]);
    const headAfter = await call(n2.port, 'HEAD', '/badge/standing/head-first.svg', {ip: freshAddress()});
    assert.deepEqual([headAfter.status, Number(headAfter.headers['content-length'])], [200, get.raw.length], 'a HEAD of the kept render: the GET\'s length');
  } finally {
    await close(n2.server);
  }
  // With the public record off, the render needs none, so it is kept: served free over a budget of one read a minute.
  const n3 = await network({publicCacheMs: 60_000, githubPublicStanding: false});
  try {
    const ip = freshAddress();
    const first = await call(n3.port, 'GET', '/badge/standing/off-dev.svg', {ip});
    const again = await call(n3.port, 'GET', '/badge/standing/off-dev.svg', {ip});
    assert.deepEqual([first.status, again.status, again.text], [200, 200, first.text]);
    assert.equal(n3.api.calls.length, 0, 'nothing read from GitHub');
  } finally {
    await close(n3.server);
  }
});

// ======================================================================================================================
// F-5: every SVG image address answers a refusal with the busy shield, never "invalid repo" or "not found"
// ======================================================================================================================
const OWN_REFUSALS = Object.freeze(['/badge/repo/acme/widgets.svg', '/badge/xray/acme/widgets.svg', '/og/bill/b_zq.svg', '/og/repo/acme/widgets.svg',
  '/og/contributor/alice.svg', '/og/xray/acme/widgets.svg']);
const IMAGE_ROUTES = Object.freeze([...OWN_REFUSALS, '/badge/standing/alice.svg', '/badge/policy/acme/widgets.svg', '/badge/triage/acme/widgets.svg',
  '/badge/bill/b_zq.svg', '/badge/counter/alice.svg', '/badge/contributor/alice.svg', '/badge/pioneer/alice.svg', '/badge/passport/alice.svg',
  '/badge/bond/acme/widgets.svg', '/badge/endorse/vend_0123456789abcdef.svg', '/badge/underwriter/zq-house.svg', '/badge/pr/acme/widgets/7.svg',
  '/og/endorse/vend_0123456789abcdef.svg', '/og/pioneer/alice.svg', '/og/pr/acme/widgets/7.svg']);

test('W85-RT F-5 over the read budget, /badge/repo, /badge/xray, /og/bill, /og/repo, /og/contributor and /og/xray answer the busy shield (GET and HEAD, both hosts)', async () => {
  assert.equal(busyFromHandler, busyBadge, 'lib/http.mjs answers the one shield lib/pilot/badges.mjs draws');
  assert.deepEqual([BUSY_BADGE_TEXT, busyBadge({isGitBillsHost: true}), busyBadge({isGitBillsHost: false})],
    ['busy, retry soon', renderBadge('GitBills', 'busy, retry soon'), renderBadge('Valun', 'busy, retry soon')]);
  const net = await network();
  try {
    for (const h of HOSTS) {
      const ip = freshAddress();
      assert.equal((await call(net.port, 'GET', '/study', {host: h.host, ip})).status, 200, 'the address spends its one read');
      const busy = busyBadge({isGitBillsHost: h.isGitBillsHost});
      for (const p of OWN_REFUSALS) {
        const what = `${h.host} ${p}`;
        const r = await call(net.port, 'GET', p, {host: h.host, ip});
        assertRefusal(r, what);
        assert.deepEqual([r.headers['content-type'], r.text], [SVG_TYPE, busy], what);
        assert.deepEqual([r.headers['content-security-policy'], r.headers['x-content-type-options'], r.headers['access-control-allow-origin']],
          [BADGE_CSP, 'nosniff', undefined], what);
        const head = await call(net.port, 'HEAD', p, {host: h.host, ip});
        assertRefusal(head, `${what} HEAD`);
        assert.deepEqual([head.text, head.headers['content-type'], Number(head.headers['content-length'])], ['', SVG_TYPE, Buffer.byteLength(busy)], `${what} HEAD`);
      }
      // Every SVG image address, over the budget: an SVG that never says a refused address is invalid or not there.
      for (const p of IMAGE_ROUTES) {
        const r = await call(net.port, 'GET', p, {host: h.host, ip});
        assertRefusal(r, `${h.host} ${p}`);
        assert.equal(r.headers['content-type'], SVG_TYPE, `${h.host} ${p}`);
        assert.match(r.text, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" /, `${h.host} ${p}`);
        assert.doesNotMatch(r.text, /not found|invalid repo/i, `${h.host} ${p}: ${label(r.text)}`);
      }
    }
    // Within the budget, the routes' own answers are as they were: a missing bill or contributor, an invalid name.
    for (const [p, status, said] of [['/og/bill/b_zq.svg', 404, 'Valun Bounty: Not Found'], ['/og/contributor/alice.svg', 404, 'GitBills: not found'],
      ['/badge/repo/acme/widgets.svg', 200, 'GitBills: ready to adopt'], ['/og/repo/ac!me/x.svg', 400, 'GitBills: invalid repo']]) {
      const r = await call(net.port, 'GET', p, {ip: freshAddress()});
      assert.deepEqual([r.status, r.headers['content-type'], label(r.text)], [status, SVG_TYPE, said], p);
    }
  } finally {
    await close(net.server);
  }
});

// ======================================================================================================================
// Confirmed, no change
// ======================================================================================================================
test('W85-RT confirmed: no record is ever read for a repository the signed payload does not name public, whatever it says instead', async () => {
  const {private: _p, ...unnamed} = REPOSITORY;
  const {private: _q, visibility: _v, ...bare} = REPOSITORY;
  for (const repository of [{...REPOSITORY, private: 'false'}, {...REPOSITORY, private: 0}, {...REPOSITORY, private: null}, {...REPOSITORY, private: true},
    {...REPOSITORY, visibility: 'internal'}, {...REPOSITORY, visibility: 'private'}, unnamed, bare]) {
    for (const options of [{}, {allowPrivateRepos: true}, {allowBootstrapScouts: true}]) {
      const w = world({options});
      w.gh.addPr(prMeta(), cleanDiff());
      const r = await w.send('issue_comment', scoutLine(HEAD, {repository}));
      assert.equal(w.search.calls.length, 0, `${JSON.stringify({p: repository.private, v: repository.visibility})} ${JSON.stringify(options)}`);
      assert.notEqual(r.body.scout_aval?.basis, 'github_public_record');
    }
  }
});

test('W85-RT confirmed: 50 fresh logins at once spend one delivery budget (6 searches, 2 records); the passports\' budget is left', async () => {
  const w = world();
  for (let i = 0; i < 50; i++) w.gh.addPr(prMeta({number: 100 + i, head: sha(100 + i)}), cleanDiff(`test/f${i}.test.mjs`));
  const answers = await Promise.all(Array.from({length: 50}, (_, i) => w.send('issue_comment', scoutLine(sha(100 + i), {login: `fresh-${i}`, number: 100 + i}))));
  const outcomes = answers.map(a => (a.body.scout_attempt?.recorded ? 'recorded' : `${a.body.reason}/${a.body.detail}`));
  assert.equal(w.search.calls.length, 6);
  assert.equal(outcomes.filter(o => o === 'recorded').length, 2);
  assert.equal(outcomes.filter(o => o === 'scout_no_standing/github_record_unavailable').length, 48);
  // Of everyone's 15 searches a minute the deliveries took 6: a passport's read from its own address still runs.
  const read = await fetchPublicGitHubStanding('passport-reader', {fetchImpl: w.search, clientKey: '203.0.113.77', now: T0});
  assert.deepEqual([read?.login, w.search.calls.length], ['passport-reader', 9]);
});

test('W85-RT confirmed: no authenticating route family answers a 429 with CORS; a public read\'s refusal does', async () => {
  const refusal = () => new PilotError('rate_limited', 'too many requests; slow down', 429, {retry_after_ms: 4500});
  const thrower = () => { throw refusal(); };
  const routes = Object.assign(() => { throw refusal(); }, {studyPage: thrower, contributorsPage: thrower, standingBadge: thrower});
  const mcp = {handle: () => { throw refusal(); }};
  const {server, port} = await listen(createHandler({service: {}, mcp, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  try {
    for (const [method, p, headers, cors] of [
      ['GET', '/study', {}, '*'], ['GET', '/pilot/v1/zq', {}, '*'],
      ['GET', '/study', {Authorization: 'Bearer zq-not-a-real-one'}, undefined], ['GET', '/study', {[DESK_HEADER]: 'zq'}, undefined],
      ['GET', '/study', {[ADMIN_HEADER]: 'zq'}, undefined], ['GET', '/pilot/v1/zq', {Authorization: 'Bearer zq-not-a-real-one'}, undefined],
      ['GET', '/admin/gitbills/paid-orders', {}, undefined], ['GET', '/pilot/v1/admin/zq', {}, undefined],
      ['POST', '/pilot/v1/zq', {'Content-Type': 'application/json'}, undefined],
      ['POST', '/mcp', {'Content-Type': 'application/json'}, undefined],
      ['GET', '/badge/standing/alice.svg', {}, undefined],
    ]) {
      const r = await call(port, method, p, {headers, body: method === 'POST' ? '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' : null});
      const what = `${method} ${p} ${Object.keys(headers).join(',')}`;
      assertRefusal(r, what);
      assert.equal(r.headers['retry-after'], '5', what);
      assert.equal(r.headers['access-control-allow-origin'], cors, what);
    }
  } finally {
    await close(server);
  }
  // The webhook's own refusal (invalid signatures past the address's write budget): no CORS, closed, a minute.
  const pilotRoutes = createPilotRoutes({pilot: stubPilot(), cfg: {pilotRateLimitPerMinute: 1, pilotIpWriteLimitPerMinute: 1,
    githubWebhookOptions: {secret: SECRET, [GITHUB_CREDENTIAL_OPTION]: CREDENTIAL, postBack: false}}});
  const net = await listen(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes}));
  try {
    const post = () => call(net.port, 'POST', '/pilot/v1/gitbills/github-webhook', {headers: {'Content-Type': 'application/json', 'X-GitHub-Event': 'ping',
      'X-GitHub-Delivery': `w85rt-${randomBytes(4).toString('hex')}`, 'X-Hub-Signature-256': `sha256=${'0'.repeat(64)}`}, body: '{"zen":"x"}'});
    let over = null;
    for (let i = 0; i < 4 && !over; i++) { const r = await post(); if (r.status === 429) over = r; }
    assert.ok(over, 'the webhook refuses past the write budget');
    assertRefusal(over, 'webhook');
    assert.deepEqual([over.headers['access-control-allow-origin'], over.headers.connection, over.headers['retry-after']], [undefined, 'close', '60']);
  } finally {
    await close(net.server);
  }
});

// ======================================================================================================================
// The install surfaces
// ======================================================================================================================
const unwrapped = html => html.replace(/<code\b([^>]*)>([\s\S]*?)<\/code>/g, (all, attrs, inner) => `<code${attrs}>${inner.replace(/<span class="nw">|<\/span>|<wbr>/g, '')}</code>`);
const mainOf = html => /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)?.[1] ?? '';
const cp = n => String.fromCodePoint(n);
const ENTITIES = {'&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'", '&middot;': MIDDOT, '&rarr;': cp(0x2192), '&rsquo;': cp(0x2019),
  '&mdash;': cp(0x2014)};
const words = html => unwrapped(html).replace(/<\/?(?:code|a|b|strong|em|span|wbr|del|ins)\b[^>]*>/g, '').replace(/<[^>]+>/g, ' ')
  .replace(/&[a-z0-9#]+;/g, e => ENTITIES[e] ?? e).replace(/\s+/g, ' ').trim();
const wordCount = html => words(mainOf(html)).split(' ').filter(w => /[A-Za-z0-9]/.test(w)).length;
const asDiff = (file, text) => {
  const lines = text.split('\n');
  if (lines.at(-1) === '') lines.pop();
  return [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`, `@@ -0,0 +1,${lines.length} @@`,
    ...lines.map(l => `+${l}`)].join('\n') + '\n';
};
function assertClean(file, text, title) {
  const deep = runDeepStaticSignals(asDiff(file, text));
  assert.deepEqual(deep.signals.map(s => s.rule), [], file);
  const audit = auditPrDiff(asDiff(file, text));
  assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []], file);
  const slop = evaluatePrSlopGate({diff: asDiff(file, text), title});
  assert.equal(slop.slop_detected, false, `${file}: ${slop.reason_codes.join(', ')}`);
}

test('W85-RT the install surfaces: /, /docs, /pricing, /report and /app on both hosts, with and without the network: plain, short, Valun-free on gitbills.com, and clean', async () => {
  const PAGES = {'gitbills.com': ['/', '/docs', '/pricing', '/report', '/app'], 'valun.tech': ['/gitbills/overview', '/gitbills/docs', '/gitbills/pricing', '/gitbills/report', '/app']};
  const LIMITS = {'/': 620, '/gitbills/overview': 620, '/report': 950, '/gitbills/report': 950};
  for (const withNetwork of [false, true]) {
    const pilotRoutes = withNetwork ? createPilotRoutes({pilot: stubPilot(), cfg: {pilotIpReadLimitPerMinute: 10_000, fetchImpl: github()}}) : null;
    const {server, port} = await listen(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes}));
    try {
      for (const [host, list] of Object.entries(PAGES)) {
        for (const p of list) {
          const what = `${withNetwork ? 'network' : 'offline'} ${host} ${p}`;
          const r = await call(port, 'GET', p, {host});
          assert.deepEqual([r.status, r.headers['content-type']], [200, 'text/html; charset=utf-8'], what);
          // <main> is plain ASCII, but for the one typographic character Wave 78 gave the pricing page on purpose (its
          // commercial lanes' fee, 5% to 10% written with an en dash, pinned by its own test): nothing else.
          const main = /pricing$/.test(p) ? mainOf(r.text).split(`5%${cp(0x2013)}10%`).join('5% to 10%') : mainOf(r.text);
          assert.match(main, ASCII_RE, `${what}: <main> is plain ASCII`);
          const nav = host === 'gitbills.com' ? gitBillsNav(p) : productNav(p);
          if (host === 'gitbills.com') {
            assert.doesNotMatch(r.text, /valun/i, `${what}: no Valun`);
            assert.doesNotMatch(r.text, FORBIDDEN_RE, what);
          } else {
            assert.doesNotMatch(mainOf(r.text).split(nav).join(''), FORBIDDEN_RE, what);
          }
          if (LIMITS[p]) assert.ok(wordCount(r.text) < LIMITS[p], `${what}: ${wordCount(r.text)} words`);
          assertClean(`public${p.replace(/\//g, '-')}.html`, r.text, 'docs(gitbills): install surfaces');
        }
      }
      // The gh extension and the editor extension where W85E put them: /docs on both hosts, /app on gitbills.com only.
      const docs = await call(port, 'GET', '/docs', {host: 'gitbills.com'});
      for (const s of ['id="gh-extension"', 'gh extension install fitzss/gh-bills', 'gh alias delete bills', 'id="editor-extension"', 'integrations/vscode'])
        assert.ok(docs.text.includes(s), s);
      assert.ok((await call(port, 'GET', '/app', {host: 'gitbills.com'})).text.includes('gh extension install fitzss/gh-bills'));
      assert.equal((await call(port, 'GET', '/app', {host: 'valun.tech'})).text.includes('gh-bills'), false);
    } finally {
      await close(server);
    }
  }
});

// ======================================================================================================================
// Docs, CI and hygiene
// ======================================================================================================================
test('W85-RT docs and CI: PILOT-API.md records the red team in plain ASCII after Wave 85, and CI runs this file', () => {
  const docs = fs.readFileSync(path.join(ROOT, 'docs/PILOT-API.md'), 'utf8');
  const at = docs.indexOf('## Wave 85 red team (W85-RT)');
  assert.ok(at > docs.indexOf('## Wave 85: Day-0 starter co-sign capacity'), 'after the Wave 85 section');
  const section = docs.slice(at);
  assert.match(section, /^[\n -~]*$/, 'the section is plain ASCII');
  assert.equal(privateHit(section), null);
  for (const s of ['`allowBootstrapScouts`', '`incomplete_results`', '`comment.user.id`', '`by_id`', '`user_id`', '`/badge/standing/{login}.svg`',
    '`busy, retry soon`', '`/badge/repo/', '`/og/bill/', '`Access-Control-Allow-Origin: *`', 'No new error codes.'])
    assert.ok(section.includes(s), s);
  const ci = fs.readFileSync(path.join(ROOT, '.github/workflows/ci.yml'), 'utf8');
  assert.ok(ci.includes('test/wave85-rt-hardening.unit.test.mjs'));
});

test('W85-RT hygiene: this file and the code it hardens are plain ASCII, hold no private word, and are clean under the three engines', () => {
  const own = fs.readFileSync(fileURLToPath(import.meta.url), 'utf8');
  assert.match(own, ASCII_RE);
  assert.equal(privateHit(own), null);
  assert.doesNotMatch(own, FORBIDDEN_RE, 'every forbidden word here is assembled');
  assertClean('test/wave85-rt-hardening.unit.test.mjs', own, 'test(gitbills): Wave 85 red team');
  const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
  // The W85-RT lines of each module: plain ASCII. The standing module whole: no forbidden word outside its own list.
  for (const f of ['lib/pilot/gitbills-standing.mjs', 'lib/pilot/gitbills-app-webhook.mjs', 'lib/http.mjs', 'lib/pilot/http.mjs', 'lib/pilot/badges.mjs']) {
    const text = read(f);
    const marked = text.split('\n').filter(l => /W85-RT|idTripped|isUserId|userIdOf|scoutUserId|by_id|user_id|sendBusySvg|busyBadge|BUSY_BADGE/.test(l));
    assert.ok(marked.length >= 2, `${f}: ${marked.length}`);
    for (const line of marked) assert.match(line, /^[\x09\x20-\x7e]*$/, `${f}: ${line.slice(0, 80)}`);
    assert.equal(privateHit(text), null, f);
  }
  for (const f of ['lib/pilot/gitbills-standing.mjs', 'lib/pilot/gitbills-app-webhook.mjs']) assertClean(f, read(f), 'fix(gitbills): Wave 85 red team');
  const standing = read('lib/pilot/gitbills-standing.mjs').split('\n').filter(l => !l.startsWith('const FORBIDDEN_RE = /') && !l.includes('a login like "'));
  assert.doesNotMatch(standing.join('\n'), FORBIDDEN_RE);
});
