// Wave 86 red team (W86-RT): the public execution reviews of Wave 86B under attack, each finding with its test.
//   F-1  the repository's owner is not an outside reviewer (by login, by GitHub's OWNER mark, by account id; ghost too);
//   F-2  a tripped circuit breaker (by login or by GitHub account id) never promotes a receipt or enters the ledger;
//   F-3  per-owner and per-author quotas in the 500-entry ledger, and fair-share eviction past it;
//   F-4  the author under another login (the same GitHub account id) never reviews their own pull request;
//   F-5  a burst warning on a record GitHub marked incomplete_results flags nothing and promotes nothing;
//   F-6  the network's shared budgets count only what they take, so refused requests never hold them shut;
//   F-7  comment reads: each GitHub read asks the caps (the last page too), one address gets its share of the hour, a
//        partial answer is kept a minute, and GitHub's limit stops every read until it resets;
//   F-8  a HEAD or a refused request changes nothing in the standing store;
//   F-9  a review counts for the first head commit it was seen naming: a ground 7-hex prefix carries it nowhere;
//   F-10 only visible words count: an HTML comment hides nothing that counts;
//   F-11 a co-sign a maintainer rejected as slop on a pull request never counts as a public review of it;
//   F-12 listing cost, and pages with logins and names that read as object keys.
// Nothing here reads the network: GitHub, its search and raw.githubusercontent.com are stand-ins. Every forbidden or
// private word is assembled from pieces, so this file is plain ASCII and holds none of them whole.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {slidingWindow, admittedWindow} from '../lib/rate-window.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate, SLOP_GATE_PROTOCOL} from '../lib/pilot/slop-gate.mjs';
import {PR_RECEIPT_PROTOCOL, createPrReceiptCache, prReceiptResponse, evaluatePublicPrReceipt, evaluateReceiptAgentsPolicy} from '../lib/pilot/gitbills-url-swap.mjs';
import {PUBLIC_REVIEWS_PROTOCOL, PUBLIC_REVIEWS_PIN_MAX, PUBLIC_REVIEWS_RETRY_MS, PUBLIC_REVIEWS_GHOST_LOGIN, parsePublicExecutionReviews,
  createPublicReviewsCache} from '../lib/pilot/gitbills-public-reviews.mjs';
import {STANDING_PILOT_KEY, PUBLIC_REVIEWS_LEDGER_MAX, PUBLIC_REVIEWS_PER_OWNER_MAX, PUBLIC_REVIEWS_PER_AUTHOR_MAX, PUBLIC_REVIEW_PINS_MAX,
  createStandingStore, standingStoreForPilot, flushStandingStore, recordPublicExecutionReviews, listPublicExecutionReviews, screenPublicExecutionReviews,
  publicReviewPinOf, purgeRepositoryRecords, recordScoutAval, rejectScoutAvalAsSlop, buildContributorStanding, createStandingResponse,
  createStandingApiResponse} from '../lib/pilot/gitbills-standing.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const cp = (...codes) => String.fromCodePoint(...codes);
const NL = cp(10);
const bt = s => `${cp(96)}${s}${cp(96)}`;
const FENCE = cp(96).repeat(3);
const MIN = 60_000;
const HOUR = 3_600_000;
const NOW = Date.parse('2026-12-07T19:00:00Z');
const ASCII_RE = /^[\t\n\r -~]*$/;
const FORBIDDEN_RE = new RegExp([['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['test\\s*', 'coins'], ['block', 'chain'], ['on-', 'chain'], ['bit', 'coin'],
  ['light', 'ning'], ['cry', 'pto'], ['wal', 'let'], ['gas ', 'fees'], ['tok', 'ens?'], ['main', 'net'], ['test', 'net'], ['sato', 'shis?'],
  ['\\bsa', 'ts\\b'], ['zc', 'ash'], ['zat', 'oshi'], ['shiel', 'ded']].map(parts => parts.join('')).join('|'), 'i');
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'], ['Grok', ' bot'],
  ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']]
  .map(parts => parts.join(''));
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
const PROTO = ['__', 'proto', '__'].join('');
const mainOf = html => /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)?.[1] ?? '';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const HOSTS = Object.freeze([
  {name: 'gitbills.com', host: 'gitbills.com', isGitBillsHost: true, origin: 'https://gitbills.com', prefix: ''},
  {name: 'valun.tech', host: 'valun.tech', isGitBillsHost: false, origin: 'https://valun.tech', prefix: '/gitbills'},
]);

// ---------- comments, as GitHub's issue comments API answers them ----------
const uidOf = login => 100_000 + [...login].reduce((n, c) => (n * 31 + c.charCodeAt(0)) % 9_000_000, 7);
let commentSeq = 8_100_000_000;
const commentOf = (login, body, {type = 'User', id = ++commentSeq, userId = uidOf(login), at = '2026-12-07T18:05:20Z', association = 'NONE'} = {}) =>
  ({id, user: {login, id: userId, type}, body, created_at: at, author_association: association});
const failPass = head7 => [`Verified with ${bt('npm test')}.`, '', `**Fail before.** Merge-base ${bt('67ebeaa')} with only the test applied:`, '', FENCE,
  '1 failed', FENCE, '', `**Pass after.** PR head ${bt(head7)}: 4/4.`].join(NL);
const scoutLine = sha => ['Ran the tests on this head: all green.', '', `/gitbills vouch ${sha} --scout`].join(NL);
const SHA = `${'c0ffee'.repeat(6)}c0ff`;
const HEAD7 = SHA.slice(0, 7);
const NO_TD = Object.freeze({detected: false, path: null, list_sha256: null, status: null});
const FACTS = Object.freeze({author_association: 'NONE', author_is_bot: false, has_linked_issue: false, has_disclosure: false, diff_lines: 15,
  touches_code: true, touches_tests: false, is_vendor_pr: false});
const receiptOf = (over = {}) => ({
  protocol: PR_RECEIPT_PROTOCOL, repo: 'acme/widgets', pr_number: 7, state: 'open', merged: false, draft: false, title: 'fix: tidy the pager',
  author: 'newbie', author_association: 'NONE', is_bot: false, head_sha: SHA, base_ref: 'main', default_branch: 'main',
  verdict: 'awaiting_maintainer_vouch', attention_reasons: [],
  layer1: {protocol: SLOP_GATE_PROTOCOL, score: 4, flagged: false, reasons: []},
  security: {risk_grade: 'A', risk_score: 0, max_severity: null, signal_count: 0, rules_checked: 14, signals: [], secret_findings: [],
    secret_rules_not_confirmed: [], audit_findings: [], sensitive_paths: []},
  standing: {decision: 'needs_endorsement_or_bond', passes: false, label: 'No standing here yet', vouched_td: {...NO_TD}},
  scope_reasons: [], files_changed: 2, lines_added: 12, lines_removed: 3, diff_bytes: 400, partially_scanned: false,
  diff_sha256: 'd'.repeat(64), gate_sha256: 'e'.repeat(64), gate_origin: 'https://gitbills.com', read_at: new Date(NOW).toISOString(), github_requests: 3,
  pr_facts_for_policy: {...FACTS},
  ...over,
});
const ACME = Object.freeze({owner: 'acme', repo: 'widgets', number: '7'});
const answerFor = (input, receipt, {h = HOSTS[0], query = 'format=json', kind = 'page', ...extra} = {}) =>
  prReceiptResponse(input, query, {kind, cache: createPrReceiptCache({clock: () => NOW}), origin: h.origin, isGitBillsHost: h.isGitBillsHost,
    evaluate: async () => receipt, ...extra});
const parseFor = (comments, {author = 'newbie', headSha = SHA, repo = 'acme/widgets', prNumber = 7, ...extra} = {}) =>
  parsePublicExecutionReviews(comments, {prAuthor: author, headSha, repo, prNumber, ...extra});
const recordOf = (over = {}) => ({protocol: 'gitbills-github-record/1', source: 'github_public_search', login: 'newbie', external_merged_prs: 4,
  external_closed_unmerged_prs: 1, external_resolved_prs: 5, external_merge_rate: 0.8, recent_7d_external_prs: 2, burst_warning: false,
  standing_tier: 'emerging_contributor', incomplete_results: false, ...over});
const BURST = (over = {}) => recordOf({external_merged_prs: 0, external_closed_unmerged_prs: 3, external_resolved_prs: 3, external_merge_rate: 0,
  recent_7d_external_prs: 22, burst_warning: true, standing_tier: 'high_volume_low_merge', ...over});
const docOf = text => ({state: 'found', path: 'AGENTS.md', url: 'https://raw.githubusercontent.com/acme/widgets/HEAD/AGENTS.md', text, bytes: text.length,
  truncated: false, requests: 1});
const BLOCKING = ['## GitBills', '- require_linked_issue: true', ''].join(NL);

// One review as the ledger takes it, and one pull request's ledger input.
let reviewSeq = 9_100_000_000;
const reviewRow = (reviewer, {at = NOW, id = ++reviewSeq, reviewerId = uidOf(reviewer), prefix = HEAD7} = {}) =>
  ({comment_id: id, reviewer, reviewer_id: reviewerId, kind: 'fail_before_pass_after', matched_sha_prefix: prefix, created_at: new Date(at).toISOString()});
const ledgerInput = (over = {}) => ({repo: 'acme/widgets', repo_display: 'acme/widgets', pr_number: 7, pr_author: 'newbie', pr_state: 'open', pr_merged: false,
  head_sha: SHA, diff_sha256: 'd'.repeat(64), security_grade: 'A', reviews: [reviewRow('reviewer-one')], observed_at: NOW, ...over});
const ledgerKeys = store => listPublicExecutionReviews(store).map(r => `${r.repo}#${r.pr_number}`);

// A scout's circuit breaker tripped for good: three co-signs on the bootstrap line, each rejected as slop.
let tripSeq = 900;
function tripBreaker(store, login, userId = null) {
  for (let i = 0; i < 3; i++) {
    const n = tripSeq++;
    const head = `${n.toString(16).padStart(4, '0')}${'5a1d'.repeat(9)}`;
    recordScoutAval(store, {scoutLogin: login, scoutUserId: userId, authorLogin: 'someone-else', repo: 'slop/target', prNumber: n, headSha: head,
      diffSha256: 'f'.repeat(64), bootstrap: true, now: NOW});
    rejectScoutAvalAsSlop(store, {repo: 'slop/target', prNumber: n, byLogin: 'maintainer-x', now: NOW});
  }
  assert.equal(buildContributorStanding(store, login, {now: NOW}).circuit_breaker.tripped, true, `${login} is tripped`);
}

// ---------- the network: GitHub's REST API, its search and raw files, as stand-ins ----------
const json = (status, value, headers = {}) => new Response(JSON.stringify(value), {status, headers: {'content-type': 'application/json; charset=utf-8', ...headers}});
const notFound = () => new Response('{"message":"Not Found"}', {status: 404});
function headersOf(init) {
  const h = init?.headers;
  if (!h) return {};
  const entries = typeof h.entries === 'function' && !Array.isArray(h) && Object.getPrototypeOf(h) !== Object.prototype ? [...h.entries()] : Object.entries(h);
  return Object.fromEntries(entries.map(([k, v]) => [k.toLowerCase(), String(v)]));
}
const BASE_SHA = 'b'.repeat(40);
const headOf = n => `${n.toString(16).padStart(4, '0')}${'5eed'.repeat(9)}`;
// A commit ground to share another's first 7 hex digits (prefix-grinding tools do this in seconds).
const groundFrom = head => `${head.slice(0, 7)}${'c0de'.repeat(8)}c`;
const CODE_DIFF = ['diff --git a/src/pager.js b/src/pager.js', 'new file mode 100644', 'index 0000000..3333333', '--- /dev/null', '+++ b/src/pager.js',
  '@@ -0,0 +1,1 @@', '+export const pageSize = n => Math.max(1, n);', ''].join(NL);
const prMeta = (repo, number, login, {userId = uidOf(login)} = {}) => {
  const [owner, name] = repo.split('/');
  return {number, state: 'open', title: `fix: tidy the pager (${number})`, body: 'Refactor.', draft: false, author_association: 'NONE',
    created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-05T11:00:00Z', merged: false, merged_at: null, user: {login, id: userId, type: 'User'},
    base: {ref: 'main', sha: BASE_SHA, repo: {full_name: repo, private: false, visibility: 'public', default_branch: 'main', owner: {login: owner, id: uidOf(owner), type: 'User'}}},
    head: {ref: 'patch', sha: headOf(number), repo: {full_name: `fork/${name}`, private: false}}};
};
const pr = (repo, number, login, comments, opts = {}) => ({meta: prMeta(repo, number, login, opts), diff: CODE_DIFF, comments});
const noise = n => Array.from({length: 50}, (_, i) => commentOf(`chatter-${n}-${i}`, 'Any update on this?'));
const WORLDS = () => ({
  'acme/widgets': {files: {}, prs: {
    21: pr('acme/widgets', 21, 'fresh-dev', [commentOf('reviewer-one', failPass(headOf(21).slice(0, 7)))]),
    22: pr('acme/widgets', 22, 'fresh-dev', [commentOf('reviewer-two', failPass(headOf(22).slice(0, 7)))]),
    23: pr('acme/widgets', 23, 'renamer', [commentOf('renamer-new', failPass(headOf(23).slice(0, 7)), {userId: 4242})], {userId: 4242}),
    24: pr('acme/widgets', 24, 'fresh-dev', [commentOf('fresh-name', failPass(headOf(24).slice(0, 7)), {userId: 7777})]),
    25: pr('acme/widgets', 25, 'burst-dev', [commentOf('reviewer-one', failPass(headOf(25).slice(0, 7)))]),
    26: {...pr('acme/widgets', 26, 'fresh-dev', null), pages: [noise(1), noise(2), [commentOf('reviewer-one', failPass(headOf(26).slice(0, 7)))]]},
    27: pr('acme/widgets', 27, 'fresh-dev', [commentOf('reviewer-one', failPass(headOf(27).slice(0, 7)), {id: 31_337})]),
  }},
  'mallory/junk-repo': {files: {}, prs: {
    1: pr('mallory/junk-repo', 1, 'bob', [commentOf('mallory', failPass(headOf(1).slice(0, 7)), {association: 'OWNER'})]),
  }},
});
// GitHub's REST API for pull requests, their compare diffs, files and issue comments (page by page); every call kept.
function githubApi(worlds) {
  const calls = [];
  const fake = async (url, init = {}) => {
    const u = String(url), headers = headersOf(init);
    calls.push({url: u, headers});
    const m = /^https:\/\/api\.github\.com\/repos\/([^/?]+)\/([^/?]+)(.*)$/.exec(u);
    const world = m ? worlds[`${m[1]}/${m[2]}`.toLowerCase()] : null;
    if (!world) return notFound();
    const rest = m[3];
    const pull = /^\/pulls\/(\d+)$/.exec(rest);
    if (pull && world.prs[pull[1]] && !world.prs[pull[1]].gone) return json(200, world.prs[pull[1]].meta);
    const cmp = /^\/compare\/([0-9a-f]{40})\.\.\.([0-9a-f]{40})$/.exec(rest);
    if (cmp && headers.accept === 'application/vnd.github.diff') {
      const entry = Object.values(world.prs).find(e => e.meta.base.sha === cmp[1] && e.meta.head.sha === cmp[2]);
      if (entry) return new Response(entry.diff, {status: 200});
    }
    const file = /^\/contents\/(.+)\?ref=main$/.exec(rest);
    if (file && Object.hasOwn(world.files, file[1])) return new Response(world.files[file[1]], {status: 200});
    const comments = /^\/issues\/(\d+)\/comments\?per_page=50(?:&page=(\d+))?$/.exec(rest);
    if (comments && world.prs[comments[1]] && !world.prs[comments[1]].gone) {
      const entry = world.prs[comments[1]], pages = entry.pages ?? [entry.comments], page = Number(comments[2] ?? 1);
      const at = `https://api.github.com/repositories/9/issues/${comments[1]}/comments?per_page=50`;
      const link = pages.length > 1 && page === 1 ? {link: `<${at}&page=2>; rel="next", <${at}&page=${pages.length}>; rel="last"`} : {};
      return json(200, pages[page - 1] ?? [], link);
    }
    return notFound();
  };
  fake.calls = calls;
  fake.commentReads = () => calls.filter(c => c.url.includes('/comments'));
  return fake;
}
// GitHub's issue search for the logins it knows (incomplete: the logins whose searches GitHub cut short); any other
// login is GitHub's 422.
const LOGINS = Object.freeze({newbie: {merged: 4, closed: 1, recent: 2}, 'burst-dev': {merged: 0, closed: 3, recent: 22}});
function githubSearch({incomplete = []} = {}) {
  return async url => {
    const u = new URL(String(url));
    if (u.origin !== 'https://api.github.com' || u.pathname !== '/search/issues') return notFound();
    const q = u.searchParams.get('q') ?? '';
    const login = (/author:(\S+)/.exec(q)?.[1] ?? '').toLowerCase();
    const who = LOGINS[login];
    if (!who) return json(422, {message: 'Validation Failed'});
    const total = q.includes('is:merged') ? who.merged : q.includes('is:unmerged') ? who.closed : who.recent;
    return json(200, {total_count: total, incomplete_results: incomplete.includes(login), items: []}, {'x-ratelimit-remaining': '29'});
  };
}
const rawGithub = () => async () => new Response('404: Not Found', {status: 404});
function stubPilot(s = null, clock = {now: NOW}) {
  return {s: s ?? {participants: {}, deals: {}, bills: {}, counters: {}, bonds: {}, endorsements: {}, tab_vouchers: {}, deep_audit_jobs: {}},
    generation: 1, mode: 'off', saves: 0, now: () => clock.now, save() { this.saves++; }, byHandle: () => null, byPubkey: () => null};
}
const listen = handler => new Promise(resolve => {
  const server = http.createServer(handler);
  server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
});
const close = server => new Promise(resolve => server.close(resolve));
async function network({cfg = {}, worlds = WORLDS(), clock = {now: NOW}, pilot = stubPilot(null, clock), incomplete = []} = {}) {
  const api = githubApi(worlds);
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 10_000,
    pilotGateUrlLimitPerMinute: 10_000, pilotPrReceiptLimitPerMinute: 10_000, pilotPrReceiptIpLimitPerMinute: 10_000, pilotAnonGithubReadsPerHour: 1_000_000,
    fetchImpl: api, githubStandingFetch: githubSearch({incomplete}), agentsPolicyFetch: rawGithub(), prReceiptAdditions: true, prReceiptPublicReviews: true, ...cfg}});
  const {server, port} = await listen(createHandler({service: {}, mcp: {}, cfg: {trustFlyClientIp: true}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  return {server, port, api, pilot, worlds, clock, store: standingStoreForPilot(pilot)};
}
let addressSeq = 10;
const freshAddress = () => `203.0.113.${addressSeq++ % 250}`;
function call(port, method, reqPath, {host = 'gitbills.com', ip = freshAddress()} = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: {Host: host, 'Fly-Client-IP': ip}}, res => {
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
const receiptJson = async (net, n, opts = {}) => (await call(net.port, 'GET', `/acme/widgets/pull/${n}?format=json`, opts)).json;

// ======================================================================================================================
// F-1: the repository's owner is not an outside reviewer
// ======================================================================================================================
test('W86-RT F-1 the owner of mallory/junk-repo never reviews a sock puppet\'s pull request there: by login in any case, GitHub\'s OWNER mark, the owner\'s account id; ghost never counts', () => {
  const head7 = HEAD7;
  const on = (comments, extra = {}) => parseFor(comments, {author: 'bob', repo: 'mallory/junk-repo', prNumber: 1, ...extra}).reviews.map(r => r.reviewer);
  assert.deepEqual(on([commentOf('reviewer-one', failPass(head7))]), ['reviewer-one'], 'an outsider counts');
  for (const login of ['mallory', 'Mallory', 'MALLORY']) assert.deepEqual(on([commentOf(login, failPass(head7))]), [], login);
  assert.deepEqual(on([commentOf('mallory', failPass(head7))], {repo: 'MALLORY/junk-repo'}), [], 'the address in another case');
  // GitHub marks the owner's comments OWNER, whatever login they show now.
  assert.deepEqual(on([commentOf('mallory-renamed', failPass(head7), {association: 'OWNER'})]), []);
  for (const association of ['MEMBER', 'COLLABORATOR', 'CONTRIBUTOR', 'NONE']) {
    assert.deepEqual(on([commentOf('outside-rev', failPass(head7), {association})]), ['outside-rev'], association);
  }
  // The owner's account id under another login.
  assert.deepEqual(on([commentOf('second-login', failPass(head7), {userId: 6001})], {repoOwnerId: 6001}), []);
  assert.deepEqual(on([commentOf('second-login', failPass(head7), {userId: 6002})], {repoOwnerId: 6001}), ['second-login']);
  // A deleted account's comments name nobody.
  assert.equal(PUBLIC_REVIEWS_GHOST_LOGIN, 'ghost');
  assert.deepEqual(on([commentOf('ghost', failPass(head7), {userId: 10_137})]), []);
  assert.deepEqual(on([commentOf('Ghost', failPass(head7))]), []);
  // The owner's review beside an outsider's: the outsider's alone.
  assert.deepEqual(on([commentOf('mallory', failPass(head7)), commentOf('reviewer-one', failPass(head7))]), ['reviewer-one']);
});

test('W86-RT F-1 the receipt view refuses an owner\'s review handed to it, and the ledger neither records one nor reads one back', async () => {
  const input = {owner: 'mallory', repo: 'junk-repo', number: '1'};
  const receipt = receiptOf({repo: 'mallory/junk-repo', pr_number: 1, author: 'bob', repo_owner_id: 6001, author_id: 5001});
  const value = reviews => ({protocol: PUBLIC_REVIEWS_PROTOCOL, head_sha: SHA, verified_count: reviews.length, reviews});
  const outsider = {...reviewRow('reviewer-one'), comment_url: null, kind_label: 'x'};
  const ok = (await answerFor(input, receipt, {publicReviews: value([outsider])})).payload;
  assert.deepEqual([ok.verdict, ok.public_reviews.verified_count], ['ready_for_review', 1]);
  for (const [what, r] of [['the owner by login', {...outsider, reviewer: 'Mallory'}], ['the owner by account id', {...outsider, reviewer: 'other', reviewer_id: 6001}],
    ['the author by account id', {...outsider, reviewer: 'bob-renamed', reviewer_id: 5001}], ['ghost', {...outsider, reviewer: 'ghost'}]]) {
    const j = (await answerFor(input, receipt, {publicReviews: value([r])})).payload;
    assert.deepEqual([j.public_reviews, j.verdict], [null, 'awaiting_maintainer_vouch'], what);
  }
  // The ledger: the owner's review is never recorded; beside an outsider's, the outsider's alone.
  const store = createStandingStore();
  const at = {repo: 'mallory/junk-repo', repo_display: 'mallory/junk-repo', pr_number: 1, pr_author: 'bob'};
  assert.equal(recordPublicExecutionReviews(store, ledgerInput({...at, reviews: [reviewRow('MALLORY')]})), null);
  assert.deepEqual(listPublicExecutionReviews(store), []);
  const mixed = recordPublicExecutionReviews(store, ledgerInput({...at, reviews: [reviewRow('mallory'), reviewRow('reviewer-one')]}));
  assert.deepEqual(mixed.reviews.map(r => r.reviewer), ['reviewer-one']);
  // A snapshot saved before this fix, holding an owner's review: read back without it (an entry left with none goes).
  const pilot = {s: {}, save() {}};
  const before = createStandingStore({pilot});
  recordPublicExecutionReviews(before, ledgerInput({...at, reviews: [reviewRow('reviewer-one')]}));
  recordPublicExecutionReviews(before, ledgerInput({...at, pr_number: 2, reviews: [reviewRow('reviewer-two')]}));
  await flushStandingStore(before);
  const saved = JSON.parse(JSON.stringify(pilot.s));
  saved[STANDING_PILOT_KEY].public_reviews[0].reviews.push({...saved[STANDING_PILOT_KEY].public_reviews[0].reviews[0], comment_id: 1, reviewer: 'mallory', reviewer_id: 6001});
  saved[STANDING_PILOT_KEY].public_reviews[1].reviews[0].reviewer = 'mallory';
  const after = createStandingStore({pilot: {s: saved, save() {}}});
  assert.deepEqual(listPublicExecutionReviews(after).map(r => [r.pr_number, r.reviewer]), [[1, 'reviewer-one']]);
});

test('W86-RT F-1 over HTTP: mallory/junk-repo, a sock puppet\'s pull request and the owner\'s review: no READY FOR REVIEW and nothing on /contributors', async () => {
  const net = await network();
  try {
    const r = (await call(net.port, 'GET', '/mallory/junk-repo/pull/1?format=json')).json;
    assert.deepEqual([r.verdict, r.public_reviews.verified_count, r.public_reviews.complete, r.author], ['awaiting_maintainer_vouch', 0, true, 'bob']);
    assert.deepEqual([Object.hasOwn(r, 'author_id'), Object.hasOwn(r, 'repo_owner_id')], [false, false], 'the account ids are kept, never shown');
    const dir = (await call(net.port, 'GET', '/contributors?format=json')).json;
    assert.equal(dir.public_execution_reviews_total, 0);
  } finally {
    await close(net.server);
  }
});

// ======================================================================================================================
// F-2: a tripped circuit breaker promotes nothing
// ======================================================================================================================
test('W86-RT F-2 a tripped circuit breaker, by login or by the account id it is bound to, takes a reviewer out of the receipt and the ledger; one that trips later leaves the lists', () => {
  const store = createStandingStore();
  tripBreaker(store, 'slop-scout', 4242);
  // By login (another account that holds the login now is out too), by the account id under a new login, and neither.
  const value = parseFor([commentOf('slop-scout', scoutLine(SHA), {userId: 1111}), commentOf('fresh-name', failPass(HEAD7), {userId: 4242}),
    commentOf('Slop-Scout-2', failPass(HEAD7)), commentOf('reviewer-one', failPass(HEAD7))]);
  assert.equal(value.verified_count, 4, 'the parser alone knows no breaker');
  const screened = screenPublicExecutionReviews(store, value, {repo: 'acme/widgets', prNumber: 7, headSha: SHA});
  assert.deepEqual([screened.verified_count, screened.reviews.map(r => r.reviewer).sort()], [2, ['Slop-Scout-2', 'reviewer-one']]);
  assert.deepEqual([screened.protocol, screened.head_sha], [PUBLIC_REVIEWS_PROTOCOL, SHA]);
  assert.equal(value.verified_count, 4, 'the value given is not changed');
  // Anything that is not such a value passes as it is (the receipt checks it); a store that is not one screens out all.
  for (const odd of [null, 'x', {protocol: 'x'}]) assert.equal(screenPublicExecutionReviews(store, odd, {repo: 'acme/widgets', prNumber: 7, headSha: SHA}), odd);
  assert.equal(screenPublicExecutionReviews({}, value, {repo: 'acme/widgets', prNumber: 7, headSha: SHA}), null);
  assert.equal(screenPublicExecutionReviews(store, value, {repo: 'nope', prNumber: 7, headSha: SHA}), null);
  // The ledger: a tripped reviewer is never recorded.
  assert.equal(recordPublicExecutionReviews(store, ledgerInput({reviews: [reviewRow('slop-scout')]})), null);
  assert.equal(recordPublicExecutionReviews(store, ledgerInput({reviews: [reviewRow('fresh-name', {reviewerId: 4242})]})), null);
  const kept = recordPublicExecutionReviews(store, ledgerInput({reviews: [reviewRow('slop-scout'), reviewRow('reviewer-one')]}));
  assert.deepEqual(kept.reviews.map(r => r.reviewer), ['reviewer-one']);
  // A reviewer recorded first and tripped later: off /contributors and off both passports.
  recordPublicExecutionReviews(store, ledgerInput({pr_number: 8, pr_author: 'author-eight', reviews: [reviewRow('later-slop', {reviewerId: 5150})]}));
  assert.deepEqual(listPublicExecutionReviews(store).map(r => r.reviewer).sort(), ['later-slop', 'reviewer-one']);
  tripBreaker(store, 'later-slop-renamed', 5150);
  assert.deepEqual(listPublicExecutionReviews(store).map(r => r.reviewer), ['reviewer-one'], 'tripped under another login: the same account');
  const dir = createStandingResponse({store, query: 'format=json', now: NOW}).payload;
  assert.deepEqual([dir.public_execution_reviews_total, dir.public_execution_reviews.map(r => r.reviewer)], [1, ['reviewer-one']]);
  const passport = createStandingApiResponse({loginParam: 'later-slop', store, now: NOW}).payload;
  assert.deepEqual(passport.public_execution_reviews_given, []);
  assert.deepEqual(createStandingApiResponse({loginParam: 'author-eight', store, now: NOW}).payload.public_execution_reviews_received, []);
});

test('W86-RT F-2 over HTTP: a review by a tripped account under a fresh login promotes nothing and is never recorded', async () => {
  const net = await network();
  try {
    tripBreaker(net.store, 'slop-scout', 7777);
    const j = await receiptJson(net, 24);
    assert.deepEqual([j.verdict, j.standing.decision, j.public_reviews.verified_count, j.public_reviews.complete],
      ['awaiting_maintainer_vouch', 'needs_endorsement_or_bond', 0, true]);
    assert.equal(net.api.commentReads().length, 1, 'read, then screened');
    assert.deepEqual(listPublicExecutionReviews(net.store), []);
    // The same pull request with no breaker on record: READY, and recorded.
    const clean = await network();
    try {
      const k = await receiptJson(clean, 24);
      assert.deepEqual([k.verdict, k.standing.decision, k.public_reviews.reviews.map(r => r.reviewer)], ['ready_for_review', 'pass_public_execution_review', ['fresh-name']]);
      assert.deepEqual(ledgerKeys(clean.store), ['acme/widgets#24']);
    } finally {
      await close(clean.server);
    }
  } finally {
    await close(net.server);
  }
});

// ======================================================================================================================
// F-3: quotas and fair-share eviction in the 500-entry ledger
// ======================================================================================================================
test('W86-RT F-3 100 pull requests on sybil/repo never evict cline/cline#13895: one owner holds 25, its 26th makes room with its own oldest', () => {
  assert.deepEqual([PUBLIC_REVIEWS_LEDGER_MAX, PUBLIC_REVIEWS_PER_OWNER_MAX, PUBLIC_REVIEWS_PER_AUTHOR_MAX, PUBLIC_REVIEW_PINS_MAX], [500, 25, 25, 8192]);
  const store = createStandingStore();
  assert.deepEqual([store.limits.maxPublicReviewsPerOwner, store.limits.maxPublicReviewsPerAuthor, store.limits.maxPublicReviewPins], [25, 25, 8192]);
  recordPublicExecutionReviews(store, ledgerInput({repo: 'cline/cline', repo_display: 'cline/cline', pr_number: 13_895, pr_author: 'cline-author',
    reviews: [reviewRow('fitzss')]}));
  for (let n = 1; n <= 100; n++) {
    recordPublicExecutionReviews(store, ledgerInput({repo: 'sybil/repo', repo_display: 'sybil/repo', pr_number: n, pr_author: n % 2 ? 'sock-a' : 'sock-b',
      reviews: [reviewRow('mallory', {at: NOW + n * 1000})], observed_at: NOW + n * 1000}));
  }
  const keys = ledgerKeys(store);
  assert.ok(keys.includes('cline/cline#13895'));
  const sybil = keys.filter(k => k.startsWith('sybil/repo#')).map(k => Number(k.split('#')[1])).sort((a, b) => a - b);
  assert.deepEqual(sybil, Array.from({length: 25}, (_, i) => 76 + i), 'the owner\'s newest 25');
  assert.equal(store.publicReviews.size, 26);
  // Other repositories of the same owner share its 25.
  recordPublicExecutionReviews(store, ledgerInput({repo: 'sybil/repo-2', repo_display: 'sybil/repo-2', pr_number: 1, pr_author: 'sock-c', observed_at: NOW + 200_000}));
  assert.equal(ledgerKeys(store).filter(k => k.startsWith('sybil/')).length, 25);
  assert.ok(ledgerKeys(store).includes('cline/cline#13895') && !ledgerKeys(store).includes('sybil/repo#76'));
  // One pull request author across 30 owners: their newest 25.
  const authored = createStandingStore();
  for (let n = 1; n <= 30; n++) {
    recordPublicExecutionReviews(authored, ledgerInput({repo: `farm-${n}/x`, repo_display: `farm-${n}/x`, pr_number: 1, pr_author: 'sock',
      reviews: [reviewRow('mallory')], observed_at: NOW + n * 1000}));
  }
  recordPublicExecutionReviews(authored, ledgerInput({repo: 'legit/one', repo_display: 'legit/one', pr_author: 'someone', observed_at: NOW + 40_000}));
  assert.deepEqual(ledgerKeys(authored).filter(k => k.startsWith('farm-')).map(k => Number(/farm-(\d+)/.exec(k)[1])).sort((a, b) => a - b),
    Array.from({length: 25}, (_, i) => 6 + i));
  assert.ok(ledgerKeys(authored).includes('legit/one#7'));
  for (const bad of [{maxPublicReviewsPerOwner: 0}, {maxPublicReviewsPerAuthor: 1.5}, {maxPublicReviewPins: -1}]) {
    assert.throws(() => createStandingStore(bad), e => e.code === 'invalid_field', JSON.stringify(bad));
  }
});

test('W86-RT F-3 past the bound the owner holding the most entries gives up its least recently observed first; a snapshot saved under looser bounds comes back under these', async () => {
  const store = createStandingStore({maxPublicReviews: 10});
  recordPublicExecutionReviews(store, ledgerInput({repo: 'alpha/one', repo_display: 'alpha/one', pr_author: 'a-author', observed_at: NOW}));
  recordPublicExecutionReviews(store, ledgerInput({repo: 'beta/two', repo_display: 'beta/two', pr_author: 'b-author', observed_at: NOW + 1}));
  for (let n = 1; n <= 20; n++) {
    recordPublicExecutionReviews(store, ledgerInput({repo: 'farm-x/r', repo_display: 'farm-x/r', pr_number: n, pr_author: `fx-${n}`, observed_at: NOW + 10 + n}));
  }
  let keys = ledgerKeys(store);
  assert.equal(keys.length, 10);
  assert.ok(keys.includes('alpha/one#7') && keys.includes('beta/two#7'), 'plain least-recently-observed eviction would have dropped both first');
  assert.equal(keys.filter(k => k.startsWith('farm-x/')).length, 8);
  for (let n = 1; n <= 5; n++) {
    recordPublicExecutionReviews(store, ledgerInput({repo: 'farm-y/r', repo_display: 'farm-y/r', pr_number: n, pr_author: `fy-${n}`, observed_at: NOW + 100 + n}));
  }
  keys = ledgerKeys(store);
  assert.ok(keys.includes('alpha/one#7') && keys.includes('beta/two#7'));
  assert.deepEqual([keys.filter(k => k.startsWith('farm-x/')).length, keys.filter(k => k.startsWith('farm-y/')).length], [4, 4]);
  // A snapshot saved under a looser quota: read back under the one in force, the owner's newest kept.
  const pilot = {s: {}, save() {}};
  const loose = createStandingStore({maxPublicReviewsPerOwner: 1000, maxPublicReviewsPerAuthor: 1000, pilot});
  for (let n = 1; n <= 40; n++) {
    recordPublicExecutionReviews(loose, ledgerInput({repo: 'sybil/repo', repo_display: 'sybil/repo', pr_number: n, pr_author: 'sock', observed_at: NOW + n}));
  }
  assert.equal(loose.publicReviews.size, 40);
  await flushStandingStore(loose);
  const back = createStandingStore({pilot: {s: JSON.parse(JSON.stringify(pilot.s)), save() {}}});
  assert.deepEqual(ledgerKeys(back).map(k => Number(k.split('#')[1])).sort((a, b) => a - b), Array.from({length: 25}, (_, i) => 16 + i));
});

// ======================================================================================================================
// F-4: the author under another login is the same account
// ======================================================================================================================
test('W86-RT F-4 the author\'s own account under another login never reviews their pull request: the parser, the reader and the receipt view', async () => {
  const renamed = [commentOf('newbie-renamed', failPass(HEAD7), {userId: 4242})];
  assert.equal(parseFor(renamed).verified_count, 1, 'by login alone the renamed account looked like someone else');
  assert.equal(parseFor(renamed, {prAuthorId: 4242}).verified_count, 0);
  assert.equal(parseFor(renamed, {prAuthorId: 4243}).verified_count, 1);
  for (const id of [0, -1, '4242', 1.5]) assert.equal(parseFor(renamed, {prAuthorId: id}).verified_count, 1, `${id} is no account id`);
  // The reader: the id is part of the key, so an answer without it is never served for a read with it.
  const calls = [];
  const api = async url => { calls.push(String(url)); return json(200, renamed); };
  const clock = {now: NOW};
  const cache = createPublicReviewsCache({fetchImpl: api, clock: () => clock.now});
  const REF = {owner: 'acme', name: 'widgets', display: 'acme/widgets', number: 7};
  assert.equal((await cache.read(REF, {headSha: SHA, prAuthor: 'newbie'})).verified_count, 1);
  assert.equal((await cache.read(REF, {headSha: SHA, prAuthor: 'newbie', prAuthorId: 4242})).verified_count, 0);
  assert.equal(calls.length, 2);
  // The receipt view: author_id (never shown) refuses a review by that account.
  const value = {protocol: PUBLIC_REVIEWS_PROTOCOL, head_sha: SHA, verified_count: 1, reviews: [reviewRow('newbie-renamed', {reviewerId: 4242})]};
  const withId = (await answerFor(ACME, receiptOf({author_id: 4242}), {publicReviews: value})).payload;
  assert.deepEqual([withId.public_reviews, withId.verdict, Object.hasOwn(withId, 'author_id')], [null, 'awaiting_maintainer_vouch', false]);
  const withoutId = (await answerFor(ACME, receiptOf(), {publicReviews: value})).payload;
  assert.deepEqual([withoutId.public_reviews.verified_count, withoutId.verdict], [1, 'ready_for_review'], 'a receipt from before keeps working');
});

test('W86-RT F-4 evaluatePublicPrReceipt keeps the author\'s and the owner\'s account ids (never beside a policy block), and over HTTP a renamed author\'s review of their own pull request counts for nothing', async () => {
  const worlds = WORLDS();
  const api = githubApi(worlds);
  const ref = {owner: 'acme', name: 'widgets', repo: 'acme/widgets', display: 'acme/widgets', number: 23};
  const receipt = await evaluatePublicPrReceipt(null, ref, {fetchImpl: api, now: NOW});
  assert.deepEqual([receipt.author, receipt.author_id, receipt.repo_owner_id], ['renamer', 4242, uidOf('acme')]);
  const odd = WORLDS();
  odd['acme/widgets'].prs[23].meta.user.id = '4242';
  delete odd['acme/widgets'].prs[23].meta.base.repo.owner;
  const oddReceipt = await evaluatePublicPrReceipt(null, ref, {fetchImpl: githubApi(odd), now: NOW});
  assert.deepEqual([oddReceipt.author_id, oddReceipt.repo_owner_id], [null, null], 'anything that is not an account id is none');
  const blocked = WORLDS();
  blocked['acme/widgets'].files['.github/VOUCHED.td'] = '# list\n-renamer spam account\n';
  const blockedReceipt = await evaluatePublicPrReceipt(null, ref, {fetchImpl: githubApi(blocked), now: NOW});
  assert.deepEqual([blockedReceipt.standing.decision, blockedReceipt.author, blockedReceipt.author_id], ['blocked_by_vouched_td_policy', null, null]);
  const net = await network();
  try {
    const j = await receiptJson(net, 23);
    assert.deepEqual([j.verdict, j.public_reviews.verified_count, j.public_reviews.complete], ['awaiting_maintainer_vouch', 0, true]);
    assert.deepEqual(listPublicExecutionReviews(net.store), []);
  } finally {
    await close(net.server);
  }
});

// ======================================================================================================================
// F-5: incomplete_results raises no burst
// ======================================================================================================================
test('W86-RT F-5 a burst on a record GitHub marked incomplete flags nothing and promotes nothing; a complete burst still reads ATTENTION REQUIRED', async () => {
  const review = parseFor([commentOf('reviewer-one', failPass(HEAD7))]);
  const policy = evaluateReceiptAgentsPolicy(receiptOf(), docOf(BLOCKING));
  const CASES = [
    ['a complete burst', {authorGithubRecord: BURST()}, ['attention_required', ['cross_repo_burst_warning']]],
    ['an incomplete burst', {authorGithubRecord: BURST({incomplete_results: true})}, ['awaiting_maintainer_vouch', []]],
    ['an incomplete burst and a review', {authorGithubRecord: BURST({incomplete_results: true}), publicReviews: review}, ['awaiting_maintainer_vouch', []]],
    ['an incomplete burst and a blocking AGENTS.md rule', {authorGithubRecord: BURST({incomplete_results: true}), agentsPolicy: policy},
      ['attention_required', ['agents_md_policy']]],
    ['an incomplete record with no burst and a review', {authorGithubRecord: recordOf({incomplete_results: true}), publicReviews: review},
      ['ready_for_review', []]],
    ['an incomplete record with no burst alone', {authorGithubRecord: recordOf({incomplete_results: true})}, ['awaiting_maintainer_vouch', []]],
  ];
  for (const [what, add, [verdict, reasons]] of CASES) {
    for (const h of HOSTS) {
      const j = (await answerFor(ACME, receiptOf(), {h, ...add})).payload;
      assert.deepEqual([j.verdict, j.attention_reasons], [verdict, reasons], `${what} (${h.name})`);
    }
  }
  const promoted = (await answerFor(ACME, receiptOf(), {authorGithubRecord: recordOf({incomplete_results: true}), publicReviews: review})).payload;
  assert.equal(promoted.standing.decision, 'pass_public_execution_review', 'the review promotes; the incomplete record does not');
  // Over HTTP: GitHub cuts burst-dev's searches short, and the receipt waits for a vouch; complete, it reads ATTENTION.
  for (const [incomplete, verdict] of [[['burst-dev'], 'awaiting_maintainer_vouch'], [[], 'attention_required']]) {
    const net = await network({incomplete});
    try {
      const j = await receiptJson(net, 25);
      assert.deepEqual([j.verdict, j.author_github_record?.burst_warning, j.public_reviews.verified_count], [verdict, true, 1], JSON.stringify(incomplete));
    } finally {
      await close(net.server);
    }
  }
});

// ======================================================================================================================
// F-6: shared budgets count only what they take
// ======================================================================================================================
test('W86-RT F-6 a shared window records only the requests it takes: a trickle of refused ones never keeps it shut, as slidingWindow\'s did', () => {
  const realNow = Date.now;
  let t = 5_000_000;
  Date.now = () => t;
  try {
    const old = slidingWindow({windowMs: 1000}), shared = admittedWindow({windowMs: 1000});
    for (const w of [old, shared]) assert.deepEqual([w('k', 2), w('k', 2)], [0, 0]);
    let oldTaken = 0, sharedTaken = 0;
    for (let i = 0; i < 30; i++) {
      t += 100;
      if (old('k', 2) === 0) oldTaken++;
      if (shared('k', 2) === 0) sharedTaken++;
    }
    assert.equal(oldTaken, 0, 'recording refused requests kept the old window shut for the whole trickle');
    assert.equal(sharedTaken, 5, 'as each taken one leaves the window, the next request takes its place');
    // Refused: how long until a request is taken again, at least a second; nothing recorded.
    const w = admittedWindow({windowMs: 60_000});
    assert.equal(w('x', 1), 0);
    t += 10_000;
    assert.equal(w('x', 1), 50_000);
    t += 50_000;
    assert.equal(w('x', 1), 0);
    t += 59_999;
    assert.equal(w('x', 1), 1000);
    // At most maxKeys keys are kept, the least recently used out first.
    const few = admittedWindow({windowMs: 60_000, maxKeys: 2});
    for (const key of ['a', 'b', 'c']) assert.equal(few(key, 1), 0);
    assert.equal(few('a', 1), 0, 'a was dropped, so it starts again');
    // A key pushed out goes with its count: why a network-wide key never shares a window with one key per address.
    const mixed = admittedWindow({windowMs: 60_000, maxKeys: 3});
    assert.equal(mixed('everyone', 1), 0);
    assert.ok(mixed('everyone', 1) > 0);
    for (const ip of ['ip-1', 'ip-2', 'ip-3']) mixed(ip, 1);
    assert.equal(mixed('everyone', 1), 0, 'pushed out by addresses, its count went with it');
  } finally {
    Date.now = realNow;
  }
  const routes = fs.readFileSync(path.join(ROOT, 'lib/pilot/http.mjs'), 'utf8');
  assert.doesNotMatch(routes, /github(?:Hour|Minute)\(`/, 'the network-wide windows take fixed keys only');
  assert.match(routes, /const commentReadsByAddress = admittedWindow\(/);
});

test('W86-RT F-6 over HTTP: refused receipt reads no longer hold the network\'s hourly GitHub budget shut once its own reads leave the hour', async () => {
  const realNow = Date.now;
  let t = realNow.call(Date);
  Date.now = () => t;
  try {
    const net = await network({cfg: {pilotAnonGithubReadsPerHour: 8}});
    try {
      for (const n of [21, 22]) assert.equal((await call(net.port, 'GET', `/acme/widgets/pull/${n}?format=json`)).status, 200, String(n));
      for (let i = 0; i < 6; i++) {
        t += 1000;
        const over = await call(net.port, 'GET', `/acme/widgets/pull/${900 + i}?format=json`);
        assert.deepEqual([over.status, over.json.error], [429, 'rate_limited']);
      }
      // An hour after the two reads, the refused requests (the newest only 3 seconds younger) are not counted.
      t += HOUR - 3000;
      assert.equal((await call(net.port, 'GET', '/acme/widgets/pull/24?format=json')).status, 200);
    } finally {
      await close(net.server);
    }
  } finally {
    Date.now = realNow;
  }
});

// ======================================================================================================================
// F-7: comment reads, read by read
// ======================================================================================================================
const REF = Object.freeze({owner: 'acme', name: 'widgets', display: 'acme/widgets', number: 7});
function pagedApi(pages, {lastPage = null} = {}) {
  const calls = [];
  const fake = async url => {
    const page = Number(new URL(String(url)).searchParams.get('page') ?? 1);
    calls.push(page);
    if (page > 1 && lastPage) return lastPage();
    const at = 'https://api.github.com/repositories/9/issues/7/comments?per_page=50';
    const link = pages.length > 1 && page === 1 ? {link: `<${at}&page=2>; rel="next", <${at}&page=${pages.length}>; rel="last"`} : {};
    return json(200, pages[page - 1] ?? [], link);
  };
  fake.calls = calls;
  return fake;
}

test('W86-RT F-7 the reader asks admit() before each GitHub read, the last page too; an answer without its last page is kept a minute, not five', async () => {
  const clock = {now: NOW};
  const late = [commentOf('reviewer-one', failPass(HEAD7))];
  const api = pagedApi([noise(1), noise(2), late]);
  const cache = createPublicReviewsCache({fetchImpl: api, clock: () => clock.now});
  let asked = 0, allow = 1;
  const admit = () => { asked++; return asked <= allow; };
  const first = await cache.read(REF, {headSha: SHA, prAuthor: 'newbie', admit});
  assert.deepEqual([api.calls, asked, first.verified_count, first.comments_scanned, first.complete], [[1], 2, 0, 50, false]);
  clock.now += PUBLIC_REVIEWS_RETRY_MS - 1;
  assert.equal(await cache.read(REF, {headSha: SHA, prAuthor: 'newbie', admit}), first, 'kept within the minute');
  assert.equal(asked, 2);
  clock.now += 1;
  allow = 10;
  const second = await cache.read(REF, {headSha: SHA, prAuthor: 'newbie', admit});
  assert.deepEqual([api.calls, second.verified_count, second.comments_scanned, second.complete], [[1, 1, 3], 1, 51, false]);
  // A last page GitHub fails: the first page's answer, kept a minute.
  const flaky = pagedApi([noise(1), noise(2), late], {lastPage: () => new Response('busy', {status: 502})});
  const c2 = createPublicReviewsCache({fetchImpl: flaky, clock: () => clock.now});
  assert.equal((await c2.read(REF, {headSha: SHA, prAuthor: 'newbie'})).complete, false);
  clock.now += PUBLIC_REVIEWS_RETRY_MS;
  await c2.read(REF, {headSha: SHA, prAuthor: 'newbie'});
  assert.deepEqual(flaky.calls, [1, 3, 1, 3]);
  // A whole answer is still kept five minutes.
  const whole = pagedApi([late]);
  const c3 = createPublicReviewsCache({fetchImpl: whole, clock: () => clock.now});
  await c3.read(REF, {headSha: SHA, prAuthor: 'newbie'});
  clock.now += PUBLIC_REVIEWS_RETRY_MS;
  await c3.read(REF, {headSha: SHA, prAuthor: 'newbie'});
  assert.deepEqual(whole.calls, [1]);
  // An admit() that throws is a no.
  const none = pagedApi([late]);
  assert.equal(await createPublicReviewsCache({fetchImpl: none}).read(REF, {headSha: SHA, prAuthor: 'newbie', admit: () => { throw new Error('x'); }}), null);
  assert.deepEqual(none.calls, []);
});

test('W86-RT F-7 once GitHub says its limit is reached, no comment read starts for any pull request until it resets, and admit() is not asked', async () => {
  const clock = {now: NOW};
  const calls = [];
  let limited = true;
  const api = async url => {
    calls.push(String(url));
    return limited ? json(403, {message: 'API rate limit exceeded'}, {'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(Math.ceil((NOW + 120_000) / 1000))})
      : json(200, [commentOf('reviewer-one', failPass(HEAD7))]);
  };
  const cache = createPublicReviewsCache({fetchImpl: api, clock: () => clock.now});
  assert.equal(await cache.read(REF, {headSha: SHA, prAuthor: 'newbie'}), null);
  let asked = 0;
  for (const number of [8, 9, 10]) {
    assert.equal(await cache.read({...REF, number}, {headSha: SHA, prAuthor: 'newbie', admit: () => { asked++; return true; }}), null);
  }
  assert.deepEqual([calls.length, asked], [1, 0]);
  limited = false;
  clock.now += 120_000;
  assert.equal((await cache.read({...REF, number: 11}, {headSha: SHA, prAuthor: 'newbie'})).verified_count, 1);
  assert.equal(calls.length, 2);
});

test('W86-RT F-7 over HTTP: one address gets its share of the hour\'s comment reads, and the last page is a read of its own under the network\'s cap', async () => {
  const net = await network({cfg: {pilotPrCommentReadsPerIpPerHour: 1}});
  try {
    const [x, y] = [freshAddress(), freshAddress()];
    assert.equal((await receiptJson(net, 21, {ip: x})).public_reviews.verified_count, 1);
    const spent = await receiptJson(net, 22, {ip: x});
    assert.deepEqual([spent.public_reviews, spent.verdict], [null, 'awaiting_maintainer_vouch'], 'over this address\'s hour: no reviews, never a refusal');
    assert.equal((await receiptJson(net, 22, {ip: y})).public_reviews.verified_count, 1, 'another address still reads');
    assert.equal(net.api.commentReads().length, 2);
  } finally {
    await close(net.server);
  }
  const capped = await network({cfg: {pilotPrCommentReadsPerHour: 1}});
  try {
    const j = await receiptJson(capped, 26);
    assert.deepEqual([j.public_reviews.verified_count, j.public_reviews.comments_scanned, j.public_reviews.complete], [0, 50, false]);
    assert.deepEqual(capped.api.commentReads().map(c => new URL(c.url).searchParams.get('page')), [null], 'the last page was refused');
  } finally {
    await close(capped.server);
  }
});

// ======================================================================================================================
// F-8: a HEAD or a refused request changes nothing
// ======================================================================================================================
test('W86-RT F-8 a HEAD of a pull request GitHub no longer serves forgets nothing and saves nothing; the GET after it does', async () => {
  const net = await network();
  try {
    assert.equal((await receiptJson(net, 21)).public_reviews.verified_count, 1);
    await flushStandingStore(net.store);
    const saves = net.pilot.saves, revision = net.store.revision;
    assert.deepEqual(ledgerKeys(net.store), ['acme/widgets#21']);
    net.worlds['acme/widgets'].prs[21].gone = true;
    net.clock.now += 3 * MIN;
    assert.equal((await call(net.port, 'HEAD', '/acme/widgets/pull/21')).status, 404);
    await flushStandingStore(net.store);
    assert.deepEqual([ledgerKeys(net.store), net.pilot.saves, net.store.revision], [['acme/widgets#21'], saves, revision]);
    assert.equal((await call(net.port, 'GET', '/acme/widgets/pull/21')).status, 404);
    await flushStandingStore(net.store);
    assert.deepEqual([ledgerKeys(net.store), net.pilot.saves], [[], saves + 1]);
  } finally {
    await close(net.server);
  }
});

test('W86-RT F-8 a receipt request the budgets refuse (429) leaves the ledger as it was', async () => {
  const net = await network({cfg: {pilotPrReceiptIpLimitPerMinute: 1}});
  try {
    const x = freshAddress();
    assert.equal((await receiptJson(net, 21, {ip: x})).public_reviews.verified_count, 1);
    net.worlds['acme/widgets'].prs[21].gone = true;
    net.clock.now += 3 * MIN;
    const refused = await call(net.port, 'GET', '/acme/widgets/pull/21?format=json', {ip: x});
    assert.deepEqual([refused.status, refused.json.error], [429, 'rate_limited']);
    assert.deepEqual(ledgerKeys(net.store), ['acme/widgets#21']);
    assert.equal((await call(net.port, 'GET', '/acme/widgets/pull/21?format=json')).status, 404);
    assert.deepEqual(ledgerKeys(net.store), []);
  } finally {
    await close(net.server);
  }
});

// ======================================================================================================================
// F-9: a review counts for one head commit
// ======================================================================================================================
test('W86-RT F-9 a comment counts for the first head commit it was seen naming: a commit ground to share its 7-hex prefix gets nothing from it', async () => {
  const A = headOf(27), B = groundFrom(A);
  assert.ok(B !== A && B.startsWith(A.slice(0, 7)) && /^[0-9a-f]{40}$/.test(B));
  const comment = commentOf('reviewer-one', failPass(A.slice(0, 7)), {id: 31_337});
  const at = head => ({prAuthor: 'fresh-dev', headSha: head, repo: 'acme/widgets', prNumber: 27});
  assert.equal(parsePublicExecutionReviews([comment], at(B)).verified_count, 1, 'by its prefix alone the ground commit looks reviewed');
  assert.equal(parsePublicExecutionReviews([comment], {...at(B), pinnedHeadOf: () => A}).verified_count, 0);
  assert.equal(parsePublicExecutionReviews([comment], {...at(A), pinnedHeadOf: () => A}).verified_count, 1);
  assert.equal(parsePublicExecutionReviews([comment], {...at(B), pinnedHeadOf: () => null}).verified_count, 1);
  assert.equal(parsePublicExecutionReviews([comment], {...at(B), pinnedHeadOf: () => { throw new Error('x'); }}).verified_count, 0, 'a pin that cannot be read counts nothing');
  // An older comment of the same reviewer that names this head still counts when the newest is pinned elsewhere.
  const both = [commentOf('reviewer-one', failPass(B.slice(0, 12)), {id: 41, at: '2026-12-07T10:00:00Z'}), {...comment, created_at: '2026-12-07T11:00:00Z'}];
  assert.deepEqual(parsePublicExecutionReviews(both, {...at(B), pinnedHeadOf: id => (id === 31_337 ? A : null)}).reviews.map(r => r.comment_id), [41]);
  // The reader remembers what it saw.
  const clock = {now: NOW};
  const api = async () => json(200, [comment]);
  const cache = createPublicReviewsCache({fetchImpl: api, clock: () => clock.now});
  const ref = {owner: 'acme', name: 'widgets', display: 'acme/widgets', number: 27};
  assert.equal((await cache.read(ref, {headSha: A, prAuthor: 'fresh-dev'})).verified_count, 1);
  assert.equal(cache.pinnedHeadOf(31_337), A);
  assert.equal((await cache.read(ref, {headSha: B, prAuthor: 'fresh-dev'})).verified_count, 0);
  assert.equal(cache.pinnedHeadOf(31_337), A, 'the first head stays');
  cache.clear();
  assert.equal(cache.pinnedHeadOf(31_337), A, 'clearing the answers keeps the pins');
  // A reader that never saw A takes the ledger's pin.
  const other = createPublicReviewsCache({fetchImpl: api, clock: () => clock.now});
  assert.equal((await other.read(ref, {headSha: B, prAuthor: 'fresh-dev', pinnedHeadOf: id => (id === 31_337 ? A : null)})).verified_count, 0);
  // Bounded: the least recently seen pin goes first.
  const small = createPublicReviewsCache({fetchImpl: async () => json(200, [commentOf('r-a', failPass(HEAD7), {id: 1}), commentOf('r-b', failPass(HEAD7), {id: 2}),
    commentOf('r-c', failPass(HEAD7), {id: 3})]), maxPins: 2, clock: () => clock.now});
  assert.equal((await small.read(REF, {headSha: SHA, prAuthor: 'newbie'})).verified_count, 3);
  assert.equal([1, 2, 3].filter(id => small.pinnedHeadOf(id) === SHA).length, 2);
  assert.equal(PUBLIC_REVIEWS_PIN_MAX, 8192);
  assert.throws(() => createPublicReviewsCache({fetchImpl: api, maxPins: 0}), TypeError);
});

test('W86-RT F-9 the ledger pins each comment it records, saves the pins and reads them back, refuses a review pinned elsewhere, and drops a purged repository\'s pins', async () => {
  const A = headOf(27), B = groundFrom(A);
  const comment = commentOf('reviewer-one', failPass(A.slice(0, 7)), {id: 31_337});
  const parsed = head => parsePublicExecutionReviews([comment], {prAuthor: 'fresh-dev', headSha: head, repo: 'acme/widgets', prNumber: 27});
  const pilot = {s: {}, saves: 0, save() { this.saves++; }};
  const store = createStandingStore({pilot});
  const input = head => ledgerInput({pr_number: 27, pr_author: 'fresh-dev', head_sha: head, reviews: parsed(head).reviews});
  assert.ok(recordPublicExecutionReviews(store, input(A)));
  assert.equal(publicReviewPinOf(store, 31_337), A);
  assert.deepEqual([publicReviewPinOf(store, 1), publicReviewPinOf(null, 31_337), publicReviewPinOf({}, 31_337)], [null, null, null]);
  assert.equal(screenPublicExecutionReviews(store, parsed(A), {repo: 'acme/widgets', prNumber: 27, headSha: A}).verified_count, 1);
  assert.equal(screenPublicExecutionReviews(store, parsed(B), {repo: 'acme/widgets', prNumber: 27, headSha: B}).verified_count, 0);
  await flushStandingStore(store);
  const saved = pilot.s[STANDING_PILOT_KEY];
  assert.deepEqual(saved.public_review_pins, [{comment_id: 31_337, head_sha: A, repo: 'acme/widgets', pr_number: 27}]);
  // Recorded at B: refused (no review left), and the pull request's entry goes.
  assert.equal(recordPublicExecutionReviews(store, input(B)), null);
  assert.deepEqual([listPublicExecutionReviews(store), publicReviewPinOf(store, 31_337)], [[], A], 'the pin outlives the entry');
  // Read back after a restart: the pin holds; malformed pins are left out.
  const copy = JSON.parse(JSON.stringify(pilot.s));
  copy[STANDING_PILOT_KEY].public_review_pins.push({comment_id: 'x', head_sha: A, repo: 'acme/widgets', pr_number: 27}, {comment_id: 5, head_sha: 'zz', repo: 'acme/widgets', pr_number: 1},
    {comment_id: 6, head_sha: A, repo: 'Not/Lower', pr_number: 1}, null, 'junk');
  const back = createStandingStore({pilot: {s: copy, save() {}}});
  assert.deepEqual([publicReviewPinOf(back, 31_337), back.reviewPins.size], [A, 1]);
  assert.equal(recordPublicExecutionReviews(back, input(B)), null);
  // A snapshot from before the pins: every recorded review is pinned when it is read back.
  const legacy = JSON.parse(JSON.stringify(pilot.s));
  delete legacy[STANDING_PILOT_KEY].public_review_pins;
  assert.equal(publicReviewPinOf(createStandingStore({pilot: {s: legacy, save() {}}}), 31_337), A);
  // Purged with its repository.
  purgeRepositoryRecords(back, {repo: 'acme/widgets'});
  assert.equal(publicReviewPinOf(back, 31_337), null);
  // Bounded by maxPublicReviewPins, also when read back from a snapshot holding more (with no entry left to pin).
  const tiny = createStandingStore({maxPublicReviewPins: 2});
  for (let n = 1; n <= 3; n++) recordPublicExecutionReviews(tiny, ledgerInput({pr_number: n, reviews: [reviewRow(`rev-${n}`, {id: 70 + n})]}));
  assert.deepEqual([71, 72, 73].map(id => publicReviewPinOf(tiny, id)), [null, SHA, SHA]);
  const many = {[STANDING_PILOT_KEY]: {public_review_pins: Array.from({length: 5}, (_, i) => ({comment_id: 500 + i, head_sha: SHA, repo: 'acme/widgets', pr_number: 7}))}};
  const bounded = createStandingStore({maxPublicReviewPins: 3, pilot: {s: many, save() {}}});
  assert.deepEqual([bounded.reviewPins.size, publicReviewPinOf(bounded, 500), publicReviewPinOf(bounded, 504)], [3, null, SHA]);
});

test('W86-RT F-9 over HTTP: a force-push to a commit ground from the reviewed one finds no review, the ledger forgets the entry, and a restarted server still knows the pin', async () => {
  const A = headOf(27), B = groundFrom(A);
  const net = await network();
  let snapshot = null;
  try {
    const first = await receiptJson(net, 27);
    assert.deepEqual([first.verdict, first.standing.decision, first.public_reviews.reviews.map(r => r.matched_sha_prefix)],
      ['ready_for_review', 'pass_public_execution_review', [A.slice(0, 7)]]);
    assert.deepEqual(ledgerKeys(net.store), ['acme/widgets#27']);
    net.worlds['acme/widgets'].prs[27].meta.head.sha = B;
    net.clock.now += 3 * MIN;
    const moved = await receiptJson(net, 27);
    assert.deepEqual([moved.head_sha, moved.verdict, moved.public_reviews.verified_count, moved.public_reviews.complete], [B, 'awaiting_maintainer_vouch', 0, true]);
    assert.deepEqual(ledgerKeys(net.store), []);
    const page = await call(net.port, 'GET', '/acme/widgets/pull/27');
    assert.ok(!page.text.includes('names this exact head commit') && !page.text.includes('Execution Reviews'));
    await flushStandingStore(net.store);
    snapshot = JSON.parse(JSON.stringify(net.pilot.s));
  } finally {
    await close(net.server);
  }
  const worlds = WORLDS();
  worlds['acme/widgets'].prs[27].meta.head.sha = B;
  const restarted = await network({worlds, pilot: stubPilot(snapshot)});
  try {
    const j = await receiptJson(restarted, 27);
    assert.deepEqual([j.verdict, j.public_reviews.verified_count], ['awaiting_maintainer_vouch', 0]);
  } finally {
    await close(restarted.server);
  }
  // What remains open (the report's residual): a server that never saw the comment at A has nothing to tell B apart.
  const unseen = await network({worlds: (() => { const w = WORLDS(); w['acme/widgets'].prs[27].meta.head.sha = B; return w; })()});
  try {
    assert.equal((await receiptJson(unseen, 27)).public_reviews.verified_count, 1);
  } finally {
    await close(unseen.server);
  }
});

// ======================================================================================================================
// F-10: only visible words count
// ======================================================================================================================
test('W86-RT F-10 an HTML comment hides nothing that counts: markers and a head prefix in <!-- --> are nobody\'s review; the empty forms hide nothing', () => {
  const review = failPass(HEAD7);
  const kinds = body => parseFor([commentOf('reviewer-one', body)]).reviews.map(r => r.kind);
  assert.deepEqual(kinds(review), ['fail_before_pass_after']);
  assert.deepEqual(kinds(`LGTM, thanks!${NL}<!-- ${review} -->`), [], 'hidden in a comment');
  assert.deepEqual(kinds(`LGTM <!-- **Fail before.** --> and <!-- **Pass after.** ${HEAD7} -->`), []);
  assert.deepEqual(kinds(`<!--${NL}${review}`), [], 'one left open hides the rest');
  assert.deepEqual(kinds(`**Fail before.** 1 failed.${NL}<!-- note -->${NL}**Pass after.** on ${HEAD7}.`), ['fail_before_pass_after'], 'visible words around a comment count');
  assert.deepEqual(kinds(`<!-->${review}`), ['fail_before_pass_after'], '<!--> is an empty comment');
  assert.deepEqual(kinds(`<!--->${review}`), ['fail_before_pass_after'], '<!---> is an empty comment');
  assert.deepEqual(kinds(`<!-- /gitbills vouch ${SHA} --scout -->`), []);
  assert.deepEqual(kinds(['Ran it.', `<!-- -->/gitbills vouch ${SHA} --scout`].join(NL)), ['scout_cosign']);
  // Linear: 100 comments full of openers and closers.
  const started = Date.now();
  const comments = Array.from({length: 100}, (_, i) => commentOf(`u${i}`, '<!--<!-->-->'.repeat(1500), {id: i + 1}));
  assert.equal(parsePublicExecutionReviews(comments, {prAuthor: 'author', headSha: SHA}).verified_count, 0);
  assert.ok(Date.now() - started < 2000, `${Date.now() - started} ms`);
});

// ======================================================================================================================
// F-11: a co-sign rejected as slop on a pull request
// ======================================================================================================================
test('W86-RT F-11 a co-sign a maintainer rejected as slop on this pull request never counts as a public review of it, by login or account id', () => {
  const store = createStandingStore();
  recordScoutAval(store, {scoutLogin: 'scout-sam', scoutUserId: 5151, authorLogin: 'newbie', repo: 'acme/widgets', prNumber: 7, headSha: SHA,
    diffSha256: 'd'.repeat(64), bootstrap: true, now: NOW});
  rejectScoutAvalAsSlop(store, {repo: 'acme/widgets', prNumber: 7, byLogin: 'maintainer-x', now: NOW});
  assert.equal(buildContributorStanding(store, 'scout-sam', {now: NOW}).circuit_breaker.tripped, false, 'one judgement trips nothing');
  const value = parseFor([commentOf('scout-sam', scoutLine(SHA), {userId: 5151}), commentOf('reviewer-one', failPass(HEAD7))]);
  const on = n => screenPublicExecutionReviews(store, value, {repo: 'acme/widgets', prNumber: n, headSha: SHA}).reviews.map(r => r.reviewer);
  assert.deepEqual(on(7), ['reviewer-one']);
  assert.deepEqual(on(8).sort(), ['reviewer-one', 'scout-sam'], 'another pull request: the scout still reviews');
  const renamed = parseFor([commentOf('sam-renamed', scoutLine(SHA), {userId: 5151})]);
  assert.equal(screenPublicExecutionReviews(store, renamed, {repo: 'acme/widgets', prNumber: 7, headSha: SHA}).verified_count, 0);
  const e = recordPublicExecutionReviews(store, ledgerInput({reviews: [reviewRow('scout-sam', {reviewerId: 5151}), reviewRow('reviewer-one')]}));
  assert.deepEqual(e.reviews.map(r => r.reviewer), ['reviewer-one']);
  // Recorded before the maintainer's judgement: off the list once it is made.
  const later = createStandingStore();
  recordScoutAval(later, {scoutLogin: 'scout-sam', authorLogin: 'newbie', repo: 'acme/widgets', prNumber: 7, headSha: SHA, diffSha256: 'd'.repeat(64),
    bootstrap: true, now: NOW});
  recordPublicExecutionReviews(later, ledgerInput({reviews: [reviewRow('scout-sam'), reviewRow('reviewer-one')]}));
  assert.equal(listPublicExecutionReviews(later).length, 2);
  rejectScoutAvalAsSlop(later, {repo: 'acme/widgets', prNumber: 7, byLogin: 'maintainer-x', now: NOW});
  assert.deepEqual(listPublicExecutionReviews(later).map(r => r.reviewer), ['reviewer-one']);
});

// ======================================================================================================================
// F-12: listing cost, and pages with logins that read as object keys
// ======================================================================================================================
test('W86-RT F-12 a full ledger (500 pull requests, 5,000 reviews) beside 16,384 judged scouts lists in well under a second: rows only for what a page shows', () => {
  const reviews = (n, head) => Array.from({length: 10}, (_, i) => ({comment_id: n * 100 + i + 1, reviewer: `rev-${i}`, reviewer_id: 2_000_000 + i,
    kind: 'fail_before_pass_after', matched_sha_prefix: head.slice(0, 7), created_at: new Date(NOW - n * 1000 - i).toISOString()}));
  const entries = Array.from({length: 500}, (_, k) => {
    const n = k + 1, head = `${n.toString(16).padStart(4, '0')}${'beef'.repeat(9)}`, repo = `owner-${k % 25}/repo`;
    return {repo, repo_display: repo, pr_number: n, pr_author: `author-${k % 25}`, pr_state: 'open', pr_merged: false, head_sha: head, diff_sha256: null,
      security_grade: 'A', reviews: reviews(n, head), first_observed_at: new Date(NOW).toISOString(), observed_at: new Date(NOW + n).toISOString()};
  });
  const counters = Array.from({length: 16_384}, (_, i) => ({login: `judged-${i}`, judged: 3, adverse: i % 2 ? 3 : 0,
    tripped_at: i % 2 ? new Date(NOW).toISOString() : null, user_id: 3_000_000 + i}));
  const pilot = {s: {[STANDING_PILOT_KEY]: {public_reviews: entries, scout_counters: counters}}, save() {}};
  const store = createStandingStore({pilot});
  assert.equal(store.publicReviews.size, 500);
  const started = Date.now();
  const dir = createStandingResponse({store, query: 'format=json', now: NOW}).payload;
  const html = createStandingResponse({store, now: NOW}).body;
  const given = createStandingApiResponse({loginParam: 'rev-3', store, now: NOW}).payload;
  const limited = listPublicExecutionReviews(store, {limit: 3});
  const took = Date.now() - started;
  assert.deepEqual([dir.public_execution_reviews.length, dir.public_execution_reviews_total, given.public_execution_reviews_given.length, limited.length], [50, 5000, 50, 3]);
  assert.ok(html.includes('the newest 50 of 5,000'));
  assert.ok(took < 1500, `${took} ms`);
  assert.deepEqual(limited.map(r => r.comment_id), listPublicExecutionReviews(store).slice(0, 3).map(r => r.comment_id), 'the same order, cut');
});

test('W86-RT F-12 logins and names that read as object keys: the pages answer, in plain ASCII with no forbidden word, the same bytes twice, and nothing is polluted', () => {
  const store = createStandingStore();
  const names = ['constructor', 'toString', 'hasOwnProperty', 'valueOf', 'isPrototypeOf'];
  recordPublicExecutionReviews(store, ledgerInput({repo: `constructor/${PROTO}`, repo_display: `constructor/${PROTO}`, pr_author: 'toString',
    reviews: [reviewRow('hasOwnProperty'), reviewRow('valueOf')]}));
  recordPublicExecutionReviews(store, ledgerInput({repo: 'toString/prototype', repo_display: 'toString/prototype', pr_number: 8, pr_author: 'isPrototypeOf',
    reviews: [reviewRow('constructor')]}));
  const word = ['to', 'kenmaster'].join('');
  recordPublicExecutionReviews(store, ledgerInput({repo: `${word}/repo`, repo_display: `${word}/repo`, pr_number: 9, pr_author: word,
    reviews: [reviewRow(`${word}-rev`)]}));
  for (const h of HOSTS) {
    const render = (loginParam, query) => createStandingResponse({store, loginParam, query, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: NOW});
    for (const loginParam of [null, ...names, `${word}-rev`]) {
      for (const query of ['', 'format=json']) {
        const a = render(loginParam, query), b = render(loginParam, query);
        assert.equal(a.status, 200, `${loginParam} ${query}`);
        assert.equal(a.body, b.body, `${loginParam} ${query}: deterministic`);
        const text = query ? a.body : mainOf(a.body);
        assert.match(text, ASCII_RE, `${loginParam} ${query}`);
        assert.doesNotMatch(text, FORBIDDEN_RE, `${loginParam} ${query} (${h.name})`);
        if (!query) assert.doesNotMatch(a.body, /<script|\son[a-z]+=|\sstyle=/i);
        if (query) JSON.parse(a.body);
      }
    }
    const dir = render(null, 'format=json').payload;
    assert.deepEqual(dir.public_execution_reviews.map(r => r.reviewer).sort(), ['constructor', 'hasOwnProperty', `${word}-rev`, 'valueOf']);
    const ctor = render('constructor', 'format=json').payload;
    assert.deepEqual([ctor.public_execution_reviews_given.map(r => r.repo), ctor.known], [['tostring/prototype'], false]);
    assert.deepEqual(render('toString', 'format=json').payload.public_execution_reviews_received.map(r => r.reviewer).sort(), ['hasOwnProperty', 'valueOf']);
  }
  assert.deepEqual(Object.keys(Object.prototype), []);
  assert.equal(({}).reviewer, undefined);
});

// ======================================================================================================================
// Docs, CI and hygiene
// ======================================================================================================================
const asDiff = (file, text) => {
  const lines = text.split(NL);
  if (lines.at(-1) === '') lines.pop();
  return [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`, `@@ -0,0 +1,${lines.length} @@`,
    ...lines.map(l => `+${l}`)].join(NL) + NL;
};
function assertClean(file, text, title) {
  assert.deepEqual(runDeepStaticSignals(asDiff(file, text)).signals.map(s => s.rule), [], file);
  const audit = auditPrDiff(asDiff(file, text));
  assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []], file);
  if (title) {
    const slop = evaluatePrSlopGate({diff: asDiff(file, text), title});
    assert.equal(slop.slop_detected, false, `${file}: ${slop.reason_codes.join(', ')}`);
  }
}

test('W86-RT docs and CI: PILOT-API.md records the red team in plain ASCII after Wave 86B, and CI runs this file', () => {
  const docs = fs.readFileSync(path.join(ROOT, 'docs/PILOT-API.md'), 'utf8');
  const at = docs.indexOf('## Wave 86 red team (W86-RT)');
  assert.ok(at > docs.indexOf('## Wave 86B: the public PR receipt where a repository keeps no `VOUCHED.td`'), 'after the Wave 86B section');
  const section = docs.slice(at);
  assert.match(section, /^[\n -~]*$/, 'the section is plain ASCII');
  assert.equal(privateHit(section), null);
  assert.doesNotMatch(section, FORBIDDEN_RE);
  for (const s of ['`author_association: OWNER`', '`screenPublicExecutionReviews(store, value, {repo, prNumber, headSha})`', '`PUBLIC_REVIEWS_PER_OWNER_MAX`',
    '`PUBLIC_REVIEWS_PER_AUTHOR_MAX`', '`maxPublicReviewsPerOwner`', '`author_id`', '`prAuthorId`', '`incomplete_results`', '`admittedWindow`',
    '`cfg.pilotPrCommentReadsPerIpPerHour`', '`HEAD`', '`PUBLIC_REVIEWS_PIN_MAX`', '`public_review_pins`', '`publicReviewPinOf`', '`<!-- ... -->`',
    'Not fixed here', 'No new error codes.']) assert.ok(section.includes(s), s);
  for (let f = 1; f <= 12; f++) assert.ok(section.includes(`**F-${f},`), `F-${f}`);
  const ci = fs.readFileSync(path.join(ROOT, '.github/workflows/ci.yml'), 'utf8');
  assert.ok(ci.includes('test/wave86-rt-hardening.unit.test.mjs'));
});

test('W86-RT hygiene: this file and the code it hardens are plain ASCII, hold no private word, and are clean under the three engines', () => {
  const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
  const own = fs.readFileSync(fileURLToPath(import.meta.url), 'utf8');
  assert.match(own, ASCII_RE);
  assert.equal(privateHit(own), null);
  assert.doesNotMatch(own, FORBIDDEN_RE, 'every forbidden word here is assembled');
  assertClean('test/wave86-rt-hardening.unit.test.mjs', own, null);
  for (const f of ['lib/pilot/gitbills-public-reviews.mjs', 'lib/pilot/gitbills-standing.mjs', 'lib/pilot/gitbills-url-swap.mjs', 'lib/rate-window.mjs']) {
    const text = read(f);
    assert.match(text, ASCII_RE, f);
    assert.equal(privateHit(text), null, f);
    assertClean(f, text, null);
  }
  assertClean('lib/rate-window.mjs', read('lib/rate-window.mjs'), 'fix(rate-window): count only what a shared window takes');
  const routes = read('lib/pilot/http.mjs');
  const lines = routes.split(NL).filter(l => /W86-RT|commentReadAdmitted|admittedWindow|screenPublicExecutionReviews|publicReviewPinOf/.test(l));
  assert.ok(lines.length >= 6, String(lines.length));
  for (const line of lines) assert.match(line, ASCII_RE, line.slice(0, 80));
  assertClean('lib/pilot/http.mjs', routes, null);
});
