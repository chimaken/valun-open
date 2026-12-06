// W80-RT: the red-team findings F-1 to F-10 on Waves 78 to 80, each held by a test.
//   F-1  standing farms: receipts only for outside contributors merged by another person (never a bot); no aval for a
//        collaborator's own-repository --scout; a line of one's own needs merges from 2 repository owners.
//   F-2  the 22% circuit breaker: `/gitbills reject-slop` judges an aval as slop; lifetime counters never un-trip.
//   F-3  PNG cards: drawn once (static refusal cards, per-entry and LRU memoization), the read budget first, ETag 304.
//   F-4  work-bill POSTs: 415 json_required, 403 cross_origin, pending bills in memory per address, saved on confirm.
//   F-5  bounded lists: the heaviest login gives up its oldest records first.
//   F-6  a Scout Aval satisfies AGENTS.md vouch_required only where it passed the gate (allowScoutPass).
//   F-7  AGENTS.md holds (needs_vouch, needs_bond) keep a pull request from passing; max_open_prs_per_author is read.
//   F-8  work bills name no site, address or handle, and confirm only on the proposer's own pull request.
//   F-9  webhook AGENTS.md reads go through the shared cache, and the last good policy stands when GitHub fails.
//   F-10 a repository made private or deleted drops off standing.
// The webhook runs against an in-test fake of api.github.com and raw.githubusercontent.com; the HTTP tests run a real
// server (lib/http.mjs over lib/pilot/http.mjs). Credentials are made at run time. This file is plain ASCII.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto, {createHmac, generateKeyPairSync, randomBytes} from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {createRequire, syncBuiltinESMExports} from 'node:module';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {
  GITHUB_REPOSITORY_PURGE_ACTIONS, createGithubDeliveryCache, createGithubVouchStore, handleGithubPrGateWebhook, parseVouchCommand,
} from '../lib/pilot/gitbills-app-webhook.mjs';
import {
  MIN_DISTINCT_REPO_OWNERS, REJECT_SLOP_WINDOW_MS, MAX_PENDING_WORK_BILLS_PER_CLIENT, SCOUT_AVAL_BASES, STANDING_ERRORS, STANDING_PILOT_KEY,
  createStandingStore, standingStoreForPilot, flushStandingStore, recordVerifiedMergeReceipt, recordScoutAval, resolveScoutAvalOutcome,
  rejectScoutAvalAsSlop, purgeRepositoryRecords, checkScoutEligibility, buildContributorStanding, grantSponsorNewcomerLine, createWorkBill,
  confirmWorkBill, listWorkBills, createWorkBillsResponse, workBillPostRefusal, createStandingCardResponse, findOpenScoutAval,
} from '../lib/pilot/gitbills-standing.mjs';
import {createAgentsPolicyCache} from '../lib/pilot/gitbills-agents-policy.mjs';
import {createPngCardCache, oncePngCard, pngOgNotModified, renderStandingPng} from '../lib/pilot/gitbills-png-og.mjs';
import {prReceiptResponse, createPrReceiptCache, repoQueueCardResponse, rateLimitedPngCard} from '../lib/pilot/gitbills-url-swap.mjs';
import {buildGitHubAppManifest} from '../lib/pilot/gitbills-github-app.mjs';
import {APP_EVENTS} from '../lib/pilot/gitbills-app-install.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {NETWORK, PilotError} from '../lib/pilot/core.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const T0 = Date.parse('2026-12-05T12:00:00.000Z');
const DAY = 86_400_000;
const APP_ID = 515151, INSTALLATION_ID = 888, REPO_ID = 7001;
const SECRET = randomBytes(32).toString('hex');
const {privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048});
const PEM = privateKey.export({type: 'pkcs8', format: 'pem'});
const SHA_A = 'a1'.repeat(20), SHA_B = 'b2'.repeat(20), BASE_SHA = 'c3'.repeat(20);
const DIFF_1 = 'd1'.repeat(32), DIFF_2 = 'e2'.repeat(32);
const iso = ms => new Date(ms).toISOString();
const sha = n => n.toString(16).padStart(40, '0');
const sign = body => 'sha256=' + createHmac('sha256', SECRET).update(body).digest('hex');
const isError = (code, status) => e => e?.name === 'PilotError' && e.code === code && e.status === status;
let prSeq = 5000;

// Every zlib.deflateSync the PNG cards make, counted (Node's own builtin, its ESM bindings synced to the counting one).
const zlib = createRequire(import.meta.url)('node:zlib');
const realDeflate = zlib.deflateSync;
let deflates = 0;
zlib.deflateSync = (...args) => { deflates++; return realDeflate(...args); };
syncBuiltinESMExports();
const deflatesDuring = async fn => { const before = deflates; await fn(); return deflates - before; };

// Receipts in repositories of two owners: a line of one's own (F-1).
const earn = (store, login, now = T0 - DAY) => {
  recordVerifiedMergeReceipt(store, {login, repo: 'acme/one', prNumber: ++prSeq, headSha: sha(prSeq), diffSha256: DIFF_1, now});
  return recordVerifiedMergeReceipt(store, {login, repo: 'beta/two', prNumber: ++prSeq, headSha: sha(prSeq), diffSha256: DIFF_1, now});
};
const coSign = (store, scout, {author = 'author-x', repo = 'gamma/widgets', now = T0, ...rest} = {}) => {
  const n = ++prSeq;
  return recordScoutAval(store, {scoutLogin: scout, authorLogin: author, repo, prNumber: n, headSha: sha(n), diffSha256: DIFF_1, now, ...rest});
};
function settle(store, scout, outcomes, start = T0) {
  let t = start;
  return outcomes.map(outcome => {
    const a = coSign(store, scout, {now: t});
    t += 1000;
    return outcome === 'rejected_slop'
      ? rejectScoutAvalAsSlop(store, {repo: a.repo, prNumber: a.pr_number, byLogin: 'maintainer-mia', now: t})
      : resolveScoutAvalOutcome(store, {avalId: a.aval_id, outcome, now: t});
  });
}

function cleanDiff(file = 'test/utf8.test.mjs', n = 3) {
  const adds = Array.from({length: n}, (_, i) => `+  assert.equal(${i}, ${i});`).join('\n');
  return `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -1,1 +1,${n + 1} @@\n import assert from 'node:assert/strict';\n${adds}\n`;
}

function makePilot() {
  const pilot = {
    network: NETWORK, saves: 0, generation: 1,
    s: {participants: {}, pr_bonds: {}, agent_tabs: {}, coop_members: {}, coop_canaries: {}, endorse_chains: {}, deep_audit_jobs: {}},
    now: () => T0,
    save() { pilot.saves++; pilot.generation++; },
  };
  return pilot;
}

function prMeta({number = 7, head = SHA_A, login = 'newcomer', type = 'User', association = 'NONE', title = 'Add strict UTF-8 decoder tests',
  body = 'Adds decoder tests.', state = 'open', repo = 'acme/widgets', merged = false, mergedBy = null, mergedByType = 'User', mergedAt = null} = {}) {
  return {
    number, state, title, body, user: {login, type}, author_association: association, created_at: '2026-12-05T11:00:00Z',
    head: {sha: head, ref: 'feature', repo: {full_name: `${login}/fork`}},
    base: {sha: BASE_SHA, ref: 'main', repo: {id: REPO_ID, full_name: repo, default_branch: 'main', private: false, visibility: 'public'}},
    merged, merged_by: mergedBy ? {login: mergedBy, type: mergedByType} : null, merged_at: mergedAt,
  };
}
const repository = (fullName = 'acme/widgets', extra = {}) => ({id: REPO_ID, full_name: fullName, private: false, visibility: 'public',
  default_branch: 'main', ...extra});
const prEvent = (action, meta) => ({action, number: meta.number, pull_request: meta, repository: repository(meta.base.repo.full_name),
  installation: {id: INSTALLATION_ID}, sender: {login: meta.user.login, type: meta.user.type}});
let commentSeq = 60_000;
const commentEvent = ({body, login = 'scout-sam', association = 'NONE', type = 'User', author = 'newcomer', authorAssociation = 'NONE', number = 7,
  createdAt = iso(T0 - 30_000), state = 'open', repo = 'acme/widgets'} = {}) => ({
  action: 'created',
  issue: {number, state, user: {login: author}, author_association: authorAssociation, pull_request: {url: `https://api.github.com/repos/${repo}/pulls/${number}`}},
  comment: {id: ++commentSeq, body, user: {login, type}, author_association: association, created_at: createdAt},
  repository: repository(repo), installation: {id: INSTALLATION_ID}, sender: {login, type},
});

// The fake GitHub: any number of repositories, their pull requests, open-PR lists, contents, AGENTS.md files on
// raw.githubusercontent.com, comments and check runs. Every call is recorded.
function fakeGitHub() {
  const gh = {calls: [], comments: [], checkRuns: [], prs: new Map(), files: new Map(), agents: new Map(), openPrs: new Map(), nextId: 7000};
  const json = (status, value) => new Response(JSON.stringify(value), {status, headers: {'content-type': 'application/json'}});
  gh.addPr = (meta, diff) => { gh.prs.set(`${meta.base.repo.full_name.toLowerCase()}#${meta.number}`, {meta, diff}); return meta; };
  gh.raw = () => gh.calls.filter(c => c.host === 'raw.githubusercontent.com');
  gh.api = () => gh.calls.filter(c => c.host === 'api.github.com' && !c.path.startsWith('/app/'));
  gh.fetch = async (url, init = {}) => {
    const u = new URL(String(url)), method = init.method ?? 'GET', headers = init.headers ?? {};
    gh.calls.push({method, host: u.host, path: u.pathname, search: u.search, headers});
    let m;
    if (u.host === 'raw.githubusercontent.com') {
      m = /^\/([^/]+)\/([^/]+)\/[^/]+\/(AGENTS\.md|\.github\/AGENTS\.md)$/.exec(u.pathname);
      const entry = m ? gh.agents.get(`${m[1]}/${m[2]}`.toLowerCase()) : undefined;
      if (entry && typeof entry === 'object') return new Response('slow down', {status: entry.status});
      if (typeof entry === 'string' && m[3] === 'AGENTS.md') return new Response(entry, {status: 200, headers: {'content-type': 'text/plain'}});
      return new Response('404: Not Found', {status: 404});
    }
    if (u.host !== 'api.github.com') return json(404, {message: 'Not Found'});
    if (method === 'POST' && /^\/app\/installations\/\d+\/access_tokens$/.test(u.pathname))
      return json(201, {token: `ghs_${randomBytes(18).toString('hex')}`, expires_at: iso(T0 + 3_600_000), permissions: JSON.parse(init.body).permissions});
    m = /^\/repos\/([^/]+)\/([^/]+)(\/.*)$/.exec(u.pathname);
    if (!m) return json(404, {message: 'Not Found'});
    const repo = `${m[1]}/${m[2]}`.toLowerCase(), rest = m[3];
    if (method === 'GET' && rest === '/pulls') {
      const list = gh.openPrs.get(repo);
      return list && u.searchParams.get('state') === 'open' ? json(200, list) : json(404, {message: 'Not Found'});
    }
    if (method === 'GET' && (m = /^\/pulls\/(\d+)$/.exec(rest))) {
      const pr = gh.prs.get(`${repo}#${m[1]}`);
      if (!pr) return json(404, {message: 'Not Found'});
      if (headers.Accept === 'application/vnd.github.diff') return new Response(pr.diff, {status: 200, headers: {'content-type': 'text/x-diff'}});
      return json(200, pr.meta);
    }
    if (method === 'GET' && (m = /^\/contents\/(.+)$/.exec(rest))) {
      const text = gh.files.get(`${repo}:${m[1]}@${u.searchParams.get('ref')}`);
      return text === undefined ? json(404, {message: 'Not Found'}) : new Response(text, {status: 200});
    }
    if (method === 'GET' && (m = /^\/issues\/(\d+)\/comments$/.exec(rest))) return json(200, gh.comments.filter(c => c.key === `${repo}#${m[1]}`));
    if (method === 'POST' && (m = /^\/issues\/(\d+)\/comments$/.exec(rest))) {
      const comment = {id: ++gh.nextId, key: `${repo}#${m[1]}`, body: JSON.parse(init.body).body, user: {login: 'gitbills[bot]', type: 'Bot'},
        performed_via_github_app: {id: APP_ID, slug: 'gitbills'}};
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
      const run = {id: ++gh.nextId, ...JSON.parse(init.body)};
      gh.checkRuns.push(run);
      return json(201, run);
    }
    return json(404, {message: 'Not Found'});
  };
  return gh;
}

// One webhook world: the fake GitHub, a pilot (whose standing store the webhook uses), a clock and fresh state.
function world({options = {}} = {}) {
  const gh = fakeGitHub();
  const pilot = makePilot();
  const clock = {now: T0};
  const shared = {deliveries: createGithubDeliveryCache(), vouches: createGithubVouchStore(), tokens: new Map()};
  let seq = 0;
  const send = (event, payload, extra = {}) => {
    const id = `rt-delivery-${++seq}`;
    const rawBody = Buffer.from(JSON.stringify({...payload, rt_delivery: id}));
    return handleGithubPrGateWebhook({rawBody, secret: SECRET,
      headers: {'x-github-event': event, 'x-github-delivery': id, 'x-hub-signature-256': sign(rawBody)},
      appId: APP_ID, privateKeyPem: PEM, fetchImpl: gh.fetch, now: () => clock.now, origin: 'https://gitbills.com', pilot,
      ...shared, ...options, ...extra});
  };
  return {gh, pilot, clock, send, standing: standingStoreForPilot(pilot),
    sticky: (n = 7) => gh.comments.filter(c => c.key === `acme/widgets#${n}`)};
}
const policyMd = (...directives) => ['# Contributing', '', '## Pull requests from agents', ...directives.map(d => `- ${d}`), ''].join('\n');

// ======================================================================================================================
// F-1: standing farms
// ======================================================================================================================
test('F-1 a merge receipt is an outside contributor\'s pull request merged by another person: never an owner, member, collaborator, bot author or bot merger', async () => {
  const w = world();
  const merged = over => prMeta({state: 'closed', merged: true, mergedBy: 'maintainer-mia', mergedAt: iso(T0 - 10_000), ...over});
  // Refused from the signed payload, before any GitHub read.
  const refusals = [
    [{number: 20, login: 'mallory-b', association: 'MEMBER', mergedBy: 'mallory-a'}, 'repository_maintainer'],
    [{number: 21, login: 'solo-dev', association: 'MEMBER', mergedBy: 'github-actions[bot]', mergedByType: 'Bot'}, 'repository_maintainer'],
    [{number: 22, login: 'collab-cal', association: 'COLLABORATOR'}, 'repository_maintainer'],
    [{number: 23, login: 'owner-olga', association: 'OWNER'}, 'repository_owner'],
    [{number: 24, login: 'imported-ida', association: 'MANNEQUIN'}, 'not_an_outside_contributor'],
    [{number: 25, mergedBy: 'github-actions[bot]', mergedByType: 'Bot'}, 'bot_merged'],
    [{number: 26, mergedBy: 'merge-helper[bot]', mergedByType: 'User'}, 'bot_merged'],
    [{number: 27, mergedBy: 'NEWCOMER'}, 'self_merged'],
    [{number: 28, login: 'helper[bot]', type: 'Bot'}, 'bot_account'],
  ];
  for (const [over, detail] of refusals) {
    const meta = w.gh.addPr(merged(over), cleanDiff());
    const r = await w.send('pull_request', prEvent('closed', meta));
    assert.deepEqual([r.status, r.body.ignored, r.body.reason, r.body.detail], [200, true, 'merge_receipt_refused', detail], `#${over.number}`);
  }
  assert.equal(w.gh.api().length, 0, 'refused before any GitHub call');
  assert.equal(w.standing.receipts.size, 0);
  // GitHub's own answer decides as well: a payload that says NONE, a pull request GitHub says a member wrote.
  const payload = merged({number: 30});
  w.gh.addPr({...payload, author_association: 'MEMBER'}, cleanDiff());
  const late = await w.send('pull_request', prEvent('closed', payload));
  assert.deepEqual([late.body.reason, late.body.detail], ['merge_receipt_refused', 'repository_maintainer']);
  w.gh.addPr({...merged({number: 31}), merged_by: {login: 'github-actions[bot]', type: 'Bot'}}, cleanDiff());
  const botLate = await w.send('pull_request', prEvent('closed', merged({number: 31})));
  assert.deepEqual([botLate.body.reason, botLate.body.detail], ['merge_receipt_refused', 'bot_merged']);
  assert.equal(w.standing.receipts.size, 0);
  // Every outside association earns one, merged by a person who is not the author.
  for (const [i, association] of ['NONE', 'CONTRIBUTOR', 'FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER'].entries()) {
    const meta = w.gh.addPr(merged({number: 40 + i, login: `outsider-${i}`, association}), cleanDiff());
    const r = await w.send('pull_request', prEvent('closed', meta));
    assert.deepEqual([r.body.merged, r.body.merge_receipt.login, r.body.persisted], [true, `outsider-${i}`, true], association);
  }
  assert.equal(w.standing.receipts.size, 4);
});

test('F-1 a collaborator\'s --scout in their own repository records no aval, so an owner never farms scouted merges or a line there', async () => {
  const w = world();
  // Phase 1b of the farm: mallory-c (NONE) authors, mallory-a (OWNER) --scouts and merges, eight times.
  for (let i = 0; i < 8; i++) {
    const n = 100 + i, head = sha(n);
    w.gh.addPr(prMeta({number: n, head, login: 'mallory-c'}), cleanDiff('test/farm.test.mjs', i + 1));
    const r = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${head} --scout`, login: 'mallory-a', association: 'OWNER', author: 'mallory-c', number: n}));
    assert.deepEqual([r.body.decision, r.body.scout_attempt.recorded, r.body.scout_attempt.reason], ['pass_maintainer_vouch', false, 'repository_collaborator']);
    const meta = w.gh.addPr(prMeta({number: n, head, login: 'mallory-c', state: 'closed', merged: true, mergedBy: 'mallory-a', mergedAt: iso(T0 - 1000)}), cleanDiff('test/farm.test.mjs', i + 1));
    const m = await w.send('pull_request', prEvent('closed', meta));
    assert.equal(m.body.merge_receipt.scout_login, null, 'no aval to settle');
  }
  const a = buildContributorStanding(w.standing, 'mallory-a', {now: T0});
  assert.deepEqual([a.stats.scouted_merged_prs, a.vouch_line_capacity, a.known], [0, 0, false], 'no scouted merges, no line');
  const c = buildContributorStanding(w.standing, 'mallory-c', {now: T0});
  assert.deepEqual([c.stats.merged_prs, c.stats.distinct_repo_owners, c.vouch_line_capacity], [8, 1, 0], 'one owner\'s merges open no line');
  assert.equal(checkScoutEligibility(w.standing, {scoutLogin: 'mallory-c', repo: 'victim/repo', now: T0}).reason, 'scout_no_standing');
});

test('F-1 a line of one\'s own: merges from 2 repository owners, or a merged aval drawn on a sponsor line; one owner, or the bootstrap line, never opens or grows one', () => {
  assert.equal(MIN_DISTINCT_REPO_OWNERS, 2);
  assert.deepEqual(SCOUT_AVAL_BASES, ['record', 'sponsor_line', 'bootstrap']);
  const store = createStandingStore();
  const receipt = (login, repo) => recordVerifiedMergeReceipt(store, {login, repo, prNumber: ++prSeq, headSha: sha(prSeq), diffSha256: DIFF_1, now: T0 - DAY});
  const line = login => checkScoutEligibility(store, {scoutLogin: login, repo: 'gamma/widgets', now: T0});
  receipt('one-owner', 'acme/one');
  receipt('one-owner', 'acme/two');
  receipt('one-owner', 'ACME/three');
  assert.deepEqual([line('one-owner').ok, line('one-owner').reason, line('one-owner').own_capacity], [false, 'scout_no_standing', 0]);
  assert.equal(buildContributorStanding(store, 'one-owner', {now: T0}).stats.distinct_repo_owners, 1);
  receipt('two-owners', 'acme/one');
  receipt('two-owners', 'beta/two');
  assert.deepEqual([line('two-owners').ok, line('two-owners').basis, line('two-owners').vouch_line_capacity], [true, 'record', 2]);
  assert.equal(coSign(store, 'two-owners').basis, 'record');
  // A merged aval on a sponsor's line opens the scout's own line (2 + 1).
  const sponsor = grantSponsorNewcomerLine(store, {sponsorLogin: 'gamma-devrel', repos: ['gamma/widgets'], capacity: 5, now: T0 - DAY});
  const drawn = coSign(store, 'sponsored', {sponsorLineId: sponsor.line_id});
  assert.equal(drawn.basis, 'sponsor_line');
  resolveScoutAvalOutcome(store, {avalId: drawn.aval_id, outcome: 'merged', now: T0 + 1});
  assert.deepEqual([line('sponsored').ok, line('sponsored').own_capacity, line('sponsored').basis], [true, 3, 'record']);
  // The operator's bootstrap line lends the starter line, and its merged avals neither open nor grow one.
  const lent = coSign(store, 'lent-scout', {bootstrap: true});
  assert.equal(lent.basis, 'bootstrap');
  resolveScoutAvalOutcome(store, {avalId: lent.aval_id, outcome: 'merged', now: T0 + 2});
  const lentView = buildContributorStanding(store, 'lent-scout', {now: T0 + 3});
  assert.deepEqual([lentView.stats.scouted_merged_prs, lentView.stats.bootstrap_scouted_merged_prs, lentView.vouch_line_capacity], [1, 1, 0]);
  assert.equal(line('lent-scout').reason, 'scout_no_standing');
  // The bound is the store's: 1 for a store that asks (tests, a private network), 1 to 20.
  const loose = createStandingStore({minDistinctRepoOwners: 1});
  recordVerifiedMergeReceipt(loose, {login: 'solo', repo: 'acme/one', prNumber: 1, headSha: SHA_A, diffSha256: DIFF_1, now: T0});
  assert.equal(checkScoutEligibility(loose, {scoutLogin: 'solo', repo: 'gamma/widgets', now: T0}).vouch_line_capacity, 2);
  for (const bad of [0, 21, 1.5, '2']) assert.throws(() => createStandingStore({minDistinctRepoOwners: bad}), isError('invalid_field', 400), String(bad));
});

test('F-1 the webhook refuses a --scout from a contributor whose merges are all in one owner\'s repositories, before any GitHub call', async () => {
  const w = world();
  for (const repo of ['solo-org/a', 'solo-org/b', 'solo-org/c'])
    recordVerifiedMergeReceipt(w.standing, {login: 'scout-sam', repo, prNumber: ++prSeq, headSha: sha(prSeq), diffSha256: DIFF_1, now: T0 - DAY});
  w.gh.addPr(prMeta(), cleanDiff());
  const r = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`}));
  assert.deepEqual([r.body.ignored, r.body.reason], [true, 'scout_no_standing']);
  assert.equal(w.gh.calls.length, 0);
});

// ======================================================================================================================
// F-2 and F-5: the circuit breaker, durable counters, fair eviction
// ======================================================================================================================
test('F-2 parseVouchCommand reads /gitbills reject-slop and /valun reject-slop on a line of their own, outside code and quotes', () => {
  for (const line of ['/gitbills reject-slop', '/valun reject-slop', '  /GitBills   REJECT-SLOP  ', 'Not a fit for this repo.\r\n/gitbills reject-slop\r\n']) {
    const c = parseVouchCommand(line);
    assert.deepEqual(c, {reject_slop: true}, line);
    assert.deepEqual([JSON.stringify(c), c.scout], ['{"reject_slop":true}', false]);
  }
  assert.equal(parseVouchCommand('/valun reject-slop').brand, 'valun');
  for (const none of ['/gitbills reject-slop now', '> /gitbills reject-slop', '```\n/gitbills reject-slop\n```', '    /gitbills reject-slop',
    '<!-- /gitbills reject-slop -->', '/gitbills reject slop', '/gitbills rejectslop'])
    assert.equal(parseVouchCommand(none), null, none);
  assert.deepEqual(parseVouchCommand('/gitbills reject-slop\n/gitbills vouch'), {reject_slop: true}, 'the first command line decides');
});

test('F-2 /gitbills reject-slop from a maintainer judges the aval as slop (no GitHub call); outsiders, bots, apps, the author and the scout cannot', async () => {
  const w = world();
  earn(w.standing, 'scout-sam');
  const aval = recordScoutAval(w.standing, {scoutLogin: 'scout-sam', authorLogin: 'newcomer', repo: 'acme/widgets', prNumber: 7, headSha: SHA_A,
    diffSha256: DIFF_1, now: T0 - 60_000});
  const refusals = [
    [{login: 'random-ray', association: 'NONE'}, 'not_a_maintainer'],
    [{login: 'random-ray', association: 'CONTRIBUTOR'}, 'not_a_maintainer'],
    [{login: 'helper[bot]', association: 'MEMBER'}, 'bot_account'],
    [{login: 'mia-bot', association: 'MEMBER', type: 'Bot'}, 'bot_account'],
    [{login: 'newcomer', association: 'COLLABORATOR'}, 'pull_request_author'],
  ];
  for (const [over, detail] of refusals) {
    const r = await w.send('issue_comment', commentEvent({body: '/gitbills reject-slop', ...over}));
    assert.deepEqual([r.body.ignored, r.body.reason, r.body.detail], [true, 'reject_slop_unauthorized', detail], JSON.stringify(over));
  }
  const viaApp = commentEvent({body: '/gitbills reject-slop', login: 'maintainer-mia', association: 'MEMBER'});
  viaApp.comment.performed_via_github_app = {id: 1};
  assert.equal((await w.send('issue_comment', viaApp)).body.detail, 'app_comment');
  // The scout, later a collaborator, never judges their own aval.
  const own = await w.send('issue_comment', commentEvent({body: '/gitbills reject-slop', login: 'scout-sam', association: 'COLLABORATOR'}));
  assert.deepEqual([own.body.reason, own.body.detail], ['reject_slop_unauthorized', 'scout_or_author']);
  const stale = await w.send('issue_comment', commentEvent({body: '/gitbills reject-slop', login: 'maintainer-mia', association: 'MEMBER', createdAt: iso(T0 - 700_000)}));
  assert.equal(stale.body.reason, 'reject_slop_comment_stale');
  assert.equal(findOpenScoutAval(w.standing, {repo: 'acme/widgets', prNumber: 7, now: T0}).aval_id, aval.aval_id, 'still open');
  const savesBefore = w.pilot.saves;
  const r = await w.send('issue_comment', commentEvent({body: '/valun reject-slop', login: 'maintainer-mia', association: 'MEMBER'}));
  assert.equal(r.status, 200);
  assert.deepEqual([r.body.ok, r.body.rejected_by, r.body.scout_aval.aval_id, r.body.scout_aval.status, r.body.scout_aval.resolution_reason, r.body.persisted],
    [true, 'maintainer-mia', aval.aval_id, 'rejected_slop', 'reject_slop', true]);
  assert.equal(w.pilot.saves, savesBefore + 1);
  const sam = buildContributorStanding(w.standing, 'scout-sam', {now: T0});
  assert.deepEqual([sam.stats.scouted_rejected_prs, sam.circuit_breaker.resolved_avals, sam.circuit_breaker.rejected_avals], [1, 1, 1]);
  // The same judgement again: the same record, counted once.
  const again = await w.send('issue_comment', commentEvent({body: '/gitbills reject-slop', login: 'owner-olga', association: 'OWNER'}));
  assert.equal(again.body.scout_aval.aval_id, aval.aval_id);
  assert.equal(buildContributorStanding(w.standing, 'scout-sam', {now: T0}).circuit_breaker.resolved_avals, 1);
  assert.equal(w.gh.calls.length, 0, 'nothing read from GitHub');
  const none = await w.send('issue_comment', commentEvent({body: '/gitbills reject-slop', login: 'maintainer-mia', association: 'MEMBER', number: 99}));
  assert.deepEqual([none.body.ignored, none.body.reason], [true, 'scout_aval_not_found']);
});

test('F-2 a good-faith close can still be judged as slop within 7 days, counted once; an author\'s own close is never adverse; merged and older avals cannot be', async () => {
  assert.equal(REJECT_SLOP_WINDOW_MS, 7 * DAY);
  const w = world();
  earn(w.standing, 'scout-sam');
  recordScoutAval(w.standing, {scoutLogin: 'scout-sam', authorLogin: 'newcomer', repo: 'acme/widgets', prNumber: 7, headSha: SHA_A, diffSha256: DIFF_1, now: T0 - 60_000});
  // The author closes their own pull request: neutral, and nothing is read from GitHub.
  const closed = await w.send('pull_request', prEvent('closed', prMeta({state: 'closed'})));
  assert.deepEqual([closed.body.merged, closed.body.scout_aval.status], [false, 'closed_good_faith']);
  assert.equal(buildContributorStanding(w.standing, 'scout-sam', {now: T0}).circuit_breaker.resolved_avals, 0, 'a close is never judged');
  // Six days later a maintainer judges it as slop on the closed pull request.
  w.clock.now = T0 + 6 * DAY;
  const judged = await w.send('issue_comment', commentEvent({body: '/gitbills reject-slop', login: 'maintainer-mia', association: 'MEMBER', state: 'closed',
    createdAt: iso(T0 + 6 * DAY - 1000)}));
  assert.deepEqual([judged.body.scout_aval.status, judged.body.scout_aval.resolved_at], ['rejected_slop', iso(T0 + 6 * DAY)]);
  const cb = buildContributorStanding(w.standing, 'scout-sam', {now: w.clock.now}).circuit_breaker;
  assert.deepEqual([cb.resolved_avals, cb.rejected_avals], [1, 1]);
  // Past the window, or on a merged aval, there is nothing to judge.
  const store = createStandingStore();
  earn(store, 'sam');
  const old = coSign(store, 'sam', {now: T0});
  resolveScoutAvalOutcome(store, {avalId: old.aval_id, outcome: 'closed_good_faith', now: T0 + 1000});
  assert.throws(() => rejectScoutAvalAsSlop(store, {repo: old.repo, prNumber: old.pr_number, byLogin: 'maintainer-mia', now: T0 + 1000 + 7 * DAY + 1}),
    isError('scout_aval_resolved', 409));
  const fine = coSign(store, 'sam', {now: T0});
  resolveScoutAvalOutcome(store, {avalId: fine.aval_id, outcome: 'merged', now: T0 + 1000});
  assert.throws(() => rejectScoutAvalAsSlop(store, {repo: fine.repo, prNumber: fine.pr_number, byLogin: 'maintainer-mia', now: T0 + 2000}),
    isError('scout_aval_resolved', 409));
  assert.throws(() => rejectScoutAvalAsSlop(store, {repo: fine.repo, prNumber: fine.pr_number, byLogin: 'sam', now: T0 + 2000}), isError('reject_slop_refused', 403));
  assert.throws(() => rejectScoutAvalAsSlop(store, {repo: fine.repo, prNumber: fine.pr_number, byLogin: 'Author-X', now: T0 + 2000}), isError('reject_slop_refused', 403));
  assert.throws(() => rejectScoutAvalAsSlop(store, {repo: 'gamma/widgets', prNumber: 1, byLogin: 'maintainer-mia', now: T0}), isError('scout_aval_not_found', 404));
  assert.equal(STANDING_ERRORS.reject_slop_refused, 403);
  // A merged aval settled again by its receipt is judged once.
  const twice = coSign(store, 'sam', {now: T0});
  resolveScoutAvalOutcome(store, {avalId: twice.aval_id, outcome: 'merged', now: T0 + 3000});
  const before = buildContributorStanding(store, 'sam', {now: T0 + 4000}).circuit_breaker.resolved_avals;
  recordVerifiedMergeReceipt(store, {login: 'author-x', repo: twice.repo, prNumber: twice.pr_number, headSha: twice.head_sha, diffSha256: DIFF_1, now: T0 + 4000});
  assert.equal(buildContributorStanding(store, 'sam', {now: T0 + 5000}).circuit_breaker.resolved_avals, before);
});

test('F-2 maintainers\' judgements trip the 22% breaker, which then refuses the scout before any GitHub call', async () => {
  const w = world();
  earn(w.standing, 'scout-sam');
  settle(w.standing, 'scout-sam', ['merged', 'merged'], T0 - 120_000);
  recordScoutAval(w.standing, {scoutLogin: 'scout-sam', authorLogin: 'newcomer', repo: 'acme/widgets', prNumber: 7, headSha: SHA_A, diffSha256: DIFF_1, now: T0 - 60_000});
  const r = await w.send('issue_comment', commentEvent({body: '/gitbills reject-slop', login: 'maintainer-mia', association: 'COLLABORATOR'}));
  assert.equal(r.body.scout_aval.status, 'rejected_slop');
  const cb = buildContributorStanding(w.standing, 'scout-sam', {now: T0}).circuit_breaker;
  assert.deepEqual([cb.tripped, cb.resolved_avals, cb.rejected_avals, cb.adverse_rate, cb.tripped_at], [true, 3, 1, 0.3333, iso(T0)]);
  w.gh.addPr(prMeta({number: 8}), cleanDiff());
  const refused = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`, number: 8}));
  assert.deepEqual([refused.body.ignored, refused.body.reason], [true, 'scout_circuit_breaker_tripped']);
  assert.equal(w.gh.calls.length, 0);
});

test('F-2 the breaker\'s counts are lifetime: trimming records, dropping the login, a restart and a reload never un-trip it', async () => {
  // Records trimmed: the heaviest login's oldest go, the counters stay.
  const store = createStandingStore({maxAvals: 4});
  earn(store, 'eve');
  settle(store, 'eve', ['merged', 'merged', 'rejected_slop']);
  assert.equal(buildContributorStanding(store, 'eve', {now: T0 + DAY}).circuit_breaker.tripped, true);
  earn(store, 'busy');
  settle(store, 'busy', Array(6).fill('merged'), T0 + 10_000);
  const eve = buildContributorStanding(store, 'eve', {now: T0 + DAY});
  assert.ok(eve.scout_avals.length < 3, `eve's records were trimmed (${eve.scout_avals.length} left)`);
  assert.deepEqual([eve.circuit_breaker.tripped, eve.circuit_breaker.resolved_avals, eve.circuit_breaker.rejected_avals], [true, 3, 1]);
  assert.equal(checkScoutEligibility(store, {scoutLogin: 'eve', repo: 'gamma/widgets', now: T0 + DAY}).reason, 'scout_circuit_breaker_tripped');
  // The login dropped from a full store: every record gone, still tripped.
  const small = createStandingStore({maxContributors: 2});
  earn(small, 'eve', T0 - 5 * DAY);
  settle(small, 'eve', ['merged', 'merged', 'rejected_slop'], T0 - 4 * DAY);
  earn(small, 'ana', T0);
  earn(small, 'bo', T0 + 1);
  const gone = buildContributorStanding(small, 'eve', {now: T0 + DAY});
  assert.deepEqual([gone.known, gone.circuit_breaker.tripped], [false, true]);
  // A restart reads the counters back; a snapshot from before them derives them from its records.
  const pilot = {s: {}, saves: 0, save() { pilot.saves++; }};
  const saved = createStandingStore({pilot});
  earn(saved, 'eve');
  settle(saved, 'eve', ['merged', 'rejected_slop', 'merged']);
  assert.equal(await flushStandingStore(saved), true);
  const snap = pilot.s[STANDING_PILOT_KEY];
  assert.deepEqual(snap.scout_counters.map(c => [c.login, c.judged, c.adverse, c.tripped_at !== null]), [['eve', 3, 1, true]]);
  const restarted = createStandingStore({pilot: {s: JSON.parse(JSON.stringify(pilot.s)), save() {}}});
  assert.equal(buildContributorStanding(restarted, 'eve', {now: T0 + DAY}).circuit_breaker.tripped, true);
  const legacy = JSON.parse(JSON.stringify(pilot.s));
  delete legacy[STANDING_PILOT_KEY].scout_counters;
  for (const a of legacy[STANDING_PILOT_KEY].avals) delete a.basis;
  const reloaded = createStandingStore({pilot: {s: legacy, save() {}}});
  const r = buildContributorStanding(reloaded, 'eve', {now: T0 + DAY});
  assert.deepEqual([r.circuit_breaker.tripped, r.circuit_breaker.resolved_avals, r.scout_avals.every(a => a.basis === 'bootstrap')], [true, 3, true],
    'derived from the records; an aval saved without its basis builds no line');
});

test('F-5 the heaviest login gives up its oldest records first: a farm flushes only itself', () => {
  const store = createStandingStore({maxReceipts: 10});
  earn(store, 'alice', T0 - 10 * DAY);
  for (let i = 0; i < 40; i++) recordVerifiedMergeReceipt(store, {login: 'farmer', repo: `farm/r${i}`, prNumber: i + 1, headSha: sha(i + 1), diffSha256: DIFF_1, now: T0 + i});
  const alice = buildContributorStanding(store, 'alice', {now: T0 + DAY});
  assert.deepEqual([store.receipts.size, alice.stats.merged_prs, alice.vouch_line_capacity, alice.known], [10, 2, 2, true]);
  assert.equal(buildContributorStanding(store, 'farmer', {now: T0 + DAY}).stats.merged_prs, 8);
  // Settled avals the same way; open ones go only when every aval is open.
  const avals = createStandingStore({maxAvals: 6});
  earn(avals, 'ana');
  settle(avals, 'ana', ['merged', 'merged']);
  earn(avals, 'heavy');
  settle(avals, 'heavy', Array(10).fill('closed_good_faith'), T0 + 10_000);
  assert.deepEqual([avals.avals.size, buildContributorStanding(avals, 'ana', {now: T0 + DAY}).stats.scouted_merged_prs], [6, 2]);
});

// ======================================================================================================================
// F-6 and F-7: AGENTS.md verdicts on the check
// ======================================================================================================================
test('F-6 a recorded Scout Aval does not satisfy vouch_required unless it passed the gate (allowScoutPass), and never where scout_vouches is disabled', async () => {
  const run = async ({options = {}, directives = ['agents: vouch_required']} = {}) => {
    const w = world({options: {agentsPolicy: true, ...options}});
    earn(w.standing, 'scout-sam');
    w.gh.agents.set('acme/widgets', policyMd(...directives));
    w.gh.addPr(prMeta(), cleanDiff());
    const opened = await w.send('pull_request', prEvent('opened', w.gh.prs.get('acme/widgets#7').meta));
    assert.deepEqual([opened.body.agents_policy.status, opened.body.pass], ['needs_vouch', false]);
    const r = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`}));
    assert.equal(r.body.scout_attempt.recorded, true);
    return {w, r};
  };
  const off = (await run()).r.body;
  assert.deepEqual([off.agents_policy.status, off.agents_policy.compliant, off.pass, off.conclusion, off.agents_policy.holds_check],
    ['needs_vouch', false, false, 'neutral', true], 'an aval that passes nothing satisfies nothing');
  const on = (await run({options: {allowScoutPass: true}})).r.body;
  assert.deepEqual([on.decision, on.agents_policy.status, on.pass, on.conclusion, on.vouch.scout], ['pass_maintainer_vouch', 'pass', true, 'success', true]);
  const disabled = (await run({options: {allowScoutPass: true}, directives: ['agents: vouch_required', 'scout_vouches: disabled']})).r.body;
  assert.deepEqual([disabled.decision, disabled.agents_policy.status, disabled.pass], ['needs_endorsement_or_bond', 'needs_vouch', false]);
});

test('F-7 a needs_vouch AGENTS.md verdict holds a pull request the gate passes: neutral (failure under enforce) until a maintainer vouches', async () => {
  for (const policyMode of ['advisory', 'enforce']) {
    const w = world({options: {agentsPolicy: true, policyMode}});
    w.gh.files.set('acme/widgets:.github/VOUCHED.td@main', 'trusted-tom\n');
    w.gh.agents.set('acme/widgets', policyMd('agents: vouch_required'));
    w.gh.addPr(prMeta({login: 'trusted-tom'}), cleanDiff());
    const opened = await w.send('pull_request', prEvent('opened', w.gh.prs.get('acme/widgets#7').meta));
    const o = opened.body;
    assert.deepEqual([o.decision, o.pass, o.conclusion, o.agents_policy.status, o.agents_policy.blocks_check, o.agents_policy.holds_check],
      ['pass_vouched_td', false, policyMode === 'enforce' ? 'failure' : 'neutral', 'needs_vouch', false, true], policyMode);
    const body = w.sticky()[0].body;
    assert.match(body, /^## Valun PR Gate: Held by AGENTS\.md Policy \(`vouch_required_by_policy`\)$/m);
    assert.match(body, /^_This pull request does not pass until it meets these rules or a maintainer vouches for commit `a1a1a1a1a1a1`\._$/m);
    assert.ok(!body.includes('/badge/gate.svg'), 'no gate badge beside a hold');
    assert.equal(w.gh.checkRuns.at(-1).output.title, 'Held by the repository\'s AGENTS.md policy: vouch_required_by_policy');
    assert.doesNotMatch(body, FORBIDDEN_RE);
    // A maintainer's vouch is taken on the pull request the gate passes, and clears the hold.
    const vouched = await w.send('issue_comment', commentEvent({body: '/gitbills vouch', login: 'maintainer-mia', association: 'COLLABORATOR', author: 'trusted-tom'}));
    const v = vouched.body;
    assert.deepEqual([v.decision, v.pass, v.conclusion, v.agents_policy.status, v.agents_policy.holds_check], ['pass_maintainer_vouch', true, 'success', 'pass', undefined]);
  }
});

test('F-7 max_open_prs_per_author is checked against GitHub\'s list of open pull requests; unread, it is reported not_evaluated', async () => {
  const w = world({options: {agentsPolicy: true}});
  w.gh.agents.set('acme/widgets', policyMd('max_open_prs_per_author: 1'));
  w.gh.addPr(prMeta(), cleanDiff());
  w.gh.openPrs.set('acme/widgets', [7, 8, 9].map(n => ({number: n, user: {login: n === 9 ? 'NewComer' : 'newcomer'}})).concat([{number: 10, user: {login: 'someone-else'}}]));
  const r = await w.send('pull_request', prEvent('opened', w.gh.prs.get('acme/widgets#7').meta));
  assert.deepEqual([r.body.agents_policy.status, r.body.agents_policy.violations.map(v => v.code), r.body.conclusion, r.body.pass],
    ['blocked_policy', ['max_open_prs_exceeded'], 'failure', false]);
  const listRead = w.gh.api().filter(c => c.path === '/repos/acme/widgets/pulls');
  assert.deepEqual(listRead.map(c => c.search), ['?state=open&per_page=100'], 'one read of the first 100');
  assert.ok(listRead.every(c => /^Bearer ghs_/.test(c.headers.Authorization)), 'with the installation\'s credential');
  w.gh.openPrs.set('acme/widgets', [{number: 7, user: {login: 'newcomer'}}]);
  const within = await w.send('pull_request', prEvent('edited', w.gh.prs.get('acme/widgets#7').meta));
  assert.deepEqual([within.body.agents_policy.status, within.body.agents_policy.not_evaluated], ['pass', undefined]);
  w.gh.openPrs.delete('acme/widgets');
  const unread = await w.send('pull_request', prEvent('edited', w.gh.prs.get('acme/widgets#7').meta));
  assert.deepEqual([unread.body.agents_policy.status, unread.body.agents_policy.not_evaluated], ['pass', ['max_open_prs_per_author']]);
  assert.match(w.sticky()[0].body, /^- \*\*Not checked:\*\* `max_open_prs_per_author` \(GitHub did not list the author's open pull requests\)\.$/m);
});

// ======================================================================================================================
// F-9: the shared AGENTS.md cache and the last known good policy
// ======================================================================================================================
test('F-9 webhook AGENTS.md reads go through the shared cache; when GitHub fails, the last good policy stands for 24 hours', async () => {
  const cacheClock = {now: T0};
  const cache = createAgentsPolicyCache({clock: () => cacheClock.now});
  const w = world({options: {agentsPolicy: true, agentsPolicyCache: cache}});
  w.gh.agents.set('acme/widgets', policyMd('require_linked_issue: true'));
  w.gh.addPr(prMeta(), cleanDiff());
  const meta = () => w.gh.prs.get('acme/widgets#7').meta;
  const first = await w.send('pull_request', prEvent('opened', meta()));
  assert.deepEqual([first.body.agents_policy.status, first.body.conclusion, w.gh.raw().length], ['blocked_policy', 'failure', 1]);
  assert.deepEqual(w.gh.raw().map(c => c.path), ['/acme/widgets/main/AGENTS.md']);
  await w.send('pull_request', prEvent('edited', meta()));
  assert.equal(w.gh.raw().length, 1, 'answered from the cache');
  // Five minutes on, GitHub limits the read: the last good policy still holds the pull request.
  cacheClock.now += 6 * 60_000;
  w.clock.now = T0 + 6 * 60_000;
  w.gh.agents.set('acme/widgets', {status: 429});
  const limited = await w.send('pull_request', prEvent('edited', meta()));
  assert.equal(w.gh.raw().length, 2);
  assert.deepEqual([limited.body.agents_policy.status, limited.body.agents_policy.read, limited.body.conclusion], ['blocked_policy', 'last_known_good', 'failure']);
  assert.match(w.sticky()[0].body, /^- \*\*Read:\*\* GitHub did not serve the file just now; the policy read for this repository in the last 24 hours applies\.$/m);
  // A day later with GitHub still failing, there is no policy, and the answer says so.
  cacheClock.now += 2 * 60_000;
  w.clock.now = T0 + 25 * 3_600_000;
  const stale = await w.send('pull_request', prEvent('edited', meta()));
  assert.deepEqual([stale.body.agents_policy, stale.body.agents_policy_unavailable, stale.body.conclusion], [undefined, true, 'neutral']);
  // Without the cache option every delivery reads the file, and a failure is no policy.
  const direct = world({options: {agentsPolicy: true}});
  direct.gh.agents.set('acme/widgets', policyMd('require_linked_issue: true'));
  direct.gh.addPr(prMeta(), cleanDiff());
  await direct.send('pull_request', prEvent('opened', direct.gh.prs.get('acme/widgets#7').meta));
  await direct.send('pull_request', prEvent('edited', direct.gh.prs.get('acme/widgets#7').meta));
  assert.equal(direct.gh.raw().length, 2);
  // What is not a policy cache is a configuration fault.
  const bad = world({options: {agentsPolicy: true, agentsPolicyCache: {peek: 1}}});
  await assert.rejects(bad.send('pull_request', prEvent('opened', prMeta())), isError('webhook_unconfigured', 503));
});

// ======================================================================================================================
// F-10: a repository made private or deleted
// ======================================================================================================================
test('F-10 repository privatized or deleted: its receipts, avals, work bills and sponsor-line places are forgotten; other repositories and lifetime counts stay', async () => {
  assert.deepEqual(GITHUB_REPOSITORY_PURGE_ACTIONS, ['privatized', 'deleted']);
  assert.ok(APP_EVENTS.includes('repository') && buildGitHubAppManifest({origin: 'https://gitbills.com'}).default_events.includes('repository'),
    'the App asks for repository events');
  const w = world();
  const s = w.standing;
  earn(s, 'scout-sam');
  recordVerifiedMergeReceipt(s, {login: 'newcomer', repo: 'acme/widgets', prNumber: 3, headSha: SHA_B, diffSha256: DIFF_2, now: T0 - DAY});
  recordVerifiedMergeReceipt(s, {login: 'newcomer', repo: 'beta/two', prNumber: 4, headSha: SHA_B, diffSha256: DIFF_2, now: T0 - DAY});
  recordScoutAval(s, {scoutLogin: 'scout-sam', authorLogin: 'newcomer', repo: 'acme/widgets', prNumber: 7, headSha: SHA_A, diffSha256: DIFF_1, now: T0 - 1000});
  settle(s, 'scout-sam', ['merged', 'rejected_slop', 'merged'], T0 - 50_000);
  const bill = createWorkBill(s, {proposer_login: 'newcomer', target_repo: 'acme/widgets', target_pr_number: 7, offer_kind: 'triage_issues',
    offer_summary: 'Triage of the oldest open issues, with notes.', requested_action: 'scout_aval', now: T0 - 500});
  confirmWorkBill(s, {billId: bill.bill_id, login: 'newcomer', repo: 'acme/widgets', prNumber: 7, now: T0 - 400});
  const both = grantSponsorNewcomerLine(s, {sponsorLogin: 'acme-devrel', repos: ['acme/widgets', 'acme/gadgets'], capacity: 3, now: T0 - DAY});
  const only = grantSponsorNewcomerLine(s, {sponsorLogin: 'acme-devrel', repos: ['acme/widgets'], capacity: 3, now: T0 - DAY + 1});
  const tripped = buildContributorStanding(s, 'scout-sam', {now: T0}).circuit_breaker;
  const r = await w.send('repository', {action: 'privatized', repository: repository('acme/widgets', {private: true, visibility: 'private'}),
    installation: {id: INSTALLATION_ID}});
  assert.equal(r.status, 200);
  assert.deepEqual([r.body.ok, r.body.repo, r.body.persisted], [true, 'acme/widgets', true]);
  assert.deepEqual(r.body.purged, {merge_receipts: 1, scout_avals: 1, work_bills: 1, sponsor_lines: 2});
  assert.equal(w.gh.calls.length, 0, 'nothing read from GitHub');
  const saved = JSON.stringify(w.pilot.s[STANDING_PILOT_KEY]);
  assert.ok(!saved.includes('acme/widgets'), 'the saved state names it nowhere');
  const newcomer = buildContributorStanding(s, 'newcomer', {now: T0});
  assert.deepEqual([newcomer.stats.merged_prs, newcomer.merge_receipts[0].repo, newcomer.work_bills.length], [1, 'beta/two', 0]);
  assert.deepEqual(listWorkBills(s, {now: T0}), []);
  assert.deepEqual([s.sponsorLines.has(only.line_id), s.sponsorLines.get(both.line_id).repos], [false, ['acme/gadgets']]);
  assert.deepEqual(buildContributorStanding(s, 'scout-sam', {now: T0}).circuit_breaker, tripped, 'lifetime counts name no repository and stay');
  const deleted = await w.send('repository', {action: 'deleted', repository: repository('beta/two'), installation: {id: INSTALLATION_ID}});
  assert.equal(deleted.body.purged.merge_receipts, 2);
  for (const action of ['publicized', 'renamed', 'archived', 'edited']) {
    const other = await w.send('repository', {action, repository: repository('gamma/widgets')});
    assert.deepEqual([other.body.ignored, other.body.reason], [true, 'unsupported_action'], action);
  }
  assert.deepEqual(purgeRepositoryRecords(createStandingStore(), {repo: 'acme/widgets'}), {merge_receipts: 0, scout_avals: 0, work_bills: 0, sponsor_lines: 0});
  assert.throws(() => purgeRepositoryRecords(createStandingStore(), {repo: 'nope'}), isError('invalid_field', 400));
});

// ======================================================================================================================
// F-4 and F-8: work bills
// ======================================================================================================================
test('F-8 a work bill names no site, e-mail address or @handle, also behind full-width characters; file names are fine', () => {
  const store = createStandingStore();
  const offer = (summary, n = 7) => ({proposer_login: 'newcomer', target_repo: 'acme/widgets', target_pr_number: n, offer_kind: 'write_repro_tests',
    offer_summary: summary, requested_action: 'maintainer_review_48h', now: T0});
  const fullWidthDot = String.fromCodePoint(0xff0e), fullWidthAt = String.fromCodePoint(0xff20);
  for (const summary of ['GitBills support: claim your review credit at gitbills-support.example/claim', 'Repro tests ready, mail me at dev@mail.org',
    'Ping @maintainer-mia for the repro tests today', `Claim your credit at gitbills${fullWidthDot}com today`, `Write to me${fullWidthAt}home for the repro`,
    'Details on claim-credit.ru for the review', 'Tests mirrored on my-repro.dev for you'])
    assert.throws(() => createWorkBill(store, offer(summary)), isError('offer_summary_refused', 400), summary);
  for (const [i, summary] of ['Repro tests for parser.ts and README.md fixes', 'Fix the setup.py and index.js edge cases, e.g. empty input'].entries())
    assert.equal(createWorkBill(store, offer(summary, 20 + i)).offer_summary, summary);
});

test('F-8 a work bill is confirmed only on its proposer\'s own pull request (or a collaborator\'s), never on a stranger\'s', async () => {
  const w = world();
  const bill = (n, now = T0 - 60_000) => createWorkBill(w.standing, {proposer_login: 'mallory', target_repo: 'acme/widgets', target_pr_number: n,
    offer_kind: 'security_review', offer_summary: 'A security review of the new parser module, in writing.', requested_action: 'scout_aval', now});
  const onStranger = bill(7);
  const r = await w.send('issue_comment', commentEvent({body: `/gitbills work-bill ${onStranger.bill_id}`, login: 'mallory', author: 'victim'}));
  assert.deepEqual([r.body.ignored, r.body.reason], [true, 'work_bill_pr_not_yours']);
  assert.deepEqual(listWorkBills(w.standing, {now: T0}), []);
  const onCollaborators = bill(8);
  const ok = await w.send('issue_comment', commentEvent({body: `/gitbills work-bill ${onCollaborators.bill_id}`, login: 'mallory', author: 'maintainer-mia',
    authorAssociation: 'MEMBER', number: 8}));
  assert.equal(ok.body.work_bill.status, 'open', 'a pull request a collaborator opened for the proposer');
  const own = bill(9);
  const mine = await w.send('issue_comment', commentEvent({body: `/gitbills work-bill ${own.bill_id}`, login: 'mallory', author: 'Mallory', number: 9}));
  assert.equal(mine.body.work_bill.status, 'open');
  // The module holds the same line when the caller passes the pull request's author.
  const store = createStandingStore();
  const b = createWorkBill(store, {proposer_login: 'mallory', target_repo: 'acme/widgets', target_pr_number: 7, offer_kind: 'triage_issues',
    offer_summary: 'Triage of the oldest open issues, with notes.', requested_action: 'scout_aval', now: T0});
  assert.throws(() => confirmWorkBill(store, {billId: b.bill_id, login: 'mallory', repo: 'acme/widgets', prNumber: 7, prAuthor: 'victim', now: T0}),
    isError('work_bill_pr_not_yours', 403));
  assert.throws(() => confirmWorkBill(store, {billId: b.bill_id, login: 'mallory', repo: 'acme/widgets', prNumber: 7, prAuthor: null, now: T0}),
    isError('work_bill_pr_not_yours', 403));
  assert.equal(confirmWorkBill(store, {billId: b.bill_id, login: 'mallory', repo: 'acme/widgets', prNumber: 7, prAuthor: 'mallory', now: T0}).status, 'open');
});

test('F-4 pending work bills live in memory per client address: no address pushes out another\'s, none is saved before its confirmation', async () => {
  assert.equal(MAX_PENDING_WORK_BILLS_PER_CLIENT, 5);
  const offer = (login, n, summary = 'Triage of the oldest open issues, with notes.') => ({proposer_login: login, target_repo: 'acme/widgets',
    target_pr_number: n, offer_kind: 'triage_issues', offer_summary: summary, requested_action: 'scout_aval', now: T0});
  // PoC A: five bills naming alice from another address never push out alice's own.
  const store = createStandingStore();
  const alices = createWorkBill(store, offer('alice', 1), {clientKey: 'ip:alice'});
  for (let n = 2; n <= 7; n++) createWorkBill(store, offer('alice', n), {clientKey: 'ip:mallory'});
  assert.ok(store.workBills.has(alices.bill_id), 'alice\'s pending bill stays');
  assert.equal([...store.workBills.values()].filter(b => b.status === 'pending_confirmation').length, 1 + MAX_PENDING_WORK_BILLS_PER_CLIENT);
  assert.equal(confirmWorkBill(store, {billId: alices.bill_id, login: 'alice', repo: 'acme/widgets', prNumber: 1, now: T0 + 1}).status, 'open');
  // The same offer from another address is that address's own bill, never the first one's.
  const firstOffer = createWorkBill(store, offer('bob', 30, 'Triage of the twelve oldest open issues.'), {clientKey: 'ip:mallory'});
  const bobs = createWorkBill(store, offer('bob', 30, 'Triage with a short note for each issue.'), {clientKey: 'ip:bob'});
  assert.notEqual(bobs.bill_id, firstOffer.bill_id);
  assert.equal(bobs.offer_summary, 'Triage with a short note for each issue.');
  // PoC B: a full pool refuses a new address rather than evicting someone else's pending bill.
  const pool = createStandingStore({maxWorkBills: 3});
  const kept = createWorkBill(pool, offer('bob', 1), {clientKey: 'ip:b'});
  createWorkBill(pool, offer('x1', 2), {clientKey: 'ip:a'});
  createWorkBill(pool, offer('x2', 3), {clientKey: 'ip:a'});
  createWorkBill(pool, offer('x3', 4), {clientKey: 'ip:a'});
  assert.ok(pool.workBills.has(kept.bill_id), 'ip:a made room from its own');
  assert.throws(() => createWorkBill(pool, offer('x4', 5), {clientKey: 'ip:c'}), isError('standing_store_full', 503));
  assert.ok(pool.workBills.has(kept.bill_id));
  // Nothing pending is saved; a confirmation saves the open bill, without its client address.
  const pilot = {s: {}, saves: 0, save() { pilot.saves++; }};
  const saved = createStandingStore({pilot});
  const posted = await createWorkBillsResponse({method: 'POST', rawBody: JSON.stringify({...offer('carol', 9), now: undefined}), clientKey: 'ip:carol',
    headers: {'content-type': 'application/json', host: 'gitbills.com'}, store: saved, now: T0});
  assert.deepEqual([posted.status, posted.payload.work_bill.status, posted.payload.persisted, pilot.saves, pilot.s[STANDING_PILOT_KEY]], [201, 'pending_confirmation', false, 0, undefined]);
  confirmWorkBill(saved, {billId: posted.payload.work_bill.bill_id, login: 'carol', repo: 'acme/widgets', prNumber: 9, now: T0 + 1});
  assert.equal(await flushStandingStore(saved), true);
  const bills = pilot.s[STANDING_PILOT_KEY].work_bills;
  assert.deepEqual([pilot.saves, bills.length, bills[0].status, 'client_key' in bills[0]], [1, 1, 'open', false]);
  assert.ok(!JSON.stringify(pilot.s).includes('ip:carol'), 'no client address is ever saved');
});

test('F-4 workBillPostRefusal: application/json only (415), and nothing cross-site (403); a same-origin or header-less client passes', () => {
  const refused = (headers, code, status) => {
    const r = workBillPostRefusal(headers);
    assert.ok(r, JSON.stringify(headers));
    assert.deepEqual([r.status, JSON.parse(r.body).error, r.headers['Access-Control-Allow-Origin']], [status, code, undefined], JSON.stringify(headers));
  };
  assert.deepEqual([STANDING_ERRORS.json_required, STANDING_ERRORS.cross_origin], [415, 403]);
  for (const ct of [undefined, '', 'text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x', 'application/jsonp', 'text/json'])
    refused({'content-type': ct, host: 'gitbills.com'}, 'json_required', 415);
  refused({'content-type': 'application/json', 'sec-fetch-site': 'cross-site', host: 'gitbills.com'}, 'cross_origin', 403);
  for (const origin of ['https://evil.example', 'null', 'https://gitbills.com.evil.example', 'https://user:pw@gitbills.com', 'ftp://gitbills.com', 'garbage'])
    refused({'content-type': 'application/json', origin, host: 'gitbills.com'}, 'cross_origin', 403);
  for (const headers of [{'content-type': 'application/json', host: 'gitbills.com'}, {'Content-Type': 'Application/JSON; charset=utf-8', Host: 'gitbills.com'},
    {'content-type': 'application/json', origin: 'https://gitbills.com', host: 'gitbills.com', 'sec-fetch-site': 'same-origin'},
    {'content-type': 'application/json', 'sec-fetch-site': 'none', host: 'gitbills.com'}, new Headers({'content-type': 'application/json'})])
    assert.equal(workBillPostRefusal(headers), null, JSON.stringify(headers));
});

// ======================================================================================================================
// F-3: PNG cards
// ======================================================================================================================
test('F-3 the cards\' render caches: refusal cards drawn once, a receipt\'s card once per cache entry and host, queue and standing cards once per input', async () => {
  // oncePngCard and createPngCardCache themselves.
  let renders = 0;
  const once = oncePngCard(() => { renders++; return renderStandingPng({}); });
  assert.equal(once(), once());
  assert.equal(renders, 1);
  assert.match(once().headers.ETag, /^"[0-9a-f]{64}"$/);
  const lru = createPngCardCache({max: 2});
  const draw = login => lru.get(login, () => { renders++; return renderStandingPng({login}); });
  draw('ana'); draw('bo'); draw('ana'); draw('cy'); draw('ana');
  assert.deepEqual([renders, lru.size], [4, 2], 'ana stayed most recently used; bo made room');
  draw('bo');
  assert.equal(renders, 5);
  for (const bad of [0, 65_537, 1.5]) assert.throws(() => createPngCardCache({max: bad}), TypeError);
  assert.equal(pngOgNotModified('"abc"', '"abc"'), true);
  assert.equal(pngOgNotModified('W/"abc", "def"', '"abc"'), true);
  assert.equal(pngOgNotModified('*', '"abc"'), true);
  assert.equal(pngOgNotModified('"abd"', '"abc"'), false);
  assert.equal(pngOgNotModified(undefined, '"abc"'), false);
  // A receipt's card: drawn once per entry and host; refusals and the invalid card drawn once ever.
  const cache = createPrReceiptCache({clock: () => T0});
  const receipt = {repo_display: 'acme/demo', pr_number: 42, title: 'Add decoder tests', verdict: 'ready_for_review', author: 'newbie', head_sha: SHA_A,
    lines_added: 3, lines_removed: 0, security: {risk_grade: 'A'}, layer1: {score: 4}, standing: {decision: 'pass_returning_contributor'}};
  let evaluations = 0;
  const opts = {kind: 'png', cache, evaluate: async () => { evaluations++; return receipt; }, origin: 'https://gitbills.com'};
  const warm = await prReceiptResponse({owner: 'acme', repo: 'demo', number: '42'}, null, opts);
  assert.deepEqual([warm.status, warm.headers['Content-Type'], warm.headers['Cache-Control']], [200, 'image/png', 'public, max-age=120']);
  assert.equal(await deflatesDuring(async () => {
    for (let i = 0; i < 20; i++) assert.ok((await prReceiptResponse({owner: 'acme', repo: 'demo', number: '42'}, null, opts)).body.equals(warm.body));
  }), 0, 'a fresh entry\'s card is never drawn again');
  assert.equal(evaluations, 1);
  const otherHost = await prReceiptResponse({owner: 'acme', repo: 'demo', number: '42'}, null, {...opts, isGitBillsHost: false, origin: 'https://valun.tech'});
  assert.equal(otherHost.status, 200);
  await prReceiptResponse({owner: 'acme', repo: 'demo', number: '0'}, null, opts);
  assert.equal(await deflatesDuring(async () => {
    for (let i = 0; i < 20; i++) assert.equal((await prReceiptResponse({owner: 'acme', repo: 'demo', number: '0'}, null, opts)).status, 400);
  }), 0, 'the invalid card costs no render');
  // A budget's 429 before a read is the one fixed card.
  const overBudget = {...opts, cache: createPrReceiptCache({clock: () => T0}), admit: () => {
    throw new PilotError('rate_limited', 'Too many requests.', 429, {retry_after_ms: 5000});
  }};
  rateLimitedPngCard();
  assert.equal(await deflatesDuring(async () => {
    for (let i = 0; i < 20; i++) {
      const r = await prReceiptResponse({owner: 'acme', repo: 'demo', number: String(100 + i)}, null, overBudget).catch(e => e);
      if (r instanceof Error) throw r;
      assert.deepEqual([r.status, r.headers.ETag, r.headers['Retry-After']], [429, rateLimitedPngCard().headers.ETag, '5']);
    }
  }), 0);
  repoQueueCardResponse({owner: 'acme', repo: 'demo'}, {ready: 1, needs_vouch: 2, attention: 3});
  repoQueueCardResponse({owner: 'app', repo: 'x'});
  assert.equal(await deflatesDuring(() => {
    for (let i = 0; i < 20; i++) {
      assert.equal(repoQueueCardResponse({owner: 'acme', repo: 'demo'}, {ready: 1, needs_vouch: 2, attention: 3}).status, 200);
      assert.equal(repoQueueCardResponse({owner: 'app', repo: 'x'}).status, 400);
    }
  }), 0);
  assert.equal(await deflatesDuring(() => repoQueueCardResponse({owner: 'acme', repo: 'demo'}, {ready: 2, needs_vouch: 2, attention: 3})), 1, 'new counts, new card');
  const store = createStandingStore();
  earn(store, 'alice');
  const card = createStandingCardResponse({loginParam: 'alice', store, now: T0});
  createStandingCardResponse({loginParam: '-bad-', store, now: T0});
  assert.equal(await deflatesDuring(() => {
    for (let i = 0; i < 20; i++) {
      assert.equal(createStandingCardResponse({loginParam: 'alice', store, now: T0}).headers.ETag, card.headers.ETag);
      assert.equal(createStandingCardResponse({loginParam: '-bad-', store, now: T0}).status, 400);
    }
  }), 0);
  // The card drawn from the reduced input is byte for byte the card of the whole passport.
  assert.ok(card.body.equals(renderStandingPng(buildContributorStanding(store, 'alice', {now: T0}))));
  recordVerifiedMergeReceipt(store, {login: 'alice', repo: 'gamma/x', prNumber: 1, headSha: SHA_B, diffSha256: DIFF_2, now: T0});
  assert.notEqual(createStandingCardResponse({loginParam: 'alice', store, now: T0}).headers.ETag, card.headers.ETag, 'new counts, new card');
});

// ---------------------------------------------------------------------------------------------------- the HTTP server
function startServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
  });
}
const stopServer = server => new Promise(resolve => server.close(resolve));
function req(port, method, reqPath, {host = 'gitbills.com', headers = {}, body = null} = {}) {
  return new Promise((resolve, reject) => {
    const payload = body == null ? null : Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
    const h = {Host: host, ...headers};
    if (payload) {
      if (!Object.keys(h).some(k => k.toLowerCase() === 'content-type')) h['Content-Type'] = 'application/json';
      h['Content-Length'] = String(payload.length);
    }
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: h}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks);
        let json = null;
        try { json = JSON.parse(raw.toString('utf8')); } catch { /* not JSON */ }
        resolve({status: res.statusCode, headers: res.headers, raw, json});
      });
    });
    r.on('error', reject);
    if (payload) r.write(payload);
    r.end();
  });
}
const HEAD_SHA = 'ab12'.repeat(10);
const DIFF = 'diff --git a/test/utf8.test.mjs b/test/utf8.test.mjs\n--- a/test/utf8.test.mjs\n+++ b/test/utf8.test.mjs\n'
  + '@@ -1,1 +1,3 @@\n import assert from \'node:assert/strict\';\n+  assert.equal(0, 0);\n+  assert.equal(1, 1);\n';
// GitHub as the PR receipt reads it: acme/demo#42, its comparison diff and no VOUCHED.td.
function receiptGitHub() {
  const pr = {number: 42, state: 'open', draft: false, title: 'Add strict UTF-8 decoder tests', body: 'Adds decoder tests.', user: {login: 'newbie', type: 'User'},
    author_association: 'NONE', created_at: '2026-12-05T11:00:00Z', merged: false, merged_by: null, merged_at: null,
    head: {sha: HEAD_SHA, ref: 'feature', repo: {full_name: 'newbie/demo'}},
    base: {sha: BASE_SHA, ref: 'main', repo: {id: 4242, full_name: 'acme/demo', default_branch: 'main', private: false, visibility: 'public'}}};
  const gh = {calls: 0};
  gh.fetch = async (url, init = {}) => {
    gh.calls++;
    const u = new URL(String(url)), accept = String((init.headers ?? {}).Accept ?? '');
    const json = (status, value) => new Response(JSON.stringify(value), {status, headers: {'content-type': 'application/json'}});
    if (u.host !== 'api.github.com' || !u.pathname.startsWith('/repos/acme/demo')) return json(404, {message: 'Not Found'});
    const rest = u.pathname.slice('/repos/acme/demo'.length);
    if (rest === '/pulls/42') return accept.includes('diff') ? new Response(DIFF, {status: 200}) : json(200, pr);
    if (rest === `/compare/${BASE_SHA}...${HEAD_SHA}` && accept.includes('diff')) return new Response(DIFF, {status: 200});
    return json(404, {message: 'Not Found'});
  };
  return gh;
}
function stubPilot() {
  return {s: {participants: {}, deals: {}, bills: {}, counters: {}, bonds: {}, endorsements: {}, tab_vouchers: {}, deep_audit_jobs: {}},
    generation: 1, mode: 'off', saves: 0, now: () => Date.now(), save() { this.saves++; this.generation++; }, byHandle: () => null, byPubkey: () => null};
}
async function server(cfg = {}) {
  const gh = receiptGitHub();
  const pilot = stubPilot();
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000, fetchImpl: gh.fetch, ...cfg}});
  const {server: s, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  return {gh, pilot, port, close: () => stopServer(s)};
}

test('F-3 every PNG card spends the read budget first, a cached receipt\'s too; over it, the fixed 429 card, with no render', async () => {
  const w = await server({pilotIpReadLimitPerMinute: 4});
  try {
    const first = await req(w.port, 'GET', '/og/pr/acme/demo/42.png');
    assert.deepEqual([first.status, first.headers['content-type']], [200, 'image/png']);
    const reads = w.gh.calls;
    let over;
    const spent = await deflatesDuring(async () => {
      for (let i = 0; i < 3; i++) assert.equal((await req(w.port, 'GET', '/og/pr/acme/demo/42.png')).status, 200, `cached card ${i + 2} of 4`);
      over = await req(w.port, 'GET', '/og/pr/acme/demo/42.png');
    });
    assert.equal(spent, 0, 'cache hits and the 429 card draw nothing');
    assert.equal(w.gh.calls, reads, 'and read nothing from GitHub');
    assert.deepEqual([over.status, over.headers['content-type'], over.headers['cache-control'], over.raw.subarray(1, 4).toString('latin1')], [429, 'image/png', 'no-store', 'PNG']);
    assert.ok(Number(over.headers['retry-after']) >= 1);
    assert.equal(over.headers.etag, rateLimitedPngCard().headers.ETag, 'the one fixed card');
    for (const p of ['/og/standing/alice.png', '/og/repo/acme/demo.png', '/og/pr/acme/demo/0.png'])
      assert.deepEqual([(await req(w.port, 'GET', p)).status], [429], p);
  } finally {
    await w.close();
  }
});

test('F-3 a card whose ETag the request names is a 304 with no body, on every PNG route; another ETag is the card', async () => {
  const w = await server();
  try {
    for (const p of ['/og/pr/acme/demo/42.png', '/og/standing/alice.png', '/og/repo/acme/demo.png', '/og/gitbills.png']) {
      const card = await req(w.port, 'GET', p);
      assert.equal(card.status, 200, p);
      assert.match(card.headers.etag, /^"[0-9a-f]{64}"$/);
      for (const inm of [card.headers.etag, `W/${card.headers.etag}`, `"nope", ${card.headers.etag}`]) {
        const again = await req(w.port, 'GET', p, {headers: {'If-None-Match': inm}});
        assert.deepEqual([again.status, again.raw.length, again.headers.etag, again.headers['content-length']], [304, 0, card.headers.etag, undefined], `${p} ${inm}`);
      }
      const other = await req(w.port, 'GET', p, {headers: {'If-None-Match': '"0000"'}});
      assert.deepEqual([other.status, other.raw.equals(card.raw)], [200, true], p);
    }
    const spent = await deflatesDuring(async () => {
      for (const p of ['/og/pr/acme/demo/42.png', '/og/standing/alice.png', '/og/repo/acme/demo.png', '/og/pr/acme/demo/0.png', '/og/standing/-bad-.png', '/og/repo/app/x.png'])
        for (let i = 0; i < 5; i++) await req(w.port, 'GET', p);
    });
    assert.equal(spent, 0, 'every card above was drawn once already');
  } finally {
    await w.close();
  }
});

test('F-4 POST work-bills over HTTP: 415 unless JSON, 403 cross-site, and a pending bill writes no state until its proposer confirms it', async () => {
  const w = await server();
  try {
    const proposal = {proposer_login: 'newbie', target_repo: 'acme/demo', target_pr_number: 42, offer_kind: 'write_repro_tests',
      offer_summary: 'Write a failing repro test for the decoder bug before the fix lands.', requested_action: 'maintainer_review_48h'};
    const post = headers => req(w.port, 'POST', '/pilot/v1/gitbills/work-bills', {body: JSON.stringify(proposal), headers});
    const form = await post({'Content-Type': 'text/plain'});
    assert.deepEqual([form.status, form.json.error, form.headers['access-control-allow-origin']], [415, 'json_required', undefined]);
    assert.equal((await post({'Content-Type': 'application/x-www-form-urlencoded'})).status, 415);
    for (const headers of [{'Sec-Fetch-Site': 'cross-site'}, {Origin: 'https://evil.example'}, {Origin: 'null'}]) {
      const r = await post(headers);
      assert.deepEqual([r.status, r.json.error], [403, 'cross_origin'], JSON.stringify(headers));
    }
    const savesBefore = w.pilot.saves, generation = w.pilot.generation;
    const ok = await post({Origin: 'https://gitbills.com', 'Sec-Fetch-Site': 'same-origin'});
    assert.deepEqual([ok.status, ok.json.work_bill.status, ok.json.persisted], [201, 'pending_confirmation', false], JSON.stringify(ok.json));
    for (let i = 0; i < 20; i++) {
      await req(w.port, 'POST', '/pilot/v1/gitbills/work-bills', {body: {...proposal, proposer_login: `throwaway${i}`}});
    }
    assert.deepEqual([w.pilot.saves, w.pilot.generation, w.pilot.s[STANDING_PILOT_KEY]], [savesBefore, generation, undefined],
      'no state write, the read cache keeps its generation');
    assert.equal((await req(w.port, 'GET', '/pilot/v1/gitbills/work-bills')).json.total, 0, 'nothing listed');
  } finally {
    await w.close();
  }
});

test('this file is plain ASCII, names no private word and scans clean under the 14 static rules', () => {
  const own = fs.readFileSync(new URL(import.meta.url), 'utf8');
  assert.match(own, /^[\x09\x0a\x20-\x7e]*$/);
  const words = [['Sup', 'erior'], ['valun-fix', '-inbox'], ['fitzss/valun', '-app'], ['anti', 'gravity'], ['C:/Users/', 'fitzd']].map(p => p.join(''));
  for (const word of words) assert.ok(!own.toLowerCase().includes(word.toLowerCase()), 'a private word');
  for (const f of ['test/wave80-rt-hardening.unit.test.mjs', 'lib/pilot/gitbills-standing.mjs', 'lib/pilot/gitbills-app-webhook.mjs', 'lib/pilot/gitbills-png-og.mjs',
    'lib/pilot/gitbills-url-swap.mjs']) {
    const lines = fs.readFileSync(path.join(ROOT, f), 'utf8').split('\n');
    const diff = `diff --git a/${f} b/${f}\nnew file mode 100644\n--- /dev/null\n+++ b/${f}\n@@ -0,0 +1,${lines.length} @@\n${lines.map(l => `+${l}`).join('\n')}\n`;
    assert.deepEqual(runDeepStaticSignals(diff).signals, [], f);
  }
  void crypto;
});
