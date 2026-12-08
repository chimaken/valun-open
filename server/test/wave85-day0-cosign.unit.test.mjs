// Wave 85D: the Day-0 starter co-sign line, opened by a contributor's public GitHub record
// (lib/pilot/gitbills-standing.mjs, lib/pilot/gitbills-app-webhook.mjs).
//   - qualifiesForGithubRecordStarterLine: a public GitHub record (gitbills-github-record/1) with 3 or more external
//     merges, samples from 2 or more repository owners (distinct_external_owners), a merge rate of 70% or more counted in
//     integers, no burst warning, an emerging or proven tier and a read within the last day opens the starter line of 2
//     (basis 'github_public_record'): every boundary, a single-owner farm, a login mismatch, a forged or inherited field;
//   - checkScoutEligibility and recordScoutAval: one's own line, then a sponsor's, then the Day-0 line, then bootstrap; a
//     tripped breaker closes it at any count; a merged Day-0 co-sign opens a line of one's own; saved and read back;
//   - the passport (/contributors/<login>, ?format=json, /api/v1/standing/<login>): the line in effect, the keys as they
//     were, the page's words, and over HTTP through the network's own routes;
//   - the webhook: a signed `/gitbills vouch <sha> --scout` from a Day-0 contributor records the co-sign on a public
//     repository with one record read, never a read for a private one, and the store's own refusals with none.
// The private and forbidden words checked for here are assembled at run time. This file is plain ASCII.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHmac, randomBytes} from 'node:crypto';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {handleGithubPrGateWebhook, createGithubDeliveryCache, createGithubVouchStore} from '../lib/pilot/gitbills-app-webhook.mjs';
import {
  STARTER_VOUCH_LINE, MIN_DISTINCT_REPO_OWNERS, SCOUT_AVAL_BASES, STANDING_PILOT_KEY, STANDING_TIERS, STANDING_PROTOCOL, SCOUT_AVAL_PROTOCOL,
  WORK_BILL_PROTOCOL, GITHUB_RECORD_PROTOCOL, GITHUB_RECORD_STALE_MS, CONTRIBUTORS_PATH,
  DAY0_COSIGN_BASIS, DAY0_COSIGN_MIN_EXTERNAL_MERGES, DAY0_COSIGN_MIN_EXTERNAL_OWNERS, DAY0_COSIGN_MIN_MERGE_RATE, DAY0_COSIGN_MIN_MERGE_BPS,
  DAY0_COSIGN_TIERS, DAY0_COSIGN_RULES, DAY0_COSIGN_UNMET_CODES,
  createStandingStore, standingStoreForPilot, flushStandingStore, buildGitHubPublicRecord, qualifiesForGithubRecordStarterLine,
  checkScoutEligibility, recordScoutAval, resolveScoutAvalOutcome, recordVerifiedMergeReceipt, grantSponsorNewcomerLine,
  buildContributorStanding, createStandingResponse, createStandingApiResponse, createStandingBadgeResponse, createStandingCardResponse,
} from '../lib/pilot/gitbills-standing.mjs';
import {gitBillsNav, productNav} from '../lib/pilot/product-nav.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const T0 = Date.parse('2026-12-07T12:00:00Z');
const DAY = 86_400_000, MINUTE = 60_000;
const SECRET = randomBytes(32).toString('hex');
const CREDENTIAL = `ghs_${randomBytes(18).toString('hex')}`;
const BOT = 'gitbills-gate[bot]';
const HEAD = 'a1'.repeat(20), HEAD_2 = 'b2'.repeat(20), BASE = 'c3'.repeat(20);
const DIFF_1 = 'd1'.repeat(32);
const MIDDOT = String.fromCodePoint(0xb7);
const HOSTS = Object.freeze([
  {name: 'gitbills.com', origin: 'https://gitbills.com', isGitBillsHost: true},
  {name: 'valun.tech', origin: 'https://valun.tech', isGitBillsHost: false},
]);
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
// W83's plain GitHub English: no bill-of-exchange word in what a reader of a page sees.
const BANNED = /Scout Vouch Line|Carry on record|judged aval|Reciprocal Work Bill|Underwriter|Scout Aval|\bavals?\b|\bwork bills?\b|Portable Standing Passport/i;
const PASSPORT_KEYS = Object.freeze(['protocol', 'login', 'known', 'vouch_line_capacity', 'open_avals_count', 'available_avals', 'circuit_breaker',
  'underwriter_carry_bps', 'carry_split_bps', 'stats', 'merge_receipts', 'scout_avals', 'work_bills', 'sponsor_lines', 'counts_are_receipts', 'moves_money',
  'passport_url', 'json_url', 'directory_url', 'og_image', 'badge', 'github_public_record', 'no_score',
  // W86B: the public execution reviews observed on GitHub, kept apart from every count (two keys at the end).
  'public_execution_reviews_given', 'public_execution_reviews_received']);
const RULE_WORDS = '3 or more merged pull requests in repositories of other owners, the newest of them from 2 or more owners, a merge rate of 70% or more and no burst warning';
const STARTER = '2 active co-signs unlocked from the public GitHub record';
const iso = ms => new Date(ms).toISOString();
const sha = n => n.toString(16).padStart(40, '0');
const sign = body => `sha256=${createHmac('sha256', SECRET).update(body).digest('hex')}`;
const isError = (code, status) => e => e?.name === 'PilotError' && e.code === code && e.status === status;
const mainOf = html => /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)?.[1] ?? '';
// What a reader sees in <main>: keepCodeWhole's spans and break hints dropped, other tags a space, the entities read back.
const seen = html => mainOf(html).replace(/<span class="nw">|<\/span>|<wbr>/g, '').replace(/<[^>]+>/g, ' ').replace(/&middot;/g, MIDDOT)
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#39;/g, "'").replace(/&rarr;/g, '->').replace(/&amp;/g, '&').replace(/\s+/g, ' ');

function assertCleanPage(html, h) {
  assert.ok(html.startsWith('<!doctype html>'));
  const withoutBadgePreview = html.replace(/<img class="badge-preview" src="\/badge\/standing\/[^"]+\.svg" alt="[^"]+">/, '');
  assert.doesNotMatch(withoutBadgePreview, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=|javascript:|<iframe|<object|<embed|<img\b/i);
  const nav = h.isGitBillsHost ? gitBillsNav(CONTRIBUTORS_PATH) : productNav(CONTRIBUTORS_PATH);
  assert.ok(html.includes(nav), `${h.name}: the host's own nav`);
  assert.doesNotMatch(h.isGitBillsHost ? html : html.split(nav).join(''), FORBIDDEN_RE);
  assert.match(mainOf(html), /^[\x09\x0a\x20-\x7e]*$/, `${h.name}: <main> is plain ASCII`);
  const text = seen(html);
  assert.doesNotMatch(text, BANNED, `${h.name}: ${BANNED.exec(text)?.[0]}`);
  assert.doesNotMatch(text, /\bcarry\b/i, `${h.name}: carry`);
  for (const c of [STANDING_PROTOCOL, SCOUT_AVAL_PROTOCOL, WORK_BILL_PROTOCOL, GITHUB_RECORD_PROTOCOL])
    assert.equal(mainOf(html).includes(c), false, `${h.name}: ${c} in <main>`);
}

// ------------------------------------------------------------------------------------------------ records
// A merged pull request as GitHub's issue search writes one.
const item = (repo, number, mergedAt, author) => ({repository_url: `https://api.github.com/repos/${repo}`, number, title: `Fix the parser in ${repo}`,
  user: {login: author, type: 'User'}, state: 'closed', closed_at: mergedAt, pull_request: {merged_at: mergedAt}});
// n merged pull requests by `author`, round robin over the repositories of `owners`, newest first.
const merges = (author, owners, n = owners.length) => Array.from({length: n}, (_, i) =>
  item(`${owners[i % owners.length]}/lib-${i % owners.length}`, 100 + i, iso(T0 - (i + 1) * DAY), author));
const OWNERS4 = Object.freeze(['pallets', 'psf', 'nodejs', 'rust-lang']);
// A record as fetchPublicGitHubStanding builds one: up to 10 samples (the merged search's per_page), 2 owners by default.
const record = (login, {merged, closed = 0, recent = 2, owners = ['pallets', 'psf'], items, now = T0} = {}) =>
  buildGitHubPublicRecord(login, {mergedTotal: merged, closedUnmergedTotal: closed, recent7dTotal: recent,
    mergedItems: items ?? merges(login, owners, Math.min(merged, 10)), now});
const veteran = (login = 'oss-veteran', now = T0) => record(login, {merged: 24, closed: 2, recent: 3, owners: OWNERS4, now});

let prSeq = 2000;
// One co-sign on a fresh pull request of acme/widgets.
const coSign = (store, scout, {author = 'author-x', now = T0, repo = 'acme/widgets', ...rest} = {}) => {
  const n = ++prSeq;
  return recordScoutAval(store, {scoutLogin: scout, authorLogin: author, repo, prNumber: n, headSha: sha(n), diffSha256: DIFF_1, now, ...rest});
};
// Verified merges in repositories of two other owners: a line of one's own (W80-RT F-1).
function earn(store, login, now = T0 - DAY) {
  for (const repo of ['beta/two', 'other/lib']) {
    const n = ++prSeq;
    recordVerifiedMergeReceipt(store, {login, repo, prNumber: n, headSha: sha(n), diffSha256: DIFF_1, now});
  }
}
// Three Day-0 co-signs, each rejected as slop: the breaker trips for good.
function tripOnDay0(store, login, rec, start = T0 - 10_000) {
  for (let i = 0; i < 3; i++) {
    const a = coSign(store, login, {githubPublicRecord: rec, now: start + i * 1000});
    resolveScoutAvalOutcome(store, {avalId: a.aval_id, outcome: 'rejected_slop', now: start + i * 1000 + 500});
  }
}
const makePilot = () => {
  const pilot = {s: {participants: {}, pr_bonds: {}, agent_tabs: {}, coop_members: {}, coop_canaries: {}, endorse_chains: {}, deep_audit_jobs: {}},
    saves: 0, now: () => T0, save() { pilot.saves++; }};
  return pilot;
};

// ======================================================================================================================
// The rules
// ======================================================================================================================
test('W85D constants: the starter line of 2 and its fixed rules, the new basis beside the three of W80, only tiers GitHub records get', () => {
  assert.deepEqual([DAY0_COSIGN_BASIS, STARTER_VOUCH_LINE, DAY0_COSIGN_MIN_EXTERNAL_MERGES, DAY0_COSIGN_MIN_EXTERNAL_OWNERS, DAY0_COSIGN_MIN_MERGE_RATE,
    DAY0_COSIGN_MIN_MERGE_BPS], ['github_public_record', 2, 3, 2, 0.7, 7000]);
  assert.equal(DAY0_COSIGN_MIN_EXTERNAL_OWNERS, MIN_DISTINCT_REPO_OWNERS);
  assert.deepEqual(SCOUT_AVAL_BASES, ['record', 'sponsor_line', 'bootstrap'], 'the W80 list as it was');
  assert.deepEqual(DAY0_COSIGN_TIERS, ['emerging_contributor', 'proven_contributor']);
  assert.ok(DAY0_COSIGN_TIERS.every(t => STANDING_TIERS.includes(t)), 'tiers githubStandingTier gives, and no other');
  // W85-RT F-2: a record GitHub marked incomplete opens nothing (incomplete_results, the last rule).
  assert.deepEqual(DAY0_COSIGN_RULES, {min_external_merged_prs: 3, min_distinct_external_owners: 2, min_external_merge_rate: 0.7, burst_warning: false,
    standing_tiers: ['emerging_contributor', 'proven_contributor'], max_record_age_hours: 24, incomplete_results: false});
  assert.deepEqual(DAY0_COSIGN_UNMET_CODES, ['external_merged_prs', 'distinct_external_owners', 'external_merge_rate', 'burst_warning', 'standing_tier',
    'checked_at', 'incomplete_results']);
  assert.ok([DAY0_COSIGN_RULES, DAY0_COSIGN_RULES.standing_tiers, DAY0_COSIGN_TIERS, DAY0_COSIGN_UNMET_CODES].every(Object.isFrozen));
  assert.equal(GITHUB_RECORD_STALE_MS, DAY);
});

test('W85D distinct_external_owners: the owners of the record\'s own samples, each once in any case, never the login\'s, a bot\'s or a private one', () => {
  const by = 'oss-veteran';
  const items = [item('pallets/flask', 1, iso(T0 - DAY), by), item('Pallets/jinja', 2, iso(T0 - 2 * DAY), by), item('psf/requests', 3, iso(T0 - 3 * DAY), by),
    item('oss-veteran/own', 4, iso(T0 - 4 * DAY), by), item('OSS-Veteran/own-too', 5, iso(T0 - 5 * DAY), by),
    item('nodejs/node', 6, iso(T0 - 6 * DAY), 'someone-else'), item('rust-lang/rust', 7, null, by), item('../escape', 8, iso(T0 - DAY), by),
    {...item('golang/go', 9, iso(T0 - DAY), by), repository: {private: true}}];
  const rec = buildGitHubPublicRecord(by, {mergedTotal: 24, closedUnmergedTotal: 2, recent7dTotal: 3, mergedItems: items, now: T0});
  assert.deepEqual(rec.recent_external_merges.map(s => s.repo), ['pallets/flask', 'Pallets/jinja', 'psf/requests']);
  assert.equal(rec.distinct_external_owners, 2, 'pallets, in any case, and psf');
  assert.ok(Object.isFrozen(rec));
  assert.equal(buildGitHubPublicRecord('quiet-dev', {mergedTotal: 0, closedUnmergedTotal: 0, recent7dTotal: 0, now: T0}).distinct_external_owners, 0);
  assert.equal(record('farm-alice', {merged: 5, owners: ['friend']}).distinct_external_owners, 1, 'five merges in one friend\'s repository');
  assert.equal(veteran().distinct_external_owners, 4);
  assert.equal(veteran().recent_external_merges.length, 10, 'the newest 10, as the merged search reads them');
});

test('W85D qualifiesForGithubRecordStarterLine: every boundary of the fixed rules, and the rules a record misses, in order', () => {
  const store = createStandingStore();
  const q = (rec, opts = {}) => qualifiesForGithubRecordStarterLine(rec, {now: T0, ...opts});
  const unmet = rec => createStandingResponse({loginParam: rec.login, query: 'format=json', store, now: T0, githubPublicRecord: rec})
    .payload.github_public_record.day0_vouch_line.unmet;
  const cases = [
    ['3 merges, 2 owners, 100%: the least that opens it', record('three-merges', {merged: 3}), []],
    ['7 of 10 resolved merged: 70% exactly', record('rate-seventy', {merged: 7, closed: 3}), []],
    ['24 merges in 4 owners\' repositories at 92%', veteran(), []],
    ['2 merges', record('two-merges', {merged: 2}), ['external_merged_prs']],
    ['9 of 13 resolved merged: 69%', record('rate-sixty-nine', {merged: 9, closed: 4}), ['external_merge_rate']],
    ['2,333 of 3,333: 69.997%, which the record rounds to 70%', record('rounded-rate', {merged: 2333, closed: 1000}), ['external_merge_rate']],
    ['a farm: 5 merges, all in one friend\'s repository', record('farm-alice', {merged: 5, owners: ['friend']}), ['distinct_external_owners']],
    ['12 merges with no sample to show their owners', record('no-samples', {merged: 12, items: []}), ['distinct_external_owners']],
    ['16 opened in 7 days at 13%: a burst', record('burst-dev', {merged: 3, closed: 20, recent: 16}), ['external_merge_rate', 'burst_warning', 'standing_tier']],
    ['high volume, low merge rate', record('low-merge-dev', {merged: 4, closed: 20}), ['external_merge_rate', 'standing_tier']],
  ];
  for (const [label, rec, misses] of cases) {
    assert.equal(q(rec), misses.length === 0, label);
    assert.deepEqual(unmet(rec), misses, label);
  }
  const rounded = record('rounded-rate', {merged: 2333, closed: 1000});
  assert.deepEqual([rounded.external_merge_rate, rounded.standing_tier], [0.7, 'proven_contributor'], 'the rounded rate reads 70%: the counts decide');
  // The login: the record's own, in any case; never another login's.
  const vet = veteran();
  assert.equal(q(vet, {login: 'oss-veteran'}), true);
  assert.equal(q(vet, {login: 'OSS-Veteran'}), true, 'in any case');
  for (const login of ['someone-else', 'oss-veteran2', '-bad-', 42]) assert.equal(q(vet, {login}), false, String(login));
  // A record read within the last day; one from more than 5 minutes ahead is no record.
  assert.equal(q(vet, {now: T0 + DAY - 1}), true, 'read within the day');
  assert.equal(q(vet, {now: T0 + DAY}), false, 'a day old');
  assert.equal(q({...vet, stale: true}, {now: T0 + 3_600_000}), true, 'a kept record read within the day');
  assert.equal(q(vet, {now: T0 - 5 * MINUTE}), true);
  assert.equal(q(vet, {now: T0 - 5 * MINUTE - 1}), false, 'read in the future');
  for (const now of [NaN, Infinity, '2026-12-07']) assert.equal(q(vet, {now}), false, String(now));
  assert.deepEqual(unmet(record('oss-veteran', {merged: 24, closed: 2, owners: OWNERS4, now: T0 - DAY})), ['checked_at']);
});

test('W85D qualifiesForGithubRecordStarterLine: a forged, inherited or hostile record opens nothing and never throws', () => {
  const q = rec => qualifiesForGithubRecordStarterLine(rec, {login: 'oss-veteran', now: T0});
  const vet = veteran();
  // With no login given, a record is read as one about its own login; the scout's login is what binds it (checkScoutEligibility
  // and recordScoutAval always give it).
  assert.equal(qualifiesForGithubRecordStarterLine({...vet, login: 'someone-else'}, {now: T0}), true);
  assert.equal(checkScoutEligibility(createStandingStore(), {scoutLogin: 'oss-veteran', repo: 'acme/widgets', githubPublicRecord: {...vet, login: 'someone-else'},
    now: T0}).ok, false);
  const {distinct_external_owners: _owners, ...older} = vet;
  assert.equal(q(older), true, 'a record that does not state its owners is read from its samples');
  const friendly = vet.recent_external_merges.map(s => ({...s, repo: `friend/${s.repo.split('/')[1]}`}));
  const forged = [
    {...vet, external_merge_rate: 0.99}, {...vet, standing_tier: 'trusted_veteran'}, {...vet, standing_tier: 'emerging_contributor'},
    {...vet, burst_warning: true}, {...vet, distinct_external_owners: 9}, {...vet, distinct_external_owners: '4'}, {...vet, external_merged_prs: 2400},
    {...vet, external_resolved_prs: 25}, {...vet, recent_external_merges: friendly}, {...older, recent_external_merges: friendly},
    {...older, recent_external_merges: 'pallets/flask psf/requests'}, {...vet, protocol: 'gitbills-github-record/2'}, {...vet, checked_at: 'today'},
    {...vet, login: 'someone-else'}, {...vet, external_merged_prs: -1}, {...vet, recent_7d_external_prs: 1.5},
    Object.create(vet), [vet], new Map(Object.entries(vet)), 'oss-veteran', 42, null, undefined, {}, true,
  ];
  for (const rec of forged) assert.equal(q(rec), false, String(JSON.stringify(rec) ?? rec).slice(0, 100));
  // A getter is never run; a throwing one opens nothing.
  const trap = {...vet};
  Object.defineProperty(trap, 'external_merged_prs', {get() { throw new Error('a getter ran'); }, enumerable: true});
  assert.equal(q(trap), false);
  // A sample read through a getter is no sample: the getter never runs, and the owners are counted without it.
  const withTrap = (rec, index) => {
    const copy = {...rec, recent_external_merges: rec.recent_external_merges.map(s => ({...s}))};
    Object.defineProperty(copy.recent_external_merges[index], 'repo', {get() { throw new Error('a getter ran'); }, enumerable: true});
    return copy;
  };
  assert.equal(q(withTrap(vet, 0)), true, 'nine samples still show the four owners it states');
  const three = record('oss-veteran', {merged: 3});
  assert.deepEqual(three.recent_external_merges.map(s => s.repo), ['pallets/lib-0', 'psf/lib-1', 'pallets/lib-0']);
  assert.equal(q(three), true);
  assert.equal(q(withTrap(three, 1)), false, 'without its one psf sample, the owners no longer match what it states');
  // An inherited field completes nothing.
  const partial = {protocol: GITHUB_RECORD_PROTOCOL, login: 'oss-veteran', checked_at: iso(T0)};
  const inherited = {external_merged_prs: 24, external_closed_unmerged_prs: 2, external_resolved_prs: 26, external_merge_rate: 0.9231, recent_7d_external_prs: 3,
    burst_warning: false, standing_tier: 'proven_contributor', recent_external_merges: vet.recent_external_merges, distinct_external_owners: 4};
  try {
    for (const [k, v] of Object.entries(inherited)) Object.prototype[k] = v;
    assert.equal(q(partial), false);
    assert.equal(checkScoutEligibility(createStandingStore(), {scoutLogin: 'oss-veteran', repo: 'acme/widgets', githubPublicRecord: partial, now: T0}).ok, false);
  } finally {
    for (const k of Object.keys(inherited)) delete Object.prototype[k];
  }
});

// ======================================================================================================================
// The store
// ======================================================================================================================
test('W85D checkScoutEligibility and recordScoutAval: a Day-0 scout co-signs on the starter line of 2 (basis github_public_record); the third waits; another login\'s record opens nothing', () => {
  const store = createStandingStore();
  const vet = veteran();
  const at = {repo: 'acme/widgets', now: T0};
  const bare = checkScoutEligibility(store, {scoutLogin: 'oss-veteran', ...at});
  assert.deepEqual([bare.ok, bare.reason, bare.vouch_line_capacity, bare.basis], [false, 'scout_no_standing', 0, null], 'without the record: W80 as it was');
  const e = checkScoutEligibility(store, {scoutLogin: 'oss-veteran', githubPublicRecord: vet, ...at});
  assert.deepEqual([e.ok, e.reason, e.vouch_line_capacity, e.own_capacity, e.open_avals_count, e.basis, e.sponsor_line_id, e.circuit_breaker.tripped],
    [true, null, 2, 0, 0, 'github_public_record', null, false]);
  assert.ok(Object.isFrozen(e));
  assert.equal(checkScoutEligibility(store, {scoutLogin: 'OSS-VETERAN', githubPublicRecord: vet, ...at}).basis, 'github_public_record', 'in any case');
  for (const other of ['someone-else', 'oss-veteran2']) {
    const x = checkScoutEligibility(store, {scoutLogin: other, githubPublicRecord: vet, ...at});
    assert.deepEqual([x.ok, x.reason, x.vouch_line_capacity], [false, 'scout_no_standing', 0], other);
  }
  const farm = record('farm-alice', {merged: 5, owners: ['friend']});
  assert.equal(checkScoutEligibility(store, {scoutLogin: 'farm-alice', githubPublicRecord: farm, ...at}).reason, 'scout_no_standing');
  // Two on the line; the third is refused until one settles.
  const a1 = coSign(store, 'oss-veteran', {githubPublicRecord: vet});
  const a2 = coSign(store, 'oss-veteran', {githubPublicRecord: vet});
  assert.deepEqual([a1.basis, a2.basis, a1.status, a1.sponsor_line_id, a1.by], ['github_public_record', 'github_public_record', 'open', null, 'oss-veteran']);
  assert.throws(() => coSign(store, 'oss-veteran', {githubPublicRecord: vet}), isError('scout_line_full', 409));
  assert.throws(() => coSign(store, 'farm-alice', {githubPublicRecord: farm}), isError('scout_no_standing', 403));
  assert.throws(() => coSign(store, 'someone-else', {githubPublicRecord: vet}), isError('scout_no_standing', 403));
  assert.throws(() => coSign(store, 'oss-veteran', {githubPublicRecord: vet, author: 'oss-veteran'}), isError('scout_self_vouch_refused', 403));
  const full = checkScoutEligibility(store, {scoutLogin: 'oss-veteran', githubPublicRecord: vet, ...at});
  assert.deepEqual([full.ok, full.reason, full.vouch_line_capacity, full.open_avals_count], [false, 'scout_line_full', 2, 2]);
  // Closed in good faith: the line frees and nothing is judged.
  resolveScoutAvalOutcome(store, {avalId: a2.aval_id, outcome: 'closed_good_faith', now: T0 + 1000});
  const freed = checkScoutEligibility(store, {scoutLogin: 'oss-veteran', githubPublicRecord: vet, repo: 'acme/widgets', now: T0 + 2000});
  assert.deepEqual([freed.ok, freed.open_avals_count, freed.circuit_breaker.resolved_avals], [true, 1, 0]);
});

test('W85D the lines in order: one\'s own, then a sponsor\'s, then the Day-0 line, then the bootstrap line', () => {
  const store = createStandingStore();
  earn(store, 'own-line');
  const own = checkScoutEligibility(store, {scoutLogin: 'own-line', repo: 'acme/widgets', githubPublicRecord: veteran('own-line'), now: T0});
  assert.deepEqual([own.ok, own.basis, own.vouch_line_capacity, own.own_capacity], [true, 'record', 2, 2]);
  assert.equal(coSign(store, 'own-line', {githubPublicRecord: veteran('own-line')}).basis, 'record');
  const line = grantSponsorNewcomerLine(store, {sponsorLogin: 'acme-devrel', repos: ['acme/widgets'], capacity: 4, now: T0 - 1000});
  const sponsored = checkScoutEligibility(store, {scoutLogin: 'sponsored-dev', repo: 'acme/widgets', findSponsorLine: true,
    githubPublicRecord: veteran('sponsored-dev'), now: T0});
  assert.deepEqual([sponsored.ok, sponsored.basis, sponsored.sponsor_line_id], [true, 'sponsor_line', line.line_id]);
  const elsewhere = checkScoutEligibility(store, {scoutLogin: 'sponsored-dev', repo: 'other/repo', findSponsorLine: true,
    githubPublicRecord: veteran('sponsored-dev'), now: T0});
  assert.deepEqual([elsewhere.ok, elsewhere.basis, elsewhere.sponsor_line_id], [true, 'github_public_record', null], 'no sponsor line there');
  // The record before the bootstrap line: an aval on it can grow a line, one on the bootstrap line never does.
  const boot = checkScoutEligibility(store, {scoutLogin: 'boot-dev', repo: 'other/repo', bootstrap: true, githubPublicRecord: veteran('boot-dev'), now: T0});
  assert.equal(boot.basis, 'github_public_record');
  assert.equal(checkScoutEligibility(store, {scoutLogin: 'boot-dev', repo: 'other/repo', bootstrap: true, now: T0}).basis, 'bootstrap');
  assert.equal(coSign(store, 'boot-dev', {bootstrap: true, githubPublicRecord: veteran('boot-dev')}).basis, 'github_public_record');
  assert.equal(coSign(store, 'boot-two', {bootstrap: true}).basis, 'bootstrap');
});

test('W85D a merged Day-0 co-sign opens a line of one\'s own; slop on the line counts toward the 22% breaker, which then refuses even 50 external merges', () => {
  const store = createStandingStore();
  const a = coSign(store, 'oss-veteran', {githubPublicRecord: veteran()});
  const receipt = recordVerifiedMergeReceipt(store, {login: 'author-x', repo: a.repo, prNumber: a.pr_number, headSha: a.head_sha, diffSha256: a.diff_sha256,
    now: T0 + 1000});
  assert.equal(receipt.scout_aval_id, a.aval_id);
  const after = checkScoutEligibility(store, {scoutLogin: 'oss-veteran', repo: 'acme/widgets', now: T0 + 2000});
  assert.deepEqual([after.ok, after.basis, after.own_capacity, after.vouch_line_capacity], [true, 'record', 3, 3], 'its own line: 2 + 1, no record needed');
  const s = buildContributorStanding(store, 'oss-veteran', {now: T0 + 2000});
  assert.deepEqual([s.vouch_line_capacity, s.stats.scouted_merged_prs, s.stats.bootstrap_scouted_merged_prs, s.circuit_breaker.resolved_avals], [3, 1, 0, 1]);
  // Three Day-0 co-signs rejected as slop: the breaker trips and closes every line, the starter line too.
  const fifty = record('slop-scout', {merged: 50, closed: 1, owners: OWNERS4});
  tripOnDay0(store, 'slop-scout', fifty);
  assert.ok(qualifiesForGithubRecordStarterLine(fifty, {now: T0}), 'the record itself meets every rule');
  const closed = checkScoutEligibility(store, {scoutLogin: 'slop-scout', repo: 'acme/widgets', githubPublicRecord: fifty, now: T0});
  assert.deepEqual([closed.ok, closed.reason, closed.circuit_breaker.tripped, closed.circuit_breaker.resolved_avals, closed.circuit_breaker.rejected_avals],
    [false, 'scout_circuit_breaker_tripped', true, 3, 3]);
  assert.throws(() => coSign(store, 'slop-scout', {githubPublicRecord: fifty}), isError('scout_circuit_breaker_tripped', 403));
});

test('W85D a Day-0 co-sign is saved with its basis and read back after a restart; the record itself is never saved; an unknown basis is still left out', async () => {
  const pilot = makePilot();
  const store = createStandingStore({pilot});
  const a = coSign(store, 'oss-veteran', {githubPublicRecord: veteran()});
  assert.equal(await flushStandingStore(store), true);
  const saved = pilot.s[STANDING_PILOT_KEY];
  assert.deepEqual(saved.avals.map(x => [x.aval_id, x.basis, x.status]), [[a.aval_id, 'github_public_record', 'open']]);
  assert.ok(!JSON.stringify(saved).includes('external_merged_prs') && !JSON.stringify(saved).includes('pallets'), 'nothing of the record is kept');
  const restarted = createStandingStore({pilot});
  assert.deepEqual([...restarted.avals.values()].map(x => [x.aval_id, x.basis, x.status]), [[a.aval_id, 'github_public_record', 'open']]);
  const line = checkScoutEligibility(restarted, {scoutLogin: 'oss-veteran', repo: 'acme/widgets', githubPublicRecord: veteran(), now: T0 + 1000});
  assert.deepEqual([line.ok, line.open_avals_count, line.basis], [true, 1, 'github_public_record'], 'the open co-sign still holds its place');
  pilot.s[STANDING_PILOT_KEY] = {...saved, avals: [{...saved.avals[0], basis: 'friendship'}]};
  assert.equal(createStandingStore({pilot}).avals.size, 0, 'a basis no line has: malformed, left out');
});

// ======================================================================================================================
// The passport
// ======================================================================================================================
test('W85D the passport JSON on day 0: 2 active co-signs from a qualifying record, the keys as they were, stats GitBills\' own; /api/v1/standing/<login> the same', () => {
  const store = createStandingStore();
  const vet = veteran();
  for (const h of HOSTS) {
    const r = createStandingResponse({loginParam: 'oss-veteran', query: 'format=json', store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0,
      githubPublicRecord: vet});
    const p = r.payload;
    assert.deepEqual(Object.keys(p), PASSPORT_KEYS, `${h.name}: the keys as they were`);
    assert.deepEqual([p.known, p.vouch_line_capacity, p.open_avals_count, p.available_avals, p.counts_are_receipts, p.moves_money],
      [false, 2, 0, 2, true, false], h.name);
    assert.deepEqual([p.stats.merged_prs, p.stats.distinct_repo_owners, p.stats.scouted_merged_prs, p.merge_receipts.length, p.scout_avals.length],
      [0, 0, 0, 0, 0], `${h.name}: stats are GitBills' own records`);
    const g = p.github_public_record;
    assert.deepEqual([g.distinct_external_owners, g.external_merged_prs, g.external_merge_rate, g.counts_are_receipts], [4, 24, 0.9231, false]);
    assert.deepEqual(g.day0_vouch_line, {basis: 'github_public_record', capacity: 2, qualifies: true, in_effect: true, unmet: [], rules: DAY0_COSIGN_RULES});
    assert.deepEqual(JSON.parse(r.body), JSON.parse(JSON.stringify(p)), 'the wire reads back as the payload');
    assert.match(r.body, /^[\x20-\x7e]*$/);
    assert.doesNotMatch(r.body, FORBIDDEN_RE);
    assert.equal(r.headers['X-Robots-Tag'], 'noindex', 'no receipt here yet: still noindex');
    const api = createStandingApiResponse({loginParam: 'oss-veteran', store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0, githubPublicRecord: vet});
    assert.deepEqual([api.status, api.headers['Access-Control-Allow-Origin'], api.body], [200, '*', r.body], `${h.name}: the API answers the same`);
  }
  assert.equal(buildContributorStanding(store, 'oss-veteran', {now: T0}).vouch_line_capacity, 0, 'GitBills records alone, as before');
  for (const githubPublicRecord of [null, veteran('someone-else'), {...vet, standing_tier: 'emerging_contributor'}]) {
    const p = createStandingResponse({loginParam: 'oss-veteran', query: 'format=json', store, now: T0, githubPublicRecord}).payload;
    assert.deepEqual([p.vouch_line_capacity, p.available_avals, p.github_public_record], [0, 0, null], 'no record about this login: as it was');
  }
});

test('W85D the passport page on day 0: the lede, the co-sign capacity card and the record\'s own section say 2 active co-signs are ready, with the command; plain English', () => {
  const store = createStandingStore();
  for (const h of HOSTS) {
    const html = createStandingResponse({loginParam: 'oss-veteran', store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0,
      githubPublicRecord: veteran()}).body;
    assertCleanPage(html, h);
    const lede = /<p class="lede">([^<]*)<\/p>/.exec(html)?.[1] ?? '';
    assert.equal(lede, 'No GitBills receipts yet. GitHub&#39;s public search shows 24 merged pull requests by this login in repositories of other owners '
      + `(92% of 26 resolved): ${STARTER}, ready to use now. The public track record is below. One pull request merged in a public repository that runs `
      + 'the GitBills App, as an outside contributor and by a maintainer who is not its author, earns the first receipt.', h.name);
    assert.ok(html.includes(`<span class="label">Co-sign capacity</span><span class="index-amount">0 of 2</span><span class="small">${STARTER}</span>`), h.name);
    assert.ok(html.includes(`These are GitHub&#39;s counts, not commit-pinned GitBills receipts. They meet every starter rule (${RULE_WORDS}), so they unlock `
      + '2 active co-signs here: comment <code'), h.name);
    assert.ok(seen(html).includes('comment /gitbills vouch <40-hex head SHA> --scout on a clean pull request by someone else. They move nothing.'), h.name);
    assert.equal(html.includes('they open no co-sign capacity'), false);
    assert.ok(html.includes('<meta name="description" content="@oss-veteran: 24 merged pull requests across public GitHub repositories of other owners '
      + `(92% of 26 resolved): ${STARTER}. Counts, no score.">`), h.name);
    assert.ok(html.indexOf('aria-labelledby="github-head"') < html.indexOf('aria-labelledby="counts-head"'), 'day 0: the record leads');
  }
});

test('W85D the passport otherwise: a farm\'s record opens nothing and names the rules; a line of one\'s own or a tripped breaker keeps its own; an open Day-0 co-sign is 1 of 2', () => {
  // A farm: the rules named, no capacity.
  const empty = createStandingStore();
  const farm = record('farm-alice', {merged: 5, owners: ['friend']});
  const fj = createStandingResponse({loginParam: 'farm-alice', query: 'format=json', store: empty, now: T0, githubPublicRecord: farm}).payload;
  assert.deepEqual([fj.vouch_line_capacity, fj.available_avals, fj.github_public_record.distinct_external_owners], [0, 0, 1]);
  assert.deepEqual(fj.github_public_record.day0_vouch_line, {basis: 'github_public_record', capacity: 2, qualifies: false, in_effect: false,
    unmet: ['distinct_external_owners'], rules: DAY0_COSIGN_RULES});
  for (const h of HOSTS) {
    const fh = createStandingResponse({loginParam: 'farm-alice', store: empty, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0, githubPublicRecord: farm}).body;
    assertCleanPage(fh, h);
    assert.ok(fh.includes(`they open no co-sign capacity and move nothing. A record with ${RULE_WORDS} unlocks 2 starter co-signs.`), h.name);
    assert.ok(fh.includes('<span class="label">Co-sign capacity</span><span class="index-amount">not yet</span>'), h.name);
    assert.equal(fh.includes('unlocked from the public GitHub record'), false);
  }
  // A line of one's own: its own counts, the record shown and not in effect, no rules to name.
  const own = createStandingStore();
  earn(own, 'oss-veteran');
  const oj = createStandingResponse({loginParam: 'oss-veteran', query: 'format=json', store: own, now: T0, githubPublicRecord: veteran()}).payload;
  assert.deepEqual([oj.known, oj.vouch_line_capacity, oj.available_avals, oj.github_public_record.day0_vouch_line.qualifies,
    oj.github_public_record.day0_vouch_line.in_effect], [true, 2, 2, true, false]);
  const oh = createStandingResponse({loginParam: 'oss-veteran', store: own, now: T0, githubPublicRecord: veteran()}).body;
  assert.ok(oh.includes('<span class="index-amount">0 of 2</span><span class="small">open now &middot; one more per co-signed merge, up to 10</span>'));
  assert.ok(!oh.includes('unlocked from the public GitHub record') && !oh.includes('A record with 3 or more'));
  // A tripped breaker: nothing open, whatever the record says; no rules to name either.
  const tripped = createStandingStore();
  tripOnDay0(tripped, 'oss-veteran', veteran());
  const tj = createStandingResponse({loginParam: 'oss-veteran', query: 'format=json', store: tripped, now: T0, githubPublicRecord: veteran()}).payload;
  assert.deepEqual([tj.vouch_line_capacity, tj.available_avals, tj.circuit_breaker.tripped, tj.github_public_record.day0_vouch_line.in_effect],
    [0, 0, true, false]);
  const th = createStandingResponse({loginParam: 'oss-veteran', store: tripped, now: T0, githubPublicRecord: veteran()}).body;
  assert.ok(th.includes('<span class="label">Circuit breaker</span><span class="index-amount">tripped</span>'));
  assert.ok(!th.includes('unlocked from the public GitHub record') && !th.includes('A record with 3 or more'));
  // An open Day-0 co-sign: known, 1 of 2, 1 ready.
  const open = createStandingStore();
  coSign(open, 'oss-veteran', {githubPublicRecord: veteran()});
  const pj = createStandingResponse({loginParam: 'oss-veteran', query: 'format=json', store: open, now: T0, githubPublicRecord: veteran()}).payload;
  assert.deepEqual([pj.known, pj.vouch_line_capacity, pj.open_avals_count, pj.available_avals, pj.scout_avals[0].basis], [true, 2, 1, 1, 'github_public_record']);
  for (const h of HOSTS) {
    const ph = createStandingResponse({loginParam: 'oss-veteran', store: open, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0,
      githubPublicRecord: veteran()}).body;
    assertCleanPage(ph, h);
    assert.ok(ph.includes(`The receipts behind every count are listed below. ${STARTER}: 1 ready to use now.</p>`), h.name);
    assert.ok(ph.includes(`<span class="index-amount">1 of 2</span><span class="small">${STARTER}</span>`), h.name);
  }
  // Without the record: the open co-sign, on a starter line, and no capacity of its own.
  const without = createStandingResponse({loginParam: 'oss-veteran', query: 'format=json', store: open, now: T0}).payload;
  assert.deepEqual([without.vouch_line_capacity, without.open_avals_count, without.available_avals], [0, 1, 0]);
  assert.ok(createStandingResponse({store: open, now: T0}).body.includes('<td>1 open, on a starter line</td>'), 'the directory row');
});

test('W85D the badge and the card draw what they drew: a record that does not state its owners draws the same', () => {
  const store = createStandingStore();
  const vet = veteran();
  const {distinct_external_owners: _owners, ...older} = vet;
  const badge = rec => createStandingBadgeResponse({loginParam: 'oss-veteran', store, now: T0, githubPublicRecord: rec});
  assert.equal(badge(vet).body, badge(older).body);
  assert.ok(badge(vet).body.includes('24 external merges'));
  const card = rec => createStandingCardResponse({loginParam: 'oss-veteran', store, now: T0, githubPublicRecord: rec});
  assert.ok(card(vet).body.equals(card(older).body));
  assert.ok(!card(vet).body.equals(card(null).body), 'the record is drawn');
});

// ======================================================================================================================
// The webhook
// ======================================================================================================================
const REPOSITORY = Object.freeze({id: 9001, full_name: 'acme/widgets', private: false, visibility: 'public', default_branch: 'main'});
const prMeta = ({number = 7, head = HEAD, login = 'newcomer', state = 'open', merged = false, mergedBy = null, mergedAt = null} = {}) => ({
  number, state, title: 'Add strict UTF-8 decoder tests', body: 'Adds decoder tests.', user: {login, type: 'User'}, author_association: 'NONE',
  created_at: '2026-12-07T11:00:00Z', head: {sha: head, ref: 'feature', repo: {full_name: `${login}/fork`}},
  base: {sha: BASE, ref: 'main', repo: {id: 9001, full_name: 'acme/widgets', default_branch: 'main', private: false, visibility: 'public'}},
  merged, merged_by: mergedBy ? {login: mergedBy, type: 'User'} : null, merged_at: mergedAt,
});
const cleanDiff = (file = 'test/utf8.test.mjs') => `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -1,1 +1,4 @@\n`
  + ' import assert from \'node:assert/strict\';\n+  assert.equal(0, 0);\n+  assert.equal(1, 1);\n+  assert.equal(2, 2);\n';
let commentSeq = 85_000;
const commentEvent = ({body, login = 'oss-veteran', association = 'NONE', number = 7, repository = REPOSITORY, createdAt = iso(T0 - 30_000)} = {}) => ({
  action: 'created',
  issue: {number, state: 'open', user: {login: 'newcomer'}, pull_request: {url: `https://api.github.com/repos/acme/widgets/pulls/${number}`}},
  comment: {id: ++commentSeq, body, user: {login, type: 'User'}, author_association: association, created_at: createdAt},
  repository: {...repository}, sender: {login, type: 'User'},
});
const prEvent = (action, meta) => ({action, number: meta.number, pull_request: meta, repository: {...REPOSITORY}, sender: {login: meta.user.login, type: 'User'}});

const json = (status, value, headers = {}) => new Response(JSON.stringify(value), {status, headers: {'content-type': 'application/json', ...headers}});
// A fake of GitHub's issue search for the logins it knows ({merged, closed, recent, items}); any other is GitHub's 422.
function searchGitHub(logins) {
  const calls = [];
  const search = async url => {
    const u = new URL(String(url));
    const q = u.searchParams.get('q') ?? '';
    calls.push({path: u.pathname, q});
    if (u.origin !== 'https://api.github.com' || u.pathname !== '/search/issues') return json(404, {message: 'Not Found'});
    const who = logins[(/author:(\S+)/.exec(q)?.[1] ?? '').toLowerCase()];
    if (!who) return json(422, {message: 'Validation Failed', errors: [{message: 'The listed users cannot be searched'}]});
    const total = q.includes('is:merged') ? who.merged : q.includes('is:unmerged') ? who.closed : who.recent;
    return json(200, {total_count: total, incomplete_results: false, items: q.includes('is:merged') ? who.items : []}, {'x-ratelimit-remaining': '29'});
  };
  search.calls = calls;
  search.logins = () => [...new Set(calls.map(c => /author:(\S+)/.exec(c.q)?.[1]))];
  return search;
}
const LOGINS = Object.freeze({
  'oss-veteran': {merged: 24, closed: 2, recent: 3, items: merges('oss-veteran', OWNERS4, 10)},
  'vet-one': {merged: 6, closed: 1, recent: 1, items: merges('vet-one', OWNERS4, 6)},
  'vet-two': {merged: 9, closed: 0, recent: 2, items: merges('vet-two', ['pallets', 'psf'], 9)},
  'vet-three': {merged: 4, closed: 1, recent: 0, items: merges('vet-three', ['nodejs', 'psf'], 4)},
  'farm-alice': {merged: 5, closed: 0, recent: 5, items: merges('farm-alice', ['friend'], 5)},
});

// The fake api.github.com: one public repository (acme/widgets), its pull requests, sticky comments and check runs, read
// and written with the repository credential; with `search`, its issue search too. Every call is recorded.
function fakeGitHub({search = null} = {}) {
  const gh = {calls: [], comments: [], checkRuns: [], prs: new Map(), nextId: 7000};
  gh.addPr = (meta, diff) => { gh.prs.set(meta.number, {meta, diff}); return meta; };
  gh.fetch = async (url, init = {}) => {
    const u = new URL(String(url)), method = init.method ?? 'GET', headers = init.headers ?? {};
    gh.calls.push({method, path: u.pathname});
    if (search && u.pathname === '/search/issues') return search(url, init);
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
    if (method === 'GET' && (m = /^\/issues\/(\d+)\/comments$/.exec(rest))) {
      const page = Number(u.searchParams.get('page') ?? 1), per = Number(u.searchParams.get('per_page') ?? 30);
      return json(200, gh.comments.filter(c => c.issue === Number(m[1])).slice((page - 1) * per, page * per));
    }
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

// A repository webhook with its credential (postBack), a pilot whose standing store the webhook uses, a clock, and the
// scouts' record reads through `search` (githubStandingFetch) unless options say otherwise.
function world({options = {}, combined = false} = {}) {
  const search = searchGitHub(LOGINS);
  const gh = fakeGitHub(combined ? {search} : {});
  const pilot = makePilot();
  const clock = {now: T0};
  const shared = {deliveries: createGithubDeliveryCache(), vouches: createGithubVouchStore()};
  let seq = 0;
  const send = (event, payload, extra = {}) => {
    const id = `w85d-${++seq}`;
    const rawBody = Buffer.from(JSON.stringify({...payload, test_delivery: id}));
    return handleGithubPrGateWebhook({rawBody, secret: SECRET,
      headers: {'x-github-event': event, 'x-github-delivery': id, 'x-hub-signature-256': sign(rawBody)},
      githubToken: CREDENTIAL, postBack: true, botLogin: BOT, fetchImpl: gh.fetch, githubStandingFetch: search, now: () => clock.now,
      origin: 'https://gitbills.com', pilot, ...shared, ...options, ...extra});
  };
  return {gh, search, pilot, clock, send, standing: standingStoreForPilot(pilot), sticky: (n = 7) => gh.comments.filter(c => c.issue === n)};
}
const scoutLine = (sha40, extra = {}) => commentEvent({body: `Read every hunk.\n/gitbills vouch ${sha40} --scout`, ...extra});
function assertPublishedClean(gh) {
  for (const c of gh.comments) assert.doesNotMatch(c.body, FORBIDDEN_RE, `comment ${c.id}`);
  for (const r of gh.checkRuns) assert.doesNotMatch(JSON.stringify(r), FORBIDDEN_RE, `check run ${r.id}`);
}

test('W85D webhook: a signed --scout from a Day-0 contributor on a public repository reads their record once and records the co-sign on the starter line; the sticky comment says so', async () => {
  const w = world();
  w.gh.addPr(prMeta(), cleanDiff());
  const r = await w.send('issue_comment', scoutLine(HEAD));
  assert.equal(r.status, 200);
  assert.deepEqual([r.body.decision, r.body.pass, r.body.conclusion, r.body.vouch], ['needs_endorsement_or_bond', false, 'neutral', null]);
  const aval = r.body.scout_aval;
  assert.deepEqual([aval.by, aval.basis, aval.status, aval.head_sha, aval.diff_sha256, aval.sponsor_line_id, aval.repo, aval.pr_number],
    ['oss-veteran', 'github_public_record', 'open', HEAD, r.body.diff_sha256, null, 'acme/widgets', 7]);
  assert.deepEqual(r.body.scout_attempt, {by: 'oss-veteran', applied: false, recorded: true, aval_id: aval.aval_id, persisted: true});
  // One record read: three public searches about the scout, none with the repository credential.
  assert.deepEqual([w.search.calls.length, w.search.logins()], [3, ['oss-veteran']]);
  assert.ok(w.search.calls.every(c => c.q.split(' ').includes('is:public')), 'public repositories only');
  assert.ok(w.gh.calls.every(c => c.path !== '/search/issues'));
  assert.deepEqual(w.pilot.s[STANDING_PILOT_KEY].avals.map(a => [a.by, a.basis]), [['oss-veteran', 'github_public_record']], 'saved with its basis');
  const body = w.sticky()[0].body;
  assert.match(body, /^- \*\*Scout Aval:\*\* Scout Aval recorded by `@oss-veteran` for commit `a1a1a1a1a1a1`/m);
  assert.ok(body.includes('\n- **Co-sign line:** the starter line of 2 the scout\'s public GitHub record opens (3 or more merged pull requests in public '
    + 'repositories of other owners, the newest of them from 2 or more owners, a merge rate of 70% or more, no burst warning); the scout holds no co-sign '
    + 'line of GitBills receipts yet.\n'), body);
  assert.equal(w.gh.checkRuns.at(-1).output.title, 'Scout Aval recorded; needs a maintainer vouch, a peer endorsement or a refundable bond');
  assertPublishedClean(w.gh);
  const p = createStandingResponse({loginParam: 'oss-veteran', query: 'format=json', store: w.standing, now: T0, githubPublicRecord: veteran()}).payload;
  assert.deepEqual([p.known, p.vouch_line_capacity, p.open_avals_count, p.available_avals], [true, 2, 1, 1]);
  // A second co-sign on another pull request: the record is kept for 10 minutes, so nothing is searched again.
  w.gh.addPr(prMeta({number: 8, head: HEAD_2}), cleanDiff('test/b.test.mjs'));
  const second = await w.send('issue_comment', scoutLine(HEAD_2, {number: 8}));
  assert.deepEqual([second.body.scout_attempt.recorded, second.body.scout_aval.basis, w.search.calls.length], [true, 'github_public_record', 3]);
  // A third waits for one to settle, answered from the store alone: no search, no GitHub read.
  w.gh.addPr(prMeta({number: 9, head: sha(9)}), cleanDiff('test/c.test.mjs'));
  const reads = w.gh.calls.length;
  const third = await w.send('issue_comment', scoutLine(sha(9), {number: 9}));
  assert.deepEqual([third.body.ignored, third.body.reason, third.body.detail, third.body.scout], [true, 'scout_line_full', undefined, 'oss-veteran']);
  assert.deepEqual([w.search.calls.length, w.gh.calls.length], [3, reads]);
});

test('W85D webhook: no record is ever read for a private repository, nor for one the payload does not name public: not one network call', async () => {
  for (const options of [{}, {allowPrivateRepos: true}]) {
    const w = world({options});
    w.gh.addPr(prMeta(), cleanDiff());
    for (const repository of [{...REPOSITORY, private: true, visibility: 'private'}, {...REPOSITORY, private: true}, {...REPOSITORY, visibility: 'internal'}]) {
      const r = await w.send('issue_comment', scoutLine(HEAD, {repository}));
      assert.deepEqual([r.status, r.body.ignored, r.body.reason], [200, true, 'private_repository'], JSON.stringify(repository));
    }
    const {private: _private, ...unnamed} = REPOSITORY;
    const u = await w.send('issue_comment', scoutLine(HEAD, {repository: unnamed}));
    assert.deepEqual([u.body.ignored, u.body.reason, u.body.detail], [true, 'scout_no_standing', undefined], 'private unnamed: no read');
    assert.deepEqual([w.gh.calls.length, w.search.calls.length, w.standing.avals.size], [0, 0, 0], JSON.stringify(options));
  }
});

test('W85D webhook: a tripped breaker, a line of one\'s own, a full starter line and githubStanding: false read no record; a farm\'s record and an unknown login are read once and refused', async () => {
  const w = world();
  w.gh.addPr(prMeta(), cleanDiff());
  tripOnDay0(w.standing, 'oss-veteran', veteran());
  const tripped = await w.send('issue_comment', scoutLine(HEAD));
  assert.deepEqual([tripped.body.reason, w.search.calls.length, w.gh.calls.length], ['scout_circuit_breaker_tripped', 0, 0]);
  earn(w.standing, 'own-line');
  const own = await w.send('issue_comment', scoutLine(HEAD, {login: 'own-line'}));
  assert.deepEqual([own.body.scout_attempt.recorded, own.body.scout_aval.basis, w.search.calls.length], [true, 'record', 0]);
  assert.ok(!w.sticky()[0].body.includes('Co-sign line'), 'a line of its own: no starter line to name');
  // A farm: read once, refused before any read of the pull request.
  const f = world();
  const farm = await f.send('issue_comment', scoutLine(HEAD, {login: 'farm-alice'}));
  assert.deepEqual([farm.body.ignored, farm.body.reason, farm.body.detail, farm.body.scout], [true, 'scout_no_standing', 'github_record_unmet', 'farm-alice']);
  assert.deepEqual([f.search.calls.length, f.gh.calls.length], [3, 0]);
  const ghost = await f.send('issue_comment', scoutLine(HEAD, {login: 'ghost-dev', association: 'FIRST_TIMER'}));
  assert.deepEqual([ghost.body.reason, ghost.body.detail, f.search.calls.length, f.gh.calls.length], ['scout_no_standing', 'github_record_unavailable', 6, 0]);
  // A scout with no line of their own whose open co-signs already fill a starter line (on the Day-0 line, or on a
  // sponsor's line for another repository): scout_line_full from the store, with no record read, cached or not.
  const full = world();
  for (let i = 0; i < 2; i++) coSign(full.standing, 'vet-one', {githubPublicRecord: record('vet-one', {merged: 6, closed: 1, owners: OWNERS4})});
  const sponsorLine = grantSponsorNewcomerLine(full.standing, {sponsorLogin: 'beta-devrel', repos: ['beta/tools'], capacity: 4, now: T0 - 1000});
  for (let i = 0; i < 2; i++) coSign(full.standing, 'lent-dev', {repo: 'beta/tools', sponsorLineId: sponsorLine.line_id});
  for (const login of ['vet-one', 'lent-dev']) {
    const answer = await full.send('issue_comment', scoutLine(HEAD, {login}));
    assert.deepEqual([answer.body.ignored, answer.body.reason, answer.body.detail, answer.body.scout], [true, 'scout_line_full', undefined, login]);
  }
  assert.deepEqual([full.search.calls.length, full.gh.calls.length], [0, 0], 'decided from the store alone');
  // githubStanding: false: never a read.
  const off = world({options: {githubStanding: false}});
  const none = await off.send('issue_comment', scoutLine(HEAD));
  assert.deepEqual([none.body.reason, none.body.detail, off.search.calls.length, off.gh.calls.length], ['scout_no_standing', undefined, 0, 0]);
});

test('W85D webhook defaults: a route with a fetch of its own reads no record unless githubStanding is true; on globalThis.fetch it reads through the process\'s public reads', async () => {
  // As the Wave 80 tests run it (fetchImpl only): no read, the Wave 80 answer.
  const a = world({options: {githubStandingFetch: undefined}});
  a.gh.addPr(prMeta(), cleanDiff());
  const r = await a.send('issue_comment', scoutLine(HEAD));
  assert.deepEqual([r.body.reason, r.body.detail, a.gh.calls.length, a.search.calls.length], ['scout_no_standing', undefined, 0, 0]);
  // githubStanding: true reads through the route's own fetch.
  const b = world({options: {githubStandingFetch: undefined, githubStanding: true}, combined: true});
  b.gh.addPr(prMeta(), cleanDiff());
  const rb = await b.send('issue_comment', scoutLine(HEAD));
  assert.deepEqual([rb.body.scout_aval.basis, b.search.calls.length, b.gh.calls.filter(c => c.path === '/search/issues').length],
    ['github_public_record', 3, 3]);
  // As lib/pilot/http.mjs runs it in production: fetchImpl is globalThis.fetch, so the record is read with
  // defaultPublicGitHubFetch, which over a replaced global fetch reads straight through to it.
  const search = searchGitHub(LOGINS);
  const gh = fakeGitHub({search});
  gh.addPr(prMeta(), cleanDiff());
  const savedFetch = globalThis.fetch;
  globalThis.fetch = (url, init) => gh.fetch(url, init);
  try {
    const rawBody = Buffer.from(JSON.stringify({...scoutLine(HEAD), test_delivery: 'w85d-global'}));
    const store = createStandingStore();
    const rc = await handleGithubPrGateWebhook({rawBody, secret: SECRET,
      headers: {'x-github-event': 'issue_comment', 'x-github-delivery': 'w85d-global', 'x-hub-signature-256': sign(rawBody)},
      githubToken: CREDENTIAL, postBack: true, botLogin: BOT, now: () => T0, origin: 'https://gitbills.com', standingStore: store,
      deliveries: createGithubDeliveryCache(), vouches: createGithubVouchStore()});
    assert.deepEqual([rc.status, rc.body.scout_aval?.basis, search.calls.length], [200, 'github_public_record', 3]);
    assert.equal([...store.avals.values()][0].basis, 'github_public_record');
  } finally {
    globalThis.fetch = savedFetch;
  }
});

test('W85D webhook: every delivery\'s record reads share one search budget (2 records a minute), so a burst of new scouts spends no more', async () => {
  const w = world();
  const scouts = ['vet-one', 'vet-two', 'vet-three'];
  scouts.forEach((login, i) => w.gh.addPr(prMeta({number: 20 + i, head: sha(20 + i)}), cleanDiff(`test/v${i}.test.mjs`)));
  const answers = [];
  for (const [i, login] of scouts.entries()) answers.push(await w.send('issue_comment', scoutLine(sha(20 + i), {login, number: 20 + i})));
  assert.deepEqual(answers.map(a => a.body.scout_attempt?.recorded ?? a.body.reason), [true, true, 'scout_no_standing']);
  assert.deepEqual([answers[2].body.detail, w.search.calls.length], ['github_record_unavailable', 6]);
  w.clock.now = T0 + MINUTE;
  const later = await w.send('issue_comment', scoutLine(sha(22), {login: 'vet-three', number: 22, createdAt: iso(T0 + MINUTE - 30_000)}));
  assert.deepEqual([later.body.scout_attempt.recorded, later.body.scout_aval.basis, w.search.calls.length], [true, 'github_public_record', 9]);
});

test('W85D webhook: when a maintainer merges the co-signed commit, the receipt settles the Day-0 co-sign as merged and the scout holds a line of their own', async () => {
  const w = world();
  w.gh.addPr(prMeta(), cleanDiff());
  const r = await w.send('issue_comment', scoutLine(HEAD));
  assert.equal(r.body.scout_aval.basis, 'github_public_record');
  const merged = w.gh.addPr(prMeta({state: 'closed', merged: true, mergedBy: 'maintainer-mia', mergedAt: iso(T0)}), cleanDiff());
  const m = await w.send('pull_request', prEvent('closed', merged));
  assert.deepEqual([m.status, m.body.merged, m.body.merge_receipt.scout_login, m.body.scout_aval.status, m.body.scout_aval.basis],
    [200, true, 'oss-veteran', 'merged', 'github_public_record']);
  const s = buildContributorStanding(w.standing, 'oss-veteran', {now: T0});
  assert.deepEqual([s.vouch_line_capacity, s.open_avals_count, s.stats.scouted_merged_prs], [3, 0, 1], 'a line of its own: 2 + 1');
  const line = checkScoutEligibility(w.standing, {scoutLogin: 'oss-veteran', repo: 'acme/widgets', now: T0});
  assert.deepEqual([line.ok, line.basis], [true, 'record']);
});

test('W85D webhook options: githubStanding, githubStandingFetch and githubStandingWaitMs are checked as the others are (503 webhook_unconfigured)', async () => {
  const w = world();
  for (const extra of [{githubStanding: 'yes'}, {githubStanding: 1}, {githubStandingFetch: 42}, {githubStandingFetch: 'https://api.github.com'},
    {githubStandingWaitMs: 0}, {githubStandingWaitMs: 60_001}, {githubStandingWaitMs: 1.5}])
    await assert.rejects(w.send('ping', {zen: 'Keep it logically awesome.'}, extra), isError('webhook_unconfigured', 503), JSON.stringify(extra));
  const ok = await w.send('ping', {zen: 'ok'}, {githubStanding: false, githubStandingWaitMs: 1});
  assert.deepEqual([ok.status, ok.body.event], [200, 'ping']);
});

// ======================================================================================================================
// Over HTTP
// ======================================================================================================================
function startServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
  });
}
const stopServer = server => new Promise(resolve => server.close(resolve));
function req(port, method, reqPath, {host = 'gitbills.com', headers = {}, body = null} = {}) {
  return new Promise((resolve, reject) => {
    const h = {Host: host, ...headers};
    if (body) h['Content-Length'] = String(body.length);
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: h}, res => {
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
    if (body) r.write(body);
    r.end();
  });
}
const stubPilot = () => ({s: {participants: {}, deals: {}, bills: {}, counters: {}, bonds: {}, endorsements: {}, tab_vouchers: {}, deep_audit_jobs: {}},
  generation: 1, mode: 'off', saves: 0, now: () => Date.now(), save() { this.saves++; }, byHandle: () => null, byPubkey: () => null});

test('W85D over HTTP: /contributors/<login>, its JSON and /api/v1/standing/<login> show the Day-0 line from the routes\' own read; a --scout then reads the kept record', async () => {
  const search = searchGitHub(LOGINS);
  const gh = fakeGitHub({search});
  const routes = createPilotRoutes({pilot: stubPilot(), cfg: {pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 10_000,
    fetchImpl: gh.fetch, githubWebhookOptions: {secret: SECRET, githubToken: CREDENTIAL, postBack: true, botLogin: BOT, githubStanding: true}}});
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  try {
    const page = await req(port, 'GET', '/contributors/oss-veteran');
    assert.equal(page.status, 200);
    assert.ok(page.text.includes(`(92% of 26 resolved): ${STARTER}, ready to use now.`), 'the lede');
    assert.ok(page.text.includes(`<span class="index-amount">0 of 2</span><span class="small">${STARTER}</span>`), 'the card');
    assert.doesNotMatch(page.text, FORBIDDEN_RE);
    const j = await req(port, 'GET', '/contributors/oss-veteran?format=json');
    assert.deepEqual([j.json.vouch_line_capacity, j.json.available_avals, j.json.github_public_record.day0_vouch_line.in_effect, j.json.stats.merged_prs],
      [2, 2, true, 0]);
    const api = await req(port, 'GET', '/api/v1/standing/oss-veteran');
    assert.deepEqual([api.status, api.headers['access-control-allow-origin'], api.json.vouch_line_capacity, api.json.available_avals], [200, '*', 2, 2]);
    assert.equal(search.calls.length, 3, 'one record read for the three');
    // The webhook reads the same kept record: no search.
    gh.addPr(prMeta(), cleanDiff());
    const raw = Buffer.from(JSON.stringify({...scoutLine(HEAD, {createdAt: iso(Date.now() - 30_000)}), test_delivery: 'w85d-http'}));
    const d = await req(port, 'POST', '/pilot/v1/gitbills/github-webhook', {body: raw, headers: {'Content-Type': 'application/json',
      'X-GitHub-Event': 'issue_comment', 'X-GitHub-Delivery': 'w85d-http-1', 'X-Hub-Signature-256': sign(raw)}});
    assert.deepEqual([d.status, d.json.scout_aval?.basis, d.json.scout_attempt?.recorded, search.calls.length], [200, 'github_public_record', true, 3]);
    assertPublishedClean(gh);
    const after = await req(port, 'GET', '/api/v1/standing/oss-veteran');
    assert.deepEqual([after.json.known, after.json.vouch_line_capacity, after.json.open_avals_count, after.json.available_avals], [true, 2, 1, 1]);
  } finally {
    await stopServer(server);
  }
});

// ======================================================================================================================
// Hygiene
// ======================================================================================================================
test('W85D hygiene: this file is plain ASCII, names no private word and scans clean; the Day-0 lines of both modules are plain ASCII', () => {
  const asDiff = (file, text) => {
    const lines = text.split('\n');
    if (lines.at(-1) === '') lines.pop();
    return [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`, `@@ -0,0 +1,${lines.length} @@`,
      ...lines.map(l => `+${l}`)].join('\n') + '\n';
  };
  const file = 'test/wave85-day0-cosign.unit.test.mjs';
  const own = fs.readFileSync(fileURLToPath(import.meta.url), 'utf8');
  assert.match(own, /^[\x09\x0a\x20-\x7e]*$/);
  assert.equal(privateHit(own), null);
  assert.deepEqual(runDeepStaticSignals(asDiff(file, own)).signals, []);
  const audit = auditPrDiff(asDiff(file, own));
  assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []]);
  for (const f of ['lib/pilot/gitbills-standing.mjs', 'lib/pilot/gitbills-app-webhook.mjs']) {
    const text = fs.readFileSync(path.join(ROOT, f), 'utf8');
    const day0 = text.split('\n').filter(l => /W85D|Day-0|day0|DAY0/.test(l));
    assert.ok(day0.length >= 10, `${f}: ${day0.length}`);
    for (const line of day0) assert.match(line, /^[\x09\x20-\x7e]*$/, `${f}: ${line.slice(0, 80)}`);
    assert.equal(privateHit(text), null, f);
    assert.deepEqual(runDeepStaticSignals(asDiff(f, text)).signals, [], f);
  }
});
