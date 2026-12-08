// Wave 83 (W83B): day-0 contributor standing on GitBills (lib/pilot/gitbills-standing.mjs).
//   - /contributors/<login> for a login with nothing on GitBills yet but a public GitHub record leads with that record,
//     then its README badge, then the zero GitBills counts under their own heading; with a record here the counts lead;
//   - the standing pages speak plain GitHub English (co-sign, co-sign capacity, Reviewer Share, Review Credit) with no
//     protocol code in <main>, while the JSON keeps every key and protocol string and the footers name the protocol;
//   - the directory's lookup form, /contributors?user=<login>: a 302 built from the login alone, on both hosts and over
//     HTTP, and a 400 that echoes nothing for anything else;
//   - /badge/standing/<login>.svg on day 0: GitHub's counts in place of the zeros, never the login.
// The forbidden and private words checked for here are assembled at run time, so this file holds none whole. Plain ASCII.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {
  STANDING_PROTOCOL, SCOUT_AVAL_PROTOCOL, WORK_BILL_PROTOCOL, GITHUB_RECORD_PROTOCOL, STANDING_CSP, STANDING_BADGE_HEADERS, CONTRIBUTORS_PATH,
  createStandingStore, createStandingResponse, createStandingApiResponse, createStandingBadgeResponse, standingPassportLogin, standingBadgeMarkdown,
  buildGitHubPublicRecord, buildContributorStanding, recordVerifiedMergeReceipt, recordScoutAval, resolveScoutAvalOutcome, purgeRepositoryRecords,
  grantSponsorNewcomerLine, createWorkBill, confirmWorkBill,
} from '../lib/pilot/gitbills-standing.mjs';
import {gitBillsNav, productNav} from '../lib/pilot/product-nav.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const T0 = Date.parse('2026-12-06T12:00:00Z');
const DAY = 86_400_000;
const MIDDOT = String.fromCodePoint(0xb7);
const DIFF_1 = 'd1'.repeat(32);
const sha = n => n.toString(16).padStart(40, '0');
const HOSTS = Object.freeze([
  {name: 'gitbills.com', origin: 'https://gitbills.com', isGitBillsHost: true, prefix: ''},
  {name: 'valun.tech', origin: 'https://valun.tech', isGitBillsHost: false, prefix: '/gitbills'},
]);
// The badge fills (lib/pilot/badges.mjs): live green, caution amber, dust grey.
const LIVE = '#2f8f5b', CAUTION = '#b7791f', DUST = '#6b7280';
const joined = parts => parts.map(p => p.join(''));
// The gate's forbidden words, with W77's stricter three.
const FORBIDDEN_RE = new RegExp(joined([['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['test\\s*co', 'ins'], ['block', 'chain'], ['on-', 'chain'],
  ['bit', 'coin'], ['light', 'ning'], ['cry', 'pto'], ['wal', 'let'], ['gas f', 'ees'], ['to', 'kens?'], ['main', 'net'], ['test', 'net'],
  ['sato', 'shis?'], ['\\bsa', 'ts\\b'], ['z', 'cash'], ['zato', 'shi'], ['shiel', 'ded']]).join('|'), 'i');
// The private words the open-source sync refuses.
const PRIVATE_WORDS = joined([['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']]);
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
// A login holding a forbidden word, and that word's letters percent-encoded as every link writes them.
const TM = ['to', 'kenmaster'].join('');
const TM_PATH = '%74%6F%6B%65%6Emaster';

const mainOf = html => /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)?.[1] ?? '';
// What a reader sees in <main>: keepCodeWhole's spans and break hints dropped, other tags a space, the entities read back.
const seen = html => mainOf(html).replace(/<span class="nw">|<\/span>|<wbr>/g, '').replace(/<[^>]+>/g, ' ').replace(/&middot;/g, MIDDOT)
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#39;/g, "'").replace(/&rarr;/g, '->').replace(/&amp;/g, '&').replace(/\s+/g, ' ');
const at = (html, id) => html.indexOf(`aria-labelledby="${id}"`);
const ascending = list => list.every((v, i) => v > 0 && (i === 0 || v > list[i - 1]));
// As Wave 80's pages: valun.tech's own product nav names its network; everything else holds no forbidden word.
function assertCleanPage(html, h) {
  assert.ok(html.startsWith('<!doctype html>'));
  const withoutBadgePreview = html.replace(/<img class="badge-preview" src="\/badge\/standing\/[^"]+\.svg" alt="[^"]+">/, '');
  assert.doesNotMatch(withoutBadgePreview, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=|javascript:|<iframe|<object|<embed|<img\b/i);
  const nav = h.isGitBillsHost ? gitBillsNav(CONTRIBUTORS_PATH) : productNav(CONTRIBUTORS_PATH);
  assert.ok(html.includes(nav), `${h.name}: the host's own nav`);
  assert.doesNotMatch(h.isGitBillsHost ? html : html.split(nav).join(''), FORBIDDEN_RE);
  assert.match(mainOf(html), /^[\x09\x0a\x20-\x7e]*$/, `${h.name}: <main> is plain ASCII`);
}

let prSeq = 500;
// Verified merges in repositories of two other owners: a co-sign capacity of one's own (W80-RT F-1).
function earn(store, login, now = T0 - DAY) {
  for (const repo of ['beta/two', 'other/lib']) {
    const n = ++prSeq;
    recordVerifiedMergeReceipt(store, {login, repo, prNumber: n, headSha: sha(n), diffSha256: DIFF_1, now});
  }
}
const ghRecord = (login, merged, closed, recent = 2) => buildGitHubPublicRecord(login, {mergedTotal: merged, closedUnmergedTotal: closed,
  recent7dTotal: recent, now: T0});
// A scout whose 3 co-signs were all rejected as slop (the breaker tripped for good), every repository purged since: no
// record left here, but the lifetime counts still close the line.
function trippedWithoutRecords(store, login) {
  earn(store, login);
  for (let i = 0; i < 3; i++) {
    const n = ++prSeq;
    const a = recordScoutAval(store, {scoutLogin: login, authorLogin: 'author-x', repo: 'acme/widgets', prNumber: n, headSha: sha(n), diffSha256: DIFF_1,
      now: T0 + i * 1000});
    resolveScoutAvalOutcome(store, {avalId: a.aval_id, outcome: 'rejected_slop', now: T0 + i * 1000 + 500});
  }
  for (const repo of ['acme/widgets', 'beta/two', 'other/lib']) purgeRepositoryRecords(store, {repo});
}
// A scout on a sponsor's newcomer line: one open co-sign, no merge.
function lentScout(store, login) {
  const line = grantSponsorNewcomerLine(store, {sponsorLogin: 'acme-devrel', repos: ['acme/widgets'], capacity: 4, now: T0 - 1000});
  recordScoutAval(store, {scoutLogin: login, authorLogin: 'author-x', repo: 'acme/widgets', prNumber: 77, headSha: sha(77), diffSha256: DIFF_1,
    sponsorLineId: line.line_id, now: T0 - 500});
}

// ======================================================================================================================
// Day 0 on /contributors/<login>
// ======================================================================================================================
test('W83 day 0: with nothing on GitBills yet, a passport leads with the public GitHub record, then its README badge, then the zero GitBills counts', () => {
  const store = createStandingStore();
  const rec = ghRecord('octo-dev', 4, 1);
  for (const h of HOSTS) {
    const r = createStandingResponse({loginParam: 'octo-dev', store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0, githubPublicRecord: rec});
    const html = r.body;
    assert.deepEqual([r.status, r.payload.known, r.payload.stats.merged_prs, r.headers['X-Robots-Tag']], [200, false, 0, 'noindex'], h.name);
    assertCleanPage(html, h);
    const sectionIds = h.isGitBillsHost
      ? ['github-head', 'badge-head', 'counts-head', 'receipts-head', 'avals-head', 'care-head']
      : ['github-head', 'badge-head', 'counts-head', 'receipts-head', 'avals-head', 'bills-head', 'care-head'];
    const order = sectionIds.map(id => at(html, id));
    assert.ok(ascending(order), `${h.name}: ${order.join(' ')}`);
    assert.ok(html.includes('</header>\n<section class="section" aria-labelledby="github-head">'), `${h.name}: the record first, right under the header`);
    const recordEnd = html.indexOf('</section>', at(html, 'github-head'));
    assert.ok(html.startsWith('</section>\n<section class="section" aria-labelledby="badge-head">', recordEnd), `${h.name}: the badge second`);
    for (const s of ['<p class="eyebrow">Contributor Standing &middot; Open-source track record &amp; verified merges</p>',
      '<p class="eyebrow">GitHub public search &middot; Public repositories of other owners</p>',
      '<h2 id="github-head">Public Open-Source Track Record (GitHub)</h2>',
      '<span class="label">External merged PRs</span><span class="index-amount">4</span>',
      '<span class="label">External merge rate</span><span class="index-amount">80%</span>',
      `<code>[![GitBills standing](${h.origin}/badge/standing/octo-dev.svg)](${h.origin}/contributors/octo-dev)</code>`,
      '<p class="eyebrow">Verified by the GitBills App</p>', '<h2 id="counts-head">GitBills App Receipts (0 yet)</h2>',
      '<span class="label">Verified merges</span><span class="index-amount">0</span>',
      '<span class="label">Co-sign capacity</span><span class="index-amount">not yet</span>',
      '0.0% adverse over 0 reviewed co-signs &middot; trips above 22% at 3 or more',
      ...(h.isGitBillsHost ? [] : [
        '<span class="label">Reviewer Share earned</span><span class="index-amount">$0.00</span><span class="small">10% Reviewer Share on funded merges &middot; bookkeeping</span>',
        'No open Review Credit.',
      ]),
      'No merge receipt yet.', 'No co-signed pull request yet.',
      'they open no co-sign capacity and move nothing', 'No GitBills receipts yet. GitHub&#39;s public search shows 4 merged pull requests by this login'])
      assert.ok(html.includes(s), `${h.name}: ${s}`);
    assert.equal(html.includes('class="sr-only">Counts</h2>'), false, `${h.name}: the zero counts have a visible heading on day 0`);
  }
});

test('W83 with a record on GitBills (a receipt, a co-sign or a tripped breaker), the counts lead and the GitHub record follows them; with no record to show, the page is as before', () => {
  const rec = login => ghRecord(login, 4, 1);
  const leadsWithCounts = (html, label) => {
    assert.ok(html.includes('</header>\n<section aria-labelledby="counts-head">\n<h2 id="counts-head" class="sr-only">Counts</h2>'), label);
    assert.ok(ascending(['counts-head', 'github-head', 'badge-head', 'receipts-head'].map(id => at(html, id))), label);
    assert.equal(html.includes('(0 yet)'), false, label);
  };
  // Verified merges here.
  const known = createStandingStore();
  earn(known, 'octo-dev');
  const k = createStandingResponse({loginParam: 'octo-dev', store: known, now: T0, githubPublicRecord: rec('octo-dev')});
  assert.deepEqual([k.payload.known, k.payload.stats.merged_prs, k.headers['X-Robots-Tag']], [true, 2, undefined]);
  leadsWithCounts(k.body, 'verified merges');
  // A scout on a sponsor's line: no merge, one open co-sign.
  const lent = createStandingStore();
  lentScout(lent, 'new-scout');
  const l = createStandingResponse({loginParam: 'new-scout', store: lent, now: T0, githubPublicRecord: rec('new-scout')});
  assert.deepEqual([l.payload.known, l.payload.stats.merged_prs, l.payload.open_avals_count], [true, 0, 1]);
  leadsWithCounts(l.body, 'a co-sign on a sponsor line');
  // A tripped breaker whose records were purged since: not known, and the closed line is never buried under GitHub's counts.
  const closed = createStandingStore();
  trippedWithoutRecords(closed, 'line-closed');
  const s = buildContributorStanding(closed, 'line-closed', {now: T0 + DAY});
  assert.deepEqual([s.known, s.circuit_breaker.tripped, s.circuit_breaker.resolved_avals], [false, true, 3]);
  const c = createStandingResponse({loginParam: 'line-closed', store: closed, now: T0 + DAY, githubPublicRecord: rec('line-closed')}).body;
  leadsWithCounts(c, 'a tripped breaker');
  assert.ok(c.includes('<span class="label">Circuit breaker</span><span class="index-amount">tripped</span>'));
  // No record read, or one with nothing resolved: no record section, and the page is the one with no record.
  const bare = createStandingResponse({loginParam: 'quiet-dev', store: createStandingStore(), now: T0}).body;
  assert.ok(bare.includes('</header>\n<section aria-labelledby="counts-head">') && at(bare, 'github-head') === -1);
  assert.ok(bare.includes('No receipts yet. Everyone starts here'));
  for (const quiet of [ghRecord('quiet-dev', 0, 0, 9), ghRecord('someone-else', 4, 1), null])
    assert.equal(createStandingResponse({loginParam: 'quiet-dev', store: createStandingStore(), now: T0, githubPublicRecord: quiet}).body, bare);
});

// ======================================================================================================================
// Plain GitHub English, the JSON as it was
// ======================================================================================================================
test('W83 plain GitHub English: no protocol code and no bill-of-exchange word in <main> on either host; the JSON, its keys and the footers as they were', () => {
  const store = createStandingStore();
  earn(store, 'scout-sam', T0 - 3 * DAY);
  const a = recordScoutAval(store, {scoutLogin: 'scout-sam', authorLogin: 'octo-builder', repo: 'acme/tools', prNumber: 5, headSha: sha(5), diffSha256: DIFF_1,
    now: T0 - 1000});
  recordVerifiedMergeReceipt(store, {login: 'octo-builder', repo: 'acme/tools', prNumber: 5, headSha: sha(5), diffSha256: DIFF_1, fundedAmountCents: 5000,
    now: T0 - 500});
  const bill = createWorkBill(store, {proposer_login: 'scout-sam', target_repo: 'acme/widgets', target_pr_number: 9, offer_kind: 'fix_docs_or_types',
    offer_summary: 'Typed exports and a docs pass for the parser.', requested_action: 'scout_aval', now: T0 - 400});
  confirmWorkBill(store, {billId: bill.bill_id, login: 'scout-sam', repo: 'acme/widgets', prNumber: 9, now: T0 - 300});
  grantSponsorNewcomerLine(store, {sponsorLogin: 'acme-devrel', repos: ['acme/widgets'], capacity: 4, now: T0 - 200});
  const BANNED = /Scout Vouch Line|Carry on record|judged aval|Reciprocal Work Bill|Underwriter|Scout Aval|\bavals?\b|\bwork bills?\b|Portable Standing Passport/i;
  const CODES = [STANDING_PROTOCOL, SCOUT_AVAL_PROTOCOL, WORK_BILL_PROTOCOL, GITHUB_RECORD_PROTOCOL];
  for (const h of HOSTS) {
    const opts = {store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0};
    const pages = {
      directory: createStandingResponse(opts).body,
      known: createStandingResponse({...opts, loginParam: 'scout-sam', githubPublicRecord: ghRecord('scout-sam', 6, 1)}).body,
      dayZero: createStandingResponse({...opts, loginParam: 'octo-dev', githubPublicRecord: ghRecord('octo-dev', 4, 1)}).body,
      burst: createStandingResponse({...opts, loginParam: 'burst-dev', githubPublicRecord: ghRecord('burst-dev', 2, 40, 31)}).body,
      fresh: createStandingResponse({...opts, loginParam: 'fresh-face'}).body,
      forbiddenWord: createStandingResponse({...opts, loginParam: TM, githubPublicRecord: ghRecord(TM, 3, 1)}).body,
    };
    for (const [name, html] of Object.entries(pages)) {
      const label = `${h.name} ${name}`, text = seen(html);
      assertCleanPage(html, h);
      assert.doesNotMatch(text, BANNED, `${label}: ${BANNED.exec(text)?.[0]}`);
      if (name !== 'directory') assert.doesNotMatch(text, /\bcarry\b/i, `${label}: carry`);
      for (const c of CODES) assert.equal(mainOf(html).includes(c), false, `${label}: ${c} in <main>`);
      assert.ok(html.includes(`<footer class="foot"><p>${STANDING_PROTOCOL} &middot; <a href=`), `${label}: the footer names the protocol`);
    }
    const dir = pages.directory, dirText = seen(dir);
    for (const s of ['<p class="eyebrow">Contributor Standing &middot; Verified merges &amp; co-signs &middot; no score, no rank</p>',
      '<p class="eyebrow">How it works</p>',
      h.isGitBillsHost ? '<h2 id="how-head">How Commit-Pinned Co-signing Works</h2>' : '<h2 id="how-head">How Co-signing &amp; Reviewer Share Work</h2>',
      '<strong>Co-sign capacity.</strong>',
      ...(h.isGitBillsHost ? [] : [
        '<strong>Reviewer Share.</strong>', '<strong>Review Credits.</strong>',
        '<p class="eyebrow">Work for review</p>', '<h2 id="bills-head">Open Review Credits</h2>', '<caption>Open Review Credits &middot; newest first</caption>',
        '<td>a co-sign</td>',
      ]),
      '<th scope="col">Co-sign capacity</th><th scope="col">Circuit breaker</th>', '<th scope="col" class="num">Co-signs left</th>',
      '<h2 id="lines-head">Sponsor-backed newcomer lines</h2>',
      h.isGitBillsHost ? 'A tripped 22% circuit breaker stays tripped either way, across login renames.' : 'A tripped circuit breaker stays tripped either way.'])
      assert.ok(dir.includes(s), `${h.name}: ${s}`);
    for (const s of ['/gitbills vouch <40-hex head SHA> --scout', '/gitbills reject-slop',
      ...(h.isGitBillsHost ? [] : ['85% to the builder, 10% Reviewer Share to you, 5% to the platform', '/gitbills work-bill <gbw_ id>', 'Each Review Credit was confirmed by its proposer'])])
      assert.ok(dirText.includes(s), `${h.name}: ${s}`);
    const known = pages.known;
    for (const s of ['<h2 id="avals-head">Co-signed Pull Requests</h2>', '<caption>Co-signed pull requests &middot; newest first</caption>',
      ...(h.isGitBillsHost ? [] : [
        '<th scope="col">Reviewer Share</th>', 'Split (builder &middot; Reviewer Share &middot; platform)', '<caption>Open Review Credits by this contributor</caption>',
        '<span class="label">Reviewer Share earned</span><span class="index-amount">$5.00</span>',
      ]),
      '<span class="label">Co-sign capacity</span><span class="index-amount">0 of 3</span>', 'one more per co-signed merge, up to 10',
      `<a href="${CONTRIBUTORS_PATH}#how-head">${h.isGitBillsHost ? 'How Commit-Pinned Co-signing Works' : 'How Co-signing &amp; Reviewer Share Work'}</a>`])
      assert.ok(known.includes(s), `${h.name}: ${s}`);
  }
  // The JSON is as it was: the protocols, the keys, the policy, the how-it-works ids and commands.
  const dirJson = createStandingResponse({store, query: 'format=json', now: T0}).payload;
  assert.equal(dirJson.protocol, STANDING_PROTOCOL);
  assert.deepEqual(dirJson.how_it_works.map(x => x.id), ['receipts', 'zero', 'line', 'aval', 'carry', 'breaker', 'sponsors', 'work-bills']);
  assert.deepEqual(dirJson.how_it_works.filter(x => x.command).map(x => x.command),
    ['/gitbills vouch <40-hex head SHA> --scout', '/gitbills reject-slop', '/gitbills work-bill <gbw_ id>']);
  assert.deepEqual(Object.keys(dirJson.policy), ['starter_vouch_line', 'max_vouch_line', 'min_distinct_repo_owners', 'vouch_line_growth', 'receipts_for',
    'scout_aval_days', 'circuit_breaker', 'underwriter_carry', 'work_bills']);
  assert.deepEqual([dirJson.work_bills[0].protocol, dirJson.work_bills[0].kind, dirJson.work_bills[0].requested_action],
    [WORK_BILL_PROTOCOL, 'reciprocal_work_bill', 'scout_aval']);
  const pj = createStandingResponse({loginParam: 'scout-sam', query: 'format=json', store, now: T0, githubPublicRecord: ghRecord('scout-sam', 6, 1)}).payload;
  assert.deepEqual(Object.keys(pj), ['protocol', 'login', 'known', 'vouch_line_capacity', 'open_avals_count', 'available_avals', 'circuit_breaker',
    'underwriter_carry_bps', 'carry_split_bps', 'stats', 'merge_receipts', 'scout_avals', 'work_bills', 'sponsor_lines', 'counts_are_receipts', 'moves_money',
    'passport_url', 'json_url', 'directory_url', 'og_image', 'badge', 'github_public_record', 'no_score',
    // W86B: the public execution reviews observed on GitHub, kept apart from every count (two keys at the end).
    'public_execution_reviews_given', 'public_execution_reviews_received']);
  assert.deepEqual([pj.protocol, pj.underwriter_carry_bps, pj.carry_split_bps, pj.stats.carry_earned_cents, pj.vouch_line_capacity],
    [STANDING_PROTOCOL, 1000, {builder: 8500, scout_carry: 1000, platform: 500}, 500, 3]);
  assert.deepEqual([pj.scout_avals[0].protocol, pj.scout_avals[0].kind, pj.scout_avals[0].aval_id], [SCOUT_AVAL_PROTOCOL, 'scout_aval', a.aval_id]);
  assert.deepEqual([pj.work_bills[0].protocol, pj.github_public_record.protocol, pj.github_public_record.counts_are_receipts],
    [WORK_BILL_PROTOCOL, GITHUB_RECORD_PROTOCOL, false]);
  assert.ok(pj.github_public_record.receipt_markdown.endsWith('(read 2026-12-06 from GitHub search; not GitBills receipts).'));
});

// ======================================================================================================================
// The lookup form and /contributors?user=<login>
// ======================================================================================================================
test('W83 the directory\'s lookup form: under the lede in the header, a GET of user= to this host\'s own /contributors, no script and no inline style', () => {
  const store = createStandingStore();
  const form = action => [`<form class="lookup-form" method="get" action="${action}">`, '<label for="standing-user-input">Look up any GitHub contributor</label>',
    '<input id="standing-user-input" name="user" type="text" maxlength="120" placeholder="username or github.com/username" autocomplete="off" spellcheck="false" required>',
    '<button class="btn primary" type="submit">View Track Record &rarr;</button>', '</form>'].join('\n');
  for (const h of HOSTS) {
    const r = createStandingResponse({store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0});
    assertCleanPage(r.body, h);
    const action = `${h.prefix}${CONTRIBUTORS_PATH}`;
    const examples = `<p class="small">Live examples: <a href="${action}/thomass-dev">@thomass-dev</a> &middot; <a href="${action}/JSap0914">@JSap0914</a> &middot; <a href="${action}/charliermarsh">@charliermarsh</a></p>`;
    assert.ok(r.body.includes(`that merges.</p>\n${form(action)}\n${examples}\n</header>`), `${h.name}: the form and live examples under the lede`);
    assert.ok(!r.body.includes('0 contributors on record'), `${h.name}: no 0 contributors greeting`);
    assert.equal(r.body.split('<form').length, 2, `${h.name}: one form`);
    assert.equal(r.headers['Content-Security-Policy'], STANDING_CSP);
  }
  const csp = STANDING_CSP.split('; ');
  assert.ok(csp.includes("form-action 'self'") && csp.includes("script-src 'none'"), 'the form posts to this origin only, and no script runs');
});

test('W83 /contributors?user=<login>: a 302 to the passport, built from the login alone (one leading @ dropped, forbidden words percent-encoded)', () => {
  const store = createStandingStore();
  const REDIRECT = {'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer'};
  const lookup = (query, h = HOSTS[0]) => createStandingResponse({query, store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0});
  const cases = [['user=%40fitzss', 'fitzss'], ['user=@fitzss', 'fitzss'], ['user=fitzss', 'fitzss'], ['user=FitzSS', 'FitzSS'], ['user=fitz%73s', 'fitzss'],
    ['user=%20%40fitzss%20', 'fitzss'], ['user=fitzss&format=html', 'fitzss'], ['user=fitzss&utm_source=readme&ref=x', 'fitzss'],
    [new URLSearchParams({user: '@fitzss'}), 'fitzss'], [{user: '@fitzss'}, 'fitzss'], ['user=a', 'a'], [`user=${'a'.repeat(39)}`, 'a'.repeat(39)],
    ['user=under_score-9', 'under_score-9'], [`user=${TM}`, TM_PATH], [`user=%40${TM}`, TM_PATH]];
  for (const h of HOSTS) {
    for (const [query, segment] of cases) {
      const r = lookup(query, h);
      const label = `${h.name} ${String(query)}`;
      assert.deepEqual([r.status, r.body, r.payload, {...r.headers}], [302, '', null, {...REDIRECT, Location: `${h.prefix}/contributors/${segment}`}], label);
      assert.match(r.headers.Location, /^(?:\/gitbills)?\/contributors\/[A-Za-z0-9_%-]{1,120}$/, label);
      assert.doesNotMatch(r.headers.Location, FORBIDDEN_RE, label);
    }
  }
  // Each Location opens the passport it names.
  const back = decodeURIComponent(lookup(`user=${TM}`).headers.Location.slice('/contributors/'.length));
  assert.equal(createStandingResponse({loginParam: TM_PATH, store, now: T0}).payload.login, back);
});

test('W83 /contributors?user=: anything but a GitHub login is 400 invalid_login, with page or format=json 400 invalid_query; fixed text, no Location, never echoed', () => {
  const store = createStandingStore();
  const lookup = query => createStandingResponse({query, store, now: T0});
  const attempts = ['//evil.com', 'https://evil.com', 'http://evil.com', '../admin', '..%2Fadmin', '%2F%2Fevil.com', '@//evil.com', '@evil.com/x', '/\\evil.com',
    '\\\\evil.com', 'fitzss/../../admin', 'fitzss%2F..%2Fadmin', 'fitzss%0d%0aLocation:%20https://evil.com', 'javascript:alert(1)', 'evil.com', 'fitz.ss',
    '-fitzss', '_fitzss', '@', '@@fitzss', '%40%40fitzss', '%2540fitzss', 'a'.repeat(40), 'fitz%C3%9Fs', 'fitz+ss', 'fitz%20ss', '<b>fitzss</b>'];
  for (const attempt of attempts) {
    const r = lookup(`user=${attempt}`);
    assert.deepEqual([r.status, r.error?.code, r.headers['Cache-Control'], r.headers.Location, r.payload], [400, 'invalid_login', 'no-store', undefined, null], attempt);
    assert.equal(r.headers['Content-Type'], 'text/html; charset=utf-8', attempt);
    const main = mainOf(r.body);
    assert.ok(main.includes('That is not a GitHub username') && main.includes('with or without a leading @.'), attempt);
    assert.doesNotMatch(main, /evil|admin|fitz|alert/i, `${attempt}: echoed`);
  }
  const combos = [['user=fitzss&format=json', true], ['user=//evil.com&format=json', true], ['user=fitzss&page=2', false], ['user=fitzss&page=1', false],
    ['user=fitzss&page=', false], ['user=a&user=b', false], ['user=fitzss&foo=1', false], ['user=fitzss&format=xml', false]];
  for (const [query, json] of combos) {
    const r = lookup(query);
    assert.deepEqual([r.status, r.error.code, r.headers['Cache-Control'], r.headers.Location], [400, 'invalid_query', 'no-store', undefined], query);
    assert.equal(r.headers['Content-Type'], json ? 'application/json; charset=utf-8' : 'text/html; charset=utf-8', query);
    if (json) assert.equal(JSON.parse(r.body).error, 'invalid_query', query);
    assert.doesNotMatch(json ? r.body : mainOf(r.body), /evil|fitzss/i, `${query}: echoed`);
  }
  // An empty user is no lookup: the directory, as HTML or JSON.
  for (const query of ['user=', 'user=%20%20', 'user=&page=1']) {
    const r = lookup(query);
    assert.deepEqual([r.status, r.headers['Content-Type']], [200, 'text/html; charset=utf-8'], query);
    assert.ok(r.body.includes('<h1 id="standing-title">'), query);
  }
  assert.equal(lookup('user=&format=json').payload.protocol, STANDING_PROTOCOL);
  // A passport and the API take no user.
  assert.equal(createStandingResponse({loginParam: 'fitzss', query: 'user=fitzss', store, now: T0}).error.code, 'invalid_query');
  assert.equal(JSON.parse(createStandingApiResponse({loginParam: 'fitzss', query: 'user=fitzss', store, now: T0}).body).error, 'invalid_query');
  assert.equal(standingPassportLogin({loginParam: 'fitzss', query: 'user=fitzss'}), null);
});

// ======================================================================================================================
// The day-0 badge
// ======================================================================================================================
const badgeOf = (loginParam, githubPublicRecord, store, now = T0) => {
  const r = createStandingBadgeResponse({loginParam, store, now, githubPublicRecord});
  return {...r, label: /aria-label="([^"]*)"/.exec(r.body)?.[1] ?? null, fill: /<rect x="[^"]+" width="[^"]+" height="20" fill="(#[0-9a-f]{6})"\/>/.exec(r.body)?.[1] ?? null};
};

test('W83 the day-0 badge: GitHub\'s counts in place of the zeros, green for merges, amber for a burst, grey with none merged; never the login', () => {
  const store = createStandingStore();
  const cases = [
    ['octo-dev', ghRecord('octo-dev', 4, 1), `4 external merges ${MIDDOT} 80% merged`, LIVE],
    ['one-merge', ghRecord('one-merge', 1, 0), `1 external merge ${MIDDOT} 100% merged`, LIVE],
    ['big-dev', ghRecord('big-dev', 1234, 66), `1,234 external merges ${MIDDOT} 95% merged`, LIVE],
    ['burst-dev', ghRecord('burst-dev', 2, 40, 31), `2 external merges ${MIDDOT} high PR volume`, CAUTION],
    ['closed-only', ghRecord('closed-only', 0, 5, 3), `0 external merges ${MIDDOT} 3 this week`, DUST],
    ['stale-dev', {...ghRecord('stale-dev', 7, 3), stale: true}, `7 external merges ${MIDDOT} 70% merged`, LIVE],
    [TM, ghRecord(TM, 3, 1), `3 external merges ${MIDDOT} 75% merged`, LIVE],
    [TM_PATH, ghRecord(TM, 3, 1), `3 external merges ${MIDDOT} 75% merged`, LIVE],
  ];
  for (const [loginParam, rec, words, fill] of cases) {
    const b = badgeOf(loginParam, rec, store);
    assert.deepEqual([b.status, b.headers, b.label, b.fill], [200, STANDING_BADGE_HEADERS, `GitBills standing: ${words}`, fill], loginParam);
    assert.ok(b.body.startsWith('<svg xmlns="http://www.w3.org/2000/svg"'), loginParam);
    assert.equal(b.body.toLowerCase().includes(decodeURIComponent(loginParam).toLowerCase()), false, `${loginParam}: no login in the badge`);
    assert.doesNotMatch(b.body, FORBIDDEN_RE, loginParam);
    assert.doesNotMatch(b.body, /<script|\sstyle\s*=|\son[a-z]+\s*=/i, loginParam);
  }
  assert.deepEqual([STANDING_BADGE_HEADERS['Content-Type'], STANDING_BADGE_HEADERS['Content-Security-Policy']],
    ['image/svg+xml; charset=utf-8', "default-src 'none'; style-src 'none'; sandbox"], 'the badges\' sandboxing CSP');
  // Anything that is not a record about this login, or one with nothing resolved: the zero badge, byte for byte.
  const zeros = badgeOf('octo-dev', null, store);
  assert.deepEqual([zeros.label, zeros.fill], [`GitBills standing: 0 verified merges ${MIDDOT} 0 scouted`, DUST]);
  const rec = ghRecord('octo-dev', 4, 1);
  const leftOut = [ghRecord('someone-else', 4, 1), {...rec, external_merge_rate: 0.99}, {...rec, burst_warning: true}, {...rec, standing_tier: 'proven_contributor'},
    {...rec, external_merged_prs: -1}, {...rec, external_resolved_prs: 999}, {...rec, protocol: 'gitbills-github-record/2'}, {...rec, checked_at: 'today'},
    ghRecord('octo-dev', 0, 0, 9), 'a string', 42, [rec], {}, undefined];
  for (const r of leftOut) assert.equal(badgeOf('octo-dev', r, store).body, zeros.body, String(JSON.stringify(r)).slice(0, 80));
  assert.equal(badgeOf('-bad-', rec, store).status, 400);
});

test('W83 the badge: receipts or co-signs here, or a tripped breaker, win over GitHub\'s counts; the passport\'s two Markdown lines point at this badge', () => {
  const rec = login => ghRecord(login, 4, 1);
  const known = createStandingStore();
  earn(known, 'octo-dev');
  const k = badgeOf('octo-dev', rec('octo-dev'), known);
  assert.deepEqual([k.label, k.fill], [`GitBills standing: 2 verified merges ${MIDDOT} 0 scouted`, LIVE]);
  assert.equal(k.body, badgeOf('octo-dev', null, known).body);
  const lent = createStandingStore();
  lentScout(lent, 'new-scout');
  const l = badgeOf('new-scout', rec('new-scout'), lent);
  assert.deepEqual([l.label, l.fill], [`GitBills standing: 0 verified merges ${MIDDOT} 0 scouted`, LIVE]);
  const closed = createStandingStore();
  trippedWithoutRecords(closed, 'line-closed');
  const c = badgeOf('line-closed', rec('line-closed'), closed, T0 + DAY);
  assert.deepEqual([c.label, c.fill], [`GitBills standing: 0 verified merges ${MIDDOT} line closed`, CAUTION]);
  // On day 0, the badge both Markdown lines of the passport embed draws the record in green.
  const store = createStandingStore();
  for (const h of HOSTS) {
    for (const login of ['octo-dev', TM]) {
      const r = rec(login);
      const p = createStandingResponse({loginParam: login, query: 'format=json', store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0,
        githubPublicRecord: r}).payload;
      assert.equal(p.badge.markdown, standingBadgeMarkdown(login, h.origin));
      assert.equal(p.github_public_record.receipt_markdown.split('\n')[0], p.badge.markdown);
      const segment = /\/badge\/standing\/([^/)]+)\.svg\)/.exec(p.badge.markdown)?.[1];
      assert.equal(p.badge.svg_url, `${h.origin}/badge/standing/${segment}.svg`);
      const b = badgeOf(segment, r, store);
      assert.deepEqual([b.status, b.label, b.fill], [200, `GitBills standing: 4 external merges ${MIDDOT} 80% merged`, LIVE], `${h.name} ${segment}`);
    }
  }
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
function req(port, method, reqPath, {host = 'gitbills.com'} = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: {Host: host}}, res => {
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
function stubPilot() {
  return {s: {participants: {}, deals: {}, bills: {}, counters: {}, bonds: {}, endorsements: {}, tab_vouchers: {}, deep_audit_jobs: {}},
    generation: 1, mode: 'off', saves: 0, now: () => Date.now(), save() { this.saves++; }, byHandle: () => null, byPubkey: () => null};
}

test('W83 over HTTP: /contributors?user= is a 302 to the passport on both hosts, with and without the network, and reads nothing from GitHub', async () => {
  const calls = [];
  const github = async url => {
    calls.push(String(url));
    return new Response(JSON.stringify({message: 'Not Found'}), {status: 404, headers: {'content-type': 'application/json'}});
  };
  const offline = await startServer(createHandler({service: {}, mcp: {}, cfg: {fetchImpl: github}, publicDir: PUBLIC_DIR, pilotRoutes: null}));
  const routes = createPilotRoutes({pilot: stubPilot(), cfg: {pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 10_000,
    fetchImpl: github}});
  const network = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  try {
    for (const [name, {port}] of [['offline', offline], ['network', network]]) {
      const r = await req(port, 'GET', '/contributors?user=%40fitzss');
      assert.deepEqual([r.status, r.headers.location, r.headers['cache-control'], r.headers['referrer-policy'], r.headers['content-type'], r.raw.length],
        [302, '/contributors/fitzss', 'no-store', 'no-referrer', 'text/plain; charset=utf-8', 0], name);
      const vt = await req(port, 'GET', '/gitbills/contributors?user=fitzss', {host: 'valun.tech'});
      assert.deepEqual([vt.status, vt.headers.location], [302, '/gitbills/contributors/fitzss'], name);
      const tm = await req(port, 'GET', `/contributors?user=${TM}`);
      assert.deepEqual([tm.status, tm.headers.location], [302, `/contributors/${TM_PATH}`], name);
      for (const p of ['/contributors?user=%2F%2Fevil.com', '/contributors?user=https%3A%2F%2Fevil.com', '/contributors?user=..%2Fadmin', '/contributors?user=fitzss&page=2']) {
        const bad = await req(port, 'GET', p);
        assert.deepEqual([bad.status, bad.headers.location, bad.headers['cache-control']], [400, undefined, 'no-store'], `${name} ${p}`);
      }
      const json = await req(port, 'GET', '/contributors?user=fitzss&format=json');
      assert.deepEqual([json.status, json.json?.error], [400, 'invalid_query'], name);
      const directory = await req(port, 'GET', '/contributors?user=');
      assert.ok(directory.status === 200 && directory.text.includes('<form class="lookup-form" method="get" action="/contributors">'), name);
    }
    assert.equal(calls.length, 0, 'a lookup reads nothing from GitHub');
  } finally {
    await stopServer(offline.server);
    await stopServer(network.server);
  }
});

// ======================================================================================================================
// Hygiene
// ======================================================================================================================
test('W83 source hygiene: plain ASCII and no private word in the module and the standing tests, clean under the static rules; the module and this file under all three engines', () => {
  const asDiff = (file, text) => {
    const lines = text.split('\n');
    if (lines.at(-1) === '') lines.pop();
    return [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`, `@@ -0,0 +1,${lines.length} @@`,
      ...lines.map(l => `+${l}`)].join('\n') + '\n';
  };
  const files = ['lib/pilot/gitbills-standing.mjs', 'test/wave83-standing-viral.unit.test.mjs', 'test/wave80-scout-aval-and-standing.unit.test.mjs',
    'test/wave82-public-fetch-and-live-standing.unit.test.mjs'];
  for (const file of files) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.match(text, /^[\x09\x0a\x20-\x7e]*$/, `${file} is plain ASCII`);
    assert.equal(privateHit(text), null, file);
    const deep = runDeepStaticSignals(asDiff(file, text));
    assert.equal(deep.signal_count, 0, `${file}: ${JSON.stringify(deep.signals.map(s => s.rule))}`);
  }
  for (const file of files.slice(0, 2)) {
    const diff = asDiff(file, fs.readFileSync(path.join(ROOT, file), 'utf8'));
    const audit = auditPrDiff(diff);
    assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []], file);
    assert.equal(evaluatePrSlopGate({diff, title: 'feat(gitbills): day-0 standing, contributor lookup and plain-English copy'}).slop_detected, false, file);
  }
  // No forbidden word in this file; in the module, none outside the gate's own word list and its one doc example of a login.
  assert.ok(FORBIDDEN_RE.test(TM) && FORBIDDEN_RE.test(joined([['wal', 'let']])[0]) && !FORBIDDEN_RE.test('co-sign, Reviewer Share, Review Credit'));
  assert.doesNotMatch(fs.readFileSync(fileURLToPath(import.meta.url), 'utf8'), FORBIDDEN_RE);
  const moduleLines = fs.readFileSync(path.join(ROOT, 'lib/pilot/gitbills-standing.mjs'), 'utf8').split('\n');
  const outside = moduleLines.filter(line => !line.startsWith('const FORBIDDEN_RE = /') && !line.includes('a login like "'));
  assert.equal(moduleLines.length - outside.length, 2, 'the word list and the doc example');
  assert.doesNotMatch(outside.join('\n'), FORBIDDEN_RE);
});
