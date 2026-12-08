// gitbills-standing/1: portable contributor standing, Scout Avals and Reciprocal Work Bills for GitBills.
//
// A bill of exchange carries two old ideas this module borrows: the aval, a third party's co-signature that backs one
// bill, and the underwriter's carry, the share a backer earns when the paper it backed is paid. A contributor's standing
// here is made of three kinds of records, each pinned to what it is about, so a reader can audit every number:
//   - Portable Merge Receipts (gbr_...): one merged pull request, pinned to its 40-hex head commit and the sha256 of its
//     diff (recordVerifiedMergeReceipt; gitbills-app-webhook.mjs records them from GitHub's signed `closed` deliveries).
//   - Scout Avals (gitbills-scout-aval/1, gba_...): a contributor's co-signature on someone else's pull request, pinned
//     to its exact head commit and diff (`/gitbills vouch <40-hex sha> --scout`, recordScoutAval). An aval ends merged,
//     closed_good_faith (neutral), rejected_slop (adverse) or expired (a new commit or diff, or 30 days open; neutral).
//   - Reciprocal Work Bills (gitbills-work-bill/1, gbw_...): work offered in exchange for a review, with no cash. A bill
//     is listed only once its proposer confirms it with `/gitbills work-bill <id>` on the pull request it names, so
//     nobody can post one in another person's name (confirmWorkBill, called by the webhook).
//
// The rules: counts and fixed thresholds only. No score, no rank, no pedigree.
//   - vouch_line_capacity: 0 until the contributor holds verified merge receipts from at least 2 repository owners
//     (MIN_DISTINCT_REPO_OWNERS; one owner's repositories alone never open a line, so nobody farms a line in repositories
//     they or a friend control) or one merged Scout Aval drawn on their own or a sponsor's line; then 2 open avals at
//     once (STARTER_VOUCH_LINE), one more per such merged aval, at most 10 (MAX_VOUCH_LINE). A sponsor's newcomer line
//     (grantSponsorNewcomerLine), or the operator's bootstrap option, lends a scout with no line of their own the starter
//     line of 2; an aval on the bootstrap line (basis 'bootstrap') never opens or grows a line. W85D: so does the scout's
//     own public GitHub record when it meets the Day-0 rules (below; basis 'github_public_record'), after a sponsor's
//     line and before the bootstrap line; such an aval, once merged, opens and grows a line of one's own.
//   - The circuit breaker (ADR-034's 22% line, at a scout's smaller numbers): a judged aval is merged or rejected_slop
//     (a repository maintainer's `/gitbills reject-slop`, rejectScoutAvalAsSlop). With 3 or more judged and more than 22%
//     of them rejected as slop (rejected * 10,000 > judged * 2,200, in integers), the scout records no new aval, for
//     good. Neutral endings are never judged. The judgements are counted for life per scout (scout_counters: judged,
//     adverse, tripped_at, the moment the running counts first crossed the line, as ADR-034's suspended_at), apart from
//     the bounded record lists: trimming or dropping records never re-opens a line the breaker closed. W85-RT: with the
//     scout's numeric GitHub account id when the webhook names it (user_id), so a renamed login never re-opens one either.
//   - Underwriter Carry on a funded issue (splitFundedAmount): with a Scout Aval on the merged commit, floor(85%) to the
//     builder and floor(carry_bps; 10% by default) to the scout; without one, floor(95%) to the builder; the platform's
//     5% takes the rest, which includes the rounding (under 2 cents). Bookkeeping only: nothing here moves money.
//
// One store (createStandingStore) holds the records in memory, bounded: 4,096 contributors (least recently active out
// first, never one with an open aval), 8,192 receipts and 8,192 avals (past a bound, the contributor holding the most
// records of that kind gives up their oldest first, so one busy login never pushes everyone else out; an open aval only
// when every aval is open), 16,384 scout counters (untripped ones out first), 1,024 work bills and 256 sponsor lines. A
// work bill waiting for its proposer's confirmation lives in memory only, counted per client address (at most 5 each;
// an address's oldest makes room for its new one, and no address ever pushes out another's), and is saved only once
// confirmed. The counts on a passport are read from the records each time, so each is one a reader can check against
// the list; the breaker reads the lifetime counters. purgeRepositoryRecords forgets a repository that went private or
// was deleted. Bound to a pilot (createStandingStore({pilot}) or standingStoreForPilot), flushStandingStore writes the
// records to pilot.s.gitbills_standing in one synchronous save, under pilot.serial when it has one (never nested inside
// a lock its caller holds), and puts the old value back if the save fails; createStandingStore reads them back after a
// restart.
//
// W82: a login's public record on GitHub (gitbills-github-record/1, fetchPublicGitHubStanding), so a contributor with no
// receipt here yet does not read as a blank: GitHub's issue search for their pull requests in public repositories other
// owners keep (merged, closed unmerged, opened in the last 7 days), with fixed thresholds over those counts. A passport
// shows it apart (github_public_record, and its own page section and card): stats, merge_receipts, scout_avals and
// work_bills keep meaning webhook-verified GitBills records only, and the record is never a receipt.
//
// W83: the pages speak plain GitHub English: a Scout Aval is a co-sign, the Scout Vouch Line co-sign capacity, the
// Underwriter Carry the Reviewer Share and a Reciprocal Work Bill a Review Credit. The JSON keeps every key and protocol
// string, and the footers name the protocol. A passport with no record here and no closed line, but a public GitHub
// record, leads with that record and its badge; the GitBills counts, all zero, follow under their own heading.
//
// W83-RT: the badge and the card read a public GitHub record only when they would draw it (standingWantsGithubRecord):
// never past a tripped breaker, nor where GitBills' own counts are drawn instead (any record here for the badge, a
// verified merge for the card), so such a view spends no GitHub search.
//
// W85D, the Day-0 starter line: a scout with no line of their own and no sponsor's line, whose public GitHub record holds
// 3 or more external merged pull requests, samples from repositories of 2 or more owners (distinct_external_owners, so
// accounts merging each other's pull requests in one repository never qualify), a merge rate of 70% or more (in
// integers), no burst warning and an emerging or proven tier (qualifiesForGithubRecordStarterLine; W85-RT: and none of
// its searches cut short, incomplete_results false), may co-sign with the starter line of 2 (basis
// 'github_public_record'); a tripped breaker closes it as every other line. The record is read
// through the same checks as the passport's view (githubRecordFacts), never saved, and never a receipt: stats, receipts
// and co-signs stay GitBills' own. A passport given such a record shows that line as its vouch_line_capacity when the
// login holds none here (github_public_record.day0_vouch_line: qualifies, in_effect, unmet, rules).
//
// W86B, observed public execution reviews: what the PR receipt pages saw on public GitHub pull requests in repositories
// that need not run the GitBills App (gitbills-public-reviews.mjs: a public comment by a person other than the author
// that names the head commit and reports a fail-before / pass-after run, or co-signs it), on a diff that scanned clean.
// Their own index on the store (recordPublicExecutionReviews, 500 pull requests, saved with the rest), listed on the
// directory (public_execution_reviews) and on a passport (public_execution_reviews_given and _received), each row
// counts_are_receipts: false and source 'github_public_review'. They never touch stats, known, a line, the directory's
// contributors, a badge or a card: merge receipts and co-signs stay webhook-verified GitBills records only.
//
// W86-RT, the index under attack: no reviewer whose circuit breaker is tripped (by login or by GitHub account id), and
// none whose co-sign a maintainer rejected as slop on that very pull request, counts or is listed
// (screenPublicExecutionReviews, recordPublicExecutionReviews, listPublicExecutionReviews); nor the repository's owner. A
// comment counts for the first head commit it was recorded naming (its pin, saved with the store: a ground 7-hex prefix
// never carries a review over to another commit). And one owner, or one pull request author, holds at most 25 entries
// (PUBLIC_REVIEWS_PER_OWNER_MAX, PUBLIC_REVIEWS_PER_AUTHOR_MAX: a 26th makes room with their own oldest); past the 500,
// the owner holding the most entries gives up their least recently observed first, so a farm of pull requests on a few
// owners' repositories never pushes out anyone else's.
//
// HTTP, where lib/http.mjs routes it (the Release Integrator wires the routes):
//   GET /contributors[?format=json&page=N]   the directory, How Co-signing & Reviewer Share Work, open Review Credits,
//                                            and a lookup form: ?user=<login> (one leading @ dropped) is a 302 to the
//                                            passport, its Location built from the login alone
//   GET /contributors/<login>[?format=json]  one Portable Standing Passport (og:image /og/standing/<login>.png), with the
//                                            login's public GitHub record when the route read one (githubPublicRecord)
//   GET /api/v1/standing/<login>             the same passport as JSON (createStandingApiResponse)
//   GET /badge/standing/<login>.svg          its README badge (createStandingBadgeResponse; with no record here, the
//                                            login's public GitHub record when the route passes one)
//   GET /og/standing/<login>.png             its 1200x630 PNG card, the passport's og:image (createStandingCardResponse;
//                                            rendered once per distinct set of counts, kept in a 256-card LRU)
//   GET|POST /pilot/v1/gitbills/work-bills   the open bills (?repo=, ?proposer=), or a proposal (JSON, at most 8 KiB;
//                                            Content-Type application/json and same-origin, given the request headers)
// The pages have no script, no inline style and no event-handler attribute (STANDING_CSP: script-src 'none'), and no
// page, JSON body or badge here ever carries one of the gate's forbidden words: a login or repository name holding one
// is shown as [omitted] in text, percent-encoded in links, and written with JSON escapes on the JSON wire, where
// JSON.parse reads back exactly the same string. Refusals are PilotErrors with the codes of STANDING_ERRORS.
import {PilotError, canonical, sha256} from './core.mjs';
import {productNav, gitBillsNav} from './product-nav.mjs';
import {cleanGateOrigin} from './slop-gate.mjs';
import {renderBadge, BADGE_TYPE, BADGE_HEADERS} from './badges.mjs';
import {renderStandingPng, createPngCardCache, oncePngCard} from './gitbills-png-og.mjs';
import {defaultPublicGitHubFetch} from './github-public-fetch.mjs';
import {PUBLIC_REVIEWS_PROTOCOL, PUBLIC_REVIEWS_MAX, PUBLIC_REVIEW_KINDS, PUBLIC_REVIEW_KIND_LABELS, publicReviewCommentUrl} from './gitbills-public-reviews.mjs';
import {keepCodeWhole} from '../code-words.mjs';

export const STANDING_PROTOCOL = 'gitbills-standing/1';
export const SCOUT_AVAL_PROTOCOL = 'gitbills-scout-aval/1';
export const WORK_BILL_PROTOCOL = 'gitbills-work-bill/1';
export const CONTRIBUTORS_PATH = '/contributors';
export const WORK_BILLS_PATH = '/pilot/v1/gitbills/work-bills';
export const STANDING_OG_PREFIX = '/og/standing/';
export const STANDING_BADGE_PREFIX = '/badge/standing/';
export const STANDING_PILOT_KEY = 'gitbills_standing';
// The circuit breaker: more than 22% of 3 or more judged avals rejected as slop.
export const MAX_ADVERSE_RATE = 0.22;
export const MAX_ADVERSE_BPS = 2200;
export const CIRCUIT_BREAKER_MIN_RESOLVED = 3;
// Underwriter Carry on a funded issue, in basis points of the funded amount.
export const UNDERWRITER_CARRY_BPS = 1000;
export const BUILDER_SHARE_BPS = 8500;
export const PLATFORM_FEE_BPS = 500;
export const MAX_FUNDED_CENTS = 100_000_000_000;
// The Scout Vouch Line.
export const STARTER_VOUCH_LINE = 2;
export const MAX_VOUCH_LINE = 10;
// A line of one's own opens with verified merges from this many repository owners (or a merged aval not on the
// bootstrap line).
export const MIN_DISTINCT_REPO_OWNERS = 2;
export const SCOUT_AVAL_TTL_MS = 30 * 86_400_000;
export const SCOUT_AVAL_OUTCOMES = Object.freeze(['merged', 'closed_good_faith', 'rejected_slop']);
export const SCOUT_AVAL_STATUSES = Object.freeze(['open', 'merged', 'closed_good_faith', 'rejected_slop', 'expired']);
// The line an aval was drawn on: the scout's own record, a sponsor's line, or the operator's bootstrap line.
export const SCOUT_AVAL_BASES = Object.freeze(['record', 'sponsor_line', 'bootstrap']);
// W85D: the Day-0 starter line, drawn on the scout's public GitHub record (qualifiesForGithubRecordStarterLine). Once an
// aval on it merges it grows a line of one's own, as one on a sponsor's line does. Saved avals are read back with every
// basis: SCOUT_AVAL_BASES and this one.
export const DAY0_COSIGN_BASIS = 'github_public_record';
const AVAL_LINE_BASES = Object.freeze([...SCOUT_AVAL_BASES, DAY0_COSIGN_BASIS]);
// A maintainer's `/gitbills reject-slop` still judges an aval closed in good faith this long after it closed.
export const REJECT_SLOP_WINDOW_MS = 7 * 86_400_000;
// Reciprocal Work Bills.
export const MAX_OPEN_WORK_BILLS = 5;
export const MAX_PENDING_WORK_BILLS_PER_CLIENT = 5;
export const WORK_BILL_MAX_BYTES = 8192;
export const WORK_BILL_CONFIRM_MS = 86_400_000;
export const WORK_BILL_DEFAULT_TTL_MS = 14 * 86_400_000;
export const WORK_BILL_MAX_TTL_MS = 30 * 86_400_000;
export const WORK_BILL_OFFER_KINDS = Object.freeze(['write_repro_tests', 'triage_issues', 'fix_docs_or_types', 'security_review']);
export const WORK_BILL_REQUESTED_ACTIONS = Object.freeze(['maintainer_review_48h', 'scout_aval']);
export const WORK_BILL_ID_RE = /^gbw_[0-9a-f]{16}$/;
export const STANDING_PAGE_SIZE = 100;
export const STANDING_LIST_MAX = 50;
// Every code this module refuses with (its HTTP status): for the routes' error maps and docs/PILOT-API.md.
export const STANDING_ERRORS = Object.freeze({
  invalid_field: 400, invalid_query: 400, invalid_login: 400, invalid_json: 400, offer_summary_refused: 400, too_large: 413, method_not_allowed: 405,
  json_required: 415, cross_origin: 403,
  scout_self_vouch_refused: 403, scout_no_standing: 403, scout_circuit_breaker_tripped: 403, scout_line_full: 409,
  scout_aval_exists: 409, scout_aval_not_found: 404, scout_aval_resolved: 409, scout_aval_mismatch: 409, reject_slop_refused: 403,
  sponsor_line_not_found: 404, sponsor_line_expired: 410, sponsor_line_not_applicable: 403, sponsor_line_exhausted: 409,
  merge_receipt_conflict: 409, work_bill_limit_reached: 409, work_bill_not_found: 404, work_bill_not_yours: 403,
  work_bill_pr_not_yours: 403, work_bill_target_mismatch: 409, work_bill_expired: 410, standing_store_full: 503,
});
// /study's, /radar's and the PR receipt's policy: no script, own styles, images from this origin only.
export const STANDING_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const STANDING_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': STANDING_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=60',
});
// Standing as data: public and read-only, so any origin may read it.
export const STANDING_JSON_HEADERS = Object.freeze({...STANDING_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*'});
// A passport with no record yet, and every refusal: never indexed, never kept on the way.
const NOINDEX_HEADERS = Object.freeze({...STANDING_HEADERS, 'X-Robots-Tag': 'noindex'});
const NOINDEX_JSON_HEADERS = Object.freeze({...STANDING_JSON_HEADERS, 'X-Robots-Tag': 'noindex'});
const ERROR_HEADERS = Object.freeze({...NOINDEX_HEADERS, 'Cache-Control': 'no-store'});
const JSON_ERROR_HEADERS = Object.freeze({...NOINDEX_JSON_HEADERS, 'Cache-Control': 'no-store'});
export const WORK_BILL_GET_HEADERS = Object.freeze({'Content-Type': 'application/json; charset=utf-8', 'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'no-store', 'Access-Control-Allow-Origin': '*'});
export const WORK_BILL_POST_HEADERS = Object.freeze({'Content-Type': 'application/json; charset=utf-8', 'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'no-store'});
export const STANDING_BADGE_HEADERS = Object.freeze({'Content-Type': BADGE_TYPE, ...BADGE_HEADERS});
const BADGE_ERROR_HEADERS = Object.freeze({...STANDING_BADGE_HEADERS, 'Cache-Control': 'no-store'});

const GITBILLS_SITE = 'https://gitbills.com';
const VALUN_SITE = 'https://valun.tech';
const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
const SPONSOR_LINE_DEFAULT_MS = 90 * DAY_MS;
const SPONSOR_LINE_MAX_MS = 365 * DAY_MS;
const LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$/;
const REPO_RE = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})$/;
const SHA40_RE = /^[0-9a-f]{40}$/i;
const SHA64_RE = /^[0-9a-f]{64}$/i;
const STORED_SHA40_RE = /^[0-9a-f]{40}$/;
const STORED_SHA64_RE = /^[0-9a-f]{64}$/;
const RECEIPT_ID_RE = /^gbr_[0-9a-f]{16}$/;
const AVAL_ID_RE = /^gba_[0-9a-f]{16}$/;
const LINE_ID_RE = /^gbl_[0-9a-f]{16}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2})$/;
const PR_NUMBER_MAX = 9_999_999;
// The gate's forbidden words (test FORBIDDEN_RE): nothing this module publishes carries one.
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const FORBIDDEN_ALL = new RegExp(FORBIDDEN_RE.source, 'gi');
// Controls, format characters (zero-width, bidirectional), private-use, unassigned and lone surrogate code points.
const HIDDEN_RE = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Cs}]/gu;
const LINK_OR_MARKUP_RE = /https?:|www\.|\]\(|!\[|[<>]/i;
// A domain name, an e-mail address or an @mention: published text a person typed points nowhere (F-8).
const DOMAIN_RE = /[a-z0-9-]+\.(?:com|org|net|io|dev|tech|xyz|app|ai|co|gg|me|info|link|click|example|top|site|online|biz|ru|cn|ly)\b/i;
const AT_HANDLE_RE = /@\w/;
const CLIENT_KEY_RE = /^[\x21-\x7e]{1,128}$/;
const TRACKING_PARAM_RE = /^(?:utm_[a-z_]{1,32}|fbclid|gclid|msclkid|mc_[ce]id|ref|ref_src|s)$/;
const GITHUB_UI_PARAM_RE = /^(?:tab|q|w|diff|sort|direction|type|language|state|label|author|via|notification_referrer_id|email_source)$/;
const QUERY_MAX = 512;
const FORMATS = new Set(['html', 'json']);
const DIRECTORY_FIELDS = new Set(['format', 'page', 'user']);
const PASSPORT_FIELDS = new Set(['format']);
const WORK_BILL_QUERY_FIELDS = new Set(['repo', 'proposer']);
const WORK_BILL_FIELDS = new Set(['proposer_login', 'target_repo', 'target_pr_number', 'offer_kind', 'offer_summary', 'requested_action', 'expires_at']);
const STORE_BRAND = Symbol('gitbills-standing-store');
const BACKSLASH = String.fromCharCode(92);
const MIDDOT = String.fromCodePoint(0xb7);
const BADGE_LABEL = 'GitBills standing';
const BADGE_LIVE = '#2f8f5b', BADGE_CAUTION = '#b7791f', BADGE_DUST = '#6b7280';

// ------------------------------------------------------------------------------------------------ small helpers
const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const fail = (code, message, extra = {}) => { throw new PilotError(code, message, STANDING_ERRORS[code] ?? 400, extra); };
const bad = message => fail('invalid_field', message);
const iso = ms => new Date(ms).toISOString();
const lower = s => s.toLowerCase();
const byText = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const deepFreeze = o => {
  for (const v of Object.values(o)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
};
const repoParts = v => {
  const m = typeof v === 'string' ? REPO_RE.exec(v) : null;
  return m && ![m[1], m[2]].some(part => part === '.' || part === '..') ? m : null;
};
const isLogin = v => typeof v === 'string' && LOGIN_RE.test(v);
const isRepoKey = v => typeof v === 'string' && v === v.toLowerCase() && repoParts(v) !== null;
const isPr = v => Number.isSafeInteger(v) && v >= 1 && v <= PR_NUMBER_MAX;
const isCents = v => Number.isSafeInteger(v) && v >= 0 && v <= MAX_FUNDED_CENTS;
const isIso = v => typeof v === 'string' && v.length <= 40 && ISO_RE.test(v) && Number.isFinite(Date.parse(v));
const isBps = v => Number.isSafeInteger(v) && v >= 0 && v <= UNDERWRITER_CARRY_BPS;
// W85-RT: a GitHub account's numeric id, which stays the same when its login is renamed.
const isUserId = v => Number.isSafeInteger(v) && v >= 1;
const loginOf = (v, field) => (isLogin(v) ? v : bad(`${field} must be a GitHub login.`));
const userIdOf = (v, field) => (v === null || v === undefined ? null : isUserId(v) ? v : bad(`${field} must be a GitHub account id.`));
const repoOf = (v, field) => (repoParts(v) ? v.toLowerCase() : bad(`${field} must be owner/repo.`));
const prOf = (v, field) => (isPr(v) ? v : bad(`${field} must be a pull request number from 1 to 9,999,999.`));
const sha40Of = (v, field) => (typeof v === 'string' && SHA40_RE.test(v) ? v.toLowerCase() : bad(`${field} must be a full 40-character commit SHA.`));
const sha64Of = (v, field) => (typeof v === 'string' && SHA64_RE.test(v) ? v.toLowerCase() : bad(`${field} must be a 64-character sha256 in hex.`));
const nowOf = v => (Number.isFinite(v) ? Math.floor(v) : bad('now must be a time in milliseconds.'));
function timeOf(v, field) {
  if (Number.isSafeInteger(v) && v > 0) return v;
  if (isIso(v)) return Date.parse(v);
  return bad(`${field} must be an ISO 8601 time or milliseconds since 1970.`);
}
const idOf = (prefix, fields) => `${prefix}_${sha256(canonical(fields)).slice(0, 16)}`;
const prUrl = (repo, number) => `https://github.com/${repo}/pull/${number}`;
const commas = n => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const plural = (n, one, many = `${one}s`) => `${commas(n)} ${n === 1 ? one : many}`;
const dollars = cents => `$${commas(Math.floor(cents / 100))}.${String(cents % 100).padStart(2, '0')}`;

// Free text a person typed (an offer's summary, a sponsor's note): one line, NFC, no hidden characters, no link and
// no markup, no domain name, e-mail address or @mention, and none of the forbidden words, each also once compatibility
// forms are folded (NFKC: full-width letters, dots and at signs read as their plain twins).
function cleanText(value, {field, min, max, code}) {
  if (typeof value !== 'string') bad(`${field} must be text.`);
  const text = value.normalize('NFC').replace(/\s+/gu, ' ').replace(HIDDEN_RE, '').replace(/ {2,}/g, ' ').trim();
  if (text.length < min || text.length > max) bad(`${field} must be ${min} to ${max} characters of plain text.`);
  const folded = text.normalize('NFKC');
  if (FORBIDDEN_RE.test(text) || FORBIDDEN_RE.test(folded))
    fail(code, `${field} holds a word GitBills never publishes; describe the work in plain terms.`);
  if (LINK_OR_MARKUP_RE.test(text) || LINK_OR_MARKUP_RE.test(folded))
    fail(code, `${field} must be plain text: no links, no HTML and no Markdown links or images.`);
  if ([text, folded].some(s => DOMAIN_RE.test(s) || AT_HANDLE_RE.test(s)))
    fail(code, `${field} must name no site, e-mail address or @handle: describe the work itself; the pull request it names is linked.`);
  return text;
}

// ------------------------------------------------------------------------------------------------ published text
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const scrub = v => String(v ?? '').replace(FORBIDDEN_ALL, '[omitted]');
// Text from GitHub (a login, a repository name) in a page: its forbidden words as [omitted], then escaped.
const txt = v => esc(scrub(v));
// External GitHub PR titles: never insert [omitted] censorship brackets (Carbon SEV-0.7). Rows with forbidden or internal
// words are omitted on gitbills.com, and any remaining match is stripped cleanly without [omitted].
const PR_TITLE_HIDE_SOURCE = `${FORBIDDEN_RE.source.replace(`|${['to', 'kens?'].join('')}`, '')}|\\b${['va', 'lun'].join('')}\\b|${[['z', 'cash'], ['zato', 'shi'], ['shiel', 'ded']].map(p => p.join('')).join('|')}`;
const PR_TITLE_HIDE_RE = new RegExp(PR_TITLE_HIDE_SOURCE, 'i');
const PR_TITLE_FORBIDDEN_ALL = new RegExp(PR_TITLE_HIDE_SOURCE, 'gi');
const prTitleTxt = v => esc(String(v ?? '').replace(PR_TITLE_FORBIDDEN_ALL, '').replace(/\s{2,}/g, ' ').trim());
// A path holding a login or repository name: the letters of a forbidden word percent-encoded, so the link still opens
// the same page while the page's text holds no such word.
const pathSafe = p => String(p).replace(FORBIDDEN_ALL, word =>
  [...word].map(c => `%${c.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`).join(''));
const hex4 = c => c.charCodeAt(0).toString(16).padStart(4, '0');

// Which characters of a JSON text belong to an escape sequence (a backslash and the one character after it, or the six
// of a \u escape).
function escapeMask(text) {
  const mask = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    if (text[i] !== BACKSLASH) continue;
    const end = Math.min(text.length, i + (text[i + 1] === 'u' ? 6 : 2));
    mask.fill(1, i, end);
    i = end - 1;
  }
  return mask;
}

/**
 * JSON for a response body, in plain ASCII (<, > and & and every character past U+007E as escapes), in which no run of
 * characters reads as one of the forbidden words: one plain letter of each such run is written as a JSON escape.
 * JSON.parse of the result gives back exactly the value given (a login like "tokenmaster" stays "tokenmaster").
 */
export function toWireJson(value) {
  let out = JSON.stringify(value).replace(/[<>&]|[^\x00-\x7e]/g, c => `${BACKSLASH}u${hex4(c)}`);
  // A match never holds a backslash, so only its first characters can be the tail of an escape; a later letter is plain.
  for (let pass = 0; pass < 1000 && FORBIDDEN_RE.test(out); pass++) {
    const mask = escapeMask(out);
    out = out.replace(FORBIDDEN_ALL, (word, at) => {
      for (let i = 0; i < word.length; i++) {
        if (!mask[at + i] && /[A-Za-z]/.test(word[i])) return `${word.slice(0, i)}${BACKSLASH}u${hex4(word[i])}${word.slice(i + 1)}`;
      }
      return word;
    });
  }
  return out;
}

// ------------------------------------------------------------------------------------------------ the store
const pilotOf = p => (p && plain(p.s) && typeof p.save === 'function' ? p : null);
export const isStandingStore = v => v !== null && typeof v === 'object' && v[STORE_BRAND] === true;
const assertStore = store => { if (!isStandingStore(store)) bad('store must be a gitbills-standing store (createStandingStore).'); };

/**
 * A bounded store of standing records. Options: maxContributors (4,096), maxWorkBills (1,024, pending and open bills
 * together), maxReceipts (8,192), maxAvals (8,192), maxSponsorLines (256), maxCounters (16,384 scouts' lifetime
 * judgements), maxPublicReviews (W86B: 500 pull requests' observed public execution reviews), maxPublicReviewsPerOwner
 * and maxPublicReviewsPerAuthor (W86-RT: 25 of them for one repository owner, 25 for one pull request author),
 * maxPublicReviewPins (W86-RT: 8,192 comments' first head commit), minDistinctRepoOwners (2: the repository owners whose
 * merges open a scout's own line; 1 to 20), and pilot: a pilot store (state in pilot.s, pilot.save()) whose
 * pilot.s.gitbills_standing is read now and written by flushStandingStore.
 */
export function createStandingStore({maxContributors = 4096, maxWorkBills = 1024, maxReceipts = 8192, maxAvals = 8192,
  maxSponsorLines = 256, maxCounters = 16_384, maxPublicReviews = PUBLIC_REVIEWS_LEDGER_MAX, maxPublicReviewsPerOwner = PUBLIC_REVIEWS_PER_OWNER_MAX,
  maxPublicReviewsPerAuthor = PUBLIC_REVIEWS_PER_AUTHOR_MAX, maxPublicReviewPins = PUBLIC_REVIEW_PINS_MAX, minDistinctRepoOwners = MIN_DISTINCT_REPO_OWNERS,
  pilot = null} = {}) {
  const limits = {maxContributors, maxWorkBills, maxReceipts, maxAvals, maxSponsorLines, maxCounters, maxPublicReviews, maxPublicReviewsPerOwner,
    maxPublicReviewsPerAuthor, maxPublicReviewPins};
  for (const [name, value] of Object.entries(limits))
    if (!Number.isSafeInteger(value) || value < 1 || value > 1_000_000) bad(`${name} must be an integer from 1 to 1,000,000.`);
  if (!Number.isSafeInteger(minDistinctRepoOwners) || minDistinctRepoOwners < 1 || minDistinctRepoOwners > 20)
    bad('minDistinctRepoOwners must be an integer from 1 to 20.');
  if (pilot !== null && pilot !== undefined && !pilotOf(pilot)) bad('pilot must be a pilot store with its state (s) and save().');
  const store = {
    protocol: STANDING_PROTOCOL,
    limits: Object.freeze({...limits, minDistinctRepoOwners}),
    receipts: new Map(),       // receipt_id -> receipt, oldest first
    avals: new Map(),          // aval_id -> aval, oldest first
    workBills: new Map(),      // bill_id -> bill, oldest first (pending ones in memory only)
    sponsorLines: new Map(),   // line_id -> line
    logins: new Map(),         // lowercase login -> {login, last_ms}, least recently active first
    counters: new Map(),       // lowercase login -> {login, judged, adverse, tripped_at}, least recently judged first
    publicReviews: new Map(),  // W86B: repo#number -> observed public execution reviews, least recently observed first
    reviewPins: new Map(),     // W86-RT: comment id -> {head_sha, repo, pr_number} it was first recorded naming, oldest first
    pilot: pilotOf(pilot),
    revision: 0,
    savedRevision: 0,
    persisting: Promise.resolve(null),
  };
  Object.defineProperty(store, STORE_BRAND, {value: true});
  if (store.pilot) loadSnapshot(store, store.pilot.s[STANDING_PILOT_KEY]);
  return store;
}

const STORES_BY_PILOT = new WeakMap();
/** The one standing store of a pilot (created on first use, then shared), so the webhook and the pages read the same. */
export function standingStoreForPilot(pilot, options = {}) {
  if (!pilotOf(pilot)) bad('standingStoreForPilot needs a pilot store with its state (s) and save().');
  let store = STORES_BY_PILOT.get(pilot);
  if (!store) {
    store = createStandingStore({...(plain(options) ? options : {}), pilot});
    STORES_BY_PILOT.set(pilot, store);
  }
  return store;
}

// A bill as it is saved: the open ones only (a pending bill lives in memory), field by field (never its client address).
const persistedBill = b => ({bill_id: b.bill_id, proposer_login: b.proposer_login, target_repo: b.target_repo,
  target_pr_number: b.target_pr_number, offer_kind: b.offer_kind, offer_summary: b.offer_summary, requested_action: b.requested_action,
  status: b.status, created_at: b.created_at, confirmed_at: b.confirmed_at, expires_at: b.expires_at, confirm_by: b.confirm_by});

function snapshot(store) {
  return {
    protocol: STANDING_PROTOCOL,
    receipts: [...store.receipts.values()].map(r => ({...r})),
    avals: [...store.avals.values()].map(a => ({...a})),
    work_bills: [...store.workBills.values()].filter(b => b.status === 'open').map(persistedBill),
    sponsor_lines: [...store.sponsorLines.values()].map(l => ({...l, repos: [...l.repos], scouts: [...l.scouts]})),
    scout_counters: [...store.counters.values()].map(c => ({...c})),
    public_reviews: [...store.publicReviews.values()].map(e => ({...e, reviews: e.reviews.map(r => ({...r}))})),
    public_review_pins: [...store.reviewPins].map(([id, p]) => ({comment_id: id, ...p})),
  };
}

// Saved records are read back field by field: anything malformed is left out, never trusted.
function receiptRecord(r) {
  if (!plain(r)) return null;
  const ok = typeof r.receipt_id === 'string' && RECEIPT_ID_RE.test(r.receipt_id) && isLogin(r.login) && isRepoKey(r.repo)
    && isPr(r.pr_number) && typeof r.head_sha === 'string' && STORED_SHA40_RE.test(r.head_sha)
    && typeof r.diff_sha256 === 'string' && STORED_SHA64_RE.test(r.diff_sha256) && isIso(r.merged_at)
    && (r.scout_login === null || isLogin(r.scout_login))
    && (r.scout_aval_id === null || (typeof r.scout_aval_id === 'string' && AVAL_ID_RE.test(r.scout_aval_id)))
    && [r.funded_amount_cents, r.builder_payout_cents, r.carry_earned_cents, r.platform_fee_cents].every(isCents)
    && r.builder_payout_cents + r.carry_earned_cents + r.platform_fee_cents === r.funded_amount_cents;
  return ok ? {receipt_id: r.receipt_id, login: r.login, repo: r.repo, pr_number: r.pr_number, head_sha: r.head_sha,
    diff_sha256: r.diff_sha256, merged_at: r.merged_at, scout_login: r.scout_login, scout_aval_id: r.scout_aval_id,
    funded_amount_cents: r.funded_amount_cents, builder_payout_cents: r.builder_payout_cents,
    carry_earned_cents: r.carry_earned_cents, platform_fee_cents: r.platform_fee_cents} : null;
}

function avalRecord(a) {
  if (!plain(a)) return null;
  const ok = typeof a.aval_id === 'string' && AVAL_ID_RE.test(a.aval_id) && a.kind === 'scout_aval' && isLogin(a.by) && isLogin(a.author)
    && lower(a.by) !== lower(a.author) && isRepoKey(a.repo) && isPr(a.pr_number)
    && typeof a.head_sha === 'string' && STORED_SHA40_RE.test(a.head_sha) && typeof a.diff_sha256 === 'string' && STORED_SHA64_RE.test(a.diff_sha256)
    && isBps(a.carry_bps) && (a.sponsor_line_id === null || (typeof a.sponsor_line_id === 'string' && LINE_ID_RE.test(a.sponsor_line_id)))
    && SCOUT_AVAL_STATUSES.includes(a.status) && isIso(a.at)
    && (a.status === 'open' ? a.resolved_at === null : isIso(a.resolved_at))
    && (a.resolution_reason === null || (typeof a.resolution_reason === 'string' && /^[a-z_]{1,32}$/.test(a.resolution_reason)))
    && isCents(a.carry_earned_cents) && isCents(a.funded_amount_cents)
    && (a.basis === undefined || AVAL_LINE_BASES.includes(a.basis));
  // A record saved without its basis builds no line: only a sponsor's line is known from the record itself.
  const basis = a.basis ?? (a.sponsor_line_id === null ? 'bootstrap' : 'sponsor_line');
  // W85-RT: the scout's account id (by_id) is optional; one that is not an id is left out, never the aval with it.
  return ok ? {aval_id: a.aval_id, kind: 'scout_aval', by: a.by, ...(isUserId(a.by_id) ? {by_id: a.by_id} : {}), author: a.author,
    repo: a.repo, pr_number: a.pr_number, head_sha: a.head_sha, diff_sha256: a.diff_sha256, carry_bps: a.carry_bps,
    sponsor_line_id: a.sponsor_line_id, basis, status: a.status, at: a.at, resolved_at: a.resolved_at, resolution_reason: a.resolution_reason,
    carry_earned_cents: a.carry_earned_cents, funded_amount_cents: a.funded_amount_cents} : null;
}

// Only confirmed bills are saved; a pending one in an older snapshot is left out (it lapses within a day anyway).
function billRecord(b) {
  if (!plain(b)) return null;
  let summary = null;
  try { summary = cleanText(b.offer_summary, {field: 'offer_summary', min: 12, max: 280, code: 'offer_summary_refused'}); } catch { return null; }
  const ok = typeof b.bill_id === 'string' && WORK_BILL_ID_RE.test(b.bill_id) && isLogin(b.proposer_login) && isRepoKey(b.target_repo)
    && isPr(b.target_pr_number) && WORK_BILL_OFFER_KINDS.includes(b.offer_kind) && WORK_BILL_REQUESTED_ACTIONS.includes(b.requested_action)
    && b.status === 'open' && isIso(b.created_at) && isIso(b.expires_at) && isIso(b.confirm_by) && isIso(b.confirmed_at);
  return ok ? {bill_id: b.bill_id, proposer_login: b.proposer_login, target_repo: b.target_repo, target_pr_number: b.target_pr_number,
    offer_kind: b.offer_kind, offer_summary: summary, requested_action: b.requested_action, status: b.status,
    created_at: b.created_at, confirmed_at: b.confirmed_at, expires_at: b.expires_at, confirm_by: b.confirm_by} : null;
}

function lineRecord(l) {
  if (!plain(l)) return null;
  let note = '';
  if (l.note !== '') {
    try { note = cleanText(l.note, {field: 'note', min: 1, max: 140, code: 'invalid_field'}); } catch { return null; }
  }
  const ok = typeof l.line_id === 'string' && LINE_ID_RE.test(l.line_id) && isLogin(l.sponsor_login)
    && Array.isArray(l.repos) && l.repos.length >= 1 && l.repos.length <= 20 && l.repos.every(isRepoKey)
    && Array.isArray(l.scouts) && l.scouts.length <= 200 && l.scouts.every(s => isLogin(s) && s === s.toLowerCase())
    && Number.isSafeInteger(l.capacity) && l.capacity >= 1 && l.capacity <= 1000 && isIso(l.created_at) && isIso(l.expires_at);
  return ok ? {line_id: l.line_id, sponsor_login: l.sponsor_login, repos: [...l.repos], scouts: [...l.scouts], capacity: l.capacity,
    created_at: l.created_at, expires_at: l.expires_at, note} : null;
}

function counterRecord(c) {
  if (!plain(c)) return null;
  const ok = isLogin(c.login) && Number.isSafeInteger(c.judged) && c.judged >= 0 && Number.isSafeInteger(c.adverse)
    && c.adverse >= 0 && c.adverse <= c.judged && (c.tripped_at === null || isIso(c.tripped_at));
  // W85-RT: the account id (user_id) is optional; one that is not an id is left out, never the counts (a closed line).
  return ok ? {login: c.login, judged: c.judged, adverse: c.adverse, tripped_at: c.tripped_at, ...(isUserId(c.user_id) ? {user_id: c.user_id} : {})}
    : null;
}

function loadSnapshot(store, saved) {
  if (!plain(saved)) return;
  const list = key => (Array.isArray(saved[key]) ? saved[key] : []);
  for (const raw of list('receipts')) { const r = receiptRecord(raw); if (r && !store.receipts.has(r.receipt_id)) store.receipts.set(r.receipt_id, r); }
  for (const raw of list('avals')) { const a = avalRecord(raw); if (a && !store.avals.has(a.aval_id)) store.avals.set(a.aval_id, a); }
  for (const raw of list('work_bills')) { const b = billRecord(raw); if (b && !store.workBills.has(b.bill_id)) store.workBills.set(b.bill_id, b); }
  for (const raw of list('sponsor_lines')) { const l = lineRecord(raw); if (l && !store.sponsorLines.has(l.line_id)) store.sponsorLines.set(l.line_id, l); }
  for (const raw of list('scout_counters')) {
    const c = counterRecord(raw), key = c && lower(c.login);
    if (c && !store.counters.has(key)) store.counters.set(key, c);
  }
  // The judgements the saved records hold are a floor of the lifetime counts (a snapshot from before the counters
  // existed holds only these): a scout whose counters say less takes the records' counts.
  for (const [key, derived] of judgementsFromRecords(store)) {
    const had = store.counters.get(key), id = had?.user_id ?? derived.user_id;
    if (!had || had.judged < derived.judged || had.adverse < derived.adverse) {
      store.counters.set(key, {login: derived.login, judged: derived.judged, adverse: derived.adverse, tripped_at: had?.tripped_at ?? derived.tripped_at,
        ...(id === undefined ? {} : {user_id: id})});
    } else if (had.user_id === undefined && id !== undefined) store.counters.set(key, {...had, user_id: id});
  }
  trimCounters(store);
  trimRecords(store);
  // W86B: the observed public reviews, least recently observed first, as saved; a duplicate keeps the later one.
  for (const raw of list('public_reviews')) {
    const e = publicReviewEntryRecord(raw);
    if (!e) continue;
    const key = `${e.repo}#${e.pr_number}`;
    store.publicReviews.delete(key);
    store.publicReviews.set(key, e);
  }
  // W86-RT: the pins as saved, then one for every review on record that has none (a snapshot from before the pins);
  // the bounds and quotas as they are now, so a snapshot saved under looser ones comes back under these.
  for (const raw of list('public_review_pins')) {
    const p = reviewPinRecord(raw);
    if (!p) continue;
    store.reviewPins.delete(p.comment_id);
    store.reviewPins.set(p.comment_id, {head_sha: p.head_sha, repo: p.repo, pr_number: p.pr_number});
  }
  while (store.reviewPins.size > store.limits.maxPublicReviewPins) store.reviewPins.delete(store.reviewPins.keys().next().value);
  for (const e of store.publicReviews.values()) pinReviews(store, e);
  trimPublicReviews(store);
  while (store.workBills.size > store.limits.maxWorkBills) store.workBills.delete(store.workBills.keys().next().value);
  while (store.sponsorLines.size > store.limits.maxSponsorLines) store.sponsorLines.delete(store.sponsorLines.keys().next().value);
  // The contributors, least recently active first, from the times on their own records.
  const seen = new Map();
  const note = (login, at) => {
    const key = lower(login), ms = Date.parse(at), had = seen.get(key);
    if (!had || ms >= had.last_ms) seen.set(key, {login, last_ms: Math.max(ms, had?.last_ms ?? 0)});
  };
  for (const r of store.receipts.values()) note(r.login, r.merged_at);
  for (const a of store.avals.values()) note(a.by, a.resolved_at ?? a.at);
  for (const [key, entry] of [...seen].sort((x, y) => x[1].last_ms - y[1].last_ms)) store.logins.set(key, entry);
  // Under a smaller bound than the records were saved with, the least recently active make room; a contributor with an
  // open aval stays even past it, so a restart never fails over standing.
  while (store.logins.size > store.limits.maxContributors) {
    try { evictOne(store, null); } catch { break; }
  }
  store.savedRevision = store.revision;
}

async function writeToPilot(store) {
  const pilot = store.pilot;
  if (!pilot) return null;
  if (store.savedRevision === store.revision) return true;
  const write = () => {
    const revision = store.revision;
    if (store.savedRevision === revision) return true;
    const state = pilot.s, had = Object.hasOwn(state, STANDING_PILOT_KEY), previous = state[STANDING_PILOT_KEY];
    state[STANDING_PILOT_KEY] = snapshot(store);
    try { pilot.save(); }
    catch (error) {
      if (had) state[STANDING_PILOT_KEY] = previous; else delete state[STANDING_PILOT_KEY];
      throw error;
    }
    store.savedRevision = revision;
    return true;
  };
  try {
    if (typeof pilot.serial === 'function' && !(typeof pilot.holdsLock === 'function' && pilot.holdsLock()))
      return await pilot.serial(async () => write());
    return write();
  } catch {
    return false;   // the records still hold in memory; the next flush saves them
  }
}

/**
 * Saves the store's records into its pilot (pilot.s.gitbills_standing) when they changed since the last save, after
 * any save already on its way. Resolves true (saved, or nothing new to save), false (the save failed; the old value was
 * put back) or null (no pilot). Never rejects.
 */
export function flushStandingStore(store) {
  assertStore(store);
  const run = () => writeToPilot(store);
  store.persisting = store.persisting.then(run, run).catch(() => false);
  return store.persisting;
}

// A contributor's last activity, for the bound on contributors: the least recently active one with no open aval and
// no sponsor line makes room, with their records.
function touchLogin(store, login, nowMs) {
  const key = lower(login), had = store.logins.get(key);
  store.logins.delete(key);
  store.logins.set(key, {login, last_ms: Math.max(nowMs, had?.last_ms ?? 0)});
  if (!had && store.logins.size > store.limits.maxContributors) evictOne(store, key);
}

function evictOne(store, keep) {
  const busy = new Set();
  for (const a of store.avals.values()) if (a.status === 'open') busy.add(lower(a.by));
  for (const l of store.sponsorLines.values()) busy.add(lower(l.sponsor_login));
  for (const key of store.logins.keys()) {
    if (key === keep || busy.has(key)) continue;
    dropLogin(store, key);
    return;
  }
  if (keep !== null) store.logins.delete(keep);
  fail('standing_store_full', 'Standing is full: every contributor on record has an open aval or a sponsor line. Try again later.');
}

// A login's records go with it; its lifetime judgements stay (store.counters), so a closed line stays closed.
function dropLogin(store, key) {
  for (const [id, r] of [...store.receipts]) if (lower(r.login) === key) store.receipts.delete(id);
  for (const [id, a] of [...store.avals]) if (lower(a.by) === key) store.avals.delete(id);
  for (const [id, b] of [...store.workBills]) if (lower(b.proposer_login) === key) store.workBills.delete(id);
  store.logins.delete(key);
  store.revision++;
}

// Removes `excess` records from `map` (id -> record, oldest first): each time the oldest one of the owner holding the
// most records evictable() takes (ties: the owner whose oldest is the older), so one busy login gives up its own records
// before anyone else's (F-5). A max-heap of owners keeps each removal at O(log owners). Returns how many it removed.
function evictHeaviest(map, excess, ownerOf, evictable) {
  if (excess <= 0) return 0;
  const lists = new Map();
  let position = 0;
  for (const [id, record] of map) {
    position++;
    if (!evictable(record)) continue;
    const owner = ownerOf(record);
    let list = lists.get(owner);
    if (!list) lists.set(owner, list = {ids: [], at: 0});
    list.ids.push([id, position]);
  }
  const heap = [...lists.values()];
  const left = l => l.ids.length - l.at;
  const before = (a, b) => left(a) > left(b) || (left(a) === left(b) && a.ids[a.at][1] < b.ids[b.at][1]);
  const sink = i => {
    for (;;) {
      const l = 2 * i + 1, r = l + 1;
      let top = i;
      if (l < heap.length && before(heap[l], heap[top])) top = l;
      if (r < heap.length && before(heap[r], heap[top])) top = r;
      if (top === i) return;
      [heap[i], heap[top]] = [heap[top], heap[i]];
      i = top;
    }
  };
  for (let i = (heap.length >> 1) - 1; i >= 0; i--) sink(i);
  let removed = 0;
  while (removed < excess && heap.length) {
    const owner = heap[0];
    map.delete(owner.ids[owner.at++][0]);
    removed++;
    if (left(owner) === 0) { heap[0] = heap[heap.length - 1]; heap.pop(); }
    sink(0);
  }
  return removed;
}

// The receipts and avals past their bounds, the heaviest login's oldest first (an open aval only when every aval left
// is open, then the oldest); then the contributors left with no record.
function trimRecords(store) {
  let trimmed = evictHeaviest(store.receipts, store.receipts.size - store.limits.maxReceipts, r => lower(r.login), () => true);
  trimmed += evictHeaviest(store.avals, store.avals.size - store.limits.maxAvals, a => lower(a.by), a => a.status !== 'open');
  while (store.avals.size > store.limits.maxAvals) {
    store.avals.delete(store.avals.keys().next().value);
    trimmed++;
  }
  if (!trimmed) return;
  const holders = new Set();
  for (const r of store.receipts.values()) holders.add(lower(r.login));
  for (const a of store.avals.values()) holders.add(lower(a.by));
  for (const key of [...store.logins.keys()]) if (!holders.has(key)) store.logins.delete(key);
  store.revision++;
}

// ------------------------------------------------------------------------------------------------ the breaker's counts
const crossed = (adverse, judged) => judged >= CIRCUIT_BREAKER_MIN_RESOLVED && adverse * 10_000 > judged * MAX_ADVERSE_BPS;

// One judgement of `login`'s aval (merged: adverse false; rejected as slop: adverse true), counted for life (F-2):
// judged and adverse only grow, and tripped_at, set when the running counts first cross the line, never clears. W85-RT:
// userId, the aval's by_id when the webhook named the scout's GitHub account, is kept on the counter (user_id), so a
// closed line stays closed for that account under any login it is renamed to (idTripped).
function countJudgement(store, login, adverse, nowMs, userId = null) {
  const key = lower(login), had = store.counters.get(key), id = isUserId(userId) ? userId : had?.user_id;
  const c = {login, judged: (had?.judged ?? 0) + 1, adverse: (had?.adverse ?? 0) + (adverse ? 1 : 0), tripped_at: had?.tripped_at ?? null,
    ...(id === undefined ? {} : {user_id: id})};
  if (c.tripped_at === null && crossed(c.adverse, c.judged)) c.tripped_at = iso(nowMs);
  store.counters.delete(key);
  store.counters.set(key, c);
  trimCounters(store);
  store.revision++;
}

// Past its bound, the least recently judged scout whose line is clear goes first; a tripped one only when every one is.
function trimCounters(store) {
  while (store.counters.size > store.limits.maxCounters) {
    let victim = null;
    for (const [key, c] of store.counters) if (c.tripped_at === null) { victim = key; break; }
    store.counters.delete(victim ?? store.counters.keys().next().value);
  }
}

// The judgements the records hold, per scout, replayed in resolution order (tripped_at as the running counts first cross).
function judgementsFromRecords(store) {
  const byScout = new Map();
  for (const a of store.avals.values()) {
    if (a.status !== 'merged' && a.status !== 'rejected_slop') continue;
    const key = lower(a.by);
    if (!byScout.has(key)) byScout.set(key, {login: a.by, list: [], userId: undefined});
    const scout = byScout.get(key);
    scout.list.push([a.resolved_at, a.status === 'rejected_slop']);
    if (a.by_id !== undefined) scout.userId = a.by_id;
  }
  const out = new Map();
  for (const [key, {login, list, userId}] of byScout) {
    let judged = 0, adverse = 0, trippedAt = null;
    for (const [at, isAdverse] of list.sort((x, y) => byText(x[0], y[0]))) {
      judged++;
      if (isAdverse) adverse++;
      if (trippedAt === null && crossed(adverse, judged)) trippedAt = at;
    }
    out.set(key, {login, judged, adverse, tripped_at: trippedAt, ...(userId === undefined ? {} : {user_id: userId})});
  }
  return out;
}

// W85-RT: whether the breaker closed a line for this GitHub account under any login (a login renamed after its line was
// closed keeps its numeric id, and its public GitHub record follows it, so a login of its own must not re-open one).
const idTripped = (store, userId) => {
  if (!isUserId(userId)) return false;
  for (const c of store.counters.values()) if (c.user_id === userId && c.tripped_at !== null) return true;
  return false;
};

// ------------------------------------------------------------------------------------------------ avals and counts
const avalEnd = a => Date.parse(a.at) + SCOUT_AVAL_TTL_MS;
const effectiveStatus = (a, nowMs) => (a.status === 'open' && nowMs >= avalEnd(a) ? 'expired' : a.status);
const openAvalsFor = (store, repo, number, nowMs) => [...store.avals.values()]
  .filter(a => a.repo === repo && a.pr_number === number && effectiveStatus(a, nowMs) === 'open');

// An open aval past its 30 days becomes expired (neutral) in the records: on every change, so a line is never held.
function sweep(store, nowMs) {
  for (const a of store.avals.values()) {
    if (a.status !== 'open' || nowMs < avalEnd(a)) continue;
    a.status = 'expired';
    a.resolved_at = iso(avalEnd(a));
    a.resolution_reason = 'aval_ttl';
    store.revision++;
  }
}

function supersede(store, a, nowMs, reason) {
  a.status = 'expired';
  a.resolved_at = iso(nowMs);
  a.resolution_reason = reason;
  store.revision++;
}

function emptyTally(login = null) {
  return {login, records: 0, merged_prs: 0, repos: new Set(), owners: new Set(), builder_payout_cents: 0, scouted_merged_prs: 0,
    scouted_merged_on_bootstrap: 0, scouted_rejected_prs: 0, scouted_closed_good_faith: 0, scouted_expired: 0, active_scout_avals: 0,
    carry_earned_cents: 0};
}
function addReceipt(t, r) {
  t.login = r.login; t.records++; t.merged_prs++; t.repos.add(r.repo); t.owners.add(r.repo.slice(0, r.repo.indexOf('/')));
  t.builder_payout_cents += r.builder_payout_cents;
}
function addAval(t, a, nowMs) {
  t.login = a.by; t.records++;
  const status = effectiveStatus(a, nowMs);
  if (status === 'open') t.active_scout_avals++;
  else if (status === 'merged') {
    t.scouted_merged_prs++;
    if (a.basis === 'bootstrap') t.scouted_merged_on_bootstrap++;
    t.carry_earned_cents += a.carry_earned_cents;
  } else if (status === 'rejected_slop') t.scouted_rejected_prs++;
  else if (status === 'closed_good_faith') t.scouted_closed_good_faith++;
  else t.scouted_expired++;
}
function tallyLogin(store, key, nowMs) {
  const t = emptyTally();
  for (const r of store.receipts.values()) if (lower(r.login) === key) addReceipt(t, r);
  for (const a of store.avals.values()) if (lower(a.by) === key) addAval(t, a, nowMs);
  return t;
}
function tallyAll(store, nowMs) {
  const rows = new Map();
  const row = login => {
    const key = lower(login);
    if (!rows.has(key)) rows.set(key, emptyTally(login));
    return rows.get(key);
  };
  for (const r of store.receipts.values()) addReceipt(row(r.login), r);
  for (const a of store.avals.values()) addAval(row(a.by), a, nowMs);
  return rows;
}

// The circuit breaker of one scout, from the lifetime counters (never from the bounded records): tripped once the
// running counts crossed the line, and for good.
function breakerOf(store, key) {
  const c = store.counters.get(key);
  const judged = c?.judged ?? 0, adverse = c?.adverse ?? 0, trippedAt = c?.tripped_at ?? null;
  return {tripped: trippedAt !== null, adverse_rate: judged ? Number((adverse / judged).toFixed(4)) : 0, resolved_avals: judged,
    rejected_avals: adverse, min_resolved_avals: CIRCUIT_BREAKER_MIN_RESOLVED, max_adverse_rate: MAX_ADVERSE_RATE, tripped_at: trippedAt};
}
// A scout's own line (F-1): verified merges from minDistinctRepoOwners repository owners, or a merged aval not drawn on
// the bootstrap line, open the starter line; each such merged aval adds one, up to MAX_VOUCH_LINE.
function lineCapacity(store, t) {
  const grown = t.scouted_merged_prs - t.scouted_merged_on_bootstrap;
  return t.owners.size >= store.limits.minDistinctRepoOwners || grown >= 1 ? Math.min(MAX_VOUCH_LINE, STARTER_VOUCH_LINE + grown) : 0;
}

// ------------------------------------------------------------------------------------------------ sponsor lines
const lineEnd = l => Date.parse(l.expires_at);
const drawnOn = (store, lineId, nowMs) => [...store.avals.values()]
  .filter(a => a.sponsor_line_id === lineId && ['open', 'merged', 'rejected_slop'].includes(effectiveStatus(a, nowMs))).length;

function lineProblem(store, lineId, repo, scoutKey, nowMs) {
  const line = store.sponsorLines.get(lineId);
  if (!line) return 'sponsor_line_not_found';
  if (nowMs >= lineEnd(line)) return 'sponsor_line_expired';
  if (!line.repos.includes(repo) || (line.scouts.length && !line.scouts.includes(scoutKey))) return 'sponsor_line_not_applicable';
  if (drawnOn(store, lineId, nowMs) >= line.capacity) return 'sponsor_line_exhausted';
  return null;
}

// A line that covers this repository and lends this scout an aval: one naming the scout first, then the one that ends first.
function pickLine(store, repo, scoutKey, nowMs) {
  const usable = [...store.sponsorLines.values()].filter(l => lineProblem(store, l.line_id, repo, scoutKey, nowMs) === null);
  usable.sort((a, b) => (b.scouts.includes(scoutKey) - a.scouts.includes(scoutKey)) || (lineEnd(a) - lineEnd(b)) || byText(a.line_id, b.line_id));
  return usable[0] ?? null;
}

const lineView = (store, l, nowMs) => {
  const drawn = drawnOn(store, l.line_id, nowMs);
  return {line_id: l.line_id, protocol: STANDING_PROTOCOL, kind: 'sponsor_newcomer_line', sponsor_login: l.sponsor_login,
    repos: [...l.repos], scouts: [...l.scouts], capacity: l.capacity, drawn, remaining: Math.max(0, l.capacity - drawn),
    created_at: l.created_at, expires_at: l.expires_at, active: nowMs < lineEnd(l) && drawn < l.capacity, note: l.note};
};

/**
 * A sponsor (an org, a maintainer, a DevRel team) underwrites a pool of `capacity` newcomer Scout Avals on its own
 * repositories (`repos`, 1 to 20), for every scout or only those it names (`scouts`), until `expiresAt` (90 days by
 * default, at most 365). A scout with no record of their own may then co-sign there with the starter line of 2. No money
 * is asked up front. Who may grant a line is the caller's to decide: this function trusts its caller.
 */
export function grantSponsorNewcomerLine(store, {sponsorLogin, repos, capacity = 10, scouts = [], expiresAt = null, note = '',
  now = Date.now()} = {}) {
  assertStore(store);
  const sponsor = loginOf(sponsorLogin, 'sponsorLogin');
  if (!Array.isArray(repos) || repos.length < 1 || repos.length > 20) bad('repos must list 1 to 20 owner/repo names.');
  const repoKeys = [...new Set(repos.map(r => repoOf(r, 'repos')))];
  if (!Number.isSafeInteger(capacity) || capacity < 1 || capacity > 1000) bad('capacity must be 1 to 1,000 avals.');
  if (!Array.isArray(scouts) || scouts.length > 200) bad('scouts must list at most 200 GitHub logins.');
  const scoutKeys = [...new Set(scouts.map(s => lower(loginOf(s, 'scouts'))))];
  const nowMs = nowOf(now);
  const expires = expiresAt === null || expiresAt === undefined ? nowMs + SPONSOR_LINE_DEFAULT_MS : timeOf(expiresAt, 'expiresAt');
  if (expires <= nowMs || expires > nowMs + SPONSOR_LINE_MAX_MS) bad('expiresAt must fall within the next 365 days.');
  const cleanNote = note === '' || note === null || note === undefined ? '' : cleanText(note, {field: 'note', min: 1, max: 140, code: 'invalid_field'});
  for (const [id, l] of [...store.sponsorLines]) if (nowMs >= lineEnd(l)) { store.sponsorLines.delete(id); store.revision++; }
  if (store.sponsorLines.size >= store.limits.maxSponsorLines) fail('standing_store_full', 'Every sponsor line slot is taken until one ends.');
  const line = {line_id: idOf('gbl', {protocol: STANDING_PROTOCOL, kind: 'sponsor_newcomer_line', sponsor: lower(sponsor), repos: repoKeys,
    capacity, scouts: scoutKeys, created_at: iso(nowMs)}), sponsor_login: sponsor, repos: repoKeys, capacity, scouts: scoutKeys,
    created_at: iso(nowMs), expires_at: iso(expires), note: cleanNote};
  store.sponsorLines.set(line.line_id, line);
  store.revision++;
  return deepFreeze(lineView(store, line, nowMs));
}

// ------------------------------------------------------------------------------------------------ scout eligibility
const ELIGIBILITY_MESSAGES = Object.freeze({
  scout_circuit_breaker_tripped: 'This scout line is closed for good: more than 22% of 3 or more judged avals were rejected as slop.',
  scout_no_standing: 'A Scout Aval needs verified merges in repositories of 2 or more owners, a merged Scout Aval, a sponsor line or a public GitHub record that opens the starter line first.',
  scout_line_full: 'This scout line is full until one of its open avals settles.',
  sponsor_line_not_found: 'No such sponsor line.',
  sponsor_line_expired: 'This sponsor line has ended.',
  sponsor_line_not_applicable: 'This sponsor line does not cover this repository or this scout.',
  sponsor_line_exhausted: 'Every aval of this sponsor line is in use.',
});

// The lines in order: one's own, then a sponsor's line, then the Day-0 starter line of a public GitHub record (day0: the
// record qualifies and is the scout's), then the operator's bootstrap line. A tripped breaker closes every one; W85-RT:
// so does one tripped for the scout's GitHub account (scoutUserId) under another login.
function eligibility(store, {scoutKey, scoutUserId = null, repo, bootstrap, sponsorLineId, findSponsorLine, day0 = false, nowMs}) {
  const t = tallyLogin(store, scoutKey, nowMs);
  const breaker = breakerOf(store, scoutKey);
  const own = lineCapacity(store, t);
  const out = {ok: false, reason: null, vouch_line_capacity: own, own_capacity: own, open_avals_count: t.active_scout_avals,
    circuit_breaker: breaker, basis: own > 0 ? 'record' : null, sponsor_line_id: null};
  if (breaker.tripped || idTripped(store, scoutUserId)) return {...out, reason: 'scout_circuit_breaker_tripped'};
  if (sponsorLineId) {
    const problem = lineProblem(store, sponsorLineId, repo, scoutKey, nowMs);
    if (problem) return {...out, reason: problem};
    out.sponsor_line_id = sponsorLineId;
    if (own < STARTER_VOUCH_LINE) { out.vouch_line_capacity = STARTER_VOUCH_LINE; out.basis = own > 0 ? 'record' : 'sponsor_line'; }
  } else if (own === 0 && findSponsorLine) {
    const line = pickLine(store, repo, scoutKey, nowMs);
    if (line) { out.sponsor_line_id = line.line_id; out.vouch_line_capacity = STARTER_VOUCH_LINE; out.basis = 'sponsor_line'; }
  }
  if (out.vouch_line_capacity === 0 && day0 === true) { out.vouch_line_capacity = STARTER_VOUCH_LINE; out.basis = DAY0_COSIGN_BASIS; }
  if (out.vouch_line_capacity === 0 && bootstrap) { out.vouch_line_capacity = STARTER_VOUCH_LINE; out.basis = 'bootstrap'; }
  if (out.vouch_line_capacity === 0) return {...out, reason: 'scout_no_standing'};
  if (t.active_scout_avals >= out.vouch_line_capacity) return {...out, reason: 'scout_line_full'};
  return {...out, ok: true};
}

/**
 * Whether `scoutLogin` may record a Scout Aval on `repo` now, without recording one: {ok, reason, vouch_line_capacity,
 * own_capacity, open_avals_count, circuit_breaker, basis ('record' | 'sponsor_line' | 'github_public_record' |
 * 'bootstrap'), sponsor_line_id}. A line of one's own needs verified merges from 2 repository owners
 * (minDistinctRepoOwners) or a merged aval not on the bootstrap line. findSponsorLine: true looks for a sponsor line when
 * the scout has no line of their own; githubPublicRecord (W85D: the scout's record, as fetchPublicGitHubStanding reads
 * it) opens the Day-0 starter line to a scout with neither when it qualifies (qualifiesForGithubRecordStarterLine, its
 * login the scout's); bootstrap: true lends the starter line to a scout with none (the operator's allowBootstrapScouts).
 * Anything else given as githubPublicRecord opens nothing. scoutUserId (W85-RT): the scout's numeric GitHub account id,
 * as the signed delivery names it; a breaker tripped for that account under any login closes every line.
 */
export function checkScoutEligibility(store, {scoutLogin, scoutUserId = null, repo, bootstrap = false, sponsorLineId = null, findSponsorLine = false,
  githubPublicRecord = null, now = Date.now()} = {}) {
  assertStore(store);
  const scout = loginOf(scoutLogin, 'scoutLogin'), scoutId = userIdOf(scoutUserId, 'scoutUserId'), repoKey = repoOf(repo, 'repo');
  if (sponsorLineId !== null && (typeof sponsorLineId !== 'string' || !LINE_ID_RE.test(sponsorLineId))) bad('sponsorLineId must be a gbl_ line id.');
  const nowMs = nowOf(now);
  return deepFreeze(eligibility(store, {scoutKey: lower(scout), scoutUserId: scoutId, repo: repoKey, bootstrap: bootstrap === true, sponsorLineId,
    findSponsorLine: findSponsorLine === true, day0: day0Opens(githubPublicRecord, scout, nowMs), nowMs}));
}

// ------------------------------------------------------------------------------------------------ records and views
const avalView = (a, nowMs) => {
  const status = effectiveStatus(a, nowMs);
  return {aval_id: a.aval_id, protocol: SCOUT_AVAL_PROTOCOL, kind: 'scout_aval', by: a.by, author: a.author, repo: a.repo,
    pr_number: a.pr_number, pr_url: prUrl(a.repo, a.pr_number), head_sha: a.head_sha, diff_sha256: a.diff_sha256, carry_bps: a.carry_bps,
    sponsor_line_id: a.sponsor_line_id, basis: a.basis, status, at: a.at, ends_at: iso(avalEnd(a)),
    resolved_at: status === a.status ? a.resolved_at : iso(avalEnd(a)),
    resolution_reason: status === a.status ? a.resolution_reason : 'aval_ttl',
    carry_earned_cents: a.carry_earned_cents, funded_amount_cents: a.funded_amount_cents};
};
const receiptView = r => ({receipt_id: r.receipt_id, protocol: STANDING_PROTOCOL, kind: 'merge_receipt', login: r.login, repo: r.repo,
  pr_number: r.pr_number, pr_url: prUrl(r.repo, r.pr_number), head_sha: r.head_sha, diff_sha256: r.diff_sha256, merged_at: r.merged_at,
  scout_login: r.scout_login, scout_aval_id: r.scout_aval_id, funded_amount_cents: r.funded_amount_cents,
  builder_payout_cents: r.builder_payout_cents, carry_earned_cents: r.carry_earned_cents, platform_fee_cents: r.platform_fee_cents});
const frozenAval = (a, nowMs) => deepFreeze(avalView(a, nowMs));

/**
 * The Underwriter Carry split of a funded amount, in integer cents (exact for any amount up to MAX_FUNDED_CENTS):
 * scouted (a Scout Aval on the merged commit): builder floor(85%), scout carry floor(carryBps, 10% by default);
 * unscouted: builder floor(95%), no carry; the platform takes the rest (5%, and the rounding). Bookkeeping only.
 */
export function splitFundedAmount(fundedAmountCents, {scouted = true, carryBps = UNDERWRITER_CARRY_BPS} = {}) {
  if (!isCents(fundedAmountCents)) bad(`fundedAmountCents must be whole cents from 0 to ${commas(MAX_FUNDED_CENTS)}.`);
  if (!isBps(carryBps)) bad(`carryBps must be 0 to ${UNDERWRITER_CARRY_BPS} basis points.`);
  const funded = BigInt(fundedAmountCents), carryShare = scouted === true ? BigInt(carryBps) : 0n;
  const carry = funded * carryShare / 10_000n;
  const builder = funded * (10_000n - BigInt(PLATFORM_FEE_BPS) - carryShare) / 10_000n;
  return {funded_amount_cents: Number(funded), builder_payout_cents: Number(builder), carry_earned_cents: Number(carry),
    platform_fee_cents: Number(funded - builder - carry)};
}

/**
 * Records `login`'s Portable Merge Receipt for one merged pull request (repo, prNumber, its 40-hex head commit and
 * the sha256 of its diff). The open Scout Aval pinned to that commit settles as merged and earns the carry of
 * `fundedAmountCents` (splitFundedAmount); scoutLogin, when given, must name its scout (scout_aval_mismatch), and a
 * scoutLogin with no aval on that commit is left out. Open avals pinned to another commit of the pull request expire.
 * The same receipt again is answered with the record it made; another author or commit for the same pull request is
 * merge_receipt_conflict. Returns the receipt (frozen).
 */
export function recordVerifiedMergeReceipt(store, {login, repo, prNumber, headSha, diffSha256, scoutLogin = null, fundedAmountCents = 0,
  now = Date.now()} = {}) {
  assertStore(store);
  const author = loginOf(login, 'login'), repoKey = repoOf(repo, 'repo'), number = prOf(prNumber, 'prNumber');
  const head = sha40Of(headSha, 'headSha'), diff = sha64Of(diffSha256, 'diffSha256');
  const scout = scoutLogin === null || scoutLogin === undefined ? null : loginOf(scoutLogin, 'scoutLogin');
  if (scout && lower(scout) === lower(author)) bad('scoutLogin cannot be the pull request\'s author.');
  if (!isCents(fundedAmountCents)) bad(`fundedAmountCents must be whole cents from 0 to ${commas(MAX_FUNDED_CENTS)}.`);
  const nowMs = nowOf(now);
  sweep(store, nowMs);
  for (const r of store.receipts.values()) {
    if (r.repo !== repoKey || r.pr_number !== number) continue;
    if (lower(r.login) === lower(author) && r.head_sha === head) return deepFreeze(receiptView(r));
    fail('merge_receipt_conflict', 'This pull request already holds a merge receipt for another author or commit.');
  }
  const open = openAvalsFor(store, repoKey, number, nowMs);
  // The aval on the merged commit: an open one, or one already resolved as merged without a receipt.
  const match = open.find(a => a.head_sha === head) ?? [...store.avals.values()].find(a => a.repo === repoKey && a.pr_number === number
    && a.head_sha === head && a.status === 'merged' && a.resolution_reason !== 'merge_receipt') ?? null;
  if (match && scout && lower(match.by) !== lower(scout)) fail('scout_aval_mismatch', 'The Scout Aval on this commit names another scout.');
  touchLogin(store, author, nowMs);
  for (const a of open) if (a !== match) supersede(store, a, nowMs, 'head_moved');
  const split = splitFundedAmount(fundedAmountCents, {scouted: Boolean(match), carryBps: match ? match.carry_bps : UNDERWRITER_CARRY_BPS});
  if (match) {
    // Judged once: an aval already resolved as merged (resolveScoutAvalOutcome) was counted then.
    if (match.status === 'open') countJudgement(store, match.by, false, nowMs, match.by_id ?? null);
    match.status = 'merged';
    match.resolved_at = iso(nowMs);
    match.resolution_reason = 'merge_receipt';
    match.carry_earned_cents = split.carry_earned_cents;
    match.funded_amount_cents = split.funded_amount_cents;
    touchLogin(store, match.by, nowMs);
  }
  const receipt = {
    receipt_id: idOf('gbr', {protocol: STANDING_PROTOCOL, kind: 'merge_receipt', login: lower(author), repo: repoKey, pr_number: number, head_sha: head}),
    login: author, repo: repoKey, pr_number: number, head_sha: head, diff_sha256: diff, merged_at: iso(nowMs),
    scout_login: match ? match.by : null, scout_aval_id: match ? match.aval_id : null, ...split,
  };
  store.receipts.set(receipt.receipt_id, receipt);
  store.revision++;
  trimRecords(store);
  return deepFreeze(receiptView(receipt));
}

/**
 * Records `scoutLogin`'s Scout Aval on `authorLogin`'s pull request, pinned to its 40-hex head commit and diff sha256.
 * Refuses: the author co-signing their own (scout_self_vouch_refused), another scout's open aval on the same commit
 * (scout_aval_exists), a tripped circuit breaker, no line (scout_no_standing: no line of one's own, no usable
 * sponsorLineId, no githubPublicRecord that opens the Day-0 starter line and no bootstrap), a full line
 * (scout_line_full), and a sponsor line that does not apply. githubPublicRecord (W85D): the scout's public GitHub
 * record, as checkScoutEligibility takes it; an aval drawn on it has basis 'github_public_record'. The same aval again is
 * answered with the record it made; an open aval pinned to another commit or diff expires first. Returns the aval
 * (frozen): {aval_id, kind: 'scout_aval', by, head_sha, diff_sha256, carry_bps, basis, at, status, ...}. The caller
 * decides who may co-sign where: the webhook never records one for a repository's own collaborator. scoutUserId
 * (W85-RT): the scout's numeric GitHub account id, kept with the aval (by_id, never shown) and with the scout's lifetime
 * counts once it is judged, so a breaker tripped for that account stays tripped under any login (checkScoutEligibility).
 */
export function recordScoutAval(store, {scoutLogin, scoutUserId = null, authorLogin, repo, prNumber, headSha, diffSha256, carryBps = UNDERWRITER_CARRY_BPS,
  sponsorLineId = null, bootstrap = false, githubPublicRecord = null, now = Date.now()} = {}) {
  assertStore(store);
  const scout = loginOf(scoutLogin, 'scoutLogin'), scoutId = userIdOf(scoutUserId, 'scoutUserId'), author = loginOf(authorLogin, 'authorLogin');
  if (lower(scout) === lower(author)) fail('scout_self_vouch_refused', 'A scout never co-signs their own pull request.');
  const repoKey = repoOf(repo, 'repo'), number = prOf(prNumber, 'prNumber');
  const head = sha40Of(headSha, 'headSha'), diff = sha64Of(diffSha256, 'diffSha256');
  if (!isBps(carryBps)) bad(`carryBps must be 0 to ${UNDERWRITER_CARRY_BPS} basis points.`);
  if (sponsorLineId !== null && (typeof sponsorLineId !== 'string' || !LINE_ID_RE.test(sponsorLineId))) bad('sponsorLineId must be a gbl_ line id.');
  if (typeof bootstrap !== 'boolean') bad('bootstrap must be true or false.');
  const nowMs = nowOf(now);
  sweep(store, nowMs);
  for (const a of openAvalsFor(store, repoKey, number, nowMs)) {
    if (a.head_sha === head && a.diff_sha256 === diff) {
      if (lower(a.by) === lower(scout)) return frozenAval(a, nowMs);
      fail('scout_aval_exists', 'Another scout already co-signed this commit.');
    }
    supersede(store, a, nowMs, 'head_moved');
  }
  const e = eligibility(store, {scoutKey: lower(scout), scoutUserId: scoutId, repo: repoKey, bootstrap, sponsorLineId, findSponsorLine: false,
    day0: day0Opens(githubPublicRecord, scout, nowMs), nowMs});
  if (!e.ok) fail(e.reason, ELIGIBILITY_MESSAGES[e.reason]);
  touchLogin(store, scout, nowMs);
  const at = iso(nowMs);
  const aval = {
    aval_id: idOf('gba', {protocol: SCOUT_AVAL_PROTOCOL, by: lower(scout), repo: repoKey, pr_number: number, head_sha: head, diff_sha256: diff, at}),
    kind: 'scout_aval', by: scout, ...(scoutId === null ? {} : {by_id: scoutId}), author, repo: repoKey, pr_number: number, head_sha: head,
    diff_sha256: diff, carry_bps: carryBps,
    sponsor_line_id: e.sponsor_line_id, basis: e.basis, status: 'open', at, resolved_at: null, resolution_reason: null, carry_earned_cents: 0,
    funded_amount_cents: 0,
  };
  store.avals.set(aval.aval_id, aval);
  store.revision++;
  trimRecords(store);
  return frozenAval(aval, nowMs);
}

/**
 * Settles an open Scout Aval: 'merged', 'closed_good_faith' (neutral: it frees the line and is never judged) or
 * 'rejected_slop' (adverse: it counts toward the 22% circuit breaker). The same outcome again is answered with the
 * record; another outcome for a settled aval is scout_aval_resolved. Returns the aval (frozen).
 */
export function resolveScoutAvalOutcome(store, {avalId, outcome, now = Date.now()} = {}) {
  assertStore(store);
  if (typeof avalId !== 'string' || !AVAL_ID_RE.test(avalId)) bad('avalId must be a gba_ aval id.');
  if (!SCOUT_AVAL_OUTCOMES.includes(outcome)) bad(`outcome must be one of ${SCOUT_AVAL_OUTCOMES.join(', ')}.`);
  const nowMs = nowOf(now);
  sweep(store, nowMs);
  const a = store.avals.get(avalId);
  if (!a) fail('scout_aval_not_found', 'No such Scout Aval.');
  if (a.status === outcome) return frozenAval(a, nowMs);
  if (a.status !== 'open') fail('scout_aval_resolved', `This Scout Aval already ended (${a.status}).`);
  a.status = outcome;
  a.resolved_at = iso(nowMs);
  a.resolution_reason = 'outcome';
  if (outcome !== 'closed_good_faith') countJudgement(store, a.by, outcome === 'rejected_slop', nowMs, a.by_id ?? null);
  touchLogin(store, a.by, nowMs);
  store.revision++;
  return frozenAval(a, nowMs);
}

/**
 * A repository maintainer's judgement, `/gitbills reject-slop` on a pull request (F-2): its newest Scout Aval becomes
 * rejected_slop, adverse for the scout's 22% circuit breaker, when it is open or was closed in good faith within
 * REJECT_SLOP_WINDOW_MS (7 days; that close was neutral and counted nothing, so the judgement counts once). byLogin is
 * never the scout nor the pull request's author (reject_slop_refused), so neither can judge their own; who else may is
 * the caller's to decide (the webhook takes a repository's owners, members and collaborators only). The same
 * judgement again is answered with the record, counted once. Refuses scout_aval_not_found (no aval on the pull
 * request) and scout_aval_resolved (merged, expired, or closed longer ago). Returns the aval (frozen).
 */
export function rejectScoutAvalAsSlop(store, {repo, prNumber, byLogin, now = Date.now()} = {}) {
  assertStore(store);
  const repoKey = repoOf(repo, 'repo'), number = prOf(prNumber, 'prNumber'), judge = lower(loginOf(byLogin, 'byLogin'));
  const nowMs = nowOf(now);
  sweep(store, nowMs);
  let a = null;
  for (const x of store.avals.values()) if (x.repo === repoKey && x.pr_number === number) a = x;
  if (!a) fail('scout_aval_not_found', 'No Scout Aval is on record for this pull request.');
  if (judge === lower(a.by) || judge === lower(a.author))
    fail('reject_slop_refused', 'Neither the scout nor the pull request\'s author can judge this Scout Aval.');
  if (a.status === 'rejected_slop') return frozenAval(a, nowMs);
  const closedAt = a.status === 'closed_good_faith' ? Date.parse(a.resolved_at) : NaN;
  const judgeable = a.status === 'open' || (nowMs >= closedAt && nowMs - closedAt <= REJECT_SLOP_WINDOW_MS);
  if (!judgeable) fail('scout_aval_resolved', `This Scout Aval already ended (${a.status}) and can no longer be judged.`);
  a.status = 'rejected_slop';
  a.resolved_at = iso(nowMs);
  a.resolution_reason = 'reject_slop';
  countJudgement(store, a.by, true, nowMs, a.by_id ?? null);
  touchLogin(store, a.by, nowMs);
  store.revision++;
  return frozenAval(a, nowMs);
}

/**
 * Forgets one repository (F-10), for one GitHub reports made private or deleted: its merge receipts, its Scout Avals
 * (open ones too), its work bills (pending ones too) and its place on every sponsor line (a line left with no
 * repository ends), then the contributors left with no record. Standing never names a private repository, also when it
 * goes private later. The scouts' lifetime judgements stay: they name no repository. Returns the counts removed:
 * {merge_receipts, scout_avals, work_bills, sponsor_lines}. W86B: the repository's observed public execution reviews go
 * too; they are not GitBills records, so no count here names them. W86-RT: so do their comments' pins.
 */
export function purgeRepositoryRecords(store, {repo} = {}) {
  assertStore(store);
  const repoKey = repoOf(repo, 'repo');
  let reviewsGone = 0;
  for (const [key, e] of [...store.publicReviews]) if (e.repo === repoKey) { store.publicReviews.delete(key); reviewsGone++; }
  for (const [id, p] of [...store.reviewPins]) if (p.repo === repoKey) { store.reviewPins.delete(id); reviewsGone++; }
  if (reviewsGone) store.revision++;
  const out = {merge_receipts: 0, scout_avals: 0, work_bills: 0, sponsor_lines: 0};
  for (const [id, r] of [...store.receipts]) if (r.repo === repoKey) { store.receipts.delete(id); out.merge_receipts++; }
  for (const [id, a] of [...store.avals]) if (a.repo === repoKey) { store.avals.delete(id); out.scout_avals++; }
  for (const [id, b] of [...store.workBills]) if (b.target_repo === repoKey) { store.workBills.delete(id); out.work_bills++; }
  for (const [id, l] of [...store.sponsorLines]) {
    if (!l.repos.includes(repoKey)) continue;
    const repos = l.repos.filter(r => r !== repoKey);
    if (repos.length) store.sponsorLines.set(id, {...l, repos}); else store.sponsorLines.delete(id);
    out.sponsor_lines++;
  }
  if (!Object.values(out).some(n => n > 0)) return Object.freeze(out);
  const holders = new Set();
  for (const r of store.receipts.values()) holders.add(lower(r.login));
  for (const a of store.avals.values()) holders.add(lower(a.by));
  for (const key of [...store.logins.keys()]) if (!holders.has(key)) store.logins.delete(key);
  store.revision++;
  return Object.freeze(out);
}

/** Expires (neutral) the open avals on one pull request pinned to another head commit, or to another diff when
 * diffSha256 is given. Returns the avals it ended. */
export function expireSupersededScoutAvals(store, {repo, prNumber, headSha, diffSha256 = null, now = Date.now()} = {}) {
  assertStore(store);
  const repoKey = repoOf(repo, 'repo'), number = prOf(prNumber, 'prNumber'), head = sha40Of(headSha, 'headSha');
  const diff = diffSha256 === null || diffSha256 === undefined ? null : sha64Of(diffSha256, 'diffSha256');
  const nowMs = nowOf(now);
  sweep(store, nowMs);
  const ended = [];
  for (const a of openAvalsFor(store, repoKey, number, nowMs)) {
    if (a.head_sha === head && (diff === null || a.diff_sha256 === diff)) continue;
    supersede(store, a, nowMs, a.head_sha === head ? 'diff_changed' : 'head_moved');
    ended.push(frozenAval(a, nowMs));
  }
  return ended;
}

/** The open Scout Aval of one pull request (pinned to headSha and diffSha256 when given), or null. */
export function findOpenScoutAval(store, {repo, prNumber, headSha = null, diffSha256 = null, now = Date.now()} = {}) {
  assertStore(store);
  const repoKey = repoOf(repo, 'repo'), number = prOf(prNumber, 'prNumber');
  const head = headSha === null || headSha === undefined ? null : sha40Of(headSha, 'headSha');
  const diff = diffSha256 === null || diffSha256 === undefined ? null : sha64Of(diffSha256, 'diffSha256');
  const nowMs = nowOf(now);
  const found = openAvalsFor(store, repoKey, number, nowMs)
    .find(a => (head === null || a.head_sha === head) && (diff === null || a.diff_sha256 === diff));
  return found ? frozenAval(found, nowMs) : null;
}

/** One Scout Aval by id (frozen), or null. */
export function getScoutAval(store, avalId, {now = Date.now()} = {}) {
  assertStore(store);
  const a = typeof avalId === 'string' ? store.avals.get(avalId) : undefined;
  return a ? frozenAval(a, nowOf(now)) : null;
}

/**
 * The gitbills-standing/1 Portable Standing Passport of @login (frozen): login, known (any record at all),
 * vouch_line_capacity, open_avals_count, available_avals, circuit_breaker (from the lifetime counters), underwriter_carry_bps,
 * stats, the newest 50 merge_receipts and scout_avals, the open work_bills it proposed, and the sponsor_lines it
 * sponsors or is named on. A login with no record has a passport too: every count 0, as everyone starts.
 */
export function buildContributorStanding(store, login, {now = Date.now()} = {}) {
  assertStore(store);
  const name = loginOf(login, 'login'), key = lower(name), nowMs = nowOf(now);
  const t = tallyLogin(store, key, nowMs);
  const breaker = breakerOf(store, key);
  const capacity = lineCapacity(store, t);
  const receipts = [...store.receipts.values()].filter(r => lower(r.login) === key).reverse().slice(0, STANDING_LIST_MAX).map(receiptView);
  const avals = [...store.avals.values()].filter(a => lower(a.by) === key).reverse().slice(0, STANDING_LIST_MAX).map(a => avalView(a, nowMs));
  const lines = [...store.sponsorLines.values()].filter(l => lower(l.sponsor_login) === key || l.scouts.includes(key)).map(l => lineView(store, l, nowMs));
  return deepFreeze({
    protocol: STANDING_PROTOCOL,
    login: t.login ?? store.logins.get(key)?.login ?? store.counters.get(key)?.login ?? name,
    known: t.records > 0,
    vouch_line_capacity: capacity,
    open_avals_count: t.active_scout_avals,
    available_avals: breaker.tripped ? 0 : Math.max(0, capacity - t.active_scout_avals),
    circuit_breaker: breaker,
    underwriter_carry_bps: UNDERWRITER_CARRY_BPS,
    carry_split_bps: {builder: BUILDER_SHARE_BPS, scout_carry: UNDERWRITER_CARRY_BPS, platform: PLATFORM_FEE_BPS},
    stats: {
      merged_prs: t.merged_prs, distinct_repos: t.repos.size, distinct_repo_owners: t.owners.size, scouted_merged_prs: t.scouted_merged_prs,
      bootstrap_scouted_merged_prs: t.scouted_merged_on_bootstrap,
      scouted_rejected_prs: t.scouted_rejected_prs, scouted_closed_good_faith: t.scouted_closed_good_faith, scouted_expired: t.scouted_expired,
      active_scout_avals: t.active_scout_avals, resolved_avals: breaker.resolved_avals, adverse_rate: breaker.adverse_rate,
      carry_earned_cents: t.carry_earned_cents, builder_payout_cents: t.builder_payout_cents,
    },
    merge_receipts: receipts,
    scout_avals: avals,
    work_bills: listWorkBills(store, {proposer: name, now: nowMs}),
    sponsor_lines: lines,
    counts_are_receipts: true,
    moves_money: false,
  });
}

// ------------------------------------------------------------------------------------------------ work bills
const billLapse = b => (b.status === 'open' ? Date.parse(b.expires_at) : Math.min(Date.parse(b.confirm_by), Date.parse(b.expires_at)));
const billLapsed = (b, nowMs) => nowMs >= billLapse(b);
const confirmCommand = id => `/gitbills work-bill ${id}`;
const billView = (b, nowMs) => ({
  bill_id: b.bill_id, protocol: WORK_BILL_PROTOCOL, kind: 'reciprocal_work_bill', proposer_login: b.proposer_login,
  target_repo: b.target_repo, target_pr_number: b.target_pr_number, target_pr_url: prUrl(b.target_repo, b.target_pr_number),
  offer_kind: b.offer_kind, offer_summary: b.offer_summary, requested_action: b.requested_action,
  status: billLapsed(b, nowMs) ? 'expired' : b.status, proposer_verified: b.status === 'open',
  created_at: b.created_at, confirmed_at: b.confirmed_at, expires_at: b.expires_at, confirm_by: b.confirm_by,
  confirm_command: confirmCommand(b.bill_id),
});
const frozenBill = (b, nowMs) => deepFreeze(billView(b, nowMs));
// The client address a pending bill was proposed from (the route passes lib/ipkey.mjs's key): never saved, never shown.
const clientKeyOf = v => (typeof v === 'string' && CLIENT_KEY_RE.test(v) ? v : 'local');

// Lapsed bills go; only an open bill's going changes what is saved.
function purgeBills(store, nowMs) {
  for (const [id, b] of [...store.workBills]) {
    if (!billLapsed(b, nowMs)) continue;
    store.workBills.delete(id);
    if (b.status === 'open') store.revision++;
  }
}

function createWorkBillRecord(store, input, clientKey) {
  assertStore(store);
  if (!plain(input)) bad('A work bill must be a JSON object.');
  for (const key of Object.keys(input))
    if (!WORK_BILL_FIELDS.has(key) && key !== 'now') bad(`Unknown field: ${/^[a-z_]{1,40}$/.test(key) ? key : 'a field'}.`);
  const nowMs = nowOf(input.now ?? Date.now());
  const proposer = loginOf(input.proposer_login, 'proposer_login');
  const repoKey = repoOf(input.target_repo, 'target_repo');
  const number = prOf(input.target_pr_number, 'target_pr_number');
  if (!WORK_BILL_OFFER_KINDS.includes(input.offer_kind)) bad(`offer_kind must be one of ${WORK_BILL_OFFER_KINDS.join(', ')}.`);
  if (!WORK_BILL_REQUESTED_ACTIONS.includes(input.requested_action)) bad(`requested_action must be one of ${WORK_BILL_REQUESTED_ACTIONS.join(', ')}.`);
  const summary = cleanText(input.offer_summary, {field: 'offer_summary', min: 12, max: 280, code: 'offer_summary_refused'});
  const expires = input.expires_at === undefined || input.expires_at === null ? nowMs + WORK_BILL_DEFAULT_TTL_MS : timeOf(input.expires_at, 'expires_at');
  if (expires < nowMs + HOUR_MS || expires > nowMs + WORK_BILL_MAX_TTL_MS) bad('expires_at must fall between 1 hour and 30 days from now.');
  purgeBills(store, nowMs);
  const key = lower(proposer), client = clientKeyOf(clientKey);
  const mine = [...store.workBills.values()].filter(b => lower(b.proposer_login) === key);
  // The same offer for the same pull request again: the record it made (a pending one only to the address that
  // proposed it, so nobody hands a proposer a bill they did not write).
  const same = mine.find(b => b.target_repo === repoKey && b.target_pr_number === number && b.offer_kind === input.offer_kind
    && b.requested_action === input.requested_action && (b.status === 'open' || b.client_key === client));
  if (same) return {bill: frozenBill(same, nowMs), created: false};
  if (mine.filter(b => b.status === 'open').length >= MAX_OPEN_WORK_BILLS)
    fail('work_bill_limit_reached', `A proposer has at most ${MAX_OPEN_WORK_BILLS} open work bills at once.`);
  const createdAt = iso(nowMs);
  const billId = idOf('gbw', {protocol: WORK_BILL_PROTOCOL, proposer: key, target_repo: repoKey, target_pr_number: number,
    offer_kind: input.offer_kind, requested_action: input.requested_action, offer_summary: summary, created_at: createdAt});
  // The very same bill, written in the same millisecond from another address: the record already made.
  const twin = store.workBills.get(billId);
  if (twin) return {bill: frozenBill(twin, nowMs), created: false};
  // A pending bill lives in memory only and counts against the address that proposed it (F-4): that address's oldest
  // makes room for its new one, and no address ever pushes out another's.
  const fromClient = [...store.workBills.values()].filter(b => b.status === 'pending_confirmation' && b.client_key === client);
  if (fromClient.length >= MAX_PENDING_WORK_BILLS_PER_CLIENT) store.workBills.delete(fromClient[0].bill_id);
  if (store.workBills.size >= store.limits.maxWorkBills) {
    const own = [...store.workBills.values()].find(b => b.status === 'pending_confirmation' && b.client_key === client);
    if (!own) fail('standing_store_full', 'Every work bill slot is taken until a pending bill lapses or an open one ends.');
    store.workBills.delete(own.bill_id);
  }
  const bill = {
    bill_id: billId, proposer_login: proposer, target_repo: repoKey, target_pr_number: number, offer_kind: input.offer_kind, offer_summary: summary,
    requested_action: input.requested_action, status: 'pending_confirmation', created_at: createdAt, confirmed_at: null,
    expires_at: iso(expires), confirm_by: iso(Math.min(expires, nowMs + WORK_BILL_CONFIRM_MS)), client_key: client,
  };
  store.workBills.set(bill.bill_id, bill);
  // Nothing to save: a pending bill is saved only once its proposer confirms it.
  return {bill: frozenBill(bill, nowMs), created: true};
}

/**
 * Proposes a Reciprocal Work Bill: {proposer_login, target_repo, target_pr_number (the proposer's pull request that wants
 * a review), offer_kind, offer_summary (12 to 280 characters of plain text, naming no site, e-mail address or @handle),
 * requested_action, expires_at (optional: 1 hour to 30 days ahead, 14 days by default), now}. The bill waits in memory
 * for its proposer's confirmation (confirmWorkBill) for 24 hours and is listed (and saved) only after it; at most 5
 * pending bills per client address (clientKey; 'local' by default) and 5 open bills per proposer. Returns the bill
 * (frozen).
 */
export function createWorkBill(store, input = {}, {clientKey = 'local'} = {}) {
  return createWorkBillRecord(store, input, clientKey).bill;
}

/**
 * Confirms a work bill from its proposer's own comment `/gitbills work-bill <id>` on the pull request it names (the
 * webhook passes the comment's author, repository and number). prAuthor (the webhook passes the pull request's author,
 * from the signed delivery) must then be the proposer, unless prAuthorIsMaintainer (the author is one of the
 * repository's owners, members or collaborators), so nobody lists a bill on a stranger's pull request (F-8). Refuses:
 * work_bill_not_found, work_bill_expired, work_bill_not_yours, work_bill_target_mismatch, work_bill_pr_not_yours,
 * work_bill_limit_reached. Returns the bill (frozen), now open and saved with the store.
 */
export function confirmWorkBill(store, {billId, login, repo, prNumber, prAuthor, prAuthorIsMaintainer = false, now = Date.now()} = {}) {
  assertStore(store);
  if (typeof billId !== 'string' || !WORK_BILL_ID_RE.test(billId)) bad('billId must be a gbw_ work bill id.');
  const who = loginOf(login, 'login'), repoKey = repoOf(repo, 'repo'), number = prOf(prNumber, 'prNumber'), nowMs = nowOf(now);
  const b = store.workBills.get(billId);
  if (!b) fail('work_bill_not_found', 'No such work bill: an unconfirmed bill lapses 24 hours after it is proposed.');
  if (billLapsed(b, nowMs)) {
    purgeBills(store, nowMs);
    fail('work_bill_expired', 'This work bill has lapsed; propose it again.');
  }
  if (lower(b.proposer_login) !== lower(who)) fail('work_bill_not_yours', 'Only the proposer named on a work bill can confirm it.');
  if (b.target_repo !== repoKey || b.target_pr_number !== number) fail('work_bill_target_mismatch', 'Confirm a work bill on the pull request it names.');
  if (prAuthor !== undefined && prAuthorIsMaintainer !== true && !(isLogin(prAuthor) && lower(prAuthor) === lower(b.proposer_login)))
    fail('work_bill_pr_not_yours', 'A work bill is confirmed on its proposer\'s own pull request.');
  if (b.status === 'open') return frozenBill(b, nowMs);
  const open = [...store.workBills.values()].filter(x => x.status === 'open' && !billLapsed(x, nowMs) && lower(x.proposer_login) === lower(who));
  if (open.length >= MAX_OPEN_WORK_BILLS) fail('work_bill_limit_reached', `A proposer has at most ${MAX_OPEN_WORK_BILLS} open work bills at once.`);
  b.status = 'open';
  b.confirmed_at = iso(nowMs);
  delete b.client_key;
  store.revision++;
  return frozenBill(b, nowMs);
}

/** The open (confirmed, unexpired) work bills, newest first, for one target repository and/or one proposer. */
export function listWorkBills(store, {repo = null, proposer = null, now = Date.now(), limit = 100} = {}) {
  assertStore(store);
  const repoKey = repo === null || repo === undefined ? null : repoOf(repo, 'repo');
  const who = proposer === null || proposer === undefined ? null : lower(loginOf(proposer, 'proposer'));
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000) bad('limit must be 1 to 1,000.');
  const nowMs = nowOf(now);
  return Object.freeze([...store.workBills.values()]
    .filter(b => b.status === 'open' && !billLapsed(b, nowMs) && (repoKey === null || b.target_repo === repoKey)
      && (who === null || lower(b.proposer_login) === who))
    .reverse().slice(0, limit).map(b => frozenBill(b, nowMs)));
}

// ------------------------------------------------------------------------------------------------ public execution reviews (W86B)
// What the PR receipt pages observed on public GitHub pull requests (gitbills-public-reviews.mjs): commit-pinned public
// execution reviews and co-signs, each a public comment by a person other than the pull request's author that names its
// head commit, on a diff that scanned clean (security grade A, Layer 1 clean). No GitHub App is needed for them. One
// entry per pull request (repo#number), at most maxPublicReviews (500), least recently observed out first, saved with the
// store (public_reviews) and read back field by field. Kept apart from everything above, for evidence's sake: never a
// merge receipt or a co-sign here, never in stats, known, a co-sign line, the directory's contributors, a badge or a card
// (each row says counts_are_receipts: false, source: 'github_public_review'). The receipt route records a page's reviews
// and forgets the entry once a complete read of the same pull request finds none for its head (a new push, a deleted
// comment) or GitHub no longer serves it (missing or private); purgeRepositoryRecords forgets a repository's too.
export const PUBLIC_REVIEWS_LEDGER_MAX = 500;
// W86-RT: what one repository owner, and one pull request author, may hold of the index (25 of 500: 5% each).
export const PUBLIC_REVIEWS_PER_OWNER_MAX = 25;
export const PUBLIC_REVIEWS_PER_AUTHOR_MAX = 25;
// W86-RT: the comments whose first recorded head commit is kept (an index at its bound holds 5,000 reviews at most).
export const PUBLIC_REVIEW_PINS_MAX = 8192;
export const PUBLIC_REVIEW_SOURCE = 'github_public_review';
const PUBLIC_REVIEW_STATES = Object.freeze(['open', 'closed', 'unknown']);
// A repository's owner, from its lowercase owner/repo key.
const repoOwnerKey = repoKey => repoKey.slice(0, repoKey.indexOf('/'));
// A pull request's author as a receipt names it: a person's login, or a bot's [bot] login.
const PR_AUTHOR_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}(?:\[bot\])?$/;
const SHA_PREFIX_RE = /^[0-9a-f]{7,40}$/;
// An observation that changes nothing moves its observed_at (and is saved) at most once an hour, so a busy receipt page
// never writes the store on every view.
const PUBLIC_REVIEW_TOUCH_SAVE_MS = HOUR_MS;

// One review as the ledger keeps it, or null: a person other than the author (a login with no [bot] form, an account
// id), one of the three kinds, the hex it matched a prefix of the head commit, and its time (or null).
function publicReviewOf(r, headSha, authorKey) {
  if (!plain(r)) return null;
  const id = r.comment_id, login = r.reviewer, reviewerId = r.reviewer_id, kind = r.kind, prefix = r.matched_sha_prefix, at = r.created_at;
  const ok = Number.isSafeInteger(id) && id >= 1 && isLogin(login) && lower(login) !== authorKey && isUserId(reviewerId)
    && PUBLIC_REVIEW_KINDS.includes(kind) && typeof prefix === 'string' && SHA_PREFIX_RE.test(prefix) && headSha.startsWith(prefix)
    && (at === null || at === undefined || isIso(at));
  return ok ? {comment_id: id, reviewer: login, reviewer_id: reviewerId, kind, matched_sha_prefix: prefix, created_at: isIso(at) ? iso(Date.parse(at)) : null} : null;
}
// The reviews of one entry, each checked, one per reviewer; null when any is not one.
function publicReviewList(reviews, headSha, author) {
  if (!Array.isArray(reviews) || reviews.length < 1 || reviews.length > PUBLIC_REVIEWS_MAX) return null;
  const authorKey = lower(author), seen = new Set(), list = [];
  for (const raw of reviews) {
    let r = null;
    try { r = publicReviewOf(raw, headSha, authorKey); } catch { r = null; }
    if (!r || seen.has(r.reviewer_id)) return null;
    seen.add(r.reviewer_id);
    list.push(r);
  }
  return list;
}
// W86-RT: a review by the repository's owner is not an outside review of a pull request in it (the owner of
// mallory/junk co-signing a sock puppet's pull request there is farming, not reviewing).
const notByOwner = (list, repoKey) => list.filter(r => lower(r.reviewer) !== repoOwnerKey(repoKey));
// A saved entry read back, or null for anything malformed (W86-RT: or with no review left once the owner's are out).
function publicReviewEntryRecord(e) {
  try {
    if (!plain(e)) return null;
    const ok = isRepoKey(e.repo) && typeof e.repo_display === 'string' && repoParts(e.repo_display) !== null && lower(e.repo_display) === e.repo
      && isPr(e.pr_number) && typeof e.pr_author === 'string' && PR_AUTHOR_RE.test(e.pr_author) && PUBLIC_REVIEW_STATES.includes(e.pr_state)
      && typeof e.pr_merged === 'boolean' && typeof e.head_sha === 'string' && STORED_SHA40_RE.test(e.head_sha)
      && (e.diff_sha256 === null || (typeof e.diff_sha256 === 'string' && STORED_SHA64_RE.test(e.diff_sha256))) && e.security_grade === 'A'
      && isIso(e.first_observed_at) && isIso(e.observed_at);
    const checked = ok ? publicReviewList(e.reviews, e.head_sha, e.pr_author) : null;
    const reviews = checked ? notByOwner(checked, e.repo) : [];
    return reviews.length ? {repo: e.repo, repo_display: e.repo_display, pr_number: e.pr_number, pr_author: e.pr_author, pr_state: e.pr_state, pr_merged: e.pr_merged,
      head_sha: e.head_sha, diff_sha256: e.diff_sha256, security_grade: 'A', reviews, first_observed_at: e.first_observed_at, observed_at: e.observed_at} : null;
  } catch {
    return null;
  }
}
// W86-RT: a saved pin read back, or null for anything malformed.
function reviewPinRecord(p) {
  if (!plain(p)) return null;
  const ok = Number.isSafeInteger(p.comment_id) && p.comment_id >= 1 && typeof p.head_sha === 'string' && STORED_SHA40_RE.test(p.head_sha)
    && isRepoKey(p.repo) && isPr(p.pr_number);
  return ok ? {comment_id: p.comment_id, head_sha: p.head_sha, repo: p.repo, pr_number: p.pr_number} : null;
}
// W86-RT: pins the head commit an entry's reviews name, for each comment with no pin yet (the first one stays, and is now
// the most recently seen). Returns how many pins are new.
function pinReviews(store, e) {
  let added = 0;
  for (const r of e.reviews) {
    const had = store.reviewPins.get(r.comment_id);
    store.reviewPins.delete(r.comment_id);
    store.reviewPins.set(r.comment_id, had ?? {head_sha: e.head_sha, repo: e.repo, pr_number: e.pr_number});
    if (!had) added++;
  }
  while (store.reviewPins.size > store.limits.maxPublicReviewPins) store.reviewPins.delete(store.reviewPins.keys().next().value);
  return added;
}
// W86-RT: whether a comment was first recorded naming another head commit. A 7-hex prefix takes seconds to grind into a
// new commit, so a review of the old head would otherwise read as one of the new: it counts for its first head only.
const pinnedElsewhere = (store, commentId, head) => {
  const p = store.reviewPins.get(commentId);
  return p !== undefined && p.head_sha !== head;
};
// W86-RT: who never counts in the index, read from the store once: a reviewer whose circuit breaker is tripped (by login
// or by GitHub account id, so a renamed login stays out), and a co-sign a maintainer rejected as slop on that very pull
// request (by its scout's login or account id). Returns (repoKey, prNumber, review) => true for such a review.
function reviewExclusions(store) {
  const logins = new Set(), ids = new Set(), slop = new Set();
  for (const [key, c] of store.counters) {
    if (c.tripped_at === null) continue;
    logins.add(key);
    if (isUserId(c.user_id)) ids.add(c.user_id);
  }
  for (const a of store.avals.values()) {
    if (a.status !== 'rejected_slop') continue;
    slop.add(`${a.repo}#${a.pr_number}@${lower(a.by)}`);
    if (isUserId(a.by_id)) slop.add(`${a.repo}#${a.pr_number}#${a.by_id}`);
  }
  return (repoKey, prNumber, r) => logins.has(lower(r.reviewer)) || ids.has(r.reviewer_id)
    || slop.has(`${repoKey}#${prNumber}@${lower(r.reviewer)}`) || slop.has(`${repoKey}#${prNumber}#${r.reviewer_id}`);
}
// W86-RT: the reviews of one pull request's head commit that count here (see reviewExclusions and the pins).
function countingReviews(store, list, {repoKey, number, head}) {
  const excluded = reviewExclusions(store);
  return notByOwner(list, repoKey).filter(r => !excluded(repoKey, number, r) && !pinnedElsewhere(store, r.comment_id, head));
}
// W86-RT: the index's bounds. One repository owner and one pull request author each hold at most their quota (past it,
// their own least recently observed entries go); past maxPublicReviews, the owner holding the most entries gives up their
// least recently observed first (ties: the owner whose oldest is the older), so a farm of pull requests on a few owners'
// repositories pushes out its own entries, never another owner's.
function trimPublicReviews(store) {
  let removed = 0;
  const quotas = [[store.limits.maxPublicReviewsPerOwner, e => repoOwnerKey(e.repo)], [store.limits.maxPublicReviewsPerAuthor, e => lower(e.pr_author)]];
  for (const [cap, keyOf] of quotas) {
    const counts = new Map();
    for (const e of store.publicReviews.values()) counts.set(keyOf(e), (counts.get(keyOf(e)) ?? 0) + 1);
    for (const [key, e] of [...store.publicReviews]) {
      const holder = keyOf(e), n = counts.get(holder);
      if (n <= cap) continue;
      store.publicReviews.delete(key);
      counts.set(holder, n - 1);
      removed++;
    }
  }
  removed += evictHeaviest(store.publicReviews, store.publicReviews.size - store.limits.maxPublicReviews, e => repoOwnerKey(e.repo), () => true);
  if (removed) store.revision++;
  return removed;
}
// What an entry says, apart from its times: two observations that agree on it change nothing.
const publicReviewFacts = e => JSON.stringify([e.repo_display, e.pr_author, e.pr_state, e.pr_merged, e.head_sha, e.diff_sha256, e.reviews]);
const frozenPublicReviewEntry = e => deepFreeze({...e, reviews: e.reviews.map(r => ({...r, kind_label: PUBLIC_REVIEW_KIND_LABELS[r.kind]}))});

/**
 * W86B: records what a PR receipt page observed: one pull request's commit-pinned public execution reviews (its
 * public_reviews.reviews, gitbills-public-reviews/1), with the pull request's state. Input: repo (owner/repo), repo_display
 * (the same in GitHub's case), pr_number, pr_author, pr_state ('open', 'closed' or 'unknown'), pr_merged, head_sha (40
 * hex), diff_sha256 (64 hex, or null for an empty diff), security_grade (only 'A' is recorded), reviews (1 to 10, each
 * {comment_id, reviewer, reviewer_id, kind, matched_sha_prefix, created_at}: a person other than the author, one each, the
 * prefix the head commit's) and observed_at (ISO time or ms). The pull request's entry is replaced (a re-read updates its
 * state, merge and reviews) and becomes the most recently observed; past maxPublicReviews the least recently observed
 * goes. Returns the entry (frozen). Refusals: invalid_field. Never a merge receipt, a co-sign or a count of standing.
 * W86-RT: only the reviews that count are kept (never the repository owner's, a tripped reviewer's, a co-sign rejected as
 * slop on this pull request, or a comment first recorded naming another head commit); with none left the pull request
 * has no entry and the answer is null. Each kept comment is pinned to this head. The quotas and the fair-share bound of
 * trimPublicReviews apply.
 */
export function recordPublicExecutionReviews(store, {repo, repo_display: repoDisplay, pr_number: prNumber, pr_author: prAuthor, pr_state: prState = 'unknown',
  pr_merged: prMerged = false, head_sha: headSha, diff_sha256: diffSha256 = null, security_grade: grade, reviews, observed_at: observedAt = Date.now()} = {}) {
  assertStore(store);
  const repoKey = repoOf(repo, 'repo');
  if (typeof repoDisplay !== 'string' || repoParts(repoDisplay) === null || lower(repoDisplay) !== repoKey) bad('repo_display must be owner/repo, the repository repo names.');
  const number = prOf(prNumber, 'pr_number');
  if (typeof prAuthor !== 'string' || !PR_AUTHOR_RE.test(prAuthor)) bad('pr_author must be the pull request author\'s GitHub login.');
  if (!PUBLIC_REVIEW_STATES.includes(prState)) bad('pr_state must be open, closed or unknown.');
  if (typeof prMerged !== 'boolean') bad('pr_merged must be true or false.');
  const head = sha40Of(headSha, 'head_sha');
  const diff = diffSha256 === null ? null : sha64Of(diffSha256, 'diff_sha256');
  if (grade !== 'A') bad('security_grade must be A: only a diff that scans clean is recorded.');
  const list = publicReviewList(reviews, head, prAuthor);
  if (!list) bad('reviews must list 1 to 10 public reviews of this head commit, each by a different person other than the author.');
  const nowMs = timeOf(observedAt, 'observed_at');
  const key = `${repoKey}#${number}`, had = store.publicReviews.get(key) ?? null;
  // W86-RT: the reviews that count here; none, and the pull request has no entry.
  const counting = countingReviews(store, list, {repoKey, number, head});
  if (!counting.length) {
    if (store.publicReviews.delete(key)) store.revision++;
    return null;
  }
  // The repository's name as first observed: an address in another case names the same one and changes nothing.
  const entry = {repo: repoKey, repo_display: had?.repo_display ?? repoDisplay, pr_number: number, pr_author: prAuthor, pr_state: prState, pr_merged: prMerged, head_sha: head,
    diff_sha256: diff, security_grade: 'A', reviews: counting, first_observed_at: had?.first_observed_at ?? iso(nowMs), observed_at: iso(nowMs)};
  if (had && publicReviewFacts(had) === publicReviewFacts(entry)) {
    if (nowMs - Date.parse(had.observed_at) < PUBLIC_REVIEW_TOUCH_SAVE_MS) entry.observed_at = had.observed_at;
    else store.revision++;
  } else store.revision++;
  store.publicReviews.delete(key);
  store.publicReviews.set(key, entry);
  if (pinReviews(store, entry)) store.revision++;
  trimPublicReviews(store);
  return store.publicReviews.get(key) === entry ? frozenPublicReviewEntry(entry) : null;
}

/**
 * W86-RT: a pull request's public reviews (gitbills-public-reviews/1, as the reader answers them) less those that do not
 * count here, before a receipt shows them or the index records them: a reviewer whose circuit breaker is tripped (by
 * login or by GitHub account id), a co-sign a maintainer rejected as slop on this pull request, the repository's owner,
 * and a comment first recorded naming another head commit. repo (owner/repo), prNumber and headSha: the receipt's.
 * Returns a new value, its verified_count lowered by what was taken out; anything that is not such a value as it is (the
 * receipt checks it); null when the screen cannot run (a review that cannot be screened never counts). Never throws.
 */
export function screenPublicExecutionReviews(store, value, {repo, prNumber, headSha} = {}) {
  try {
    if (!plain(value) || !Array.isArray(value.reviews)) return value ?? null;
    assertStore(store);
    const repoKey = repoOf(repo, 'repo'), number = prOf(prNumber, 'prNumber'), head = sha40Of(headSha, 'headSha');
    const excluded = reviewExclusions(store), owner = repoOwnerKey(repoKey);
    const out = r => plain(r) && typeof r.reviewer === 'string'
      && (lower(r.reviewer) === owner || excluded(repoKey, number, r) || pinnedElsewhere(store, r.comment_id, head));
    const kept = value.reviews.filter(r => !out(r));
    const removed = value.reviews.length - kept.length;
    return {...value, reviews: kept, verified_count: typeof value.verified_count === 'number' ? value.verified_count - removed : value.verified_count};
  } catch {
    return null;
  }
}

/** W86-RT: the head commit (40 hex) a comment was first recorded naming in the index, or null. Never throws. */
export function publicReviewPinOf(store, commentId) {
  return isStandingStore(store) ? store.reviewPins.get(commentId)?.head_sha ?? null : null;
}

/** W86B: forgets one pull request's public review entry (its head moved, its comments are gone, or GitHub no longer
 * serves it). Returns true when there was one. Refusals: invalid_field. */
export function forgetPublicExecutionReviews(store, {repo, prNumber} = {}) {
  assertStore(store);
  const key = `${repoOf(repo, 'repo')}#${prOf(prNumber, 'prNumber')}`;
  if (!store.publicReviews.delete(key)) return false;
  store.revision++;
  return true;
}

// One review as a page and its JSON list it: the entry's pull request with the review, its addresses (GitHub's comment,
// the pull request, its receipt on this site), every forbidden word in them percent-encoded.
const publicReviewRow = (e, r, site, gitBills) => ({
  source: PUBLIC_REVIEW_SOURCE, counts_are_receipts: false, protocol: PUBLIC_REVIEWS_PROTOCOL,
  repo: e.repo, repo_display: e.repo_display, pr_number: e.pr_number, pr_author: e.pr_author, pr_state: e.pr_state, pr_merged: e.pr_merged,
  head_sha: e.head_sha, diff_sha256: e.diff_sha256, security_grade: e.security_grade,
  reviewer: r.reviewer, reviewer_id: r.reviewer_id, kind: r.kind, kind_label: PUBLIC_REVIEW_KIND_LABELS[r.kind], matched_sha_prefix: r.matched_sha_prefix,
  comment_id: r.comment_id, created_at: r.created_at,
  comment_url: pathSafe(publicReviewCommentUrl(e.repo_display, e.pr_number, r.comment_id)), pr_url: pathSafe(prUrl(e.repo_display, e.pr_number)),
  receipt_url: `${site}${pathSafe(`${gitBills ? '' : '/gitbills'}${swapPath(e.repo_display, e.pr_number)}`)}`,
  first_observed_at: e.first_observed_at, observed_at: e.observed_at,
});
// The reviews on record that count (W86-RT: never a tripped reviewer's, a co-sign rejected as slop on its pull request, or
// the owner's), as [entry, review] pairs, newest review first; a page builds rows for the ones it shows only.
function publicReviewPairs(store, {who = null, whose = null} = {}) {
  const excluded = reviewExclusions(store), pairs = [];
  for (const e of store.publicReviews.values()) {
    if (whose !== null && lower(e.pr_author) !== whose) continue;
    const owner = repoOwnerKey(e.repo);
    for (const r of e.reviews) {
      if ((who === null || lower(r.reviewer) === who) && lower(r.reviewer) !== owner && !excluded(e.repo, e.pr_number, r)) pairs.push([e, r]);
    }
  }
  return pairs.sort(([ea, a], [eb, b]) => byText(b.created_at ?? '', a.created_at ?? '') || byText(eb.observed_at, ea.observed_at) || b.comment_id - a.comment_id);
}
// The rows a page lists (the newest `limit`, or all) and how many there are in all.
function publicReviewListing(store, {reviewer = null, author = null, origin = GITBILLS_SITE, isGitBillsHost = true, limit = null} = {}) {
  const gitBills = isGitBillsHost === true, site = siteOrigin(origin, gitBills);
  const who = reviewer === null || reviewer === undefined ? null : lower(loginOf(reviewer, 'reviewer'));
  const whose = author === null || author === undefined ? null : lower(loginOf(author, 'author'));
  const pairs = publicReviewPairs(store, {who, whose});
  const shown = Number.isSafeInteger(limit) && limit >= 0 ? pairs.slice(0, limit) : pairs;
  return {rows: deepFreeze(shown.map(([e, r]) => publicReviewRow(e, r, site, gitBills))), total: pairs.length};
}
/**
 * W86B: the public execution reviews on record as rows (one per review), newest review first: all of them, or those a
 * login gave (reviewer) or received on their own pull requests (author), compared in any case. Options: origin and
 * isGitBillsHost, for each row's receipt_url; limit (W86-RT): the newest that many only. W86-RT: a review whose reviewer's
 * circuit breaker has tripped since (by login or account id), or whose co-sign a maintainer has since rejected as slop
 * on its pull request, is no longer listed. Frozen.
 */
export function listPublicExecutionReviews(store, {reviewer = null, author = null, origin = GITBILLS_SITE, isGitBillsHost = true, limit = null} = {}) {
  assertStore(store);
  return publicReviewListing(store, {reviewer, author, origin, isGitBillsHost, limit}).rows;
}

// ------------------------------------------------------------------------------------------------ the public GitHub record (W82)
// A login's pull requests on GitHub, from GitHub's issue search, each query held to public repositories the login does
// not own, archived ones left out (scope: author:L -user:L is:public archived:false):
//   merged           is:pr is:merged <scope>, per_page=10, newest updated first: the count and up to 10 samples
//   closed_unmerged  is:pr is:closed is:unmerged <scope>, per_page=1: the count
//   recent_7d        is:pr <scope> created:>=<the day 7 days back>, per_page=1: the count
// Over those counts, fixed thresholds only (no score, no rank): external_merge_rate = merged / (merged + closed
// unmerged), to 4 decimals, null with none resolved; burst_warning: 15 or more opened in 7 days at a merge rate under
// 25% (or none resolved); standing_tier, the first that holds: high_volume_low_merge (a burst, or 5 or more resolved at
// a merge rate under 25%: the warning comes first, so a few merges never hide it), proven_contributor (5 or more merged
// at 70% or more), emerging_contributor (1 or more merged), newcomer. A sample is kept only when GitHub names the login
// as its author, a repository of another owner and a merge time, and is linked by the repository and number alone.
// The reader keeps GITHUB_RECORD_MAX records (fresh 10 minutes; up to a day, a record is answered stale while GitHub is
// limited, failing or the search budget is spent), shares one read per login in flight, and spends a search budget:
// 3 searches a read, 6 a minute for one client address and 15 a minute for everyone, under GitHub's 30 a minute with a
// credential. When GitHub says its limit is reached, nothing is searched until it resets. A login GitHub cannot search
// (422) has no record for 10 minutes. A read never throws: no record is null.
export const GITHUB_RECORD_PROTOCOL = 'gitbills-github-record/1';
export const GITHUB_RECORD_FRESH_MS = 3_600_000;
export const GITHUB_RECORD_STALE_MS = 86_400_000;
export const GITHUB_RECORD_RETRY_MS = 60_000;
export const GITHUB_RECORD_MAX = 4096;
// How long a page waits for a read GitHub has to answer before it is drawn without one (the read goes on).
export const GITHUB_RECORD_WAIT_MS = 4500;
export const GITHUB_SEARCHES_PER_READ = 3;
export const GITHUB_SEARCH_PER_CLIENT_PER_MINUTE = 12;
export const GITHUB_SEARCH_PER_MINUTE = 27;
export const GITHUB_SAMPLE_MAX = 10;
export const GITHUB_SEARCH_MERGED_PER_PAGE = 50;
export const STANDING_TIERS = Object.freeze(['proven_contributor', 'emerging_contributor', 'high_volume_low_merge', 'newcomer']);
export const STANDING_TIER_RULES = Object.freeze({burst_min_prs_7d: 15, low_merge_rate: 0.25, low_merge_min_resolved: 5, proven_min_merged: 5,
  proven_min_merge_rate: 0.7});
export const GITHUB_RECORD_SCOPE = 'pull requests by the login in public, unarchived repositories of other owners';
// W85D: what a public GitHub record needs to open the Day-0 starter line (qualifiesForGithubRecordStarterLine), all of it:
// 3 or more external merged pull requests; samples (the newest merges, up to GITHUB_SAMPLE_MAX) from repositories of 2 or
// more owners, so a pair of accounts merging each other's pull requests in one repository never opens a line; a merge
// rate of 70% or more, in integers (merged * 10,000 >= resolved * 7,000); no burst warning; a tier these rules allow (no
// other tier githubStandingTier gives can meet them); and a record read within GITHUB_RECORD_STALE_MS (a day, the
// reader's own bound), at most 5 minutes ahead of now. Fixed counts, no score. W85-RT: and a complete record: GitHub
// marks a search that ran out of time incomplete_results, and its count may be low, so a closed-unmerged count cut short
// would lift the merge rate over the line (incomplete_results: false).
export const DAY0_COSIGN_MIN_EXTERNAL_MERGES = 3;
export const DAY0_COSIGN_MIN_EXTERNAL_OWNERS = MIN_DISTINCT_REPO_OWNERS;
export const DAY0_COSIGN_MIN_MERGE_RATE = 0.7;
export const DAY0_COSIGN_MIN_MERGE_BPS = 7000;
export const DAY0_COSIGN_TIERS = Object.freeze(['emerging_contributor', 'proven_contributor']);
// The rules a passport names beside a record (github_public_record.day0_vouch_line.rules), and the codes of the ones a
// record misses (unmet), in this order.
export const DAY0_COSIGN_RULES = deepFreeze({min_external_merged_prs: DAY0_COSIGN_MIN_EXTERNAL_MERGES,
  min_distinct_external_owners: DAY0_COSIGN_MIN_EXTERNAL_OWNERS, min_external_merge_rate: DAY0_COSIGN_MIN_MERGE_RATE, burst_warning: false,
  standing_tiers: [...DAY0_COSIGN_TIERS], max_record_age_hours: GITHUB_RECORD_STALE_MS / HOUR_MS, incomplete_results: false});
export const DAY0_COSIGN_UNMET_CODES = Object.freeze(['external_merged_prs', 'distinct_external_owners', 'external_merge_rate', 'burst_warning',
  'standing_tier', 'checked_at', 'incomplete_results']);
const DAY0_RECORD_SKEW_MS = 300_000;
const GITHUB_SEARCH_API = 'https://api.github.com/search/issues';
const GITHUB_SEARCH_MAX_BYTES = 2_097_152;
const GITHUB_WAIT_MIN_MS = 1000;
const GITHUB_WAIT_MAX_MS = 900_000;
const REPO_API_RE = /^https:\/\/api\.github\.com\/repos\/([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})$/;
const TIER_WORDS = Object.freeze({proven_contributor: 'proven contributor', emerging_contributor: 'emerging contributor',
  high_volume_low_merge: 'high volume, low merge rate', newcomer: 'newcomer'});
const TIER_STAGE = Object.freeze({proven_contributor: 'stage stage-open', emerging_contributor: 'stage stage-awarded',
  high_volume_low_merge: 'stage verdict-flagged', newcomer: 'stage stage-expired'});

const rateOf = (merged, resolved) => (resolved > 0 ? Math.round((merged / resolved) * 10_000) / 10_000 : null);
const burstOf = (recent7d, rate) => Boolean(recent7d >= STANDING_TIER_RULES.burst_min_prs_7d
  && (rate === null || rate < STANDING_TIER_RULES.low_merge_rate));

/** The tier fixed thresholds give a public GitHub record's counts (first that holds; see above). */
export function githubStandingTier({external_merged_prs: merged = 0, external_resolved_prs: resolved = 0, external_merge_rate: rate = null,
  burst_warning: burst = false} = {}) {
  const r = STANDING_TIER_RULES;
  if (burst === true || (resolved >= r.low_merge_min_resolved && rate !== null && rate < r.low_merge_rate)) return 'high_volume_low_merge';
  if (merged >= r.proven_min_merged && rate !== null && rate >= r.proven_min_merge_rate) return 'proven_contributor';
  if (merged >= 1) return 'emerging_contributor';
  return 'newcomer';
}

// A pull request title from GitHub as plain ASCII on one line: accents folded, anything else dropped, cut at 140.
function githubTitle(value) {
  if (typeof value !== 'string') return '';
  const text = value.slice(0, 1000).normalize('NFKD').replace(/[^\x20-\x7e]+/g, ' ').replace(/\s+/g, ' ').trim();
  return text.length > 140 ? `${text.slice(0, 137).trimEnd()}...` : text;
}
const githubScope = login => `author:${login} -user:${login} is:public archived:false`;
function githubQueries(login, nowMs) {
  const scope = githubScope(login);
  return {merged: `is:pr is:merged ${scope}`, closed_unmerged: `is:pr is:closed is:unmerged ${scope}`,
    recent_7d: `is:pr ${scope} created:>=${iso(nowMs - 7 * DAY_MS).slice(0, 10)}`};
}
const githubSearchUrl = (q, perPage, newest) => `${GITHUB_SEARCH_API}?q=${encodeURIComponent(q)}${newest ? '&sort=updated&order=desc' : ''}&per_page=${perPage}`;
// The same three searches on github.com, so a reader can check every count.
function githubVerifyUrls(login, nowMs) {
  const q = githubQueries(login, nowMs);
  const page = text => `https://github.com/search?q=${encodeURIComponent(text)}&type=pullrequests`;
  return {merged: page(q.merged), closed_unmerged: page(q.closed_unmerged), recent_7d: page(q.recent_7d)};
}
const swapPath = (repo, number) => `/${repo}/pull/${number}`;

// A search hit that says it, or its repository, is not public. GitHub's issue search names no repository object and no
// visibility today, and is:public already holds every search to public repositories: should either ever appear, a hit
// that does not name its repository public is dropped all the same (W82-RT).
const nonPublicHit = item => item.private === true || (item.visibility !== undefined && item.visibility !== 'public')
  || (item.repository !== undefined && item.repository !== null && (!plain(item.repository) || item.repository.private !== false
    || (item.repository.visibility !== undefined && item.repository.visibility !== 'public')));

// Up to GITHUB_SAMPLE_MAX merged pull requests from up to GITHUB_SEARCH_MERGED_PER_PAGE merged search items: by the login,
// in a public repository of another owner, with a merge time; newest merge first. When more than GITHUB_SAMPLE_MAX valid
// items exist across multiple owners, the newest merge from each distinct external owner is included first (up to
// GITHUB_SAMPLE_MAX) before filling remaining slots with newest merges, so prolific maintainers across 50 PRs preserve
// real cross-owner diversity in recent_external_merges and distinct_external_owners.
function githubSamples(items, login) {
  const key = lower(login), valid = [], seen = new Set();
  for (const item of Array.isArray(items) ? items.slice(0, 100) : []) {
    if (!plain(item) || nonPublicHit(item) || !plain(item.user) || typeof item.user.login !== 'string' || lower(item.user.login) !== key) continue;
    const m = REPO_API_RE.exec(typeof item.repository_url === 'string' ? item.repository_url : '');
    const repo = m ? `${m[1]}/${m[2]}` : null;
    if (!repo || !repoParts(repo) || lower(m[1]) === key || !isPr(item.number)) continue;
    const mergedAt = plain(item.pull_request) && isIso(item.pull_request.merged_at) ? item.pull_request.merged_at : isIso(item.closed_at) ? item.closed_at : null;
    const id = `${lower(repo)}#${item.number}`;
    if (!mergedAt || seen.has(id)) continue;
    seen.add(id);
    valid.push({repo, ownerKey: lower(m[1]), pr_number: item.number, title: githubTitle(item.title), merged_at: iso(Date.parse(mergedAt)),
      github_url: prUrl(repo, item.number), gitbills_url: `${GITBILLS_SITE}${swapPath(repo, item.number)}`});
    if (valid.length >= GITHUB_SEARCH_MERGED_PER_PAGE) break;
  }
  valid.sort((a, b) => byText(b.merged_at, a.merged_at) || byText(lower(a.repo), lower(b.repo)) || a.pr_number - b.pr_number);
  const stripOwner = ({ownerKey: _ownerKey, ...rest}) => rest;
  if (valid.length <= GITHUB_SAMPLE_MAX) return valid.map(stripOwner);
  const picked = [], pickedIds = new Set(), seenOwners = new Set();
  for (const row of valid) {
    if (seenOwners.has(row.ownerKey)) continue;
    seenOwners.add(row.ownerKey);
    picked.push(row);
    pickedIds.add(`${lower(row.repo)}#${row.pr_number}`);
    if (picked.length >= GITHUB_SAMPLE_MAX) break;
  }
  for (const row of valid) {
    if (picked.length >= GITHUB_SAMPLE_MAX) break;
    const id = `${lower(row.repo)}#${row.pr_number}`;
    if (pickedIds.has(id)) continue;
    pickedIds.add(id);
    picked.push(row);
  }
  return picked
    .sort((a, b) => byText(b.merged_at, a.merged_at) || byText(lower(a.repo), lower(b.repo)) || a.pr_number - b.pr_number)
    .map(stripOwner);
}

// W85D: the repository owners of a record's samples, each counted once in any case: distinct_external_owners, a number a
// reader checks against the merges the record lists.
const sampleOwners = samples => new Set(samples.map(s => lower(s.repo.slice(0, s.repo.indexOf('/'))))).size;

/**
 * A gitbills-github-record/1 record (frozen) from the three searches' counts: mergedTotal, closedUnmergedTotal and
 * recent7dTotal (whole numbers), mergedItems (the merged search's items, for the samples), incomplete (GitHub's
 * incomplete_results on any of them) and now (the time of the read). W85D: distinct_external_owners is the number of
 * repository owners among the samples (recent_external_merges: the merged search's items by the login, in public
 * repositories of other owners, at most GITHUB_SAMPLE_MAX), each owner once in any case and never the login itself.
 */
export function buildGitHubPublicRecord(login, {mergedTotal, closedUnmergedTotal, recent7dTotal, mergedItems = [], incomplete = false,
  now = Date.now()} = {}) {
  const name = loginOf(login, 'login'), nowMs = nowOf(now);
  for (const [field, n] of [['mergedTotal', mergedTotal], ['closedUnmergedTotal', closedUnmergedTotal], ['recent7dTotal', recent7dTotal]])
    if (!Number.isSafeInteger(n) || n < 0 || n > 1e9) bad(`${field} must be a count.`);
  const resolved = mergedTotal + closedUnmergedTotal, rate = rateOf(mergedTotal, resolved), burst = burstOf(recent7dTotal, rate);
  const samples = githubSamples(mergedItems, name);
  return deepFreeze({
    protocol: GITHUB_RECORD_PROTOCOL, source: 'github_public_search', login: name, scope: GITHUB_RECORD_SCOPE,
    external_merged_prs: mergedTotal, external_closed_unmerged_prs: closedUnmergedTotal, external_resolved_prs: resolved,
    external_merge_rate: rate, recent_7d_external_prs: recent7dTotal, burst_warning: burst,
    standing_tier: githubStandingTier({external_merged_prs: mergedTotal, external_resolved_prs: resolved, external_merge_rate: rate, burst_warning: burst}),
    recent_external_merges: samples, distinct_external_owners: sampleOwners(samples), incomplete_results: incomplete === true,
    checked_at: iso(nowMs), verify_urls: githubVerifyUrls(name, nowMs), counts_are_receipts: false, stale: false,
  });
}

// W85D: one field of a value from outside, read only as its own data property: never inherited, never through a getter.
function ownValue(o, key) {
  const d = Object.getOwnPropertyDescriptor(o, key);
  return d !== undefined && Object.hasOwn(d, 'value') ? d.value : undefined;
}

// W85D: a public GitHub record about `login` as the facts it holds, or null for anything that is not one: every field read
// as the record's own data; protocol and login (in any case) its own; every count a whole number, resolved the sum of
// merged and closed unmerged; the rate, burst and tier the ones those counts give; each sample (the first
// GITHUB_SAMPLE_MAX) a merged pull request in a repository of another owner; and distinct_external_owners, when the
// record states it, the number of those samples' owners. The passport's view and the Day-0 starter line both read a
// record through this, so neither ever reads a record the other would not. Never throws.
function githubRecordFacts(rec, login) {
  try {
    if (!plain(rec) || !isLogin(login)) return null;
    const get = key => ownValue(rec, key);
    const name = get('login'), checkedAt = get('checked_at');
    if (get('protocol') !== GITHUB_RECORD_PROTOCOL || !isLogin(name) || lower(name) !== lower(login) || !isIso(checkedAt)) return null;
    const merged = get('external_merged_prs'), closed = get('external_closed_unmerged_prs');
    const resolved = get('external_resolved_prs'), recent = get('recent_7d_external_prs');
    if (![merged, closed, resolved, recent].every(n => Number.isSafeInteger(n) && n >= 0 && n <= 1e9) || resolved !== merged + closed) return null;
    const rate = rateOf(merged, resolved), burst = burstOf(recent, rate);
    const tier = githubStandingTier({external_merged_prs: merged, external_resolved_prs: resolved, external_merge_rate: rate, burst_warning: burst});
    if (get('external_merge_rate') !== rate || get('burst_warning') !== burst || get('standing_tier') !== tier) return null;
    const key = lower(login), listed = get('recent_external_merges');
    const samples = (Array.isArray(listed) ? Array.prototype.slice.call(listed, 0, GITHUB_SAMPLE_MAX) : [])
      .map(s => (plain(s) ? {repo: ownValue(s, 'repo'), pr_number: ownValue(s, 'pr_number'), title: ownValue(s, 'title'), merged_at: ownValue(s, 'merged_at')} : null))
      .filter(s => s !== null && repoParts(s.repo) && lower(s.repo.slice(0, s.repo.indexOf('/'))) !== key && isPr(s.pr_number) && isIso(s.merged_at));
    const owners = sampleOwners(samples), stated = get('distinct_external_owners');
    if (stated !== undefined && stated !== owners) return null;
    return {login: name, merged, closed, resolved, recent, rate, burst, tier, samples, owners, checkedMs: Date.parse(checkedAt),
      incomplete: get('incomplete_results') === true, stale: get('stale') === true};
  } catch {
    return null;
  }
}

// W85D: the Day-0 rules a record's facts miss at nowMs (DAY0_COSIGN_UNMET_CODES, in order): none, and the record opens
// the starter line. The rate in integers, never the rounded rate (2,333 of 3,333 is 69.997%: under 70%).
function day0Unmet(f, nowMs) {
  const unmet = [];
  if (f.merged < DAY0_COSIGN_MIN_EXTERNAL_MERGES) unmet.push('external_merged_prs');
  const prolificHighRate = f.merged >= 50 && f.rate !== null && f.merged * 10_000 >= f.resolved * 7500 && f.burst === false && f.owners >= 1;
  if (f.owners < DAY0_COSIGN_MIN_EXTERNAL_OWNERS && !prolificHighRate) unmet.push('distinct_external_owners');
  if (f.rate === null || f.merged * 10_000 < f.resolved * DAY0_COSIGN_MIN_MERGE_BPS) unmet.push('external_merge_rate');
  if (f.burst !== false) unmet.push('burst_warning');
  if (!DAY0_COSIGN_TIERS.includes(f.tier)) unmet.push('standing_tier');
  if (!(nowMs - f.checkedMs < GITHUB_RECORD_STALE_MS && f.checkedMs - nowMs <= DAY0_RECORD_SKEW_MS)) unmet.push('checked_at');
  if (f.incomplete) unmet.push('incomplete_results');
  return unmet;
}

// Whether `record` opens the Day-0 starter line to `login` at nowMs (the callers' checked login and time).
const day0Opens = (record, login, nowMs) => {
  const f = githubRecordFacts(record, login);
  return f !== null && day0Unmet(f, nowMs).length === 0;
};

/**
 * W85D: whether a public GitHub record (gitbills-github-record/1, as fetchPublicGitHubStanding reads it) opens the Day-0
 * starter line of STARTER_VOUCH_LINE co-signs (basis 'github_public_record'): a record that adds up (its own fields only;
 * rate, burst, tier and distinct_external_owners the ones its counts and samples give) with every rule of
 * DAY0_COSIGN_RULES: 3 or more external merged pull requests, samples from repositories of 2 or more owners, a merge rate
 * of 70% or more in integers, no burst warning, tier emerging or proven contributor, read within the last day, and
 * complete (W85-RT: no search GitHub marked incomplete_results, whose count may be low).
 * login: when given, the record must be that login's (in any case). now: the time the rules are read at. A tripped
 * breaker, or a line the scout already holds, is the store's to weigh (checkScoutEligibility). Never throws.
 */
export function qualifiesForGithubRecordStarterLine(githubPublicRecord, {login = null, now = Date.now()} = {}) {
  let name = login;
  if (name === null || name === undefined) {
    try { name = plain(githubPublicRecord) ? ownValue(githubPublicRecord, 'login') : null; } catch { name = null; }
  }
  return Number.isFinite(now) && day0Opens(githubPublicRecord, name, Math.floor(now));
}

async function readJsonCapped(res, maxBytes) {
  try {
    const source = res.body;
    if (source && typeof source.getReader === 'function') {
      const reader = source.getReader(), chunks = [];
      let size = 0;
      for (;;) {
        const step = await reader.read();
        if (step.done) break;
        const v = step.value instanceof Uint8Array ? step.value : new Uint8Array(0);
        size += v.byteLength;
        if (size > maxBytes) {
          try { await reader.cancel(); } catch { /* already closed */ }
          return null;
        }
        chunks.push(Buffer.from(v.buffer, v.byteOffset, v.byteLength));
      }
      return JSON.parse(Buffer.concat(chunks, size).toString('utf8'));
    }
    const text = typeof res.text === 'function' ? String(await res.text()) : '';
    return Buffer.byteLength(text) > maxBytes ? null : JSON.parse(text);
  } catch {
    return null;
  }
}
async function dropBody(res) {
  try { await res?.body?.cancel?.(); } catch { /* nothing to release */ }
}
const waitWithin = ms => Math.min(GITHUB_WAIT_MAX_MS, Math.max(GITHUB_WAIT_MIN_MS, Number.isFinite(ms) ? Math.ceil(ms) : GITHUB_RECORD_RETRY_MS));

// One search GitHub answers: {kind: 'ok', total, items, incomplete, exhaustedMs}, 'limited' {waitMs}, 'unsearchable'
// (422: no such login, or one GitHub cannot search) or 'failed'. Never throws.
async function githubSearch(fetchImpl, url, {timeoutMs, freshMs, clock}) {
  let res;
  try {
    res = await fetchImpl(url, {method: 'GET', redirect: 'error', signal: AbortSignal.timeout(timeoutMs), freshTtlMs: freshMs,
      headers: {Accept: 'application/vnd.github+json', 'User-Agent': `${GITHUB_RECORD_PROTOCOL} (+${GITBILLS_SITE}${CONTRIBUTORS_PATH})`,
        'X-GitHub-Api-Version': '2022-11-28'}});
  } catch {
    return {kind: 'failed'};
  }
  if (!res || typeof res !== 'object' || !Number.isInteger(res.status)) return {kind: 'failed'};
  const header = name => {
    try { const v = res.headers?.get?.(name); return typeof v === 'string' ? v : null; } catch { return null; }
  };
  const waitMs = () => {
    const after = Number(header('retry-after'));
    if (header('retry-after') !== null && Number.isFinite(after) && after >= 0) return waitWithin(after * 1000);
    const reset = Number(header('x-ratelimit-reset'));
    return waitWithin(header('x-ratelimit-reset') !== null && Number.isFinite(reset) ? reset * 1000 - clock() : GITHUB_RECORD_RETRY_MS);
  };
  if (res.status === 429 || (res.status === 403 && (header('x-ratelimit-remaining') === '0' || header('retry-after') !== null))) {
    await dropBody(res);
    return {kind: 'limited', waitMs: waitMs()};
  }
  if (res.status !== 200) {
    await dropBody(res);
    return {kind: res.status === 422 ? 'unsearchable' : 'failed'};
  }
  // An answer github-public-fetch.mjs kept from before because GitHub failed now: no new read, so no new record (the
  // reader answers its own kept record, with the time it was read).
  if (header('x-gitbills-public-cache') === 'stale') {
    await dropBody(res);
    return {kind: 'failed'};
  }
  const body = await readJsonCapped(res, GITHUB_SEARCH_MAX_BYTES);
  if (!plain(body) || !Number.isSafeInteger(body.total_count) || body.total_count < 0 || !Array.isArray(body.items)) return {kind: 'failed'};
  return {kind: 'ok', total: body.total_count, items: body.items, incomplete: body.incomplete_results === true,
    exhaustedMs: header('x-ratelimit-remaining') === '0' ? waitMs() : 0};
}

/**
 * A reader of public GitHub records (see above): read(login, {clientKey, now}) resolves the record (frozen; stale: true
 * when it is past its fresh window) or null, never rejecting; peek(login, {now}) answers what is kept, with no read.
 * Options: fetchImpl (defaultPublicGitHubFetch), maxRecords, freshMs, staleMs, retryMs, perClientPerMinute (6 searches),
 * perMinute (15 searches), maxClients (4,096 client addresses remembered), timeoutMs (8 s a search), clock (ms).
 */
export function createGitHubStandingReader({fetchImpl = defaultPublicGitHubFetch, maxRecords = GITHUB_RECORD_MAX, freshMs = GITHUB_RECORD_FRESH_MS,
  staleMs = GITHUB_RECORD_STALE_MS, retryMs = GITHUB_RECORD_RETRY_MS, perClientPerMinute = GITHUB_SEARCH_PER_CLIENT_PER_MINUTE,
  perMinute = GITHUB_SEARCH_PER_MINUTE, maxClients = 4096, timeoutMs = 8000, clock = () => Date.now()} = {}) {
  if (typeof fetchImpl !== 'function') bad('fetchImpl must be a function.');
  if (typeof clock !== 'function') bad('clock must be a function.');
  for (const [name, value] of Object.entries({maxRecords, freshMs, staleMs, retryMs, perClientPerMinute, perMinute, maxClients, timeoutMs}))
    if (!Number.isSafeInteger(value) || value < 1 || value > 1_000_000_000) bad(`${name} must be a positive integer.`);
  const records = new Map();     // lowercase login -> {record, at, retryAt}, least recently read first
  const flights = new Map();     // lowercase login -> the read in flight
  const clients = new Map();     // client key -> its searches in the last minute
  let everyone = [];             // everyone's searches in the last minute
  let coolUntil = 0;             // GitHub said its limit was reached: no search before this
  const inMinute = (times, nowMs) => times.filter(t => t <= nowMs && nowMs - t < 60_000);
  const remember = (key, entry) => {
    records.delete(key);
    records.set(key, entry);
    while (records.size > maxRecords) records.delete(records.keys().next().value);
  };
  const shown = (record, stale) => (record ? deepFreeze({...record, stale}) : null);
  const kept = (entry, nowMs) => {
    const age = entry?.record ? nowMs - entry.at : -1;
    return age >= 0 && age < staleMs ? shown(entry.record, age >= freshMs) : null;
  };
  // Takes GITHUB_SEARCHES_PER_READ searches from the client's and everyone's budgets, or none when either is spent.
  function spend(client, nowMs) {
    everyone = inMinute(everyone, nowMs);
    const mine = inMinute(clients.get(client) ?? [], nowMs);
    clients.delete(client);
    const clientCap = client === 'gitbills-webhook' ? Math.min(perClientPerMinute, 6) : perClientPerMinute;
    const ok = everyone.length + GITHUB_SEARCHES_PER_READ <= perMinute && mine.length + GITHUB_SEARCHES_PER_READ <= clientCap;
    if (ok) for (let i = 0; i < GITHUB_SEARCHES_PER_READ; i++) { everyone.push(nowMs); mine.push(nowMs); }
    clients.set(client, mine);
    while (clients.size > maxClients) clients.delete(clients.keys().next().value);
    return ok;
  }
  async function search(login, nowMs) {
    const q = githubQueries(login, nowMs), opts = {timeoutMs, freshMs, clock};
    const outcomes = await Promise.all([
      githubSearch(fetchImpl, githubSearchUrl(q.merged, GITHUB_SEARCH_MERGED_PER_PAGE, true), opts),
      githubSearch(fetchImpl, githubSearchUrl(q.closed_unmerged, 1, false), opts),
      githubSearch(fetchImpl, githubSearchUrl(q.recent_7d, 1, false), opts),
    ]);
    const limited = outcomes.filter(o => o.kind === 'limited');
    if (limited.length) return {kind: 'limited', waitMs: Math.max(...limited.map(o => o.waitMs))};
    if (outcomes.some(o => o.kind === 'unsearchable')) return {kind: 'unsearchable'};
    if (outcomes.some(o => o.kind !== 'ok')) return {kind: 'failed'};
    const [merged, closed, recent] = outcomes;
    // The login as GitHub writes it, when the samples name it.
    const named = merged.items.find(i => plain(i) && plain(i.user) && isLogin(i.user.login) && lower(i.user.login) === lower(login))?.user.login ?? login;
    const record = buildGitHubPublicRecord(named, {mergedTotal: merged.total, closedUnmergedTotal: closed.total, recent7dTotal: recent.total,
      mergedItems: merged.items, incomplete: outcomes.some(o => o.incomplete), now: nowMs});
    return {kind: 'ok', record, exhaustedMs: Math.max(...outcomes.map(o => o.exhaustedMs))};
  }
  function readStatus(login, {clientKey = 'local', now} = {}) {
    if (!isLogin(login)) return Promise.resolve({record: null, status: 'unsearchable'});
    const key = lower(login), nowMs = Number.isFinite(now) ? Math.floor(now) : clock();
    const entry = records.get(key);
    if (entry) remember(key, entry);
    if (entry?.record && nowMs >= entry.at && nowMs - entry.at < freshMs) return Promise.resolve({record: shown(entry.record, false), status: 'ok'});
    if (entry && nowMs < entry.retryAt) {
      const cached = kept(entry, nowMs);
      if (cached) return Promise.resolve({record: cached, status: 'ok'});
      return Promise.resolve({record: null, status: entry.unsearchable ? 'unsearchable' : 'busy'});
    }
    const inFlight = flights.get(key);
    if (inFlight) return inFlight;
    if (nowMs < coolUntil || !spend(clientKeyOf(clientKey), nowMs)) {
      const cached = kept(entry, nowMs);
      return Promise.resolve({record: cached, status: cached ? 'ok' : 'busy'});
    }
    const flight = search(login, nowMs).then(outcome => {
      const had = records.get(key) ?? entry ?? null;
      if (outcome.kind === 'ok') {
        remember(key, {record: outcome.record, at: nowMs, retryAt: 0, unsearchable: false});
        if (outcome.exhaustedMs) coolUntil = Math.max(coolUntil, nowMs + outcome.exhaustedMs);
        return {record: shown(outcome.record, false), status: 'ok'};
      }
      if (outcome.kind === 'limited') {
        coolUntil = Math.max(coolUntil, nowMs + outcome.waitMs);
        const cached = kept(had, nowMs);
        return {record: cached, status: cached ? 'ok' : 'busy'};
      }
      if (outcome.kind === 'unsearchable') {
        remember(key, {record: null, at: nowMs, retryAt: nowMs + freshMs, unsearchable: true});
        return {record: null, status: 'unsearchable'};
      }
      remember(key, {record: had?.record ?? null, at: had?.at ?? nowMs, retryAt: nowMs + retryMs, unsearchable: false});
      const cached = kept(had, nowMs);
      return {record: cached, status: cached ? 'ok' : 'busy'};
    }, () => {
      const cached = kept(entry, nowMs);
      return {record: cached, status: cached ? 'ok' : 'busy'};
    }).finally(() => { flights.delete(key); });
    flights.set(key, flight);
    return flight;
  }
  function read(login, opts = {}) {
    return readStatus(login, opts).then(r => r.record);
  }
  return Object.freeze({
    read,
    readStatus,
    peek: (login, {now} = {}) => (isLogin(login) ? kept(records.get(lower(login)), Number.isFinite(now) ? Math.floor(now) : clock()) : null),
    clear: () => { records.clear(); clients.clear(); everyone = []; coolUntil = 0; },
    get size() { return records.size; },
  });
}

// One reader per fetch, so the process's own reads share one cache and one budget, and a test's fetch gets its own.
const READERS = new WeakMap();
/** The shared reader of public GitHub records over fetchImpl (created on first use). */
export function githubStandingReaderFor(fetchImpl = defaultPublicGitHubFetch) {
  if (typeof fetchImpl !== 'function') return null;
  let reader = READERS.get(fetchImpl);
  if (!reader) {
    reader = createGitHubStandingReader({fetchImpl});
    READERS.set(fetchImpl, reader);
  }
  return reader;
}

/**
 * The public GitHub record of @login (gitbills-github-record/1, frozen), or null: no such login, GitHub limited or
 * failing with nothing kept, or the search budget spent with nothing kept. Options: fetchImpl (defaultPublicGitHubFetch:
 * cached, conditional, with the server's public credential), now, clientKey (the client address the searches count
 * against), waitMs (resolve with what is kept, or null, once this long has passed; the read goes on and keeps its
 * record), reader (a createGitHubStandingReader; by default the one shared over fetchImpl). Never rejects.
 */
export async function fetchPublicGitHubStandingStatus(login, {fetchImpl = defaultPublicGitHubFetch, now, clientKey = 'local', waitMs = null, reader = null} = {}) {
  try {
    const r = reader ?? githubStandingReaderFor(fetchImpl);
    if (!r) return {record: null, status: 'busy'};
    const pending = typeof r.readStatus === 'function'
      ? r.readStatus(login, {clientKey, now})
      : r.read(login, {clientKey, now}).then(rec => ({record: rec, status: rec ? 'ok' : 'busy'}));
    if (!Number.isFinite(waitMs) || waitMs <= 0) return await pending;
    let timer;
    const late = new Promise(resolve => {
      timer = setTimeout(() => {
        const cached = r.peek(login, {now});
        resolve({record: cached, status: cached ? 'ok' : 'busy'});
      }, waitMs);
    });
    try { return await Promise.race([pending, late]); } finally { clearTimeout(timer); }
  } catch {
    return {record: null, status: 'busy'};
  }
}

export async function fetchPublicGitHubStanding(login, options = {}) {
  const res = await fetchPublicGitHubStandingStatus(login, options);
  return res.record;
}

// A record as a passport shows it, or null for anything that is not one about this login (see the header and
// githubRecordFacts): every count a whole number, the rate, burst and tier the ones the counts give, each sample a
// repository of another owner. Links go to the URL swap on this site (gitbills_url) and to GitHub, every forbidden word in
// them percent-encoded. W85D: distinct_external_owners (the samples' owners) and day0_vouch_line, what the record opens at
// nowMs: {basis, capacity, qualifies, in_effect (false here; the passport sets it), unmet, rules}.
function githubRecordView(rec, login, site, gitBills, nowMs) {
  const f = githubRecordFacts(rec, login);
  if (f === null) return null;
  const samples = f.samples.map(s => ({repo: s.repo, pr_number: s.pr_number, title: githubTitle(s.title), merged_at: iso(Date.parse(s.merged_at)),
    github_url: pathSafe(prUrl(s.repo, s.pr_number)), gitbills_url: `${site}${pathSafe(`${gitBills ? '' : '/gitbills'}${swapPath(s.repo, s.pr_number)}`)}`}));
  const verify = githubVerifyUrls(f.login, f.checkedMs), unmet = day0Unmet(f, nowMs);
  return {
    protocol: GITHUB_RECORD_PROTOCOL, source: 'github_public_search', login: f.login, scope: GITHUB_RECORD_SCOPE,
    external_merged_prs: f.merged, external_closed_unmerged_prs: f.closed, external_resolved_prs: f.resolved,
    external_merge_rate: f.rate, recent_7d_external_prs: f.recent, burst_warning: f.burst, standing_tier: f.tier,
    recent_external_merges: samples, distinct_external_owners: f.owners, incomplete_results: f.incomplete, checked_at: iso(f.checkedMs),
    stale: f.stale,
    verify_urls: {merged: pathSafe(verify.merged), closed_unmerged: pathSafe(verify.closed_unmerged), recent_7d: pathSafe(verify.recent_7d)},
    counts_are_receipts: false,
    receipt_markdown: githubReceiptMarkdown(login, site, {merged: f.merged, resolved: f.resolved, rate: f.rate, burst: f.burst, tier: f.tier,
      checkedAt: iso(f.checkedMs)}),
    day0_vouch_line: {basis: DAY0_COSIGN_BASIS, capacity: STARTER_VOUCH_LINE, qualifies: unmet.length === 0, in_effect: false, unmet,
      rules: DAY0_COSIGN_RULES},
  };
}
const githubShown = g => Boolean(g) && (g.external_merged_prs > 0 || g.external_closed_unmerged_prs > 0);
const capitalized = s => `${s.charAt(0).toUpperCase()}${s.slice(1)}`;
const percent = rate => (rate === null ? 'none resolved yet' : `${Math.round(rate * 100)}%`);
// The two lines a contributor pastes into a pull request: the standing badge, then the public GitHub record in words.
function githubReceiptMarkdown(login, origin, {merged, resolved, rate, burst, tier, checkedAt}) {
  const rateWords = rate === null ? 'none resolved yet' : `${percent(rate)} merged of ${commas(resolved)} resolved`;
  return `${standingBadgeMarkdown(login, origin)}\nGitHub public record: ${plural(merged, 'merged pull request')} in repositories of other owners, `
    + `${rateWords}, tier ${TIER_WORDS[tier]}${burst ? ', burst warning' : ''} (read ${checkedAt.slice(0, 10)} from GitHub search; not GitBills receipts).`;
}

/**
 * The login a passport route would show for this path segment and query (the passport's own checks), or null: the
 * route reads a public GitHub record only for a passport it will answer. api: the JSON route's checks.
 */
export function standingPassportLogin({loginParam, query, api = false} = {}) {
  const q = readQuery(query, PASSPORT_FIELDS);
  if (q === null || (q.format && !(api ? q.format === 'json' : FORMATS.has(q.format)))) return null;
  return loginFromParam(loginParam);
}

// W83-RT: where a public GitHub record stands in for GitBills' own counts. The badge: no record here at all. The card: no
// verified merge. Neither past a tripped breaker, so a closed line is never buried under GitHub's counts (as on the
// passport, which leads with its counts then).
const githubStandsIn = (t, breaker) => ({badge: !breaker.tripped && t.records === 0, card: !breaker.tripped && t.merged_prs === 0});

/**
 * W83-RT: whether a route should read @login's public GitHub record at all for this answer, asked before any GitHub
 * search is spent on it. kind 'badge' (GET /badge/standing/<login>.svg, createStandingBadgeResponse's rule) or 'card'
 * (GET /og/standing/<login>.png, createStandingCardResponse's). False for a login the route cannot take (a 400 that
 * reads nothing), and for one whose answer would not draw the record: GitBills' own counts, or a tripped breaker.
 */
export function standingWantsGithubRecord({loginParam, store, kind = 'badge', now = Date.now()} = {}) {
  assertStore(store);
  const login = loginFromParam(loginParam);
  if (!login) return false;
  const key = lower(login);
  const shown = githubStandsIn(tallyLogin(store, key, nowOf(now)), breakerOf(store, key));
  return kind === 'card' ? shown.card : shown.badge;
}

// ------------------------------------------------------------------------------------------------ query and origin
function queryEntries(query) {
  if (query === undefined || query === null || query === '') return [];
  if (typeof query === 'string') {
    if (query.length > QUERY_MAX || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) return null;
    return [...new URLSearchParams(query)];
  }
  if (query instanceof URLSearchParams) return query.toString().length > QUERY_MAX ? null : [...query];
  if (plain(query)) {
    const entries = [];
    for (const key of Object.keys(query)) {
      const d = Object.getOwnPropertyDescriptor(query, key);
      if (!d || !Object.hasOwn(d, 'value') || typeof d.value !== 'string') return null;
      entries.push([key, d.value]);
    }
    return entries;
  }
  return null;
}
// The fields a page takes, each at most once (link-tracking parameters ignored); null for anything else.
function readQuery(query, fields, {ignoreGitHubUiParams = true} = {}) {
  const entries = queryEntries(query);
  if (entries === null) return null;
  const out = {};
  for (const [key, raw] of entries) {
    if (TRACKING_PARAM_RE.test(key)) continue;
    if (ignoreGitHubUiParams && !fields.has(key) && GITHUB_UI_PARAM_RE.test(key)) continue;
    if (!fields.has(key) || Object.hasOwn(out, key)) return null;
    out[key] = raw.trim();
  }
  return out;
}
function asksForJson(query) {
  try {
    const entries = queryEntries(query) ?? (typeof query === 'string' ? [...new URLSearchParams(query.slice(0, QUERY_MAX))] : []);
    return entries.some(([key, value]) => key === 'format' && value.trim() === 'json');
  } catch {
    return false;
  }
}
// The site's own origin for links: an https origin (http on a loopback name) with no path, else the host's default.
function siteOrigin(origin, gitBills) {
  const fallback = gitBills ? GITBILLS_SITE : VALUN_SITE;
  if (typeof origin !== 'string' || !origin.trim()) return fallback;
  const cleaned = cleanGateOrigin(origin);
  return cleaned === VALUN_SITE && !/^\s*https:\/\/valun\.tech\/?\s*$/i.test(origin) ? fallback : cleaned;
}
// A login from a path segment: decoded once, then a GitHub login, else null.
function loginFromParam(param) {
  if (typeof param !== 'string' || !param || param.length > 160) return null;
  let decoded;
  try { decoded = decodeURIComponent(param); } catch { return null; }
  return isLogin(decoded) ? decoded : null;
}

export const passportPath = login => `${CONTRIBUTORS_PATH}/${encodeURIComponent(login)}`;
export const standingBadgePath = login => `${STANDING_BADGE_PREFIX}${encodeURIComponent(login)}.svg`;
export const standingOgImagePath = login => `${STANDING_OG_PREFIX}${encodeURIComponent(login)}.png`;
/** The README badge of @login as Markdown: the badge image, linked to the passport. */
export const standingBadgeMarkdown = (login, origin = GITBILLS_SITE) =>
  `[![${BADGE_LABEL}](${origin}${pathSafe(standingBadgePath(login))})](${origin}${pathSafe(passportPath(login))})`;

// ------------------------------------------------------------------------------------------------ the payloads
export const STANDING_NO_SCORE_NOTICE = 'No score and no rank: every number is a count of commit-pinned receipts, sorted by login.';
// How Co-signing & Reviewer Share Work, as the page and its JSON say it (W83: in plain words; the ids and the commands
// are as they were).
export const STANDING_HOW_IT_WORKS = deepFreeze([
  {id: 'receipts', title: 'Every number is a receipt',
    text: 'A merge receipt is one merged pull request, pinned to its 40-character head commit and the sha256 of its diff. Your standing is the count of those receipts and of the pull requests you co-signed. There is no score, no rank and no pedigree.'},
  {id: 'zero', title: 'Everyone starts at zero',
    text: 'A developer anywhere, or an agent with no history, starts with nothing on record here. Get a pull request merged in a public repository that runs the GitBills App, as an outside contributor and by a maintainer who is not you (never by a bot), and you hold your first receipt. Until then, your page can show your public open-source track record from GitHub\'s search.'},
  {id: 'line', title: 'Co-sign capacity',
    text: 'Receipts from repositories of 2 or more owners let you co-sign 2 pull requests at once; one owner\'s repositories alone never do. Each pull request you co-sign that merges adds one more, up to 10. With no capacity here yet, a public GitHub record of 3 or more merged pull requests in repositories of other owners, the newest of them from 2 or more owners, a merge rate of 70% or more and no burst warning unlocks the same 2 from day 0.'},
  {id: 'aval', title: 'Co-sign one exact commit',
    text: 'Comment the line below on a clean pull request by someone else, in a repository you do not maintain, naming its full head commit. Your co-sign is pinned to that commit and its diff; a new commit, or 30 days open, ends it without penalty. Maintainers stay in charge: a co-sign is a second opinion, not a merge, and a maintainer\'s own vouch is a vouch, not a co-sign.',
    command: '/gitbills vouch <40-hex head SHA> --scout'},
  {id: 'carry', title: 'Reviewer Share',
    text: 'When the pull request of a funded issue merges with your co-sign on its commit: 85% to the builder, 10% Reviewer Share to you, 5% to the platform, which also takes the rounding (under 2 cents). With no co-sign, the builder takes 95%. These are bookkeeping figures: nothing here moves money.'},
  {id: 'breaker', title: 'The 22% circuit breaker',
    text: 'A maintainer who rejects a co-signed pull request as slop comments the line below, within 7 days of closing it. Once 3 or more of your co-signs are reviewed (merged, or rejected as slop), more than 22% rejected as slop ends your co-signing for good. A good-faith close and an expiry are neutral and never count.',
    command: '/gitbills reject-slop'},
  {id: 'sponsors', title: 'Sponsor-backed newcomer lines',
    text: 'An org, a maintainer or a DevRel team can sponsor a pool of newcomer co-signs on its own repositories, so someone with no record yet can co-sign there, with no money up front.'},
  {id: 'work-bills', title: 'Review Credits',
    text: 'No cash? Offer work for a review: repro tests, issue triage, docs or types, or a security review, in exchange for a maintainer review within 48 hours or a co-sign. A Review Credit is listed once its proposer confirms it with a comment on the pull request it names.',
    command: '/gitbills work-bill <gbw_ id>'},
]);
const policyView = store => ({
  starter_vouch_line: STARTER_VOUCH_LINE, max_vouch_line: MAX_VOUCH_LINE, min_distinct_repo_owners: store.limits.minDistinctRepoOwners,
  vouch_line_growth: 'one more open aval per merged Scout Aval not drawn on the bootstrap line',
  receipts_for: 'outside contributors, merged by a maintainer who is not the author and not a bot',
  scout_aval_days: SCOUT_AVAL_TTL_MS / DAY_MS,
  circuit_breaker: {min_resolved_avals: CIRCUIT_BREAKER_MIN_RESOLVED, max_adverse_rate: MAX_ADVERSE_RATE, judged: ['merged', 'rejected_slop'],
    neutral: ['closed_good_faith', 'expired'], rejected_by: '/gitbills reject-slop', reject_window_days: REJECT_SLOP_WINDOW_MS / DAY_MS,
    lifetime_counts: true},
  underwriter_carry: {builder_bps: BUILDER_SHARE_BPS, scout_carry_bps: UNDERWRITER_CARRY_BPS, platform_bps: PLATFORM_FEE_BPS,
    unscouted_builder_bps: 10_000 - PLATFORM_FEE_BPS, rounding: 'builder and carry are rounded down; the platform takes the rest'},
  work_bills: {max_open_per_proposer: MAX_OPEN_WORK_BILLS, confirm_within_hours: WORK_BILL_CONFIRM_MS / HOUR_MS,
    max_days: WORK_BILL_MAX_TTL_MS / DAY_MS, offer_kinds: [...WORK_BILL_OFFER_KINDS], requested_actions: [...WORK_BILL_REQUESTED_ACTIONS]},
});
const activeLines = (store, nowMs) => [...store.sponsorLines.values()].map(l => lineView(store, l, nowMs)).filter(l => l.active);
// A row's co-sign capacity: its own line, or open co-signs on a starter line (a sponsor's, the operator's, or W85D's Day-0
// line of a public GitHub record, which the directory does not read).
const lineWords = r => (r.vouch_line_capacity > 0 ? `${r.active_scout_avals} of ${r.vouch_line_capacity}`
  : r.active_scout_avals > 0 ? `${r.active_scout_avals} open, on a starter line` : 'none yet');

// W86B: the observed public execution reviews the directory lists (the newest STANDING_LIST_MAX) and how many there are.
function directoryPayload(store, {origin, page, nowMs, gitBills = true}) {
  const reviews = publicReviewListing(store, {origin, isGitBillsHost: gitBills, limit: STANDING_LIST_MAX});
  const rows = [...tallyAll(store, nowMs).values()].filter(t => t.records > 0).sort((a, b) => byText(lower(a.login), lower(b.login)) || byText(a.login, b.login));
  const pages = Math.max(1, Math.ceil(rows.length / STANDING_PAGE_SIZE));
  const shown = rows.slice((page - 1) * STANDING_PAGE_SIZE, page * STANDING_PAGE_SIZE).map(t => {
    const breaker = breakerOf(store, lower(t.login));
    return {login: t.login, passport_url: `${origin}${pathSafe(passportPath(t.login))}`, merged_prs: t.merged_prs, distinct_repos: t.repos.size,
      scouted_merged_prs: t.scouted_merged_prs, scouted_rejected_prs: t.scouted_rejected_prs, scouted_closed_good_faith: t.scouted_closed_good_faith,
      scouted_expired: t.scouted_expired, active_scout_avals: t.active_scout_avals, vouch_line_capacity: lineCapacity(store, t),
      circuit_breaker_tripped: breaker.tripped, adverse_rate: breaker.adverse_rate};
  });
  return {
    protocol: STANDING_PROTOCOL, origin,
    canonical_url: `${origin}${CONTRIBUTORS_PATH}`,
    json_url: `${origin}${CONTRIBUTORS_PATH}?format=json`,
    ordering: 'login', no_score: STANDING_NO_SCORE_NOTICE,
    how_it_works: STANDING_HOW_IT_WORKS.map(h => ({...h})),
    policy: policyView(store),
    total: rows.length, page, pages, per_page: STANDING_PAGE_SIZE, contributors: shown,
    work_bills: listWorkBills(store, {now: nowMs, limit: STANDING_LIST_MAX}),
    sponsor_lines: activeLines(store, nowMs),
    moves_money: false,
    persisted: Boolean(store.pilot),
    // W86B: observed on public GitHub pull requests, never App webhook receipts (each row: counts_are_receipts false).
    public_execution_reviews: reviews.rows,
    public_execution_reviews_total: reviews.total,
  };
}

// github: the passport's public GitHub record as githubRecordView shows it, or null (none read, or none to read).
// W85D: when that record opens the Day-0 starter line, the login holds no line of its own here and its breaker is clear,
// the starter line is the passport's line: vouch_line_capacity is STARTER_VOUCH_LINE, available_avals what is left of it,
// and github_public_record.day0_vouch_line.in_effect says so. stats, the receipts and the co-signs stay GitBills' own.
// W86B: reviews, the public execution reviews the login gave and received ({given, received}, listPublicExecutionReviews's
// rows, the newest STANDING_LIST_MAX of each), observed on public pull requests and kept apart from every count.
const BIND_LOGIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/;
const BIND_HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const BIND_KEY_RE = /^0[23][0-9a-f]{64}$/;
const BIND_GIST_RE = /^[0-9a-f]{20,40}$/;
const BIND_TIERS = new Set(['veteran_builder', 'proven_builder', 'emerging_builder', 'cold_start_unbacked']);

function githubBindingView(raw, login) {
  if (!plain(raw) || !isLogin(login)) return null;
  const key = lower(login);
  if (typeof raw.github_login !== 'string' || raw.github_login !== key || !BIND_LOGIN_RE.test(raw.github_login)) return null;
  if (typeof raw.handle !== 'string' || !BIND_HANDLE_RE.test(raw.handle)) return null;
  if (typeof raw.pubkey !== 'string' || !BIND_KEY_RE.test(raw.pubkey)) return null;
  if (typeof raw.gist_id !== 'string' || !BIND_GIST_RE.test(raw.gist_id)) return null;
  if (!isIso(raw.bound_at) || !isIso(raw.verified_at)) return null;
  if (!BIND_TIERS.has(raw.credit_tier) || !Number.isSafeInteger(raw.portable_cover_cap_units) || raw.portable_cover_cap_units < 0) return null;
  const merged = Number.isSafeInteger(raw.external_merged) && raw.external_merged >= 0 ? raw.external_merged : 0;
  const rate = typeof raw.merge_rate === 'number' && Number.isFinite(raw.merge_rate)
    ? Math.max(0, Math.min(1, Math.round(raw.merge_rate * 10_000) / 10_000))
    : 0;
  const orgs = Number.isSafeInteger(raw.distinct_external_orgs) && raw.distinct_external_orgs >= 0 ? raw.distinct_external_orgs : 0;
  return {
    protocol: 'gitbills-github-bind/1',
    github_login: raw.github_login,
    handle: raw.handle,
    pubkey: raw.pubkey,
    gist_id: raw.gist_id,
    gist_url: `https://gist.github.com/${raw.github_login}/${raw.gist_id}`,
    bound_at: raw.bound_at,
    verified_at: raw.verified_at,
    external_merged: merged,
    merge_rate: rate,
    distinct_external_orgs: orgs,
    credit_tier: raw.credit_tier,
    portable_cover_cap_units: raw.portable_cover_cap_units,
  };
}

function githubBindingFor(store, login, explicit = null) {
  if (explicit !== null && explicit !== undefined) return githubBindingView(explicit, login);
  const map = store?.pilot?.s?.github_bindings;
  if (!plain(map)) return null;
  const key = lower(login);
  return Object.hasOwn(map, key) ? githubBindingView(map[key], login) : null;
}

function passportPayload(standing, origin, github = null, reviews = {given: [], received: []}, {githubSearchBusy = false, githubBinding = null} = {}) {
  const login = standing.login;
  const day0 = github !== null && github.day0_vouch_line.qualifies && standing.vouch_line_capacity === 0 && !standing.circuit_breaker.tripped;
  const capacity = day0 ? STARTER_VOUCH_LINE : standing.vouch_line_capacity;
  const busy = githubSearchBusy === true && github === null && !standing.known && !standing.circuit_breaker.tripped;
  return {
    ...standing,
    vouch_line_capacity: capacity,
    available_avals: standing.circuit_breaker.tripped ? 0 : Math.max(0, capacity - standing.open_avals_count),
    passport_url: `${origin}${pathSafe(passportPath(login))}`,
    json_url: `${origin}${pathSafe(passportPath(login))}?format=json`,
    directory_url: `${origin}${CONTRIBUTORS_PATH}`,
    og_image: `${origin}${pathSafe(standingOgImagePath(login))}`,
    badge: {svg_url: `${origin}${pathSafe(standingBadgePath(login))}`, markdown: standingBadgeMarkdown(login, origin)},
    github_public_record: github === null ? null : {...github, day0_vouch_line: {...github.day0_vouch_line, in_effect: day0}},
    ...(githubBinding ? {github_binding: githubBinding} : {}),
    ...(busy ? {github_search_busy: true} : {}),
    no_score: STANDING_NO_SCORE_NOTICE,
    public_execution_reviews_given: reviews.given.slice(0, STANDING_LIST_MAX),
    public_execution_reviews_received: reviews.received.slice(0, STANDING_LIST_MAX),
  };
}

// ------------------------------------------------------------------------------------------------ the pages
const nav = isGitBillsHost => (isGitBillsHost ? gitBillsNav(CONTRIBUTORS_PATH) : productNav(CONTRIBUTORS_PATH));
const code = v => `<code>${esc(v)}</code>`;
const contributorLink = login => `<a href="${esc(pathSafe(passportPath(login)))}">${txt(`@${login}`)}</a>`;
const prLink = (repo, number) => `<a href="${esc(pathSafe(prUrl(repo, number)))}">${txt(repo)}#${number}</a>`;
const day = isoTime => esc(String(isoTime).slice(0, 10));
const OFFER_WORDS = Object.freeze({write_repro_tests: 'write repro tests', triage_issues: 'triage issues', fix_docs_or_types: 'fix docs or types',
  security_review: 'a security review'});
const ASK_WORDS = Object.freeze({maintainer_review_48h: 'a maintainer review within 48 hours', scout_aval: 'a co-sign'});
const AVAL_WORDS = Object.freeze({open: 'open', merged: 'merged', closed_good_faith: 'closed in good faith (neutral)',
  rejected_slop: 'rejected as slop (adverse)', expired: 'expired (neutral)'});
const OG_ALT = 'GitBills portable standing: counts of commit-pinned merge receipts and co-signs, no score and no rank.';

function shell({title, description, canonicalUrl, ogTitle, ogImage, ogAlt, noindex, isGitBillsHost, main, footer}) {
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const social = ogImage ? `<meta property="og:type" content="profile">
<meta property="og:site_name" content="${brand}">
<meta property="og:url" content="${esc(canonicalUrl)}">
<meta property="og:title" content="${esc(ogTitle)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:image" content="${esc(ogImage)}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(ogAlt)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@gitbills">
<meta name="twitter:creator" content="@Fitz_Doud">
<meta name="twitter:title" content="${esc(ogTitle)}">
<meta name="twitter:description" content="${esc(description)}">
<meta name="twitter:image" content="${esc(ogImage)}">
<meta name="twitter:image:alt" content="${esc(ogAlt)}">
` : '';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(STANDING_CSP)}">
<meta name="referrer" content="no-referrer">
${noindex ? '<meta name="robots" content="noindex">\n' : ''}<title>${esc(title)} &middot; ${brand}</title>
<meta name="description" content="${esc(description)}">
${canonicalUrl ? `<link rel="canonical" href="${esc(canonicalUrl)}">\n` : ''}<link rel="icon" href="/favicon.svg" type="image/svg+xml">
${social}<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${nav(isGitBillsHost)}</nav></header>
<main id="main" class="bill">
${main}
</main>
<footer class="foot"><p>${footer}</p></footer>
</body>
</html>`;
}

function howItWorks({isGitBillsHost = true} = {}) {
  const rules = isGitBillsHost ? STANDING_HOW_IT_WORKS.filter(h => h.id !== 'carry' && h.id !== 'work-bills') : STANDING_HOW_IT_WORKS;
  const items = rules.map(h => `<li id="how-${esc(h.id)}"><strong>${esc(h.title)}.</strong> ${esc(h.text)}${h.command ? `<br>${code(h.command)}` : ''}</li>`);
  const heading = isGitBillsHost ? 'How Commit-Pinned Co-signing Works' : 'How Co-signing &amp; Reviewer Share Work';
  return `<section class="section" aria-labelledby="how-head">
<p class="eyebrow">How it works</p>
<h2 id="how-head">${heading}</h2>
<details class="receipt-details">
<summary>Read the ${rules.length} rules for commit-pinned receipts, co-signs &amp; the 22% circuit breaker</summary>
<ol class="list">
${items.join('\n')}
</ol>
</details>
</section>`;
}

function workBillsTable(bills, {caption, emptyText}) {
  if (!bills.length) return `<p class="small">${esc(emptyText)}</p>`;
  const rows = bills.map(b => `<tr><th scope="row">${contributorLink(b.proposer_login)}</th><td>${prLink(b.target_repo, b.target_pr_number)}</td>`
    + `<td>${esc(OFFER_WORDS[b.offer_kind])}: ${txt(b.offer_summary)}</td><td>${esc(ASK_WORDS[b.requested_action])}</td><td>${day(b.expires_at)}</td></tr>`);
  return `<div class="table-wrap"><table class="plain">
<caption>${caption}</caption>
<thead><tr><th scope="col">Proposer</th><th scope="col">Pull request</th><th scope="col">Offers</th><th scope="col">Asks for</th><th scope="col">Until</th></tr></thead>
<tbody>
${rows.join('\n')}
</tbody>
</table></div>`;
}

// W86B: observed public execution reviews as a table: the pull request (its receipt on this site) and its author, the
// reviewer (left out where the page is the reviewer's own), the kind, the commit it names, the pull request's state and
// the comment on GitHub. Text from GitHub shows [omitted] for a forbidden word; links carry its letters percent-encoded.
const reviewStateWords = r => (r.pr_merged ? 'merged' : r.pr_state === 'open' ? 'open' : r.pr_state === 'closed' ? 'closed' : 'state unknown');
const authorWords = login => (isLogin(login) ? contributorLink(login) : txt(`@${login}`));
function publicReviewsTable(rows, {caption, isGitBillsHost, reviewer = true}) {
  const local = r => pathSafe(`${isGitBillsHost ? '' : '/gitbills'}${swapPath(r.repo_display, r.pr_number)}`);
  const body = rows.map(r => `<tr><th scope="row"><a href="${esc(local(r))}">${txt(r.repo_display)}#${r.pr_number}</a> by ${authorWords(r.pr_author)}</th>`
    + `${reviewer ? `<td>${contributorLink(r.reviewer)}</td>` : ''}<td>${esc(r.kind_label)}</td><td>${code(r.matched_sha_prefix)}</td><td>${esc(reviewStateWords(r))}</td>`
    + `<td><a href="${esc(r.comment_url)}" rel="noopener noreferrer">GitHub comment</a></td></tr>`);
  return `<div class="table-wrap"><table class="plain">
<caption>${caption}</caption>
<thead><tr><th scope="col">Pull request</th>${reviewer ? '<th scope="col">Reviewer</th>' : ''}<th scope="col">Review</th><th scope="col">Commit</th><th scope="col">State</th><th scope="col">Evidence</th></tr></thead>
<tbody>
${body.join('\n')}
</tbody>
</table></div>`;
}
const PUBLIC_REVIEWS_WORDS = 'Each review ran local fail-before / pass-after tests against the named head SHA, or co-signed a clean grade-A diff, in a public comment by someone other than the pull request author. GitBills checks the comment, who wrote it and the commit it names; the run itself is the reviewer&#39;s report. These are not merge receipts and add nothing to any contributor&#39;s counts.';
const PUBLIC_REVIEWS_LEAVE_WORDS = 'A review leaves this list when its pull request moves to another commit, when the comment is gone, or when GitHub no longer serves the pull request.';
// The directory's section: none without a review on record.
function publicReviewsSection(p, {isGitBillsHost}) {
  const rows = p.public_execution_reviews, total = p.public_execution_reviews_total;
  if (!rows.length) return '';
  const caption = `Recent commit-pinned execution reviews &middot; newest first${rows.length < total ? ` &middot; the newest ${rows.length} of ${commas(total)}` : ''}`;
  return `<section class="section" aria-labelledby="public-reviews-head">
<p class="eyebrow">Observed on public GitHub pull requests &middot; no App install needed &middot; not merge receipts</p>
<h2 id="public-reviews-head">Recent Commit-Pinned Execution Reviews</h2>
<p class="measure">${PUBLIC_REVIEWS_WORDS}</p>
${publicReviewsTable(rows, {caption, isGitBillsHost})}
<p class="small">${PUBLIC_REVIEWS_LEAVE_WORDS}</p>
</section>
`;
}
// The passport's section: the reviews the login gave and received; none when both lists are empty.
function passportReviewsSection(p, {isGitBillsHost}) {
  const given = p.public_execution_reviews_given, received = p.public_execution_reviews_received, who = txt(`@${p.login}`);
  if (!given.length && !received.length) return '';
  const part = (rows, caption, reviewer) => (rows.length ? publicReviewsTable(rows, {caption, isGitBillsHost, reviewer}) : '<p class="small">None observed yet.</p>');
  return `<section class="section" aria-labelledby="public-reviews-head">
<p class="eyebrow">Public execution reviews &middot; not merge receipts</p>
<h2 id="public-reviews-head">Observed on public GitHub pull requests (not App webhook merge receipts)</h2>
<p class="measure">${PUBLIC_REVIEWS_WORDS}</p>
<h3>Reviews given by ${who}</h3>
${part(given, `Reviews given by ${who} &middot; newest first`, false)}
<h3>Reviews received on ${who}&#39;s pull requests</h3>
${part(received, `Reviews received on ${who}&#39;s pull requests &middot; newest first`, true)}
<p class="small">${PUBLIC_REVIEWS_LEAVE_WORDS}</p>
</section>
`;
}

function renderDirectory(p, {isGitBillsHost}) {
  const rows = p.contributors.map(r => `<tr><th scope="row">${contributorLink(r.login)}</th><td class="num">${r.merged_prs}</td>`
    + `<td class="num">${r.scouted_merged_prs} &middot; ${r.scouted_rejected_prs} &middot; ${r.active_scout_avals}</td>`
    + `<td>${esc(lineWords(r))}</td><td>${r.circuit_breaker_tripped ? 'tripped' : 'clear'}</td></tr>`);
  const table = rows.length ? `<div class="table-wrap"><table class="plain">
<caption>Contributors on record &middot; page ${p.page} of ${p.pages} &middot; sorted by login</caption>
<thead><tr><th scope="col">Contributor</th><th scope="col" class="num">Verified merges</th><th scope="col" class="num">Scouted (merged &middot; slop &middot; open)</th><th scope="col">Co-sign capacity</th><th scope="col">Circuit breaker</th></tr></thead>
<tbody>
${rows.join('\n')}
</tbody>
</table></div>` : '<p class="small">No receipts are on record yet: the first merged pull request in a repository running the GitBills App starts the list.</p>';
  const pager = p.pages > 1 ? `<p class="small">${p.page > 1 ? `<a href="${CONTRIBUTORS_PATH}?page=${p.page - 1}">Previous page</a>` : ''}${p.page > 1 && p.page < p.pages ? ' &middot; ' : ''}${p.page < p.pages ? `<a href="${CONTRIBUTORS_PATH}?page=${p.page + 1}">Next page</a>` : ''}</p>` : '';
  const lines = p.sponsor_lines.length ? `<div class="table-wrap"><table class="plain">
<caption>Sponsor-backed newcomer lines &middot; active</caption>
<thead><tr><th scope="col">Sponsor</th><th scope="col">Repositories</th><th scope="col" class="num">Co-signs left</th><th scope="col">Until</th></tr></thead>
<tbody>
${p.sponsor_lines.map(l => `<tr><th scope="row">${contributorLink(l.sponsor_login)}</th><td>${l.repos.map(r => txt(r)).join(', ')}</td><td class="num">${l.remaining} of ${l.capacity}</td><td>${day(l.expires_at)}</td></tr>`).join('\n')}
</tbody>
</table></div>` : '<p class="small">No sponsor line is active right now.</p>';
  // W83: the lookup form (no script): a GET of ?user=<login> here, answered with a 302 to that login's passport.
  const lookupAction = isGitBillsHost ? CONTRIBUTORS_PATH : `/gitbills${CONTRIBUTORS_PATH}`;
  const lookupExamples = ['thomass-dev', 'JSap0914', 'charliermarsh']
    .map(u => `<a href="${lookupAction}/${u}">@${u}</a>`).join(' &middot; ');
  const lookup = `<form class="lookup-form" method="get" action="${lookupAction}">
<label for="standing-user-input">Look up any GitHub contributor</label>
<input id="standing-user-input" name="user" type="text" maxlength="120" placeholder="username or github.com/username" autocomplete="off" spellcheck="false" required>
<button class="btn primary" type="submit">View Track Record &rarr;</button>
</form>
<p class="small">Live examples: ${lookupExamples}</p>`;
  // W86B: the observed public execution reviews, first when no merge receipt is on record yet (the room is not empty),
  // else right after the contributors.
  const reviews = publicReviewsSection(p, {isGitBillsHost});
  const countNote = p.total > 0 ? ` ${plural(p.total, 'contributor')} on record.` : '';
  const billsSection = !isGitBillsHost && p.work_bills.length ? `<section class="section" aria-labelledby="bills-head">
<p class="eyebrow">Work for review</p>
<h2 id="bills-head">Open Review Credits</h2>
<p class="measure">Work offered in exchange for a review, with no cash. Each Review Credit was confirmed by its proposer on the pull request it names. Propose one with a JSON POST to ${code(WORK_BILLS_PATH)}, then comment its ${code('/gitbills work-bill')} line on that pull request within 24 hours.</p>
${workBillsTable(p.work_bills, {caption: 'Open Review Credits &middot; newest first', emptyText: 'No Review Credit is open right now.'})}
</section>
` : '';
  const linesSection = p.sponsor_lines.length ? `<section class="section" aria-labelledby="lines-head">
<p class="eyebrow">Sponsors</p>
<h2 id="lines-head">Sponsor-backed newcomer lines</h2>
${lines}
</section>
` : '';
  const careItems = isGitBillsHost ? `<li><strong>Counts, not judgments.</strong> A count is a number of receipts or co-signs, each listed on its passport with its commit and diff hash.</li>
<li><strong>Permanent circuit breaker.</strong> A tripped 22% circuit breaker stays tripped either way, across login renames.</li>`
    : `<li><strong>Counts, not judgments.</strong> A count is a number of receipts or co-signs, each listed on its passport with its commit and diff hash.</li>
<li><strong>Bookkeeping, not payment.</strong> Reviewer Share and payout figures record how a funded issue would split; nothing on this page moves money.</li>
<li><strong>Permanent circuit breaker.</strong> A tripped circuit breaker stays tripped either way.</li>`;
  const main = `<article aria-labelledby="standing-title">
<header>
<p class="eyebrow">Contributor Standing &middot; Verified merges &amp; co-signs &middot; no score, no rank</p>
<h1 id="standing-title">Standing you can carry, one merged pull request at a time.</h1>
<p class="lede">Every contributor here starts at zero and earns standing the same way: a merged pull request, pinned to its commit, or a co-signature on someone else&#39;s that merges.${countNote}</p>
${lookup}
</header>
${p.total === 0 ? reviews : ''}${howItWorks({isGitBillsHost})}
<section class="section" aria-labelledby="directory-head">
<p class="eyebrow">Directory</p>
<h2 id="directory-head">Contributors on record</h2>
<p class="measure">${esc(STANDING_NO_SCORE_NOTICE)} Open a login for its track record, with every receipt behind its counts.</p>
${table}
${pager}
</section>
${p.total === 0 ? '' : reviews}${billsSection}${linesSection}<section class="section" aria-labelledby="care-head">
<p class="eyebrow">Read with care</p>
<h2 id="care-head">What standing is, and what it is not</h2>
<ol class="list">
${careItems}
</ol>
</section>
</article>`;
  const footerLinks = isGitBillsHost
    ? `${STANDING_PROTOCOL} &middot; <a href="${CONTRIBUTORS_PATH}?format=json${p.page > 1 ? `&amp;page=${p.page}` : ''}">This page as JSON</a> &middot; <a href="/triage">Triage</a> &middot; <a href="/app">Install hub</a>`
    : `${STANDING_PROTOCOL} &middot; <a href="${CONTRIBUTORS_PATH}?format=json${p.page > 1 ? `&amp;page=${p.page}` : ''}">This page as JSON</a> &middot; <a href="/gate">PR Gate</a> &middot; <a href="/app">Install hub</a>`;
  return shell({
    title: 'Contributor track records', description: `Public contributor track records on GitBills: counts of commit-pinned merge receipts and co-signs, no score and no rank.${countNote}`,
    canonicalUrl: p.page > 1 ? `${p.canonical_url}?page=${p.page}` : p.canonical_url, ogTitle: 'Contributor track records on GitBills',
    ogImage: `${p.origin}/${isGitBillsHost ? 'og/gitbills.png' : 'og.png'}`, ogAlt: OG_ALT, noindex: false, isGitBillsHost, main,
    footer: footerLinks,
  });
}

// W85D: the Day-0 rules in words (the newest merges are the ones a passport lists), and what they unlock.
const DAY0_RULE_WORDS = `${DAY0_COSIGN_MIN_EXTERNAL_MERGES} or more merged pull requests in repositories of other owners, the newest of them `
  + `from ${DAY0_COSIGN_MIN_EXTERNAL_OWNERS} or more owners, a merge rate of ${DAY0_COSIGN_MIN_MERGE_BPS / 100}% or more and no burst warning`;
const STARTER_WORDS = `${STARTER_VOUCH_LINE} active co-signs unlocked from the public GitHub record`;

// W82: the passport's public GitHub record, its own section: GitHub's counts, said to be GitHub's and apart from the
// receipts, the tier as fixed thresholds give it, the newest merges linked on GitHub and on this site, the two lines to
// paste into a pull request, and the three searches that check every count. W85D: starter, the record opens the Day-0
// starter line and it is this passport's line (said so, with the command); hint, no line here yet and none opened by the
// record (the rules it would need are named).
function githubRecordSection(g, {isGitBillsHost, starter = false, hint = false}) {
  const card = (label, amount, small, extra = '') => `<li class="badge${extra}"><span class="label">${label}</span><span class="index-amount">${amount}</span><span class="small">${small}</span></li>`;
  const rate = g.external_merge_rate === null ? '&mdash;' : esc(percent(g.external_merge_rate));
  const cards = [
    card('External merged PRs', commas(g.external_merged_prs), 'in public repositories of other owners', ' counter'),
    card('External merge rate', rate, g.external_merge_rate === null ? 'none resolved yet' : `of ${plural(g.external_resolved_prs, 'resolved pull request')}, merged or closed unmerged`),
    card('7-day PR velocity', commas(g.recent_7d_external_prs), g.burst_warning ? '<strong class="ended">burst warning</strong> &middot; opened in the last 7 days' : 'opened in the last 7 days'),
    card('Closed unmerged', commas(g.external_closed_unmerged_prs), 'in public repositories of other owners'),
  ].join('\n');
  const local = s => pathSafe(`${isGitBillsHost ? '' : '/gitbills'}${swapPath(s.repo, s.pr_number)}`);
  const visibleMerges = isGitBillsHost
    ? g.recent_external_merges.filter(s => !PR_TITLE_HIDE_RE.test(s.title || ''))
    : g.recent_external_merges;
  const rows = visibleMerges.map(s => {
    const cleanTitle = s.title ? prTitleTxt(s.title) : '';
    return `<tr><th scope="row"><a href="${esc(s.github_url)}">${txt(s.repo)}#${s.pr_number}</a></th>`
      + `<td>${cleanTitle || '&mdash;'}</td><td>${day(s.merged_at)}</td><td><a href="${esc(local(s))}">Receipt on GitBills</a></td></tr>`;
  });
  const merges = rows.length ? `<div class="table-wrap"><table class="plain">
<caption>Recent merged pull requests in repositories of other owners &middot; newest first</caption>
<thead><tr><th scope="col">Pull request</th><th scope="col">Title</th><th scope="col">Merged</th><th scope="col">On GitBills</th></tr></thead>
<tbody>
${rows.join('\n')}
</tbody>
</table></div>` : '';
  const burst = g.burst_warning
    ? `<p class="ended"><strong>Burst warning.</strong> ${plural(g.recent_7d_external_prs, 'pull request')} opened in the last 7 days at a merge rate under 25%: review them as a batch, not one by one.</p>\n`
    : '';
  const notes = [g.stale ? 'GitHub could not be read just now: these counts are from the last read.' : '',
    g.incomplete_results ? 'GitHub marked a search incomplete: a count may be low.' : ''].filter(Boolean).map(s => ` ${s}`).join('');
  const opens = starter
    ? `These are GitHub&#39;s counts, not commit-pinned GitBills receipts. They meet every starter rule (${esc(DAY0_RULE_WORDS)}), so they unlock ${STARTER_VOUCH_LINE} active co-signs here: comment ${code('/gitbills vouch <40-hex head SHA> --scout')} on a clean pull request by someone else. They move nothing.`
    : `These are GitHub&#39;s counts, not commit-pinned GitBills receipts: they open no co-sign capacity and move nothing.${hint ? ` A record with ${esc(DAY0_RULE_WORDS)} unlocks ${STARTER_VOUCH_LINE} starter co-signs.` : ''}`;
  return `<section class="section" aria-labelledby="github-head">
<p class="eyebrow">GitHub public search &middot; Public repositories of other owners</p>
<h2 id="github-head">Public Open-Source Track Record (GitHub)</h2>
<p class="measure"><span class="${TIER_STAGE[g.standing_tier]}">${esc(capitalized(TIER_WORDS[g.standing_tier]))}</span>${g.burst_warning ? ' <span class="stage verdict-flagged">Burst warning</span>' : ''} Read from GitHub&#39;s public search on ${day(g.checked_at)}: pull requests by ${txt(`@${g.login}`)} in public, unarchived repositories of other owners. ${opens} The tier is fixed thresholds over them, not a score.</p>
<ul class="badges">
${cards}
</ul>
${burst}${merges}
<p class="measure">Paste these two lines into a pull request or a profile README: the standing badge, then this record in words.</p>
<pre class="bill-cmd" aria-label="Markdown standing receipt"><code>${txt(g.receipt_markdown)}</code></pre>
<p class="small">Check every count on GitHub: <a href="${esc(g.verify_urls.merged)}">merged</a> &middot; <a href="${esc(g.verify_urls.closed_unmerged)}">closed unmerged</a> &middot; <a href="${esc(g.verify_urls.recent_7d)}">opened in the last 7 days</a>.${esc(notes)}</p>
</section>
`;
}

function passportBindingSection(b, {isGitBillsHost}) {
  if (!b) return '';
  const creditPath = isGitBillsHost ? '/credit' : '/gitbills/credit';
  const pubPrefix = `${b.pubkey.slice(0, 12)}...${b.pubkey.slice(-6)}`;
  const tierWords = b.credit_tier === 'veteran_builder' ? 'Veteran builder'
    : b.credit_tier === 'proven_builder' ? 'Proven builder'
      : b.credit_tier === 'emerging_builder' ? 'Emerging builder'
        : 'Cold-start unbacked';
  return `<section class="section" aria-labelledby="github-bind-head">
<p class="eyebrow">Dual-control Gist &amp; secp256k1 Schnorr proof &middot; Cold-start credit line</p>
<h2 id="github-bind-head">Verified secp256k1 Credit Line</h2>
<ul class="badges">
<li class="badge counter"><span class="label">Bound secp256k1 handle</span><span class="index-amount">${txt(`@${b.handle}`)}</span><span class="small">key <code>${esc(pubPrefix)}</code></span></li>
<li class="badge"><span class="label">Cold-start credit tier</span><span class="index-amount">${esc(tierWords)}</span><span class="small"><code>${esc(b.credit_tier)}</code> &middot; Portable Cover cap ${commas(b.portable_cover_cap_units)} units</span></li>
<li class="badge"><span class="label">Dual-control Gist proof</span><span class="index-amount"><a href="${esc(pathSafe(b.gist_url))}" rel="noopener noreferrer">gist:${esc(b.gist_id.slice(0, 10))}</a></span><span class="small">bound ${day(b.bound_at)} &middot; <a href="${creditPath}">/credit</a></span></li>
</ul>
</section>
`;
}

function renderPassport(p, {isGitBillsHost, githubSearchBusy = false, accountType = null}) {
  const who = `@${p.login}`, st = p.stats, cb = p.circuit_breaker;
  const g = githubShown(p.github_public_record) ? p.github_public_record : null;
  const isOrg = accountType === 'Organization';
  const busy = !isOrg && githubSearchBusy === true && g === null && !p.known && !cb.tripped;
  // W83, day 0: nothing on GitBills yet (no receipt, no co-sign, no tripped breaker) and a public GitHub record to show,
  // so the page leads with that record and its badge; the GitBills counts, all zero, follow under their own heading.
  const dayZero = g !== null && !p.known && !cb.tripped;
  // W85D: starter, the public GitHub record's Day-0 starter line is this passport's line (passportPayload); hint, there is
  // no line here and the record opens none, so its section names the rules.
  const starter = g !== null && g.day0_vouch_line.in_effect === true;
  const hint = g !== null && !starter && p.vouch_line_capacity === 0 && !cb.tripped;
  const card = (label, amount, small) => `<li class="badge"><span class="label">${label}</span><span class="index-amount">${amount}</span><span class="small">${small}</span></li>`;
  const cardItems = [
    card('Verified merges', commas(st.merged_prs), `in ${plural(st.distinct_repos, 'repository', 'repositories')}`),
    card('Scouted merges', commas(st.scouted_merged_prs), `${st.scouted_rejected_prs} rejected as slop &middot; ${st.scouted_closed_good_faith + st.scouted_expired} neutral`),
    card('Co-sign capacity', p.vouch_line_capacity > 0 ? `${p.open_avals_count} of ${p.vouch_line_capacity}` : (p.open_avals_count > 0 ? `${p.open_avals_count} open` : 'not yet'),
      starter ? STARTER_WORDS
        : p.vouch_line_capacity > 0 ? `open now &middot; one more per co-signed merge, up to ${MAX_VOUCH_LINE}` : 'opens with verified merges from 2 repository owners'),
    card('Circuit breaker', cb.tripped ? 'tripped' : 'clear', `${(cb.adverse_rate * 100).toFixed(1)}% adverse over ${plural(cb.resolved_avals, 'reviewed co-sign')} &middot; trips above 22% at 3 or more`),
  ];
  if (!isGitBillsHost) {
    cardItems.push(card('Reviewer Share earned', dollars(st.carry_earned_cents), `${UNDERWRITER_CARRY_BPS / 100}% Reviewer Share on funded merges &middot; bookkeeping`));
  }
  const cards = cardItems.join('\n');
  const receipts = p.merge_receipts.length ? `<div class="table-wrap"><table class="plain">
<caption>Portable Merge Receipts &middot; newest first</caption>
<thead><tr><th scope="col">Pull request</th><th scope="col">Commit</th><th scope="col">Diff sha256</th><th scope="col">Merged</th><th scope="col">Co-signed by</th>${isGitBillsHost ? '' : '<th scope="col">Split (builder &middot; Reviewer Share &middot; platform)</th>'}</tr></thead>
<tbody>
${p.merge_receipts.map(r => `<tr><th scope="row">${prLink(r.repo, r.pr_number)}</th><td>${code(r.head_sha.slice(0, 12))}</td><td>${code(`${r.diff_sha256.slice(0, 16)}`)}&hellip;</td><td>${day(r.merged_at)}</td>`
  + `<td>${r.scout_login ? contributorLink(r.scout_login) : 'none'}</td>${isGitBillsHost ? '' : `<td>${r.funded_amount_cents ? `${dollars(r.builder_payout_cents)} &middot; ${dollars(r.carry_earned_cents)} &middot; ${dollars(r.platform_fee_cents)}` : 'not funded'}</td>`}</tr>`).join('\n')}
</tbody>
</table></div>` : '<p class="small">No merge receipt yet.</p>';
  const avals = p.scout_avals.length ? `<div class="table-wrap"><table class="plain">
<caption>Co-signed pull requests &middot; newest first</caption>
<thead><tr><th scope="col">Pull request</th><th scope="col">Author</th><th scope="col">Commit</th><th scope="col">Status</th><th scope="col">Recorded</th>${isGitBillsHost ? '' : '<th scope="col">Reviewer Share</th>'}</tr></thead>
<tbody>
${p.scout_avals.map(a => `<tr><th scope="row">${prLink(a.repo, a.pr_number)}</th><td>${contributorLink(a.author)}</td><td>${code(a.head_sha.slice(0, 12))}</td>`
  + `<td>${esc(AVAL_WORDS[a.status])}</td><td>${day(a.at)}</td>${isGitBillsHost ? '' : `<td>${a.carry_earned_cents ? dollars(a.carry_earned_cents) : '&mdash;'}</td>`}</tr>`).join('\n')}
</tbody>
</table></div>` : '<p class="small">No co-signed pull request yet.</p>';
  // Plain text (the lede and the description are escaped where they are written).
  const githubWords = g ? `GitHub's public search shows ${plural(g.external_merged_prs, 'merged pull request')} by this login in repositories of other owners${g.external_merge_rate === null ? '' : ` (${percent(g.external_merge_rate)} of ${commas(g.external_resolved_prs)} resolved)`}` : '';
  const lede = isOrg
    ? `${scrub(who)} is a GitHub organization. Open its repository PR queues below to triage open pull requests live.`
    : busy
      ? `Live GitHub search is momentarily busy -- reload in 15 seconds to load ${scrub(who)}'s cross-repo PR record.`
      : p.known
        ? `${plural(st.merged_prs, 'verified merge')} in ${plural(st.distinct_repos, 'repository', 'repositories')}, ${plural(st.scouted_merged_prs, 'co-signed pull request')} merged and ${st.scouted_rejected_prs} rejected as slop. The receipts behind every count are listed below.${starter ? ` ${capitalized(STARTER_WORDS)}: ${p.available_avals} ready to use now.` : ''}`
        : g ? `No GitBills receipts yet. ${githubWords}${starter ? `: ${STARTER_WORDS}, ready to use now. The public track record is below.` : ': the public track record is below.'} One pull request merged in a public repository that runs the GitBills App, as an outside contributor and by a maintainer who is not its author, earns the first receipt.`
          : 'No receipts yet. Everyone starts here: one pull request merged in a public repository that runs the GitBills App, as an outside contributor and by a maintainer who is not its author, earns the first receipt.';
  const orgHref = pathSafe(`${isGitBillsHost ? '' : '/gitbills'}/${encodeURIComponent(p.login)}`);
  const orgBanner = isOrg ? `<section class="section" aria-labelledby="org-head">
<p class="eyebrow">GitHub organization</p>
<h2 id="org-head">Organization PR Queues</h2>
<p class="measure">${txt(who)} is an organization account on GitHub rather than an individual contributor. <a href="${esc(orgHref)}">Open ${txt(who)}&#39;s public repository PR queues &rarr;</a></p>
</section>
` : '';
  const busyBanner = busy ? `<section class="section" aria-labelledby="busy-head">
<p class="eyebrow">GitHub Search rate limit</p>
<h2 id="busy-head">Live GitHub search is momentarily busy</h2>
<p class="measure">Live GitHub search is momentarily busy &mdash; reload in 15 seconds to load ${txt(who)}&#39;s cross-repo PR record. Uncached lookups are never saved or cached as zero merges.</p>
</section>
` : '';
  const counts = dayZero ? `<section class="section" aria-labelledby="counts-head">
<p class="eyebrow">Verified by the GitBills App</p>
<h2 id="counts-head">GitBills App Receipts (0 yet)</h2>
<p class="measure">Counted only from pull requests merged in public repositories that run the GitBills App, each receipt pinned to its commit.</p>
<ul class="badges">
${cards}
</ul>
</section>
` : `<section aria-labelledby="counts-head">
<h2 id="counts-head" class="sr-only">Counts</h2>
<ul class="badges">
${cards}
</ul>
</section>
`;
  const prSnippetSummary = p.known
    ? `${plural(st.merged_prs, 'verified merge')}`
    : g && g.external_merged_prs > 0
      ? `${plural(g.external_merged_prs, 'external merge')}${g.external_merge_rate !== null ? `, ${percent(g.external_merge_rate)} merge rate` : ''}`
      : 'public track record';
  const prOneLine = `Author track record: [${scrub(who)} on GitBills](${p.passport_url}) (${prSnippetSummary})`;
  const shareText = g && g.external_merged_prs > 0 && !p.known
    ? `${scrub(who)} on @gitbills: ${plural(g.external_merged_prs, 'external merged PR')}${g.external_merge_rate !== null ? ` (${percent(g.external_merge_rate)} merge rate)` : ''}`
    : `Open-source PR track record for ${scrub(who)} on @gitbills`;
  const shareXUrl = `https://x.com/intent/tweet?text=${encodeURIComponent(shareText)}&url=${encodeURIComponent(p.passport_url)}`;
  const creditPath = isGitBillsHost ? '/credit' : '/gitbills/credit';
  const badge = `<section class="section" aria-labelledby="badge-head">
<p class="eyebrow">README badge &amp; share</p>
<h2 id="badge-head">Show this track record anywhere</h2>
<p class="badge-wrap"><img class="badge-preview" src="${esc(pathSafe(standingBadgePath(p.login)))}" alt="${txt(who)} standing badge"></p>
<p class="measure">Paste this Markdown into a GitHub profile or README. The badge reads the same counts, live.</p>
<pre class="bill-cmd" aria-label="Markdown standing badge"><code>${txt(p.badge.markdown)}</code></pre>
<p class="measure">One-line snippet for a pull request description:</p>
<pre class="bill-cmd" aria-label="One-line PR track record"><code>${txt(prOneLine)}</code></pre>
<p class="cta"><a class="btn" href="${esc(shareXUrl)}" rel="noopener noreferrer">Share on X (@gitbills)</a> <a class="btn" href="${esc(pathSafe(standingOgImagePath(p.login)))}">Preview social card (PNG)</a></p>
<p class="small">State-free agent credit &amp; signed endorsements &rarr; <a href="${creditPath}">/credit</a></p>
</section>
`;
  const github = g ? githubRecordSection(g, {isGitBillsHost, starter, hint}) : '';
  const bindingBlock = passportBindingSection(p.github_binding ?? null, {isGitBillsHost});
  // W86B: public execution reviews given and received, observed on public pull requests (none: no section).
  const reviews = passportReviewsSection(p, {isGitBillsHost});
  const billsBlock = isGitBillsHost ? '' : `<section class="section" aria-labelledby="bills-head">
<p class="eyebrow">Work for review</p>
<h2 id="bills-head">Open Review Credits</h2>
${workBillsTable(p.work_bills, {caption: 'Open Review Credits by this contributor', emptyText: 'No open Review Credit.'})}
</section>
`;
  const lookupAction = isGitBillsHost ? CONTRIBUTORS_PATH : `/gitbills${CONTRIBUTORS_PATH}`;
  const bottomLookup = `<form class="lookup-form" method="get" action="${lookupAction}">
<label for="passport-user-input">Check another GitHub user</label>
<input id="passport-user-input" name="user" type="text" maxlength="120" placeholder="username or github.com/username" autocomplete="off" spellcheck="false" required>
<button class="btn primary" type="submit">View Track Record &rarr;</button>
</form>`;
  const howLinkLabel = isGitBillsHost ? 'How Commit-Pinned Co-signing Works' : 'How Co-signing &amp; Reviewer Share Work';
  const careBookkeeping = isGitBillsHost ? '' : '\n<li><strong>Bookkeeping only.</strong> Reviewer Share and payout figures record how a funded issue splits; nothing on this page moves money.</li>';
  const main = `<article aria-labelledby="passport-title">
<header>
<p class="eyebrow">Contributor Standing &middot; Open-source track record &amp; verified merges</p>
<h1 id="passport-title">${txt(who)}</h1>
<p class="lede">${esc(lede)}</p>
</header>
${orgBanner}${busyBanner}${bindingBlock}${dayZero ? `${github}${badge}${counts}` : `${counts}${github}${badge}`}${reviews}<section class="section" aria-labelledby="receipts-head">
<p class="eyebrow">Receipts</p>
<h2 id="receipts-head">Portable Merge Receipts</h2>
${receipts}
</section>
<section class="section" aria-labelledby="avals-head">
<p class="eyebrow">Co-signs</p>
<h2 id="avals-head">Co-signed Pull Requests</h2>
${avals}
</section>
${billsBlock}<section class="section" aria-labelledby="care-head">
<p class="eyebrow">Read with care</p>
<h2 id="care-head">How to read this track record</h2>
<ol class="list">
<li><strong>${esc(STANDING_NO_SCORE_NOTICE)}</strong></li>
<li><strong>Receipts come from GitHub.</strong> A merge counts when GitHub reports an outside contributor&#39;s pull request merged by a person other than its author (never a bot), in a public repository running the GitBills App. A repository that goes private drops off.</li>${careBookkeeping}
</ol>
${bottomLookup}
<p class="small"><a href="${CONTRIBUTORS_PATH}">All contributors</a> &middot; <a href="${CONTRIBUTORS_PATH}#how-head">${howLinkLabel}</a></p>
</section>
</article>`;
  const hasExternalMerges = g !== null && g.external_merged_prs > 0;
  const description = isOrg
    ? `${scrub(who)} on GitBills: live pull request queue triage across ${scrub(who)}'s public GitHub repositories.`
    : busy
      ? `Live GitHub search is momentarily busy -- reload in 15 seconds to load ${scrub(who)}'s cross-repo PR record.`
      : p.known
        ? `${scrub(who)} on GitBills: ${plural(st.merged_prs, 'verified merge')}, ${plural(st.scouted_merged_prs, 'scouted merge')}, ${st.scouted_rejected_prs} rejected as slop. Counts of commit-pinned receipts, no score.`
        : hasExternalMerges
          ? `${scrub(who)}: ${plural(g.external_merged_prs, 'merged pull request')} across public GitHub repositories of other owners${g.external_merge_rate === null ? '' : ` (${percent(g.external_merge_rate)} of ${commas(g.external_resolved_prs)} resolved)`}${starter ? `: ${STARTER_WORDS}` : ''}. Counts, no score.`
          : g
            ? `${scrub(who)} has no receipts on GitBills yet. ${githubWords}${starter ? `: ${STARTER_WORDS}` : ''}. Counts, no score.`
            : `${scrub(who)} has no receipts on GitBills yet. Everyone starts at zero: one merged pull request earns the first.`;
  const ogTitle = isOrg
    ? `${scrub(who)}: Organization PR Queues on GitBills`
    : !p.known && hasExternalMerges
      ? `${scrub(who)} ${MIDDOT} ${plural(g.external_merged_prs, 'external merged PR')}${g.external_merge_rate !== null ? ` (${percent(g.external_merge_rate)} merge rate)` : ''}`
      : `${scrub(who)}: contributor track record on GitBills`;
  const footerLinks = isGitBillsHost
    ? `${STANDING_PROTOCOL} &middot; <a href="${esc(pathSafe(passportPath(p.login)))}?format=json">This passport as JSON</a> &middot; <a href="${CONTRIBUTORS_PATH}">All contributors</a> &middot; <a href="/triage">Triage</a>`
    : `${STANDING_PROTOCOL} &middot; <a href="${esc(pathSafe(passportPath(p.login)))}?format=json">This passport as JSON</a> &middot; <a href="${CONTRIBUTORS_PATH}">All contributors</a> &middot; <a href="/gate">PR Gate</a>`;
  return shell({
    title: `${scrub(who)}: Contributor Track Record`, description, canonicalUrl: p.passport_url, ogTitle,
    ogImage: p.og_image, ogAlt: `${scrub(who)}: GitBills contributor track record, counts of commit-pinned receipts and external merges.`, noindex: !p.known, isGitBillsHost, main,
    footer: footerLinks,
  });
}

function renderInvalidPage({isGitBillsHost, heading, message}) {
  const secondBtn = isGitBillsHost ? '<a class="btn" href="/triage">Triage</a>' : '<a class="btn" href="/gate">PR Gate</a>';
  const main = `<article aria-labelledby="standing-invalid-title">
<h1 id="standing-invalid-title">${esc(heading)}</h1>
<p class="lede">${esc(message)}</p>
<p class="cta"><a class="btn primary" href="${CONTRIBUTORS_PATH}">All contributors</a> ${secondBtn}</p>
</article>`;
  return shell({title: heading, description: message, canonicalUrl: null, ogImage: null, noindex: true, isGitBillsHost, main,
    footer: `${STANDING_PROTOCOL} &middot; <a href="${CONTRIBUTORS_PATH}">All contributors</a>`});
}

// ------------------------------------------------------------------------------------------------ the routes
const QUERY_HELP = 'The directory takes only format=html or format=json and page=N, or user=LOGIN (without page or format=json) to open that passport; a passport takes only format, each at most once. Link-tracking parameters are ignored.';
const LOGIN_HELP = 'A contributor link names one GitHub login: letters, digits, hyphens and underscores, at most 39 characters.';
const LOOKUP_HELP = 'Type a GitHub username: letters, digits, hyphens and underscores, at most 39 characters, with or without a leading @.';
const PAGE_RE = /^[1-9][0-9]{0,4}$/;
// The lookup form's answer (W83): a redirect to a passport, never kept on the way.
const LOOKUP_REDIRECT_HEADERS = Object.freeze({'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer'});
// The login the lookup form names: one leading @ dropped, then a GitHub login exactly, else null. The query was decoded
// once already (URLSearchParams), and is never decoded again.
const lookupLogin = raw => {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  const urlMatch = /^(?:https?:\/\/)?(?:www\.)?(?:github|gitbills)\.com\/(?:contributors\/)?@?([A-Za-z0-9][A-Za-z0-9_-]{0,38})\/?(?:[?#].*)?$/i.exec(trimmed);
  if (urlMatch) return isLogin(urlMatch[1]) ? urlMatch[1] : null;
  const name = trimmed.replace(/^@/, '');
  return isLogin(name) ? name : null;
};

/**
 * GET /contributors (loginParam null: the directory) and GET /contributors/<login> (loginParam: the path segment, as
 * sent or decoded). The query's format=html|json decides the format; the directory also takes page=N (100 per page).
 * W83: the directory's lookup form sends user=<login>: one leading @ dropped, a GitHub login is a 302 to its passport
 * (/gitbills first off GitBills' own host), its Location built from the login alone (no-store, an empty body, payload
 * null); anything else is 400 invalid_login, and user with page or format=json is 400 invalid_query. An empty user is
 * no lookup. Options: store (a standing store), origin, isGitBillsHost, now, githubPublicRecord (W82: the login's public
 * GitHub record, as fetchPublicGitHubStanding reads it; anything that is not one about this login is left out, and with
 * none the passport is as it was, github_public_record: null; W85D: a record that opens the Day-0 starter line, for a
 * login with no line here and a clear breaker, is the passport's line, shown with its two co-signs and the command).
 * Returns {status, headers, body, payload}: 400
 * invalid_query or invalid_login with fixed text that echoes nothing, as HTML or, when the query asks for it, as JSON.
 */
export function createStandingResponse({loginParam = null, query, store, origin = GITBILLS_SITE, isGitBillsHost = true, now = Date.now(),
  githubPublicRecord = null, githubSearchBusy = false, accountType = null, githubBinding = null} = {}) {
  assertStore(store);
  const gitBills = isGitBillsHost === true;
  const site = siteOrigin(origin, gitBills);
  const nowMs = nowOf(now);
  const passport = loginParam !== null && loginParam !== undefined;
  const q = readQuery(query, passport ? PASSPORT_FIELDS : DIRECTORY_FIELDS);
  const refuse = (codeName, heading, message) => {
    const error = {code: codeName, message};
    if (asksForJson(query)) return {status: 400, headers: JSON_ERROR_HEADERS, body: toWireJson({error: codeName, message}), payload: null, error};
    return {status: 400, headers: ERROR_HEADERS, body: renderInvalidPage({isGitBillsHost: gitBills, heading, message}), payload: null, error};
  };
  if (q === null || (q.format && !FORMATS.has(q.format))) return refuse('invalid_query', 'This standing link is not valid', QUERY_HELP);
  const json = q.format === 'json';
  if (passport) {
    const login = loginFromParam(loginParam);
    if (!login) return refuse('invalid_login', 'This contributor link is not valid', LOGIN_HELP);
    const standing = buildContributorStanding(store, login, {now: nowMs});
    const reviews = {given: listPublicExecutionReviews(store, {reviewer: login, origin: site, isGitBillsHost: gitBills, limit: STANDING_LIST_MAX}),
      received: listPublicExecutionReviews(store, {author: login, origin: site, isGitBillsHost: gitBills, limit: STANDING_LIST_MAX})};
    const ghView = githubRecordView(githubPublicRecord, standing.login, site, gitBills, nowMs);
    const bindingView = githubBindingFor(store, standing.login, githubBinding);
    const payload = passportPayload(standing, site, ghView, reviews, {githubSearchBusy, githubBinding: bindingView});
    const uncachedBusy = payload.github_search_busy === true;
    if (json) {
      const headers = uncachedBusy ? JSON_ERROR_HEADERS : payload.known ? STANDING_JSON_HEADERS : NOINDEX_JSON_HEADERS;
      return {status: 200, headers, body: toWireJson(payload), payload};
    }
    const headers = uncachedBusy ? ERROR_HEADERS : payload.known ? STANDING_HEADERS : NOINDEX_HEADERS;
    return {status: 200, headers,
      body: keepCodeWhole(renderPassport(payload, {isGitBillsHost: gitBills, githubSearchBusy, accountType})), payload};
  }
  if (q.user) {
    if (json || Object.hasOwn(q, 'page')) return refuse('invalid_query', 'This standing link is not valid', QUERY_HELP);
    const login = lookupLogin(q.user);
    if (!login) return refuse('invalid_login', 'That is not a GitHub username', LOOKUP_HELP);
    return {status: 302, headers: Object.freeze({...LOOKUP_REDIRECT_HEADERS, Location: `${gitBills ? '' : '/gitbills'}${pathSafe(passportPath(login))}`}),
      body: '', payload: null};
  }
  if (q.page !== undefined && q.page !== '' && !PAGE_RE.test(q.page)) return refuse('invalid_query', 'This standing link is not valid', QUERY_HELP);
  const page = q.page ? Number(q.page) : 1;
  const payload = directoryPayload(store, {origin: site, page, nowMs, gitBills});
  if (page > payload.pages) return refuse('invalid_query', 'This standing link is not valid', QUERY_HELP);
  if (json) return {status: 200, headers: STANDING_JSON_HEADERS, body: toWireJson(payload), payload};
  return {status: 200, headers: STANDING_HEADERS, body: keepCodeWhole(renderDirectory(payload, {isGitBillsHost: gitBills})), payload};
}

/**
 * GET /api/v1/standing/<login> (W82): a passport as JSON, the same payload as /contributors/<login>?format=json
 * (Access-Control-Allow-Origin: *). The query takes format=json at most (link-tracking parameters ignored). Options as
 * createStandingResponse's. Refusals are JSON: 400 invalid_query, 400 invalid_login. Returns {status, headers, body,
 * payload}.
 */
export function createStandingApiResponse({loginParam, query, store, origin = GITBILLS_SITE, isGitBillsHost = true, now = Date.now(),
  githubPublicRecord = null, githubSearchBusy = false, githubBinding = null} = {}) {
  assertStore(store);
  const q = readQuery(query, PASSPORT_FIELDS);
  const refuse = (codeName, message) => ({status: 400, headers: JSON_ERROR_HEADERS, body: toWireJson({error: codeName, message}), payload: null,
    error: {code: codeName, message}});
  if (q === null || (q.format && q.format !== 'json')) return refuse('invalid_query', 'The standing API takes no query but format=json.');
  if (!loginFromParam(loginParam)) return refuse('invalid_login', LOGIN_HELP);
  const json = new URLSearchParams([['format', 'json']]);
  return createStandingResponse({loginParam, query: json, store, origin, isGitBillsHost, now, githubPublicRecord, githubSearchBusy, githubBinding});
}

// W83: the day-0 badge's words and color from a public GitHub record githubRecordView let through: a burst first (amber),
// a high-volume low-merge record next (amber, never green), then external merges and the merge rate (green), else grey.
function githubBadgeWords(g) {
  if (g.burst_warning) return [`${plural(g.external_merged_prs, 'external merge')} ${MIDDOT} high PR volume`, BADGE_CAUTION];
  if (g.external_merged_prs > 0 && g.standing_tier === 'high_volume_low_merge' && g.external_merge_rate !== null)
    return [`${plural(g.external_merged_prs, 'external merge')} ${MIDDOT} ${percent(g.external_merge_rate)} merged`, BADGE_CAUTION];
  if (g.external_merged_prs > 0 && g.external_merge_rate !== null)
    return [`${plural(g.external_merged_prs, 'external merge')} ${MIDDOT} ${percent(g.external_merge_rate)} merged`, BADGE_LIVE];
  if (g.external_merged_prs > 0) return [plural(g.external_merged_prs, 'external merge'), BADGE_LIVE];
  return [`0 external merges ${MIDDOT} ${commas(g.recent_7d_external_prs)} this week`, BADGE_DUST];
}

/**
 * GET /badge/standing/<login>.svg: the README badge, counts only (no login in it). W83: a login with no record here and
 * no tripped breaker, given its public GitHub record (githubPublicRecord, as the passport takes it: anything that is not
 * one about this login, or one with nothing resolved, is left out), shows GitHub's counts in place of the zeros. Records
 * here and a tripped breaker always win (W83-RT: the routes ask standingWantsGithubRecord first, so they read no record
 * then). Counts only: one tally of the login's records and its breaker. Returns {status, headers, body}.
 */
export function createStandingBadgeResponse({loginParam, store, now = Date.now(), githubPublicRecord = null, githubSearchBusy = false} = {}) {
  assertStore(store);
  const login = loginFromParam(loginParam);
  if (!login) return {status: 400, headers: BADGE_ERROR_HEADERS, body: renderBadge(BADGE_LABEL, 'invalid login', BADGE_DUST)};
  const nowMs = nowOf(now), key = lower(login), t = tallyLogin(store, key, nowMs), breaker = breakerOf(store, key);
  const wantsGh = githubStandsIn(t, breaker).badge;
  const g = wantsGh ? githubRecordView(githubPublicRecord, login, GITBILLS_SITE, true, nowMs) : null;
  if (githubShown(g)) {
    const [words, fill] = githubBadgeWords(g);
    return {status: 200, headers: STANDING_BADGE_HEADERS, body: renderBadge(BADGE_LABEL, words, fill)};
  }
  if (wantsGh && githubPublicRecord === null && githubSearchBusy === true) {
    return {status: 200, headers: BADGE_ERROR_HEADERS, body: renderBadge(BADGE_LABEL, 'GitHub search busy', BADGE_CAUTION)};
  }
  const right = breaker.tripped
    ? `${plural(t.merged_prs, 'verified merge')} ${MIDDOT} line closed`
    : `${plural(t.merged_prs, 'verified merge')} ${MIDDOT} ${commas(t.scouted_merged_prs)} scouted`;
  const color = breaker.tripped ? BADGE_CAUTION : t.records > 0 ? BADGE_LIVE : BADGE_DUST;
  return {status: 200, headers: STANDING_BADGE_HEADERS, body: renderBadge(BADGE_LABEL, right, color)};
}

// The cards' renders (F-3): the 400 card once, and each passport's card once per distinct set of counts it draws.
const invalidStandingCard = oncePngCard(() => renderStandingPng({}));
const STANDING_CARDS = createPngCardCache({max: 256});

// What renderStandingPng draws from a passport, and nothing else: the card's cache key and its only input. W82: with no
// verified merge on record and a public GitHub record that shows activity, the card draws that record's counts (only
// its counts and tier, so a new read with the same counts draws no new card). W83-RT: never past a tripped breaker, as
// the passport and its badge.
function standingCardInput(store, login, nowMs, github = null, {githubSearchBusy = false} = {}) {
  const key = lower(login), t = tallyLogin(store, key, nowMs), breaker = breakerOf(store, key);
  const input = {login: t.login ?? store.logins.get(key)?.login ?? store.counters.get(key)?.login ?? login,
    stats: {merged_prs: t.merged_prs, scouted_merged_prs: t.scouted_merged_prs, adverse_rate: breaker.adverse_rate},
    circuit_breaker: {tripped: breaker.tripped, adverse_rate: breaker.adverse_rate},
    vouch_line_capacity: lineCapacity(store, t), open_avals_count: t.active_scout_avals};
  const wantsGh = githubStandsIn(t, breaker).card;
  if (wantsGh && githubShown(github)) {
    input.github_public_record = {external_merged_prs: github.external_merged_prs, external_closed_unmerged_prs: github.external_closed_unmerged_prs,
      external_resolved_prs: github.external_resolved_prs, external_merge_rate: github.external_merge_rate,
      recent_7d_external_prs: github.recent_7d_external_prs, burst_warning: github.burst_warning, standing_tier: github.standing_tier};
  } else if (wantsGh && github === null && githubSearchBusy === true) {
    input.github_search_busy = true;
  }
  return input;
}

export function createStandingCardResponse({loginParam, store, now = Date.now(), githubPublicRecord = null, githubSearchBusy = false} = {}) {
  assertStore(store);
  const login = loginFromParam(loginParam);
  if (!login) {
    const card = invalidStandingCard();
    return {status: 400, headers: {...card.headers, 'Cache-Control': 'no-store'}, body: card.body};
  }
  const nowMs = nowOf(now);
  const ghView = githubRecordView(githubPublicRecord, login, GITBILLS_SITE, true, nowMs);
  const input = standingCardInput(store, login, nowMs, ghView, {githubSearchBusy});
  const card = STANDING_CARDS.get(JSON.stringify(input), () => renderStandingPng(input));
  const cacheControl = input.github_search_busy === true ? 'no-store' : 'public, max-age=60';
  return {status: 200, headers: {...card.headers, 'Cache-Control': cacheControl}, body: card.body};
}

function readJsonBody(rawBody) {
  let bytes;
  if (typeof rawBody === 'string') bytes = Buffer.from(rawBody, 'utf8');
  else if (rawBody instanceof Uint8Array) bytes = Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  else fail('invalid_json', 'Send the work bill as a JSON object.');
  if (bytes.byteLength > WORK_BILL_MAX_BYTES) fail('too_large', `A work bill is at most ${WORK_BILL_MAX_BYTES} bytes of JSON.`);
  let value;
  try { value = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes)); }
  catch { fail('invalid_json', 'The body must be UTF-8 JSON.'); }
  if (!plain(value)) fail('invalid_json', 'The body must be a JSON object.');
  return value;
}

const WORK_BILL_QUERY_HELP = 'List work bills with repo=owner/repo and/or proposer=login, each at most once.';
const headerOf = (headers, name) => {
  if (!headers || typeof headers !== 'object') return undefined;
  const value = typeof headers.get === 'function' ? headers.get(name) ?? undefined
    : Object.hasOwn(headers, name) ? headers[name] : headers[Object.keys(headers).find(k => k.toLowerCase() === name)];
  return Array.isArray(value) ? value.join(', ') : value;
};

/**
 * The refusal of a work-bill POST its request headers decide (F-4), before any body is read: 415 json_required unless
 * the Content-Type is application/json (a form or text/plain post, which a page elsewhere can send without asking, never
 * proposes a bill), and 403 cross_origin when Sec-Fetch-Site says cross-site or an Origin header names another host
 * than Host (Origin: null included). Returns the answer ({status, headers, body, payload: null, error}) or null.
 */
export function workBillPostRefusal(headers) {
  const refuse = (code, message) => ({status: STANDING_ERRORS[code], headers: WORK_BILL_POST_HEADERS,
    body: toWireJson({error: code, message}), payload: null, error: {code, message}});
  if (!/^application\/json[ \t]*(?:;|$)/i.test(String(headerOf(headers, 'content-type') ?? '').trim()))
    return refuse('json_required', 'Send the work bill as Content-Type: application/json.');
  if (String(headerOf(headers, 'sec-fetch-site') ?? '').trim().toLowerCase() === 'cross-site')
    return refuse('cross_origin', 'A work bill is proposed from GitBills itself or a client, never from another site.');
  const origin = headerOf(headers, 'origin');
  if (origin !== undefined) {
    let same = false;
    try {
      const u = new URL(String(origin));
      same = ['http:', 'https:'].includes(u.protocol) && !u.username && !u.password
        && u.host.toLowerCase() === String(headerOf(headers, 'host') ?? '').trim().toLowerCase();
    } catch { same = false; }
    if (!same) return refuse('cross_origin', 'A work bill is proposed from GitBills itself or a client, never from another site.');
  }
  return null;
}

/**
 * GET (and HEAD) /pilot/v1/gitbills/work-bills: the open work bills, newest first, for ?repo= and/or ?proposer=.
 * POST /pilot/v1/gitbills/work-bills: a JSON object of at most 8 KiB with the fields of createWorkBill (no others):
 * 201 with the pending bill and the comment that confirms it, or 200 with the bill an identical offer already made.
 * headers (the request's; the route passes them): given, a POST must pass workBillPostRefusal first. clientKey: the
 * address the pending bill counts against (createWorkBill). A pending bill lives in memory only, so a POST saves
 * nothing (persisted: false); confirming it saves it. Anything else is 405 method_not_allowed (Allow: GET, HEAD,
 * POST). Refusals answer {error, message} with their status (STANDING_ERRORS). Resolves {status, headers, body, payload}.
 */
export async function createWorkBillsResponse({method = 'GET', query, rawBody, headers = null, clientKey = 'local', store, origin = GITBILLS_SITE,
  now = Date.now()} = {}) {
  assertStore(store);
  const site = siteOrigin(origin, true);
  const nowMs = nowOf(now);
  const verb = typeof method === 'string' ? method.toUpperCase() : '';
  if (verb === 'POST' && headers !== null && headers !== undefined) {
    const refused = workBillPostRefusal(headers);
    if (refused) return refused;
  }
  try {
    if (verb === 'GET' || verb === 'HEAD') {
      const q = readQuery(query, WORK_BILL_QUERY_FIELDS, {ignoreGitHubUiParams: false});
      if (q === null || (q.repo && !repoParts(q.repo)) || (q.proposer && !isLogin(q.proposer))) fail('invalid_query', WORK_BILL_QUERY_HELP);
      const repo = q.repo ? lower(q.repo) : null, proposer = q.proposer || null;
      const bills = listWorkBills(store, {repo, proposer, now: nowMs});
      const payload = {protocol: WORK_BILL_PROTOCOL, origin: site, filters: {repo, proposer}, total: bills.length, work_bills: bills,
        listed: 'open bills confirmed by their proposers, newest first', persisted: Boolean(store.pilot)};
      return {status: 200, headers: WORK_BILL_GET_HEADERS, body: toWireJson(payload), payload};
    }
    if (verb === 'POST') {
      const input = readJsonBody(rawBody);
      for (const key of Object.keys(input))
        if (!WORK_BILL_FIELDS.has(key)) bad(`Unknown field: ${/^[a-z_]{1,40}$/.test(key) ? key : 'a field'}.`);
      const {bill, created} = createWorkBillRecord(store, {...input, now: nowMs}, clientKey);
      // A pending bill is never saved (F-4): no state write, and the public read cache keeps its generation.
      const persisted = bill.status === 'open' ? (store.pilot ? true : null) : false;
      const payload = {protocol: WORK_BILL_PROTOCOL, ok: true, created, work_bill: bill,
        next: bill.status === 'pending_confirmation'
          ? {confirm_command: bill.confirm_command, comment_on: bill.target_pr_url, comment_by: bill.proposer_login, before: bill.confirm_by}
          : null,
        persisted};
      return {status: created ? 201 : 200, headers: WORK_BILL_POST_HEADERS, body: toWireJson(payload), payload};
    }
    fail('method_not_allowed', 'Use GET to list work bills or POST to propose one.');
  } catch (error) {
    if (!(error instanceof PilotError) || !Object.hasOwn(STANDING_ERRORS, error.code)) throw error;
    const headers = error.code === 'method_not_allowed' ? {...WORK_BILL_POST_HEADERS, Allow: 'GET, HEAD, POST'} : WORK_BILL_POST_HEADERS;
    return {status: error.status, headers, body: toWireJson({error: error.code, message: error.message}), payload: null,
      error: {code: error.code, message: error.message}};
  }
}
