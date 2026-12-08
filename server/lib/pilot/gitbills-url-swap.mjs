// GitBills' URL swap: replace "hub" with "bills" in a public GitHub repository or pull request URL.
//   github.com/fastapi/fastapi          -> gitbills.com/fastapi/fastapi          the open queue, triaged live
//   github.com/fastapi/fastapi/pull/123 -> gitbills.com/fastapi/fastapi/pull/123 one pull request's receipt
// and GET /og/pr/<owner>/<repo>/<number>.svg, the receipt's social card (gitbills-pr-receipt/1), with its 1200x630 PNG
// twin GET /og/pr/<owner>/<repo>/<number>.png (Wave 80: gitbills-png-og.mjs renderPrReceiptPng), the og:image and
// twitter:image every platform draws.
//
// Routing (matchUrlSwapPath, matchPrReceiptOgPath). On gitbills.com the root names repositories: /<owner>/<repo>,
// /<owner>/<repo>/pulls, /<owner>/<repo>/pull/<number> and /<owner>/<repo>/pulls/<number>, and the same four under
// /gitbills/. On every other host (valun.tech) only the /gitbills/ forms match, so its own root is untouched. Nothing
// else matches: no trailing slash, no empty segment, no /tree/, /issues or /files, and never an owner this server or
// its files use (RESERVED_FIRST_SEGMENTS, compared case-insensitively after decoding). lib/http.mjs asks only after
// every other route, right before its 404, so an existing route always wins. Each segment is decoded on its own, so an
// encoded slash never makes another segment; what a segment holds is checked by the answer (a 400), not by the match.
//
// The repository page (createUrlSwapRepoResponse): /triage's own page or JSON (gitbills-triage.mjs createTriageResponse)
// for that repository, its canonical address, og:url and titles naming the swapped URL, with a URL-swap banner; the
// page's script runs the triage on load. Nothing is read from GitHub here. Its query may hold only format=html|json and
// limit=1..20, each at most once (link-tracking parameters ignored); anything else, or an owner/repo parseTriageRepo
// would refuse or rewrite, is a 400 that echoes nothing.
//
// The receipt (prReceiptResponse, evaluatePublicPrReceipt). One public pull request read through GitHub's REST API, no
// checkout and no code run: its metadata, which must name its base repository public (private === false, W73-01, with
// or without a server credential; a private pull request and a missing one answer the same 404), then at once its diff
// (read as a triage reads it) and the default branch's VOUCHED.td (gate-eval.mjs fetchDefaultBranchVouchedTd): three or
// four reads (PR_RECEIPT_MAX_GITHUB_REQUESTS). The diff goes through a triage row's three engines (evaluateTriageRow:
// the PR Gate's Layer 1 and standing, the 14 security rules, the secret and path audit with its boundary-confirmed
// secrets) and the triage's bucket rules (assignTriageBucket), so a receipt and /triage agree on the same pull request
// given the same signals. A receipt reads fewer: standing is GitHub's author association and VOUCHED.td only, and no
// AI-config roots reach Layer 1. /triage also reads the team's merges, CODEOWNERS and the AI config the default branch
// keeps, so a private org member may wait for a vouch here and pass as a maintainer there, and a new file under a
// .claude/ the repository already keeps may be flagged here and pass there. The verdict:
//   attention_required         the triage's attention bucket: Layer 1, the repository's VOUCHED.td policy, a high-risk
//                              security signal, a confirmed secret, Trojan Source characters, an unsafe path, a symlink;
//   ready_for_review           else when standing passes;
//   awaiting_maintainer_vouch  else: a clean diff (grade A or B) from an author without standing here yet, with the
//                              commit-pinned `/gitbills vouch <head_sha>` a maintainer comments.
// No answer here says "denounced" (W74-RT-06): a VOUCHED.td denouncement reads "Blocked by repository VOUCHED.td policy"
// (vouched_td_policy, blocked_by_vouched_td_policy, blocked_by_policy) on the page, in the JSON and on the card.
//
// Wave 82: every receipt (page and JSON) carries contributor_markdown, one line its author can paste into the pull
// request's description: the verdict, the head commit, the security grade and the standing, and a link to the receipt on
// gitbills.com. It is built from fixed labels and the validated address alone (contributorMarkdown); nothing GitHub or
// the author wrote is ever part of it. On gitbills.com the contributor's pre-flight is GitBills' own CLI from PyPI
// (`uvx gitbills preflight`); valun.tech keeps the pinned client's `gate check`.
//
// Wave 83 (the gist in three seconds): under the title, one line names the pull request on GitHub and its state, the
// author (linked to their standing page; never beside a VOUCHED.td policy block) and the diff's size; the checks come
// next, and the hashes and metadata are folded into a <details> below the paste box. On gitbills.com no word of the page
// names Valun (the footer says what the engines are; the JSON keeps their protocols). The caller may add two things to a
// page or its JSON, never to a card, and never kept in the cache: the author's cross-repo record (a public GitHub record
// of the same login, shown in the standing card) and an AGENTS.md check (a fourth card), made by
// evaluateReceiptAgentsPolicy from the receipt's pr_facts_for_policy: what the title, body and changed paths say, kept as
// booleans and counts, so the cache never keeps the text. Neither changes the cards.
//
// Wave 86B: a third addition, the pull request's commit-pinned public execution reviews (gitbills-public-reviews.mjs:
// public GitHub comments by a person other than the author that name its head commit; metadata only, never a comment's
// words), shown as their own card with a link to each comment. And in a repository with no VOUCHED.td on its default
// branch (most of GitHub), the additions may change what a page or its JSON says of a receipt waiting for a maintainer's
// vouch (effectiveVerdict): attention_required for a burst warning on the author's public GitHub record or a blocking
// AGENTS.md rule; ready_for_review for a clean grade-A diff with a public execution review of this very head commit, or
// with a complete public GitHub record of the author's merges elsewhere (emerging or proven, no burst). The cached
// receipt, both cards and the vouch line keep evaluatePublicPrReceipt's verdict; a repository's VOUCHED.td (its vouch,
// its policy block, or its silence about an author) is never overridden.
//
// W86-RT: the receipt keeps the author's and the repository owner's GitHub account ids (author_id, repo_owner_id; never
// shown), so no review by the owner or by the author's own account under another login is ever shown; a burst warning
// reads ATTENTION only on a complete record (one GitHub marked incomplete_results flags and promotes nothing); and the
// network screens the reviews against the standing store before they are shown (a tripped circuit breaker, a co-sign a
// maintainer rejected as slop on this pull request, a comment first seen naming another head commit).
//
// One shared cache (createPrReceiptCache) answers every address and both hosts: a receipt for 2 minutes, a missing or
// private pull request and a diff GitHub will not serve for 5 minutes, GitHub's rate limit and failures for a minute,
// receipts and refusals in maps of their own (512 each, least recently used first), and a read in flight is shared.
// Only a miss spends the caller's budgets (admit); a query or a path that is not valid spends the read budget only and
// reads nothing.
//
// The page has no script at all (PR_RECEIPT_CSP, /study's and /app's), no inline style and no event-handler attribute,
// and wears GITBILLS_NAV on gitbills.com and PRODUCT_NAV elsewhere; its own words keep to the gate's word list. What
// GitHub wrote is escaped: the title cleaned as the triage cleans it, the login as inline code; neither reaches a meta
// tag or the SVG card. The SVG card is 1200x630, <svg>, <title>, <rect> and <text> only, every attribute value a constant
// or a number, under its own sandboxing CSP: the repository and number from the address, the verdict, the security
// grade, the Layer 1 score and the head commit. The PNG card (kind 'png', the same cache, budgets and refusals) is
// pixels only: gitbills-png-og.mjs draws the receipt with its title and author cleaned, bounded and cut, every forbidden
// word as [omitted], and no author beside a VOUCHED.td policy block. The page's og:image and twitter:image are the PNG.
//
// Wiring: lib/http.mjs routes the paths to lib/pilot/http.mjs (urlSwapRepoPage, prReceiptPage, prReceiptOg,
// prReceiptPng), or without the network to createUrlSwapRepoResponse and prReceiptOfflineResponse. Nothing is written
// anywhere by this module (W86B: the route records a page's verified public reviews in the standing store's own index,
// gitbills-standing.mjs recordPublicExecutionReviews).
import {PilotError} from './core.mjs';
import {productNav, gitBillsNav} from './product-nav.mjs';
import {GATE_EVAL_PROTOCOL, fetchDefaultBranchVouchedTd} from './gate-eval.mjs';
import {DEEP_STATIC_RULE_IDS} from './tab-clearing.mjs';
import {AUDIT_PROTOCOL, assertPublicGithubRepo, auditPrDiff} from './gitbills-audit.mjs';
import {AGENTS_POLICY_PROTOCOL, AGENTS_POLICY_FILE_PATHS, AGENTS_POLICY_SOURCES, AGENTS_POLICY_STATUSES, AGENTS_POLICY_VIOLATIONS,
  parseAgentsMdPolicy, evaluatePrAgainstAgentsPolicy, agentsPolicyTextFacts, agentsPolicyPathFacts} from './gitbills-agents-policy.mjs';
import {parseVouchedTd} from './vouch-td.mjs';
import {SLOP_GATE_PROTOCOL, cleanGateOrigin} from './slop-gate.mjs';
import {createTriageResponse, parseTriageRepo, evaluateTriageRow, readTriagePrDiff, assignTriageBucket, TRIAGE_MAX_LIMIT} from './gitbills-triage.mjs';
import {renderPrReceiptPng, renderRepoQueuePng, oncePngCard, createPngCardCache} from './gitbills-png-og.mjs';
import {defaultPublicGitHubFetch} from './github-public-fetch.mjs';
import {PUBLIC_REVIEWS_PROTOCOL, PUBLIC_REVIEWS_MAX, PUBLIC_REVIEW_KIND_LABELS, PUBLIC_REVIEWS_GHOST_LOGIN, publicReviewCommentUrl} from './gitbills-public-reviews.mjs';
import {createHash} from 'node:crypto';
import {keepCodeWhole} from '../code-words.mjs';
import {CLIENT} from '../a2a.mjs';

export const PR_RECEIPT_PROTOCOL = 'gitbills-pr-receipt/1';
export const PR_RECEIPT_OG_PREFIX = '/og/pr/';
// The first segments a repository path never takes: this server's routes and files (both hosts), and the names
// /gitbills/ itself carries. Compared lowercase. Waves 78 to 80 add GitBills' own pages: /docs, /pricing,
// /contributors, /policy, /gitbills/overview and the bounty index at /bounties.
export const RESERVED_FIRST_SEGMENTS = Object.freeze([
  'pilot', 'api', 'mcp', 'gate', 'triage', 'study', 'check', 'app', 'radar', 'houses', 'circulate', 'tasks', 'bond', 'tab',
  'coop', 'zcash', 'network', 'start', 'home', 'trust', 'demo', 'specialists', 'claim', 'probe', 'scan', 'cases', 'install',
  'pioneer', 'agent', 'backer', 'loop', 'bill', 'bills', 'counter', 'counters', 'maintainers', 'leaderboard', 'launch',
  'topup', 'audit', 'badge', 'og', 'gitbills', 'owner', 'admin', 'public', 'assets', 'media', '.well-known', 'favicon.ico',
  'robots.txt', 'sitemap.xml', 'llms.txt', 'skill.md', 'agents.md', 'feed.xml',
  'xray', 'cover', 'endorse', 'memory', 'verify', 'fonts', 'a2a', 'favicon.svg', 'skill-testnet.md', 'llms-testnet.txt',
  'docs', 'pricing', 'contributors', 'policy', 'overview', 'bounties', 'report', 'credit', 'github.user.js',
]);
const RESERVED = new Set(RESERVED_FIRST_SEGMENTS);
export const PR_NUMBER_RE = /^[1-9][0-9]{0,6}$/;
export const PR_RECEIPT_CACHE_MS = 120_000;
export const PR_RECEIPT_NOT_FOUND_MS = 300_000;
export const PR_RECEIPT_RETRY_MS = 60_000;
export const PR_RECEIPT_CACHE_MAX = 512;
export const PR_RECEIPT_NEGATIVE_MAX = 512;
// The default of the network's global budget of receipt reads (cfg.pilotPrReceiptLimitPerMinute; lib/pilot/http.mjs) and its
// per-address share (cfg.pilotPrReceiptIpLimitPerMinute): bursts (Wave 84: 30 and 10, from 10 and 4). 30 a minute alone
// would allow 7,200 GitHub reads an hour; what keeps a GitHub credential below its 5,000/h ceiling (W77-RT F-3) is the
// hourly cap checked after them, cfg.pilotAnonGithubReadsPerHour (2,400 reads: 600 receipts of
// PR_RECEIPT_MAX_GITHUB_REQUESTS each; W84-RT F-2).
export const PR_RECEIPT_PER_MINUTE = 120;
export const PR_RECEIPT_IP_PER_MINUTE = 12;
// The metadata, the diff and VOUCHED.td (.github/VOUCHED.td, then VOUCHED.td).
export const PR_RECEIPT_MAX_GITHUB_REQUESTS = 4;
// /study's and /app's policy: no script, own styles, images from this origin only, forms back to it.
export const PR_RECEIPT_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const CACHEABLE = 'public, max-age=120';
const NO_STORE = 'no-store';
export const PR_RECEIPT_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': PR_RECEIPT_CSP,
  'X-Content-Type-Options': 'nosniff',
  'X-Robots-Tag': 'noindex',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': CACHEABLE,
});
export const PR_RECEIPT_JSON_HEADERS = Object.freeze({...PR_RECEIPT_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*'});
export const PR_RECEIPT_OG_HEADERS = Object.freeze({
  'Content-Type': 'image/svg+xml; charset=utf-8',
  'Content-Security-Policy': "default-src 'none'; style-src 'none'; sandbox",
  'X-Content-Type-Options': 'nosniff',
  'Cache-Control': CACHEABLE,
});

const deepFreeze = o => {
  for (const v of Object.values(o)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
};
export const PR_RECEIPT_VERDICTS = deepFreeze({
  ready_for_review: {label: 'READY FOR REVIEW', card: 'READY FOR REVIEW', tone: 'ready'},
  awaiting_maintainer_vouch: {label: 'AWAITING MAINTAINER VOUCH', card: 'NEEDS MAINTAINER VOUCH', tone: 'awaiting'},
  attention_required: {label: 'ATTENTION REQUIRED', card: 'ATTENTION REQUIRED', tone: 'attention'},
});
// Why a receipt needs attention, in the triage's order (assignTriageBucket), its denouncement said neutrally.
const REASON_LABELS = deepFreeze({
  slop_detected: 'the Layer 1 diff tripwire flagged this diff',
  vouched_td_policy: 'blocked by repository VOUCHED.td policy',
  security_signal: 'a high-risk security signal',
  secret_findings: 'a secret pattern in an added line',
  trojan_source_bidi: 'hidden bidi characters (Trojan Source)',
  unsafe_path: 'an unsafe file path',
  symlink_mode: 'a symlink added',
  revision_required: 'a micro-task that needs revision',
  // W86B, where the repository keeps no VOUCHED.td (effectiveVerdict).
  cross_repo_burst_warning: 'a burst warning on the author\'s public GitHub record (many pull requests opened elsewhere in 7 days, few merged)',
  agents_md_policy: 'a blocking rule of the repository\'s AGENTS.md',
});
const STANDING_LABELS = deepFreeze({
  pass_maintainer: 'Maintainer (GitHub role)',
  pass_vouched_td: 'Vouched in VOUCHED.td',
  pass_endorsed_pr: 'Vouched by a reviewer',
  pass_maintainer_vouch: 'Vouched by a maintainer',
  pass_clean_pr_passport: 'Clean PR record',
  pass_returning_contributor: 'Returning contributor',
  pass_allowlisted_bot: 'Known maintenance bot',
  pass_refundable_bond: 'Refundable review bond',
  pass_microtask_clean: 'Clean micro-task',
  needs_endorsement_or_bond: 'No standing here yet',
  reject_slop: 'Not reached: Layer 1 decides first',
  blocked_by_vouched_td_policy: 'Blocked by repository VOUCHED.td policy',
  revision_required_microtask: 'Micro-task needs revision',
  // W86B: standing a page shows in a repository with no VOUCHED.td (effectiveVerdict); the paste line and the meta tags
  // use these fixed labels, the page and the JSON the label with its counts and reviewer.
  pass_public_execution_review: 'Public execution review',
  pass_github_public_record: 'Public GitHub track record',
});
const VOUCH_STATUS_LABELS = deepFreeze({vouched: 'vouched', unlisted: 'not listed', blocked_by_policy: 'blocked by repository policy'});
const neutralReason = r => (r === 'denounced_author' ? 'vouched_td_policy' : r);
const neutralDecision = d => (d === 'reject_denounced_author' ? 'blocked_by_vouched_td_policy' : d);
const neutralStatus = s => (s === 'denounced' ? 'blocked_by_policy' : s === 'vouched' || s === 'unlisted' ? s : null);

const GITHUB_API = 'https://api.github.com';
const JSON_ACCEPT = 'application/vnd.github+json';
const META_MAX_BYTES = 1024 * 1024;
// Where the gate is evaluated from, on both hosts: a receipt in the shared cache serves either, and its gate_sha256 is
// the one https://gitbills.com computes.
const GATE_ORIGIN = 'https://gitbills.com';
const CLIENT_RE = /^valun==((?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,3}))$/;
const DEFAULT_VERSION = CLIENT_RE.exec(CLIENT)?.[1] ?? '0.0.0';
const HEX40_RE = /^[0-9a-f]{40}$/;
const SAFE_REF_RE = /^[A-Za-z0-9._/-]{1,100}$/;
const UNSAFE_REF_RE = /^[./-]|[./]$|\.\.|\/\/|\/\.|\.lock$/;
// W74-RT-11's rule: the link-tracking parameters sharing adds by itself are ignored, their values unread.
const TRACKING_PARAM_RE = /^(?:utm_[a-z_]{1,32}|fbclid|gclid|msclkid|mc_[ce]id|ref|ref_src|s)$/;
const GITHUB_UI_PARAM_RE = /^(?:tab|q|w|diff|sort|direction|type|language|state|label|author|via|notification_referrer_id|email_source)$/;
const ACCOUNT_LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$/;
const REPO_SUBPATH_SEGMENTS = new Set(['tree', 'blob', 'issues', 'commits', 'releases', 'actions', 'discussions', 'branches', 'tags', 'stargazers', 'security', 'wiki']);
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
const FORBIDDEN_ALL = new RegExp(FORBIDDEN_RE.source, 'gi');
const QUERY_MAX = 512;
const MIDDOT = String.fromCharCode(0xb7);
const DOT = ` ${MIDDOT} `;

const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
// JSON for a response body, in plain ASCII: <, >, & and every character past U+007E as escapes.
const safeJson = v => JSON.stringify(v).replace(/[<>&]|[^\x00-\x7e]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const clientVersion = client => (typeof client === 'string' && CLIENT_RE.exec(client)?.[1]) || DEFAULT_VERSION;
const decodeSegment = s => { try { return decodeURIComponent(s); } catch { return ''; } };
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const safeRef = ref => typeof ref === 'string' && SAFE_REF_RE.test(ref) && !UNSAFE_REF_RE.test(ref);
const repoParam = display => encodeURIComponent(display).replace(/%2F/gi, '/');
// The site's own origin for links: an https origin (http on a loopback name) with no path, else the host's default.
function siteOrigin(origin, gitBills) {
  const fallback = gitBills ? 'https://gitbills.com' : 'https://valun.tech';
  if (typeof origin !== 'string' || !origin.trim()) return fallback;
  const cleaned = cleanGateOrigin(origin);
  return cleaned === 'https://valun.tech' && !/^\s*https:\/\/valun\.tech\/?\s*$/i.test(origin) ? fallback : cleaned;
}
const nav = gitBills => (gitBills ? gitBillsNav('') : productNav(''));
const brandOf = gitBills => (gitBills ? 'GitBills' : 'Valun');
// A repository's swapped path on this host, and a pull request's.
const repoPath = (display, gitBills) => (gitBills ? `/${display}` : `/gitbills/${display}`);
const prPath = (display, number, gitBills) => `${repoPath(display, gitBills)}/pull/${number}`;

/**
 * The URL swap's routes for a request path (url.pathname, its dot segments already resolved):
 *   {kind: 'repo', owner, repo, prefixed}
 *   {kind: 'pr', owner, repo, number, prefixed}
 *   {kind: 'account', login, prefixed}
 *   {kind: 'redirect', location, prefixed}
 * each segment decoded on its own (a malformed one is ''), or null. On gitbills.com (isGitBillsHost) the root forms and
 * the /gitbills/ forms; elsewhere only the latter.
 */
export function matchUrlSwapPath(pathname, {isGitBillsHost = false} = {}) {
  if (typeof pathname !== 'string' || pathname.length > 600 || pathname[0] !== '/' || pathname.includes('//')) return null;
  let trimmed = pathname;
  let hadTrailingSlash = false;
  if (trimmed.length > 1 && trimmed.endsWith('/')) {
    trimmed = trimmed.slice(0, -1);
    hadTrailingSlash = true;
  }
  let segs = trimmed.slice(1).split('/');
  if (segs.some(s => s === '')) return null;
  const prefixed = segs[0] === 'gitbills';
  if (prefixed) segs = segs.slice(1);
  else if (isGitBillsHost !== true) return null;
  if (segs.length === 0) return null;
  const prefix = prefixed ? '/gitbills' : '';
  const first = decodeSegment(segs[0]);
  if (segs.length === 1) {
    if (prefixed || isGitBillsHost !== true) return null;
    if (first.startsWith('@')) {
      const login = first.slice(1);
      if (ACCOUNT_LOGIN_RE.test(login) && !RESERVED.has(login.toLowerCase())) {
        return {kind: 'redirect', location: `${prefix}/${login}`, prefixed};
      }
      return null;
    }
    if (ACCOUNT_LOGIN_RE.test(first) && !RESERVED.has(first.toLowerCase())) {
      if (hadTrailingSlash) return {kind: 'redirect', location: `${prefix}/${first}`, prefixed};
      return {kind: 'account', login: first, prefixed};
    }
    return null;
  }
  if (RESERVED.has(first.toLowerCase())) return null;
  const owner = first;
  const repo = decodeSegment(segs[1]);
  if (segs.length === 2) {
    if (hadTrailingSlash) {
      const ref = strictRef(owner, repo);
      return ref ? {kind: 'redirect', location: `${prefix}/${ref.display}`, prefixed} : null;
    }
    return {kind: 'repo', owner, repo, prefixed};
  }
  if (segs[2] === 'pulls' && segs.length === 3) {
    if (hadTrailingSlash) {
      const ref = strictRef(owner, repo);
      return ref ? {kind: 'redirect', location: `${prefix}/${ref.display}`, prefixed} : null;
    }
    return {kind: 'repo', owner, repo, prefixed};
  }
  if ((segs[2] === 'pull' || segs[2] === 'pulls') && segs.length === 4) {
    const number = decodeSegment(segs[3]);
    if (hadTrailingSlash) {
      const ref = strictRef(owner, repo, number);
      return ref ? {kind: 'redirect', location: `${prefix}/${ref.display}/pull/${ref.number}`, prefixed} : null;
    }
    return {kind: 'pr', owner, repo, number, prefixed};
  }
  if ((segs[2] === 'pull' || segs[2] === 'pulls') && (segs.length === 5 || segs.length === 6)) {
    const sub = decodeSegment(segs[4]);
    const subOk = (segs.length === 5 && (sub === 'files' || sub === 'changes' || sub === 'commits' || sub === 'checks'))
      || (segs.length === 6 && sub === 'commits' && /^[0-9a-f]{7,40}$/i.test(decodeSegment(segs[5])));
    const ref = subOk ? strictRef(owner, repo, decodeSegment(segs[3])) : null;
    return ref ? {kind: 'redirect', location: `${prefix}/${ref.display}/pull/${ref.number}`, prefixed} : null;
  }
  if (segs[2] === 'issues' && segs.length === 4) {
    const ref = strictRef(owner, repo, decodeSegment(segs[3]));
    if (ref) return {kind: 'redirect', location: `${prefix}/${ref.display}/pull/${ref.number}`, prefixed};
  }
  if (REPO_SUBPATH_SEGMENTS.has(segs[2]) && segs.length <= 24) {
    const tailClean = segs.slice(3).every(part => {
      const dec = decodeSegment(part);
      return dec !== '' && dec !== '.' && dec !== '..';
    });
    const ref = tailClean ? strictRef(owner, repo) : null;
    return ref ? {kind: 'redirect', location: `${prefix}/${ref.display}`, prefixed} : null;
  }
  return null;
}

// /og/pr/<owner>/<repo>/<number><ext>: its three segments, each decoded on its own, or null.
function receiptCardSegments(pathname, ext) {
  if (typeof pathname !== 'string' || pathname.length > 600 || !pathname.startsWith(PR_RECEIPT_OG_PREFIX) || !pathname.endsWith(ext)) return null;
  const segs = pathname.slice(PR_RECEIPT_OG_PREFIX.length, -ext.length).split('/');
  if (segs.length !== 3 || segs.some(s => s === '')) return null;
  return {owner: decodeSegment(segs[0]), repo: decodeSegment(segs[1]), number: decodeSegment(segs[2])};
}
/** GET /og/pr/<owner>/<repo>/<number>.svg: {kind: 'og', owner, repo, number}, each segment decoded on its own, or null. */
export function matchPrReceiptOgPath(pathname) {
  const segs = receiptCardSegments(pathname, '.svg');
  return segs ? {kind: 'og', ...segs} : null;
}
/** GET /og/pr/<owner>/<repo>/<number>.png: {kind: 'png', owner, repo, number}, each segment decoded on its own, or null. */
export function matchPrReceiptPngPath(pathname) {
  const segs = receiptCardSegments(pathname, '.png');
  return segs ? {kind: 'png', ...segs} : null;
}
export const REPO_QUEUE_OG_PREFIX = '/og/repo/';
/** GET /og/repo/<owner>/<repo>.png: {kind: 'repo_png', owner, repo}, each segment decoded on its own, or null. */
export function matchRepoQueuePngPath(pathname) {
  if (typeof pathname !== 'string' || pathname.length > 600 || !pathname.startsWith(REPO_QUEUE_OG_PREFIX) || !pathname.endsWith('.png')) return null;
  const segs = pathname.slice(REPO_QUEUE_OG_PREFIX.length, -'.png'.length).split('/');
  if (segs.length !== 2 || segs.some(s => s === '')) return null;
  return {kind: 'repo_png', owner: decodeSegment(segs[0]), repo: decodeSegment(segs[1])};
}

// owner/repo exactly as parseTriageRepo keeps it (nothing trimmed or rewritten) and not a reserved name, with a pull
// request number as GitHub writes it when one is asked for: {owner, name, repo (lowercase), display[, number]}, or null.
function strictRef(owner, repo, number) {
  if (typeof owner !== 'string' || typeof repo !== 'string' || RESERVED.has(owner.toLowerCase())) return null;
  const input = `${owner}/${repo}`;
  const parsed = parseTriageRepo(input);
  if (!parsed || parsed.display !== input) return null;
  if (number === undefined) return parsed;
  return typeof number === 'string' && PR_NUMBER_RE.test(number) ? {...parsed, number: Number(number)} : null;
}

// The query of a URL-swap page: format=html|json and (with allowLimit) limit=1..20, each at most once; link-tracking
// parameters ignored; an empty value is no value. {format, limit}, or null when the page cannot take it.
function parseSwapQuery(query, {allowLimit}) {
  const out = {format: null, limit: null};
  if (query === undefined || query === null || query === '') return out;
  let entries;
  if (query instanceof URLSearchParams) {
    if (query.toString().length > QUERY_MAX) return null;
    entries = [...query];
  } else if (typeof query === 'string') {
    if (query.length > QUERY_MAX || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) return null;
    entries = [...new URLSearchParams(query)];
  } else return null;
  const seen = new Set();
  for (const [key, raw] of entries) {
    if (TRACKING_PARAM_RE.test(key)) continue;
    if (key !== 'format' && key !== 'limit' && GITHUB_UI_PARAM_RE.test(key)) continue;
    if ((key !== 'format' && !(allowLimit && key === 'limit')) || seen.has(key)) return null;
    seen.add(key);
    const value = raw.trim();
    if (value === '') continue;
    if (key === 'format') {
      if (value !== 'html' && value !== 'json') return null;
      out.format = value;
    } else {
      if (!/^[1-9][0-9]?$/.test(value) || Number(value) > TRIAGE_MAX_LIMIT) return null;
      out.limit = Number(value);
    }
  }
  return out;
}
// Whether a query asked for JSON (a format whose trimmed value is json), read even when the page refuses the query.
function asksForJson(query) {
  try {
    const entries = query instanceof URLSearchParams ? query : typeof query === 'string' ? new URLSearchParams(query) : [];
    for (const [key, value] of entries) if (key === 'format' && value.trim() === 'json') return true;
  } catch { /* unreadable: not a JSON request */ }
  return false;
}

// ---------- answers that are not a receipt ----------

const INVALID_HELP = 'Replace "hub" with "bills" in a public GitHub URL: github.com/owner/repo becomes gitbills.com/owner/repo (its open pull '
  + 'requests, triaged), and github.com/owner/repo/pull/123 becomes gitbills.com/owner/repo/pull/123 (one pull request\'s receipt). ';
const QUERY_HELP = {
  repo: `The address may add only format=html or format=json and limit= (1 to ${TRIAGE_MAX_LIMIT}), each at most once; link-tracking parameters such as utm_source are ignored.`,
  pr: 'The address may add only format=html or format=json, at most once; link-tracking parameters such as utm_source are ignored.',
};
// A refusal's fixed words, by code: nothing GitHub or the caller wrote is ever part of them.
const REFUSALS = deepFreeze({
  pr_not_found: {heading: 'Pull request not found', note: 'A private repository\'s pull requests answer the same way. If this number is a GitHub issue rather than a pull request, open the repository queue below.'},
  diff_too_large: {heading: 'Too large to scan', note: 'GitHub serves no diff for a pull request over 300 files: review it on GitHub.'},
  github_rate_limited: {heading: 'GitHub is busy', note: 'GitHub\'s API rate limit was reached. Retry in a minute.'},
  github_fetch_failed: {heading: 'GitHub could not be read', note: 'GitHub did not answer as expected. Retry in a minute.'},
  rate_limited: {heading: 'Too many receipts at once', note: 'Too many receipt requests right now. Retry shortly.'},
  github_unavailable: {heading: 'Receipts are unavailable', note: 'PR receipts are temporarily unavailable on this server.'},
});

function pageShell({title, robots = false, isGitBillsHost, main}) {
  const brand = brandOf(isGitBillsHost);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(PR_RECEIPT_CSP)}">
<meta name="referrer" content="no-referrer">
${robots ? '<meta name="robots" content="noindex">\n' : ''}<title>${esc(title)}</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${nav(isGitBillsHost)}</nav></header>
<main id="main" class="bill">
${main}
</main>
</body>
</html>`;
}

function invalidAnswer({isGitBillsHost, json, kind, code}) {
  const message = `${INVALID_HELP}${QUERY_HELP[kind] ?? QUERY_HELP.pr}`;
  if (json) return {status: 400, headers: {...PR_RECEIPT_JSON_HEADERS, 'Cache-Control': NO_STORE}, body: safeJson({error: code, message}), payload: null};
  const heading = kind === 'pr' ? 'This PR receipt link is not valid' : kind === 'account' ? 'This GitHub account link is not valid' : 'This repository link is not valid';
  const secondary = isGitBillsHost ? '<a class="btn" href="/contributors">Contributor Track Records</a>' : '<a class="btn" href="/gate">Open the PR Gate</a>';
  const main = `<article class="bill-card" aria-labelledby="swap-invalid-title">
<h1 id="swap-invalid-title">${esc(heading)}</h1>
<p class="lede">${esc(message)}</p>
<p class="cta"><a class="btn primary" href="/triage">Open PR Queue Triage</a> ${secondary}</p>
</article>`;
  return {status: 400, headers: {...PR_RECEIPT_HEADERS, 'Cache-Control': NO_STORE}, body: pageShell({title: `${heading} ${MIDDOT} ${brandOf(isGitBillsHost)}`, robots: true, isGitBillsHost, main}), payload: null};
}

// A refusal: 404 pr_not_found and 422 diff_too_large (kept, cacheable), 429 (no-store, Retry-After), 502 and 503
// github_unavailable (no-store). ref is the valid address, or null (a budget's 429 before an invalid address's 400):
// then the answer names no repository. The words are REFUSALS' and the address's own.
function refusalAnswer(status, code, ref, {isGitBillsHost, json, retryAfterMs = null, svg = false, png = false, entry = null}) {
  const cacheable = status === 404 || status === 422;
  const retry = status === 429 ? {'Retry-After': String(Math.max(1, Math.ceil((retryAfterMs ?? PR_RECEIPT_RETRY_MS) / 1000)))} : {};
  const words = REFUSALS[code] ?? REFUSALS.github_fetch_failed;
  const named = ref ? `${ref.display} #${ref.number}` : null;
  // The PNG card of a refusal: the address's repository and number, the refusal's heading as its title, no verdict,
  // drawn once per cache entry; a budget's 429 (no entry yet) and the offline 503 are fixed cards drawn once ever.
  if (png) {
    const card = entry ? entryCard(entry, `refusal:${code}`, () => renderPrReceiptPng({repo_display: ref?.display ?? null,
      pr_number: ref?.number ?? null, title: words.heading})) : status === 429 ? rateLimitedPngCard() : unavailablePngCard();
    return sendableCard(status, card, {cacheable, retry});
  }
  if (svg) {
    const verdict = status === 404 ? 'NOT FOUND' : status === 422 ? 'TOO LARGE TO SCAN' : 'UNAVAILABLE';
    return {status, headers: cacheable ? PR_RECEIPT_OG_HEADERS : {...PR_RECEIPT_OG_HEADERS, 'Cache-Control': NO_STORE, ...retry},
      body: renderReceiptCardSvg({isGitBillsHost, heading: named, verdict, tone: 'neutral', lines: [words.note]}), payload: null};
  }
  const message = status === 404 && ref ? `Public pull request ${ref.display}#${ref.number} was not found.` : words.note;
  if (json) {
    const body = {error: code, message, ...(status === 429 ? {retry_after_ms: Math.max(1000, retryAfterMs ?? PR_RECEIPT_RETRY_MS)} : {})};
    return {status, headers: cacheable ? PR_RECEIPT_JSON_HEADERS : {...PR_RECEIPT_JSON_HEADERS, 'Cache-Control': NO_STORE, ...retry}, body: safeJson(body), payload: null};
  }
  const links = ref
    ? `<a class="btn primary" href="${esc(isGitBillsHost ? repoPath(ref.display, true) : `/triage?repo=${repoParam(ref.display)}`)}">Triage ${esc(ref.display)}</a> `
      + `<a class="btn" href="https://github.com/${esc(ref.display)}/pull/${ref.number}" rel="noopener noreferrer">Open on GitHub</a>`
    : `<a class="btn primary" href="/triage">Open PR Queue Triage</a> ${isGitBillsHost ? '<a class="btn" href="/contributors">Contributor Track Records</a>' : '<a class="btn" href="/gate">Open the PR Gate</a>'}`;
  const main = `<article class="bill-card" aria-labelledby="receipt-title">
<header class="bill-head">
<p class="eyebrow">GitBills PR Receipt</p>
<h1 id="receipt-title">${esc(words.heading)}</h1>
<p class="lede">${esc(message)}${status === 404 ? ` ${esc(words.note)}` : ''}</p>
</header>
<p class="cta">${links}</p>
</article>`;
  return {status, headers: cacheable ? PR_RECEIPT_HEADERS : {...PR_RECEIPT_HEADERS, 'Cache-Control': NO_STORE, ...retry},
    body: pageShell({title: `${words.heading} ${MIDDOT} ${brandOf(isGitBillsHost)}`, robots: true, isGitBillsHost, main}), payload: null};
}

function invalidCard({isGitBillsHost}) {
  return {status: 400, headers: {...PR_RECEIPT_OG_HEADERS, 'Cache-Control': NO_STORE},
    body: renderReceiptCardSvg({isGitBillsHost, heading: null, verdict: 'INVALID LINK', tone: 'neutral', lines: ['Use /og/pr/owner/repo/123.svg']}), payload: null};
}
// A receipt as its PNG card (gitbills-png-og.mjs: the image's own CSP, CORS * and a SHA-256 ETag of its bytes), kept as
// long as the SVG card (cacheable) or never (no-store, with the refusal's Retry-After). A render deflates a 756 KB canvas
// (about 3 ms of one core), so nothing here renders twice what it already drew (W80-RT F-3): a receipt's card is kept on
// its receipt cache entry, one per host it was drawn for, and the cards that name no pull request are drawn once.
function sendableCard(status, card, {cacheable = true, retry = {}} = {}) {
  return {status, headers: {...card.headers, 'Cache-Control': cacheable ? CACHEABLE : NO_STORE, ...retry}, body: card.body, payload: null};
}
function entryCard(entry, key, render) {
  const kept = entry.pngCards ??= new Map();
  let card = kept.get(key);
  if (!card) {
    card = oncePngCard(render)();
    kept.set(key, card);
  }
  return card;
}
const invalidPngCard = oncePngCard(() => renderPrReceiptPng({title: 'This PR receipt link is not valid'}));
/** The fixed 429 card every PNG route answers over a budget with (drawn once, names no pull request). */
export const rateLimitedPngCard = oncePngCard(() => renderPrReceiptPng({title: REFUSALS.rate_limited.heading}));
const unavailablePngCard = oncePngCard(() => renderPrReceiptPng({title: REFUSALS.github_unavailable.heading}));
const invalidPng = () => sendableCard(400, invalidPngCard(), {cacheable: false});

// ---------- the repository's queue card ----------

const invalidQueueCard = oncePngCard(() => renderRepoQueuePng({}));
const QUEUE_CARDS = createPngCardCache({max: 256});

/**
 * GET /og/repo/<owner>/<repo>.png, the repository page's og:image: its 1200x630 queue card (gitbills-png-og.mjs
 * renderRepoQueuePng). input: matchRepoQueuePngPath's {owner, repo}, taken exactly as the URL swap takes it (anything
 * else, or a reserved owner, is the one 400 card that names no repository, drawn once, no-store). counts: what a triage
 * the caller already holds says ({ready, needs_vouch, attention}, or {summary} of a triage result), or null for the card
 * without counts, kept a minute rather than two. Each card is drawn once per repository and counts (a 256-card LRU keyed
 * by the sha256 of its exact input). Nothing is read from GitHub here. Returns {status, headers, body}.
 */
export function repoQueueCardResponse(input, counts = null) {
  const ref = plain(input) ? strictRef(input.owner, input.repo) : null;
  if (!ref) {
    const card = invalidQueueCard();
    return {status: 400, headers: {...card.headers, 'Cache-Control': NO_STORE}, body: card.body};
  }
  const known = plain(counts);
  const cardInput = known ? {...counts, repo: ref.display} : {repo: ref.display};
  const key = createHash('sha256').update(JSON.stringify(cardInput)).digest('hex');
  const card = QUEUE_CARDS.get(key, () => renderRepoQueuePng(cardInput));
  return {status: 200, headers: {...card.headers, 'Cache-Control': known ? CACHEABLE : 'public, max-age=60'}, body: card.body};
}
// A budget's refusal (lib/pilot/http.mjs admit): a 429 answer, nothing kept. Anything else it throws is rethrown.
function limitedAnswer(error, ref, opts) {
  if (!(error instanceof PilotError) || error.status !== 429) throw error;
  return refusalAnswer(429, 'rate_limited', ref, {...opts, retryAfterMs: error.extra?.retry_after_ms});
}

// ---------- the repository page ----------

/**
 * GET /<owner>/<repo> (also /pulls, and the /gitbills/ forms): /triage's page or descriptor for that repository, as
 * createTriageResponse renders it with canonicalPath and urlSwapBanner. swap: matchUrlSwapPath's {owner, repo}.
 * Returns {status, headers, body, payload}; a query or a name it cannot take is a 400 (no-store) that echoes nothing.
 */
export function createUrlSwapRepoResponse(swap, query, {origin, isGitBillsHost = true, client = CLIENT, githubApp = null, actionSha} = {}) {
  const gitBills = isGitBillsHost === true;
  const q = parseSwapQuery(query, {allowLimit: true});
  const ref = plain(swap) ? strictRef(swap.owner, swap.repo) : null;
  if (!q || !ref) return invalidAnswer({isGitBillsHost: gitBills, json: asksForJson(query), kind: 'repo', code: q ? 'invalid_repo' : 'invalid_query'});
  const params = new URLSearchParams([['repo', ref.display]]);
  if (q.limit !== null) params.set('limit', String(q.limit));
  if (q.format !== null) params.set('format', q.format);
  return createTriageResponse(params, {origin, isGitBillsHost: gitBills, client, githubApp, actionSha,
    canonicalPath: repoPath(ref.display, gitBills), urlSwapBanner: true});
}

// ---------- the receipt: read and evaluated once, kept in the shared cache ----------

// A response's body, read to at most maxBytes as JSON, or undefined (too large, unreadable or not JSON); a longer body
// is cancelled, never read whole.
async function readJsonCapped(res, maxBytes) {
  try {
    const body = res?.body;
    let buf;
    if (body && typeof body.getReader === 'function') {
      const reader = body.getReader();
      const chunks = [];
      let total = 0;
      try {
        for (;;) {
          const {done, value} = await reader.read();
          if (done) break;
          total += value.length;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            return undefined;
          }
          chunks.push(Buffer.from(value));
        }
      } finally {
        try { reader.releaseLock(); } catch { /* already released */ }
      }
      buf = Buffer.concat(chunks);
    } else {
      buf = Buffer.from(await res.text(), 'utf8');
      if (buf.length > maxBytes) return undefined;
    }
    return JSON.parse(buf.toString('utf8'));
  } catch {
    return undefined;
  }
}
async function discard(res) {
  try { await res?.body?.cancel?.(); } catch { /* nothing to release */ }
}
// W86-RT: a GitHub account's numeric id (it stays when the login is renamed), or null.
const accountIdOf = v => (Number.isSafeInteger(v) && v > 0 ? v : null);

/**
 * One public pull request's receipt data (host-free, so one cache entry serves both hosts). ref: {owner, name, repo,
 * display, number} as the address validated it. Reads GitHub at most PR_RECEIPT_MAX_GITHUB_REQUESTS times, with
 * redirects refused and each read bounded in time and bytes; a server credential (githubToken) goes to api.github.com
 * only. Refusals are PilotErrors: pr_not_found 404 (missing or private, the same words), diff_too_large 422,
 * github_rate_limited 429, github_fetch_failed 502.
 */
export async function evaluatePublicPrReceipt(pilot, ref, {fetchImpl = globalThis.fetch, githubToken, client = CLIENT, now, timeoutMs = 8000} = {}) {
  const r = plain(ref) ? strictRef(ref.owner, ref.name, String(ref.number)) : null;
  if (!r) throw new PilotError('invalid_pr_url', 'Invalid GitHub owner/repo or pull request number.', 400);
  if (typeof fetchImpl !== 'function') throw new PilotError('github_fetch_failed', 'Could not reach the GitHub API.', 502);
  const nowMs = Number.isFinite(now) ? now : Date.now();
  const token = typeof githubToken === 'string' ? githubToken.trim() : '';
  const version = clientVersion(client);
  let requests = 0;
  const counted = (url, init) => {
    requests++;
    return fetchImpl(url, init);
  };
  const api = `${GITHUB_API}/repos/${encodeURIComponent(r.owner)}/${encodeURIComponent(r.name)}`;
  const get = async (path, accept) => {
    try {
      const res = await counted(`${api}${path}`, {method: 'GET', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
        headers: {'User-Agent': `gitbills-pr-receipt/${version}`, 'X-GitHub-Api-Version': '2022-11-28', Accept: accept,
          ...(token ? {Authorization: `Bearer ${token}`} : {})}});
      return res && typeof res === 'object' && Number.isInteger(res.status) ? res : null;
    } catch {
      return null;
    }
  };
  const notFound = `Public pull request ${r.display}#${r.number} was not found.`;
  const limited = () => new PilotError('github_rate_limited', 'GitHub API rate limit reached; retry shortly.', 429);

  const metaRes = await get(`/pulls/${r.number}`, JSON_ACCEPT);
  if (!metaRes) throw new PilotError('github_fetch_failed', 'Could not reach the GitHub API to read this pull request.', 502);
  if (metaRes.status !== 200) {
    await discard(metaRes);
    const rem = metaRes.headers?.get?.('x-ratelimit-remaining');
    if (metaRes.status === 429 || (metaRes.status === 403 && (rem === null || rem === undefined || rem === '0' || metaRes.headers?.get?.('retry-after') != null))) throw limited();
    if (metaRes.status === 404 || metaRes.status === 401 || metaRes.status === 403 || metaRes.status === 410 || metaRes.status === 451) {
      throw new PilotError('pr_not_found', notFound, 404);
    }
    throw new PilotError('github_fetch_failed', `GitHub API returned HTTP ${metaRes.status}.`, 502);
  }
  const meta = await readJsonCapped(metaRes, META_MAX_BYTES);
  if (!plain(meta) || meta.number !== r.number) throw new PilotError('github_fetch_failed', 'GitHub API returned unexpected pull request metadata.', 502);
  // W73-01, fail-closed: the base repository must say it is public, with or without a credential; else, as missing.
  assertPublicGithubRepo(meta, {requireExplicitPublic: true, code: 'pr_not_found', message: notFound});

  // W77-RT F-2 (W73-03): bind the diff read to the exact base...head commit SHAs from metadata so a mid-read force-push
  // never pairs commit X's vouch SHA with commit Y's diff.
  const headSha = typeof meta.head?.sha === 'string' && HEX40_RE.test(meta.head.sha) ? meta.head.sha : null;
  const baseSha = typeof meta.base?.sha === 'string' && HEX40_RE.test(meta.base.sha) ? meta.base.sha : null;
  const diffGet = headSha && baseSha
    ? (path, accept) => get(path === `/pulls/${r.number}` ? `/compare/${baseSha}...${headSha}` : path, accept)
    : get;
  const [read, vouched] = await Promise.all([
    readTriagePrDiff(diffGet, r.number),
    fetchDefaultBranchVouchedTd(r.owner, r.name, meta.base?.repo?.default_branch, {fetchImpl: counted, githubToken: token, client, timeoutMs}),
  ]);
  if (read.kind === 'limited') throw limited();
  if (read.kind === 'too_large') throw new PilotError('diff_too_large', 'GitHub serves no diff for this pull request (over 300 files): review it on GitHub.', 422);
  if (read.kind !== 'ok') throw new PilotError('github_fetch_failed', 'Could not read this pull request\'s diff from the GitHub API.', 502);

  let vouchList = null;
  if (typeof vouched?.text === 'string') {
    try { vouchList = parseVouchedTd(vouched.text); } catch { vouchList = null; }
    if (vouchList?.truncated) vouchList = null;
  }
  const row = evaluateTriageRow(pilot, {repo: r.repo, display: r.display, origin: GATE_ORIGIN, now: nowMs, vouchList,
    vouchedText: vouchList ? vouched.text : null, aiRoots: [], mergers: new Set(), codeowners: new Set()}, meta, read);
  if (!row) throw new PilotError('github_fetch_failed', 'GitHub returned a pull request the gate could not read.', 502);
  const {bucket, reasons} = assignTriageBucket(row);
  const verdict = bucket === 'attention_required' ? 'attention_required' : row.pass === true ? 'ready_for_review' : 'awaiting_maintainer_vouch';
  const decision = neutralDecision(row.decision);
  // W77-RT F-5 & F-6: neutral secret rule IDs (never the word token on gitbills.com), and never show an author's login
  // beside a VOUCHED.td policy block.
  const secretRuleName = id => (id === 'github_token' ? 'github_access_key' : id === 'github_pat' ? 'github_personal_access_key' : id);
  const policyBlocked = decision === 'blocked_by_vouched_td_policy';
  // Wave 83: what an AGENTS.md check reads of this pull request (evaluateReceiptAgentsPolicy), as booleans and counts:
  // the title and body are searched here, once, and never kept; the paths are the diff's, as the GitHub App's gate reads them.
  const said = agentsPolicyTextFacts({title: meta.title, body: meta.body});
  const touched = agentsPolicyPathFacts(auditPrDiff(read.text).paths);
  return {
    protocol: PR_RECEIPT_PROTOCOL,
    repo: r.repo,
    pr_number: r.number,
    state: meta.state === 'open' || meta.state === 'closed' ? meta.state : 'unknown',
    merged: meta.merged === true || (typeof meta.merged_at === 'string' && meta.merged_at !== ''),
    draft: row.draft,
    title: row.title,
    author: policyBlocked ? null : row.author,
    author_association: row.author_association,
    is_bot: row.is_bot,
    // W86-RT: kept for the public reviews (a renamed login is the same account; the owner never reviews here), not shown.
    author_id: policyBlocked ? null : accountIdOf(meta.user?.id),
    repo_owner_id: accountIdOf(meta.base?.repo?.owner?.id),
    head_sha: headSha,
    base_ref: safeRef(meta.base?.ref) ? meta.base.ref : null,
    // Wave 82: kept for the contributor's pre-flight (receiptView), not shown.
    default_branch: safeRef(meta.base?.repo?.default_branch) ? meta.base.repo.default_branch : null,
    verdict,
    attention_reasons: verdict === 'attention_required' ? reasons.map(neutralReason) : [],
    layer1: {protocol: SLOP_GATE_PROTOCOL, score: row.slop_score, flagged: row.slop_detected === true, reasons: [...row.slop_reasons]},
    security: {
      risk_grade: row.security.risk_grade,
      risk_score: row.security.risk_score,
      max_severity: row.security.max_severity,
      signal_count: row.security.signal_count,
      rules_checked: row.security.rules_checked,
      signals: row.security.signals.map(s => ({...s})),
      secret_findings: row.secret_findings.map(secretRuleName),
      secret_rules_not_confirmed: row.secret_rules_not_confirmed.map(secretRuleName),
      audit_findings: [...row.audit_findings],
      sensitive_paths: [...row.sensitive_paths],
    },
    standing: {
      decision,
      passes: row.pass === true,
      label: STANDING_LABELS[decision] ?? decision,
      vouched_td: vouchList
        ? {detected: true, path: vouched.path, list_sha256: vouchList.list_sha256, status: neutralStatus(row.vouch_td_status)}
        : {detected: false, path: null, list_sha256: null, status: null},
    },
    scope_reasons: [...row.scope_reasons],
    files_changed: row.files_changed,
    lines_added: row.lines_added,
    lines_removed: row.lines_removed,
    diff_bytes: row.diff_bytes,
    partially_scanned: row.truncated_diff === true,
    diff_sha256: row.diff_sha256,
    gate_sha256: row.gate_sha256,
    gate_origin: GATE_ORIGIN,
    read_at: new Date(nowMs).toISOString(),
    github_requests: requests,
    // Kept for an AGENTS.md check (Wave 83), not shown: nothing in it is text the pull request wrote.
    pr_facts_for_policy: {
      author_association: row.author_association,
      author_is_bot: row.is_bot === true,
      has_linked_issue: said.hasLinkedIssue,
      has_disclosure: said.hasAgentDisclosure,
      diff_lines: row.lines_added + row.lines_removed,
      touches_code: touched.touchesCode,
      touches_tests: touched.touchesTests,
      is_vendor_pr: row.scope_reasons.includes('vendor_integration_listing'),
    },
  };
}

/**
 * A receipt's pull request against its repository's AGENTS.md (Wave 83): {policy, check}, prReceiptResponse's
 * agentsPolicy value, or null. receipt: evaluatePublicPrReceipt's; its pr_facts_for_policy (booleans and counts, never
 * the text) are the pull request's facts. policyDoc: fetchDefaultBranchAgentsMd's answer for the default branch (read it
 * with 'HEAD'): {state: 'found', path, text, truncated} or {state: 'absent'}; or a policy parseAgentsMdPolicy already
 * read (the policy routes' cache keeps one per repository). No file is {policy (present: false), check: null}; GitHub not
 * answering (any other state), a file at another path, or a receipt without its facts is null. Nothing is read here. The
 * author's open pull requests are not counted (that read is the GitHub App's), so max_open_prs_per_author is not checked,
 * and no vouch, co-sign or bond is known, as on a pull request no maintainer has vouched for yet.
 */
export function evaluateReceiptAgentsPolicy(receipt, policyDoc) {
  try {
    const facts = plain(receipt) && Object.hasOwn(receipt, 'pr_facts_for_policy') && plain(receipt.pr_facts_for_policy) ? receipt.pr_facts_for_policy : null;
    if (!facts || !plain(policyDoc)) return null;
    const doc = key => (Object.hasOwn(policyDoc, key) ? policyDoc[key] : undefined);
    const fact = key => (Object.hasOwn(facts, key) ? facts[key] : undefined);
    let policy;
    if (doc('protocol') === AGENTS_POLICY_PROTOCOL) policy = policyDoc;
    else if (doc('state') === 'absent') policy = parseAgentsMdPolicy(null);
    else if (doc('state') === 'found' && typeof doc('text') === 'string' && AGENTS_POLICY_FILE_PATHS.includes(doc('path'))) {
      policy = parseAgentsMdPolicy(doc('text'), {path: doc('path'), truncated: doc('truncated') === true});
    } else return null;
    if (policy.present !== true) return {policy, check: null};
    const count = v => (Number.isSafeInteger(v) && v >= 0 ? v : null);
    const check = evaluatePrAgainstAgentsPolicy(policy, {
      authorAssociation: typeof fact('author_association') === 'string' ? fact('author_association') : 'NONE',
      authorIsBot: fact('author_is_bot') === true,
      diffLines: count(fact('diff_lines')),
      touchesCode: fact('touches_code') === true,
      touchesTests: fact('touches_tests') === true,
      isVendorPr: fact('is_vendor_pr') === true,
      hasLinkedIssue: fact('has_linked_issue') === true,
      hasAgentDisclosure: fact('has_disclosure') === true,
    });
    return {policy, check};
  } catch {
    return null;
  }
}

/** The receipts' shared outcome cache: receipts and refusals in maps of their own, each bounded and least recently used
 * first, so a flood of missing pull requests never evicts a receipt; a read in flight is shared. clock: the time (ms). */
export function createPrReceiptCache({ttlMs = PR_RECEIPT_CACHE_MS, notFoundMs = PR_RECEIPT_NOT_FOUND_MS, retryMs = PR_RECEIPT_RETRY_MS,
  maxEntries = PR_RECEIPT_CACHE_MAX, maxNegativeEntries = PR_RECEIPT_NEGATIVE_MAX, clock = Date.now} = {}) {
  for (const [name, v] of [['ttlMs', ttlMs], ['notFoundMs', notFoundMs], ['retryMs', retryMs], ['maxEntries', maxEntries], ['maxNegativeEntries', maxNegativeEntries]]) {
    if (!Number.isSafeInteger(v) || v < 1) throw new TypeError(`${name} must be a positive integer`);
  }
  if (typeof clock !== 'function') throw new TypeError('clock must be a function');
  const receipts = new Map();
  const refusals = new Map();
  const inflight = new Map();
  const keepOf = outcome => (outcome.kind === 'receipt' ? ttlMs : outcome.status === 404 || outcome.status === 422 ? notFoundMs : retryMs);
  const freshIn = (map, key, now) => {
    const e = map.get(key);
    if (!e) return null;
    map.delete(key);
    if (!(now >= e.at && now - e.at < e.keepMs)) return null;
    map.set(key, e);
    return e;
  };
  return {
    ttlMs, notFoundMs, retryMs, clock,
    /** The entry for `key` in flight or still fresh (now most recently used), else null; a stale one is dropped. */
    peek(key) {
      const pending = inflight.get(key);
      if (pending) return pending;
      const now = clock();
      return freshIn(receipts, key, now) ?? freshIn(refusals, key, now);
    },
    /** Runs `run` for `key` and keeps its outcome ({kind: 'receipt', receipt} or {kind: 'refused', status, code}) from
     * when it settled. A run that throws leaves no entry, and the entry's promise rejects. */
    begin(key, run) {
      const entry = {at: clock(), keepMs: retryMs, settled: false, promise: null};
      entry.promise = Promise.resolve().then(run).then(outcome => {
        if (inflight.get(key) === entry) inflight.delete(key);
        entry.at = clock();
        entry.keepMs = keepOf(outcome);
        entry.settled = true;
        const [target, other, bound] = outcome.kind === 'receipt' ? [receipts, refusals, maxEntries] : [refusals, receipts, maxNegativeEntries];
        other.delete(key);
        target.delete(key);
        target.set(key, entry);
        while (target.size > bound) target.delete(target.keys().next().value);
        return outcome;
      }, error => {
        if (inflight.get(key) === entry) inflight.delete(key);
        throw error;
      });
      inflight.set(key, entry);
      while (inflight.size > maxEntries + maxNegativeEntries) inflight.delete(inflight.keys().next().value);
      return entry;
    },
    get size() { return receipts.size + refusals.size + inflight.size; },
  };
}

// A refusal as the cache keeps it: its status and code only, never its text.
const outcomeOfRefusal = error => {
  if (error.code === 'pr_not_found' || error.status === 404) return {kind: 'refused', status: 404, code: 'pr_not_found'};
  if (error.code === 'diff_too_large' || error.status === 422) return {kind: 'refused', status: 422, code: 'diff_too_large'};
  if (error.status === 429) return {kind: 'refused', status: 429, code: 'github_rate_limited'};
  return {kind: 'refused', status: 502, code: 'github_fetch_failed'};
};

// ---------- the receipt, rendered for a host ----------

// Where a pasted receipt line points, from either host: the receipt's public address on gitbills.com.
const SHARE_ORIGIN = 'https://gitbills.com';
const GRADE_RE = /^[A-F]$/;
/**
 * The one line of Markdown a contributor pastes into the pull request's description (Wave 82): the verdict's label, the
 * head commit's first 12 hex digits, the security grade and the standing's label, then a link to the receipt on
 * gitbills.com. Every part is a fixed label (PR_RECEIPT_VERDICTS, STANDING_LABELS) or a validated value (a grade A to
 * F, a 40-hex commit, the address's owner/repo as strictRef kept it, a pull request number); anything else is a fixed
 * fallback. Nothing GitHub or the author wrote (title, body, login, branch) is ever part of it, so no pull request can
 * put Markdown, a mention or a link into the line. Plain ASCII.
 */
export function contributorMarkdown(receipt, ref) {
  const r = plain(receipt) ? receipt : {};
  const verdict = Object.hasOwn(PR_RECEIPT_VERDICTS, r.verdict) ? PR_RECEIPT_VERDICTS[r.verdict].label : 'UNKNOWN';
  const grade = typeof r.security?.risk_grade === 'string' && GRADE_RE.test(r.security.risk_grade) ? r.security.risk_grade : '?';
  const decision = r.standing?.decision;
  const commit = typeof r.head_sha === 'string' && HEX40_RE.test(r.head_sha) ? ` at commit \`${r.head_sha.slice(0, 12)}\`` : '';
  const where = plain(ref) ? strictRef(ref.owner, ref.name, String(ref.number)) : null;
  const link = where ? ` -- [Inspect PR & Repo Queue](${SHARE_ORIGIN}/${where.display}/pull/${where.number})` : '';
  if (decision === 'needs_endorsement_or_bond' && plain(r.layer1) && r.layer1.flagged === false) {
    return `**GitBills PR Receipt:** \`${verdict}\`${commit} | Diff check clean | Security \`${grade}\` | Needs maintainer vouch${link}`;
  }
  const ghRec = plain(r.author_github_record) ? r.author_github_record : null;
  const ghMerged = ghRec ? ownOf(ghRec, 'external_merged_prs') : null;
  const ghRate = ghRec ? ownOf(ghRec, 'external_merge_rate') : null;
  let standing = typeof decision === 'string' && Object.hasOwn(STANDING_LABELS, decision)
    ? (decision === 'needs_endorsement_or_bond' ? 'Needs maintainer vouch' : STANDING_LABELS[decision])
    : 'unknown';
  if (decision === 'pass_github_public_record' && wholeCount(ghMerged) && ghMerged > 0) {
    const ratePart = typeof ghRate === 'number' && Number.isFinite(ghRate) && ghRate >= 0 && ghRate <= 1 ? ` (${Math.round(ghRate * 100)}%)` : '';
    standing = `${ghMerged} external merge${ghMerged === 1 ? '' : 's'}${ratePart}`;
  }
  return `**GitBills PR Receipt:** \`${verdict}\`${commit} | Security \`${grade}\` | Standing \`${standing}\`${link}`;
}

// gitbills.com's contributor pre-flight: GitBills' own CLI from PyPI. Into the default branch (or a base it cannot tell),
// the CLI's own base: the merge base with upstream's, else origin's, default branch, right for a fork's branch as for a
// branch in the repository; into another branch, that branch on origin. Only a base safeRef keeps is ever written.
function gitBillsPreflight(receipt) {
  const base = safeRef(receipt.base_ref) ? receipt.base_ref : null;
  return base === null || base === receipt.default_branch ? 'uvx gitbills preflight' : `uvx gitbills preflight --base origin/${base}`;
}

// ---------- what the caller adds to a receipt (Wave 83), checked before any of it is shown ----------

// A login with a standing page (gitbills-standing.mjs's own rule): no bot's [bot] form.
const PASSPORT_LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$/;
// W83-RT: the receipt's author as a person with a standing page, or null: never beside a VOUCHED.td policy block (no
// author then), and never a bot, also one GitHub names a Bot whose login has no [bot] form (is_bot, as the triage reads
// the account's type), so no bot's record is looked up, shown or linked.
const passportAuthor = receipt => (typeof receipt?.author === 'string' && receipt.is_bot !== true && PASSPORT_LOGIN_RE.test(receipt.author)
  ? receipt.author : null);
const passportPath = (login, gitBills) => `${gitBills ? '' : '/gitbills'}/contributors/${encodeURIComponent(login)}`;
const policyPath = (display, gitBills) => `${gitBills ? '' : '/gitbills'}/policy/${display}`;
// gitbills-standing.mjs's public GitHub record (gitbills-github-record/1) and the tiers it gives.
const GITHUB_RECORD_PROTOCOL = 'gitbills-github-record/1';
const STANDING_TIER_WORDS = Object.freeze(['proven_contributor', 'emerging_contributor', 'high_volume_low_merge', 'newcomer']);
const wholeCount = v => Number.isSafeInteger(v) && v >= 0 && v <= 1e9;
// What the caller gives is read as its own data only: nothing inherited, so a polluted prototype completes nothing.
const ownOf = (o, key) => (Object.hasOwn(o, key) ? o[key] : undefined);

/**
 * The receipt author's cross-repo record as the receipt shows it, or null: a public GitHub record about the receipt's own
 * author (its login the same, compared case-insensitively), never beside a VOUCHED.td policy block (no author then), its
 * four counts whole numbers that add up and its merge rate theirs (to within half a percent); the rate shown is the
 * counts' own. burst_warning and standing_tier are the record's (the standing module derives both from the same counts).
 */
function authorRecordView(record, receipt, {origin, gitBills}) {
  const author = receipt.author;
  if (!passportAuthor(receipt) || !plain(record)) return null;
  const get = key => ownOf(record, key);
  if (get('protocol') !== undefined && get('protocol') !== GITHUB_RECORD_PROTOCOL) return null;
  const login = get('login');
  if (typeof login !== 'string' || login.length > 39 || login.toLowerCase() !== author.toLowerCase()) return null;
  const merged = get('external_merged_prs'), closed = get('external_closed_unmerged_prs');
  const resolved = get('external_resolved_prs'), recent = get('recent_7d_external_prs');
  if (![merged, closed, resolved, recent].every(wholeCount) || resolved !== merged + closed) return null;
  const rate = resolved > 0 ? Math.round((merged / resolved) * 10_000) / 10_000 : null;
  const given = get('external_merge_rate');
  if (rate === null ? given !== null : !(typeof given === 'number' && Math.abs(given - rate) <= 0.005)) return null;
  const burst = get('burst_warning'), tier = get('standing_tier');
  if (typeof burst !== 'boolean' || !STANDING_TIER_WORDS.includes(tier)) return null;
  return {
    login: author,
    external_merged_prs: merged,
    external_closed_unmerged_prs: closed,
    external_resolved_prs: resolved,
    external_merge_rate: rate,
    recent_7d_external_prs: recent,
    burst_warning: burst,
    standing_tier: tier,
    passport_url: `${origin}${passportPath(author, gitBills)}`,
  };
}

const POLICY_STATUS_RANK = Object.freeze({pass: 0, needs_vouch: 1, needs_bond: 2, blocked_policy: 3});
const HEX64_RE = /^[0-9a-f]{64}$/;
/**
 * The AGENTS.md check as the receipt shows it, or null: evaluateReceiptAgentsPolicy's {policy, check} for a file at
 * AGENTS.md or .github/AGENTS.md (no file, or anything else, is null), the check made against that very policy (the
 * same policy_sha256) and its status the strongest of its violations, each a violation the evaluator knows.
 */
function agentsPolicyView(value, ref, {origin, gitBills}) {
  if (!plain(value)) return null;
  const p = ownOf(value, 'policy'), c = ownOf(value, 'check');
  if (!plain(p) || !plain(c)) return null;
  const path = ownOf(p, 'path'), source = ownOf(p, 'source'), sha = ownOf(p, 'policy_sha256'), status = ownOf(c, 'status');
  if (ownOf(p, 'protocol') !== AGENTS_POLICY_PROTOCOL || ownOf(p, 'present') !== true || !AGENTS_POLICY_FILE_PATHS.includes(path)) return null;
  if (!AGENTS_POLICY_SOURCES.includes(source) || source === 'default' || typeof sha !== 'string' || !HEX64_RE.test(sha)) return null;
  if (ownOf(c, 'protocol') !== AGENTS_POLICY_PROTOCOL || ownOf(c, 'policy_sha256') !== sha || !AGENTS_POLICY_STATUSES.includes(status)) return null;
  const violations = ownOf(c, 'violations');
  if (!Array.isArray(violations) || violations.length > Object.keys(AGENTS_POLICY_VIOLATIONS).length) return null;
  const codes = [];
  for (const v of violations) {
    const code = plain(v) ? ownOf(v, 'code') : null;
    if (typeof code !== 'string' || !Object.hasOwn(AGENTS_POLICY_VIOLATIONS, code) || codes.includes(code)) return null;
    codes.push(code);
  }
  const strongest = codes.reduce((s, code) => {
    const given = AGENTS_POLICY_VIOLATIONS[code].status;
    return POLICY_STATUS_RANK[given] > POLICY_STATUS_RANK[s] ? given : s;
  }, 'pass');
  if (strongest !== status) return null;
  const exempt = ownOf(c, 'exempt') === 'maintainer' && codes.length === 0 ? 'maintainer' : null;
  const rules = ownOf(p, 'rules');
  const cap = plain(rules) ? ownOf(rules, 'max_open_prs_per_author') : null;
  return {
    detected: true,
    path,
    source,
    policy_sha256: sha,
    status,
    passes: status === 'pass',
    violation_codes: codes,
    exempt,
    not_evaluated: exempt === null && Number.isSafeInteger(cap) ? ['max_open_prs_per_author'] : [],
    policy_url: `${origin}${policyPath(ref.display, gitBills)}`,
  };
}

const REVIEW_PREFIX_RE = /^[0-9a-f]{7,40}$/;
const REVIEW_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2})$/;
/**
 * W86B: the pull request's public execution reviews as the receipt shows them, or null: parsePublicExecutionReviews's
 * result (gitbills-public-reviews/1; the network's reader adds comments_scanned and complete) about this receipt's own
 * head commit, every review a person other than the receipt's author (a login with no [bot] form and an account id, one
 * review each), its kind one of the three, its hex a prefix of that commit, at most 10. Each comment's address is built
 * here from the receipt's validated repository and number and the comment's id, never taken from the value. A result
 * with no review (the comments were read, none counts) is kept: it says so. Nothing else of it is ever shown. W86-RT:
 * nor is a review by the repository's owner (the address's owner login, or the account the receipt names as owner), by
 * the author's own account under another login (author_id), or by GitHub's deleted-account ghost: any of them, and the
 * value is no reviews at all.
 */
function publicReviewsView(value, receipt, ref) {
  if (!plain(value) || typeof receipt.author !== 'string' || typeof receipt.head_sha !== 'string' || !HEX40_RE.test(receipt.head_sha)) return null;
  const head = ownOf(value, 'head_sha'), list = ownOf(value, 'reviews'), count = ownOf(value, 'verified_count');
  if (ownOf(value, 'protocol') !== PUBLIC_REVIEWS_PROTOCOL || head !== receipt.head_sha) return null;
  if (!Array.isArray(list) || list.length > PUBLIC_REVIEWS_MAX || count !== list.length) return null;
  const author = receipt.author.toLowerCase(), owner = String(ref.owner).toLowerCase(), seen = new Set(), reviews = [];
  const notTheirs = new Set([accountIdOf(ownOf(receipt, 'author_id')), accountIdOf(ownOf(receipt, 'repo_owner_id'))].filter(v => v !== null));
  for (const r of list) {
    if (!plain(r)) return null;
    const id = ownOf(r, 'comment_id'), login = ownOf(r, 'reviewer'), reviewerId = ownOf(r, 'reviewer_id'), kind = ownOf(r, 'kind');
    const prefix = ownOf(r, 'matched_sha_prefix'), at = ownOf(r, 'created_at');
    if (!Number.isSafeInteger(id) || id < 1 || typeof login !== 'string' || !PASSPORT_LOGIN_RE.test(login) || login.toLowerCase() === author) return null;
    if ([owner, PUBLIC_REVIEWS_GHOST_LOGIN].includes(login.toLowerCase()) || notTheirs.has(reviewerId)) return null;
    if (!Number.isSafeInteger(reviewerId) || reviewerId < 1 || seen.has(reviewerId) || typeof kind !== 'string' || !Object.hasOwn(PUBLIC_REVIEW_KIND_LABELS, kind)) return null;
    if (typeof prefix !== 'string' || !REVIEW_PREFIX_RE.test(prefix) || !head.startsWith(prefix)) return null;
    if (at !== null && !(typeof at === 'string' && at.length <= 40 && REVIEW_TIME_RE.test(at) && Number.isFinite(Date.parse(at)))) return null;
    seen.add(reviewerId);
    reviews.push({comment_id: id, comment_url: publicReviewCommentUrl(ref.display, ref.number, id), reviewer: login, reviewer_id: reviewerId, kind,
      kind_label: PUBLIC_REVIEW_KIND_LABELS[kind], matched_sha_prefix: prefix, created_at: at === null ? null : new Date(Date.parse(at)).toISOString()});
  }
  const scanned = ownOf(value, 'comments_scanned'), complete = ownOf(value, 'complete');
  return {protocol: PUBLIC_REVIEWS_PROTOCOL, head_sha: head, verified_count: reviews.length, reviews,
    comments_scanned: wholeCount(scanned) ? scanned : null, complete: typeof complete === 'boolean' ? complete : null};
}

// How long a page waits for the caller's additions before it is drawn without them (the passport's own wait is
// gitbills-standing.mjs's GITHUB_RECORD_WAIT_MS, 2.5 seconds); what comes later is left out of that answer.
export const PR_RECEIPT_ADDITIONS_WAIT_MS = 3000;
// An option's value for this receipt: the value itself, or what its function gives for (receipt, ref) within waitMs;
// null for anything that throws, rejects or comes too late.
async function optionValue(option, receipt, ref, waitMs) {
  if (typeof option !== 'function') return option ?? null;
  let timer;
  try {
    const late = new Promise(resolve => { timer = setTimeout(resolve, waitMs, null); });
    return (await Promise.race([Promise.resolve().then(() => option(receipt, ref)), late])) ?? null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
// The caller's additions for one page answer, each checked (a check that throws keeps nothing). The author's record is
// asked for only when the receipt names an author with a standing page (passportAuthor): never beside a VOUCHED.td
// policy block (no author then), never for a bot. W86B: the public reviews only when the receipt names its author (a
// bot's [bot] login too: a person may review a bot's pull request) and its head commit, so a self-review is always told
// apart, and never beside a policy block. authorRecordComplete is kept for the verdict alone, never shown: whether the
// record's searches all came back whole (GitHub's incomplete_results not set).
async function receiptAdditions(receipt, ref, {authorGithubRecord, agentsPolicy, publicReviews, origin, gitBills, waitMs}) {
  const named = passportAuthor(receipt) !== null;
  const reviewable = typeof receipt.author === 'string' && typeof receipt.head_sha === 'string';
  const [record, policy, reviews] = await Promise.all([named ? optionValue(authorGithubRecord, receipt, ref, waitMs) : null,
    optionValue(agentsPolicy, receipt, ref, waitMs), reviewable ? optionValue(publicReviews, receipt, ref, waitMs) : null]);
  const checked = (fn, value) => {
    try { return value === null ? null : fn(value); } catch { return null; }
  };
  const recordView = checked(v => authorRecordView(v, receipt, {origin, gitBills}), record);
  return {
    authorGithubRecord: recordView,
    agentsPolicy: checked(v => agentsPolicyView(v, ref, {origin, gitBills}), policy),
    publicReviews: checked(v => publicReviewsView(v, receipt, ref), reviews),
    authorRecordComplete: recordView !== null && checked(v => ownOf(v, 'incomplete_results') !== true, record) === true,
  };
}

// W86B: the verdict, attention reasons and standing a page or its JSON shows (the cache and the cards keep
// evaluatePublicPrReceipt's). Only a receipt waiting for a maintainer's vouch in a repository with no VOUCHED.td on its
// default branch changes, from what the caller added:
//   attention_required  the author's complete public GitHub record carries a burst warning (cross_repo_burst_warning;
//                       W86-RT: one GitHub marked incomplete flags nothing and promotes nothing), or the pull request
//                       misses a blocking rule of the repository's AGENTS.md (agents_md_policy);
//   ready_for_review    else, on a clean diff (grade A, no signal, no secret and no audit finding, Layer 1 clean) that
//                       meets the AGENTS.md check when there is one: a public execution review of this very head commit
//                       (pass_public_execution_review), or the author's complete public GitHub record with a merge in
//                       other owners' repositories, emerging or proven, no burst (pass_github_public_record). The
//                       standing keeps vouched_td and names the repository's own decision (repo_decision).
// Anything else is the receipt's own: a VOUCHED.td vouch, policy block or silence is never overridden.
const PROMOTING_TIERS = Object.freeze(['proven_contributor', 'emerging_contributor']);
const percentOf = rate => `${Math.round(rate * 100)}%`;
const mergesWords = rec => `${plural(rec.external_merged_prs, 'external merge')}${rec.external_merge_rate === null ? '' : ` (${percentOf(rec.external_merge_rate)})`}`;
function effectiveVerdict(receipt, additions) {
  const base = {verdict: receipt.verdict, attention_reasons: receipt.attention_reasons, standing: receipt.standing};
  try {
    return publicStanding(receipt, additions, base);
  } catch {
    return base;   // a receipt it cannot read keeps its own verdict
  }
}
function publicStanding(receipt, additions, base) {
  if (receipt.verdict !== 'awaiting_maintainer_vouch' || receipt.standing?.vouched_td?.detected !== false) return base;
  const rec = additions.authorGithubRecord ?? null, ap = additions.agentsPolicy ?? null, pr = additions.publicReviews ?? null;
  // W86-RT: a burst warning reads ATTENTION only on a complete record. GitHub marks a search that ran out of time
  // incomplete_results and its count may be low: a merged count cut short drops the merge rate under the line and raises
  // a burst nobody made (as W85-RT F-2 keeps such a record from opening a Day-0 line). Its 7-day count is still a floor
  // (15 or more opened elsewhere this week), so such a record neither flags the receipt nor lets anything promote it.
  const complete = additions.authorRecordComplete === true;
  const burst = rec !== null && rec.burst_warning === true && complete, blocked = ap !== null && ap.status === 'blocked_policy';
  if (burst || blocked) {
    return {...base, verdict: 'attention_required',
      attention_reasons: [...(burst ? ['cross_repo_burst_warning'] : []), ...(blocked ? ['agents_md_policy'] : [])]};
  }
  if (rec !== null && rec.burst_warning === true) return base;
  const sec = receipt.security;
  const clean = sec.risk_grade === 'A' && sec.signal_count === 0 && Array.isArray(sec.secret_findings) && sec.secret_findings.length === 0
    && Array.isArray(sec.audit_findings) && sec.audit_findings.length === 0 && receipt.layer1.flagged === false && (ap === null || ap.passes === true);
  if (!clean) return base;
  const hasVerifiedReview = pr !== null && pr.verified_count > 0 && pr.head_sha === receipt.head_sha;
  const hasTrackRecord = rec !== null && additions.authorRecordComplete === true && rec.burst_warning === false
    && PROMOTING_TIERS.includes(rec.standing_tier) && rec.external_merged_prs >= 1;
  if (!hasVerifiedReview && !hasTrackRecord) return base;
  const reviewer = hasVerifiedReview ? `@${pr.reviews[0].reviewer}` : '';
  const label = hasVerifiedReview && hasTrackRecord ? `${mergesWords(rec)} + verified review (${reviewer})`
    : hasVerifiedReview ? `Verified execution review (${reviewer})` : mergesWords(rec);
  return {verdict: 'ready_for_review', attention_reasons: [], standing: {
    decision: hasVerifiedReview ? 'pass_public_execution_review' : 'pass_github_public_record', passes: true, label,
    vouched_td: receipt.standing.vouched_td, repo_decision: receipt.standing.decision}};
}

// The receipt as JSON for this host: the cached data with its addresses, labels and commands, and what the caller added
// (W86B: with the verdict, attention reasons and standing effectiveVerdict gives; a card passes no additions).
function receiptView(receipt, ref, {origin, isGitBillsHost, version, additions = {}}) {
  const gitBills = isGitBillsHost === true;
  const path = prPath(ref.display, ref.number, gitBills);
  const shown = effectiveVerdict(receipt, additions);
  const v = PR_RECEIPT_VERDICTS[shown.verdict];
  const open = receipt.state === 'open' && !receipt.merged;
  return {
    protocol: PR_RECEIPT_PROTOCOL,
    repo: receipt.repo,
    repo_display: ref.display,
    pr_number: receipt.pr_number,
    pr_url: `https://github.com/${ref.display}/pull/${ref.number}`,
    receipt_url: `${origin}${path}`,
    json_url: `${origin}${path}?format=json`,
    og_image_url: `${origin}${PR_RECEIPT_OG_PREFIX}${ref.display}/${ref.number}.png`,
    card_svg_url: `${origin}${PR_RECEIPT_OG_PREFIX}${ref.display}/${ref.number}.svg`,
    verdict: shown.verdict,
    verdict_label: v.label,
    attention_reasons: shown.attention_reasons,
    state: receipt.state,
    merged: receipt.merged,
    draft: receipt.draft,
    title: receipt.title,
    author: receipt.author,
    author_association: receipt.author_association,
    is_bot: receipt.is_bot,
    head_sha: receipt.head_sha,
    base_ref: receipt.base_ref,
    layer1: receipt.layer1,
    security: receipt.security,
    standing: shown.standing,
    // Wave 83: the author's cross-repo record and the AGENTS.md check, when the caller adds them (null otherwise).
    author_github_record: additions.authorGithubRecord ?? null,
    agents_policy: additions.agentsPolicy ?? null,
    // W86B: the commit-pinned public execution reviews, when the caller adds them (null otherwise).
    public_reviews: additions.publicReviews ?? null,
    scope_reasons: receipt.scope_reasons,
    files_changed: receipt.files_changed,
    lines_added: receipt.lines_added,
    lines_removed: receipt.lines_removed,
    diff_bytes: receipt.diff_bytes,
    partially_scanned: receipt.partially_scanned,
    diff_sha256: receipt.diff_sha256,
    gate_sha256: receipt.gate_sha256,
    gate_origin: receipt.gate_origin,
    engines: {gate: GATE_EVAL_PROTOCOL, layer1: SLOP_GATE_PROTOCOL, security_rules: DEEP_STATIC_RULE_IDS.length, audit: AUDIT_PROTOCOL},
    // `/gitbills vouch` (Wave 82): the GitBills App, fitzss/gitbills from v0.1.0 and valun-open's runner from v0.9.21 read
    // it, and since Wave 81 the workflow the site recommends (gitbills-gate.mjs, gate-eval.mjs) starts on it as well as on
    // `/valun vouch`. A workflow file written from the site before then starts only on `/valun vouch`, which every gate
    // still reads too. W86B: read from the receipt's own verdict, so a page whose standing comes from the public record
    // or a public review still offers the repository its own vouch (standing here has not passed).
    vouch_command: receipt.verdict === 'awaiting_maintainer_vouch' && open && receipt.head_sha ? `/gitbills vouch ${receipt.head_sha}` : null,
    preflight_command: gitBills ? gitBillsPreflight(receipt)
      : `npx --yes @fitzdoud/valun@${version} gate check --diff-file pr.diff --repo ${ref.display} --security`,
    contributor_markdown: contributorMarkdown({...receipt, verdict: shown.verdict, standing: shown.standing,
      author_github_record: additions.authorGithubRecord ?? null}, ref),
    links: {
      repo_triage: gitBills ? `${origin}${repoPath(ref.display, true)}` : `${origin}/triage?repo=${repoParam(ref.display)}`,
      install: `${origin}/app?repo=${repoParam(ref.display)}`,
      ...(gitBills ? {} : {gate: `${origin}/gate?pr=${encodeURIComponent(`${ref.display}#${ref.number}`)}`}),
    },
    read_at: receipt.read_at,
    github_requests: receipt.github_requests,
    cache_seconds: PR_RECEIPT_CACHE_MS / 1000,
    persisted: false,
    tracker_mutated: false,
  };
}

const codes = list => list.map(c => `<code>${esc(c)}</code>`).join(', ');
const stateText = v => (v.merged ? 'merged' : v.state === 'closed' ? 'closed' : v.state === 'open' ? (v.draft ? 'open (draft)' : 'open') : 'state unknown');
// The AGENTS.md card's value and its line: the violations' codes, or why it passes; a rule not checked here is named.
const POLICY_STATUS_WORDS = deepFreeze({pass: 'Passed', needs_vouch: 'Needs vouch', needs_bond: 'Needs bond', blocked_policy: 'Violated'});
const policyStatusWord = (status, gitBills) => (gitBills && status === 'needs_bond' ? 'Needs vouch' : POLICY_STATUS_WORDS[status]);
function policyNote(ap) {
  const file = `<code>${esc(ap.path)}</code>`;
  const said = ap.violation_codes.length ? `${ap.source === 'explicit_section' ? `Missed in ${file}` : 'Missed (default rules)'}: ${codes(ap.violation_codes)}`
    : ap.exempt === 'maintainer' ? `Maintainers pass every rule in ${file}`
      : ap.source === 'explicit_section' ? `Meets every rule in ${file}` : `${file} sets no rules for agents: the defaults apply`;
  return `${said}${ap.not_evaluated.length ? `${DOT}not checked here: ${codes(ap.not_evaluated)}` : ''}`;
}
// W86B: where a page's passing standing comes from when the repository keeps no VOUCHED.td, in words: the author's
// public GitHub record and a public execution review of this head commit, as effectiveVerdict found them.
function publicStandingWords(v) {
  const rec = v.author_github_record, pr = v.public_reviews;
  const record = rec ? `the author's public GitHub record shows ${mergesWords(rec)} in other owners' repositories` : null;
  const review = v.standing.decision === 'pass_public_execution_review' && pr && pr.reviews.length
    ? `a public execution review by @${pr.reviews[0].reviewer} names this exact head commit` : null;
  return [record, review].filter(Boolean).join(' and ');
}
function verdictSentence(v) {
  if (v.verdict === 'attention_required') return `Read this first: ${v.attention_reasons.map(r => REASON_LABELS[r] ?? r).join('; ')}.`;
  if (v.verdict === 'ready_for_review' && (v.standing.decision === 'pass_public_execution_review' || v.standing.decision === 'pass_github_public_record')) {
    return `Clean diff (security grade A, no signal) -- ${publicStandingWords(v)}. Review as usual.`;
  }
  if (v.verdict === 'ready_for_review') return `Standing passes (${v.standing.label}) and no high-risk signal: review as usual.`;
  return `A clean diff (security grade ${v.security.risk_grade}) from an author without standing here yet: a maintainer's commit-pinned vouch fast-tracks it.`;
}
// The meta tags name the standing by its fixed label (W86B: never a login, which a label may hold on the page).
function metaDescription(v) {
  const standing = STANDING_LABELS[v.standing.decision] ?? v.standing.label;
  const facts = `Security grade ${v.security.risk_grade} (${plural(v.security.signal_count, 'signal')})${DOT}Layer 1 ${v.layer1.score}/100${DOT}Standing: ${standing}.`;
  return `${v.verdict_label}. ${facts} Read live from GitHub's API: no checkout, no code run, no LLM.`;
}

function renderReceiptPage(v, {isGitBillsHost}) {
  const gitBills = isGitBillsHost === true;
  const brand = brandOf(gitBills);
  const tone = PR_RECEIPT_VERDICTS[v.verdict].tone;
  const heading = `${v.repo_display} #${v.pr_number}`;
  const title = `${heading}: ${v.verdict_label} ${MIDDOT} PR Receipt | ${brand}`;
  const description = metaDescription(v);
  const alt = `${brand} PR Receipt for ${heading}: ${v.verdict_label}, security grade ${v.security.risk_grade}, Layer 1 ${v.layer1.score} of 100.`;
  const sec = v.security;
  const l1 = v.layer1;
  const vt = v.standing.vouched_td;
  const jsonPath = `${prPath(v.repo_display, v.pr_number, gitBills)}?format=json`;
  const triagePath = gitBills ? repoPath(v.repo_display, true) : `/triage?repo=${repoParam(v.repo_display)}`;
  const base = v.base_ref ?? 'main';
  // The engines as the footer names them: their protocols on valun.tech; on gitbills.com what they are, so no word of
  // the page there names Valun (the JSON keeps the protocols on both hosts).
  const engines = gitBills ? `gate: deterministic${DOT}Layer 1: diff tripwire` : `gate: ${GATE_EVAL_PROTOCOL}${DOT}Layer 1: ${SLOP_GATE_PROTOCOL}`;
  const signals = sec.signals.length ? `<ul class="list">
${sec.signals.map(s => `<li><span class="tag">${esc(s.severity)}</span> <code>${esc(s.rule)}</code> ${esc(s.file ?? 'unknown file')}: ${esc(s.remediation ?? '')}</li>`).join('\n')}
</ul>
` : '';
  const vouch = v.vouch_command ? `<section aria-labelledby="vouch-head">
<h2 id="vouch-head">Maintainers: vouch this exact commit</h2>
<p>Running the <a href="/app?repo=${esc(repoParam(v.repo_display))}">GitBills App</a> or PR Gate Action? A maintainer comments this line on the pull request to pass ${v.head_sha ? `commit <code>${esc(v.head_sha.slice(0, 12))}</code>` : 'the current commit'} only (a new push needs a new vouch; no effect until the App or Action is installed).</p>
<pre class="bill-cmd"><code>${esc(v.vouch_command)}</code></pre>
</section>
` : '';
  // The paste box: one click selects the whole line (bill.css .bill-cmd code), and it wraps in the card rather than
  // scrolling (site.css .cmd code.wrapped); copied, it is still one line.
  const share = `<section aria-labelledby="share-head">
<h2 id="share-head">Paste verification into PR description</h2>
<p>Contributors: copy this line into the pull request's description. It links reviewers to this live receipt and the repository's queue, and names only the verdict, the commit, the grade and the standing above, never anything the pull request says.${gitBills ? ' The local pre-flight below writes a fuller one, with this repository&#39;s AGENTS.md check: add <code>--markdown</code>.' : ''}</p>
<pre class="bill-cmd cmd" aria-label="Markdown for the pull request description"><code class="wrapped">${esc(v.contributor_markdown)}</code></pre>
</section>
`;
  const preflight = gitBills
    ? `<p>The security, slop and AGENTS.md checks on your machine before you push, from PyPI with uv (nothing is uploaded):</p>
<pre class="bill-cmd"><code>${esc(v.preflight_command)}</code></pre>`
    : `<p>The same checks on your machine before you open or update a pull request (the diff is not uploaded):</p>
<pre class="bill-cmd"><code>git diff origin/${esc(base)}...HEAD &gt; pr.diff
${esc(v.preflight_command)}</code></pre>`;
  // Wave 83, the gist in three seconds: under the title one line (the pull request on GitHub and its state, the author
  // and their standing page, the diff's size), then the checks, and the hashes folded away below the paste box.
  const authorHref = passportAuthor(v) ? passportPath(v.author, gitBills) : null;
  const byline = v.author ? `${DOT}by ${authorHref ? `<a href="${esc(authorHref)}">@${esc(v.author)}</a>` : `@${esc(v.author)}`}` : '';
  const gist = `<p class="small"><a href="${esc(v.pr_url)}" rel="noopener noreferrer">github.com/${esc(v.repo_display)}/pull/${v.pr_number}</a>${DOT}${esc(stateText(v))}${byline}${DOT}+${v.lines_added}/-${v.lines_removed} in ${plural(v.files_changed, 'file')}</p>`;
  const rec = v.author_github_record;
  const crossRepo = rec ? `<span class="small">Cross-repo GitHub: <strong>${plural(rec.external_merged_prs, 'external merge')}</strong>`
    + `${rec.external_merge_rate === null ? '' : ` (${Math.round(rec.external_merge_rate * 100)}% of ${rec.external_resolved_prs} resolved)`}`
    + `${DOT}${rec.recent_7d_external_prs} opened in 7d${rec.burst_warning ? `${DOT}<strong class="verdict-flagged">burst warning</strong>` : ''}`
    + `${DOT}<a href="${esc(passportPath(rec.login, gitBills))}">standing</a></span>` : '';
  const ap = v.agents_policy;
  const policyCard = ap ? `<li class="badge"><span class="label">AGENTS.md Policy</span><span class="value${ap.passes ? ' verdict-clean' : ap.status === 'blocked_policy' ? ' verdict-flagged' : ''}">${policyStatusWord(ap.status, gitBills)}</span>`
    + `<span class="small">${policyNote(ap)}${DOT}<a href="${esc(policyPath(v.repo_display, gitBills))}">policy</a></span></li>\n` : '';
  // W86B: the commit-pinned public execution reviews, each reviewer linked to their standing page and to the comment
  // itself on GitHub; nothing a comment says is shown, only its kind and the commit it names.
  const pr = v.public_reviews && v.public_reviews.verified_count > 0 ? v.public_reviews : null;
  const reviewsCard = pr ? `<li class="badge"><span class="label">Execution Reviews &amp; Public Co-Signs</span><span class="value verdict-clean">${plural(pr.verified_count, 'verified review')}</span>`
    + `<span class="small">${pr.reviews.map(r => `<a href="${esc(passportPath(r.reviewer, gitBills))}">@${esc(r.reviewer)}</a>: ${esc(r.kind_label)} of <code>${esc(r.matched_sha_prefix)}</code>`
      + ` (<a href="${esc(r.comment_url)}" rel="noopener noreferrer">comment on GitHub</a>)`).join(DOT)}</span></li>\n` : '';
  const cardCount = 3 + (ap ? 1 : 0) + (pr ? 1 : 0);
  const publicStanding = v.standing.decision === 'pass_public_execution_review' || v.standing.decision === 'pass_github_public_record';
  const added = [
    rec ? 'The cross-repo record counts the author&#39;s pull requests in public repositories of other owners, from GitHub&#39;s search: GitHub&#39;s counts, not GitBills receipts.' : null,
    ap ? `The AGENTS.md check reads <code>${esc(ap.path)}</code> on the default branch against this pull request&#39;s title, body and changed paths, before any vouch.` : null,
    pr ? 'An execution review is a public comment on this pull request by someone other than its author that names this head commit and reports the tests failing before the change and passing after it, or co-signs it: GitBills checks the comment, who wrote it and the commit it names, not the run it reports.' : null,
    publicStanding ? 'With no VOUCHED.td on the default branch, the author&#39;s public GitHub record or a public execution review of this head commit stands in for one; a maintainer&#39;s vouch is still the repository&#39;s own.' : null,
  ].filter(Boolean).map(s => ` ${s}`).join('');
  const honesty = gitBills
    ? `Read live from GitHub&#39;s REST API (cached ${PR_RECEIPT_CACHE_MS / 60_000}m): zero checkout, no code run, no LLM.${rec ? ' Cross-repo counts come from public GitHub search, not App receipts.' : ''}${ap ? ` Policy read from <code>${esc(ap.path)}</code> on the default branch.` : ''}${pr ? ' Reviews check comment author and head commit, not test runs.' : ''}`
    : `Read live from GitHub's REST API with no checkout, no code run and no LLM, and kept ${PR_RECEIPT_CACHE_MS / 60_000} minutes. Standing here is GitHub's author association and the repository's VOUCHED.td on its default branch; the queue triage also recognizes maintainers from recent merges and CODEOWNERS, and the AI config the repository already keeps.${added}`;
  const vtSubline = vt.detected ? `VOUCHED.td: ${esc(VOUCH_STATUS_LABELS[vt.status] ?? 'not listed')} (<code>${esc(vt.path)}</code>)${DOT}` : '';
  const l1Heading = gitBills ? 'Diff Slop Check' : 'Layer 1 Diff Tripwire';
  const standingHeading = gitBills ? 'Author Track Record' : 'Layer 2 Contributor Standing';
  const nextSection = gitBills
    ? `<section aria-labelledby="next-head">
<h2 id="next-head">Add to your workflow in 15 seconds</h2>
<p class="cta"><a class="btn primary" href="${esc(triagePath)}">Triage whole queue</a> <a class="btn" href="/github.user.js">Inline on github.com</a> <a class="btn" href="/app?repo=${esc(repoParam(v.repo_display))}">Install on every PR</a></p>
<p>Or triage from your terminal with the <code>gh</code> CLI extension:</p>
<pre class="bill-cmd"><code>gh extension install fitzss/gh-bills</code></pre>
<h3>Contributor local pre-flight</h3>
${preflight}
</section>`
    : `<section aria-labelledby="next-head">
<h2 id="next-head">Next</h2>
<p class="cta"><a class="btn primary" href="${esc(triagePath)}">Triage the whole queue</a> <a class="btn" href="/app?repo=${esc(repoParam(v.repo_display))}">Install on every PR</a> <a class="btn" href="/gate?pr=${esc(encodeURIComponent(`${v.repo_display}#${v.pr_number}`))}">Inspect on the PR Gate</a></p>
<h3>Contributor local pre-flight</h3>
${preflight}
</section>`;
  const l1Value = gitBills && !l1.flagged
    ? (l1.score === 0 ? 'Clean (0 flags)' : `Clean (${l1.score}/100)`)
    : `${l1.score}/100${DOT}${l1.flagged ? 'flagged' : 'clean'}`;
  const main = `<article class="bill-card" aria-labelledby="receipt-title">
<header class="bill-head">
<p class="eyebrow">GitBills PR Receipt ${MIDDOT} Replace &quot;hub&quot; with &quot;bills&quot; in any GitHub URL</p>
<h1 id="receipt-title">${esc(heading)}</h1>
<p class="receipt-verdict ${tone}" id="receipt-verdict"><strong>${esc(v.verdict_label)}</strong> <span>${esc(verdictSentence(v))}</span></p>
<p class="ref">${v.title ? esc(v.title) : '(no title)'}</p>
${gist}
</header>
<section aria-labelledby="checks-head">
<h2 id="checks-head">${['Three', 'Four', 'Five'][cardCount - 3]} checks</h2>
<ul class="badges receipt-cards">
<li class="badge"><span class="label">${l1Heading}</span><span class="value ${l1.flagged ? 'verdict-flagged' : 'verdict-clean'}">${l1Value}</span><span class="small">${l1.reasons.length ? `Rules: ${codes(l1.reasons)}` : 'Below the flag line (50 of 100).'}</span></li>
<li class="badge"><span class="label">${DEEP_STATIC_RULE_IDS.length}-Rule Security X-Ray</span><span class="value ${sec.risk_grade === 'A' ? 'verdict-clean' : 'verdict-flagged'}">Grade ${esc(sec.risk_grade)}</span><span class="small">${plural(sec.signal_count, 'signal')}${DOT}risk score ${sec.risk_score}${DOT}${sec.secret_findings.length ? `secret patterns (values never shown): ${codes(sec.secret_findings)}` : 'no confirmed secret'}${sec.audit_findings.length ? `${DOT}audit: ${codes(sec.audit_findings)}` : ''}</span></li>
<li class="badge"><span class="label">${standingHeading}</span><span class="value${v.standing.passes ? ' verdict-clean' : ''}">${esc(v.standing.label)}</span><span class="small">${vtSubline}GitHub role <code>${esc(v.author_association)}</code></span>${crossRepo}</li>
${policyCard}${reviewsCard}</ul>
${signals}</section>
${vouch}${share}<section aria-labelledby="facts-head">
<details class="receipt-details">
<summary id="facts-head">Receipt audit hashes &amp; metadata</summary>
<dl class="facts">
<div><dt>Pull request</dt><dd><a href="${esc(v.pr_url)}" rel="noopener noreferrer">github.com/${esc(v.repo_display)}/pull/${v.pr_number}</a>${DOT}${esc(stateText(v))}</dd></div>
<div><dt>Author</dt><dd>${v.author ? `<code>${esc(v.author)}</code>` : 'unknown'}${DOT}GitHub role <code>${esc(v.author_association)}</code></dd></div>
<div><dt>Head commit</dt><dd>${v.head_sha ? `<code>${esc(v.head_sha)}</code>` : 'unknown'}</dd></div>
<div><dt>Diff</dt><dd>+${v.lines_added}/-${v.lines_removed} in ${plural(v.files_changed, 'file')}${v.partially_scanned ? `${DOT}partially scanned (over 256 KiB)` : ''}</dd></div>
<div><dt>Diff sha256</dt><dd>${v.diff_sha256 ? `<code>${esc(v.diff_sha256)}</code>` : 'none (empty diff)'}</dd></div>
<div><dt>Gate sha256</dt><dd>${v.gate_sha256 ? `<code>${esc(v.gate_sha256)}</code>${gitBills ? '' : ` (${esc(GATE_EVAL_PROTOCOL)})`}` : 'none (empty diff)'}</dd></div>
<div><dt>Read</dt><dd>${esc(v.read_at)}${DOT}${plural(v.github_requests, 'GitHub API read')}${DOT}zero checkout, no code run, no LLM</dd></div>
</dl>
</details>
</section>
${nextSection}
<p class="honesty">${honesty}</p>
</article>`;
  const footerGate = gitBills ? '' : `${DOT}<a href="/gate">PR Gate</a>`;
  return keepCodeWhole(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(PR_RECEIPT_CSP)}">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>${esc(title)}</title>
<meta name="description" content="${esc(description)}">
<link rel="canonical" href="${esc(v.receipt_url)}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${brand}">
<meta property="og:url" content="${esc(v.receipt_url)}">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:image" content="${esc(v.og_image_url)}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(alt)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@gitbills">
<meta name="twitter:creator" content="@Fitz_Doud">
<meta name="twitter:title" content="${esc(title)}">
<meta name="twitter:description" content="${esc(description)}">
<meta name="twitter:image" content="${esc(v.og_image_url)}">
<meta name="twitter:image:alt" content="${esc(alt)}">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${nav(gitBills)}</nav></header>
<main id="main" class="bill">
${main}
</main>
<footer class="foot"><p>${PR_RECEIPT_PROTOCOL}${DOT}${engines}${DOT}audit: ${AUDIT_PROTOCOL}${DOT}${DEEP_STATIC_RULE_IDS.length} security rules${DOT}<a href="${esc(jsonPath)}">Data as JSON</a>${DOT}<a href="/triage">PR Queue Triage</a>${footerGate}</p></footer>
</body>
</html>`);
}

// ---------- the card ----------

// Tailwind's 700 shades (white text 5.0:1 or more on each), as the triage shield's.
const CARD_COLORS = Object.freeze({ready: '#047857', awaiting: '#b45309', attention: '#be123c', neutral: '#4b5563'});
const CARD_FONT = 'Verdana,DejaVu Sans,sans-serif';
const CARD_MONO = 'DejaVu Sans Mono,Menlo,Consolas,monospace';
// XML text: controls, lone surrogates and noncharacters dropped, then the five markup characters escaped.
const xmlText = s => String(s ?? '').replace(/[\p{Cc}\p{Cs}\p{Noncharacter_Code_Point}]/gu, '')
  .replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;'}[c]));
const cardText = (x, y, size, fill, s, {font = CARD_FONT, bold = false} = {}) =>
  `<text x="${x}" y="${y}" fill="${fill}" font-family="${font}" font-size="${size}"${bold ? ' font-weight="700"' : ''}>${xmlText(s)}</text>`;

/** The 1200x630 card: heading (owner/repo #N, or null), verdict, tone (a CARD_COLORS key) and up to three lines of
 * fixed words. <svg>, <title>, <rect> and <text> only. */
export function renderReceiptCardSvg({isGitBillsHost = true, heading = null, verdict, tone = 'neutral', lines = []}) {
  const fill = CARD_COLORS[tone] ?? CARD_COLORS.neutral;
  const brand = `${brandOf(isGitBillsHost !== false)} PR Receipt`;
  const head = typeof heading === 'string' && heading.length > 56 ? `${heading.slice(0, 53)}...` : heading;
  const headSize = head ? Math.max(28, Math.min(60, Math.floor(1000 / (head.length * 0.62)))) : 0;
  const pill = Math.ceil(String(verdict).length * 27) + 60;
  const rows = lines.slice(0, 3).map((l, i) => cardText(100, 420 + i * 58, i === 0 ? 36 : 30, i === 0 ? '#e2e8f0' : '#94a3b8', l, {font: /^head [0-9a-f]{12}$/.test(l) ? CARD_MONO : CARD_FONT}));
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img">`
    + `<title>${xmlText(`${brand}: ${head ? `${head}: ` : ''}${verdict}`)}</title>`
    + '<rect width="1200" height="630" fill="#0b1220"/>'
    + `<rect width="1200" height="14" fill="${fill}"/>`
    + '<rect x="60" y="60" width="1080" height="510" rx="18" fill="#111a2e"/>'
    + cardText(100, 130, 30, '#94a3b8', brand)
    + (head ? cardText(100, 215, headSize, '#f8fafc', head, {bold: true}) : '')
    + `<rect x="100" y="255" width="${pill}" height="84" rx="12" fill="${fill}"/>`
    + cardText(130, 312, 40, '#ffffff', verdict, {bold: true})
    + rows.join('')
    + cardText(100, 545, 24, '#94a3b8', 'Replace "hub" with "bills" in any GitHub URL')
    + '</svg>\n';
}
function receiptCard(receipt, ref, {isGitBillsHost}) {
  const v = PR_RECEIPT_VERDICTS[receipt.verdict];
  return renderReceiptCardSvg({isGitBillsHost, heading: `${ref.display} #${ref.number}`, verdict: v.card, tone: v.tone,
    lines: [`Security Grade ${receipt.security.risk_grade}${DOT}Layer 1 ${receipt.layer1.score}/100`, ...(receipt.head_sha ? [`head ${receipt.head_sha.slice(0, 12)}`] : [])]});
}

// ---------- the routes ----------

/**
 * GET /<owner>/<repo>/pull/<number> (also /pulls/<number>, and the /gitbills/ forms; kind 'page': HTML, or JSON with
 * ?format=json), GET /og/pr/<owner>/<repo>/<number>.svg (kind 'svg') and GET /og/pr/<owner>/<repo>/<number>.png (kind
 * 'png'; neither card reads its query) on the network: {status, headers, body, payload}.
 *   input     matchUrlSwapPath's, matchPrReceiptOgPath's or matchPrReceiptPngPath's {owner, repo, number}.
 *   cache     createPrReceiptCache's.
 *   admit     called once before a read starts ({invalid: false}) and before a 400 ({invalid: true}): the caller's
 *             budgets. A PilotError with status 429 it throws is a 429 answer (no-store, Retry-After); nothing is kept.
 *   evaluate  ref => evaluatePublicPrReceipt's receipt (ref: {owner, name, repo, display, number}).
 *   authorGithubRecord, agentsPolicy (Wave 83, both optional): a value, or a function (receipt, ref) => a value or a
 *             promise of one, asked for a page or its JSON only, once a receipt is in hand (never for a card or a
 *             refusal), and never kept in the cache. authorGithubRecord: the author's public GitHub record
 *             (gitbills-standing.mjs fetchPublicGitHubStanding's; asked for only when the receipt names an author with a
 *             standing page); agentsPolicy: evaluateReceiptAgentsPolicy's {policy, check}. Each is checked before it is
 *             shown (see authorRecordView and agentsPolicyView); what throws, rejects, does not check out or takes longer
 *             than additionsWaitMs (PR_RECEIPT_ADDITIONS_WAIT_MS, 1 to 60,000) is left out of that answer (null).
 *   publicReviews (W86B, optional, as the two above): the pull request's public execution reviews
 *             (gitbills-public-reviews.mjs: parsePublicExecutionReviews's result, or the network's reader's), asked for
 *             only when the receipt names its author and head commit; checked by publicReviewsView. With the other two it
 *             may change what the page and its JSON say of a receipt waiting for a vouch in a repository with no
 *             VOUCHED.td (effectiveVerdict); the cached receipt and the cards never change.
 * A fresh entry is answered with no budget spent and no read: the page, the JSON and both cards share one entry, and
 * the PNG card is drawn once per entry and host and kept on it (the caller charges its read budget before it asks).
 */
export async function prReceiptResponse(input, query, {kind = 'page', cache, admit = () => {}, evaluate, origin, isGitBillsHost = true, client = CLIENT,
  authorGithubRecord = null, cachedAuthorGithubRecord = null, agentsPolicy = null, publicReviews = null, additionsWaitMs = PR_RECEIPT_ADDITIONS_WAIT_MS} = {}) {
  const gitBills = isGitBillsHost === true;
  const svg = kind === 'svg';
  const png = kind === 'png';
  const card = svg || png;
  const json = !card && asksForJson(query);
  const q = card ? {format: null} : parseSwapQuery(query, {allowLimit: false});
  const ref = plain(input) ? strictRef(input.owner, input.repo, input.number) : null;
  const opts = {isGitBillsHost: gitBills, json, svg, png};
  if (!q || !ref) {
    try { admit({invalid: true}); } catch (error) { return limitedAnswer(error, null, opts); }
    return png ? invalidPng() : svg ? invalidCard(opts) : invalidAnswer({...opts, kind: 'pr', code: q ? 'invalid_pr_url' : 'invalid_query'});
  }
  if (!cache || typeof cache.peek !== 'function' || typeof evaluate !== 'function') throw new TypeError('a receipt cache and an evaluate function are required');
  const key = `${ref.repo}#${ref.number}`;
  let entry = cache.peek(key);
  if (!entry) {
    try { admit({invalid: false}); } catch (error) { return limitedAnswer(error, ref, opts); }
    entry = cache.begin(key, async () => {
      try {
        return {kind: 'receipt', receipt: await evaluate(ref)};
      } catch (error) {
        if (!(error instanceof PilotError)) throw error;
        return outcomeOfRefusal(error);
      }
    });
  }
  const outcome = await entry.promise;
  if (outcome.kind !== 'receipt') {
    const left = entry.settled ? entry.keepMs - (cache.clock() - entry.at) : cache.retryMs;
    return refusalAnswer(outcome.status, outcome.code, ref, {...opts, retryAfterMs: Math.max(1000, left), entry});
  }
  if (svg) return {status: 200, headers: PR_RECEIPT_OG_HEADERS, body: receiptCard(outcome.receipt, ref, {isGitBillsHost: gitBills}), payload: null};
  const site = siteOrigin(origin, gitBills);
  const version = clientVersion(client);
  if (png) {
    let cachedAuthor = null;
    if (typeof cachedAuthorGithubRecord === 'function') {
      try { cachedAuthor = authorRecordView(cachedAuthorGithubRecord(outcome.receipt), outcome.receipt, {origin: site, gitBills}); } catch { cachedAuthor = null; }
    } else if (cachedAuthorGithubRecord) {
      try { cachedAuthor = authorRecordView(cachedAuthorGithubRecord, outcome.receipt, {origin: site, gitBills}); } catch { cachedAuthor = null; }
    }
    const pngCard = entryCard(entry, `receipt:${gitBills ? 'gitbills' : 'valun'}|${site}|${version}`,
      () => renderPrReceiptPng({...receiptView(outcome.receipt, ref, {origin: site, isGitBillsHost: gitBills, version}),
        ...(cachedAuthor ? {author_github_record: cachedAuthor} : {})}));
    return sendableCard(200, pngCard);
  }
  const waitMs = Number.isSafeInteger(additionsWaitMs) && additionsWaitMs >= 1 && additionsWaitMs <= 60_000 ? additionsWaitMs : PR_RECEIPT_ADDITIONS_WAIT_MS;
  const additions = await receiptAdditions(outcome.receipt, ref, {authorGithubRecord, agentsPolicy, publicReviews, origin: site, gitBills, waitMs});
  const view = receiptView(outcome.receipt, ref, {origin: site, isGitBillsHost: gitBills, version, additions});
  if (json) return {status: 200, headers: PR_RECEIPT_JSON_HEADERS, body: safeJson(view), payload: view};
  return {status: 200, headers: PR_RECEIPT_HEADERS, body: renderReceiptPage(view, {isGitBillsHost: gitBills}), payload: view};
}

/** The receipt routes without the network: a 400 for an address or a query they cannot take, else a 503
 * github_unavailable (no-store), with no GitHub read. kind: 'page', 'svg' or 'png', as prReceiptResponse. */
export function prReceiptOfflineResponse(input, query, {kind = 'page', isGitBillsHost = true} = {}) {
  const gitBills = isGitBillsHost === true;
  const svg = kind === 'svg';
  const png = kind === 'png';
  const json = !svg && !png && asksForJson(query);
  const q = svg || png ? {format: null} : parseSwapQuery(query, {allowLimit: false});
  const ref = plain(input) ? strictRef(input.owner, input.repo, input.number) : null;
  const opts = {isGitBillsHost: gitBills, json, svg, png};
  if (!q || !ref) return png ? invalidPng() : svg ? invalidCard(opts) : invalidAnswer({...opts, kind: 'pr', code: q ? 'invalid_pr_url' : 'invalid_query'});
  return refusalAnswer(503, 'github_unavailable', ref, opts);
}

// ---------- 1-segment /<login>: Organization PR Queues vs User Track Record redirect ----------

export const ORG_QUEUES_PROTOCOL = 'gitbills-org-queues/1';
export const SWAP_REDIRECT_HEADERS = Object.freeze({
  'Content-Type': 'text/plain; charset=utf-8',
  'Cache-Control': NO_STORE,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
});
const ACCOUNT_USER_TTL_MS = 3_600_000;
const ACCOUNT_NOT_FOUND_TTL_MS = 900_000;
const ACCOUNT_REPOS_TTL_MS = 900_000;
const ACCOUNT_MAX_REPOS = 12;

function cleanPublicField(value, maxLen = 160) {
  if (typeof value !== 'string') return '';
  const cleaned = value.slice(0, 600).normalize('NFKD').replace(/[^\x20-\x7e]+/g, ' ')
    .replace(FORBIDDEN_ALL, '').replace(/\bvalun\b/gi, '').replace(/\s+/g, ' ').trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 3).trimEnd()}...` : cleaned;
}

async function readApiJson(res, maxBytes = META_MAX_BYTES) {
  try {
    const text = typeof res?.text === 'function' ? String(await res.text()) : '';
    if (!text || Buffer.byteLength(text) > maxBytes) return null;
    return JSON.parse(text);
  } catch {
    return null;
  }
}

export function createGitHubAccountResolver({fetchImpl = defaultPublicGitHubFetch, userTtlMs = ACCOUNT_USER_TTL_MS,
  notFoundTtlMs = ACCOUNT_NOT_FOUND_TTL_MS, reposTtlMs = ACCOUNT_REPOS_TTL_MS, maxUsers = 2048, maxOrgs = 512,
  timeoutMs = 4500, clock = Date.now} = {}) {
  const users = new Map();
  const orgRepos = new Map();
  const userFlights = new Map();
  const repoFlights = new Map();
  const remember = (map, max, key, val) => {
    map.delete(key);
    map.set(key, val);
    while (map.size > max) map.delete(map.keys().next().value);
  };
  const apiGet = async pathName => {
    try {
      return await fetchImpl(`${GITHUB_API}${pathName}`, {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
        headers: {Accept: JSON_ACCEPT, 'User-Agent': `${ORG_QUEUES_PROTOCOL} (+https://gitbills.com)`, 'X-GitHub-Api-Version': '2022-11-28'},
      });
    } catch {
      return null;
    }
  };
  async function readAccount(login) {
    if (typeof login !== 'string' || !ACCOUNT_LOGIN_RE.test(login) || RESERVED.has(login.toLowerCase())) return {kind: 'invalid'};
    const key = login.toLowerCase(), now = clock();
    const hit = users.get(key);
    if (hit && now >= hit.at && now - hit.at < hit.ttl) {
      remember(users, maxUsers, key, hit);
      return hit.value;
    }
    const pending = userFlights.get(key);
    if (pending) return pending;
    const flight = (async () => {
      const res = await apiGet(`/users/${encodeURIComponent(login)}`);
      if (!res || !Number.isInteger(res.status)) return hit?.value ?? {kind: 'unavailable', login};
      if (res.status === 404) {
        const value = Object.freeze({kind: 'not_found', login});
        remember(users, maxUsers, key, {value, at: now, ttl: notFoundTtlMs});
        return value;
      }
      if (res.status !== 200) return hit?.value ?? {kind: 'unavailable', login};
      const body = await readApiJson(res);
      if (!plain(body) || typeof body.login !== 'string' || !ACCOUNT_LOGIN_RE.test(body.login)) return {kind: 'unavailable', login};
      const type = body.type === 'Organization' ? 'Organization' : body.type === 'Bot' ? 'Bot' : 'User';
      const value = Object.freeze({
        kind: type === 'Organization' ? 'org' : 'user',
        type,
        login: body.login,
        name: cleanPublicField(body.name, 80),
        description: cleanPublicField(body.bio ?? body.description, 180),
        public_repos: Number.isSafeInteger(body.public_repos) && body.public_repos >= 0 ? body.public_repos : null,
      });
      remember(users, maxUsers, key, {value, at: now, ttl: userTtlMs});
      return value;
    })().finally(() => { userFlights.delete(key); });
    userFlights.set(key, flight);
    return flight;
  }
  async function readOrgRepos(orgLogin) {
    const key = orgLogin.toLowerCase(), now = clock();
    const hit = orgRepos.get(key);
    if (hit && now >= hit.at && now - hit.at < reposTtlMs) {
      remember(orgRepos, maxOrgs, key, hit);
      return hit.repos;
    }
    const pending = repoFlights.get(key);
    if (pending) return pending;
    const flight = (async () => {
      const res = await apiGet(`/orgs/${encodeURIComponent(orgLogin)}/repos?type=public&sort=pushed&per_page=${ACCOUNT_MAX_REPOS}`);
      if (!res || res.status !== 200) return hit?.repos ?? [];
      const body = await readApiJson(res);
      if (!Array.isArray(body)) return hit?.repos ?? [];
      const repos = [];
      for (const item of body) {
        if (!plain(item) || item.private !== false || item.archived === true) continue;
        if (typeof item.name !== 'string' || FORBIDDEN_RE.test(item.name)) continue;
        const ref = strictRef(orgLogin, item.name);
        if (!ref) continue;
        repos.push(Object.freeze({
          name: item.name,
          full_name: ref.display,
          description: cleanPublicField(item.description, 160),
          language: cleanPublicField(item.language, 40),
          stargazers_count: Number.isSafeInteger(item.stargazers_count) && item.stargazers_count >= 0 ? item.stargazers_count : 0,
          open_issues_count: Number.isSafeInteger(item.open_issues_count) && item.open_issues_count >= 0 ? item.open_issues_count : 0,
          pushed_at: typeof item.pushed_at === 'string' && REVIEW_TIME_RE.test(item.pushed_at) ? item.pushed_at.slice(0, 10) : null,
        }));
        if (repos.length >= ACCOUNT_MAX_REPOS) break;
      }
      const frozen = Object.freeze(repos);
      remember(orgRepos, maxOrgs, key, {repos: frozen, at: now});
      return frozen;
    })().finally(() => { repoFlights.delete(key); });
    repoFlights.set(key, flight);
    return flight;
  }
  return Object.freeze({
    readAccount,
    readOrgRepos,
    async resolve(login, {includeRepos = true} = {}) {
      const acc = await readAccount(login);
      if (acc.kind !== 'org' || !includeRepos) return acc;
      const repos = await readOrgRepos(acc.login);
      return Object.freeze({...acc, repos});
    },
  });
}

const ACCOUNT_RESOLVERS = new WeakMap();
export function githubAccountResolverFor(fetchImpl = defaultPublicGitHubFetch) {
  if (typeof fetchImpl !== 'function') return null;
  let resolver = ACCOUNT_RESOLVERS.get(fetchImpl);
  if (!resolver) {
    resolver = createGitHubAccountResolver({fetchImpl});
    ACCOUNT_RESOLVERS.set(fetchImpl, resolver);
  }
  return resolver;
}

export async function resolveGitHubAccount(login, {fetchImpl = defaultPublicGitHubFetch, resolver = null, includeRepos = true} = {}) {
  const r = resolver ?? githubAccountResolverFor(fetchImpl);
  if (!r) return {kind: 'unavailable', login};
  return r.resolve(login, {includeRepos});
}

function renderOrgQueuesPage(p, {isGitBillsHost}) {
  const gitBills = isGitBillsHost === true;
  const brand = brandOf(gitBills);
  const title = `${p.login} ${MIDDOT} Organization PR Queues | ${brand}`;
  const description = `Live zero-checkout pull request queue triage across ${p.login}'s active public GitHub repositories.`;
  const ogImage = `${p.origin}/og/gitbills.png`;
  const rows = p.repositories.map(r => {
    const meta = [r.language || null, r.stargazers_count > 0 ? `${r.stargazers_count.toLocaleString('en-US')} stars` : null,
      r.pushed_at ? `pushed ${r.pushed_at}` : null].filter(Boolean).join(DOT);
    return `<li class="badge"><span class="label"><a href="${esc(r.triage_path)}">${esc(r.full_name)}</a></span>`
      + `<span class="small">${r.description ? `${esc(r.description)}<br>` : ''}${esc(meta || 'Public repository')}</span>`
      + `<span class="small"><a href="${esc(r.triage_path)}">Triage open PRs &rarr;</a>${DOT}<a href="${esc(r.policy_path)}">AGENTS.md policy</a>${DOT}<a href="${esc(r.github_url)}" rel="noopener noreferrer">GitHub</a></span></li>`;
  }).join('\n');
  const list = p.repositories.length
    ? `<ul class="badges">\n${rows}\n</ul>`
    : '<p class="small">No active public repositories were returned by GitHub just now. Enter any <code>owner/repo</code> directly on <a href="/triage">PR Queue Triage</a>.</p>';
  const main = `<article class="bill-card" aria-labelledby="org-queues-title">
<header class="bill-head">
<p class="eyebrow">GitHub Organization ${MIDDOT} Replace &quot;hub&quot; with &quot;bills&quot; in any GitHub URL</p>
<h1 id="org-queues-title">@${esc(p.login)}${p.name && p.name.toLowerCase() !== p.login.toLowerCase() ? ` (${esc(p.name)})` : ''}: Organization PR Queues</h1>
<p class="lede">${p.description ? `${esc(p.description)} ` : ''}Pick any public repository below to triage its newest open pull requests live with zero checkout.</p>
<p class="small"><a href="${esc(p.github_url)}" rel="noopener noreferrer">github.com/${esc(p.login)}</a>${p.public_repos !== null ? `${DOT}${p.public_repos} public repositories` : ''}</p>
</header>
<section aria-labelledby="org-repos-head">
<h2 id="org-repos-head">Active public repositories</h2>
${list}
</section>
<section aria-labelledby="org-next-head">
<h2 id="org-next-head">Org-wide zero-YAML PR checks</h2>
<p class="cta"><a class="btn primary" href="/app">Install GitBills App (Free for OSS)</a> <a class="btn" href="/triage">Triage any repo</a></p>
</section>
</article>`;
  return keepCodeWhole(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(PR_RECEIPT_CSP)}">
<meta name="referrer" content="no-referrer">
<title>${esc(title)}</title>
<meta name="description" content="${esc(description)}">
<link rel="canonical" href="${esc(p.canonical_url)}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${brand}">
<meta property="og:url" content="${esc(p.canonical_url)}">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:image" content="${esc(ogImage)}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@gitbills">
<meta name="twitter:creator" content="@Fitz_Doud">
<meta name="twitter:title" content="${esc(title)}">
<meta name="twitter:description" content="${esc(description)}">
<meta name="twitter:image" content="${esc(ogImage)}">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${nav(gitBills)}</nav></header>
<main id="main" class="bill">
${main}
</main>
<footer class="foot"><p>${ORG_QUEUES_PROTOCOL}${DOT}<a href="${esc(p.json_url)}">Data as JSON</a>${DOT}<a href="/triage">PR Queue Triage</a>${DOT}<a href="/app">Install hub</a></p></footer>
</body>
</html>`);
}

export function createUrlSwapAccountResponse(input, query, {account = null, origin, isGitBillsHost = true} = {}) {
  const gitBills = isGitBillsHost === true;
  const json = asksForJson(query);
  const q = parseSwapQuery(query, {allowLimit: false});
  const login = plain(input) && typeof input.login === 'string' && ACCOUNT_LOGIN_RE.test(input.login) && !RESERVED.has(input.login.toLowerCase())
    ? input.login : null;
  if (!q || !login) return invalidAnswer({isGitBillsHost: gitBills, json, kind: 'account', code: q ? 'invalid_account_url' : 'invalid_query'});
  const prefixed = input.prefixed === true || !gitBills;
  const prefix = prefixed ? '/gitbills' : '';
  if (account && account.kind === 'not_found') {
    const message = `Public GitHub account @${login} was not found.`;
    if (json) return {status: 404, headers: {...PR_RECEIPT_JSON_HEADERS, 'Cache-Control': NO_STORE}, body: safeJson({error: 'account_not_found', message}), payload: null};
    const main = `<article class="bill-card" aria-labelledby="account-missing-title">
<h1 id="account-missing-title">GitHub account not found</h1>
<p class="lede">${esc(message)}</p>
<p class="cta"><a class="btn primary" href="${prefix}/contributors">Look up a contributor</a> <a class="btn" href="/triage">Triage a repository</a></p>
</article>`;
    return {status: 404, headers: {...PR_RECEIPT_HEADERS, 'Cache-Control': NO_STORE},
      body: pageShell({title: `Account not found ${MIDDOT} ${brandOf(gitBills)}`, robots: true, isGitBillsHost: gitBills, main}), payload: null};
  }
  if (account && account.kind === 'org') {
    const site = siteOrigin(origin, gitBills);
    const canonicalLogin = account.login || login;
    const accountPath = `${prefix}/${canonicalLogin}`;
    const repos = (Array.isArray(account.repos) ? account.repos : []).map(r => ({
      name: r.name,
      full_name: r.full_name,
      description: r.description,
      language: r.language,
      stargazers_count: r.stargazers_count,
      open_issues_count: r.open_issues_count,
      pushed_at: r.pushed_at,
      triage_path: `${prefix}/${r.full_name}`,
      triage_url: `${site}${prefix}/${r.full_name}`,
      policy_path: `${prefix}/policy/${r.full_name}`,
      github_url: `https://github.com/${r.full_name}`,
    }));
    const payload = {
      protocol: ORG_QUEUES_PROTOCOL,
      account_type: 'Organization',
      login: canonicalLogin,
      name: account.name || null,
      description: account.description || null,
      public_repos: account.public_repos ?? null,
      github_url: `https://github.com/${canonicalLogin}`,
      canonical_url: `${site}${accountPath}`,
      json_url: `${site}${accountPath}?format=json`,
      repositories: repos,
      persisted: false,
    };
    if (json) return {status: 200, headers: PR_RECEIPT_JSON_HEADERS, body: safeJson(payload), payload};
    return {status: 200, headers: PR_RECEIPT_HEADERS, body: renderOrgQueuesPage(payload, {isGitBillsHost: gitBills}), payload};
  }
  const targetLogin = account && typeof account.login === 'string' && ACCOUNT_LOGIN_RE.test(account.login) ? account.login : login;
  const location = `${prefix}/contributors/${encodeURIComponent(targetLogin)}${q.format === 'json' ? '?format=json' : ''}`;
  return {status: 302, headers: {...SWAP_REDIRECT_HEADERS, Location: location}, body: '', payload: null, location};
}
