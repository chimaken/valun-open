// POST /pilot/v1/gitbills/github-webhook (gitbills-github-webhook/1): the zero-YAML GitBills PR gate. A repository that
// installs the GitBills GitHub App, or adds a plain repository webhook pointed here, gets the gate the fitzss/valun-open
// Action runs from a workflow file (mode unified-gate), with no .github/workflows file at all:
//   - Every delivery is authenticated before anything else: X-Hub-Signature-256 is an HMAC-SHA256 of the exact wire
//     bytes (at most 256 KiB, never decoded or reserialized first), compared in constant time. A delivery id, or the
//     same signed body under another id, seen in the last 10 minutes is answered 200 duplicate_delivery and never runs
//     twice (a bounded LRU of 4,096 entries). A delivery that fails is forgotten again, so GitHub's redelivery runs.
//   - pull_request opened, synchronize, reopened and edited: the pull request's unified diff and current metadata are
//     read from https://api.github.com only (redirects refused, 8 s timeouts, 256 KiB of diff), the base repository's
//     VOUCHED.td from its default branch (never the PR head), and valun-gate/1 (evaluateUnifiedPrGate, with the
//     returning-contributor and known-bot fast tracks) runs beside the 14 static security rules (runDeepStaticSignals).
//     The head commit is read again after the diff: a pull request that moved meanwhile is left to the newer event.
//   - issue_comment created, with a standalone `/gitbills vouch` or `/valun vouch` line (either prefix, in any case), by a
//     repository OWNER, MEMBER or COLLABORATOR who is neither a bot nor the PR author: a maintainer vouch pinned to the
//     PR's current 40-hex head commit (or to the one it names: `/gitbills vouch <sha>`, refused as head_sha_mismatch once
//     the PR has moved). A vouch passes a clean diff that needs an endorsement or a bond (pass_maintainer_vouch, as the
//     Action decides it); it never overrides slop, a VOUCHED.td denouncement or a high or critical security signal, and
//     any new head commit expires it. Vouches live in memory and, given a pilot store, in its state
//     (gitbills_github_vouches): repository, PR, commit, login and times.
//   - `/gitbills vouch <40-hex sha> --scout` (gitbills-scout-aval/1, lib/pilot/gitbills-standing.mjs): a Scout Aval, a
//     co-signature pinned to that exact head commit and the diff's sha256. It always names the full SHA (a bare `--scout`
//     is scout_vouch_requires_sha), so nobody co-signs a commit they did not name. A non-collaborator (NONE, CONTRIBUTOR,
//     FIRST_TIME_CONTRIBUTOR, FIRST_TIMER) may post one when their standing allows it (verified merges from 2 repository
//     owners, a merged aval or a sponsor line; allowBootstrapScouts lends anyone the starter line) and the 22% circuit
//     breaker has not closed their line: this is read before anything is read from GitHub. An aval is recorded only on a
//     clean pull request that needs an endorsement or a bond (no slop, no denouncement, no high or critical signal, the
//     whole diff read) in a public repository, and is shown in the sticky comment ("Scout Aval recorded by @scout for
//     commit <sha>"). It passes the gate only with allowScoutPass: true; otherwise pass_maintainer_vouch stays the
//     collaborators', and an aval satisfies an AGENTS.md vouch_required only where it passed the gate. A collaborator's
//     --scout is their maintainer vouch and nothing more: no aval is recorded in a repository the scout maintains, so
//     nobody builds standing in their own repositories. A new head commit or diff expires an aval (neutral).
//     W85D, the Day-0 starter line: a scout the store answers scout_no_standing (no line of their own, no sponsor's line;
//     a tripped breaker, a held line or a full one is answered from the store alone) with fewer open avals than the
//     starter line, on a repository the signed payload names public (repository.private === false, never a private or
//     unnamed one), has their public GitHub record read (fetchPublicGitHubStanding: three public searches, kept 10
//     minutes and shared with the passports, against one search budget for every delivery). A record that opens the
//     starter line (qualifiesForGithubRecordStarterLine) lets the aval be recorded on it (basis 'github_public_record'),
//     and the sticky comment says so. githubStanding: false turns the read off; see handleGithubPrGateWebhook. W85-RT: a
//     scout lent only the operator's bootstrap line (allowBootstrapScouts) is read too, as the Day-0 line comes first; and
//     the commenter's numeric GitHub account id (comment.user.id) goes with every --scout, so a breaker tripped for that
//     account closes its lines under a renamed login as well.
//   - `/gitbills reject-slop` (or `/valun reject-slop`), from a repository OWNER, MEMBER or COLLABORATOR who is neither a
//     bot, the pull request's author nor its scout: the pull request's Scout Aval (open, or closed in good faith within 7
//     days) is judged rejected_slop, adverse for the scout's 22% circuit breaker (the signed delivery names everyone; no
//     GitHub read). An author closing their own pull request is never adverse.
//   - pull_request closed: merged in a public repository, the author earns a Portable Merge Receipt pinned to the head
//     commit and the diff's sha256, both read back from GitHub first, and the Scout Aval on that commit settles as merged,
//     only for an outside contributor (author association NONE, CONTRIBUTOR, FIRST_TIME_CONTRIBUTOR or FIRST_TIMER: never
//     an owner, member or collaborator) whose pull request a person other than its author merged (never a bot: a
//     receipt is a maintainer's judgement). Closed unmerged, an open aval closes in good faith (neutral). With nothing to
//     record, closed stays unsupported_action and nothing is read from GitHub.
//   - repository privatized or deleted: every standing record naming the repository is forgotten (purgeRepositoryRecords),
//     so a passport never names a repository that is not public.
//   - `/gitbills work-bill <gbw_ id>`, from the proposer a Reciprocal Work Bill names, on the pull request it names when
//     that pull request is the proposer's own (or a collaborator's): confirms the bill, so it is listed and saved (the
//     signed delivery names the commenter and the pull request's author; nothing is read from GitHub).
//   - AGENTS.md as executable policy (gitbills-agents-policy/1, lib/pilot/gitbills-agents-policy.mjs), with
//     agentsPolicy: true (the network's route sets it): on a public repository the default branch's AGENTS.md is read
//     beside the diff, from raw.githubusercontent.com with no credential (never for a private repository, and kept only
//     while GitHub's own answer names the repository public), through the network's policy cache when the route gives
//     one (agentsPolicyCache: one read per repository and branch per 5 minutes, and when GitHub does not serve the file
//     the last policy read for that repository in the last 24 hours stands). An explicit section (a "Pull requests from
//     agents" heading) is held against the pull request: its author's association and bot account, the author's open
//     pull requests in the repository (one read with the route's credential when max_open_prs_per_author is set; unread,
//     that rule is reported not_evaluated), its changed lines, whether it changes code and tests, the title and body
//     (for a linked issue or a disclosure), and the maintainer vouch or Scout Aval in effect. A violation that blocks
//     (blocked_policy) fails the check; any other (needs_vouch, needs_bond) holds it (neutral, or failure under enforce);
//     either way the pull request does not pass until it meets the rules or a maintainer vouches for the commit, and a
//     maintainer's vouch is then taken on a pull request the gate passes. Every violation is listed in the sticky
//     comment's "AGENTS.md Policy" section and in the answer's agents_policy.
//   - With a GitHub App installation (or a configured repository credential and postBack: true) the result is published
//     as one sticky `<!-- valun-gate -->` PR comment, edited in place, and a `GitBills PR Gate` check run: failure for
//     slop, a denounced author or a high or critical security signal; success for a pass; neutral otherwise (advisory,
//     the default; enforce makes it failure).
// No pull request code is checked out or run, and nothing of the diff is kept. Published text stays clear of the gate's
// forbidden words: names from the pull request that hold one are shown as [omitted], and links keep working.
// Wiring (lib/http.mjs, lib/pilot/http.mjs): read the raw body as for the payment webhooks, then
//   const r = await handleGithubPrGateWebhook({rawBody, headers: req.headers, pilot, origin, ...githubWebhookOptionsFromEnv()});
//   send(res, r.status, r.body);
// Refusals are PilotErrors with the codes of GITHUB_WEBHOOK_ERRORS.
import {createHmac, timingSafeEqual} from 'node:crypto';
import {PilotError} from './core.mjs';
import {createGitHubAppJwt} from './gitbills-github-app.mjs';
import {VOUCHED_TD_PATHS, evaluateUnifiedPrGate, fetchDefaultBranchVouchedTd} from './gate-eval.mjs';
import {auditPrDiff} from './gitbills-audit.mjs';
import {cleanGateOrigin, safeMarkdownInline} from './slop-gate.mjs';
import {runDeepStaticSignals} from './tab-clearing.mjs';
import {
  SCOUT_AVAL_PROTOCOL, UNDERWRITER_CARRY_BPS, STANDING_ERRORS, WORK_BILL_ID_RE, isStandingStore, createStandingStore,
  standingStoreForPilot, flushStandingStore, checkScoutEligibility, recordScoutAval, findOpenScoutAval,
  expireSupersededScoutAvals, resolveScoutAvalOutcome, recordVerifiedMergeReceipt, getScoutAval, confirmWorkBill,
  rejectScoutAvalAsSlop, purgeRepositoryRecords, fetchPublicGitHubStanding, STARTER_VOUCH_LINE, DAY0_COSIGN_BASIS,
  DAY0_COSIGN_MIN_EXTERNAL_MERGES, DAY0_COSIGN_MIN_EXTERNAL_OWNERS, DAY0_COSIGN_MIN_MERGE_BPS, GITHUB_RECORD_WAIT_MS,
} from './gitbills-standing.mjs';
import {defaultPublicGitHubFetch} from './github-public-fetch.mjs';
import {AGENTS_POLICY_PROTOCOL, fetchDefaultBranchAgentsMd, parseAgentsMdPolicy, evaluatePrAgainstAgentsPolicy} from './gitbills-agents-policy.mjs';

export const GITHUB_WEBHOOK_PROTOCOL = 'gitbills-github-webhook/1';
export const GITHUB_WEBHOOK_PATH = '/pilot/v1/gitbills/github-webhook';
export const GITHUB_WEBHOOK_MAX_BYTES = 262_144;
export const GITHUB_API_ORIGIN = 'https://api.github.com';
export const GITHUB_CHECK_RUN_NAME = 'GitBills PR Gate';
export const GITHUB_STICKY_MARKER = '<!-- valun-gate -->';
export const GITHUB_INSTALLATION_PERMISSIONS = Object.freeze({contents: 'read', pull_requests: 'write', checks: 'write'});
export const GITHUB_VOUCH_ASSOCIATIONS = Object.freeze(['OWNER', 'MEMBER', 'COLLABORATOR']);
// Who may post a Scout Aval (`/gitbills vouch <sha> --scout`) without being a collaborator, and whose merged pull request
// earns a Portable Merge Receipt: the repository's outside contributors.
export const GITHUB_SCOUT_ASSOCIATIONS = Object.freeze(['NONE', 'CONTRIBUTOR', 'FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER']);
// The repository events that forget a repository's standing records.
export const GITHUB_REPOSITORY_PURGE_ACTIONS = Object.freeze(['privatized', 'deleted']);
export const GITHUB_PR_ACTIONS = Object.freeze(['opened', 'synchronize', 'reopened', 'edited']);
// Every code this route refuses with (its HTTP status): for the route's error map and docs/PILOT-API.md.
// github_postback_failed is an answer, not a throw: the evaluation ran, a write to GitHub failed for now.
export const GITHUB_WEBHOOK_ERRORS = Object.freeze({
  webhook_unconfigured: 503, too_large: 413, invalid_signature: 401, invalid_field: 400,
  pr_not_found: 404, github_rate_limited: 429, github_fetch_failed: 502, github_postback_failed: 502,
});

const API_VERSION = '2022-11-28';
const USER_AGENT = 'GitBills-PR-Gate';
const JSON_ACCEPT = 'application/vnd.github+json';
const DIFF_ACCEPT = 'application/vnd.github.diff';
const MAX_DIFF_BYTES = 262_144;
const MAX_JSON_BYTES = 1_048_576;
const MAX_COMMENT_PAGE_BYTES = 4_194_304;
const STICKY_PAGES_MAX = 10;
const TEXT_MAX_CHARS = 60_000;
const DELIVERY_CACHE_MAX = 4_096;
const DELIVERY_TTL_MS = 600_000;
const VOUCH_STORE_MAX = 4_096;
const PILOT_VOUCHES = 'gitbills_github_vouches';
const PILOT_VOUCHES_MAX = 2_000;
const TOKEN_CACHE_MAX = 256;
const TOKEN_REFRESH_MS = 300_000;
const VOUCH_COMMENT_MAX_AGE_MS = 600_000;
const CLOCK_SKEW_MS = 300_000;
const DEFAULT_TIMEOUT_MS = 8_000;
// The last AGENTS.md policy read for a repository stands this long when GitHub does not serve the file (F-9).
const POLICY_LAST_GOOD_MS = 86_400_000;
const POLICY_LAST_GOOD_MAX = 1_024;
// W85D: the search budget every delivery's Day-0 record read counts against (the reader's budget of one address: 6
// searches, 2 records, a minute): GitHub sends every delivery, so no commenter spends a budget of their own, and the
// webhook never takes more than that share of the search budget the passports read with.
const DAY0_SEARCH_CLIENT = 'gitbills-webhook';
const DAY0_WAIT_MAX_MS = 60_000;

const SIGNATURE_RE = /^sha256=[0-9a-fA-F]{64}$/;
const DELIVERY_RE = /^[A-Za-z0-9_-]{1,128}$/;
const EVENT_RE = /^[a-z_]{1,64}$/;
const SHA40_RE = /^[0-9a-f]{40}$/i;
const REPO_RE = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})$/;
const LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}(?:\[bot\])?$/;
const APP_ID_RE = /^[1-9][0-9]{0,18}$/;
const CREDENTIAL_RE = /^[\x21-\x7e]{1,1024}$/;
// One standalone line: `/gitbills vouch` or `/valun vouch` (either prefix, in any case), optionally followed by a full
// commit SHA or (as the Action allows) an @handle, with `--scout` (a Scout Aval: a full SHA only) before or after it;
// `/gitbills unvouch` or `/gitbills vouch revoke` drops an active vouch; `/gitbills reject-slop` judges the pull request's
// Scout Aval as slop; `/gitbills work-bill <gbw_ id>` confirms a work bill. Indented (>= 4 spaces) or HTML-commented
// lines never match.
const UNVOUCH_LINE_RE = /^ {0,3}\/(gitbills|valun)[ \t]+(?:unvouch|vouch[ \t]+revoke)[ \t]*$/i;
const REJECT_SLOP_LINE_RE = /^ {0,3}\/(gitbills|valun)[ \t]+reject-slop[ \t]*$/i;
const VOUCH_LINE_RE = /^ {0,3}\/(gitbills|valun)[ \t]+vouch(?:[ \t]+(--scout))?(?:[ \t]+(@[A-Za-z0-9][A-Za-z0-9_-]{0,38}|[0-9a-f]{7,40}))?(?:[ \t]+(--scout))?[ \t]*$/i;
const WORK_BILL_LINE_RE = /^ {0,3}\/(gitbills|valun)[ \t]+work-bill[ \t]+(gbw_[0-9a-f]{16})[ \t]*$/i;
const FENCE_RE = /^ {0,3}(`{3,}|~{3,})/;
// The gate's forbidden words (test FORBIDDEN_RE): GitBills' published text never carries one.
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const FORBIDDEN_ALL = new RegExp(FORBIDDEN_RE.source, 'gi');
const VOUCH_LIST_FILES = new Set(VOUCHED_TD_PATHS);
const VOUCH_ASSOCIATIONS = new Set(GITHUB_VOUCH_ASSOCIATIONS);
const SCOUT_ASSOCIATIONS = new Set(GITHUB_SCOUT_ASSOCIATIONS);
const PR_ACTIONS = new Set(GITHUB_PR_ACTIONS);
// Scout Avals without a pilot store or a standingStore option: in memory, like the vouches.
const DEFAULT_STANDING = createStandingStore();

const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const fail = (code, message, status = 400, extra = {}) => { throw new PilotError(code, message, status, extra); };
const bad = message => fail('invalid_field', message, 400);
const unconfigured = message => fail('webhook_unconfigured', message, 503);
const respond = (status, body) => ({status, body});
const prKey = (repo, number) => `${repo}#${number}`;
const repoPath = target => `/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.name)}`;
const iso = ms => new Date(ms).toISOString();

// ------------------------------------------------------------------------------------------------ replay defense
/** A bounded LRU of recently accepted deliveries (by X-GitHub-Delivery id and by signature, so a captured body sent
 * again under a new id is caught as well), each remembered `ttlMs` from when it was first accepted. */
export function createGithubDeliveryCache({max = DELIVERY_CACHE_MAX, ttlMs = DELIVERY_TTL_MS} = {}) {
  if (!Number.isSafeInteger(max) || max < 1 || !Number.isSafeInteger(ttlMs) || ttlMs < 1)
    bad('delivery cache max and ttlMs must be positive integers');
  const ids = new Map(), bodies = new Map();
  const seen = (map, key, now) => {
    const at = map.get(key);
    if (at === undefined) return false;
    map.delete(key);
    if (now - at >= ttlMs) return false;
    map.set(key, at);   // most recently used last; still expires ttlMs after it was first accepted
    return true;
  };
  const trim = (map, now) => {
    for (const [key, at] of map) { if (now - at < ttlMs) break; map.delete(key); }
    while (map.size > max) map.delete(map.keys().next().value);
  };
  return {
    /** true: first acceptance, now recorded; false: a duplicate within ttlMs. */
    claim(deliveryId, bodyKey, now = Date.now()) {
      const dupId = seen(ids, deliveryId, now), dupBody = seen(bodies, bodyKey, now);
      if (dupId || dupBody) return false;
      ids.set(deliveryId, now); bodies.set(bodyKey, now);
      trim(ids, now); trim(bodies, now);
      return true;
    },
    release(deliveryId, bodyKey) { ids.delete(deliveryId); bodies.delete(bodyKey); },
    get size() { return ids.size; },
  };
}
const DEFAULT_DELIVERIES = createGithubDeliveryCache();

function webhookKey(secret) {
  if (typeof secret === 'string' && secret.length > 0) return secret;
  if (secret instanceof Uint8Array && secret.byteLength > 0) return Buffer.from(secret.buffer, secret.byteOffset, secret.byteLength);
  return unconfigured('The GitHub webhook secret is not configured.');
}

function webhookBytes(rawBody) {
  if (!(rawBody instanceof Uint8Array)) bad('The webhook body must be the raw request bytes.');
  if (rawBody.byteLength > GITHUB_WEBHOOK_MAX_BYTES) fail('too_large', `The webhook body exceeds ${GITHUB_WEBHOOK_MAX_BYTES} bytes.`, 413);
  return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
}

/**
 * Authenticates one delivery: X-Hub-Signature-256 (`sha256=` and 64 hex) must be the HMAC-SHA256 of the exact raw bytes
 * under `secret`, compared with timingSafeEqual. Refuses: no secret (503 webhook_unconfigured), a body over 256 KiB
 * (413 too_large), a missing, malformed or wrong signature (401 invalid_signature). With `deliveries` (a
 * createGithubDeliveryCache) it then needs `deliveryId` (400 invalid_field otherwise) and records it: a repeat within
 * 10 minutes comes back as {duplicate_delivery: true}. Returns {verified, duplicate_delivery, delivery_id, signature}.
 */
export function verifyGithubAppWebhookSignature(rawBody, signatureHeader, secret, {deliveryId, deliveries = null, now = Date.now()} = {}) {
  const key = webhookKey(secret);
  const bytes = webhookBytes(rawBody);
  if (typeof signatureHeader !== 'string' || signatureHeader.length !== 71 || !SIGNATURE_RE.test(signatureHeader))
    fail('invalid_signature', 'X-Hub-Signature-256 is missing or malformed.', 401);
  const expected = createHmac('sha256', key).update(bytes).digest();
  const supplied = Buffer.from(signatureHeader.slice(7), 'hex');
  if (supplied.byteLength !== expected.byteLength || !timingSafeEqual(supplied, expected))
    fail('invalid_signature', 'X-Hub-Signature-256 does not match this body.', 401);
  const signature = expected.toString('hex');
  if (!deliveries) return {verified: true, duplicate_delivery: false, delivery_id: deliveryId ?? null, signature};
  if (typeof deliveryId !== 'string' || !DELIVERY_RE.test(deliveryId)) bad('X-GitHub-Delivery must be a delivery id.');
  const fresh = deliveries.claim(deliveryId, signature, now);
  return {verified: true, duplicate_delivery: !fresh, delivery_id: deliveryId, signature};
}

// ------------------------------------------------------------------------------------------------ GitHub App access
/** RS256 GitHub App JWT (iat 60 s back, exp 9 minutes ahead: createGitHubAppJwt's claims), node:crypto only.
 * Unusable credentials are a server configuration problem: 503 webhook_unconfigured. */
export function mintGithubAppJwt({appId, privateKeyPem, nowSec = Math.floor(Date.now() / 1000)} = {}) {
  try {
    return createGitHubAppJwt({appId, privateKeyPem, nowSec});
  } catch {
    return unconfigured('The GitHub App id or private key is not usable (an RSA key of at least 2048 bits).');
  }
}

async function readBounded(res, maxBytes) {
  const body = res.body;
  if (!body) return {text: '', bytes: 0, truncated: false};
  if (typeof body.getReader !== 'function') throw new TypeError('unreadable response body');
  const reader = body.getReader(), chunks = [];
  let size = 0, truncated = false, done = false;
  try {
    while (!done) {
      const step = await reader.read();
      if (step.done) { done = true; break; }
      const value = step.value;
      if (!(value instanceof Uint8Array)) throw new TypeError('unexpected response chunk');
      const chunk = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
      if (size + chunk.byteLength > maxBytes) {
        chunks.push(chunk.subarray(0, maxBytes - size));
        size = maxBytes; truncated = true;
        break;
      }
      chunks.push(chunk); size += chunk.byteLength;
    }
  } finally {
    if (!done) { try { await reader.cancel(); } catch { /* the bytes read so far stand */ } }
    reader.releaseLock();
  }
  return {text: Buffer.concat(chunks, size).toString('utf8'), bytes: size, truncated};
}

async function discard(res) {
  try { await res?.body?.cancel?.(); } catch { /* nothing to release */ }
}

const transientStatus = res => res.status === 429 || res.status >= 500
  || (res.status === 403 && (res.headers?.get?.('x-ratelimit-remaining') === '0' || res.headers?.get?.('retry-after') != null));

/**
 * POST https://api.github.com/app/installations/{installationId}/access_tokens with a fresh App JWT, asking for
 * `permissions` (contents read, pull requests and checks write) and, given `repositoryIds`, for those repositories only.
 * Redirects refused, 8 s timeout. Returns {token, expires_at, permissions}; refuses with 502 github_fetch_failed (extra
 * github_status: GitHub's HTTP status) and never puts GitHub's answer text or the credential in an error.
 */
export async function exchangeInstallationToken({appId, privateKeyPem, installationId, repositoryIds,
  permissions = GITHUB_INSTALLATION_PERMISSIONS, fetchImpl = globalThis.fetch, now = Date.now(), timeoutMs = DEFAULT_TIMEOUT_MS} = {}) {
  if (!Number.isSafeInteger(installationId) || installationId < 1) bad('installation.id must be a positive integer.');
  if (!plain(permissions) || !Object.values(permissions).every(v => v === 'read' || v === 'write'))
    unconfigured('Installation permissions must map names to read or write.');
  if (repositoryIds !== undefined && (!Array.isArray(repositoryIds) || repositoryIds.length < 1 || repositoryIds.length > 500
      || !repositoryIds.every(id => Number.isSafeInteger(id) && id > 0)))
    bad('repository ids must be positive integers.');
  if (typeof fetchImpl !== 'function') unconfigured('No fetch implementation is available.');
  const jwt = mintGithubAppJwt({appId, privateKeyPem, nowSec: Math.floor(now / 1000)});
  const request = {permissions: {...permissions}, ...(repositoryIds ? {repository_ids: [...repositoryIds]} : {})};
  let res;
  try {
    res = await fetchImpl(`${GITHUB_API_ORIGIN}/app/installations/${installationId}/access_tokens`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs), body: JSON.stringify(request),
      headers: {Accept: JSON_ACCEPT, Authorization: `Bearer ${jwt}`, 'Content-Type': 'application/json',
        'User-Agent': USER_AGENT, 'X-GitHub-Api-Version': API_VERSION},
    });
  } catch {
    return fail('github_fetch_failed', 'GitHub did not answer the installation access request.', 502);
  }
  if (!res || typeof res.status !== 'number')
    return fail('github_fetch_failed', 'GitHub did not answer the installation access request.', 502);
  if (res.status !== 201) {
    await discard(res);
    return fail('github_fetch_failed', `GitHub refused the installation access request (HTTP ${res.status}).`, 502, {github_status: res.status});
  }
  let granted;
  try {
    const read = await readBounded(res, 65_536);
    granted = read.truncated ? null : JSON.parse(read.text);
  } catch { granted = null; }
  if (!plain(granted) || typeof granted.token !== 'string' || !CREDENTIAL_RE.test(granted.token)
      || typeof granted.expires_at !== 'string' || !Number.isFinite(Date.parse(granted.expires_at)))
    return fail('github_fetch_failed', 'GitHub answered the installation access request with an unusable grant.', 502, {github_status: 201});
  return {token: granted.token, expires_at: granted.expires_at, permissions: plain(granted.permissions) ? {...granted.permissions} : null};
}
const DEFAULT_TOKENS = new Map();

async function installationAccess(run, installationId, repositoryId) {
  const cacheKey = `${run.appId}:${installationId}:${repositoryId ?? '*'}`;
  const cached = run.tokens.get(cacheKey);
  if (cached && cached.expiresMs - run.nowMs > TOKEN_REFRESH_MS) return cached;
  const ask = permissions => exchangeInstallationToken({appId: run.appId, privateKeyPem: run.privateKeyPem, installationId,
    repositoryIds: repositoryId ? [repositoryId] : undefined, permissions, fetchImpl: run.fetchImpl, now: run.nowMs, timeoutMs: run.timeoutMs});
  let granted, contents = true;
  try {
    granted = await ask(GITHUB_INSTALLATION_PERMISSIONS);
  } catch (error) {
    // 422: an installation that never granted contents read (an App made before it asked for it). Without it the
    // VOUCHED.td list is read with no credential: public repositories only.
    if (error?.extra?.github_status !== 422) throw error;
    const {contents: _contents, ...rest} = GITHUB_INSTALLATION_PERMISSIONS;
    granted = await ask(rest);
    contents = false;
  }
  const entry = {token: granted.token, expiresMs: Date.parse(granted.expires_at), contents};
  run.tokens.delete(cacheKey);
  run.tokens.set(cacheKey, entry);
  while (run.tokens.size > TOKEN_CACHE_MAX) run.tokens.delete(run.tokens.keys().next().value);
  return entry;
}

// Requests to the pinned API origin only: paths are built from validated parts, redirects are errors, and every call
// has its own timeout. Answers {status, ok, transient, text, truncated}; never throws for a GitHub answer.
function githubClient({fetchImpl, token, timeoutMs}) {
  return async (method, path, {accept = JSON_ACCEPT, json, maxBytes = MAX_JSON_BYTES, truncate = false} = {}) => {
    if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')) throw new TypeError('GitHub API paths are absolute');
    const url = new URL(path, GITHUB_API_ORIGIN);
    if (url.origin !== GITHUB_API_ORIGIN) throw new TypeError('GitHub API calls stay on api.github.com');
    const headers = {Accept: accept, 'User-Agent': USER_AGENT, 'X-GitHub-Api-Version': API_VERSION};
    if (token) headers.Authorization = `Bearer ${token}`;
    if (json !== undefined) headers['Content-Type'] = 'application/json';
    let res;
    try {
      res = await fetchImpl(url.href, {method, headers, redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
        ...(json === undefined ? {} : {body: JSON.stringify(json)})});
    } catch {
      return {status: 0, ok: false, transient: true};
    }
    if (!res || typeof res.status !== 'number') return {status: 0, ok: false, transient: true};
    if (res.status < 200 || res.status > 299) {
      const transient = transientStatus(res);
      await discard(res);
      return {status: res.status, ok: false, transient};
    }
    try {
      const read = await readBounded(res, maxBytes);
      if (read.truncated && !truncate) return {status: res.status, ok: false, transient: false};
      return {status: res.status, ok: true, transient: false, text: read.text, truncated: read.truncated};
    } catch {
      return {status: res.status, ok: false, transient: true};
    }
  };
}

function readFailure(r) {
  if (r.status === 404) fail('pr_not_found', 'GitHub has no such pull request for this webhook.', 404);
  if (r.status === 429 || (r.status === 403 && r.transient))
    fail('github_rate_limited', 'GitHub is rate limiting this webhook; redeliver the event later.', 429);
  fail('github_fetch_failed', 'GitHub could not return this pull request.', 502, r.status ? {github_status: r.status} : {});
}

// ------------------------------------------------------------------------------------------------ vouch records
/** The in-memory side of the vouch records: a bounded LRU keyed `owner/repo#number`, one record per pull request. */
export function createGithubVouchStore({max = VOUCH_STORE_MAX} = {}) {
  if (!Number.isSafeInteger(max) || max < 1) bad('vouch store max must be a positive integer');
  const records = new Map();
  return {
    get(key) {
      const record = records.get(key);
      if (!record) return null;
      records.delete(key); records.set(key, record);
      return {...record};
    },
    set(key, record) {
      records.delete(key); records.set(key, {...record});
      while (records.size > max) records.delete(records.keys().next().value);
    },
    delete(key) { return records.delete(key); },
    get size() { return records.size; },
  };
}
const DEFAULT_VOUCHES = createGithubVouchStore();
const PUBLISHED_HEADS_BY_STORE = new WeakMap();
const VOUCH_DIFF_SHAS_BY_STORE = new WeakMap();
const USED_COMMENTS_BY_STORE = new WeakMap();
function storeAuxMap(wm, store) {
  let m = wm.get(store);
  if (!m) { m = new Map(); wm.set(store, m); }
  return m;
}
function boundedSet(map, key, val, max = 4_096) {
  if (map.has(key)) map.delete(key);
  map.set(key, val);
  if (map.size > max) map.delete(map.keys().next().value);
}

const vouchRecord = value => plain(value) && typeof value.key === 'string' && typeof value.head_sha === 'string'
  && SHA40_RE.test(value.head_sha) && typeof value.by === 'string' && LOGIN_RE.test(value.by);
const pilotStore = pilot => (pilot && plain(pilot.s) && typeof pilot.save === 'function' ? pilot : null);

// One synchronous save of the pilot state, under its lock when it has one; state restored if the save fails.
async function writePilotVouches(pilot, change) {
  const write = () => {
    const state = pilot.s, had = Object.hasOwn(state, PILOT_VOUCHES), previous = state[PILOT_VOUCHES];
    const list = Array.isArray(previous) ? previous.filter(vouchRecord) : [];
    const next = change(list);
    if (!next) return true;
    state[PILOT_VOUCHES] = next;
    try { pilot.save(); }
    catch (error) {
      if (had) state[PILOT_VOUCHES] = previous; else delete state[PILOT_VOUCHES];
      throw error;
    }
    return true;
  };
  try {
    if (typeof pilot.serial === 'function' && !(typeof pilot.holdsLock === 'function' && pilot.holdsLock()))
      return await pilot.serial(async () => write());
    return write();
  } catch {
    return false;   // the vouch still holds in memory; it is just not saved
  }
}

async function loadVouch(run, key) {
  const remembered = run.vouches.get(key);
  if (remembered) return remembered;
  const pilot = pilotStore(run.pilot);
  const list = pilot && Array.isArray(pilot.s[PILOT_VOUCHES]) ? pilot.s[PILOT_VOUCHES] : [];
  const saved = list.find(r => vouchRecord(r) && r.key === key);
  if (!saved) return null;
  run.vouches.set(key, saved);
  return {...saved};
}

async function saveVouch(run, record) {
  run.vouches.set(record.key, record);
  const pilot = pilotStore(run.pilot);
  if (!pilot) return false;
  return writePilotVouches(pilot, list => [...list.filter(r => r.key !== record.key), {...record}].slice(-PILOT_VOUCHES_MAX));
}

async function dropVouch(run, key) {
  run.vouches.delete(key);
  const pilot = pilotStore(run.pilot);
  if (pilot) await writePilotVouches(pilot, list => (list.some(r => r.key === key) ? list.filter(r => r.key !== key) : null));
}

// One pull request at a time: its events run in arrival order, so the sticky comment is created once and the last
// event's result is the one that stays.
const PR_LOCKS = new Map();
function withPrLock(key, fn) {
  const before = PR_LOCKS.get(key) ?? Promise.resolve();
  const run = before.then(fn);
  const settled = run.then(() => {}, () => {});
  PR_LOCKS.set(key, settled);
  settled.then(() => { if (PR_LOCKS.get(key) === settled) PR_LOCKS.delete(key); });
  return run;
}

// ------------------------------------------------------------------------------------------------ payload parsing
function parsePayload(bytes) {
  let value;
  try { value = JSON.parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes)); }
  catch { return bad('The webhook body must be UTF-8 JSON.'); }
  if (!plain(value)) bad('The webhook body must be a JSON object.');
  return value;
}

function readHeader(headers, name) {
  if (!headers || typeof headers !== 'object') return undefined;
  if (typeof headers.get === 'function') {
    const value = headers.get(name);
    return value === null ? undefined : value;
  }
  if (Object.hasOwn(headers, name)) return headers[name];
  const found = Object.keys(headers).find(key => key.toLowerCase() === name);
  return found === undefined ? undefined : headers[found];
}

function repositoryTarget(repository) {
  if (!plain(repository)) bad('repository must be an object.');
  const match = typeof repository.full_name === 'string' ? REPO_RE.exec(repository.full_name) : null;
  if (!match || [match[1], match[2]].some(part => part === '.' || part === '..')) bad('repository.full_name must be owner/repo.');
  return {
    owner: match[1], name: match[2], repo: repository.full_name.toLowerCase(),
    id: Number.isSafeInteger(repository.id) && repository.id > 0 ? repository.id : null,
    isPrivate: repository.private === true || (repository.visibility !== undefined && repository.visibility !== 'public'),
  };
}

// The facts the gate needs, from a webhook payload (malformed: 400) or from GitHub's API (malformed: 502).
function pullRequestFacts(pr, fromPayload) {
  const refuse = message => (fromPayload ? bad(message)
    : fail('github_fetch_failed', 'GitHub returned invalid pull request metadata.', 502));
  if (!plain(pr)) refuse('pull_request must be an object.');
  if (!Number.isSafeInteger(pr.number) || pr.number < 1) refuse('pull_request.number must be a positive integer.');
  const head = plain(pr.head) ? pr.head : {};
  if (typeof head.sha !== 'string' || !SHA40_RE.test(head.sha)) refuse('pull_request.head.sha must be a 40-character commit SHA.');
  const user = plain(pr.user) ? pr.user : {};
  if (typeof user.login !== 'string' || !LOGIN_RE.test(user.login)) refuse('pull_request.user.login must be a GitHub login.');
  const baseRepo = plain(pr.base) && plain(pr.base.repo) ? pr.base.repo : {};
  return {
    number: pr.number,
    headSha: head.sha.toLowerCase(),
    state: typeof pr.state === 'string' ? pr.state : 'unknown',
    login: user.login,
    isBot: user.type === 'Bot',
    association: typeof pr.author_association === 'string' ? pr.author_association.trim().toUpperCase() : 'NONE',
    title: typeof pr.title === 'string' ? pr.title : '',
    body: typeof pr.body === 'string' ? pr.body : '',
    createdAt: typeof pr.created_at === 'string' ? pr.created_at : undefined,
    defaultBranch: typeof baseRepo.default_branch === 'string' ? baseRepo.default_branch : null,
    isPrivate: baseRepo.private === true || (baseRepo.visibility !== undefined && baseRepo.visibility !== 'public'),
    merged: pr.merged === true,
    mergedBy: plain(pr.merged_by) && typeof pr.merged_by.login === 'string' ? pr.merged_by.login : null,
    mergedByIsBot: plain(pr.merged_by) && (pr.merged_by.type === 'Bot'
      || (typeof pr.merged_by.login === 'string' && /\[bot\]$/i.test(pr.merged_by.login))),
    mergedAt: typeof pr.merged_at === 'string' ? pr.merged_at : null,
  };
}

// The lines of a comment a command may stand on: outside fenced code and HTML comments, and not indented as code.
function* commandLines(body) {
  if (typeof body !== 'string' || !body) return;
  const stripped = body.slice(0, 65_536).replace(/<!--[\s\S]*?(?:-->|$)/g, '\n');
  let fence = null;
  for (const raw of stripped.split('\n')) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (/^(?: {4,}|\t)/.test(line) && fence === null) continue;
    const opener = FENCE_RE.exec(line);
    if (opener) {
      const ch = opener[1][0], len = opener[1].length;
      if (fence === null) fence = {ch, len};
      else if (ch === fence.ch && len >= fence.len && /^ {0,3}(?:`{3,}|~{3,})[ \t]*$/.test(line)) fence = null;
      continue;
    }
    if (fence !== null) continue;
    yield line;
  }
}

// A command's own keys, as Wave 75 shaped them, with `brand` and (when it is not a key already) `scout` readable but
// not enumerable: {sha: null} stays exactly {sha: null} to deepEqual, JSON and spreading.
function commandOf(fields, brand, scout) {
  const out = {...fields};
  Object.defineProperty(out, 'brand', {value: brand.toLowerCase(), enumerable: false});
  if (!Object.hasOwn(out, 'scout')) Object.defineProperty(out, 'scout', {value: scout, enumerable: false});
  return out;
}

/**
 * The vouch command of a comment: the first line that is only `/gitbills vouch` or `/valun vouch` (either prefix, any
 * case), outside fenced code (a quoted `> /gitbills vouch` is no command either).
 *   {sha: null}                         pins the PR's current head (also for an @handle argument);
 *   {sha}                               the full commit SHA it names;
 *   {sha, scout: true}                  a Scout Aval (`--scout`, before or after the SHA) on that commit;
 *   {unvouch: true}                     `unvouch` or `vouch revoke`;
 *   {reject_slop: true}                 `reject-slop`: a maintainer judges the pull request's Scout Aval as slop;
 *   {invalid: 'vouch_sha_not_full'}     a shortened SHA, which is never matched by prefix;
 *   {invalid: 'scout_vouch_requires_sha'}  `--scout` without a full 40-hex SHA: a scout always names the commit.
 * Every result also reads `brand` ('gitbills' | 'valun') and `scout` (true for any `--scout` line), as properties that
 * are not enumerable, so the shapes above hold to the byte. null: no command (`--scout` twice is none either).
 */
export function parseVouchCommand(body) {
  for (const line of commandLines(body)) {
    const unvouch = UNVOUCH_LINE_RE.exec(line);
    if (unvouch) return commandOf({unvouch: true}, unvouch[1], false);
    const reject = REJECT_SLOP_LINE_RE.exec(line);
    if (reject) return commandOf({reject_slop: true}, reject[1], false);
    const match = VOUCH_LINE_RE.exec(line);
    if (!match) continue;
    const [, brand, scoutBefore, arg, scoutAfter] = match;
    if (scoutBefore && scoutAfter) return null;
    const scout = Boolean(scoutBefore || scoutAfter);
    if (arg !== undefined && SHA40_RE.test(arg)) return commandOf(scout ? {sha: arg.toLowerCase(), scout: true} : {sha: arg.toLowerCase()}, brand, scout);
    if (scout) return commandOf({invalid: 'scout_vouch_requires_sha'}, brand, true);
    if (arg === undefined || arg.startsWith('@')) return commandOf({sha: null}, brand, false);
    if (/^[0-9a-f]{7,39}$/i.test(arg)) return commandOf({invalid: 'vouch_sha_not_full'}, brand, false);
    return null;
  }
  return null;
}

/** The `/gitbills work-bill <gbw_ id>` (or `/valun work-bill`) line of a comment: {billId, brand}, or null. */
export function parseWorkBillCommand(body) {
  for (const line of commandLines(body)) {
    const match = WORK_BILL_LINE_RE.exec(line);
    if (!match) continue;
    const billId = match[2].toLowerCase();
    return WORK_BILL_ID_RE.test(billId) ? {billId, brand: match[1].toLowerCase()} : null;
  }
  return null;
}

// ------------------------------------------------------------------------------------------------ evaluation
async function readPullRequest(access, target, number) {
  const r = await access.gh('GET', `${repoPath(target)}/pulls/${number}`, {maxBytes: MAX_JSON_BYTES});
  if (!r.ok) readFailure(r);
  let meta;
  try { meta = JSON.parse(r.text); } catch { return fail('github_fetch_failed', 'GitHub returned invalid pull request metadata.', 502); }
  const facts = pullRequestFacts(meta, false);
  if (facts.number !== number) fail('github_fetch_failed', 'GitHub returned another pull request.', 502);
  return facts;
}

async function readDiff(access, target, number) {
  const r = await access.gh('GET', `${repoPath(target)}/pulls/${number}`, {accept: DIFF_ACCEPT, maxBytes: MAX_DIFF_BYTES, truncate: true});
  if (r.status === 406) return {tooLarge: true};   // past GitHub's own diff limits (files or lines)
  if (!r.ok) readFailure(r);
  return {text: r.text, truncated: r.truncated};
}

// A diff cut at 256 KiB is checked up to its last whole hunk (whole files first), so no hunk is judged half read;
// null when not even one whole hunk fits.
function wholeHunks(text, truncated) {
  if (!truncated) return text;
  const lastFile = text.lastIndexOf('\ndiff --git ');
  const lastHunk = text.lastIndexOf('\n@@ ');
  const firstHunkOfLastFile = text.indexOf('\n@@ ', Math.max(lastFile, 0));
  const cut = firstHunkOfLastFile >= 0 && lastHunk > firstHunkOfLastFile ? lastHunk : lastFile;
  return cut > 0 ? text.slice(0, cut + 1) : null;
}

const DIFF_PATH_RE = /^(?:diff --git a\/(\S+) b\/(\S+)|--- a\/(\S+)|\+\+\+ b\/(\S+))\r?$/;
// W74-RT-15, as the Action rules it: a pull request that edits the VOUCHED.td list never passes on that list.
function touchesVouchList(text, changedPaths) {
  if (Array.isArray(changedPaths) && changedPaths.some(p => VOUCH_LIST_FILES.has(p))) return true;
  for (const line of text.split('\n')) {
    if (!line.startsWith('diff --git ') && !line.startsWith('--- a/') && !line.startsWith('+++ b/')) continue;
    const match = DIFF_PATH_RE.exec(line);
    if (match && match.slice(1).some(p => p !== undefined && VOUCH_LIST_FILES.has(p))) return true;
  }
  return false;
}

// ------------------------------------------------------------------------------------------------ AGENTS.md policy
// One read of the default branch's AGENTS.md of a public repository: {kind: 'policy', policy} (the parsed policy, or
// null for no file), or {kind: 'refused', state} when GitHub did not serve it (its limit, a failure, a timeout, a
// redirect). fetchDefaultBranchAgentsMd reads raw.githubusercontent.com with no credential; a default branch it cannot
// take as one ref (a name with a slash) is read as HEAD, which is that branch there. Never throws.
async function readAgentsPolicyOnce(run, target, refs) {
  for (const ref of refs) {
    let read;
    try {
      read = await fetchDefaultBranchAgentsMd(target.owner, target.name, ref, {fetchImpl: run.fetchImpl, timeoutMs: run.timeoutMs});
    } catch {
      continue;
    }
    if (read?.state === 'found') {
      try { return {kind: 'policy', policy: parseAgentsMdPolicy(read.text, {path: read.path, truncated: read.truncated})}; }
      catch { return {kind: 'policy', policy: null}; }
    }
    if (read?.state === 'absent') return {kind: 'policy', policy: null};
    return {kind: 'refused', state: read?.state === 'limited' ? 'limited' : 'unavailable'};
  }
  return {kind: 'policy', policy: null};
}

// The policy in effect: {policy, read} where read is 'read' (GitHub served the file, or said there is none),
// 'last_known_good' (GitHub did not serve it; the last policy read for this repository within 24 hours stands: F-9) or
// 'unavailable' (not served, and none read before). With run.agentsPolicyCache (the network's createAgentsPolicyCache,
// the one /policy answers from) the outcome is shared by every delivery: a policy for 5 minutes, a refusal for one; the
// keys (webhook:owner/repo@ref) never meet /policy's own. Without it every delivery reads the file and nothing is kept.
const LAST_GOOD_BY_CACHE = new WeakMap();
async function readAgentsPolicy(run, target, defaultBranch) {
  const refs = typeof defaultBranch === 'string' && defaultBranch && defaultBranch !== 'HEAD' ? [defaultBranch, 'HEAD'] : ['HEAD'];
  const cache = run.agentsPolicyCache;
  if (!cache) {
    const once = await readAgentsPolicyOnce(run, target, refs);
    return once.kind === 'policy' ? {policy: once.policy, read: 'read'} : {policy: null, read: 'unavailable'};
  }
  const key = `webhook:${target.repo}@${refs[0]}`;
  let outcome;
  try {
    const entry = cache.peek(key) ?? cache.begin(key, () => readAgentsPolicyOnce(run, target, refs));
    outcome = await entry.promise;
  } catch {
    outcome = {kind: 'refused', state: 'unavailable'};
  }
  const lastGood = storeAuxMap(LAST_GOOD_BY_CACHE, cache);
  if (outcome?.kind === 'policy') {
    boundedSet(lastGood, target.repo, {policy: outcome.policy, at: run.nowMs}, POLICY_LAST_GOOD_MAX);
    return {policy: outcome.policy, read: 'read'};
  }
  const kept = lastGood.get(target.repo);
  if (kept && run.nowMs >= kept.at && run.nowMs - kept.at < POLICY_LAST_GOOD_MS) return {policy: kept.policy, read: 'last_known_good'};
  return {policy: null, read: 'unavailable'};
}

// The author's open pull requests in the repository, this one included (F-7): one read of GitHub's first 100, with the
// route's own credential, counted by login; null when GitHub does not answer with a list (the rule is then reported
// not_evaluated, never guessed).
async function countOpenPrsByAuthor(access, target, login) {
  try {
    const r = await access.gh('GET', `${repoPath(target)}/pulls?state=open&per_page=100`, {maxBytes: MAX_COMMENT_PAGE_BYTES});
    if (!r.ok) return null;
    const rows = JSON.parse(r.text);
    if (!Array.isArray(rows)) return null;
    const who = login.toLowerCase();
    return rows.filter(row => plain(row) && plain(row.user) && typeof row.user.login === 'string' && row.user.login.toLowerCase() === who).length;
  } catch {
    return null;
  }
}

// Whether a changed path is a test or a code file, by the slop gate's own rules (test, tests, __tests__, spec or specs
// as a directory, or a test or spec file name; a code extension that is neither a test nor a type declaration).
const TEST_DIRS = new Set(['test', 'tests', '__tests__', 'spec', 'specs']);
const CODE_FILE_RE = /\.(?:js|mjs|cjs|ts|tsx|jsx|py|rs|go|zig|java|kt|scala|swift|c|cc|cpp|h|hpp|rb|php|cs|lua|ex|exs)$/;
const isTestPath = path => {
  const parts = String(path).toLowerCase().split('/');
  return parts.some(part => TEST_DIRS.has(part)) || /(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_)/.test(parts.at(-1));
};
const isCodePath = path => {
  const low = String(path).toLowerCase();
  return CODE_FILE_RE.test(low) && !low.endsWith('.d.ts') && !isTestPath(low);
};

// One evaluation's facts for evaluatePrAgainstAgentsPolicy, the vouch and the Scout Aval in effect left to the caller.
// The author's open pull requests are the count read beside the policy, or null (not read: that rule is not checked).
function agentsPolicyFacts(outcome) {
  const gate = outcome.gate, pr = outcome.pr;
  const paths = Array.isArray(gate.changed_paths) ? gate.changed_paths : [];
  const count = v => (Number.isSafeInteger(v) && v > 0 ? v : 0);
  return {
    authorAssociation: pr.association, authorIsBot: pr.isBot || /\[bot\]$/i.test(pr.login),
    hasMaintainerVouch: false, hasScoutAval: false,
    openPrsByAuthor: Number.isSafeInteger(outcome.openPrsByAuthor) && outcome.openPrsByAuthor >= 0 ? outcome.openPrsByAuthor : null,
    diffLines: count(gate.lines_added) + count(gate.lines_removed),
    touchesCode: paths.some(isCodePath),
    touchesTests: paths.some(isTestPath) || count(gate.added_test_assertions) > 0,
    isVendorPr: outcome.scopeReasons.includes('vendor_integration_listing'),
    title: pr.title, body: pr.body,
  };
}

async function evaluateCurrent(run, access, target, before) {
  const number = before.number;
  // The AGENTS.md policy is read beside the diff, only when the route asks for it and only for a public repository.
  const readPolicy = run.agentsPolicy && !target.isPrivate && !before.isPrivate;
  const [diff, list, policy] = await Promise.all([
    readDiff(access, target, number),
    fetchDefaultBranchVouchedTd(target.owner, target.name, before.defaultBranch,
      {fetchImpl: run.fetchImpl, githubToken: access.contentsToken ?? undefined, timeoutMs: run.timeoutMs}),
    readPolicy ? readAgentsPolicy(run, target, before.defaultBranch) : null,
  ]);
  // Read again after the diff: the diff belongs to this head only if the head did not move meanwhile.
  const pr = await readPullRequest(access, target, number);
  const skip = reason => ({skip: reason, number, headSha: pr.headSha});
  if (pr.headSha !== before.headSha) return {...skip('head_moved'), payloadHeadSha: before.headSha};
  if (pr.state !== 'open') return skip('pull_request_not_open');
  if (pr.isPrivate && !run.allowPrivate) return skip('private_repository');
  if (diff.tooLarge) return skip('diff_too_large');
  const text = wholeHunks(diff.text, diff.truncated);
  if (text === null) return skip('diff_too_large');
  if (!text.trim()) return skip('empty_diff');
  const input = {
    repo: target.repo, pr_number: number, pr_author: pr.login, author_association: pr.association,
    author_is_bot: pr.isBot, pr_title: pr.title, pr_body: pr.body, pr_created_at: pr.createdAt, diff: text,
    ...(list ? {vouched_td: list.text} : {}),
    fast_track_contributors: true, fast_track_known_bots: true,
  };
  const gatePilot = run.acceptPilotPasses ? run.pilot : null;
  let gate = evaluateUnifiedPrGate(gatePilot, input, {origin: run.origin, now: run.nowMs});
  const listInfo = list && gate.vouch_td ? {...gate.vouch_td, path: list.path} : null;
  const touchesList = touchesVouchList(text, gate.changed_paths);
  if (touchesList && gate.decision === 'pass_vouched_td') {
    const {vouched_td: _list, ...withoutList} = input;
    gate = evaluateUnifiedPrGate(gatePilot, withoutList, {origin: run.origin, now: run.nowMs});
  }
  const scopeReasons = [...gate.scope_reasons];
  if (touchesList && !scopeReasons.includes('touches_vouch_list')) scopeReasons.push('touches_vouch_list');
  if (diff.truncated && !scopeReasons.includes('truncated_diff_manual_review')) scopeReasons.push('truncated_diff_manual_review');
  const security = runDeepStaticSignals(text);
  const audit = auditPrDiff(text);
  const auditBlocking = [];
  for (const hp of audit.hunk_problems) {
    if (hp.rule === 'symlink_mode' || hp.rule === 'unsafe_path' || hp.rule === 'trojan_source_bidi') {
      auditBlocking.push({severity: 'high', rule: hp.rule, file: hp.path ?? null, diff_line: 1,
        remediation: hp.rule === 'symlink_mode' ? 'Remove symbolic link entries from the diff.'
          : hp.rule === 'unsafe_path' ? 'Use a clean repository-relative path without traversal or control characters.'
          : 'Remove hidden bidirectional Unicode characters.'});
    }
  }
  const blocking = [...security.signals.filter(s => s.severity === 'critical' || s.severity === 'high'), ...auditBlocking];
  // A policy is one explicit section, kept only while GitHub's own answer names the repository public.
  const parsed = policy?.policy ?? null;
  const agentsPolicy = !pr.isPrivate && parsed && parsed.present && parsed.source === 'explicit_section' ? parsed : null;
  // A cap on the author's open pull requests is checked against GitHub's own list, read with the route's credential.
  const openPrsByAuthor = agentsPolicy && agentsPolicy.rules.max_open_prs_per_author !== null && access.mode !== 'anonymous'
    ? await countOpenPrsByAuthor(access, target, pr.login) : null;
  return {number, headSha: pr.headSha, pr, gate, listInfo, scopeReasons, truncated: diff.truncated, security, blocking, agentsPolicy,
    agentsPolicyRead: readPolicy ? policy?.read ?? 'unavailable' : null, openPrsByAuthor};
}

function checkConclusion({slopDetected, decision, pass, blocking, truncated, policyMode}) {
  if (slopDetected || decision === 'reject_denounced_author' || blocking > 0) return 'failure';
  if (pass && !truncated) return 'success';
  return policyMode === 'enforce' ? 'failure' : 'neutral';
}

// ------------------------------------------------------------------------------------------------ published text
const scrub = value => String(value ?? '').replace(FORBIDDEN_ALL, '[omitted]');
const shown = (value, max = 240) => safeMarkdownInline(scrub(value), max);
const urlSafe = pathAndQuery => pathAndQuery.replace(FORBIDDEN_ALL, word =>
  [...word].map(c => `%${c.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`).join(''));
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const shortSha = sha => sha.slice(0, 12);

const PASS_LABELS = Object.freeze({
  pass_maintainer: 'maintainer exempt',
  pass_maintainer_vouch: 'maintainer vouch for this commit',
  pass_endorsed_pr: 'peer endorsement',
  pass_clean_pr_passport: 'Clean-PR Passport',
  pass_refundable_bond: 'refundable review bond',
  pass_microtask_clean: 'micro-task pre-flight',
  pass_vouched_td: 'author vouched in VOUCHED.td',
  pass_returning_contributor: 'returning contributor',
  pass_allowlisted_bot: 'known maintenance bot',
});
const ATTEMPT_NOTES = Object.freeze({
  slop_detected: 'not applied: a vouch never overrides the slop checks.',
  author_denounced: 'not applied: the author is denounced in `VOUCHED.td`.',
  already_passes: 'not needed: this pull request already passes.',
  not_applicable: 'not applied to this decision.',
});
// Why a `--scout` comment recorded no Scout Aval.
const SCOUT_NOTES = Object.freeze({
  slop_detected: 'a Scout Aval never co-signs a pull request the slop checks reject.',
  author_denounced: 'the author is denounced in `VOUCHED.td`.',
  security_blocked: 'a high or critical security signal blocks co-signing.',
  diff_truncated: 'only the first 256 KiB of the diff was read, so it cannot be pinned whole.',
  bot_author: 'a Scout Aval co-signs pull requests by people, not bots.',
  already_passes: 'not needed: this pull request already passes.',
  not_applicable: 'not applied to this decision.',
  private_repository: 'standing never names a private repository.',
  scout_aval_exists: 'another scout already co-signed this commit.',
  scout_line_full: 'the scout line is full until one of its open avals settles.',
  scout_no_standing: 'the scout has no verified merge, merged aval, sponsor line or public GitHub record that opens the starter line yet.',
  scout_circuit_breaker_tripped: 'the scout line is closed by the 22% circuit breaker.',
  scout_self_vouch_refused: 'a scout never co-signs their own pull request.',
  standing_store_full: 'standing is full for now.',
  repository_collaborator: 'a repository collaborator\'s `--scout` is their maintainer vouch here; Scout Avals build standing only in repositories the scout does not maintain.',
});
// W85D: the sticky comment's line under a Scout Aval drawn on the Day-0 starter line.
const DAY0_STICKY_LINE = `- **Co-sign line:** the starter line of ${STARTER_VOUCH_LINE} the scout's public GitHub record opens `
  + `(${DAY0_COSIGN_MIN_EXTERNAL_MERGES} or more merged pull requests in public repositories of other owners, the newest of them from `
  + `${DAY0_COSIGN_MIN_EXTERNAL_OWNERS} or more owners, a merge rate of ${DAY0_COSIGN_MIN_MERGE_BPS / 100}% or more, no burst warning); `
  + 'the scout holds no co-sign line of GitBills receipts yet.';

// The codes of the AGENTS.md violations that block the check (blocked_policy), in the evaluator's order, and of every
// violation that holds it (any other status).
const policyBlockCodes = view => (view.agentsPolicy?.evaluation.violations ?? []).filter(v => v.status === 'blocked_policy').map(v => v.code);
const policyHoldCodes = view => (view.agentsPolicy?.evaluation.violations ?? []).map(v => v.code);

function headline(view) {
  const g = view.gate;
  if (g.slop_detected) return 'Rejected (`slop_detected`)';
  if (view.decision === 'reject_denounced_author') return 'Rejected (Author Denounced in `VOUCHED.td`)';
  if (view.blocking.length) return `Security Review Required (${plural(view.blocking.length, 'high or critical signal')})`;
  if (view.policyBlocked) return `Blocked by AGENTS.md Policy (${policyBlockCodes(view).map(c => `\`${c}\``).join(', ')})`;
  if (view.policyHeld) return `Held by AGENTS.md Policy (${policyHoldCodes(view).map(c => `\`${c}\``).join(', ')})`;
  switch (view.decision) {
    case 'pass_maintainer_vouch': return view.vouch.scout
      ? `Fast-Tracked by Scout Aval (${shown(`@${view.vouch.by}`)} · commit \`${shortSha(view.headSha)}\`)`
      : `Fast-Tracked by Collaborator Vouch (${shown(`@${view.vouch.by}`)} · commit \`${shortSha(view.headSha)}\`)`;
    case 'pass_maintainer': return 'Passed (`maintainer_exempt`)';
    case 'pass_endorsed_pr': return g.endorsement
      ? `Passed via Peer Endorsement (${shown(`@${g.endorsement.endorser_handle}`)} -> ${shown(`@${g.endorsement.endorsee_handle}`)})`
      : 'Passed via Peer Endorsement';
    case 'pass_clean_pr_passport': return 'Passed at 0 Bond (Clean-PR Passport)';
    case 'pass_refundable_bond': return 'Passed via Refundable Review Bond';
    case 'pass_microtask_clean': return 'Passed Micro-Task Pre-Flight';
    case 'pass_vouched_td': return 'Passed (Author Vouched in `VOUCHED.td`)';
    case 'pass_returning_contributor': return 'Passed (Returning Contributor)';
    case 'pass_allowlisted_bot': return 'Passed (Known Maintenance Bot)';
    case 'revision_required_microtask': return 'Revision Required (Micro-Task)';
    case 'needs_endorsement_or_bond': return 'Endorsement or Refundable Bond Required (Clean Diff)';
    default: return `Decision ${shown(view.decision)}`;
  }
}

function checkTitle(view) {
  const g = view.gate;
  if (g.slop_detected) return `Rejected: slop detected (score ${g.slop_score}/100)`;
  if (view.decision === 'reject_denounced_author') return 'Rejected: author denounced in VOUCHED.td';
  if (view.blocking.length) return `Security review required: ${plural(view.blocking.length, 'high or critical signal')}`;
  if (view.policyBlocked) return `Blocked by the repository's AGENTS.md policy: ${policyBlockCodes(view).join(', ')}`;
  if (view.policyHeld) return `Held by the repository's AGENTS.md policy: ${policyHoldCodes(view).join(', ')}`;
  if (view.pass && view.truncated) return 'Partial check: only the first 256 KiB of the diff was read';
  if (view.pass) return view.vouch?.scout ? 'Passed: scout aval for this commit' : `Passed: ${PASS_LABELS[view.decision] ?? view.decision}`;
  if (view.decision === 'revision_required_microtask') return 'Revision required before this micro-task passes';
  return view.scoutAval ? 'Scout Aval recorded; needs a maintainer vouch, a peer endorsement or a refundable bond'
    : 'Needs a maintainer vouch, a peer endorsement or a refundable bond';
}

function securityLines(view) {
  if (!view.blocking.length) return [];
  const shownSignals = view.blocking.slice(0, 20);
  const lines = ['', `### Security Signals (${plural(view.blocking.length, 'high or critical signal')})`];
  for (const s of shownSignals) {
    const where = s.file ? shown(s.file, 200) : 'an unnamed file';
    lines.push(`- **${s.severity}** ${shown(s.rule, 80)} in ${where} (diff line ${s.diff_line}): ${scrub(s.remediation)}`);
  }
  if (view.blocking.length > shownSignals.length) lines.push(`- and ${view.blocking.length - shownSignals.length} more`);
  const lower = view.security.signal_count - view.blocking.length;
  if (lower > 0) lines.push('', `_${plural(lower, 'lower-severity signal')} not listed._`);
  return lines;
}

// The sticky comment's AGENTS.md section, for an explicit section that states at least one directive: the status, the
// directives as the file states them (each a value the policy module checked), and each violation with its own fixed
// words. Nothing of the pull request is put into it.
function agentsPolicyLines(view) {
  const p = view.agentsPolicy;
  if (!p || !p.policy.explicit_keys.length) return [];
  const {policy, evaluation} = p;
  const lines = ['', '### AGENTS.md Policy',
    `- **Status:** \`${evaluation.status}\` (\`${AGENTS_POLICY_PROTOCOL}\` from ${shown(policy.path, 80)} on the default branch, policy sha256 \`${policy.policy_sha256.slice(0, 16)}…\`)`,
    `- **Rules:** ${policy.explicit_keys.map(key => shown(`${key}: ${policy.rules[key] === null ? 'null' : policy.rules[key]}`, 80)).join(', ')}`];
  if (evaluation.exempt === 'maintainer') lines.push('- **Exempt:** the author is a repository owner, member or collaborator.');
  for (const v of evaluation.violations) lines.push(`- **${v.status === 'blocked_policy' ? 'Blocks' : 'Holds'}:** \`${v.code}\` (${v.severity}, \`${v.status}\`): ${v.message}`);
  for (const rule of p.notEvaluated ?? []) lines.push(`- **Not checked:** \`${rule}\` (GitHub did not list the author's open pull requests).`);
  if (p.read === 'last_known_good') lines.push('- **Read:** GitHub did not serve the file just now; the policy read for this repository in the last 24 hours applies.');
  if (view.policyBlocked) lines.push('', `_The check fails until the pull request meets these rules or a maintainer vouches for commit \`${shortSha(view.headSha)}\`._`);
  else if (view.policyHeld) lines.push('', `_This pull request does not pass until it meets these rules or a maintainer vouches for commit \`${shortSha(view.headSha)}\`._`);
  return lines;
}

function nextStepLines(view) {
  if (view.decision !== 'needs_endorsement_or_bond' || view.gate.slop_detected) return [];
  const origin = view.origin;
  const command = typeof view.gate.vouch_command === 'string' && !FORBIDDEN_RE.test(view.gate.vouch_command) ? view.gate.vouch_command : null;
  const lines = ['', '### Pass at `$0` Cash (Pick One)',
    `1. **Maintainer Vouch (\`/valun vouch\`):** a repository owner, member or collaborator comments \`/valun vouch\` on this pull request. It passes commit \`${shortSha(view.headSha)}\` only: a new commit needs a new vouch (or pin explicitly with \`/valun vouch ${view.headSha}\`).`];
  if (command) {
    lines.push('2. **Get a Peer Endorsement (`valun-endorse/1`):** any trusted peer can vouch this PR in 1 command:',
      '   ```sh', `   ${command}`, '   ```');
  } else if (view.scorecardUrl) {
    lines.push(`2. **Get a Peer Endorsement (\`valun-endorse/1\`):** the one-line command is on the [Live Scorecard](${view.scorecardUrl}).`);
  } else {
    lines.push('2. **Get a Peer Endorsement (`valun-endorse/1`):** any trusted peer can vouch this PR with one `valun endorse` command.');
  }
  lines.push(`3. **Earn a Permanent \`0\`-Bond Clean-PR Passport:** ship a clean micro-task at ${origin}/tasks`,
    `4. **Post a Refundable PR Bond:** 100% released on merge or good-faith close at ${origin}/bond`);
  if (view.listInfo) lines.push('5. **Get Vouched in `VOUCHED.td`:** a maintainer adds your GitHub login to this repository\'s `VOUCHED.td`');
  if (view.allowScoutPass) {
    lines.push(`${view.listInfo ? 6 : 5}. **Scout Aval (\`/gitbills vouch ${view.headSha} --scout\`):** a contributor with GitBills standing co-signs commit \`${shortSha(view.headSha)}\` only.`);
  }
  return lines;
}

function renderGateBody(view) {
  const g = view.gate;
  const lines = [`## Valun PR Gate: ${headline(view)}`, ''];
  if (view.badgeUrl) lines.push(`[![Valun PR Gate](${view.badgeUrl})](${view.scorecardUrl})`, '');
  lines.push(`- **Decision:** \`${view.decision}\` · **Bond action:** \`${view.bondAction}\` · **Check:** \`${view.conclusion}\``,
    `- **Commit:** \`${view.headSha}\``,
    `- **Diff audit:** ${plural(g.changed_paths.length, 'file')} (+${g.lines_added}/-${g.lines_removed}, ${g.added_test_assertions} test assertion(s), sha256 \`${g.diff_sha256.slice(0, 16)}…\`)${view.truncated ? ', first 256 KiB only' : ''}`);
  if (g.changed_paths.length) {
    const more = g.changed_paths.length > 10 ? `, and ${g.changed_paths.length - 10} more` : '';
    lines.push(`- **Files:** ${g.changed_paths.slice(0, 10).map(p => shown(p, 160)).join(', ')}${more}`);
  }
  if (view.listInfo) {
    const l = view.listInfo;
    lines.push(`- **VOUCHED.td:** \`${l.status}\` (\`${l.protocol}\` from ${shown(l.path)}: ${l.vouched_count} vouched, ${l.denounced_count} denounced, ${l.ignored_lines} line(s) ignored, list sha256 \`${String(l.list_sha256).slice(0, 16)}…\`)`);
  }
  if (g.slop_reasons.length) lines.push(`- **Slop flags:** ${g.slop_reasons.map(r => shown(r, 120)).join(', ')}`);
  if (view.scopeReasons.length) lines.push(`- **Scope flags:** ${view.scopeReasons.map(r => shown(r, 120)).join(', ')}`);
  if (view.vouch) {
    lines.push(`- **Commit binding:** \`${view.headSha}\` vouched by ${shown(`@${view.vouch.by}`)} (a new commit expires this vouch until a maintainer vouches again)`);
  }
  if (view.attempt && !view.attempt.applied) {
    lines.push(`- **Vouch:** ${shown(`@${view.attempt.by}`)} commented \`/${view.command} vouch\`; ${ATTEMPT_NOTES[view.attempt.reason] ?? ATTEMPT_NOTES.not_applicable}`);
  }
  if (view.scoutAval) {
    const a = view.scoutAval;
    lines.push(`- **Scout Aval:** Scout Aval recorded by ${shown(`@${a.by}`)} for commit \`${shortSha(a.head_sha)}\` (\`${SCOUT_AVAL_PROTOCOL}\`, diff sha256 \`${a.diff_sha256.slice(0, 16)}…\`, underwriter carry ${a.carry_bps / 100}% of a funded issue on merge); a new commit ends it without penalty.`);
    // W85D: an aval on the Day-0 starter line says which line it is drawn on.
    if (a.basis === DAY0_COSIGN_BASIS) lines.push(DAY0_STICKY_LINE);
  }
  if (view.scoutAttempt && !view.scoutAttempt.recorded) {
    lines.push(`- **Scout Aval:** ${shown(`@${view.scoutAttempt.by}`)} commented \`/${view.command} vouch <sha> --scout\`; not recorded: ${SCOUT_NOTES[view.scoutAttempt.reason] ?? SCOUT_NOTES.not_applicable}`);
  }
  if (view.truncated) lines.push('- **Partial check:** the diff is larger than 256 KiB; the rest needs a maintainer\'s review.');
  lines.push(...securityLines(view), ...agentsPolicyLines(view), ...nextStepLines(view));
  const links = view.scorecardUrl ? ` · [Live Scorecard](${view.scorecardUrl})` : '';
  lines.push('', `<sub>GitBills App, zero YAML · fork-safe deterministic check (zero untrusted code execution)${links} · [Install on your repo](${view.origin}/gate)</sub>`);
  return lines.join('\n');
}

// The last guard: whatever a name from the pull request held, no forbidden word is ever published.
function publishable(text, max = TEXT_MAX_CHARS) {
  const out = text.replace(FORBIDDEN_ALL, '[omitted]');
  if (out.length <= max) return out;
  const cut = out.lastIndexOf('\n', max - 64);
  return cut > 0 ? `${out.slice(0, cut)}\n\n_Cut to fit GitHub's size limit._` : out.slice(0, max);
}

function stickyComment(view) {
  const binding = view.vouch && !view.vouch.scout && !FORBIDDEN_RE.test(view.vouch.by)
    ? `<!-- valun-vouch:v1 sha=${view.headSha} by=${view.vouch.by.replace(/[^A-Za-z0-9_-]/g, '')} -->\n` : '';
  const aval = view.scoutAval;
  const scoutBinding = aval && !FORBIDDEN_RE.test(aval.by)
    ? `<!-- gitbills-scout-aval:v1 sha=${aval.head_sha} by=${aval.by.replace(/[^A-Za-z0-9_-]/g, '')} -->\n` : '';
  return publishable(`${GITHUB_STICKY_MARKER}\n${binding}${scoutBinding}${renderGateBody(view)}`);
}

function buildView(run, target, outcome, {decision, pass, bondAction, conclusion, vouch, attempt, scoutAval = null, scoutAttempt = null,
  command = 'valun', agentsPolicy = null, policyBlocked = false, policyHeld = false}) {
  const linksAllowed = !target.isPrivate && !outcome.pr.isPrivate && !FORBIDDEN_RE.test(run.origin);
  const at = `${target.repo}#${outcome.number}`;
  const scorecardUrl = linksAllowed ? `${run.origin}${urlSafe(`/gate?pr=${encodeURIComponent(at)}`)}` : null;
  // No gate badge beside a policy block or hold: the badge draws the gate's decision, which the policy overrules here.
  const badgeUrl = linksAllowed && decision !== 'reject_denounced_author' && !policyBlocked && !policyHeld
    ? `${run.origin}${urlSafe(`/badge/gate.svg?decision=${encodeURIComponent(decision)}&score=${outcome.gate.slop_score}&repo=${encodeURIComponent(target.repo)}&pr=${outcome.number}`)}`
    : null;
  return {origin: run.origin, repo: target.repo, number: outcome.number, headSha: outcome.headSha, gate: outcome.gate,
    decision, pass, bondAction, conclusion, vouch, attempt, listInfo: outcome.listInfo, scopeReasons: outcome.scopeReasons,
    truncated: outcome.truncated, security: outcome.security, blocking: outcome.blocking, scorecardUrl, badgeUrl,
    scoutAval, scoutAttempt, command: command === 'gitbills' ? 'gitbills' : 'valun', allowScoutPass: run.allowScoutPass,
    agentsPolicy, policyBlocked, policyHeld};
}

// ------------------------------------------------------------------------------------------------ publishing
function ownsComment(run, access, comment) {
  if (!plain(comment) || !plain(comment.user)) return false;
  const login = typeof comment.user.login === 'string' ? comment.user.login.toLowerCase() : '';
  if (run.botLogin && login === run.botLogin) return true;
  if (access.mode === 'app')
    return plain(comment.performed_via_github_app) && comment.performed_via_github_app.id === run.appIdNumber;
  return !run.botLogin && comment.user.type === 'Bot' && login.endsWith('[bot]');
}

const postFailure = r => ({status: r.transient ? 'failed' : 'refused', http_status: r.status || null, transient: Boolean(r.transient)});
const createdId = text => {
  try { const v = JSON.parse(text); return plain(v) && Number.isSafeInteger(v.id) ? v.id : null; } catch { return null; }
};

async function upsertStickyComment(access, run, target, number, body) {
  let found = null;
  for (let page = 1; page <= STICKY_PAGES_MAX && !found; page++) {
    const r = await access.gh('GET', `${repoPath(target)}/issues/${number}/comments?per_page=100&page=${page}`, {maxBytes: MAX_COMMENT_PAGE_BYTES});
    if (!r.ok) return postFailure(r);
    let rows;
    try { rows = JSON.parse(r.text); } catch { rows = null; }
    if (!Array.isArray(rows)) return postFailure({status: r.status, transient: false});
    found = rows.find(row => plain(row) && Number.isSafeInteger(row.id) && row.id > 0 && typeof row.body === 'string'
      && row.body.startsWith(GITHUB_STICKY_MARKER) && ownsComment(run, access, row)) ?? null;
    if (rows.length < 100) break;
  }
  if (found) {
    if (found.body === body) return {status: 'unchanged', id: found.id};
    const r = await access.gh('PATCH', `${repoPath(target)}/issues/comments/${found.id}`, {json: {body}});
    return r.ok ? {status: 'updated', id: found.id} : postFailure(r);
  }
  const r = await access.gh('POST', `${repoPath(target)}/issues/${number}/comments`, {json: {body}});
  return r.ok ? {status: 'created', id: createdId(r.text)} : postFailure(r);
}

async function createCheckRun(access, run, target, view, summary) {
  const request = {
    name: GITHUB_CHECK_RUN_NAME, head_sha: view.headSha, status: 'completed', conclusion: view.conclusion,
    completed_at: iso(run.nowMs), external_id: view.gate.gate_sha256,
    ...(view.scorecardUrl && view.scorecardUrl.startsWith('https://') ? {details_url: view.scorecardUrl} : {}),
    output: {title: publishable(checkTitle(view), 200), summary},
  };
  const r = await access.gh('POST', `${repoPath(target)}/check-runs`, {json: request});
  return r.ok ? {status: 'created', id: createdId(r.text), conclusion: view.conclusion} : {...postFailure(r), conclusion: view.conclusion};
}

// ------------------------------------------------------------------------------------------------ dispatch
async function githubAccess(run, payload, target) {
  const installationId = plain(payload.installation) && Number.isSafeInteger(payload.installation.id) && payload.installation.id > 0
    ? payload.installation.id : null;
  if (run.appConfigured && installationId) {
    const access = await installationAccess(run, installationId, target.id);
    return {mode: 'app', postBack: run.postBack !== false, contentsToken: access.contents ? access.token : null,
      gh: githubClient({fetchImpl: run.fetchImpl, token: access.token, timeoutMs: run.timeoutMs})};
  }
  if (run.githubToken) {
    return {mode: 'token', postBack: run.postBack === true, contentsToken: run.githubToken,
      gh: githubClient({fetchImpl: run.fetchImpl, token: run.githubToken, timeoutMs: run.timeoutMs})};
  }
  return {mode: 'anonymous', postBack: false, contentsToken: null,
    gh: githubClient({fetchImpl: run.fetchImpl, token: null, timeoutMs: run.timeoutMs})};
}

const notApplied = gate => (gate.slop_detected ? 'slop_detected'
  : gate.decision === 'reject_denounced_author' ? 'author_denounced' : gate.pass ? 'already_passes' : 'not_applicable');

// Why a `--scout` comment may record no aval on this evaluation, or null when it may.
function scoutRefusal(target, outcome, applicable) {
  const gate = outcome.gate;
  if (target.isPrivate || outcome.pr.isPrivate) return 'private_repository';
  if (gate.slop_detected) return 'slop_detected';
  if (gate.decision === 'reject_denounced_author') return 'author_denounced';
  if (outcome.blocking.length) return 'security_blocked';
  if (outcome.truncated) return 'diff_truncated';
  if (outcome.pr.isBot || /\[bot\]$/i.test(outcome.pr.login)) return 'bot_author';
  if (!applicable) return gate.pass ? 'already_passes' : 'not_applicable';
  return null;
}

// The Scout Aval side of one evaluation (gitbills-standing.mjs): the pull request's avals pinned to another head commit
// or diff expire (neutral); a `--scout` comment from an outside contributor records one on a pull request that may be
// co-signed (a collaborator's is their maintainer vouch and records none: F-1); and the open aval of this exact head
// and diff is the one shown. A change is saved before the answer.
async function concludeScout(run, target, outcome, comment, applicable) {
  const standing = run.standing, gate = outcome.gate;
  const pin = {repo: target.repo, prNumber: outcome.number, headSha: outcome.headSha, diffSha256: gate.diff_sha256, now: run.nowMs};
  let ended = [];
  try { ended = expireSupersededScoutAvals(standing, pin); }
  catch (error) { if (!(error instanceof PilotError)) throw error; return {aval: null, attempt: null, expired: false}; }
  let attempt = null;
  if (comment && comment.scout) {
    const by = comment.login, refused = comment.collaborator ? 'repository_collaborator' : scoutRefusal(target, outcome, applicable);
    if (refused) attempt = {by, applied: false, recorded: false, reason: refused};
    else {
      try {
        const aval = recordScoutAval(standing, {scoutLogin: by, scoutUserId: comment.scoutUserId ?? null, authorLogin: outcome.pr.login,
          repo: target.repo, prNumber: outcome.number, headSha: outcome.headSha, diffSha256: gate.diff_sha256, carryBps: UNDERWRITER_CARRY_BPS,
          sponsorLineId: comment.sponsorLineId ?? null, bootstrap: run.allowBootstrapScouts, githubPublicRecord: comment.githubPublicRecord ?? null,
          now: run.nowMs});
        attempt = {by, applied: false, recorded: true, aval_id: aval.aval_id};
      } catch (error) {
        if (!(error instanceof PilotError) || !Object.hasOwn(STANDING_ERRORS, error.code)) throw error;
        attempt = {by, applied: false, recorded: false, reason: error.code === 'invalid_field' ? 'not_applicable' : error.code};
      }
    }
  }
  const aval = target.isPrivate || outcome.pr.isPrivate ? null : findOpenScoutAval(standing, pin);
  if (ended.length || attempt?.recorded) {
    const persisted = await flushStandingStore(standing);
    if (attempt?.recorded) attempt.persisted = persisted;
  }
  return {aval, attempt, expired: ended.length > 0};
}

// The stored vouch (expired on a new head), a vouch being made now, the Scout Aval of this head, the decision and
// check, and the post-back.
async function conclude(run, access, target, outcome, comment) {
  const key = prKey(target.repo, outcome.number);
  const vouchDiffs = storeAuxMap(VOUCH_DIFF_SHAS_BY_STORE, run.vouches);
  const pubHeads = storeAuxMap(PUBLISHED_HEADS_BY_STORE, run.vouches);
  let vouch = await loadVouch(run, key);
  let expired = false;
  const expectedDiffSha = vouch ? vouchDiffs.get(key) : null;
  if (vouch && (vouch.head_sha !== outcome.headSha || vouch.by.toLowerCase() === outcome.pr.login.toLowerCase()
      || (expectedDiffSha && expectedDiffSha !== outcome.gate.diff_sha256))) {
    await dropVouch(run, key);
    vouchDiffs.delete(key);
    vouch = null; expired = true;
  }
  const gate = outcome.gate;
  // The repository's AGENTS.md policy (an explicit section, public repositories only): a pull request it blocks or holds
  // without a vouch is one a maintainer may vouch for even when the gate passes it, since a maintainer's vouch is what
  // clears it.
  const policy = outcome.agentsPolicy ?? null;
  const policyFacts = policy ? agentsPolicyFacts(outcome) : null;
  const heldByPolicy = Boolean(policy) && evaluatePrAgainstAgentsPolicy(policy, policyFacts).status !== 'pass';
  const applicable = !gate.slop_detected && (gate.decision === 'needs_endorsement_or_bond' || (gate.pass === true && heldByPolicy));
  let attempt = null;
  if (comment && comment.unvouch) {
    if (vouch) {
      await dropVouch(run, key);
      vouchDiffs.delete(key);
      vouch = null; expired = true;
    }
    attempt = {by: comment.login, unvouched: true, applied: false, recorded: false};
  } else if (comment && (!comment.scout || comment.collaborator)) {
    // A collaborator's command is a maintainer vouch, with --scout or without; anyone else's --scout is an aval only.
    if (applicable) {
      const record = {key, repo: target.repo, pull_number: outcome.number, head_sha: outcome.headSha, by: comment.login,
        comment_id: comment.id, vouched_at: iso(run.nowMs)};
      const persisted = await saveVouch(run, record);
      boundedSet(vouchDiffs, key, outcome.gate.diff_sha256);
      vouch = record; expired = false;
      attempt = {by: comment.login, applied: true, recorded: true, persisted};
    } else {
      attempt = {by: comment.login, applied: false, recorded: false, reason: notApplied(gate)};
    }
  }
  const scout = await concludeScout(run, target, outcome, comment, applicable);
  boundedSet(pubHeads, key, {sha: outcome.headSha, diffSha256: outcome.gate.diff_sha256, at: run.nowMs});
  // pass_maintainer_vouch is the collaborators': a Scout Aval passes the gate only where allowScoutPass says so, and never
  // in a repository whose AGENTS.md disables scout vouches.
  const maintainerApplied = Boolean(vouch && applicable);
  const scoutApplied = !maintainerApplied && run.allowScoutPass && Boolean(scout.aval) && applicable && policy?.rules?.scout_vouches !== 'disabled';
  if (scout.attempt?.recorded) scout.attempt.applied = scoutApplied;
  const applied = maintainerApplied || scoutApplied;
  const shownVouch = maintainerApplied ? vouch : scoutApplied ? {by: scout.aval.by, head_sha: scout.aval.head_sha, scout: true} : null;
  const decision = applied ? 'pass_maintainer_vouch' : gate.decision;
  // The policy with the vouch and the Scout Aval in effect. A Scout Aval counts toward vouch_required only where it
  // passed the gate (allowScoutPass and scout_vouches allow it: F-6), never merely for being recorded. A violation that
  // still blocks fails the check; any other still holds it (neutral, or failure under enforce: F-7); either way the pull
  // request does not pass, whatever the gate decided, until it meets the rules or a maintainer vouches for the commit.
  const policyEval = policy ? evaluatePrAgainstAgentsPolicy(policy, {...policyFacts, hasMaintainerVouch: maintainerApplied, hasScoutAval: Boolean(scoutApplied)}) : null;
  const policyBlocked = policyEval?.status === 'blocked_policy';
  const policyHeld = Boolean(policyEval) && !policyBlocked && policyEval.status !== 'pass' && !maintainerApplied;
  const pass = policyBlocked || policyHeld ? false : applied ? true : gate.pass;
  const bondAction = maintainerApplied ? 'maintainer_comment_vouch' : scoutApplied ? 'scout_comment_aval' : gate.bond_action;
  const conclusion = policyBlocked ? 'failure' : checkConclusion({slopDetected: gate.slop_detected, decision, pass, blocking: outcome.blocking.length,
    truncated: outcome.truncated, policyMode: run.policyMode});
  const notEvaluated = policy && policy.rules.max_open_prs_per_author !== null && policyFacts.openPrsByAuthor === null ? ['max_open_prs_per_author'] : [];
  const policyRead = outcome.agentsPolicyRead === 'last_known_good' ? 'last_known_good' : 'read';
  const view = buildView(run, target, outcome, {decision, pass, bondAction, conclusion, vouch: shownVouch, attempt,
    scoutAval: scout.aval, scoutAttempt: scout.attempt, command: comment?.brand,
    agentsPolicy: policyEval ? {policy, evaluation: policyEval, notEvaluated, read: policyRead} : null, policyBlocked, policyHeld});
  let posted = {comment: null, check_run: null};
  if (access.postBack) {
    const commentResult = await upsertStickyComment(access, run, target, outcome.number, stickyComment(view));
    const checkResult = await createCheckRun(access, run, target, view, publishable(renderGateBody(view)));
    posted = {comment: commentResult, check_run: checkResult};
  }
  const body = {
    protocol: GITHUB_WEBHOOK_PROTOCOL, ok: true, event: run.event, action: run.action, delivery_id: run.deliveryId,
    repo: target.repo, pull_number: outcome.number, head_sha: outcome.headSha,
    decision, pass, conclusion, bond_action: bondAction,
    slop_detected: gate.slop_detected, slop_score: gate.slop_score, gate_sha256: gate.gate_sha256, diff_sha256: gate.diff_sha256,
    scope_reasons: outcome.scopeReasons, truncated_diff: outcome.truncated,
    security: {signal_count: outcome.security.signal_count, blocking_signals: outcome.blocking.length, risk_grade: outcome.security.risk_grade},
    vouched_td: outcome.listInfo ? {path: outcome.listInfo.path, status: outcome.listInfo.status} : null,
    vouch: applied ? {by: shownVouch.by, head_sha: shownVouch.head_sha, applied: true, ...(scoutApplied ? {scout: true} : {})} : null,
    ...(expired ? {vouch_expired: true} : {}),
    ...(attempt ? {vouch_attempt: attempt} : {}),
    ...(scout.aval ? {scout_aval: scout.aval} : {}),
    ...(scout.expired ? {scout_aval_expired: true} : {}),
    ...(scout.attempt ? {scout_attempt: scout.attempt} : {}),
    ...(policyEval ? {agents_policy: {
      protocol: AGENTS_POLICY_PROTOCOL, path: policy.path, source: policy.source, policy_sha256: policy.policy_sha256,
      explicit_keys: [...policy.explicit_keys], status: policyEval.status, compliant: policyEval.compliant, exempt: policyEval.exempt,
      violations: policyEval.violations.map(v => ({code: v.code, rule: v.rule, severity: v.severity, status: v.status})),
      blocks_check: policyBlocked,
      ...(policyHeld ? {holds_check: true} : {}),
      ...(notEvaluated.length ? {not_evaluated: notEvaluated} : {}),
      ...(policyRead === 'last_known_good' ? {read: 'last_known_good'} : {}),
    }} : {}),
    ...(outcome.agentsPolicyRead === 'unavailable' ? {agents_policy_unavailable: true} : {}),
    post_back: access.postBack, comment: posted.comment, check_run: posted.check_run,
  };
  if ([posted.comment, posted.check_run].some(p => p?.transient)) {
    return respond(502, {...body, ok: false, error: 'github_postback_failed',
      message: 'The pull request was checked, but GitHub did not take the comment or the check run; redeliver this event.'});
  }
  return respond(200, body);
}

function ignored(run, reason, extra = {}) {
  return respond(200, {protocol: GITHUB_WEBHOOK_PROTOCOL, ok: true, event: run.event, action: run.action,
    delivery_id: run.deliveryId, ignored: true, reason, ...extra});
}

function skipped(run, target, outcome) {
  return ignored(run, outcome.skip, {repo: target.repo, pull_number: outcome.number, head_sha: outcome.headSha,
    ...(outcome.payloadHeadSha ? {payload_head_sha: outcome.payloadHeadSha} : {})});
}

const standingRefusal = error => error instanceof PilotError && Object.hasOwn(STANDING_ERRORS, error.code)
  && error.code !== 'invalid_field' && error.status < 500;

// Why a merged pull request earns no Portable Merge Receipt (F-1), from its facts (the signed payload's, then GitHub's
// own answer), or null when it earns one: a receipt is an outside contributor's pull request (never an owner's,
// member's or collaborator's: those merge their own work), merged by a person other than its author (never a bot).
function receiptRefusal(pr) {
  if (pr.isBot || /\[bot\]$/i.test(pr.login)) return 'bot_account';
  if (pr.association === 'OWNER') return 'repository_owner';
  if (VOUCH_ASSOCIATIONS.has(pr.association)) return 'repository_maintainer';
  if (!SCOUT_ASSOCIATIONS.has(pr.association)) return 'not_an_outside_contributor';
  if (pr.mergedByIsBot) return 'bot_merged';
  if (pr.mergedBy && pr.mergedBy.toLowerCase() === pr.login.toLowerCase()) return 'self_merged';
  return null;
}

// pull_request closed (gitbills-standing.mjs): merged, the author's Portable Merge Receipt and the settling of the Scout
// Aval on the merged commit, from GitHub's own answer, for an outside contributor merged by another person (receiptRefusal:
// refused from the signed payload before any GitHub read, then from GitHub's answer); closed unmerged, the open aval
// closes in good faith (neutral, whoever closed it: an author closing their own pull request is never adverse). With
// nothing to record (no standing, no aval, an unreadable payload), unsupported_action as before, and nothing read.
async function onPullRequestClosed(run, payload) {
  const standing = run.standing;
  let target, pr;
  try {
    target = repositoryTarget(payload.repository);
    pr = pullRequestFacts(payload.pull_request, true);
  } catch {
    return ignored(run, 'unsupported_action');
  }
  const merged = payload.pull_request.merged === true;
  const where = {repo: target.repo, pull_number: pr.number};
  const key = prKey(target.repo, pr.number);
  const openAval = () => {
    try { return findOpenScoutAval(standing, {repo: target.repo, prNumber: pr.number, now: run.nowMs}); } catch { return null; }
  };
  if (!merged) {
    if (!openAval()) return ignored(run, 'unsupported_action');
    return withPrLock(key, async () => {
      const aval = openAval();
      if (!aval) return ignored(run, 'unsupported_action');
      const closed = resolveScoutAvalOutcome(standing, {avalId: aval.aval_id, outcome: 'closed_good_faith', now: run.nowMs});
      const persisted = await flushStandingStore(standing);
      return respond(200, {protocol: GITHUB_WEBHOOK_PROTOCOL, ok: true, event: run.event, action: run.action, delivery_id: run.deliveryId,
        ...where, merged: false, scout_aval: closed, persisted});
    });
  }
  // Standing never names a private repository, and a receipt is an outside contributor's work merged by someone else.
  if (target.isPrivate || pr.isPrivate) return ignored(run, 'private_repository', where);
  const early = receiptRefusal(pr);
  if (early) return ignored(run, 'merge_receipt_refused', {...where, detail: early});
  return withPrLock(key, async () => {
    const access = await githubAccess(run, payload, target);
    const meta = await readPullRequest(access, target, pr.number);
    const at = {...where, head_sha: meta.headSha};
    if (!meta.merged) return ignored(run, 'pull_request_not_merged', at);
    if (meta.headSha !== pr.headSha) return ignored(run, 'head_moved', {...at, payload_head_sha: pr.headSha});
    if (meta.isPrivate) return ignored(run, 'private_repository', at);
    const refused = receiptRefusal(meta) ?? (meta.mergedBy ? null : 'merger_unknown');
    if (refused) return ignored(run, 'merge_receipt_refused', {...at, detail: refused});
    const diff = await readDiff(access, target, pr.number);
    if (diff.tooLarge || diff.truncated) return ignored(run, 'diff_too_large', at);
    if (!diff.text.trim()) return ignored(run, 'empty_diff', at);
    const mergedMs = meta.mergedAt ? Date.parse(meta.mergedAt) : NaN;
    const when = Number.isFinite(mergedMs) && mergedMs <= run.nowMs + CLOCK_SKEW_MS ? Math.min(mergedMs, run.nowMs) : run.nowMs;
    const aval = findOpenScoutAval(standing, {repo: target.repo, prNumber: pr.number, headSha: meta.headSha, now: run.nowMs});
    let receipt;
    try {
      receipt = recordVerifiedMergeReceipt(standing, {login: meta.login, repo: target.repo, prNumber: pr.number, headSha: meta.headSha,
        diffSha256: auditPrDiff(diff.text).diff_sha256, scoutLogin: aval ? aval.by : null, fundedAmountCents: 0, now: when});
    } catch (error) {
      if (standingRefusal(error)) return ignored(run, error.code, at);
      throw error;
    }
    const persisted = await flushStandingStore(standing);
    return respond(200, {protocol: GITHUB_WEBHOOK_PROTOCOL, ok: true, event: run.event, action: run.action, delivery_id: run.deliveryId,
      ...at, merged: true, merge_receipt: receipt, scout_aval: receipt.scout_aval_id ? getScoutAval(standing, receipt.scout_aval_id, {now: run.nowMs}) : null,
      persisted});
  });
}

async function onPullRequest(run, payload) {
  if (!PR_ACTIONS.has(run.action)) return run.action === 'closed' ? onPullRequestClosed(run, payload) : ignored(run, 'unsupported_action');
  const target = repositoryTarget(payload.repository);
  const pr = pullRequestFacts(payload.pull_request, true);
  if (payload.number !== undefined && payload.number !== pr.number) bad('The pull request numbers disagree.');
  const where = {repo: target.repo, pull_number: pr.number};
  if (pr.state !== 'open') return ignored(run, 'pull_request_not_open', where);
  if ((target.isPrivate || pr.isPrivate) && !run.allowPrivate) return ignored(run, 'private_repository', where);
  return withPrLock(prKey(target.repo, pr.number), async () => {
    const access = await githubAccess(run, payload, target);
    const outcome = await evaluateCurrent(run, access, target, pr);
    return outcome.skip ? skipped(run, target, outcome) : conclude(run, access, target, outcome, null);
  });
}

// `/gitbills work-bill <gbw_ id>`: the proposer named on a Reciprocal Work Bill confirms it on the pull request it names,
// which must be the proposer's own (or a repository collaborator's: F-8). The signed delivery names the commenter and
// the pull request's author, so nothing is read from GitHub.
async function onWorkBillComment(run, payload, command) {
  const {issue, comment} = payload;
  const target = repositoryTarget(payload.repository);
  if (!Number.isSafeInteger(issue.number) || issue.number < 1) bad('issue.number must be a positive integer.');
  const where = {repo: target.repo, pull_number: issue.number};
  const user = plain(comment.user) ? comment.user : {};
  if (typeof user.login !== 'string' || !LOGIN_RE.test(user.login)) bad('comment.user.login must be a GitHub login.');
  if (user.type === 'Bot' || /\[bot\]$/i.test(user.login)) return ignored(run, 'work_bill_unauthorized', {...where, detail: 'bot_account'});
  if (comment.performed_via_github_app !== undefined && comment.performed_via_github_app !== null)
    return ignored(run, 'work_bill_unauthorized', {...where, detail: 'app_comment'});
  const createdMs = typeof comment.created_at === 'string' ? Date.parse(comment.created_at) : NaN;
  if (!Number.isFinite(createdMs) || run.nowMs - createdMs > run.vouchCommentMaxAgeMs || createdMs - run.nowMs > CLOCK_SKEW_MS)
    return ignored(run, 'work_bill_comment_stale', where);
  if (target.isPrivate) return ignored(run, 'private_repository', where);
  const prAuthor = plain(issue.user) && typeof issue.user.login === 'string' ? issue.user.login : null;
  const prAuthorAssociation = typeof issue.author_association === 'string' ? issue.author_association.trim().toUpperCase() : 'NONE';
  try {
    const bill = confirmWorkBill(run.standing, {billId: command.billId, login: user.login, repo: target.repo, prNumber: issue.number,
      prAuthor, prAuthorIsMaintainer: VOUCH_ASSOCIATIONS.has(prAuthorAssociation), now: run.nowMs});
    const persisted = await flushStandingStore(run.standing);
    return respond(200, {protocol: GITHUB_WEBHOOK_PROTOCOL, ok: true, event: run.event, action: run.action, delivery_id: run.deliveryId,
      ...where, work_bill: bill, persisted});
  } catch (error) {
    if (standingRefusal(error)) return ignored(run, error.code, where);
    throw error;
  }
}

// `/gitbills reject-slop` (F-2): a repository OWNER, MEMBER or COLLABORATOR who is neither a bot, the pull request's
// author nor its scout judges the pull request's Scout Aval as slop (rejectScoutAvalAsSlop: open, or closed in good
// faith within 7 days), adverse for the scout's 22% circuit breaker. On an open or a closed pull request alike; the
// signed delivery names the commenter and the author, and the aval names its scout, so nothing is read from GitHub.
async function onRejectSlopComment(run, payload) {
  const {issue, comment} = payload;
  const target = repositoryTarget(payload.repository);
  if (!Number.isSafeInteger(issue.number) || issue.number < 1) bad('issue.number must be a positive integer.');
  const where = {repo: target.repo, pull_number: issue.number};
  const user = plain(comment.user) ? comment.user : {};
  if (typeof user.login !== 'string' || !LOGIN_RE.test(user.login)) bad('comment.user.login must be a GitHub login.');
  const login = user.login;
  const association = typeof comment.author_association === 'string' ? comment.author_association.trim().toUpperCase() : 'NONE';
  const refuse = detail => ignored(run, 'reject_slop_unauthorized', {...where, detail});
  if (!VOUCH_ASSOCIATIONS.has(association)) return refuse('not_a_maintainer');
  if (user.type === 'Bot' || /\[bot\]$/i.test(login)) return refuse('bot_account');
  if (comment.performed_via_github_app !== undefined && comment.performed_via_github_app !== null) return refuse('app_comment');
  const author = plain(issue.user) && typeof issue.user.login === 'string' ? issue.user.login : '';
  if (author && author.toLowerCase() === login.toLowerCase()) return refuse('pull_request_author');
  const createdMs = typeof comment.created_at === 'string' ? Date.parse(comment.created_at) : NaN;
  if (!Number.isFinite(createdMs) || run.nowMs - createdMs > run.vouchCommentMaxAgeMs || createdMs - run.nowMs > CLOCK_SKEW_MS)
    return ignored(run, 'reject_slop_comment_stale', where);
  if (target.isPrivate) return ignored(run, 'private_repository', where);
  return withPrLock(prKey(target.repo, issue.number), async () => {
    let aval;
    try {
      aval = rejectScoutAvalAsSlop(run.standing, {repo: target.repo, prNumber: issue.number, byLogin: login, now: run.nowMs});
    } catch (error) {
      if (error instanceof PilotError && error.code === 'reject_slop_refused') return refuse('scout_or_author');
      if (standingRefusal(error)) return ignored(run, error.code, where);
      throw error;
    }
    const persisted = await flushStandingStore(run.standing);
    return respond(200, {protocol: GITHUB_WEBHOOK_PROTOCOL, ok: true, event: run.event, action: run.action, delivery_id: run.deliveryId,
      ...where, rejected_by: login, scout_aval: aval, persisted});
  });
}

// repository privatized or deleted (F-10): every standing record naming the repository is forgotten, so no passport, card,
// badge or list names a repository that is not public; the scouts' lifetime judgements stay (they name no repository).
async function onRepository(run, payload) {
  if (!GITHUB_REPOSITORY_PURGE_ACTIONS.includes(run.action)) return ignored(run, 'unsupported_action');
  let target;
  try { target = repositoryTarget(payload.repository); } catch { return ignored(run, 'unsupported_action'); }
  const purged = purgeRepositoryRecords(run.standing, {repo: target.repo});
  const changed = Object.values(purged).some(n => n > 0);
  const persisted = changed ? await flushStandingStore(run.standing) : (run.standing.pilot ? true : null);
  return respond(200, {protocol: GITHUB_WEBHOOK_PROTOCOL, ok: true, event: run.event, action: run.action, delivery_id: run.deliveryId,
    repo: target.repo, purged: {...purged}, persisted});
}

async function onIssueComment(run, payload) {
  if (run.action !== 'created') return ignored(run, 'unsupported_action');
  const {issue, comment} = payload;
  if (!plain(issue) || !plain(comment)) bad('issue_comment needs an issue and a comment.');
  if (!plain(issue.pull_request)) return ignored(run, 'not_a_pull_request');
  const command = parseVouchCommand(comment.body);
  if (!command) {
    const bill = parseWorkBillCommand(comment.body);
    return bill ? onWorkBillComment(run, payload, bill) : ignored(run, 'no_vouch_command');
  }
  if (command.reject_slop) return onRejectSlopComment(run, payload);
  const target = repositoryTarget(payload.repository);
  if (!Number.isSafeInteger(issue.number) || issue.number < 1) bad('issue.number must be a positive integer.');
  const number = issue.number;
  const where = {repo: target.repo, pull_number: number};
  const user = plain(comment.user) ? comment.user : {};
  if (typeof user.login !== 'string' || !LOGIN_RE.test(user.login)) bad('comment.user.login must be a GitHub login.');
  const login = user.login;
  const association = typeof comment.author_association === 'string' ? comment.author_association.trim().toUpperCase() : 'NONE';
  // A collaborator's command is a maintainer's; anyone else's counts only as a Scout Aval (`--scout`).
  const collaborator = VOUCH_ASSOCIATIONS.has(association);
  const scout = command.scout === true;
  if (!collaborator && !(scout && SCOUT_ASSOCIATIONS.has(association)))
    return ignored(run, 'vouch_unauthorized', {...where, detail: scout ? 'not_a_scout' : 'not_a_maintainer'});
  if (user.type === 'Bot' || /\[bot\]$/i.test(login)) return ignored(run, 'vouch_unauthorized', {...where, detail: 'bot_account'});
  if (comment.performed_via_github_app !== undefined && comment.performed_via_github_app !== null)
    return ignored(run, 'vouch_unauthorized', {...where, detail: 'app_comment'});
  const author = plain(issue.user) && typeof issue.user.login === 'string' ? issue.user.login : '';
  if (author && author.toLowerCase() === login.toLowerCase()) return ignored(run, 'vouch_self_refused', where);
  if (command.invalid) return ignored(run, command.invalid, where);
  if (issue.state !== undefined && issue.state !== 'open') return ignored(run, 'pull_request_not_open', where);
  // Each vouch comment counts once and only while fresh: with the delivery cache, a captured delivery sent again later
  // cannot pin a newer commit.
  const createdMs = typeof comment.created_at === 'string' ? Date.parse(comment.created_at) : NaN;
  if (!Number.isFinite(createdMs) || run.nowMs - createdMs > run.vouchCommentMaxAgeMs || createdMs - run.nowMs > CLOCK_SKEW_MS)
    return ignored(run, 'vouch_comment_stale', where);
  if (target.isPrivate && !run.allowPrivate) return ignored(run, 'private_repository', where);
  // Standing never names a private repository: an outsider's aval there is refused, whatever allowPrivateRepos says.
  const scoutOnly = scout && !collaborator;
  if (scoutOnly && target.isPrivate) return ignored(run, 'private_repository', where);
  const commentId = Number.isSafeInteger(comment.id) && comment.id > 0 ? comment.id : null;
  const commentKey = commentId !== null ? `${commentId}|${createdMs}` : null;
  const usedComments = storeAuxMap(USED_COMMENTS_BY_STORE, run.vouches);
  if (commentKey !== null && usedComments.has(commentKey)) return ignored(run, 'vouch_comment_replayed', where);
  // An outsider's standing is read before anything is read from GitHub: without a line, the comment costs no GitHub call.
  // W85D: but for one read, the scout's public GitHub record (day0Line), when only it could open a line. W85-RT: also when
  // only the operator's bootstrap line is open, since the Day-0 line comes before it (an aval on it grows a line of one's
  // own; one on the bootstrap line never does); and the scout's numeric GitHub account id (scoutUserId, from the signed
  // delivery) keeps a breaker tripped under an earlier login closed.
  const scoutUserId = Number.isSafeInteger(user.id) && user.id > 0 ? user.id : null;
  let sponsorLineId = null, githubPublicRecord = null;
  if (scoutOnly) {
    let line = checkScoutEligibility(run.standing, {scoutLogin: login, scoutUserId, repo: target.repo, bootstrap: run.allowBootstrapScouts,
      findSponsorLine: true, now: run.nowMs});
    if (!line.ok || line.basis === 'bootstrap') {
      const day0 = await day0Line(run, payload, target, login, scoutUserId, line);
      if (!day0.line.ok) return ignored(run, day0.line.reason, {...where, scout: login, ...(day0.detail ? {detail: day0.detail} : {})});
      line = day0.line;
      githubPublicRecord = day0.record;
    }
    sponsorLineId = line.sponsor_line_id;
  }
  return withPrLock(prKey(target.repo, number), async () => {
    const key = prKey(target.repo, number);
    if (commentKey !== null && usedComments.has(commentKey)) return ignored(run, 'vouch_comment_replayed', where);
    const access = await githubAccess(run, payload, target);
    const before = await readPullRequest(access, target, number);
    const at = {...where, head_sha: before.headSha};
    if (!command.unvouch && command.sha && command.sha !== before.headSha) return ignored(run, 'head_sha_mismatch', {...at, vouched_sha: command.sha});
    if (!command.unvouch && !command.sha) {
      const shown = storeAuxMap(PUBLISHED_HEADS_BY_STORE, run.vouches).get(key);
      if (shown && shown.sha !== before.headSha)
        return ignored(run, 'vouch_needs_sha', {...at, shown_head_sha: shown.sha});
    }
    if (before.login.toLowerCase() === login.toLowerCase()) return ignored(run, 'vouch_self_refused', at);
    if (before.state !== 'open') return ignored(run, 'pull_request_not_open', at);
    if (before.isPrivate && (!run.allowPrivate || scoutOnly)) return ignored(run, 'private_repository', at);
    const outcome = await evaluateCurrent(run, access, target, before);
    if (outcome.skip) return skipped(run, target, outcome);
    if (commentKey !== null) boundedSet(usedComments, commentKey, run.nowMs);
    return conclude(run, access, target, outcome, {login, id: commentId, unvouch: Boolean(command.unvouch), scout, collaborator,
      brand: command.brand, sponsorLineId, githubPublicRecord, scoutUserId});
  });
}

// W85D: the Day-0 starter line of a scout the store refused (line: checkScoutEligibility's answer, with no record):
// {line, record, detail}. The scout's public GitHub record is read only when nothing else could open a line
// (scout_no_standing), the starter line could take one more aval, the route reads records (run.githubStandingFetch) and
// the signed payload names the repository public (repository.private === false: never a private repository, nor one
// whose payload does not say), so a tripped breaker, a held line and a full one cost no read. A scout with no line here
// and a starter line's worth of open avals (on a sponsor's line, or this one) is answered scout_line_full, again with no
// read. With the record, the store is asked again (checkScoutEligibility with githubPublicRecord); detail says why a
// read record opened no line (github_record_unmet) or that none could be read (github_record_unavailable: GitHub
// limited or failing, the search budget spent, or no answer within run.githubStandingWaitMs). W85-RT: a scout the store
// lends only the operator's bootstrap line (line.ok, basis 'bootstrap') is read the same way, since the Day-0 line comes
// before it; with no record, or one that opens nothing, the bootstrap line stands. scoutUserId: the signed delivery's
// numeric account id of the scout, so the store's second answer weighs a breaker tripped for that account too.
async function day0Line(run, payload, target, login, scoutUserId, line) {
  const refused = {line, record: null, detail: null};
  const unlined = line.ok ? line.basis === 'bootstrap' : line.reason === 'scout_no_standing';
  if (!unlined || run.githubStandingFetch === null) return refused;
  if (!plain(payload.repository) || payload.repository.private !== false || target.isPrivate) return refused;
  if (!line.ok && line.open_avals_count >= STARTER_VOUCH_LINE) return {...refused, line: {...line, reason: 'scout_line_full'}};
  const record = await fetchPublicGitHubStanding(login, {fetchImpl: run.githubStandingFetch, clientKey: DAY0_SEARCH_CLIENT,
    waitMs: run.githubStandingWaitMs, now: run.nowMs});
  const again = checkScoutEligibility(run.standing, {scoutLogin: login, scoutUserId, repo: target.repo, bootstrap: run.allowBootstrapScouts,
    findSponsorLine: true, githubPublicRecord: record, now: run.nowMs});
  if (again.ok) return {line: again, record, detail: null};
  return {line: again, record: null, detail: again.reason !== 'scout_no_standing' ? null : record ? 'github_record_unmet' : 'github_record_unavailable'};
}

/**
 * The route: authenticates the delivery (verifyGithubAppWebhookSignature), drops duplicates, then dispatches.
 *   ping -> 200 {protocol, ok, event: 'ping'}; pull_request, issue_comment and repository (privatized, deleted) as
 *   described at the top of this file; anything else -> 200 {ok: true, ignored: true, reason}.
 * Options: rawBody (the exact request bytes), headers (Node's req.headers or a Headers), secret; GitHub App mode with
 * appId and privateKeyPem (installation access per event, cached until 5 minutes before it ends), or a repository
 * webhook with githubToken (read; postBack: true to publish too); pilot (endorsements, passports, bonds and the
 * persisted vouches), origin, policyMode ('advisory' | 'enforce'), botLogin (the login whose sticky comment is edited,
 * when it is not the App's own), allowPrivateRepos (false: private repositories are ignored), fetchImpl, now,
 * timeoutMs, and the shared state (deliveries, vouches, tokens) for tests. Scout Avals and merge receipts:
 * standingStore (a gitbills-standing.mjs store; by default the pilot's own, standingStoreForPilot, else one in memory),
 * allowScoutPass (false: an aval is recorded and shown but passes nothing) and allowBootstrapScouts (false: an outsider
 * needs verified merges from 2 repository owners, a merged aval, a sponsor line or, W85D, a public GitHub record that
 * opens the Day-0 starter line before their first aval). W85D: githubStanding (false: no record is read),
 * githubStandingFetch (the fetch records are read with; by default the process's public reads when the route reads
 * GitHub with globalThis.fetch, and none when it brings a fetch of its own unless githubStanding is true) and
 * githubStandingWaitMs (GITHUB_RECORD_WAIT_MS: how long a delivery waits for a record; the read goes on). agentsPolicy
 * (false: no AGENTS.md is read; lib/pilot/http.mjs sets it true) holds public pull requests to their repository's
 * AGENTS.md section, read with fetchImpl, through agentsPolicyCache when given (createAgentsPolicyCache's: the outcome
 * shared across deliveries, and the last good policy standing for 24 hours when GitHub does not serve the file).
 * Resolves {status, body}; refusals throw a PilotError (GITHUB_WEBHOOK_ERRORS).
 */
export async function handleGithubPrGateWebhook(options = {}) {
  if (!plain(options)) bad('The webhook options must be an object.');
  const clock = typeof options.now === 'function' ? options.now : Number.isFinite(options.now) ? () => options.now : Date.now;
  const nowMs = clock();
  const headers = options.headers ?? {};
  const deliveries = options.deliveries ?? DEFAULT_DELIVERIES;
  const deliveryId = readHeader(headers, 'x-github-delivery');
  const verified = verifyGithubAppWebhookSignature(options.rawBody, readHeader(headers, 'x-hub-signature-256'), options.secret,
    {deliveryId, deliveries, now: nowMs});
  if (verified.duplicate_delivery)
    return respond(200, {protocol: GITHUB_WEBHOOK_PROTOCOL, ok: true, duplicate_delivery: true, delivery_id: deliveryId});
  try {
    const result = await dispatch(options, nowMs, deliveryId, readHeader(headers, 'x-github-event'));
    if (result.status >= 500) deliveries.release(deliveryId, verified.signature);
    return result;
  } catch (error) {
    deliveries.release(deliveryId, verified.signature);   // a failed delivery runs again when GitHub redelivers it
    throw error;
  }
}

async function dispatch(options, nowMs, deliveryId, event) {
  if (typeof event !== 'string' || !EVENT_RE.test(event)) bad('X-GitHub-Event must name a GitHub event.');
  const payload = parsePayload(webhookBytes(options.rawBody));
  const run = runOptions(options, nowMs, deliveryId, event, typeof payload.action === 'string' ? payload.action : null);
  if (event === 'ping') return respond(200, {protocol: GITHUB_WEBHOOK_PROTOCOL, ok: true, event: 'ping'});
  if (event === 'pull_request') return onPullRequest(run, payload);
  if (event === 'issue_comment') return onIssueComment(run, payload);
  if (event === 'repository') return onRepository(run, payload);
  return ignored(run, 'unsupported_event');
}

function runOptions(options, nowMs, deliveryId, event, action) {
  const {appId, privateKeyPem, githubToken, botLogin, policyMode = 'advisory'} = options;
  const appSet = appId !== undefined && appId !== null && appId !== '';
  const keySet = typeof privateKeyPem === 'string' && privateKeyPem.length > 0;
  if (appSet !== keySet) unconfigured('A GitHub App needs both its id and its private key.');
  if (appSet && !APP_ID_RE.test(String(appId))) unconfigured('The GitHub App id must be a positive integer.');
  if (githubToken !== undefined && githubToken !== null && githubToken !== ''
      && (typeof githubToken !== 'string' || !CREDENTIAL_RE.test(githubToken)))
    unconfigured('The repository webhook credential is not usable.');
  if (botLogin !== undefined && botLogin !== null && botLogin !== '' && (typeof botLogin !== 'string' || !LOGIN_RE.test(botLogin)))
    unconfigured('botLogin must be a GitHub login.');
  if (!['advisory', 'enforce'].includes(policyMode)) unconfigured('policyMode must be advisory or enforce.');
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') unconfigured('No fetch implementation is available.');
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000) unconfigured('timeoutMs must be 1 to 60,000.');
  const maxAge = options.vouchCommentMaxAgeMs ?? VOUCH_COMMENT_MAX_AGE_MS;
  if (!Number.isSafeInteger(maxAge) || maxAge < 1) unconfigured('vouchCommentMaxAgeMs must be a positive integer.');
  const standingStore = options.standingStore ?? null;
  if (standingStore !== null && !isStandingStore(standingStore)) unconfigured('standingStore must be a gitbills-standing store (createStandingStore).');
  const policyCache = options.agentsPolicyCache ?? null;
  if (policyCache !== null && !(typeof policyCache === 'object' && typeof policyCache.peek === 'function' && typeof policyCache.begin === 'function'))
    unconfigured('agentsPolicyCache must come from createAgentsPolicyCache.');
  const pilot = pilotStore(options.pilot);
  const day0Wait = options.githubStandingWaitMs ?? GITHUB_RECORD_WAIT_MS;
  if (!Number.isSafeInteger(day0Wait) || day0Wait < 1 || day0Wait > DAY0_WAIT_MAX_MS) unconfigured('githubStandingWaitMs must be 1 to 60,000.');
  return {
    event, action, deliveryId, nowMs, fetchImpl, timeoutMs, policyMode,
    standing: standingStore ?? (pilot ? standingStoreForPilot(pilot) : DEFAULT_STANDING),
    allowScoutPass: options.allowScoutPass === true,
    allowBootstrapScouts: options.allowBootstrapScouts === true,
    githubStandingFetch: githubStandingFetchOf(options, fetchImpl),
    githubStandingWaitMs: day0Wait,
    agentsPolicy: options.agentsPolicy === true,
    agentsPolicyCache: policyCache,
    origin: cleanGateOrigin(options.origin ?? 'https://valun.tech'),
    pilot: options.pilot ?? null,
    acceptPilotPasses: options.acceptPilotPasses === true,
    appConfigured: appSet, appId: appSet ? String(appId) : null, appIdNumber: appSet ? Number(appId) : null,
    privateKeyPem: keySet ? privateKeyPem : null,
    githubToken: typeof githubToken === 'string' && githubToken ? githubToken : null,
    postBack: typeof options.postBack === 'boolean' ? options.postBack : undefined,
    botLogin: typeof botLogin === 'string' && botLogin ? botLogin.toLowerCase() : null,
    allowPrivate: options.allowPrivateRepos === true,
    vouchCommentMaxAgeMs: maxAge,
    vouches: options.vouches ?? DEFAULT_VOUCHES,
    tokens: options.tokens instanceof Map ? options.tokens : DEFAULT_TOKENS,
  };
}

// W85D: the fetch a scout's public GitHub record is read with for the Day-0 starter line, or null for none: none with
// githubStanding: false; githubStandingFetch when given; else, when the route reads GitHub with globalThis.fetch (as
// lib/pilot/http.mjs does unless cfg brings a fetch of its own), the process's public reads (defaultPublicGitHubFetch: the
// passports' cache and search budget, with the server's public credential); a route with a fetch of its own (a test's
// GitHub) reads none unless githubStanding is true, and then reads through that fetch.
function githubStandingFetchOf(options, fetchImpl) {
  const on = options.githubStanding ?? null, own = options.githubStandingFetch ?? null;
  if (on !== null && typeof on !== 'boolean') unconfigured('githubStanding must be true or false.');
  if (own !== null && typeof own !== 'function') unconfigured('githubStandingFetch must be a function.');
  if (on === false) return null;
  if (own !== null) return own;
  if (fetchImpl === globalThis.fetch) return defaultPublicGitHubFetch;
  return on === true ? fetchImpl : null;
}

/** The route's GitHub settings from the environment. The App key may hold literal \n escapes (one-line secrets). */
export function githubWebhookOptionsFromEnv(env = process.env) {
  const value = name => (typeof env[name] === 'string' && env[name].trim() ? env[name].trim() : undefined);
  const pem = value('GITBILLS_GITHUB_APP_PRIVATE_KEY');
  const postBack = value('GITBILLS_GITHUB_POST_BACK');
  return {
    secret: value('GITBILLS_GITHUB_WEBHOOK_SECRET'),
    appId: value('GITBILLS_GITHUB_APP_ID'),
    privateKeyPem: pem ? pem.replace(/\\n/g, '\n') : undefined,
    githubToken: value('GITBILLS_GITHUB_TOKEN'),
    postBack: postBack === 'true' ? true : postBack === 'false' ? false : undefined,
    botLogin: value('GITBILLS_GITHUB_BOT_LOGIN'),
    policyMode: value('GITBILLS_GITHUB_POLICY_MODE') === 'enforce' ? 'enforce' : 'advisory',
  };
}
