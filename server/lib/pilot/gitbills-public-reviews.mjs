// gitbills-public-reviews/1 (Wave 86B): commit-pinned public execution reviews and co-signs, read from a public pull
// request's own GitHub conversation, with no GitHub App installed anywhere.
//
// A person who checks out a pull request and runs it often says so in a comment: the tests failing before the change,
// passing after it, on the exact commit they ran. This module reads those comments (GET /repos/<owner>/<repo>/issues/
// <number>/comments) and keeps only what it can check, never what the comment says:
//   - who wrote it: an account GitHub types User (never Bot or Organization), a login by GitHub's rule with no [bot]
//     form, a numeric account id, and never the pull request's own author (a self-review or a self-co-sign never counts;
//     with no author known, nothing counts);
//   - which commit it names: a run of 7 to 40 hex digits in the comment that the pull request's current head commit
//     starts with, so a review of an older commit stops counting the moment the head moves (a new push or a force-push);
//   - what kind it is, the first of three that holds, each with that commit named:
//       gitbills_proof          gitbills-proof/1 and `PROVEN` in the comment;
//       scout_cosign            a line `/gitbills vouch <sha> --scout` (or `/valun vouch`), the sha the head's prefix;
//       fail_before_pass_after  a fail-before marker (**Fail before.**, **Fail-before.** or Fail-before:) and a
//                               pass-after marker (**Pass after.**, **Pass-after.** or Pass-after:).
// Only the first 16,384 characters of a comment are read, and a quoted line (one that starts with >) is not the
// commenter's own words, so quoting someone else's review never makes the quoter a reviewer. Every pattern here runs in
// linear time: plain substring searches, one bounded hex run, and a line-anchored co-sign pattern on one trimmed line.
//
// What comes out (parsePublicExecutionReviews) is metadata only: the comment's id and its address on github.com (built
// from the validated repository, number and id), the reviewer's login and account id, the kind and its fixed label, the
// hex prefix that matched and the comment's time. One review per reviewer (their newest), at most 10, newest first.
// No word of a comment's body ever leaves this module: no JSON, page or cache holds it, so nothing a comment says can
// reach a page as markup, a forbidden word or an instruction. What it means: a public comment by another person names
// this commit and reports a run; GitBills checks the comment, its author and the commit, not the run itself.
//
// createPublicReviewsCache: the reads behind it. Up to two reads of GitHub per pull request and head commit: the first
// 50 comments, and when GitHub's Link header names a later last page, that page too (the newest comments, where a
// review usually is). Each read is api.github.com only, redirects refused, 3.5 seconds and 512 KiB at most; a read in
// flight is shared, a result kept 5 minutes, and GitHub's rate limit or any failure is null (kept a minute, or as long
// as GitHub asks), so a failed read never breaks a receipt. An answer github-public-fetch.mjs served from memory because
// GitHub failed (stale-if-error) is a failure here: no verdict ever rests on comments that may since have been deleted.
//
// W86-RT (the red team of Wave 86B):
//   - who never counts, besides the author: the repository's owner (its login in the address, in any case, its account
//     id when the receipt names it, and any comment GitHub marks author_association OWNER), the author's own account id
//     under any login (prAuthorId: a renamed login is the same account), and GitHub's ghost account (a deleted one);
//   - what is read: only the words GitHub shows. An HTML comment (<!-- ... -->) is dropped before anything is matched,
//     so a review hidden from every reader of the thread never counts;
//   - a comment counts for one head commit: the first one it was seen naming (pinnedHeadOf, and the reader's own memory
//     of PUBLIC_REVIEWS_PIN_MAX comments). A 7-hex prefix takes seconds to grind into a new commit, so without this a
//     force-push could carry an old review over to a commit nobody ran;
//   - the reads: admit() is asked before each GitHub read (the first page and the last one), a last page that was not
//     read keeps the answer a minute only (or as long as GitHub asks), and once GitHub says its limit is reached no read
//     starts until it resets.

export const PUBLIC_REVIEWS_PROTOCOL = 'gitbills-public-reviews/1';
// The bounded prefix of a comment that is read, the reviews kept, and the comments one answer reads at most.
export const PUBLIC_REVIEWS_SCAN_CHARS = 16_384;
export const PUBLIC_REVIEWS_MAX = 10;
export const PUBLIC_REVIEWS_PER_PAGE = 50;
export const PUBLIC_REVIEWS_MAX_COMMENTS = 2 * PUBLIC_REVIEWS_PER_PAGE;
// The reads: bytes and time per page, how long a result and a failure are kept, and how many pull requests are kept.
export const PUBLIC_REVIEWS_MAX_BYTES = 524_288;
export const PUBLIC_REVIEWS_TIMEOUT_MS = 3500;
export const PUBLIC_REVIEWS_CACHE_MS = 300_000;
export const PUBLIC_REVIEWS_RETRY_MS = 60_000;
export const PUBLIC_REVIEWS_CACHE_MAX = 512;
// W86-RT: the comments the reader remembers the head commit of (the first one each was seen naming), least recently seen
// out first.
export const PUBLIC_REVIEWS_PIN_MAX = 8192;
// W86-RT: GitHub's login for a deleted account (its comments stay, under this name, and name nobody).
export const PUBLIC_REVIEWS_GHOST_LOGIN = 'ghost';

const deepFreeze = o => {
  for (const v of Object.values(o)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
};
// The three kinds, in the order they are tried, with the label every page and JSON shows for each.
export const PUBLIC_REVIEW_KINDS = Object.freeze(['gitbills_proof', 'scout_cosign', 'fail_before_pass_after']);
export const PUBLIC_REVIEW_KIND_LABELS = deepFreeze({
  gitbills_proof: 'Execution proof (gitbills-proof/1)',
  scout_cosign: 'Public co-sign (--scout)',
  fail_before_pass_after: 'Fail-before / pass-after execution review',
});
export const PUBLIC_REVIEW_FAIL_MARKERS = Object.freeze(['**Fail before.**', '**Fail-before.**', 'Fail-before:']);
export const PUBLIC_REVIEW_PASS_MARKERS = Object.freeze(['**Pass after.**', '**Pass-after.**', 'Pass-after:']);

const GITHUB_API = 'https://api.github.com';
const LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$/;
// The pull request's author as the receipt names it: a person's login, or a bot's login with its [bot] form.
const AUTHOR_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}(?:\[bot\])?$/;
const REPO_RE = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})$/;
const HEAD_RE = /^[0-9a-f]{40}$/i;
const PREFIX_RE = /^[0-9a-f]{7,40}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2})$/;
const PR_NUMBER_MAX = 9_999_999;
// A run of 7 to 40 hex digits standing alone (a word boundary on both sides): bounded, so linear over the text.
const HEX_RUN_RE = /\b[0-9a-f]{7,40}\b/gi;
// The co-sign line, read on one trimmed line (no leading or trailing space left to backtrack over).
const SCOUT_LINE_RE = /^\/(?:gitbills|valun)\s+vouch\s+([0-9a-fA-F]{7,40})\s+--scout$/;

const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
// One field of a value from outside, read as its own data property only: never inherited, never through a getter.
function own(o, key) {
  const d = Object.getOwnPropertyDescriptor(o, key);
  return d !== undefined && Object.hasOwn(d, 'value') ? d.value : undefined;
}
const isLogin = v => typeof v === 'string' && LOGIN_RE.test(v);
const isId = v => Number.isSafeInteger(v) && v > 0;
const isoOrNull = v => (typeof v === 'string' && v.length <= 40 && ISO_RE.test(v) && Number.isFinite(Date.parse(v)) ? new Date(Date.parse(v)).toISOString() : null);
const headOf = v => (typeof v === 'string' && HEAD_RE.test(v) ? v.toLowerCase() : null);
const authorKeyOf = v => (typeof v === 'string' && AUTHOR_RE.test(v) ? v.toLowerCase() : null);
// The pull request's thread on github.com: {display, number}, or null.
function threadOf(repo, prNumber) {
  const m = typeof repo === 'string' ? REPO_RE.exec(repo) : null;
  if (!m || [m[1], m[2]].some(part => part === '.' || part === '..')) return null;
  return Number.isSafeInteger(prNumber) && prNumber >= 1 && prNumber <= PR_NUMBER_MAX ? {display: repo, number: prNumber} : null;
}
/** A review comment's address on github.com, from the validated repository, number and comment id alone. */
export const publicReviewCommentUrl = (repo, prNumber, commentId) => `https://github.com/${repo}/pull/${prNumber}#issuecomment-${commentId}`;
// W86-RT: the repository's owner as the address names it (lowercase), or null.
const ownerKeyOf = repo => {
  const m = typeof repo === 'string' ? REPO_RE.exec(repo) : null;
  return m && m[1] !== '.' && m[1] !== '..' ? m[1].toLowerCase() : null;
};

// W86-RT: the text GitHub shows: every HTML comment dropped (<!-- to -->, the empty forms <!--> and <!---> too; one left
// open hides the rest, as GitHub's renderer does). One pass of indexOf, so linear.
function visibleText(text) {
  const parts = [];
  let at = 0;
  for (;;) {
    const open = text.indexOf('<!--', at);
    if (open < 0) break;
    parts.push(text.slice(at, open));
    if (text.startsWith('>', open + 4)) { at = open + 5; continue; }
    if (text.startsWith('->', open + 4)) { at = open + 6; continue; }
    const close = text.indexOf('-->', open + 4);
    if (close < 0) return parts.join('');
    at = close + 3;
  }
  parts.push(text.slice(at));
  return parts.join('');
}
// The commenter's own words: what GitHub shows, every line that is not quoted (after leading spaces, no >).
const ownWords = text => visibleText(text).split('\n').filter(line => !line.trimStart().startsWith('>')).join('\n');
// The first run of 7 to 40 hex digits in the text that the head commit starts with (lowercase), or null.
function headPrefixIn(text, head) {
  for (const m of text.matchAll(HEX_RUN_RE)) {
    const run = m[0].toLowerCase();
    if (head.startsWith(run)) return run;
  }
  return null;
}
// What kind of review the text is for this head commit: {kind, prefix}, or null.
function reviewKindOf(text, head) {
  if (text.includes('gitbills-proof/1') && text.includes('`PROVEN`')) {
    const prefix = headPrefixIn(text, head);
    if (prefix) return {kind: 'gitbills_proof', prefix};
  }
  for (const line of text.split('\n')) {
    const m = SCOUT_LINE_RE.exec(line.trim());
    if (m && head.startsWith(m[1].toLowerCase())) return {kind: 'scout_cosign', prefix: m[1].toLowerCase()};
  }
  if (PUBLIC_REVIEW_FAIL_MARKERS.some(s => text.includes(s)) && PUBLIC_REVIEW_PASS_MARKERS.some(s => text.includes(s))) {
    const prefix = headPrefixIn(text, head);
    if (prefix) return {kind: 'fail_before_pass_after', prefix};
  }
  return null;
}

// One comment as a review of this head, or null (see the header for every rule). who: {authorKey, authorId, ownerKey,
// ownerId}, the author's and the repository owner's login (lowercase) and account id, each null when not known.
function reviewOf(c, head, who, thread) {
  if (!plain(c)) return null;
  const user = own(c, 'user');
  if (!plain(user) || own(user, 'type') !== 'User') return null;
  const login = own(user, 'login'), reviewerId = own(user, 'id'), id = own(c, 'id'), body = own(c, 'body');
  if (!isLogin(login) || login.toLowerCase().endsWith('[bot]') || !isId(reviewerId) || login.toLowerCase() === who.authorKey) return null;
  if (!isId(id) || typeof body !== 'string') return null;
  // W86-RT: never the repository's owner (by login, account id or GitHub's own OWNER mark), never the author's account
  // under another login, never a deleted account.
  const key = login.toLowerCase();
  if (key === who.ownerKey || key === PUBLIC_REVIEWS_GHOST_LOGIN || own(c, 'author_association') === 'OWNER') return null;
  if (reviewerId === who.authorId || reviewerId === who.ownerId) return null;
  const found = reviewKindOf(ownWords(body.slice(0, PUBLIC_REVIEWS_SCAN_CHARS)), head);
  if (!found) return null;
  return {
    comment_id: id,
    comment_url: thread ? publicReviewCommentUrl(thread.display, thread.number, id) : null,
    reviewer: login,
    reviewer_id: reviewerId,
    kind: found.kind,
    kind_label: PUBLIC_REVIEW_KIND_LABELS[found.kind],
    matched_sha_prefix: found.prefix,
    created_at: isoOrNull(own(c, 'created_at')),
  };
}
// Newest first: by the comment's time when both have one, then by comment id (GitHub's ids grow with time).
const timeOf = r => (r.created_at === null ? -1 : Date.parse(r.created_at));
const newestFirst = (a, b) => (timeOf(b) - timeOf(a)) || (b.comment_id - a.comment_id);
const emptyResult = head => ({protocol: PUBLIC_REVIEWS_PROTOCOL, head_sha: head, verified_count: 0, reviews: []});

/**
 * The commit-pinned public execution reviews of one pull request's head commit, from its GitHub issue comments (the
 * array GET /repos/<owner>/<repo>/issues/<number>/comments answers; at most PUBLIC_REVIEWS_MAX_COMMENTS are read).
 * Options: prAuthor (the pull request's author: a login, or a bot's [bot] login; anything else and nothing counts),
 * headSha (its 40-hex head commit; anything else is {head_sha: null, verified_count: 0, reviews: []}), repo (owner/repo
 * as the address names it) and prNumber, for each review's comment_url (null without them). W86-RT: the repository's
 * owner (repo's first part) never counts; prAuthorId and repoOwnerId (account ids, when known) never count either, under
 * any login; pinnedHeadOf(commentId), when given, names the head commit a comment was first seen naming (or null), and a
 * comment pinned to another head is not read.
 * Returns {protocol, head_sha, verified_count, reviews: [{comment_id, comment_url, reviewer, reviewer_id, kind,
 * kind_label, matched_sha_prefix, created_at}]}: one per reviewer (the newest of theirs), at most 10, newest first.
 * Never echoes a comment's body; never throws.
 */
export function parsePublicExecutionReviews(comments, {prAuthor, prAuthorId = null, repoOwnerId = null, headSha, repo = null, prNumber = null,
  pinnedHeadOf = null} = {}) {
  const head = headOf(headSha);
  if (head === null) return emptyResult(null);
  const authorKey = authorKeyOf(prAuthor);
  if (authorKey === null) return emptyResult(head);
  const thread = threadOf(repo, prNumber);
  const who = {authorKey, authorId: isId(prAuthorId) ? prAuthorId : null, ownerKey: ownerKeyOf(repo), ownerId: isId(repoOwnerId) ? repoOwnerId : null};
  const pinnedElsewhere = commentId => {
    if (typeof pinnedHeadOf !== 'function') return false;
    try {
      const pinned = pinnedHeadOf(commentId);
      return typeof pinned === 'string' && pinned !== head;
    } catch {
      return true;   // a pin that cannot be read is not a head this comment was seen naming
    }
  };
  const kept = new Map();
  try {
    const list = Array.isArray(comments) ? comments : [];
    const n = Math.min(list.length, PUBLIC_REVIEWS_MAX_COMMENTS);
    for (let i = 0; i < n; i++) {
      let review = null;
      try { review = reviewOf(list[i], head, who, thread); } catch { review = null; }
      if (!review || pinnedElsewhere(review.comment_id)) continue;
      const had = kept.get(review.reviewer_id);
      if (!had || newestFirst(review, had) <= 0) kept.set(review.reviewer_id, review);
    }
  } catch {
    // an array that cannot be read keeps what was read before it failed
  }
  const reviews = [...kept.values()].sort(newestFirst).slice(0, PUBLIC_REVIEWS_MAX);
  return {protocol: PUBLIC_REVIEWS_PROTOCOL, head_sha: head, verified_count: reviews.length, reviews};
}

// ---------- the reads ----------

// A response's body as JSON, read to at most maxBytes (a longer one is cancelled, never read whole), or undefined.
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
          return undefined;
        }
        chunks.push(Buffer.from(v.buffer, v.byteOffset, v.byteLength));
      }
      return JSON.parse(Buffer.concat(chunks, size).toString('utf8'));
    }
    const text = typeof res.text === 'function' ? String(await res.text()) : '';
    return Buffer.byteLength(text) > maxBytes ? undefined : JSON.parse(text);
  } catch {
    return undefined;
  }
}
async function dropBody(res) {
  try { await res?.body?.cancel?.(); } catch { /* nothing to release */ }
}
// The page GitHub's Link header names last (rel="last"), or null. Read in parts, each pattern linear.
function lastPageOf(link) {
  if (typeof link !== 'string' || link.length > 4096) return null;
  for (const part of link.split(',').slice(0, 8)) {
    if (!/;\s*rel="last"/.test(part)) continue;
    const m = /[?&]page=([1-9][0-9]{0,5})(?:[&>#]|$)/.exec(part);
    return m ? Number(m[1]) : null;
  }
  return null;
}
const WAIT_MIN_MS = 1000;
const WAIT_MAX_MS = 900_000;
const waitWithin = ms => Math.min(WAIT_MAX_MS, Math.max(WAIT_MIN_MS, Number.isFinite(ms) ? Math.ceil(ms) : PUBLIC_REVIEWS_RETRY_MS));

// One page of comments: {kind: 'ok', list, last}, {kind: 'limited', waitMs} or {kind: 'failed'}. Never throws.
async function readPage(fetchImpl, url, {timeoutMs, maxBytes, credential, clock}) {
  let res;
  try {
    res = await fetchImpl(url, {method: 'GET', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
      headers: {Accept: 'application/vnd.github+json', 'User-Agent': PUBLIC_REVIEWS_PROTOCOL, 'X-GitHub-Api-Version': '2022-11-28',
        ...(credential ? {Authorization: `Bearer ${credential}`} : {})}});
  } catch {
    return {kind: 'failed'};
  }
  if (!res || typeof res !== 'object' || !Number.isInteger(res.status)) return {kind: 'failed'};
  const header = name => {
    try { const v = res.headers?.get?.(name); return typeof v === 'string' ? v : null; } catch { return null; }
  };
  if (res.status === 429 || (res.status === 403 && (header('x-ratelimit-remaining') === '0' || header('retry-after') !== null))) {
    await dropBody(res);
    const after = Number(header('retry-after')), reset = Number(header('x-ratelimit-reset'));
    const waitMs = header('retry-after') !== null && Number.isFinite(after) && after >= 0 ? after * 1000
      : header('x-ratelimit-reset') !== null && Number.isFinite(reset) ? reset * 1000 - clock() : PUBLIC_REVIEWS_RETRY_MS;
    return {kind: 'limited', waitMs: waitWithin(waitMs)};
  }
  // Anything but a 200, and a 200 github-public-fetch.mjs kept from before because GitHub failed now (stale-if-error).
  if (res.status !== 200 || header('x-gitbills-public-cache') === 'stale') {
    await dropBody(res);
    return {kind: 'failed'};
  }
  const list = await readJsonCapped(res, maxBytes);
  return Array.isArray(list) ? {kind: 'ok', list, last: lastPageOf(header('link'))} : {kind: 'failed'};
}

/**
 * The public reviews' reader and its cache (see the header). Options: fetchImpl (globalThis.fetch; the network passes
 * github-public-fetch.mjs's), githubToken (a credential for api.github.com, sent with each read when given), maxEntries
 * (512 pull requests and head commits, least recently used out first), ttlMs (5 minutes), retryMs (a failure's minute),
 * timeoutMs (3.5 seconds a read), maxBytes (512 KiB a page), maxPins (W86-RT: 8,192 comments' first head commit), clock
 * (ms).
 * read(ref, {headSha, prAuthor, prAuthorId, repoOwnerId, pinnedHeadOf, admit, waitMs}): ref {owner, name, display, number}
 * as the receipt's address validated it; prAuthorId and repoOwnerId (W86-RT) the account ids the receipt names, and
 * pinnedHeadOf(commentId) a caller's own memory of the head a comment was first seen naming (the ledger's), beside the
 * reader's. Resolves parsePublicExecutionReviews's result with comments_scanned (how many comments were read) and
 * complete (false when GitHub holds comments neither read covered), or null: no head, no author, GitHub limited or
 * failing, or admit() returning false before the first read. W86-RT: admit() is asked before each read GitHub has to
 * answer (the first page, then the last one: refused, the answer goes without it and is kept retryMs); while GitHub's
 * limit holds, no read starts. waitMs: resolve null when the read takes longer (it goes on and keeps its result for the
 * next reader). Never rejects.
 */
export function createPublicReviewsCache({fetchImpl = globalThis.fetch, githubToken = null, maxEntries = PUBLIC_REVIEWS_CACHE_MAX,
  ttlMs = PUBLIC_REVIEWS_CACHE_MS, retryMs = PUBLIC_REVIEWS_RETRY_MS, timeoutMs = PUBLIC_REVIEWS_TIMEOUT_MS, maxBytes = PUBLIC_REVIEWS_MAX_BYTES,
  maxPins = PUBLIC_REVIEWS_PIN_MAX, clock = Date.now} = {}) {
  if (typeof fetchImpl !== 'function') throw new TypeError('fetchImpl must be a function');
  if (typeof clock !== 'function') throw new TypeError('clock must be a function');
  for (const [name, v] of Object.entries({maxEntries, ttlMs, retryMs, timeoutMs, maxBytes, maxPins})) {
    if (!Number.isSafeInteger(v) || v < 1 || v > 1_000_000_000) throw new TypeError(`${name} must be a positive integer`);
  }
  const credential = typeof githubToken === 'string' ? githubToken.trim() : '';
  const entries = new Map();   // key -> {at, keepMs, value}, least recently used first
  const flights = new Map();   // key -> the read in flight
  const pins = new Map();      // W86-RT: comment id -> the head commit it was first seen naming, least recently seen first
  let coolUntil = 0;           // W86-RT: GitHub said its limit is reached: no read starts before this
  const cool = waitMs => { coolUntil = Math.max(coolUntil, clock() + waitMs); };
  // admit() as a yes or no: one that throws is a no.
  const admits = admit => {
    if (typeof admit !== 'function') return true;
    try { return admit() !== false; } catch { return false; }
  };
  // The head each review's comment names, kept for the first head it was seen naming (a later one never replaces it).
  const pinAll = (reviews, head) => {
    for (const r of reviews) {
      const first = pins.get(r.comment_id) ?? head;
      pins.delete(r.comment_id);
      pins.set(r.comment_id, first);
    }
    while (pins.size > maxPins) pins.delete(pins.keys().next().value);
  };
  const remember = (key, entry) => {
    entries.delete(key);
    entries.set(key, entry);
    while (entries.size > maxEntries) entries.delete(entries.keys().next().value);
  };
  const fresh = (key, nowMs) => {
    const e = entries.get(key);
    if (!e) return null;
    if (!(nowMs >= e.at && nowMs - e.at < e.keepMs)) {
      entries.delete(key);
      return null;
    }
    remember(key, e);
    return e;
  };
  async function readComments(ref, head, author, {authorId, ownerId, pinnedHeadOf, admit}) {
    const base = `${GITHUB_API}/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.name)}/issues/${ref.number}/comments?per_page=${PUBLIC_REVIEWS_PER_PAGE}`;
    const opts = {timeoutMs, maxBytes, credential, clock};
    const first = await readPage(fetchImpl, base, opts);
    if (first.kind === 'limited') cool(first.waitMs);
    if (first.kind !== 'ok') return {value: null, keepMs: first.kind === 'limited' ? first.waitMs : retryMs};
    let list = first.list.slice(0, PUBLIC_REVIEWS_PER_PAGE);
    let complete = first.last === null || first.last <= 1;
    let keepMs = ttlMs;
    if (first.last !== null && first.last > 1) {
      // W86-RT: the last page is a read of its own, asked of admit() too; an answer without it (refused, limited or
      // failed) is kept a minute (or as long as GitHub asks), never the 5 minutes of a whole one.
      const lastPage = clock() >= coolUntil && admits(admit) ? await readPage(fetchImpl, `${base}&page=${first.last}`, opts) : {kind: 'refused'};
      if (lastPage.kind === 'ok') {
        const seen = new Set(list.map(c => (plain(c) ? own(c, 'id') : undefined)));
        list = list.concat(lastPage.list.slice(0, PUBLIC_REVIEWS_PER_PAGE).filter(c => !(plain(c) && seen.has(own(c, 'id')))));
        complete = first.last === 2;
      } else {
        if (lastPage.kind === 'limited') cool(lastPage.waitMs);
        keepMs = lastPage.kind === 'limited' ? lastPage.waitMs : retryMs;
      }
    }
    // A comment counts for the first head it was seen naming: the reader's memory, then the caller's.
    const pinnedHead = id => pins.get(id) ?? (typeof pinnedHeadOf === 'function' ? pinnedHeadOf(id) : null);
    const parsed = parsePublicExecutionReviews(list, {prAuthor: author, prAuthorId: authorId, repoOwnerId: ownerId, headSha: head, repo: ref.display,
      prNumber: ref.number, pinnedHeadOf: pinnedHead});
    pinAll(parsed.reviews, head);
    return {value: {...parsed, comments_scanned: list.length, complete}, keepMs};
  }
  function read(ref, {headSha, prAuthor, prAuthorId = null, repoOwnerId = null, pinnedHeadOf = null, admit = null, waitMs = null} = {}) {
    try {
      const thread = plain(ref) && typeof ref.owner === 'string' && typeof ref.name === 'string' && ref.display === `${ref.owner}/${ref.name}`
        ? threadOf(ref.display, ref.number) : null;
      const head = headOf(headSha), author = authorKeyOf(prAuthor);
      if (!thread || head === null || author === null) return Promise.resolve(null);
      const authorId = isId(prAuthorId) ? prAuthorId : null, ownerId = isId(repoOwnerId) ? repoOwnerId : null;
      const key = `${thread.display.toLowerCase()}#${thread.number}@${head}|${author}|${authorId ?? ''}|${ownerId ?? ''}`;
      const kept = fresh(key, clock());
      if (kept) return Promise.resolve(kept.value);
      let flight = flights.get(key);
      if (!flight) {
        // W86-RT: while GitHub's limit holds no read starts, and admit() is not asked.
        if (clock() < coolUntil || !admits(admit)) return Promise.resolve(null);
        flight = readComments({owner: ref.owner, name: ref.name, display: thread.display, number: thread.number}, head, prAuthor,
          {authorId, ownerId, pinnedHeadOf, admit})
          .catch(() => ({value: null, keepMs: retryMs}))
          .then(({value, keepMs}) => {
            remember(key, {at: clock(), keepMs, value});
            return value;
          })
          .finally(() => { flights.delete(key); });
        flights.set(key, flight);
      }
      if (!Number.isFinite(waitMs) || waitMs <= 0) return flight;
      let timer;
      const late = new Promise(resolve => { timer = setTimeout(resolve, waitMs, null); });
      return Promise.race([flight, late]).finally(() => clearTimeout(timer));
    } catch {
      return Promise.resolve(null);
    }
  }
  return Object.freeze({
    read,
    // The answers kept go; the pins stay (what a comment was first seen naming is not an answer to forget).
    clear: () => { entries.clear(); },
    /** W86-RT: the head commit a comment was first seen naming here, or null. */
    pinnedHeadOf: commentId => pins.get(commentId) ?? null,
    get size() { return entries.size; },
  });
}
