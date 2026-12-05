/**
 * Standalone GitHub pull-request queue triage (valun-triage/1, Wave 75). Zero dependencies; browser-safe: no Node
 * built-ins (a token is read from process.env only where a process exists).
 *
 * triageGithubRepo({repo, limit = 15, token, fetchImpl}) reads one repository's open pull requests from the GitHub REST
 * API, and only from https://api.github.com (redirects refused, every read bounded and timed, a token sent nowhere
 * else), judges each one offline and sorts the queue for its maintainers:
 *   - each diff (at most 262,144 bytes; GitHub's HTTP 406 for a larger one lands in skipped_too_large) goes through the
 *     unified gate (valun-gate/1: Layer 1 anti-slop, the repository's VOUCHED.td from the default branch, returning
 *     contributors and known maintenance bots fast-tracked) and the 14-rule static security scan (runDeepStaticSignals);
 *   - L2-1: GitHub reports a maintainer whose organization membership is private as CONTRIBUTOR or NONE to everyone
 *     else. An author who merged one of the 15 most recently closed pull requests (merged_by), or whom the default
 *     branch's CODEOWNERS names (@login, never a team), is read as a COLLABORATOR;
 *   - queue-level detectors: micro_pr_burst (three or more open pull requests from one author who is neither a
 *     maintainer nor a bot, opened within 24 hours, or each adding at most 12 lines) and vendor_integration_listing (an
 *     unvouched newcomer adding files under providers/, integrations/, vendors/, partners/, plugins/, community/,
 *     llms/, models/ or adapters/, or titling the change as a provider or integration);
 *   - buckets: attention_required (slop, a denounced author, a critical or high security signal, a truncated diff, a
 *     failed micro-task, an edit to VOUCHED.td), batch_triage_bursts_and_vendors, ready_for_review (the gate passes) and
 *     newcomers_awaiting_vouch (a clean diff no list, association, endorsement or bond vouches for yet).
 * Nothing is written, posted or kept. Python's triage_github_repo (python/src/valun/triage.py) gives the same result
 * for the same GitHub answers, byte for byte once written as JSON; formatTriageTerminal and formatTriageMarkdown render
 * it, every title, login and path sanitized (terminal CSI/OSC sequences stripped, hidden and bidi characters shown as
 * [U+XXXX], Markdown escaped so a pasted report renders no HTML and mentions nobody).
 */
import {utf8} from './bytes.js';
import {evaluateUnifiedPrGate, lookupVouchedTd, parseVouchedTd} from './gate.js';
import {parseUnifiedDiff} from './slop_gate.js';
import {runDeepStaticSignals} from './security_scan.js';

export const TRIAGE_PROTOCOL = 'valun-triage/1';
export const TRIAGE_GITHUB_API = 'https://api.github.com';
export const TRIAGE_DEFAULT_LIMIT = 15;
export const TRIAGE_MAX_LIMIT = 50;
export const TRIAGE_MCP_MAX_LIMIT = 20;
export const TRIAGE_MAX_DIFF_BYTES = 262_144;
export const TRIAGE_RECENT_CLOSED = 15;
/** The buckets, in the order a report shows them. */
export const TRIAGE_BUCKETS = Object.freeze(['attention_required', 'ready_for_review', 'batch_triage_bursts_and_vendors', 'newcomers_awaiting_vouch']);
export const VOUCHED_TD_PATHS = Object.freeze(['.github/VOUCHED.td', 'VOUCHED.td']);
/** Where GitHub looks for CODEOWNERS on a branch, in its order. */
export const CODEOWNERS_PATHS = Object.freeze(['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS']);
export const VENDOR_DIRECTORIES = Object.freeze(['providers', 'integrations', 'vendors', 'partners', 'plugins', 'community', 'llms', 'models', 'adapters']);

const USER_AGENT = 'valun-triage/1';
const API_VERSION = '2022-11-28';
const TIMEOUT_MS = 15_000;
const REPO_JSON_MAX = 1_048_576;
const PR_JSON_MAX = 1_048_576;
const LIST_BASE_MAX = 65_536;
const LIST_PER_PR_MAX = 262_144;
const CONTENTS_MAX = 262_144;
const DIFF_BATCH = 4;
const MAX_TITLE_UNITS = 1000;      // what the server's gate reads of a title
const MAX_BODY_UNITS = 16_384;     // ... and of a body
const TITLE_SHOW_CODE_POINTS = 200;
const SIGNALS_SHOWN = 5;
const BURST_MIN = 3;
const BURST_WINDOW_S = 86_400;
const MICRO_MAX_ADDED = 12;
const MAX_SAFE = Number.MAX_SAFE_INTEGER;
const MAINTAINER_ASSOC = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const NEWCOMER_ASSOC = new Set(['NONE', 'FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER']);
const VENDOR_DIR_SET = new Set(VENDOR_DIRECTORIES);
const OWNER_RE = /^[A-Za-z0-9_.-]{1,39}$/;
const NAME_RE = /^[A-Za-z0-9_.-]{1,100}$/;
const LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const BOT_LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\[bot\]$/;
const ASSOC_RE = /^[A-Z_]{1,32}$/;
const TOKEN_RE = /^[\x21-\x7e]{1,512}$/;
const ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
const CODEOWNER_RE = /^@([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))$/;
const VENDOR_TITLE_RE = /\b(?:add(?:s|ed|ing)?|new|introduc(?:e|es|ed|ing)|integrat(?:e|es|ed|ing)|support(?:s|ed|ing)?)\b[^\n]{0,80}?\b(?:providers?|integrations?|plugins?|adapters?|connectors?|vendors?|partners?)\b|^[ \t]*[a-z]+\([ \t]*(?:providers?|integrations?|plugins?|adapters?|vendors?|partners?|community|llms?|models?|connectors?)[ \t]*\)[ \t]*!?:/i;
const UTF8_LENIENT = new TextDecoder('utf-8', {fatal: false, ignoreBOM: true});
const UTF8_STRICT = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
// The statuses that stop a triage wherever they come from.
const FATAL = new Set(['github_unauthorized', 'github_rate_limited', 'redirect_refused', 'network_error']);

const ERRORS = Object.freeze({
  invalid_repo: 'Provide the repository as OWNER/REPO (or https://github.com/OWNER/REPO).',
  invalid_limit: `limit must be a whole number from 1 to ${TRIAGE_MAX_LIMIT}.`,
  invalid_token: 'The GitHub token holds characters a token never has (1 to 512 printable ASCII characters, no spaces); nothing was sent.',
  repo_not_found: 'GitHub found no such repository (or this token cannot read it).',
  private_repo_refused: 'This repository is private: the MCP tool triages public repositories only (run valun triage yourself to read a private one).',
  github_unauthorized: 'GitHub refused the token (HTTP 401): check GITHUB_TOKEN, GH_TOKEN or --token.',
  github_rate_limited: 'GitHub API rate limit reached: set GITHUB_TOKEN or GH_TOKEN (or pass --token) for 5,000 requests an hour, or lower --limit.',
  github_forbidden: 'GitHub refused the request (HTTP 403).',
  github_fetch_failed: 'GitHub answered with an unexpected status.',
  redirect_refused: 'GitHub answered with a redirect, which triage refuses (a renamed or transferred repository: use its current OWNER/REPO).',
  network_error: 'GitHub could not be reached (network error or timeout).',
  too_large: 'A GitHub answer exceeded its size limit.',
  bad_response: 'GitHub returned an answer triage cannot read.',
});

export class TriageError extends Error {
  constructor(code, message = ERRORS[code] ?? code) {
    super(message);
    this.name = 'TriageError';
    this.code = code;
  }
}

const asciiLower = s => s.replace(/[A-Z]+/g, m => m.toLowerCase());
const plainObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const safeInt = v => (Number.isSafeInteger(v) ? v : null);
const cpChar = String.fromCodePoint;
const cpSpan = (a, b) => `${cpChar(a)}-${cpChar(b)}`;
// What String.prototype.trim removes (ECMAScript WhiteSpace and LineTerminator), by code point.
const JS_WS = [0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006,
  0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff];
const JS_WS_CLASS = `[${JS_WS.map(c => cpChar(c)).join('')}]`;
const BLANK_RE = new RegExp(`^${JS_WS_CLASS}*$`);
const isBlank = s => BLANK_RE.test(s);

// ---------------------------------------------------------------------------------------------------------------------
// Display text: one line, terminal-safe and Markdown-ready once escaped. ANSI CSI and OSC sequences become a space,
// every whitespace run one space, and each control, bidi, zero-width, filler, tag or lone surrogate code point a visible
// [U+XXXX] mark; cut to `max` code points.
const ANSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const WS_RUN_RE = new RegExp(`${JS_WS_CLASS}+`, 'gu');
const HIDDEN_RE = new RegExp(`[${cpSpan(0x00, 0x1f)}${cpSpan(0x7f, 0x9f)}${cpChar(0xad)}${cpChar(0x34f)}${cpChar(0x61c)}`
  + `${cpSpan(0x115f, 0x1160)}${cpSpan(0x17b4, 0x17b5)}${cpChar(0x180e)}${cpSpan(0x200b, 0x200f)}${cpSpan(0x2028, 0x202e)}`
  + `${cpSpan(0x2060, 0x206f)}${cpChar(0x3164)}${cpChar(0xfeff)}${cpChar(0xffa0)}${cpSpan(0xfff9, 0xfffb)}${cpSpan(0xe0000, 0xe007f)}`
  + `${cpSpan(0xd800, 0xdfff)}]`, 'gu');
const mark = c => `[U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}]`;

/** One line of untrusted text as triage shows it (see above); `max` counts code points. */
export function triageDisplayText(value, max = TITLE_SHOW_CODE_POINTS) {
  const s = String(value ?? '').replace(ANSI_RE, ' ').replace(WS_RUN_RE, ' ').replace(HIDDEN_RE, mark);
  const points = Array.from(s.replace(/^ +| +$/g, ''));
  return points.length > max ? points.slice(0, max).join('') : points.join('');
}

// Markdown: every ASCII punctuation character backslash-escaped (CommonMark allows it for each), so text can open no
// link, image, emphasis, HTML, table cell or emoji shortcode.
const mdEscape = s => s.replace(/[!-/:-@[-`{-~]/g, c => `\\${c}`);
// A code span for untrusted text: GitHub never reads a mention, a reference or Markdown inside one.
const mdCode = v => {
  const s = triageDisplayText(v, 300).replace(/`/g, "'").replace(/\|/g, '/');
  return `\`${s === '' ? '?' : s}\``;
};

// ---------------------------------------------------------------------------------------------------------------------
// Arguments.
function cleanRepo(repo) {
  let s = typeof repo === 'string' ? repo.replace(/^[ \t]+|[ \t]+$/g, '') : '';
  const url = /^https:\/\/github\.com\/([^/?#]+)\/([^/?#]+?)(?:\.git)?\/?$/i.exec(s);
  if (url) s = `${url[1]}/${url[2]}`;
  const parts = s.split('/');
  if (parts.length !== 2 || !OWNER_RE.test(parts[0]) || !NAME_RE.test(parts[1])
    || parts.some(p => p === '.' || p === '..')) throw new TriageError('invalid_repo');
  return {owner: asciiLower(parts[0]), name: asciiLower(parts[1])};
}

function cleanLimit(limit, max) {
  if (limit === undefined || limit === null) return Math.min(TRIAGE_DEFAULT_LIMIT, max);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > max) {
    throw new TriageError('invalid_limit', `limit must be a whole number from 1 to ${max}.`);
  }
  return limit;
}

/**
 * The token triage sends: `token`, else GITHUB_TOKEN, else GH_TOKEN, each without surrounding spaces or line breaks;
 * null for none (anonymous). Throws invalid_token for a value no token has; the value is never echoed.
 */
export function resolveGithubToken(token, env = globalThis.process?.env ?? {}) {
  const pick = [token, env?.GITHUB_TOKEN, env?.GH_TOKEN]
    .map(v => (typeof v === 'string' ? v.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '') : ''))
    .find(v => v !== '');
  if (pick === undefined) return null;
  if (!TOKEN_RE.test(pick)) throw new TriageError('invalid_token');
  return pick;
}

// A default-branch name as git allows it, conservatively (the server's isSafeDefaultBranch).
function safeBranch(ref) {
  return typeof ref === 'string' && ref.length >= 1 && ref.length <= 100 && /^[A-Za-z0-9._/-]+$/.test(ref)
    && !/^[./-]|[./]$|\.\.|\/\/|\/\.|\.lock$/.test(ref);
}

// ---------------------------------------------------------------------------------------------------------------------
// GitHub transport: GET https://api.github.com only, no redirects, no cookies, every answer read within a byte cap and
// a deadline (the request's timer runs until its body is read).
async function readCapped(res, cap) {
  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let size = 0, over = false;
    try {
      for (;;) {
        let step;
        try { step = await reader.read(); } catch { throw new TriageError('network_error'); }
        if (step.done) break;
        const chunk = step.value instanceof Uint8Array ? step.value : new Uint8Array(step.value);
        if (size + chunk.byteLength > cap) {
          chunks.push(chunk.subarray(0, cap - size));
          size = cap;
          over = true;
          break;
        }
        chunks.push(chunk);
        size += chunk.byteLength;
      }
    } finally {
      if (over) { try { await reader.cancel(); } catch { /* released below */ } }
      try { reader.releaseLock(); } catch { /* already released */ }
    }
    const out = new Uint8Array(size);
    let at = 0;
    for (const c of chunks) { out.set(c, at); at += c.byteLength; }
    return {bytes: out, over};
  }
  let all;
  try {
    if (typeof res.arrayBuffer === 'function') all = new Uint8Array(await res.arrayBuffer());
    else if (typeof res.text === 'function') all = utf8(await res.text());
    else throw new TriageError('bad_response');
  } catch (e) {
    throw e instanceof TriageError ? e : new TriageError('network_error');
  }
  return all.byteLength > cap ? {bytes: all.subarray(0, cap), over: true} : {bytes: all, over: false};
}

async function discard(res) {
  try { await res?.body?.cancel?.(); } catch { /* nothing to release */ }
}

function header(res, name) {
  try { return res?.headers?.get?.(name) ?? null; } catch { return null; }
}

// The code a status other than 200 gets: 401, 429 and an exhausted rate limit stop the triage wherever they come from.
function statusCode(res) {
  if (res.status === 401) return 'github_unauthorized';
  if (res.status === 429 || (res.status === 403 && header(res, 'x-ratelimit-remaining') === '0')) return 'github_rate_limited';
  if (res.status === 403) return 'github_forbidden';
  if (res.status === 404) return 'not_found';
  if (res.status === 406) return 'not_acceptable';
  return 'github_fetch_failed';
}

// GET {api}{path}; `read(res)` consumes the answer while the request's deadline still runs.
async function ghRequest(ctx, path, accept, read) {
  const url = `${TRIAGE_GITHUB_API}${path}`;
  const headers = {Accept: accept, 'User-Agent': USER_AGENT, 'X-GitHub-Api-Version': API_VERSION};
  if (ctx.token) headers.Authorization = `Bearer ${ctx.token}`;
  ctx.requests++;
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), ctx.timeoutMs) : null;
  try {
    let res;
    try {
      res = await ctx.fetchImpl(url, {method: 'GET', headers, redirect: 'error', credentials: 'omit', ...(controller ? {signal: controller.signal} : {})});
    } catch (e) {
      if (e instanceof TriageError) throw e;
      const why = `${e?.message ?? ''} ${e?.cause?.message ?? ''}`;
      throw new TriageError(/redirect/i.test(why) ? 'redirect_refused' : 'network_error');
    }
    if (!res || typeof res.status !== 'number') throw new TriageError('bad_response');
    let sameUrl = true;
    if (typeof res.url === 'string' && res.url) {
      try { sameUrl = new URL(res.url).href === new URL(url).href; } catch { sameUrl = false; }
    }
    if (res.type === 'opaqueredirect' || res.redirected === true || (res.status >= 300 && res.status < 400) || !sameUrl) {
      await discard(res);
      throw new TriageError('redirect_refused');
    }
    if (res.status !== 200) {
      await discard(res);
      return read(null, statusCode(res), res.status);
    }
    return await read(res, null, 200);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function parseJson(bytes) {
  let text;
  try { text = UTF8_STRICT.decode(bytes); } catch { throw new TriageError('bad_response'); }
  try { return JSON.parse(text); } catch { throw new TriageError('bad_response'); }
}

// A JSON answer, or a TriageError: notFound for 404, the status's own code for anything else but 200.
function getJson(ctx, path, cap, notFound = 'github_fetch_failed') {
  return ghRequest(ctx, path, 'application/vnd.github+json', async (res, code, status) => {
    if (res === null) {
      if (code === 'not_found') throw new TriageError(notFound);
      if (code === 'github_fetch_failed' || code === 'not_acceptable') throw new TriageError('github_fetch_failed', `GitHub answered HTTP ${status}.`);
      throw new TriageError(code);
    }
    const {bytes, over} = await readCapped(res, cap);
    if (over) throw new TriageError('too_large');
    return parseJson(bytes);
  });
}

// A best-effort read (L2-1): undefined when it fails for a reason that does not stop the triage.
async function optional(promise) {
  try {
    return await promise;
  } catch (e) {
    if (e instanceof TriageError && !FATAL.has(e.code)) return undefined;
    throw e;
  }
}

// A file of the default branch through the contents API (raw): its text; undefined for 404 (try the next place); null
// for anything else that is not a file to read (an unsafe branch, another status, an answer over the cap, a blank
// file). 401, 429 and an exhausted rate limit stop the triage. The pull request's head is never read.
function getDefaultBranchFile(ctx, path) {
  if (!safeBranch(ctx.branch)) return Promise.resolve(null);
  return ghRequest(ctx, `/repos/${ctx.owner}/${ctx.name}/contents/${path}?ref=${encodeURIComponent(ctx.branch)}`,
    'application/vnd.github.raw+json', async (res, code) => {
      if (res === null) {
        if (FATAL.has(code)) throw new TriageError(code);
        return code === 'not_found' ? undefined : null;
      }
      const {bytes, over} = await readCapped(res, CONTENTS_MAX);
      if (over) return null;
      const text = UTF8_LENIENT.decode(bytes);
      return isBlank(text) ? null : text;
    });
}

async function firstDefaultBranchFile(ctx, paths) {
  for (const path of paths) {
    const text = await getDefaultBranchFile(ctx, path);
    if (text === undefined) continue;
    return text === null ? null : {path, text};
  }
  return null;
}

// At most `cap` bytes of UTF-8, cut back to a whole character (the server's trimUtf8Buffer): a diff GitHub sends past
// the cap is read as its first 262,144 bytes and marked truncated.
function utf8Boundary(buf, max) {
  let end = Math.min(buf.length, max);
  while (end > 0 && (buf[end - 1] & 0xc0) === 0x80) end--;
  if (end > 0) {
    const lead = buf[end - 1];
    const need = lead < 0x80 ? 1 : (lead & 0xe0) === 0xc0 ? 2 : (lead & 0xf0) === 0xe0 ? 3 : 4;
    if (end - 1 + need > Math.min(buf.length, max)) end--;
  }
  return end;
}
function boundedUtf8(bytes, cap) {
  const decoded = UTF8_LENIENT.decode(bytes.subarray(0, utf8Boundary(bytes, cap)));
  const again = utf8(decoded);
  return again.length <= cap ? decoded : UTF8_LENIENT.decode(again.subarray(0, utf8Boundary(again, cap)));
}

function getDiff(ctx, number) {
  return ghRequest(ctx, `/repos/${ctx.owner}/${ctx.name}/pulls/${number}`, 'application/vnd.github.diff', async (res, code, status) => {
    if (res === null) {
      // GitHub refuses a diff past its limits (300 files or 20,000 lines): the pull request is listed, never dropped.
      if (code === 'not_acceptable') return {skipped: true};
      if (FATAL.has(code)) throw new TriageError(code);
      return {error: `http_${status}`};
    }
    const {bytes, over} = await readCapped(res, TRIAGE_MAX_DIFF_BYTES);
    return {text: over ? boundedUtf8(bytes, TRIAGE_MAX_DIFF_BYTES) : UTF8_LENIENT.decode(bytes), bytes: bytes.length, truncated: over};
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// Reading GitHub's objects.
function loginOf(user) {
  const login = plainObject(user) && typeof user.login === 'string' ? user.login : '';
  return LOGIN_RE.test(login) || BOT_LOGIN_RE.test(login) ? login : null;
}

function isoSeconds(value) {
  const m = typeof value === 'string' ? ISO_RE.exec(value) : null;
  if (!m) return null;
  const [y, mo, d, h, mi, s] = m.slice(1).map(Number);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return null;
  // Days from the civil date (proleptic Gregorian, UTC): the same arithmetic in both clients, no Date parsing.
  const yy = mo <= 2 ? y - 1 : y;
  const era = Math.floor(yy / 400);
  const yoe = yy - era * 400;
  const doy = Math.floor((153 * (mo > 2 ? mo - 3 : mo + 9) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return (era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + s;
}

function readOpenPr(pr) {
  const user = plainObject(pr.user) ? pr.user : null;
  const login = loginOf(user);
  const assocRaw = typeof pr.author_association === 'string' ? pr.author_association : '';
  const createdAt = isoSeconds(pr.created_at) === null ? null : pr.created_at;
  return {
    number: pr.number,
    login,
    loginKey: login === null ? null : asciiLower(login),
    isBot: (user !== null && user.type === 'Bot') || (login !== null && BOT_LOGIN_RE.test(login)),
    assoc: ASSOC_RE.test(assocRaw) ? assocRaw : 'NONE',
    title: typeof pr.title === 'string' ? pr.title.slice(0, MAX_TITLE_UNITS) : '',
    body: typeof pr.body === 'string' ? pr.body.slice(0, MAX_BODY_UNITS) : '',
    draft: pr.draft === true,
    createdAt,
    createdSeconds: createdAt === null ? null : isoSeconds(createdAt),
    effectiveAssoc: null,
    maintainerSource: null,
  };
}

/**
 * The individual owners a CODEOWNERS file names (@login; never @org/team or an e-mail address), ASCII-lowercased,
 * sorted, unique. A line whose first token starts with `#` is a comment, and so is the rest of a line from such a token.
 */
export function parseCodeownersLogins(text) {
  const found = new Set();
  if (typeof text !== 'string') return [];
  for (const raw of text.split('\n').slice(0, 10_000)) {
    const tokens = raw.split(/[ \t\r]+/).filter(Boolean);
    if (!tokens.length || tokens[0].startsWith('#')) continue;
    for (let k = 1; k < tokens.length; k++) {      // tokens[0] is the path pattern
      if (tokens[k].startsWith('#')) break;
      const m = CODEOWNER_RE.exec(tokens[k]);
      if (m) found.add(asciiLower(m[1]));
    }
  }
  return [...found].sort();
}

// ---------------------------------------------------------------------------------------------------------------------
// One pull request: the unified gate and the 14 rules.
function newFilePaths(diff) {
  try {
    return parseUnifiedDiff(diff).files.filter(f => f.isNewFile && typeof f.newPath === 'string').map(f => f.newPath);
  } catch {
    return [];
  }
}

const addsVendorFiles = paths => paths.some(p => p.split('/').slice(0, -1).some(seg => VENDOR_DIR_SET.has(asciiLower(seg))));

const signalView = s => ({rule: s.rule, severity: s.severity, file: s.file === null ? null : triageDisplayText(s.file, 300),
  diff_line: s.diff_line, remediation: s.remediation});

function assessPr(ctx, pr, fetched, severities) {
  const base = {
    pr_number: pr.number,
    pr_url: `https://github.com/${ctx.owner}/${ctx.name}/pull/${pr.number}`,
    title: triageDisplayText(pr.title),
    author: pr.login,
    author_association: pr.assoc,
    effective_association: pr.effectiveAssoc,
    maintainer_source: pr.maintainerSource,
    author_is_bot: pr.isBot,
    draft: pr.draft,
    created_at: pr.createdAt,
  };
  const empty = isBlank(fetched.text);
  let ev;
  if (empty) {
    // As the server's scan answers an empty diff: Layer 1 slop (empty_or_unparseable_diff), no digest.
    ev = {decision: 'reject_slop', pass: false, bond_action: 'forfeit_recommended', slop_detected: true, slop_score: 80,
      slop_reasons: ['empty_or_unparseable_diff'], scope_reasons: [],
      vouch_td_status: ctx.vouchTd ? lookupVouchedTd(ctx.vouchTd.parsed, pr.login ?? '') : null,
      changed_paths: [], lines_added: 0, lines_removed: 0, diff_sha256: null, gate_sha256: null};
  } else {
    const g = evaluateUnifiedPrGate({
      diff: fetched.text,
      repo: `${ctx.owner}/${ctx.name}`,
      pr_number: pr.number,
      pr_author: pr.login ?? '',
      author_association: pr.effectiveAssoc,
      author_is_bot: pr.isBot,
      pr_title: pr.title,
      pr_body: pr.body,
      ...(ctx.vouchTd ? {vouched_td: ctx.vouchTd.text, vouch_file: ctx.vouchTd.path} : {}),
      fast_track_contributors: true,
      fast_track_known_bots: true,
    });
    ev = {...g, vouch_td_status: g.vouch_td ? g.vouch_td.status : null};
  }
  const sec = runDeepStaticSignals(empty ? '' : fetched.text);
  severities.set(pr.number, new Set(sec.signals.map(x => x.severity)));
  const scope = [...ev.scope_reasons];
  if (fetched.truncated && !scope.includes('truncated_diff_manual_review')) scope.push('truncated_diff_manual_review');
  return {
    ...base,
    bucket: null,
    reasons: [],
    queue_flags: [],
    decision: ev.decision,
    pass: ev.pass,
    bond_action: ev.bond_action,
    slop_detected: ev.slop_detected,
    slop_score: ev.slop_score,
    slop_reasons: [...ev.slop_reasons],
    scope_reasons: scope,
    vouch_td_status: ev.vouch_td_status,
    security: {
      risk_grade: sec.risk_grade,
      risk_score: sec.risk_score,
      signal_count: sec.signal_count,
      signals: sec.signals.slice(0, SIGNALS_SHOWN).map(signalView),
    },
    files_changed: ev.changed_paths.length,
    lines_added: ev.lines_added,
    lines_removed: ev.lines_removed,
    diff_bytes: fetched.bytes,
    truncated_diff: fetched.truncated,
    diff_sha256: ev.diff_sha256,
    gate_sha256: ev.gate_sha256,
  };
}

function attentionReasons(entry, severities) {
  const out = [];
  if (entry.decision === 'reject_slop') out.push('slop_detected');
  if (entry.decision === 'reject_denounced_author') out.push('denounced_author');
  if (severities.has('critical')) out.push('security_critical');
  if (severities.has('high')) out.push('security_high');
  if (entry.truncated_diff) out.push('diff_truncated_manual_review');
  if (entry.decision === 'revision_required_microtask') out.push('microtask_revision_required');
  if (entry.scope_reasons.includes('touches_vouch_list')) out.push('touches_vouch_list');
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------
// The queue.
async function recognizeMaintainers(ctx, prs) {
  const candidates = new Set(prs.filter(p => p.loginKey !== null && !p.isBot && !MAINTAINER_ASSOC.has(p.assoc)).map(p => p.loginKey));
  const codeowners = new Set();
  const mergers = new Set();
  let codeownersPath = null;
  let mergedChecked = 0;
  if (!candidates.size) return {codeowners, mergers, codeownersPath, mergedChecked};
  const file = await firstDefaultBranchFile(ctx, CODEOWNERS_PATHS);
  if (file) {
    codeownersPath = file.path;
    for (const login of parseCodeownersLogins(file.text)) codeowners.add(login);
  }
  const unresolved = () => [...candidates].some(c => !codeowners.has(c) && !mergers.has(c));
  if (!unresolved()) return {codeowners, mergers, codeownersPath, mergedChecked};
  const closed = await optional(getJson(ctx,
    `/repos/${ctx.owner}/${ctx.name}/pulls?state=closed&per_page=${TRIAGE_RECENT_CLOSED}&sort=updated&direction=desc`,
    LIST_BASE_MAX + TRIAGE_RECENT_CLOSED * LIST_PER_PR_MAX));
  if (!Array.isArray(closed)) return {codeowners, mergers, codeownersPath, mergedChecked};
  const noteMerger = user => {
    const login = loginOf(user);
    if (login !== null && !BOT_LOGIN_RE.test(login) && user.type !== 'Bot') mergers.add(asciiLower(login));
  };
  for (const item of closed.slice(0, TRIAGE_RECENT_CLOSED)) {
    if (!unresolved()) break;
    const number = plainObject(item) ? safeInt(item.number) : null;
    if (number === null || number < 1 || typeof item.merged_at !== 'string') continue;
    mergedChecked++;
    // A list item carries merged_by on some GitHub servers; api.github.com sends it with the pull request itself.
    if (plainObject(item.merged_by)) { noteMerger(item.merged_by); continue; }
    const full = await optional(getJson(ctx, `/repos/${ctx.owner}/${ctx.name}/pulls/${number}`, PR_JSON_MAX));
    if (plainObject(full) && plainObject(full.merged_by)) noteMerger(full.merged_by);
  }
  return {codeowners, mergers, codeownersPath, mergedChecked};
}

function detectBursts(prs, entries) {
  const byAuthor = new Map();
  for (const p of prs) {
    if (p.loginKey === null || p.isBot || MAINTAINER_ASSOC.has(p.effectiveAssoc)) continue;
    if (!byAuthor.has(p.loginKey)) byAuthor.set(p.loginKey, []);
    byAuthor.get(p.loginKey).push(p);
  }
  const bursts = [];
  for (const key of [...byAuthor.keys()].sort()) {
    const group = byAuthor.get(key);
    if (group.length < BURST_MIN) continue;
    const times = group.map(p => p.createdSeconds).filter(t => t !== null).sort((a, b) => a - b);
    let within = times.length ? 1 : 0;
    for (let i = 0, j = 0; j < times.length; j++) {
      while (times[j] - times[i] > BURST_WINDOW_S) i++;
      within = Math.max(within, j - i + 1);
    }
    const micro = group.filter(p => entries.has(p.number) && entries.get(p.number).lines_added <= MICRO_MAX_ADDED).length;
    if (within < BURST_MIN && micro < BURST_MIN) continue;
    bursts.push({author: group[0].login, pr_numbers: group.map(p => p.number), within_24h: within, micro_prs: micro});
  }
  return bursts;
}

/**
 * Triage a GitHub repository's open pull requests: {protocol: 'valun-triage/1', repo, full_name, default_branch,
 * private, limit, authenticated, github_requests, summary, buckets, prs, skipped_too_large, failed, micro_pr_bursts,
 * tracker_mutated: false}. limit is 1 to 50 (15 by default). token defaults to GITHUB_TOKEN, then GH_TOKEN of `env`
 * (process.env where there is one); without one GitHub allows 60 requests an hour, and a 15-PR triage takes up to 38.
 * A private repository is read when the token can read it, unless publicOnly (the MCP tool) refuses it. Throws
 * TriageError (code invalid_repo, invalid_limit, invalid_token, repo_not_found, private_repo_refused,
 * github_unauthorized, github_rate_limited, github_forbidden, github_fetch_failed, redirect_refused, network_error,
 * too_large or bad_response).
 */
export async function triageGithubRepo({repo, limit, token, fetchImpl = globalThis.fetch, env, publicOnly = false,
  maxLimit = TRIAGE_MAX_LIMIT, timeoutMs = TIMEOUT_MS} = {}) {
  const {owner, name} = cleanRepo(repo);
  const max = Number.isSafeInteger(maxLimit) && maxLimit >= 1 && maxLimit <= TRIAGE_MAX_LIMIT ? maxLimit : TRIAGE_MAX_LIMIT;
  const n = cleanLimit(limit, max);
  if (typeof fetchImpl !== 'function') throw new TriageError('network_error', 'fetchImpl must be a function.');
  const ctx = {owner, name, token: resolveGithubToken(token, env ?? globalThis.process?.env ?? {}), fetchImpl,
    timeoutMs: Number.isSafeInteger(timeoutMs) && timeoutMs > 0 ? timeoutMs : TIMEOUT_MS, requests: 0, branch: null, vouchTd: null};

  const meta = await getJson(ctx, `/repos/${owner}/${name}`, REPO_JSON_MAX, 'repo_not_found');
  if (!plainObject(meta)) throw new TriageError('bad_response');
  const isPrivate = meta.private !== false;
  if (publicOnly && isPrivate) throw new TriageError('private_repo_refused');
  const fullParts = typeof meta.full_name === 'string' ? meta.full_name.split('/') : [];
  const fullName = fullParts.length === 2 && OWNER_RE.test(fullParts[0]) && NAME_RE.test(fullParts[1]) ? meta.full_name : null;
  ctx.branch = safeBranch(meta.default_branch) ? meta.default_branch : null;

  const listed = await getJson(ctx, `/repos/${owner}/${name}/pulls?state=open&per_page=${n}&sort=created&direction=desc`,
    LIST_BASE_MAX + n * LIST_PER_PR_MAX);
  if (!Array.isArray(listed)) throw new TriageError('bad_response');
  const seen = new Set();
  const prs = [];
  for (const item of listed.slice(0, n)) {
    const number = plainObject(item) ? safeInt(item.number) : null;
    if (number === null || number < 1 || seen.has(number)) continue;
    seen.add(number);
    prs.push(readOpenPr(item));
  }

  let known = {codeowners: new Set(), mergers: new Set(), codeownersPath: null, mergedChecked: 0};
  if (prs.length) {
    const file = await firstDefaultBranchFile(ctx, VOUCHED_TD_PATHS);
    if (file) {
      // A list past the bounds is no list: the gate never judges an author against part of one.
      let parsed = null;
      try { parsed = parseVouchedTd(file.text); } catch { parsed = null; }
      if (parsed && !parsed.truncated) ctx.vouchTd = {path: file.path, text: file.text, parsed};
    }
    known = await recognizeMaintainers(ctx, prs);
  }
  let recognized = 0;
  for (const p of prs) {
    p.effectiveAssoc = p.assoc;
    if (p.loginKey !== null && !p.isBot && !MAINTAINER_ASSOC.has(p.assoc)) {
      const source = known.mergers.has(p.loginKey) ? 'merged_by' : known.codeowners.has(p.loginKey) ? 'codeowners' : null;
      if (source) {
        p.effectiveAssoc = 'COLLABORATOR';
        p.maintainerSource = source;
        recognized++;
      }
    }
  }

  const fetched = new Map();
  for (let i = 0; i < prs.length; i += DIFF_BATCH) {
    const chunk = prs.slice(i, i + DIFF_BATCH);
    const got = await Promise.all(chunk.map(p => getDiff(ctx, p.number)));
    chunk.forEach((p, k) => fetched.set(p.number, got[k]));
  }

  const entries = new Map();
  const severities = new Map();   // every signal's severity (an entry lists the first five)
  const skipped = [];
  const failed = [];
  for (const p of prs) {
    const f = fetched.get(p.number);
    if (f.skipped) {
      skipped.push({pr_number: p.number, title: triageDisplayText(p.title), author: p.login, reason: 'github_diff_too_large'});
      continue;
    }
    if (f.error) {
      failed.push({pr_number: p.number, error: f.error});
      continue;
    }
    try {
      entries.set(p.number, assessPr(ctx, p, f, severities));
    } catch (e) {
      failed.push({pr_number: p.number, error: typeof e?.code === 'string' && /^[a-z_]{1,40}$/.test(e.code) ? e.code : 'evaluation_failed'});
    }
  }

  const bursts = detectBursts(prs, entries);
  for (const b of bursts) for (const num of b.pr_numbers) entries.get(num)?.queue_flags.push('micro_pr_burst');
  let vendorCount = 0;
  for (const p of prs) {
    const e = entries.get(p.number);
    if (!e || p.isBot || !NEWCOMER_ASSOC.has(p.effectiveAssoc) || e.vouch_td_status === 'vouched') continue;
    if (addsVendorFiles(newFilePaths(fetched.get(p.number).text)) || VENDOR_TITLE_RE.test(p.title)) {
      e.queue_flags.push('vendor_integration_listing');
      vendorCount++;
    }
  }

  const buckets = Object.fromEntries(TRIAGE_BUCKETS.map(b => [b, []]));
  for (const p of prs) {
    const e = entries.get(p.number);
    if (!e) continue;
    const attention = attentionReasons(e, severities.get(p.number));
    if (attention.length) { e.bucket = 'attention_required'; e.reasons = attention; }
    else if (e.queue_flags.length) { e.bucket = 'batch_triage_bursts_and_vendors'; e.reasons = [...e.queue_flags]; }
    else if (e.pass) { e.bucket = 'ready_for_review'; e.reasons = [e.decision]; }
    else { e.bucket = 'newcomers_awaiting_vouch'; e.reasons = [e.decision]; }
    buckets[e.bucket].push(e.pr_number);
  }
  const list = prs.map(p => entries.get(p.number)).filter(Boolean);
  return {
    protocol: TRIAGE_PROTOCOL,
    repo: `${owner}/${name}`,
    full_name: fullName,
    default_branch: ctx.branch,
    private: isPrivate,
    limit: n,
    authenticated: ctx.token !== null,
    github_requests: ctx.requests,
    summary: {
      open_prs: prs.length,
      evaluated: list.length,
      skipped_too_large: skipped.length,
      failed: failed.length,
      attention_required: buckets.attention_required.length,
      ready_for_review: buckets.ready_for_review.length,
      batch_triage_bursts_and_vendors: buckets.batch_triage_bursts_and_vendors.length,
      newcomers_awaiting_vouch: buckets.newcomers_awaiting_vouch.length,
      slop_flagged: list.filter(e => e.slop_detected).length,
      security_flagged: list.filter(e => e.reasons.includes('security_critical') || e.reasons.includes('security_high')).length,
      micro_pr_bursts: bursts.length,
      vendor_integration_listings: vendorCount,
      maintainers_recognized: recognized,
      recent_merges_checked: known.mergedChecked,
      codeowners_path: known.codeownersPath,
      vouched_td_path: ctx.vouchTd ? ctx.vouchTd.path : null,
      vouched_td_sha256: ctx.vouchTd ? ctx.vouchTd.parsed.list_sha256 : null,
    },
    buckets,
    prs: list,
    skipped_too_large: skipped,
    failed,
    micro_pr_bursts: bursts,
    tracker_mutated: false,
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// Reports.
const BUCKET_TITLES = Object.freeze({
  attention_required: 'Attention required',
  ready_for_review: 'Ready for review',
  batch_triage_bursts_and_vendors: 'Batch triage: bursts and vendor listings',
  newcomers_awaiting_vouch: 'Newcomers awaiting a vouch',
});
const authorText = (login, source) => (login === null ? 'unknown' : `@${login}${source ? ` (${source})` : ''}`);
const padEnd = (s, n) => {
  const len = Array.from(s).length;
  return len >= n ? s : s + ' '.repeat(n - len);
};

function countsLine(r) {
  const s = r.summary;
  return `${s.open_prs} open PR(s): ${s.attention_required} attention required, ${s.ready_for_review} ready for review, `
    + `${s.batch_triage_bursts_and_vendors} batch triage, ${s.newcomers_awaiting_vouch} newcomers awaiting a vouch`
    + `${s.skipped_too_large ? `, ${s.skipped_too_large} too large to scan` : ''}${s.failed ? `, ${s.failed} not read` : ''}`;
}

/** The triage as a terminal table: plain text, every untrusted string sanitized (no control or escape sequence). */
export function formatTriageTerminal(result) {
  const r = result;
  const t = (v, max = 300) => triageDisplayText(v, max);
  const s = r.summary;
  const lines = [`Valun PR queue triage: ${t(r.repo)} (${countsLine(r)})`];
  const facts = [
    s.vouched_td_path ? `VOUCHED.td ${t(s.vouched_td_path)} (${t(String(s.vouched_td_sha256).slice(0, 12))})` : 'no VOUCHED.td',
    s.codeowners_path ? `CODEOWNERS ${t(s.codeowners_path)}` : 'no CODEOWNERS',
    `${s.maintainers_recognized} maintainer(s) recognized from merges or CODEOWNERS`,
    `${r.github_requests} GitHub request(s), ${r.authenticated ? 'authenticated' : 'anonymous'}`,
  ];
  lines.push(`  ${facts.join(' | ')}`);
  const byNumber = new Map(r.prs.map(e => [e.pr_number, e]));
  for (const bucket of TRIAGE_BUCKETS) {
    const nums = (r.buckets[bucket] ?? []).filter(x => byNumber.has(x));
    lines.push('', `${BUCKET_TITLES[bucket].toUpperCase()} (${nums.length})`);
    if (!nums.length) { lines.push('  (none)'); continue; }
    for (const num of nums) {
      const e = byNumber.get(num);
      const grade = `${e.security.risk_grade}${e.security.risk_score ? ` ${e.security.risk_score}` : ''}`;
      lines.push(`  #${padEnd(String(e.pr_number), 6)} sec ${padEnd(grade, 5)} slop ${padEnd(String(e.slop_score), 4)}`
        + `${padEnd(t(authorText(e.author, e.maintainer_source), 40), 28)} ${t(e.title, 70)}${e.draft ? ' (draft)' : ''}`);
      lines.push(`           ${e.reasons.map(x => t(x)).join(', ')}`);
      if (bucket === 'attention_required') {
        for (const sig of e.security.signals.filter(x => x.severity !== 'info').slice(0, 3)) {
          lines.push(`           - ${t(sig.rule)} (${t(sig.severity)})${sig.file === null ? '' : ` ${t(sig.file)}`} diff line ${sig.diff_line}`);
        }
        if (e.slop_reasons.length) lines.push(`           - slop: ${e.slop_reasons.map(x => t(x)).join(', ')}`);
      }
    }
  }
  if (r.skipped_too_large.length) {
    lines.push('', `TOO LARGE TO SCAN (${r.skipped_too_large.length}): GitHub refused the diff (over 300 files or 20,000 lines)`);
    for (const k of r.skipped_too_large) lines.push(`  #${padEnd(String(k.pr_number), 6)} ${padEnd(t(authorText(k.author, null), 40), 28)} ${t(k.title, 70)}`);
  }
  if (r.failed.length) {
    lines.push('', `NOT READ (${r.failed.length})`);
    for (const k of r.failed) lines.push(`  #${k.pr_number} ${t(k.error)}`);
  }
  if (r.micro_pr_bursts.length) {
    lines.push('', 'MICRO-PR BURSTS');
    for (const b of r.micro_pr_bursts) {
      lines.push(`  ${t(authorText(b.author, null))}: ${b.pr_numbers.length} open PRs (${b.within_24h} within 24h, ${b.micro_prs} of 12 lines or fewer): ${b.pr_numbers.map(x => `#${x}`).join(' ')}`);
    }
  }
  lines.push('', `GitHub report: valun triage ${t(r.repo)} --markdown | gate every PR: npx --yes @fitzdoud/valun gate init --write`);
  return lines.join('\n');
}

/**
 * The triage as GitHub Markdown, ready to paste into an issue or discussion: titles escaped inside links to their own
 * pull requests, logins, codes and paths in code spans, so the report renders no HTML, opens no other link and
 * mentions nobody.
 */
export function formatTriageMarkdown(result) {
  const r = result;
  const s = r.summary;
  const link = (num, title) => `[#${num} ${mdEscape(triageDisplayText(title, 90))}](https://github.com/${r.repo}/pull/${num})`;
  const author = (login, source) => (login === null ? 'unknown' : `${mdCode(`@${login}`)}${source ? ` (${mdCode(source)})` : ''}`);
  const ref = num => `[#${num}](https://github.com/${r.repo}/pull/${num})`;
  const lines = [
    `## Valun PR queue triage: ${mdCode(r.repo)}`,
    '',
    `**${mdEscape(countsLine(r))}**`,
    '',
  ];
  const facts = [
    s.vouched_td_path ? `VOUCHED.td ${mdCode(s.vouched_td_path)}` : 'no VOUCHED.td',
    s.codeowners_path ? `CODEOWNERS ${mdCode(s.codeowners_path)}` : 'no CODEOWNERS',
    `${s.maintainers_recognized} maintainer(s) recognized from merges or CODEOWNERS`,
    `${s.security_flagged} with critical or high security signals`,
    `${s.slop_flagged} flagged as slop`,
  ];
  lines.push(`> ${facts.join('; ')}. Advisory, deterministic and offline (${mdCode(TRIAGE_PROTOCOL)}): nothing was posted, merged or closed.`);
  const byNumber = new Map(r.prs.map(e => [e.pr_number, e]));
  for (const bucket of TRIAGE_BUCKETS) {
    const nums = (r.buckets[bucket] ?? []).filter(x => byNumber.has(x));
    lines.push('', `### ${BUCKET_TITLES[bucket]} (${nums.length})`, '');
    if (!nums.length) { lines.push('_None._'); continue; }
    lines.push('| Pull request | Security | Slop | Author | Why |', '| --- | --- | --- | --- | --- |');
    for (const num of nums) {
      const e = byNumber.get(num);
      lines.push(`| ${link(e.pr_number, e.title)}${e.draft ? ' (draft)' : ''} | ${mdCode(e.security.risk_grade)} ${e.security.risk_score} | `
        + `${e.slop_score} | ${author(e.author, e.maintainer_source)} | ${e.reasons.map(mdCode).join(', ')} |`);
    }
    if (bucket === 'attention_required') {
      lines.push('');
      for (const num of nums) {
        const e = byNumber.get(num);
        const notes = [];
        for (const sig of e.security.signals.filter(x => x.severity !== 'info').slice(0, 3)) {
          notes.push(`${mdCode(sig.rule)} (${mdCode(sig.severity)}${sig.file === null ? '' : ` in ${mdCode(sig.file)}`}): ${mdEscape(sig.remediation)}`);
        }
        if (e.slop_reasons.length) notes.push(`slop: ${e.slop_reasons.map(mdCode).join(', ')}`);
        if (notes.length) lines.push(`- **${ref(e.pr_number)}**: ${notes.join('; ')}`);
      }
    }
  }
  if (r.skipped_too_large.length) {
    lines.push('', `### Too large to scan (${r.skipped_too_large.length})`, '', 'GitHub refused these diffs (over 300 files or 20,000 lines): review them by hand.', '');
    for (const k of r.skipped_too_large) lines.push(`- ${link(k.pr_number, k.title)} by ${author(k.author, null)}`);
  }
  if (r.micro_pr_bursts.length) {
    lines.push('', '### Micro-PR bursts', '');
    for (const b of r.micro_pr_bursts) {
      lines.push(`- ${author(b.author, null)}: ${b.pr_numbers.length} open pull requests (${b.within_24h} within 24 hours, ${b.micro_prs} adding 12 lines or fewer): ${b.pr_numbers.map(ref).join(', ')}`);
    }
  }
  lines.push('', `<sub>Generated by ${mdCode('valun triage')} (${mdCode(TRIAGE_PROTOCOL)}). Gate every pull request: ${mdCode('npx --yes @fitzdoud/valun gate init --write')}</sub>`);
  return lines.join('\n');
}
