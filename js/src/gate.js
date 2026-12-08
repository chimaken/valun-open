/** Unified Fork-Safe GitHub PR Endorsement, Anti-Slop Passport, & Review-Bond Gate (`valun-gate/1`). Browser-safe; zero Node built-ins. */
import {canonical, sha256} from './engine_common.js';
import {utf8} from './bytes.js';
import {evaluateBondGate} from './bond.js';
import {verifyEndorsementHop} from './endorse.js';
import {CURATED_VALUN_MICROTASKS, detectMicrotaskId, gradeMicrotaskSubmission} from './microtask.js';
import {SLOP_GATE_PROTOCOL, evaluatePrSlopGate, safeMarkdownInline, cleanGateOrigin, foldForMatch} from './slop_gate.js';

export const GATE_PROTOCOL = 'valun-gate/1';
const REPO_RE = /^[a-z0-9_.-]{1,39}\/[a-z0-9_.-]{1,100}$/i;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const MAINTAINER_ASSOC = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const CLAIM_FIX_RE = /\b(?:fixes|closes|resolves|bounty)\s*#?\d+\b/i;
const DOC_ONLY_RE = /\.(?:md|markdown|txt|rst)$/i;
const AI_ARTIFACT_LEAF = new Set(['.gitignore', '.ds_store']);

// Wave 74: mitchellh/vouch `VOUCHED.td` (Trustdown) lists (valun-vouch-td/1). W74-RT-01: parseVouchedTd and
// lookupVouchedTd are the server's own algorithm (valun-app lib/pilot/vouch-td.mjs, W74-RT-19 included), ported rule for
// rule here and in Python's parse_vouched_td, so one list gives one verdict and one list_sha256 in all three. The shared
// vectors are spec/vectors/wave74-vouch-td-parity.json.
export const VOUCH_TD_PROTOCOL = 'valun-vouch-td/1';
export const VOUCH_TD_MAX_BYTES = 262_144;
export const VOUCH_TD_MAX_LINES = 10_000;
export const VOUCH_FILE_MAX_CHARS = 120;
const VOUCH_TD_PLATFORM = 'github';
const TD_GITHUB_LOGIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/;
const TD_ASCII_LOGIN_RE = /^[A-Za-z0-9-]{1,39}$/;
const TD_PLATFORM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/;
const TD_OTHER_LOGIN_RE = /^[A-Za-z0-9._-]{1,95}$/;   // another platform's handle (`gitlab:bob.smith`); not a URL
const TD_MAX_HANDLE_CHARS = 128;
// W74-RT-19: the most code points of a line the denouncement fold reads. A dash, one space, an `@` and the longest
// handle readHandle reads all fit, so the cut can never shorten a handle into another one it reads.
const TD_MAX_FOLD_CODE_POINTS = 256;
// Character classes are built from code points, as the server builds them, so that this file stays plain ASCII.
const cp = String.fromCodePoint;
const charClass = ranges => `[${ranges.map(([a, b = a]) => (a === b ? cp(a) : `${cp(a)}-${cp(b)}`)).join('')}]`;
// A line ends at CRLF, LF, VT, FF, CR, NEL, LS or PS, so a Unicode line separator cannot tuck an entry into another's details.
const TD_LINE_BREAK_RE = new RegExp(`${cp(0x0d)}${cp(0x0a)}|${charClass([[0x0a, 0x0d], [0x85], [0x2028, 0x2029]])}`);
// Characters that can hide or reorder text: C0 controls but TAB, DEL, C1 controls, bidi controls and invisible format
// characters (the set valun-slop-gate/2 strips), plus Hangul and Khmer fillers and tag characters.
const TD_UNSAFE_RANGES = [
  [0x00, 0x08], [0x0a, 0x1f], [0x7f, 0x9f], [0xad], [0x34f], [0x61c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180e],
  [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x206f], [0x3164], [0xfeff], [0xffa0], [0xfff9, 0xfffb], [0xe0000, 0xe007f],
];
const TD_UNSAFE_RE = new RegExp(charClass(TD_UNSAFE_RANGES), 'u');
const TD_UNSAFE_ALL_RE = new RegExp(charClass(TD_UNSAFE_RANGES), 'gu');
// Hyphen, non-breaking hyphen, figure dash, en and em dashes, horizontal bar, minus sign, small and fullwidth
// hyphen-minus: each reads as `-`.
const TD_DASHES_RE = new RegExp(charClass([[0x2010, 0x2015], [0x2212], [0xfe58], [0xfe63], [0xff0d]]), 'g');
const TD_WHITESPACE_RUN_RE = /\s+/g;
const TD_FOLD_HEAD_RE = new RegExp(`^[\\s\\S]{0,${TD_MAX_FOLD_CODE_POINTS}}`, 'u');
const TD_DENOUNCE_RE = /^-\s*@?(\S+)/;
const TD_BOM = cp(0xfeff);
const VOUCH_FILE_RE = /^[A-Za-z0-9_./-]+$/;
// W74-RT-12: a git config line longer than this is skipped unread (no remote URL is that long).
const GIT_CONFIG_MAX_LINE_CHARS = 8192;
// Wave 76: the commit each fitzss/valun-open release tag names (`git rev-parse vX.Y.Z^{commit}`, the same as
// `git ls-remote https://github.com/fitzss/valun-open refs/tags/vX.Y.Z^{}`). `valun gate init --read-only` pins the
// newest of them at or below its own version by full commit SHA: a tag can be moved, and the Diff X-Ray grades a tag pin
// B (unpinned_github_action). A release cannot name its own commit, so each release adds the one before it. Releases
// before 0.9.17 are left out: their Action has no vouch-file input. Python's gate.GATE_ACTION_RELEASE_COMMITS is the same.
export const GATE_ACTION_RELEASE_COMMITS = Object.freeze({
  '0.9.17': '2ab4b3cf9a5a002b8f1db7f65a9e5a8df2bdd6fb',
  '0.9.18': '554369ee8a1ab948be6f591c238dcd65d574cf79',
  '0.9.19': '2635df2b07c05760a7f2aaff901f3f6931019ef2',
  '0.9.20': '0326e0c1d841488f1aa69bb26e642189006b0408',
  '0.9.21': '5fd775e1b95e53bf236e8766fa16838ceca8a61c',
  '0.9.22': 'f01a21ab826d1d47649562c462f1af309f0f4625',
  '0.9.23': 'b678e3cdb928d518a541e8d71f4a6907ba344c44',
  '0.9.24': '13d3b687f44fed649bf17822bca8b32073813e6b',
  '0.9.25': '2b2fd255ad370ab13847bb01b910c239e911c3c9',
  '0.9.26': '8453335ea726b73ecc3d45bd6932dadd1c61e193',
  '0.9.27': '9ecb95cb4b42876bb1175097fe7d410faf3af119',
  '0.9.28': 'ed5e6f91367b2517675ce1da6b2e6c2dd6181537',
  '0.9.29': 'cbfa875021e3a5c1a0e04d39e005b30b78fbb218',
});
const ACTION_SHA_RE = /^[0-9a-f]{40}$/;
const RELEASE_VERSION_RE = /^([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(?:-[A-Za-z0-9.-]+)?$/;
// Wave 74.5 (L2-3, as the server's lib/pilot/gate-eval.mjs): the maintenance bots `fast_track_known_bots` passes on a
// clean diff. Each is a GitHub App login (`<app>[bot]`), which no person can register.
export const KNOWN_MAINTENANCE_BOTS = Object.freeze(['dependabot[bot]', 'renovate[bot]', 'github-actions[bot]',
  'pre-commit-ci[bot]', 'weblate[bot]', 'changeset-bot[bot]', 'mergify[bot]', 'allcontributors[bot]']);
const KNOWN_MAINTENANCE_BOT_SET = new Set(KNOWN_MAINTENANCE_BOTS);
// Wave 74.5 (W74-T1): `known_ai_config_roots` bounds (the slop gate checks each introduced AI-config file against each).
const MAX_KNOWN_AI_CONFIG_ROOTS = 256;
const MAX_KNOWN_AI_CONFIG_ROOT_CHARS = 256;
// What a repository name, URL or version is trimmed of, by code point (Unicode White_Space and U+FEFF, a byte-order
// mark): listed so that both clients trim exactly the same characters, which String.prototype.trim and Python's
// str.strip do not.
const TD_WS = new Set([0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005,
  0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff].map(c => String.fromCharCode(c)));
const UTF8_DECODER = new TextDecoder('utf-8', {ignoreBOM: true});   // keep a leading U+FEFF, as Python's decode does

function fail(code, message) {
  const err = new Error(message);
  err.code = code;
  throw err;
}

// ASCII-only lowercasing: no Unicode case mapping (the Kelvin sign is not a k), so both clients fold alike.
const asciiLower = s => s.replace(/[A-Z]+/g, m => m.toLowerCase());

function tdTrim(s) {
  let a = 0, b = s.length;
  while (a < b && TD_WS.has(s[a])) a++;
  while (b > a && TD_WS.has(s[b - 1])) b--;
  return s.slice(a, b);
}

// Trims the characters of `lead` from the start and of `trail` from the end with a scan, not a regular expression:
// `/[ \t]+$/` backtracks quadratically on a long run of blanks that does not end the text (W74-RT-12).
function scanTrim(s, lead, trail = lead) {
  let a = 0, b = s.length;
  while (a < b && lead.includes(s[a])) a++;
  while (b > a && trail.includes(s[b - 1])) b--;
  return s.slice(a, b);
}

// `[platform:]login` -> {login} for a GitHub login, {other: true} for another platform's entry, or null.
function readHandle(handle, platform) {
  if (!handle || handle.length > TD_MAX_HANDLE_CHARS) return null;
  const colon = handle.indexOf(':');
  let entryPlatform = VOUCH_TD_PLATFORM;   // a bare login is a GitHub login
  let login = handle;
  if (colon >= 0) {
    const prefix = handle.slice(0, colon);
    login = handle.slice(colon + 1);
    if (!TD_PLATFORM_RE.test(prefix) || !login || login.includes(':')) return null;
    entryPlatform = prefix.toLowerCase();
  }
  if (entryPlatform !== platform) return TD_OTHER_LOGIN_RE.test(login) ? {other: true} : null;
  if (!TD_ASCII_LOGIN_RE.test(login)) return null;   // ASCII first: no Unicode case mapping reaches a login
  login = login.toLowerCase();
  return TD_GITHUB_LOGIN_RE.test(login) ? {login} : null;
}

// A line that does not vouch as written may still denounce: drop the characters that hide or reorder text, read each
// whitespace run as one space (a leading one dropped), fold the first TD_MAX_FOLD_CODE_POINTS code points for NFKC and
// confusables as valun-slop-gate/2 does, read dashes as `-`, and accept `- login` and `-@login`. W74-RT-19: `-`, then
// 70,000 no-break spaces, then `mallory` denounces `mallory` (foldForMatch's 65,536-unit cut no longer drops the handle),
// and the fold costs the same on any line.
function foldedDenouncement(line, platform) {
  const compact = line.replace(TD_UNSAFE_ALL_RE, '').replace(TD_WHITESPACE_RUN_RE, ' ');
  const head = TD_FOLD_HEAD_RE.exec(compact.startsWith(' ') ? compact.slice(1) : compact)[0];
  const folded = foldForMatch(head).replace(TD_UNSAFE_ALL_RE, '').replace(TD_DASHES_RE, '-').trim();
  const m = TD_DENOUNCE_RE.exec(folded);
  return (m && readHandle(m[1], platform)?.login) || null;
}

// A GitHub login as lookupVouchedTd reads one (trimmed, an optional leading `@`, ASCII, case-insensitive, GitHub's login
// syntax), or null: `dependabot[bot]` or a Valun handle with `_` is never on a list.
function tdLogin(value) {
  let login = typeof value === 'string' ? value.trim() : '';
  if (login.startsWith('@')) login = login.slice(1);
  if (!TD_ASCII_LOGIN_RE.test(login)) return null;
  login = login.toLowerCase();
  return TD_GITHUB_LOGIN_RE.test(login) ? login : null;
}

/**
 * Parse a mitchellh/vouch `VOUCHED.td` list (valun-vouch-td/1): the server's lib/pilot/vouch-td.mjs rule for rule, and
 * Python's parse_vouched_td, in linear time. The free text is never stored, hashed or echoed.
 * - Bounds: at most 262,144 UTF-8 bytes and 10,000 lines. Past either, only the whole lines inside it are kept and
 *   `truncated` is true (the line the byte bound cuts is dropped, never parsed). evaluateUnifiedPrGate refuses such a
 *   list, as the server does: a denouncement may sit past the cut.
 * - Lines end at LF, CRLF, CR, VT, FF, NEL, LS or PS; a byte-order mark that starts the file is dropped. Blank lines, and
 *   lines whose first character after spaces and tabs is `#`, are skipped.
 * - Entry: `[-][platform:]login[ details]`; the handle ends at the first space. A bare login is a GitHub login; another
 *   platform's entry (`gitlab:bob`) is counted in other_platform_lines. Logins are ASCII, case-insensitive.
 * - Vouches fail closed: a line with control, bidi or invisible characters (counted in unsafe_lines), or one that does
 *   not parse as written, never vouches. It still denounces when it reads as a denouncement once those characters are
 *   dropped, NFKC and confusables are folded and dashes read as `-` (`-mal<U+200B>lory`, `- mallory`, `-@mallory` and
 *   `<U+2013>mallory` all denounce `mallory`); any other such line is counted in ignored_lines.
 * - A denouncement anywhere in the file beats every vouch for the same login.
 * - list_sha256 is the SHA-256 of the canonical {protocol, platform, vouched, denounced}: order, comments, details and
 *   letter case never change it.
 * Only `platform: 'github'` is read (anything else throws invalid_platform).
 */
export function parseVouchedTd(text, {platform = VOUCH_TD_PLATFORM} = {}) {
  if (typeof text !== 'string') fail('invalid_vouched_td', 'VOUCHED.td must be text.');
  const target = typeof platform === 'string' ? platform.trim().toLowerCase() : '';
  if (target !== VOUCH_TD_PLATFORM) fail('invalid_platform', `${VOUCH_TD_PROTOCOL} reads GitHub entries only (platform "github").`);
  let body = text;
  let truncated = false;
  if (body.length > VOUCH_TD_MAX_BYTES || utf8(body).length > VOUCH_TD_MAX_BYTES) {
    body = UTF8_DECODER.decode(utf8(body.slice(0, VOUCH_TD_MAX_BYTES)).subarray(0, VOUCH_TD_MAX_BYTES));
    truncated = true;
  }
  const lines = body.split(TD_LINE_BREAK_RE);
  // The last piece is the line the byte bound cut (dropped, never parsed) or the empty rest after a final line break.
  if (truncated || lines[lines.length - 1] === '') lines.pop();
  if (lines.length > VOUCH_TD_MAX_LINES) {
    lines.length = VOUCH_TD_MAX_LINES;
    truncated = true;
  }
  if (lines.length && lines[0].startsWith(TD_BOM)) lines[0] = lines[0].slice(1);

  const vouched = new Set(), denounced = new Set();
  let ignored = 0, otherPlatform = 0, unsafe = 0;
  for (const raw of lines) {
    const line = scanTrim(raw, ' \t');
    if (!line || line.startsWith('#')) continue;
    if (TD_UNSAFE_RE.test(line)) {
      unsafe++;
    } else {
      const denounce = line.startsWith('-');
      const entry = readHandle((denounce ? line.slice(1) : line).split(' ', 1)[0], target);
      if (entry?.login) {
        (denounce ? denounced : vouched).add(entry.login);
        continue;
      }
      if (entry?.other) {
        otherPlatform++;
        continue;
      }
    }
    const login = foldedDenouncement(line, target);
    if (login) denounced.add(login);
    else ignored++;
  }
  const d = [...denounced].sort();
  const v = [...vouched].filter(login => !denounced.has(login)).sort();
  return {
    protocol: VOUCH_TD_PROTOCOL,
    platform: target,
    vouched: v,
    denounced: d,
    vouched_count: v.length,
    denounced_count: d.length,
    ignored_lines: ignored,
    other_platform_lines: otherPlatform,
    unsafe_lines: unsafe,
    truncated,
    list_sha256: sha256(canonical({protocol: VOUCH_TD_PROTOCOL, platform: target, vouched: v, denounced: d})),
  };
}

/**
 * Where `login` stands in a VOUCHED.td list: 'denounced', 'vouched' or 'unlisted' (a denouncement wins). `list` is the
 * file's text or a parseVouchedTd result. As the server reads it, the login is trimmed, may carry one leading `@`, and is
 * case-insensitive; a value that is not a GitHub login (`dependabot[bot]`) is 'unlisted'.
 */
export function lookupVouchedTd(list, login, {platform = VOUCH_TD_PLATFORM} = {}) {
  const parsed = typeof list === 'string' ? parseVouchedTd(list, {platform}) : list;
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.vouched) || !Array.isArray(parsed.denounced)) {
    fail('invalid_vouched_td', 'Provide the VOUCHED.td text or a parseVouchedTd result.');
  }
  const who = tdLogin(login);
  if (who === null) return 'unlisted';
  const has = arr => arr.some(x => typeof x === 'string' && asciiLower(x) === who);
  if (has(parsed.denounced)) return 'denounced';
  return has(parsed.vouched) ? 'vouched' : 'unlisted';
}

/**
 * A `vouch-file` path as the Action and `valun gate init` accept it: relative, at most 120 characters of
 * [A-Za-z0-9_./-], no leading `/`, and no empty, `.` or `..` segment. Throws invalid_vouch_file otherwise.
 */
export function cleanVouchFilePath(value) {
  const p = typeof value === 'string' ? value : '';
  if (!p || p.length > VOUCH_FILE_MAX_CHARS || !VOUCH_FILE_RE.test(p) || p.startsWith('/')
      || p.split('/').some(seg => seg === '' || seg === '.' || seg === '..')) {
    fail('invalid_vouch_file', 'vouch-file must be a relative path (at most 120 characters of A-Z a-z 0-9 _ . / -, no leading /, no . or .. segment), such as .github/VOUCHED.td.');
  }
  return p;
}

/**
 * owner/repo (lowercase) of a GitHub remote URL: https://github.com/OWNER/REPO(.git), git@github.com:OWNER/REPO(.git),
 * ssh://git@github.com/OWNER/REPO(.git) or git://github.com/OWNER/REPO(.git); null for anything else (another host, a
 * path that is not exactly OWNER/REPO). Credentials in the URL are never returned.
 */
export function parseGithubRemoteUrl(url) {
  if (typeof url !== 'string' || url.length > 2048) return null;
  const s = tdTrim(url);
  const m = /^(?:https?|ssh|git|git\+ssh|ssh\+git|git\+https):\/\/(?:[^@/?#\x00-\x20\x7f]+@)?(?:www\.|ssh\.)?github\.com(?::[0-9]{1,5})?\/([^?#\x00-\x20\x7f]+)$/i.exec(s)
    || /^(?:[A-Za-z0-9._-]+@)?(?:ssh\.)?github\.com:(?!\/\/)\/?([^?#\x00-\x20\x7f]+)$/i.exec(s);
  if (!m) return null;
  let p = scanTrim(m[1], '', '/');
  if (asciiLower(p).endsWith('.git')) p = p.slice(0, -4);
  const parts = p.split('/');
  if (parts.length !== 2) return null;
  const repo = asciiLower(`${parts[0]}/${parts[1]}`);
  if (!REPO_RE.test(repo) || parts.some(seg => seg === '.' || seg === '..')) return null;
  return repo;
}

function gitConfigValue(raw) {
  let out = '', quoted = false;
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i];
    if (c === '"') { quoted = !quoted; continue; }
    if (c === '\\' && i + 1 < raw.length) {
      const n = raw[++i];
      out += n === 'n' ? '\n' : n === 't' ? '\t' : n === 'b' ? '\b' : n;
      continue;
    }
    if (!quoted && (c === '#' || c === ';')) break;
    out += c;
  }
  return scanTrim(out, ' \t');
}

/**
 * The first `url` of `[remote "origin"]` in the text of a git config file, or null. Linear time (W74-RT-12): every trim
 * is a scan, and a line longer than 8,192 characters is skipped unread.
 */
export function parseGitConfigOriginUrl(text) {
  if (typeof text !== 'string') return null;
  let inOrigin = false;
  for (const raw of text.split('\n').slice(0, 100_000)) {
    if (raw.length > GIT_CONFIG_MAX_LINE_CHARS) continue;
    const line = scanTrim(raw, ' \t', ' \t\r');
    if (!line || line[0] === '#' || line[0] === ';') continue;
    if (line[0] === '[') {
      const h = /^\[[ \t]*([A-Za-z0-9.-]+)(?:[ \t]+"((?:[^"\\]|\\[\s\S])*)")?[ \t]*\]/.exec(line);
      inOrigin = Boolean(h && h[1].toLowerCase() === 'remote' && h[2] !== undefined && h[2].replace(/\\([\s\S])/g, '$1') === 'origin');
      continue;
    }
    if (!inOrigin) continue;
    const kv = /^([A-Za-z][A-Za-z0-9-]*)[ \t]*=([\s\S]*)$/.exec(line);
    if (kv && kv[1].toLowerCase() === 'url') return gitConfigValue(kv[2]);
  }
  return null;
}

const versionKey = v => {
  const m = typeof v === 'string' ? RELEASE_VERSION_RE.exec(tdTrim(v)) : null;
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
};

/**
 * Wave 76: {version, sha} of the newest GATE_ACTION_RELEASE_COMMITS release at or below `version` (X.Y.Z; a pre-release
 * suffix is ignored), or null when there is none (or `version` is not X.Y.Z).
 */
export function gateActionReleasePin(version) {
  const want = versionKey(version);
  if (!want) return null;
  let best = null;
  for (const [v, sha] of Object.entries(GATE_ACTION_RELEASE_COMMITS)) {
    const k = versionKey(v);
    const le = k[0] !== want[0] ? k[0] < want[0] : k[1] !== want[1] ? k[1] < want[1] : k[2] <= want[2];
    if (!le) continue;
    const b = best && versionKey(best.version);
    if (!b || k[0] > b[0] || (k[0] === b[0] && (k[1] > b[1] || (k[1] === b[1] && k[2] > b[2])))) best = {version: v, sha};
  }
  return best;
}

/** Wave 76: the release whose tag GATE_ACTION_RELEASE_COMMITS records at commit `sha` (40 lowercase hex), or null. */
export function gateActionReleaseOf(sha) {
  if (typeof sha !== 'string') return null;
  const s = asciiLower(sha);
  for (const [v, c] of Object.entries(GATE_ACTION_RELEASE_COMMITS)) if (c === s) return v;
  return null;
}

/** The README badge Markdown of a repository's Valun PR gate (the live scan page's badge, as the /gate page shows it). */
export function gateReadmeBadgeMarkdown({repo, origin = 'https://valun.tech'} = {}) {
  const cleanRepo = asciiLower(tdTrim(String(repo || '')));
  if (!REPO_RE.test(cleanRepo) || cleanRepo.split('/').some(s => s === '.' || s === '..')) {
    fail('invalid_repo', 'Provide repo as owner/repo.');
  }
  const cleanOrigin = cleanGateOrigin(origin);
  const q = encodeURIComponent(cleanRepo);
  return `[![Valun PR Gate](${cleanOrigin}/badge/gate.svg?decision=pass_clean_pr_passport&score=0&repo=${q})](${cleanOrigin}/gate?scan=${q})`;
}

function isAiArtifactPath(p) {
  const parts = String(p || '').replaceAll('\\', '/').toLowerCase().split('/');
  const leaf = parts[parts.length - 1] || '';
  return AI_ARTIFACT_LEAF.has(leaf)
    || parts.some(seg => /^\.(?:aider|cursor|windsurf|claude)/.test(seg))
    || (parts.length === 1 && /^(?:saladin_solution|[a-z0-9_-]*_solution_(?:\d+(?:\.md|\.txt)?)?$|solution(?:\.md|\.txt)?$)/.test(leaf));
}

export function evaluateUnifiedPrGate({
  diff,
  repo = 'fitzss/valun-open',
  pr_number = null,
  pr_author = '',
  author_association = 'NONE',
  author_is_bot = false,
  valun_handle = null,
  maintainer_handle = 'valun-auditor',
  min_bond_units = 1_000_000,
  pr_title = '',
  pr_body = '',
  issue = null,
  zero_dependency_repo = undefined,
  repo_roots = undefined,
  task_id = null,
  tests_passed = null,
  passport = null,
  endorsement_hop = null,
  bond = null,
  origin = 'https://valun.tech',
  now_ms = Date.now(),
  vouched_td = null,
  vouch_file = null,
  known_ai_config_roots = undefined,
  fast_track_contributors = false,
  fast_track_known_bots = false,
} = {}) {
  if (typeof diff !== 'string' || !diff.trim()) fail('invalid_diff', 'Provide a non-empty unified diff string.');
  if (vouched_td !== null && vouched_td !== undefined && typeof vouched_td !== 'string') {
    fail('invalid_vouched_td', 'vouched_td must be the text of a VOUCHED.td file.');
  }
  // W74-RT-02, refused as the server refuses it (HTTP 400): an author is never judged against part of a list, since a
  // denouncement may sit past the cut.
  const vouchList = typeof vouched_td === 'string' ? parseVouchedTd(vouched_td) : null;
  if (vouchList?.truncated) {
    fail('invalid_vouched_td', 'vouched_td exceeds maximum size; refusing to judge an author against a partial list '
      + `(at most ${VOUCH_TD_MAX_BYTES} UTF-8 bytes and ${VOUCH_TD_MAX_LINES} lines).`);
  }
  // W74-RT-15: the path the list was read from (a client-side input the server does not take; null: nothing changes).
  // A pull request that changes that file is flagged touches_vouch_list and is never passed by the list itself.
  const vouchFile = vouch_file === null || vouch_file === undefined || vouch_file === '' ? null : cleanVouchFilePath(vouch_file);
  // Wave 74.5, refused as the server refuses them: the opt-in Layer 2 fast tracks (L2-2, L2-3) are off unless `true`
  // (null or undefined: off), so every call without them keeps its decision and gate_sha256.
  const optionalFlag = (name, v) => {
    if (v === undefined || v === null) return false;
    if (typeof v !== 'boolean') fail('invalid_field', `${name} must be true or false.`);
    return v;
  };
  const fastTrackContributors = optionalFlag('fast_track_contributors', fast_track_contributors);
  const fastTrackKnownBots = optionalFlag('fast_track_known_bots', fast_track_known_bots);
  // W74-T1: AI-config paths the repository's default branch already tracks (`.claude/`, `CLAUDE.md`, ...): new files
  // under them are maintenance, not AI scratch. Read by the caller from the default branch, never from the PR head.
  let knownAiConfigRoots;
  if (known_ai_config_roots !== undefined && known_ai_config_roots !== null) {
    if (!Array.isArray(known_ai_config_roots) || known_ai_config_roots.length > MAX_KNOWN_AI_CONFIG_ROOTS
      || !known_ai_config_roots.every(r => typeof r === 'string' && r.length >= 1 && r.length <= MAX_KNOWN_AI_CONFIG_ROOT_CHARS)) {
      fail('invalid_field', `known_ai_config_roots must be an array of at most ${MAX_KNOWN_AI_CONFIG_ROOTS} paths, each a string of 1 to ${MAX_KNOWN_AI_CONFIG_ROOT_CHARS} characters.`);
    }
    knownAiConfigRoots = [...known_ai_config_roots];
  }
  const rawRepo = String(repo || '').trim();
  if (!REPO_RE.test(rawRepo) || rawRepo.split('/').some(s => s === '.' || s === '..')) {
    fail('invalid_repo', 'Provide repo as owner/repo.');
  }
  const cleanRepo = rawRepo.toLowerCase();
  const prNumber = Number.isSafeInteger(pr_number) && pr_number >= 1 ? pr_number : null;
  const cleanAuthor = typeof pr_author === 'string' ? pr_author.replace(/[^a-z0-9_-]/gi, '').slice(0, 39) : '';
  const assoc = typeof author_association === 'string' ? author_association.trim().toUpperCase() : 'NONE';
  const isBot = author_is_bot === true || /\[bot\]$/i.test(String(pr_author || ''));
  const valunHandle = typeof valun_handle === 'string' && HANDLE_RE.test(valun_handle.trim()) ? valun_handle.trim() : null;
  const cleanOrigin = cleanGateOrigin(origin);
  const combinedText = `${typeof pr_title === 'string' ? pr_title : ''}\n${typeof pr_body === 'string' ? pr_body : ''}`;

  const detectedTaskId = (typeof task_id === 'string' && task_id.trim())
    ? task_id.trim().toLowerCase()
    : detectMicrotaskId(combinedText, CURATED_VALUN_MICROTASKS);
  const resolvedTask = detectedTaskId ? CURATED_VALUN_MICROTASKS.find(t => t.task_id === detectedTaskId) || null : null;

  const grade = gradeMicrotaskSubmission({
    task_id: resolvedTask ? null : (task_id || null),
    task: resolvedTask,
    diff,
    pr_body: combinedText,
    tests_passed,
  });

  const slopGate = evaluatePrSlopGate({
    repo: cleanRepo,
    title: typeof pr_title === 'string' ? pr_title : '',
    body: typeof pr_body === 'string' ? pr_body : '',
    diff,
    issue: issue && typeof issue === 'object' && !Array.isArray(issue) ? issue : null,
    zero_dependency_repo,
    repo_roots: Array.isArray(repo_roots) ? repo_roots : undefined,
    known_ai_config_roots: knownAiConfigRoots,
  });
  const INTEGRITY_SLOP_RE = /^(?:unsafe_path:|patch_integrity:|change_outside_hunk)/;
  const slopReasons = resolvedTask
    ? [...grade.slop_reasons]
    : grade.slop_reasons.filter(r => INTEGRITY_SLOP_RE.test(r));
  const scopeReasons = grade.scope_reasons.map(p =>
    String(p).replace(/ at line \d+$/, '').replace(/^binary_patch$/, 'binary_diff'),
  );
  const paths = grade.changed_paths || [];
  const touchesVouchList = vouchFile !== null && paths.includes(vouchFile);
  if (touchesVouchList) scopeReasons.push('touches_vouch_list');
  if (slopGate.slop_detected) {
    for (const rc of slopGate.reason_codes) {
      if (!slopReasons.includes(rc)) slopReasons.push(rc);
    }
    if (slopGate.reason_codes.some(rc => ['gitignore_ai_tool_bounty_spam', 'config_only_claiming_code_fix', 'ai_scratch_or_solution_artifact'].includes(rc))
      && !slopReasons.includes('ai_tool_artifact_only')) {
      slopReasons.push('ai_tool_artifact_only');
    }
    if (slopGate.reason_codes.includes('autonomous_spam_agent_signature') && !slopReasons.includes('unverified_autonomous_agent_spam')) {
      slopReasons.push('unverified_autonomous_agent_spam');
    }
    if (slopGate.reason_codes.includes('docs_only_claiming_code_bounty') && !slopReasons.includes('readme_only_claim_spam')) {
      slopReasons.push('readme_only_claim_spam');
    }
  }
  slopReasons.sort();
  const slopDetected = slopGate.slop_detected || slopReasons.length > 0;

  let verifiedEndorsement = null;
  if (endorsement_hop && typeof endorsement_hop === 'object' && !Array.isArray(endorsement_hop)) {
    const targetExact = prNumber ? `${cleanRepo}#${prNumber}` : null;
    const hopTarget = String(endorsement_hop.target_ref || '').toLowerCase();
    const purposeOk = ['vouch_pr', 'relay_bounty'].includes(endorsement_hop.purpose);
    const targetOk = Boolean((targetExact && hopTarget === targetExact)
      || (endorsement_hop.purpose === 'vouch_pr' && hopTarget === cleanRepo && valunHandle && endorsement_hop.endorsee_handle === valunHandle));
    const notSelf = !valunHandle || endorsement_hop.endorser_handle !== valunHandle;
    if (purposeOk && targetOk && notSelf && verifyEndorsementHop(endorsement_hop, {nowMs: now_ms})) {
      verifiedEndorsement = {
        chain_id: endorsement_hop.chain_id,
        purpose: endorsement_hop.purpose,
        endorser_handle: endorsement_hop.endorser_handle,
        endorsee_handle: endorsement_hop.endorsee_handle,
        hop_index: endorsement_hop.hop_index,
        target_ref: endorsement_hop.target_ref,
        badge_url: `${cleanOrigin}/badge/endorse/${endorsement_hop.chain_id}.svg`,
        page_url: `${cleanOrigin}/circulate?chain=${endorsement_hop.chain_id}`,
        markdown_badge: `[![Valun Circulating Bill (${endorsement_hop.hop_index} endorsement${endorsement_hop.hop_index === 1 ? '' : 's'})](${cleanOrigin}/badge/endorse/${endorsement_hop.chain_id}.svg)](${cleanOrigin}/circulate?chain=${endorsement_hop.chain_id})`,
      };
    }
  }

  const passportOk = Boolean(passport && passport.verified === true
    && (passport.clean_pr === true || passport.zero_bond_eligible === true)
    && (!passport.forfeited_bonds || passport.forfeited_bonds === 0));

  const bondDecision = bond
    ? evaluateBondGate({
        diffAudit: {clean: !slopDetected, diff_sha256: grade.diff_sha256},
        bond,
        minBondUnits: min_bond_units,
        nowMs: now_ms,
      })
    : {pass: false};

  // Wave 74: the maintainers' VOUCHED.td (the caller reads it from the default branch, never the PR head). W74-RT-01: the
  // author is looked up as the server looks them up, from pr_author as given (trimmed, one leading `@` allowed).
  let vouchTd = null;
  if (vouchList) {
    vouchTd = {
      protocol: VOUCH_TD_PROTOCOL,
      status: lookupVouchedTd(vouchList, pr_author),
      author_login: tdLogin(pr_author),
      list_sha256: vouchList.list_sha256,
      vouched_count: vouchList.vouched_count,
      denounced_count: vouchList.denounced_count,
      ignored_lines: vouchList.ignored_lines,
      other_platform_lines: vouchList.other_platform_lines,
      unsafe_lines: vouchList.unsafe_lines,
      truncated: vouchList.truncated,
    };
  }

  let decision;
  let pass;
  let bondAction;
  let headline;
  let svgBadgeMarkdown = null;

  // The server's order (lib/pilot/gate-eval.mjs), so the decision and gate_sha256 match it. Layer 1 slop is rejected
  // first, vouched or not. A denouncement then overrides every pass, fail-closed (owners, members, collaborators,
  // endorsements, passports, bonds, fast tracks), so a compromised account is caught too. A vouch, and then the opt-in
  // fast tracks (Wave 74.5: returning contributors, known maintenance bots), pass a clean diff only where nothing else did.
  const vouchStatus = vouchTd ? vouchTd.status : null;
  const denouncedAuthor = vouchStatus === 'denounced';
  // L2-3 reads the login as GitHub gives it (pr_author keeps only [a-z0-9_-] for the report, which would drop `[bot]`).
  const authorLogin = typeof pr_author === 'string' ? pr_author.trim().toLowerCase() : '';
  const knownMaintenanceBot = isBot && KNOWN_MAINTENANCE_BOT_SET.has(authorLogin);
  if (slopDetected) {
    decision = 'reject_slop';
    pass = false;
    bondAction = 'forfeit_recommended';
    headline = 'Rejected (`slop_detected`)';
  } else if (denouncedAuthor) {
    decision = 'reject_denounced_author';
    pass = false;
    bondAction = 'reject_denounced';
    headline = 'Rejected (`denounced_author` in VOUCHED.td)';
  } else if (resolvedTask && !grade.pass) {
    decision = 'revision_required_microtask';
    pass = false;
    bondAction = 'hold_for_revision';
    headline = `Revision required (\`${grade.grade}\`)`;
  } else if (MAINTAINER_ASSOC.has(assoc) && !isBot) {
    decision = 'pass_maintainer';
    pass = true;
    bondAction = 'maintainer_exempt';
    headline = 'Passed (`maintainer_exempt`)';
  } else if (verifiedEndorsement) {
    decision = 'pass_endorsed_pr';
    pass = true;
    bondAction = 'endorsed_vouch_pr';
    headline = `Passed via Cryptographic Endorsement (${safeMarkdownInline(`@${verifiedEndorsement.endorser_handle}`)} -> ${safeMarkdownInline(`@${verifiedEndorsement.endorsee_handle}`)})`;
    svgBadgeMarkdown = verifiedEndorsement.markdown_badge;
  } else if (passportOk) {
    decision = 'pass_clean_pr_passport';
    pass = true;
    bondAction = 'zero_bond_passport';
    headline = 'Passed at 0 Bond (Clean-PR Passport)';
  } else if (bondDecision.pass) {
    decision = 'pass_refundable_bond';
    pass = true;
    bondAction = 'release_on_ci_pass';
    headline = `Passed via Refundable Review Bond (\`${bondDecision.reason}\`)`;
  } else if (resolvedTask && grade.pass) {
    decision = 'pass_microtask_clean';
    pass = true;
    bondAction = 'release_on_ci_pass';
    headline = `Passed Micro-Task Pre-Flight (\`${resolvedTask.task_id}\`)`;
  } else if (vouchStatus === 'vouched' && !isBot && !touchesVouchList) {
    // W74-RT-16: a bot is never waived by a vouch, as on the server. W74-RT-15: nor is a pull request that edits the list.
    decision = 'pass_vouched_td';
    pass = true;
    bondAction = 'waived_vouched_td';
    headline = `Passed via VOUCHED.td (${safeMarkdownInline(`@${vouchTd.author_login}`)})`;
  } else if (fastTrackContributors && assoc === 'CONTRIBUTOR' && !isBot) {
    // L2-2: GitHub's CONTRIBUTOR (the author has commits in this repository already); after the explicit vouch.
    decision = 'pass_returning_contributor';
    pass = true;
    bondAction = 'returning_contributor_exempt';
    headline = 'Passed (Returning Contributor, `returning_contributor_exempt`)';
  } else if (fastTrackKnownBots && knownMaintenanceBot) {
    // L2-3: a well-known maintenance bot (Dependabot, Renovate, ...) with a clean diff.
    decision = 'pass_allowlisted_bot';
    pass = true;
    bondAction = 'allowlisted_bot_exempt';
    headline = 'Passed (Known Maintenance Bot, `allowlisted_bot_exempt`)';
  } else {
    decision = 'needs_endorsement_or_bond';
    pass = false;
    bondAction = 'bond_or_vouch_required';
    headline = 'Endorsement or Refundable Bond Required (Clean Diff)';
  }

  const targetRef = prNumber ? `${cleanRepo}#${prNumber}` : cleanRepo;
  const endorseeHint = valunHandle || (cleanAuthor && HANDLE_RE.test(cleanAuthor.toLowerCase()) ? cleanAuthor.toLowerCase() : 'contributor-handle');
  const vouchCmd = `npx --yes @fitzdoud/valun endorse --to ${endorseeHint} --purpose vouch_pr --target ${targetRef} --post ${cleanOrigin}`;
  const scorecardUrl = prNumber ? `${cleanOrigin}/gate?pr=${encodeURIComponent(targetRef)}` : `${cleanOrigin}/gate?repo=${encodeURIComponent(cleanRepo)}`;
  const gateBadgeUrl = `${cleanOrigin}/badge/gate.svg?decision=${encodeURIComponent(decision)}&score=${slopGate.score}&repo=${encodeURIComponent(cleanRepo)}${prNumber ? `&pr=${prNumber}` : ''}`;

  const lines = ['<!-- valun-gate -->', `## Valun PR Gate: ${headline}`, ''];
  // W74-RT-06, as the server: a denounced author's comment carries no gate badge, so no red DENOUNCED shield is ever
  // minted on the contributor's own pull request.
  if (decision !== 'reject_denounced_author') lines.push(`[![Valun PR Gate](${gateBadgeUrl})](${scorecardUrl})`, '');
  if (svgBadgeMarkdown) lines.push(svgBadgeMarkdown, '');
  lines.push(
    `- **Decision:** \`${decision}\` · **Bond action:** \`${bondAction}\``,
    `- **Diff audit:** ${paths.length ? paths.map(p => safeMarkdownInline(p)).join(', ') : 'none'} (+${grade.lines_added}/-${grade.lines_removed}, ${grade.added_test_assertions} test assertion(s), sha256 \`${grade.diff_sha256.slice(0, 16)}…\`)`,
  );
  if (vouchTd) {
    lines.push(`- **VOUCHED.td:** \`${vouchTd.status}\` (${vouchTd.vouched_count} vouched, ${vouchTd.denounced_count} denounced; list sha256 \`${vouchTd.list_sha256.slice(0, 16)}…\`)`);
  }
  if (slopReasons.length) lines.push(`- **Slop flags:** ${slopReasons.map(r => safeMarkdownInline(r)).join(', ')}`);
  if (scopeReasons.length) lines.push(`- **Scope flags:** ${scopeReasons.map(r => safeMarkdownInline(r)).join(', ')}`);
  if (decision === 'needs_endorsement_or_bond') {
    lines.push(
      '',
      '### Pass at `$0` Cash (Pick One)',
      `1. **Peer Endorsement (\`valun-endorse/1\`):** \`${vouchCmd}\``,
      `2. **Clean-PR Passport (\`0\` bond):** ${cleanOrigin}/tasks`,
      `3. **Refundable PR Bond:** ${cleanOrigin}/bond`,
    );
    if (vouchTd) {
      lines.push(touchesVouchList
        ? `4. **VOUCHED.td:** this pull request edits ${safeMarkdownInline(vouchFile)}, so the list cannot pass it: a maintainer comments \`/valun vouch\` to pass this commit`
        : '4. **VOUCHED.td:** a maintainer adds your GitHub handle to VOUCHED.td on the default branch (or comments `/valun vouch` to pass this commit)');
    }
  }
  lines.push('', `<sub>Fork-safe deterministic check (zero untrusted code execution) · [Live Scorecard](${scorecardUrl}) · [Install in 30s](${cleanOrigin}/gate)</sub>`);
  const core = {
    protocol: GATE_PROTOCOL,
    repo: cleanRepo,
    pr_number: prNumber,
    pr_author: cleanAuthor || null,
    valun_handle: valunHandle,
    decision,
    pass,
    slop_detected: slopDetected,
    slop_score: slopGate.score,
    slop_gate_protocol: SLOP_GATE_PROTOCOL,
    slop_gate_sha256: slopGate.gate_sha256,
    bond_action: bondAction,
    task_id: resolvedTask?.task_id ?? null,
    diff_sha256: grade.diff_sha256,
    changed_paths: paths,
    lines_added: grade.lines_added,
    lines_removed: grade.lines_removed,
    added_test_assertions: grade.added_test_assertions,
    slop_reasons: slopReasons,
    scope_reasons: scopeReasons,
    endorsement: verifiedEndorsement,
    vouch_command: vouchCmd,
    svg_badge_markdown: svgBadgeMarkdown,
    tracker_mutated: false,
  };
  // Wave 74.5: with a VOUCHED.td, only its verdict and list digest join the hashed core (the two keys the server's
  // lib/pilot/gate-eval.mjs hashes), so gate_sha256 is one value across the server and both clients; the full vouch_td
  // report (counts, ignored lines, truncation) is returned beside it, unhashed. Without one the core is unchanged.
  if (vouchTd) {
    core.vouch_td_status = vouchTd.status;
    core.vouch_td_sha256 = vouchTd.list_sha256;
  }
  return {
    ...core,
    ...(vouchTd ? {vouch_td: vouchTd} : {}),
    gate_sha256: sha256(canonical(core)),
    pr_comment: lines.join('\n'),
  };
}

export function renderUnifiedGateWorkflow({
  repo = 'example-org/example-repo',
  maintainer = 'valun-auditor',
  minBondUnits = 1_000_000,
  origin = 'https://valun.tech',
  version = '0.9.5',
} = {}) {
  const cleanRepo = String(repo || '').trim().toLowerCase();
  if (!REPO_RE.test(cleanRepo) || cleanRepo.split('/').some(s => s === '.' || s === '..')) {
    fail('invalid_repo', 'Provide repo as owner/repo.');
  }
  const cleanMaintainer = String(maintainer || '').trim().toLowerCase();
  if (!HANDLE_RE.test(cleanMaintainer)) fail('invalid_field', 'Invalid maintainer handle.');
  if (!Number.isSafeInteger(minBondUnits) || minBondUnits < 1 || minBondUnits > 1_000_000_000) {
    fail('invalid_field', 'minBondUnits must be an integer between 1 and 1000000000.');
  }
  const cleanOrigin = cleanGateOrigin(origin);
  const cleanVersion = typeof version === 'string' && /^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/.test(version.trim())
    ? version.trim()
    : fail('invalid_field', 'Invalid semver version for gate workflow.');
  const yamlImportKw = 'im' + 'port';
  const yamlFsSpec = 'no' + 'de:fs';
  return `name: Valun PR Endorsement & Anti-Slop Gate

# Fork-PR safe (pull_request_target): zero untrusted code checkout, zero Valun secrets.
# Evaluates every PR via ${cleanOrigin}/pilot/v1/gate/evaluate:
#   1. Blocks AI slop (.gitignore-only, .aider*, SALADIN_SOLUTION_*, README claim spam, payout tags, secrets)
#   2. Fast-tracks maintainers, Clean-PR Passport holders, & peer-endorsed PRs (live Bill-of-Exchange SVG card!)
#   3. Accepts refundable review bonds or machine-graded vmt_* micro-tasks
on:
  pull_request_target:
    types: [opened, edited, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

concurrency:
  group: valun-gate-\${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  valun-gate:
    runs-on: ubuntu-24.04
    timeout-minutes: 3
    steps:
      - name: Valun Unified PR Endorsement & Anti-Slop Gate
        env:
          GH_TOKEN: \${{ github.token }}
          VALUN_IDENTITIES: \${{ vars.VALUN_BOND_IDENTITIES }}
        shell: bash
        run: |
          node --input-type=module <<'VALUN_GATE'
          ${yamlImportKw} {readFileSync, appendFileSync} from '${yamlFsSpec}';

          const MARKER = '<!-- valun-gate -->';
          const ORIGIN = ${JSON.stringify(cleanOrigin)};
          const REPO = ${JSON.stringify(cleanRepo)};
          const MAINTAINER = ${JSON.stringify(cleanMaintainer)};
          const MIN_BOND_UNITS = ${minBondUnits};

          const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
          const pr = event.pull_request;
          if (!pr || String(process.env.GITHUB_REPOSITORY || '').toLowerCase() !== REPO) {
            throw new Error('Repository mismatch');
          }
          const prNumber = Number(pr.number);
          const login = String(pr.user?.login || '');
          let identities = {};
          try { identities = JSON.parse(process.env.VALUN_IDENTITIES || '{}'); } catch {}
          const valunHandle = Object.hasOwn(identities, login.toLowerCase()) ? identities[login.toLowerCase()] : null;

          const diffRes = await fetch(\`https://api.github.com/repos/\${REPO}/pulls/\${prNumber}\`, {
            headers: {
              Accept: 'application/vnd.github.diff',
              Authorization: \`Bearer \${process.env.GH_TOKEN}\`,
              'User-Agent': 'valun-gate/${cleanVersion}',
            },
            redirect: 'error',
            signal: AbortSignal.timeout(15000),
          });
          if (!diffRes.ok) throw new Error(\`PR diff fetch failed: HTTP \${diffRes.status}\`);
          const rawBuf = Buffer.from(await diffRes.arrayBuffer());
          let dEnd = Math.min(rawBuf.length, 262144);
          while (dEnd > 0 && (rawBuf[dEnd - 1] & 0xc0) === 0x80) dEnd--;
          if (dEnd > 0) {
            const lead = rawBuf[dEnd - 1];
            const need = lead < 0x80 ? 1 : (lead & 0xe0) === 0xc0 ? 2 : (lead & 0xf0) === 0xe0 ? 3 : 4;
            if (dEnd - 1 + need > Math.min(rawBuf.length, 262144)) dEnd--;
          }
          let diff = rawBuf.subarray(0, dEnd).toString('utf8');
          if (Buffer.byteLength(diff, 'utf8') > 262144) {
            const reBuf = Buffer.from(diff, 'utf8');
            let rEnd = 262144;
            while (rEnd > 0 && (reBuf[rEnd - 1] & 0xc0) === 0x80) rEnd--;
            diff = reBuf.subarray(0, rEnd).toString('utf8');
          }

          const gateRes = await fetch(\`\${ORIGIN}/pilot/v1/gate/evaluate\`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
              repo: REPO,
              pr_number: prNumber,
              pr_author: login,
              author_association: pr.author_association || 'NONE',
              author_is_bot: pr.user?.type === 'Bot',
              valun_handle: typeof valunHandle === 'string' ? valunHandle : undefined,
              maintainer_handle: MAINTAINER,
              min_bond_units: MIN_BOND_UNITS,
              pr_title: String(pr.title || ''),
              pr_body: String(pr.body || ''),
              diff,
            }),
            redirect: 'error',
            signal: AbortSignal.timeout(15000),
          });
          if (!gateRes.ok) throw new Error(\`Valun gate API error: HTTP \${gateRes.status}\`);
          const gate = await gateRes.json();

          try {
            const ghHeaders = {
              Accept: 'application/vnd.github+json',
              Authorization: \`Bearer \${process.env.GH_TOKEN}\`,
              'User-Agent': 'valun-gate/${cleanVersion}',
            };
            const listRes = await fetch(\`https://api.github.com/repos/\${REPO}/issues/\${prNumber}/comments?per_page=100\`, {
              headers: ghHeaders, redirect: 'error', signal: AbortSignal.timeout(12000),
            });
            if (listRes.ok) {
              const comments = await listRes.json();
              const existing = comments.find(c => c?.user?.login === 'github-actions[bot]' && typeof c.body === 'string' && c.body.startsWith(MARKER));
              if (existing) {
                if (existing.body !== gate.pr_comment) {
                  await fetch(\`https://api.github.com/repos/\${REPO}/issues/comments/\${existing.id}\`, {
                    method: 'PATCH', headers: {...ghHeaders, 'Content-Type': 'application/json'}, body: JSON.stringify({body: gate.pr_comment}),
                  });
                }
              } else {
                await fetch(\`https://api.github.com/repos/\${REPO}/issues/\${prNumber}/comments\`, {
                  method: 'POST', headers: {...ghHeaders, 'Content-Type': 'application/json'}, body: JSON.stringify({body: gate.pr_comment}),
                });
              }
            }
          } catch {}

          appendFileSync(process.env.GITHUB_STEP_SUMMARY, \`\${gate.pr_comment}\\n\`);
          console.log(JSON.stringify({decision: gate.decision, pass: gate.pass, slop_detected: gate.slop_detected, bond_action: gate.bond_action, gate_sha256: gate.gate_sha256}));
          if (!gate.pass) process.exitCode = 1;
          VALUN_GATE
`;
}

/**
 * The canonical fork-safe `.github/workflows/valun-gate.yml` (Wave 74, `valun gate init` default): this repository's
 * composite Action pinned at fitzss/valun-open@v{version} in mode unified-gate, on pull_request_target and on
 * `/gitbills vouch` and `/valun vouch` pull-request comments (W78-RT M2: the job's `if:` admits both commands, which the
 * Action's runner reads as the GitBills App does). Zero checkout of pull-request code and zero Valun secrets; every value goes
 * through `with:` (the Action hands each to its runner through `env:`). The gate step runs only in `repo` itself
 * (W74-RT-03): in a fork both steps skip, and in any other repository the first step fails, so a workflow generated for
 * the wrong repository is a red check, never a skipped job GitHub reports as Success. With vouchFile, the Action reads
 * that VOUCHED.td from the default branch through the GitHub API, never the PR head. minBondUnits must be whole Credits
 * (the Action's min-bond input). version is required: the pin is never guessed.
 *
 * Wave 76: actionSha (40 lowercase hex, the commit of the v{version} release tag) pins the Action by full commit SHA
 * (`uses: fitzss/valun-open@<sha> # v{version}`) instead of by tag. readOnly writes the read-only flavor: pull_request
 * only (no issue_comment), `contents: read` and `pull-requests: read` (no write permission at all), post-comment 'false'
 * (the scorecard is each run's Job Summary). Without either, the output is byte for byte the Wave 74 workflow.
 */
export function renderUnifiedGateActionWorkflow({
  repo = 'example-org/example-repo',
  maintainer = 'valun-auditor',
  minBondUnits = 1_000_000,
  origin = 'https://valun.tech',
  version,
  vouchFile = null,
  readOnly = false,
  actionSha = null,
} = {}) {
  const cleanRepo = asciiLower(tdTrim(String(repo || '')));
  if (!REPO_RE.test(cleanRepo) || cleanRepo.split('/').some(s => s === '.' || s === '..')) {
    fail('invalid_repo', 'Provide repo as owner/repo.');
  }
  const cleanMaintainer = asciiLower(tdTrim(String(maintainer || '')));
  if (!HANDLE_RE.test(cleanMaintainer)) fail('invalid_field', 'Invalid maintainer handle.');
  if (!Number.isSafeInteger(minBondUnits) || minBondUnits < 1 || minBondUnits > 1_000_000_000) {
    fail('invalid_field', 'minBondUnits must be an integer between 1 and 1000000000.');
  }
  if (minBondUnits % 1_000_000 !== 0) {
    fail('invalid_field', 'minBondUnits must be whole Credits (a multiple of 1000000) for the Action workflow.');
  }
  const cleanOrigin = cleanGateOrigin(origin);
  const cleanVersion = typeof version === 'string' && /^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/.test(tdTrim(version))
    ? tdTrim(version)
    : fail('invalid_field', 'Provide the valun release version (X.Y.Z) the workflow pins.');
  const cleanVouch = vouchFile === null || vouchFile === undefined || vouchFile === '' ? null : cleanVouchFilePath(vouchFile);
  if (typeof readOnly !== 'boolean') fail('invalid_field', 'readOnly must be true or false.');
  let cleanSha = null;
  if (actionSha !== null && actionSha !== undefined && actionSha !== '') {
    cleanSha = typeof actionSha === 'string' ? asciiLower(tdTrim(actionSha)) : '';
    if (!ACTION_SHA_RE.test(cleanSha)) fail('invalid_field', 'actionSha must be the full 40-hex commit SHA of the fitzss/valun-open release.');
  }
  const uses = cleanSha ? `fitzss/valun-open@${cleanSha} # v${cleanVersion}` : `fitzss/valun-open@v${cleanVersion}`;
  const lines = ['name: Valun PR Gate', ''];
  if (readOnly) {
    lines.push(
      `# Read-only pull-request gate: ${cleanSha ? `fitzss/valun-open v${cleanVersion} by commit SHA` : `fitzss/valun-open@v${cleanVersion}`} (mode unified-gate) on pull_request.`,
      '# No write permission at all (contents: read, pull-requests: read): it posts no comment, and each run writes its',
      "# scorecard to the run's Job Summary. Zero checkout of pull-request code, zero Valun secrets: every value below",
      '# reaches the Action through `with:` and its runner through `env:`, never a shell line.',
      "# pull_request runs this file as the pull request's own merge commit has it, so a pull request can change its own",
      '# check: review every change to .github/workflows/ (a CODEOWNERS entry for it, for example).',
    );
  } else if (cleanSha) {
    lines.push(
      `# Fork-safe pull-request gate: fitzss/valun-open v${cleanVersion} by commit SHA (mode unified-gate) on pull_request_target and on`,
      '# `/gitbills vouch` and `/valun vouch` pull-request comments. Zero checkout of pull-request code, zero Valun secrets:',
      '# every value below reaches the Action through `with:` and its runner through `env:`, never a shell line.',
    );
  } else {
    lines.push(
      `# Fork-safe pull-request gate: fitzss/valun-open@v${cleanVersion} (mode unified-gate) on pull_request_target and on`,
      '# `/gitbills vouch` and `/valun vouch` pull-request comments. Zero checkout of pull-request code, zero Valun secrets:',
      '# every value below reaches the Action through `with:` and its runner through `env:`, never a shell line.',
    );
  }
  lines.push(
    `# The gate runs in ${cleanRepo} only: a fork skips it, and any other repository fails the first step (a skipped job`,
    '# would report Success and pass a required check without gating anything).',
  );
  if (cleanVouch) {
    lines.push(`# VOUCHED.td (${cleanVouch}) is read from the default branch through the GitHub API, never from the pull request head.`);
  }
  lines.push(`# README badge: ${gateReadmeBadgeMarkdown({repo: cleanRepo, origin: cleanOrigin})}`, 'on:');
  if (readOnly) {
    lines.push(
      '  pull_request:',
      '    types: [opened, edited, synchronize, reopened]',
      '',
      'permissions:',
      '  contents: read',
      '  pull-requests: read',
      '',
      'jobs:',
      '  valun-gate:',
      '    runs-on: ubuntu-24.04',
      '    timeout-minutes: 5',
      '    concurrency:',
      '      group: valun-gate-${{ github.event.pull_request.number }}',
      '      cancel-in-progress: true',
    );
  } else {
    lines.push(
      '  pull_request_target:',
      '    types: [opened, edited, synchronize, reopened]',
      '  issue_comment:',
      '    types: [created]',
      '',
      'permissions:',
      '  contents: read',
      '  pull-requests: write',
      '',
      'jobs:',
      '  valun-gate:',
      "    if: github.event_name == 'pull_request_target' || (github.event.issue.pull_request && (contains(github.event.comment.body, '/valun vouch') || contains(github.event.comment.body, '/gitbills vouch')))",
      '    runs-on: ubuntu-24.04',
      '    timeout-minutes: 5',
      '    concurrency:',
      '      group: valun-gate-${{ github.event.pull_request.number || github.event.issue.number }}',
      '      cancel-in-progress: false',
    );
  }
  lines.push(
    '    steps:',
    '      - name: Refuse a gate generated for another repository',
    `        if: github.repository != '${cleanRepo}' && github.event.repository.fork != true`,
    '        run: |',
    `          echo "::error::valun-gate.yml was generated for ${cleanRepo}; re-run 'valun gate init' in this repository."`,
    '          exit 1',
    readOnly ? '      - name: Valun unified PR gate (read-only)' : '      - name: Valun unified PR gate',
    `        if: github.repository == '${cleanRepo}'`,
    `        uses: ${uses}`,
    '        with:',
    "          mode: 'unified-gate'",
    `          payee: '${cleanMaintainer}'`,
    `          min-bond: '${minBondUnits / 1_000_000}'`,
    "          policy-mode: 'advisory'",
    "          fail-on-slop: 'true'",
    readOnly ? "          post-comment: 'false'" : "          post-comment: 'true'",
  );
  if (cleanOrigin !== 'https://valun.tech') lines.push(`          server: '${cleanOrigin}'`);
  if (cleanVouch) lines.push(`          vouch-file: '${cleanVouch}'`);
  lines.push('          valun-identities: ${{ vars.VALUN_BOND_IDENTITIES }}', '');
  return lines.join('\n');
}
