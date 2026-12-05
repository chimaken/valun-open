// Native mitchellh/vouch `VOUCHED.td` interoperability for valun-gate/1 (`valun-vouch-td/1`).
//
// mitchellh/vouch keeps a repository's trust list in a plain-text `VOUCHED.td` file: one handle per line, an
// optional `platform:` prefix, a leading `-` to denounce, free-text details after the handle, and `#` comment lines.
// parseVouchedTd reads such a file deterministically and in linear time. It never executes, stores, hashes or echoes
// the free text. lookupVouchedTd then answers the one question valun-gate/1 asks: is this GitHub login vouched,
// denounced or unlisted?
//
// valun-vouch-td/1:
// - Bounds: at most MAX_VOUCH_TD_BYTES UTF-8 bytes and MAX_VOUCH_TD_LINES lines. Past either bound the parser keeps
//   only the whole lines inside it and sets `truncated: true`. The line the byte bound cuts is dropped, never parsed
//   (`alice-smith` cut to `alice` must not vouch `alice`). valun-gate/1 refuses a truncated list rather than judge an
//   author against part of one: a denouncement may sit past the cut.
// - Lines end at LF, CRLF, CR, VT, FF, NEL, LS or PS, so a Unicode line separator cannot tuck a second entry into the
//   details of the first. A byte-order mark that starts the file is dropped.
// - Blank lines, and lines whose first character after spaces and tabs is `#`, are skipped.
// - Entry: `[-][platform:]login[ details]`. As in vouch, the handle ends at the first space; the details are
//   discarded unread. A bare login is a GitHub login. An entry for another platform (`gitlab:bob`, `codeberg:dave`)
//   is skipped and counted in `other_platform_lines`.
// - Logins are ASCII and case-insensitive: folded to lowercase and checked against GitHub's login syntax.
// - Vouches fail closed. A line that carries control, bidi or invisible characters, or that does not parse as
//   written, never vouches. It still denounces when it reads as a denouncement once those characters are removed,
//   valun-slop-gate/2's NFKC and confusable folding is applied and dashes are read as `-`: `-mal<U+200B>lory`,
//   `- mallory`, `-@mallory` and `<U+2013>mallory` all denounce `mallory`. Hidden or malformed text can only take
//   trust away. Any other such line is counted in `ignored_lines`; `unsafe_lines` counts the lines that carried
//   hidden characters. The fold reads each whitespace run as one space and folds only the line's first 256 code points,
//   so however long the run between the dash and the login, the denouncement holds (W74-RT-19).
// - Precedence: a denouncement anywhere in the file beats every vouch for the same login, before or after it.
//   vouch's own `check` returns the first matching line, and its CLI deletes a user's earlier lines before writing
//   a new one, so a list the CLI wrote never holds both. A hand-edited list can; resolving that by line order would
//   let a stray duplicate `alice` line re-trust a denounced `-alice`. Denouncement-wins cannot.
// - list_sha256 = sha256(canonicalAscii({protocol, platform, vouched, denounced})) over the sorted, de-duplicated
//   lists, so line order, comments, details and letter case never change it. Since Wave 74.5 it carries `protocol`,
//   as valun-open's JS parseVouchedTd and Python parse_vouched_td hash it: one list, one digest, in all three.
import {PilotError, canonicalAscii, sha256} from './core.mjs';
import {foldForMatch} from './slop-gate.mjs';

export const VOUCH_TD_PROTOCOL = 'valun-vouch-td/1';
export const MAX_VOUCH_TD_BYTES = 262_144;
export const MAX_VOUCH_TD_LINES = 10_000;

const GITHUB_LOGIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/;
const ASCII_LOGIN_RE = /^[A-Za-z0-9-]{1,39}$/;
const PLATFORM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/;
const OTHER_LOGIN_RE = /^[A-Za-z0-9._-]{1,95}$/;   // another platform's handle (`gitlab:bob.smith`); not a URL
const MAX_HANDLE_CHARS = 128;

// Character classes are built from code points so that this file stays plain ASCII.
const cp = String.fromCodePoint;
const charClass = ranges => `[${ranges.map(([a, b = a]) => (a === b ? cp(a) : `${cp(a)}-${cp(b)}`)).join('')}]`;
// CRLF, LF, VT, FF, CR, NEL, LS, PS.
const LINE_BREAK_RE = new RegExp(`${cp(0x0d)}${cp(0x0a)}|${charClass([[0x0a, 0x0d], [0x85], [0x2028, 0x2029]])}`);
// Characters that can hide or reorder text: C0 controls but TAB, DEL, C1 controls, bidi controls, and invisible
// format characters (the set valun-slop-gate/2 strips, plus Hangul and Khmer fillers and tag characters).
const UNSAFE_RANGES = [
  [0x00, 0x08], [0x0a, 0x1f], [0x7f, 0x9f], [0xad], [0x34f], [0x61c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180e],
  [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x206f], [0x3164], [0xfeff], [0xffa0], [0xfff9, 0xfffb], [0xe0000, 0xe007f],
];
const UNSAFE_CHAR_RE = new RegExp(charClass(UNSAFE_RANGES), 'u');
const UNSAFE_CHARS_RE = new RegExp(charClass(UNSAFE_RANGES), 'gu');
// Hyphen, non-breaking hyphen, figure dash, en and em dashes, horizontal bar, minus sign, small and fullwidth
// hyphen-minus: each reads as `-`.
const DASHES_RE = new RegExp(charClass([[0x2010, 0x2015], [0x2212], [0xfe58], [0xfe63], [0xff0d]]), 'g');
const BOM = cp(0xfeff);

const fail = message => { throw new PilotError('invalid_gate_request', message, 400); };

// Trims spaces and tabs with a scan, not a regex: `/[ \t]+$/` backtracks quadratically on a long run of spaces.
function trimSpaces(s) {
  const blank = i => s.charCodeAt(i) === 32 || s.charCodeAt(i) === 9;
  let a = 0;
  let b = s.length;
  while (a < b && blank(a)) a++;
  while (b > a && blank(b - 1)) b--;
  return s.slice(a, b);
}

// `[platform:]login` -> {login} for a GitHub login, {other: true} for another platform's entry, or null.
function readHandle(handle, platform) {
  if (!handle || handle.length > MAX_HANDLE_CHARS) return null;
  const colon = handle.indexOf(':');
  let entryPlatform = 'github';   // a bare login is a GitHub login
  let login = handle;
  if (colon >= 0) {
    const prefix = handle.slice(0, colon);
    login = handle.slice(colon + 1);
    if (!PLATFORM_RE.test(prefix) || !login || login.includes(':')) return null;
    entryPlatform = prefix.toLowerCase();
  }
  if (entryPlatform !== platform) return OTHER_LOGIN_RE.test(login) ? {other: true} : null;
  if (!ASCII_LOGIN_RE.test(login)) return null;   // ASCII first: no Unicode case mapping reaches a login
  login = login.toLowerCase();
  return GITHUB_LOGIN_RE.test(login) ? {login} : null;
}

// The most code points of a line that foldedDenouncement folds. A denouncement's dash, one space, an `@` and the longest
// handle readHandle reads (MAX_HANDLE_CHARS) all fit, so the cut can never shorten a handle into one it reads.
const MAX_FOLD_CODE_POINTS = 256;
const WHITESPACE_RUN_RE = /\s+/g;
const FOLD_HEAD_RE = new RegExp(`^[\\s\\S]{0,${MAX_FOLD_CODE_POINTS}}`, 'u');

// A line that does not vouch as written may still denounce: drop the characters that hide or reorder text, fold
// NFKC and confusables as valun-slop-gate/2 does, read dashes as `-`, and accept `- login` and `-@login`.
// W74-RT-19: each whitespace run is read as one space (and a leading one dropped) before only the first
// MAX_FOLD_CODE_POINTS code points are folded. `-` + 70,000 no-break spaces + `mallory` denounces `mallory`: foldForMatch
// stops at 65,536 code units, which cut the handle off such a line, and the fold now costs the same on any line.
function foldedDenouncement(line, platform) {
  const compact = line.replace(UNSAFE_CHARS_RE, '').replace(WHITESPACE_RUN_RE, ' ');
  const head = FOLD_HEAD_RE.exec(compact.startsWith(' ') ? compact.slice(1) : compact)[0];
  const folded = foldForMatch(head)
    .replace(UNSAFE_CHARS_RE, '')
    .replace(DASHES_RE, '-')
    .trim();
  const m = /^-\s*@?(\S+)/.exec(folded);
  return (m && readHandle(m[1], platform)?.login) || null;
}

export function parseVouchedTd(text, {platform = 'github'} = {}) {
  if (typeof text !== 'string') fail('vouched_td must be the text of a VOUCHED.td file (a string).');
  const target = typeof platform === 'string' ? platform.trim().toLowerCase() : '';
  if (target !== 'github') fail(`${VOUCH_TD_PROTOCOL} reads GitHub entries only (platform "github").`);

  let body = text;
  let truncated = false;
  if (body.length > MAX_VOUCH_TD_BYTES || Buffer.byteLength(body, 'utf8') > MAX_VOUCH_TD_BYTES) {
    body = Buffer.from(body.slice(0, MAX_VOUCH_TD_BYTES), 'utf8').subarray(0, MAX_VOUCH_TD_BYTES).toString('utf8');
    truncated = true;
  }
  const lines = body.split(LINE_BREAK_RE);
  // The last piece is the line the byte bound cut (dropped, never parsed) or the empty rest after a final newline.
  if (truncated || lines.at(-1) === '') lines.pop();
  if (lines.length > MAX_VOUCH_TD_LINES) {
    lines.length = MAX_VOUCH_TD_LINES;
    truncated = true;
  }
  if (lines.length && lines[0].startsWith(BOM)) lines[0] = lines[0].slice(1);

  const vouched = new Set();
  const denounced = new Set();
  let ignored = 0;
  let otherPlatform = 0;
  let unsafe = 0;
  for (const raw of lines) {
    const line = trimSpaces(raw);
    if (!line || line.startsWith('#')) continue;
    if (UNSAFE_CHAR_RE.test(line)) {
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

  const denouncedList = [...denounced].sort();
  const vouchedList = [...vouched].filter(login => !denounced.has(login)).sort();
  return {
    protocol: VOUCH_TD_PROTOCOL,
    platform: target,
    vouched: vouchedList,
    denounced: denouncedList,
    vouched_count: vouchedList.length,
    denounced_count: denouncedList.length,
    ignored_lines: ignored,
    other_platform_lines: otherPlatform,
    unsafe_lines: unsafe,
    truncated,
    list_sha256: sha256(canonicalAscii({protocol: VOUCH_TD_PROTOCOL, platform: target, vouched: vouchedList, denounced: denouncedList})),
  };
}

// 'denounced' | 'vouched' | 'unlisted' for a GitHub login (case-insensitive, an optional leading `@`). A value that
// is not a GitHub login (`dependabot[bot]`, a Valun handle with `_`) is never on the list.
export function lookupVouchedTd(parsed, githubLogin) {
  if (!parsed || parsed.protocol !== VOUCH_TD_PROTOCOL || !Array.isArray(parsed.vouched) || !Array.isArray(parsed.denounced)) {
    fail('lookupVouchedTd takes the result of parseVouchedTd.');
  }
  let login = typeof githubLogin === 'string' ? githubLogin.trim() : '';
  if (login.startsWith('@')) login = login.slice(1);
  if (!ASCII_LOGIN_RE.test(login)) return 'unlisted';
  login = login.toLowerCase();
  if (!GITHUB_LOGIN_RE.test(login)) return 'unlisted';
  if (parsed.denounced.includes(login)) return 'denounced';
  return parsed.vouched.includes(login) ? 'vouched' : 'unlisted';
}
