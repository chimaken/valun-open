/**
 * Executable AGENTS.md policy (gitbills-agents-policy/1, Wave 78): the "## Pull requests from agents" section of a
 * repository's AGENTS.md read as machine rules, a pull request checked against them, and the block maintainers paste.
 * Browser-safe: no Node built-in, no dependency, no network, no file. Reading AGENTS.md is left to cli.js and cli.py.
 *
 * The server's engine (valun-app lib/pilot/gitbills-agents-policy.mjs, Wave 79) is the reference: parseAgentsMdPolicy,
 * evaluatePrAgainstAgentsPolicy and renderAgentsMdSnippet give its answers byte for byte as JSON, for the same file and
 * the same camelCase facts, so a contributor's preflight predicts what the GitBills App enforces. Python's
 * valun.agents_policy gives the same answers and texts. What the client adds: snake_case names for every fact and
 * override, AgentsPolicyError (code and message) where the server throws a TypeError, summarizeDiffForAgentsPolicy (the
 * facts a CLI reads from a diff) and the terminal and Markdown renderers.
 *
 * parseAgentsMdPolicy(markdownText, {path = 'AGENTS.md', truncated = false}):
 *   - null, undefined or '' is no file: the default rules, present false, source 'default'. Any other non-string is
 *     refused (invalid_markdown); path must be a repository path such as AGENTS.md or .github/AGENTS.md (invalid_path).
 *   - At most 262,144 UTF-8 bytes are read, cut at a whole character (truncated: true); a leading byte order mark is
 *     skipped; CRLF and a lone CR read as LF.
 *   - One pass over the lines. Fenced code blocks (``` or ~~~, at most 3 spaces in, a backtick fence's info string with no
 *     backtick; closed by the same character at least as many times, or by the end) never apply. HTML comments never
 *     apply: a linear scan with indexOf, no regular expression; a code span (a run of backticks up to the next run of the
 *     same length) is text, so a <!-- inside one starts nothing; <!--> and <!---> end at once; a <!-- no later --> closes
 *     hides the rest of the file when it starts a line (an HTML block) and is plain text anywhere else.
 *   - A section opens at an ATX heading of level 2 or 3 whose text, lowercased, without * _ ` ~ marks, white space as one
 *     space and a closing colon or period dropped (at most 200 characters), is "pull requests from agents", "agent pull
 *     requests", "gitbills" or "gitbills policy"; it runs to the next heading of the same or a higher level. Every such
 *     section is read.
 *   - In a section, a directive is a line indented at most 3 columns (a tab to the next multiple of 4), with an optional
 *     "- " or "* " marker: the key (a letter, then letters, digits, _ and -, at most 64; any case, - read as _), maybe in
 *     backticks or ** / __, then ":" and the value. The value loses one pair of quotes or backticks (when only a comment
 *     follows), else a # comment after white space, and the white space around it. Choices are read lowercased with
 *     white space and - as _; booleans true, false, yes or no; limits as a whole number without a leading zero, or null,
 *     none, unlimited or ~ for no limit; a value over 200 characters is refused. The first valid value of a key applies.
 *   - W81 (#279): the dialect of the standalone fitzss/gitbills CLI and Action reads the same (`- Max lines changed: 800`,
 *     `- Tests: required for code changes`, `- Preflight: run ...`). Its key names set the directive they name; a key may
 *     be several words with blanks between them (read joined by _) when they name a directive or one of those keys;
 *     a boolean also takes a value that starts with required, must or always (true) or optional, not required, never or
 *     off (false); agents takes gitbills' allowed and vouched_only, scout_vouches its maintainers_only. gitbills'
 *     preflight and vouch (first_time_contributors) rules set agents when no agents line does: a required vouch gives
 *     vouch_required, else a preflight turned off welcome, else allowed_with_preflight. Its rules this engine does not
 *     enforce (files changed, protected paths, dependencies) are read without a warning. The eight rules and the digest
 *     are unchanged.
 *   - parse_warnings [{key, value, reason, line}] (at most 50, the last then {key: null, value: null, reason:
 *     'too_many_warnings', line: null}): unknown_key (an unknown key with an _), empty_value, invalid_choice,
 *     not_a_boolean, not_an_integer, out_of_range, duplicate_key (a later line that would change or break a key already
 *     set), value_too_long, indented_too_deep (a known key indented 4 or more). value: at most 80 code points of the
 *     first 160 characters, control, format and surrogate characters removed.
 *   - inferred_hints: the five prose patterns over each paragraph (its lines joined by spaces) and each heading's text:
 *     single_open_pr, link_issue, disclose_ai, run_tests, maintainers_only_prose, in that order. Advice, never enforced.
 *   - source: explicit_section (a section heading was found), else inferred_prose (a hint was), else prose_only.
 *     policy_sha256: SHA-256 of JSON.stringify({protocol, rules}) with the rules in protocol order, so the same rules hash
 *     the same whatever file states them. The result is frozen.
 * evaluatePrAgainstAgentsPolicy(policy, pr): a repository OWNER, MEMBER or COLLABORATOR that is no bot is exempt; anyone
 * else gets the violations the rules name, and the strongest status (blocked_policy, then needs_bond, then needs_vouch;
 * pass with none). Facts are read as the server reads them: a flag counts only when true, a count only as a whole number
 * of at least 0, a title (1,024) or body (65,536 characters) is cut, and a rule value a policy cannot hold is its default.
 *
 * This file is plain ASCII.
 */
import {sha256} from './sha256.js';
import {bytesToHex, utf8} from './bytes.js';

export const AGENTS_POLICY_PROTOCOL = 'gitbills-agents-policy/1';
export const AGENTS_POLICY_MAX_BYTES = 262_144;
export const AGENTS_POLICY_MAX_WARNINGS = 50;
export const AGENTS_POLICY_MAX_VALUE_CHARS = 200;
export const AGENTS_POLICY_WARNING_VALUE_CHARS = 80;
export const AGENTS_POLICY_MAX_TITLE_CHARS = 1024;
export const AGENTS_POLICY_MAX_BODY_CHARS = 65_536;
export const AGENTS_POLICY_FILE_PATHS = Object.freeze(['AGENTS.md', '.github/AGENTS.md']);
/** A policy's path: at most 5 parts of 1 to 100 letters, digits, ., _ or - (never . or ..), joined by /. */
export const AGENTS_POLICY_PATH_PATTERN = '^[A-Za-z0-9_.-]{1,100}(?:/[A-Za-z0-9_.-]{1,100}){0,4}$';
export const AGENTS_POLICY_MAX_PATH_CHARS = 504;
export const AGENTS_POLICY_HEADINGS = Object.freeze(['pull requests from agents', 'agent pull requests', 'gitbills', 'gitbills policy']);
export const AGENTS_POLICY_RULE_KEYS = Object.freeze(['agents', 'max_open_prs_per_author', 'max_diff_lines', 'require_linked_issue',
  'require_disclosure', 'require_tests_for_code', 'commercial_vendor_prs', 'scout_vouches']);
export const AGENTS_POLICY_AGENTS_VALUES = Object.freeze(['welcome', 'allowed_with_preflight', 'vouch_required', 'maintainers_only']);
export const AGENTS_POLICY_VENDOR_VALUES = Object.freeze(['allow', 'require_vouch', 'require_bond']);
export const AGENTS_POLICY_SCOUT_VALUES = Object.freeze(['allow', 'disabled']);
export const AGENTS_POLICY_DEFAULT_RULES = Object.freeze({
  agents: 'allowed_with_preflight',
  max_open_prs_per_author: null,
  max_diff_lines: null,
  require_linked_issue: false,
  require_disclosure: false,
  require_tests_for_code: false,
  commercial_vendor_prs: 'require_vouch',
  scout_vouches: 'allow',
});
/** The limits' ranges, inclusive. */
export const AGENTS_POLICY_LIMITS = Object.freeze({
  max_open_prs_per_author: Object.freeze([1, 20]),
  max_diff_lines: Object.freeze([10, 10_000]),
});
/** The words a limit takes for "no limit". */
export const AGENTS_POLICY_NULL_WORDS = Object.freeze(['null', 'none', 'unlimited', '~']);
export const AGENTS_POLICY_HINTS = Object.freeze(['single_open_pr', 'link_issue', 'disclose_ai', 'run_tests', 'maintainers_only_prose']);
export const AGENTS_POLICY_SOURCES = Object.freeze(['default', 'prose_only', 'inferred_prose', 'explicit_section']);
/** The statuses, from the best to the worst. */
export const AGENTS_POLICY_STATUSES = Object.freeze(['pass', 'needs_vouch', 'needs_bond', 'blocked_policy']);
export const AGENTS_POLICY_WARNING_REASONS = Object.freeze(['unknown_key', 'empty_value', 'invalid_choice', 'not_a_boolean',
  'not_an_integer', 'out_of_range', 'duplicate_key', 'value_too_long', 'indented_too_deep', 'too_many_warnings']);
export const AGENTS_POLICY_MAINTAINER_ASSOCIATIONS = Object.freeze(['OWNER', 'MEMBER', 'COLLABORATOR']);
/** Each violation: the rule it comes from, its severity, the status it gives, and its fixed words (the server's). */
export const AGENTS_POLICY_VIOLATIONS = Object.freeze({
  agents_maintainers_only: Object.freeze({rule: 'agents', severity: 'high', status: 'blocked_policy',
    message: 'The repository takes pull requests from agents only with a maintainer vouch.'}),
  vouch_required_by_policy: Object.freeze({rule: 'agents', severity: 'medium', status: 'needs_vouch',
    message: 'The repository holds pull requests from agents for a maintainer vouch, or a scout vouch where its policy allows them.'}),
  max_open_prs_exceeded: Object.freeze({rule: 'max_open_prs_per_author', severity: 'high', status: 'blocked_policy',
    message: 'The author has more open pull requests here than the repository allows at once.'}),
  max_diff_lines_exceeded: Object.freeze({rule: 'max_diff_lines', severity: 'medium', status: 'needs_vouch',
    message: 'The diff has more changed lines than the repository takes without a maintainer vouch.'}),
  missing_linked_issue: Object.freeze({rule: 'require_linked_issue', severity: 'high', status: 'blocked_policy',
    message: 'The repository asks every pull request to name an issue (#123, owner/repo#123, GH-123 or an issue URL).'}),
  missing_agent_disclosure: Object.freeze({rule: 'require_disclosure', severity: 'medium', status: 'needs_vouch',
    message: 'The repository asks bot accounts to say the work is agent work (AI-assisted, agent-authored, a Co-authored-by trailer, a GitBills PR receipt link or a preflight).'}),
  missing_tests_for_code: Object.freeze({rule: 'require_tests_for_code', severity: 'medium', status: 'needs_vouch',
    message: 'The repository asks for test changes with every code change.'}),
  vendor_pr_requires_bond: Object.freeze({rule: 'commercial_vendor_prs', severity: 'high', status: 'needs_bond',
    message: 'The repository asks a commercial vendor for a review bond.'}),
  vendor_pr_requires_vouch: Object.freeze({rule: 'commercial_vendor_prs', severity: 'medium', status: 'needs_vouch',
    message: 'The repository asks a commercial vendor for a maintainer vouch or a review bond.'}),
});
export const AGENTS_POLICY_VIOLATION_CODES = Object.freeze(Object.keys(AGENTS_POLICY_VIOLATIONS));
/** The values renderAgentsMdSnippet writes when no override names them: a starter policy, not the defaults. */
export const AGENTS_POLICY_SNIPPET_STARTER = Object.freeze({
  agents: 'allowed_with_preflight',
  max_open_prs_per_author: 2,
  require_linked_issue: true,
  require_disclosure: true,
  commercial_vendor_prs: 'require_vouch',
});
export const AGENTS_POLICY_SNIPPET_HEADING = '## Pull requests from agents';

export class AgentsPolicyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AgentsPolicyError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new AgentsPolicyError(code, message);
}

// ---------------------------------------------------------------------------------------------------------------------
// Helpers.
const cp = String.fromCodePoint;
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const isPlain = v => isObj(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const own = (o, key, fallback) => (Object.hasOwn(o, key) ? o[key] : fallback);
const asciiLower = s => s.replace(/[A-Z]+/g, m => m.toLowerCase());
const isBlank = c => c === 32 || c === 9;
const isLetter = c => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
const isKeyChar = c => isLetter(c) || (c >= 48 && c <= 57) || c === 95 || c === 45;
const camel = snake => snake.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
const BOOLEAN_KEYS = new Set(['require_linked_issue', 'require_disclosure', 'require_tests_for_code']);
const CHOICES = Object.freeze({
  agents: AGENTS_POLICY_AGENTS_VALUES,
  commercial_vendor_prs: AGENTS_POLICY_VENDOR_VALUES,
  scout_vouches: AGENTS_POLICY_SCOUT_VALUES,
});
const KEY_SET = new Set(AGENTS_POLICY_RULE_KEYS);
const HEADING_SET = new Set(AGENTS_POLICY_HEADINGS);
const NULL_WORDS = new Set(AGENTS_POLICY_NULL_WORDS);
// W81 (#279), as the server reads it: the standalone fitzss/gitbills CLI and Action (src/policy.js KEYS, v0.1.1) write
// the same rules under other names. Each name, as directiveOf writes a key, is read as the directive it sets; preflight
// and vouch are gitbills' own rules, which set agents here; null marks a rule only gitbills enforces (files changed,
// protected paths, dependencies): read without a warning, never a rule here.
const DIALECT_KEYS = Object.freeze({
  agent_prs: 'agents', ai_prs: 'agents', max_open_prs: 'max_open_prs_per_author',
  max_lines_changed: 'max_diff_lines', max_changed_lines: 'max_diff_lines', max_lines: 'max_diff_lines',
  tests: 'require_tests_for_code', tests_required: 'require_tests_for_code', require_tests: 'require_tests_for_code',
  issue_link: 'require_linked_issue', linked_issue: 'require_linked_issue',
  ai_disclosure: 'require_disclosure', disclose_ai: 'require_disclosure', disclosure: 'require_disclosure',
  vendor_prs: 'commercial_vendor_prs',
  preflight: 'preflight', vouch: 'vouch', first_time_contributors: 'vouch',
  max_files_changed: null, max_changed_files: null, max_files: null, protected_paths: null, forbidden_paths: null, do_not_touch: null,
  dependencies: null, new_dependencies: null, runtime_dependencies: null,
});
// The choices gitbills names otherwise (its agents allowed and vouched_only, its scout_vouches maintainers_only).
const CHOICE_ALIASES = Object.freeze({
  agents: Object.freeze({allowed: 'welcome', vouched_only: 'vouch_required'}),
  scout_vouches: Object.freeze({maintainers_only: 'disabled'}),
});
// A boolean is true when its value starts with one of these words and false when it starts with the others; gitbills'
// preflight is expected unless the value starts with a negative word, and its vouch is required when one of its required
// words appears and no negative word leads.
const TRUE_WORDS_RE = /^(?:required|must|always|yes|true)\b/i;
const NEGATIVE_WORDS_RE = /^(?:optional|not[ \t]+required|no|never|off|false)\b/i;
const REQUIRED_WORD_RE = /\b(?:required|require|must|yes|always|on|true)\b/i;
const MAINTAINERS = new Set(AGENTS_POLICY_MAINTAINER_ASSOCIATIONS);
const STATUS_RANK = Object.freeze({pass: 0, needs_vouch: 1, needs_bond: 2, blocked_policy: 3});
const HEX64_RE = /^[0-9a-f]{64}$/;

function deepFreeze(v) {
  if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) {
    for (const child of Object.values(v)) deepFreeze(child);
    Object.freeze(v);
  }
  return v;
}

// Display text, as valun triage writes it: ANSI CSI and OSC sequences become a space, every whitespace run one space,
// and each control, bidi, zero-width, filler or tag code point a visible [U+XXXX] mark; cut to `max` code points.
const JS_WS = [0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006,
  0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff];
const span = (a, b) => `${cp(a)}-${cp(b)}`;
const ANSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const WS_RUN_RE = new RegExp(`[${JS_WS.map(c => cp(c)).join('')}]+`, 'gu');
const HIDDEN_RE = new RegExp(`[${span(0x00, 0x1f)}${span(0x7f, 0x9f)}${cp(0xad)}${cp(0x34f)}${cp(0x61c)}${span(0x115f, 0x1160)}`
  + `${span(0x17b4, 0x17b5)}${cp(0x180e)}${span(0x200b, 0x200f)}${span(0x2028, 0x202e)}${span(0x2060, 0x206f)}${cp(0x3164)}`
  + `${cp(0xfeff)}${cp(0xffa0)}${span(0xfff9, 0xfffb)}${span(0xe0000, 0xe007f)}${span(0xd800, 0xdfff)}]`, 'gu');
const mark = c => `[U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}]`;
function displayText(value, max) {
  const s = String(value ?? '').replace(ANSI_RE, ' ').replace(WS_RUN_RE, ' ').replace(HIDDEN_RE, mark);
  let a = 0, b = s.length;
  while (a < b && s[a] === ' ') a++;
  while (b > a && s[b - 1] === ' ') b--;
  const points = Array.from(s.slice(a, b));
  return points.length > max ? points.slice(0, max).join('') : points.join('');
}

// ---------------------------------------------------------------------------------------------------------------------
// Rule values.
const formatValue = v => (v === null ? 'null' : String(v));

// A value as a line gives it (cleaned, case kept) for one directive: {ok: true, value} or {ok: false, reason}. key is a
// directive, or a DIALECT_KEYS target: preflight and vouch (true when the rule applies), null (any value; no rule here).
function readValue(key, value) {
  if (value === '') return {ok: false, reason: 'empty_value'};
  if (value.length > AGENTS_POLICY_MAX_VALUE_CHARS) return {ok: false, reason: 'value_too_long'};
  if (key === null) return {ok: true, value: null};
  if (key === 'preflight') return {ok: true, value: !NEGATIVE_WORDS_RE.test(value)};
  if (key === 'vouch') return {ok: true, value: !NEGATIVE_WORDS_RE.test(value) && REQUIRED_WORD_RE.test(value)};
  const lower = value.toLowerCase();
  if (Object.hasOwn(CHOICES, key)) {
    const written = lower.replace(/[\s-]+/g, '_');
    const choice = Object.hasOwn(CHOICE_ALIASES, key) && Object.hasOwn(CHOICE_ALIASES[key], written) ? CHOICE_ALIASES[key][written] : written;
    return CHOICES[key].includes(choice) ? {ok: true, value: choice} : {ok: false, reason: 'invalid_choice'};
  }
  if (BOOLEAN_KEYS.has(key)) {
    if (TRUE_WORDS_RE.test(value)) return {ok: true, value: true};
    if (NEGATIVE_WORDS_RE.test(value)) return {ok: true, value: false};
    return {ok: false, reason: 'not_a_boolean'};
  }
  if (NULL_WORDS.has(lower)) return {ok: true, value: null};
  if (!/^(?:0|[1-9][0-9]*)$/.test(lower)) return {ok: false, reason: 'not_an_integer'};
  const number = Number(lower);
  const [min, max] = AGENTS_POLICY_LIMITS[key];
  return number >= min && number <= max ? {ok: true, value: number} : {ok: false, reason: 'out_of_range'};
}

// A value a caller gives in code: a string as a line would give it, a boolean, a whole number or null.
function coerceRuleValue(key, value) {
  if (typeof value === 'string') return readValue(key, value.trim());
  if (BOOLEAN_KEYS.has(key)) return typeof value === 'boolean' ? {ok: true, value} : {ok: false, reason: 'not_a_boolean'};
  if (Object.hasOwn(AGENTS_POLICY_LIMITS, key)) {
    if (value === null) return {ok: true, value: null};
    if (!Number.isSafeInteger(value)) return {ok: false, reason: 'not_an_integer'};
    const [min, max] = AGENTS_POLICY_LIMITS[key];
    return value >= min && value <= max ? {ok: true, value: value + 0} : {ok: false, reason: 'out_of_range'};
  }
  return {ok: false, reason: 'invalid_choice'};
}

const orderedRules = rules => Object.fromEntries(AGENTS_POLICY_RULE_KEYS.map(k => [k, rules[k]]));
const policySha256 = rules => bytesToHex(sha256(utf8(JSON.stringify({protocol: AGENTS_POLICY_PROTOCOL, rules: orderedRules(rules)}))));

// ---------------------------------------------------------------------------------------------------------------------
// Reading AGENTS.md.
// The longest prefix of whole characters within 262,144 UTF-8 bytes (a lone surrogate counts as U+FFFD's 3), and
// whether any was cut.
function boundUtf8(text) {
  if (text.length * 3 <= AGENTS_POLICY_MAX_BYTES) return {text, cut: false};
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    let units = 1, size;
    if (c < 0x80) size = 1;
    else if (c < 0x800) size = 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      const d = text.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) { size = 4; units = 2; } else size = 3;
    } else size = 3;
    if (bytes + size > AGENTS_POLICY_MAX_BYTES) return {text: text.slice(0, i), cut: true};
    bytes += size;
    i += units - 1;
  }
  return {text, cut: false};
}

// An opening code fence: at most 3 spaces in, then 3 or more backticks or tildes; a backtick fence's info string holds
// no backtick.
function openingFence(line) {
  const n = line.length;
  let i = 0;
  while (i < n && i < 3 && line.charCodeAt(i) === 32) i++;
  const c = line.charCodeAt(i);
  if (c !== 96 && c !== 126) return null;
  let len = 0;
  while (i + len < n && line.charCodeAt(i + len) === c) len++;
  if (len < 3) return null;
  if (c === 96 && line.indexOf('`', i + len) !== -1) return null;
  return {char: c, len};
}

// A closing fence: at most 3 spaces in, at least as many of the opening's character, then only spaces or tabs.
function closingFence(line, fence) {
  const n = line.length;
  let i = 0;
  while (i < n && i < 3 && line.charCodeAt(i) === 32) i++;
  let len = 0;
  while (i + len < n && line.charCodeAt(i + len) === fence.char) len++;
  if (len < fence.len) return false;
  for (let k = i + len; k < n; k++) if (!isBlank(line.charCodeAt(k))) return false;
  return true;
}

// The runs of backticks in a line, [start, length] each, and for each length the indexes of its runs in order.
function backtickRuns(line) {
  const runs = [];
  const byLength = new Map();
  let i = line.indexOf('`');
  while (i !== -1) {
    let j = i + 1;
    while (j < line.length && line.charCodeAt(j) === 96) j++;
    const list = byLength.get(j - i) ?? [];
    list.push(runs.length);
    byLength.set(j - i, list);
    runs.push([i, j - i]);
    i = line.indexOf('`', j);
  }
  return {runs, byLength};
}

// The index of the first run after run t with the same length (a code span's closing run), or -1.
function closingRun(spans, t) {
  const list = spans.byLength.get(spans.runs[t][1]);
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (list[mid] <= t) lo = mid + 1;
    else hi = mid;
  }
  return lo < list.length ? list[lo] : -1;
}

// The part of a line outside HTML comments, and whether a comment is still open at its end, read left to right as
// CommonMark reads it (see the header); closable(i) says whether a --> ends at or after this line's position i. Each
// search moves forward only, so a line costs time linear in its length.
function stripComments(line, open, closable) {
  let out = '';
  let i = 0;
  let nextOpen = -2;
  let closeLeft = true;
  let spans = null;
  let t = 0;
  for (;;) {
    if (open) {
      const close = closeLeft ? line.indexOf('-->', i) : -1;
      if (close === -1) return {text: out, open: true};
      i = close + 3;
      open = false;
      continue;
    }
    if (nextOpen !== -1 && nextOpen < i) nextOpen = line.indexOf('<!--', i);
    if (nextOpen === -1) return {text: out + line.slice(i), open: false};
    if (spans === null) spans = backtickRuns(line);
    while (t < spans.runs.length && spans.runs[t][0] < i) t++;
    if (t < spans.runs.length && spans.runs[t][0] < nextOpen) {
      const closer = closingRun(spans, t);
      const end = closer === -1 ? spans.runs[t][0] + spans.runs[t][1] : spans.runs[closer][0] + spans.runs[closer][1];
      out += line.slice(i, end);
      i = end;
      t = closer === -1 ? t + 1 : closer + 1;
      continue;
    }
    const start = nextOpen;
    const close = closeLeft ? line.indexOf('-->', start + 2) : -1;
    if (close !== -1) {
      out += line.slice(i, start);
      i = close + 3;
      continue;
    }
    closeLeft = false;
    const startsLine = start <= 3 && /^ *$/.test(line.slice(0, start));
    if (startsLine || closable(start + 2)) return {text: out + line.slice(i, start), open: true};
    out += line.slice(i, start + 4);
    i = start + 4;
  }
}

// An ATX heading: at most 3 spaces in, 1 to 6 #, then a space, a tab or the end; an optional closing run of # (after
// white space) is not part of its text.
function atxHeading(line) {
  const n = line.length;
  let i = 0;
  while (i < n && i < 3 && line.charCodeAt(i) === 32) i++;
  if (i < n && isBlank(line.charCodeAt(i))) return null;
  let level = 0;
  while (i < n && level < 7 && line.charCodeAt(i) === 35) {
    level++;
    i++;
  }
  if (level === 0 || level > 6) return null;
  if (i < n && !isBlank(line.charCodeAt(i))) return null;
  let end = n;
  while (end > i && isBlank(line.charCodeAt(end - 1))) end--;
  let k = end;
  while (k > i && line.charCodeAt(k - 1) === 35) k--;
  if (k < end && (k === i || isBlank(line.charCodeAt(k - 1)))) {
    end = k;
    while (end > i && isBlank(line.charCodeAt(end - 1))) end--;
  }
  let start = i;
  while (start < end && isBlank(line.charCodeAt(start))) start++;
  return {level, text: line.slice(start, end)};
}

// A heading's text as AGENTS_POLICY_HEADINGS writes it: lowercase, emphasis and code marks dropped, white space as one
// space, a closing colon or period dropped. A heading over 200 characters never matches.
function normalizeHeading(text) {
  if (text.length > 200) return '';
  let out = '';
  let space = false;
  for (const c of text.toLowerCase()) {
    if (c === '*' || c === '_' || c === '`' || c === '~') continue;
    if (c.trim() === '') {
      space = out !== '';
      continue;
    }
    if (space) out += ' ';
    space = false;
    out += c;
  }
  while (out.endsWith(':') || out.endsWith('.')) out = out.slice(0, -1).trimEnd();
  return out;
}

// Whether what follows a closing quote is nothing, or white space and a # comment.
function onlyCommentAfter(raw, from) {
  let m = from;
  while (m < raw.length && isBlank(raw.charCodeAt(m))) m++;
  return m === raw.length || (raw.charCodeAt(m) === 35 && m > from);
}

// A value as the line gives it: one pair of quotes or backticks taken off, else a # comment after white space dropped.
function cleanValue(raw) {
  const n = raw.length;
  let k = 0;
  while (k < n && isBlank(raw.charCodeAt(k))) k++;
  const q = raw.charCodeAt(k);
  if (q === 34 || q === 39 || q === 96) {
    const close = raw.indexOf(raw[k], k + 1);
    if (close !== -1 && onlyCommentAfter(raw, close + 1)) return raw.slice(k + 1, close).trim();
  }
  let end = n;
  for (let m = k; m < n; m++) {
    if (raw.charCodeAt(m) === 35 && (m === 0 || isBlank(raw.charCodeAt(m - 1)))) {
      end = m;
      break;
    }
  }
  return raw.slice(k, end).trim();
}

// A directive line (see the header): {indent, key, value}, or null.
function directiveOf(line) {
  const n = line.length;
  let i = 0;
  let indent = 0;
  for (; i < n; i++) {
    const c = line.charCodeAt(i);
    if (c === 32) indent++;
    else if (c === 9) indent += 4 - (indent % 4);
    else break;
  }
  if ((line[i] === '-' || line[i] === '*') && isBlank(line.charCodeAt(i + 1))) {
    i += 2;
    while (i < n && isBlank(line.charCodeAt(i))) i++;
  }
  let wrap = '';
  if (line.startsWith('**', i) || line.startsWith('__', i)) wrap = line.slice(i, i + 2);
  else if (line[i] === '`') wrap = '`';
  i += wrap.length;
  const start = i;
  // The key: words (a letter, then letters, digits, _ and -) with blanks between them, 64 characters in all.
  let last = i;
  for (;;) {
    if (!isLetter(line.charCodeAt(i))) return null;
    last = i;
    while (i < n && i - start < 64 && isKeyChar(line.charCodeAt(i))) i++;
    if (i < n && isKeyChar(line.charCodeAt(i))) return null;
    let k = i;
    while (k < n && k - start < 64 && isBlank(line.charCodeAt(k))) k++;
    if (k === i || !isLetter(line.charCodeAt(k))) break;
    i = k;
  }
  // _ is a key character, so __key__ reads its closing __ as part of the key: give it back.
  if (wrap === '__' && i - last > 2 && line.startsWith('__', i - 2)) i -= 2;
  const key = asciiLower(line.slice(start, i)).replace(/[ \t]+|-/g, '_');
  // Several words (`Max lines changed`, as gitbills writes its rules) are a key only when they name a directive or a
  // DIALECT_KEYS rule: any other is prose.
  if (last > start && !KEY_SET.has(key) && !Object.hasOwn(DIALECT_KEYS, key)) return null;
  let j = i;
  while (j < n && isBlank(line.charCodeAt(j))) j++;
  let colon = false;
  if (line[j] === ':') {
    colon = true;
    i = j + 1;
  }
  if (wrap) {
    if (line.startsWith(wrap, i)) i += wrap.length;
    else if (colon) {
      const whole = line.slice(i).trimEnd();
      if (!whole.endsWith(wrap)) return null;
      return {indent, key, value: cleanValue(whole.slice(0, whole.length - wrap.length))};
    } else return null;
  }
  if (!colon) {
    while (i < n && isBlank(line.charCodeAt(i))) i++;
    if (line[i] !== ':') return null;
    i++;
  }
  return {indent, key, value: cleanValue(line.slice(i))};
}

// The prose hints. disclose_ai is /\bdisclose\s+(?:ai|agent|llm)\b|\bai[- ](?:generated|assisted)\b.*disclos/i with its
// .* taken out (it backtracks over the rest of a long paragraph at every match): the first such phrase, then "disclos"
// anywhere after it in the same paragraph.
const DISCLOSE_AI_RE = /\bdisclose\s+(?:ai|agent|llm)\b/i;
const AI_NOTE_RE = /\bai[- ](?:generated|assisted)\b/i;
const DISCLOS_RE = /disclos/gi;
function noteThenDisclose(s) {
  const m = AI_NOTE_RE.exec(s);
  if (m === null) return false;
  DISCLOS_RE.lastIndex = m.index + m[0].length;
  return DISCLOS_RE.test(s);
}
const HINT_TESTS = Object.freeze([
  ['single_open_pr', s => /\b(?:one|1)\s+(?:open\s+)?(?:pr|pull\s+request)\s+at\s+a\s+time\b/i.test(s)],
  ['link_issue', s => /\b(?:link(?:ed)?\s+(?:an?\s+)?issue|open\s+an?\s+issue\s+first|discuss\s+in\s+an?\s+issue)\b/i.test(s)],
  ['disclose_ai', s => DISCLOSE_AI_RE.test(s) || noteThenDisclose(s)],
  ['run_tests', s => /\brun\s+(?:the\s+)?tests?\s+before\s+(?:submitting|opening)\b/i.test(s)],
  ['maintainers_only_prose', s => /\bno\s+(?:ai|llm|agent)[- ](?:generated|authored)\s+(?:prs?|pull\s+requests?|contributions?)\b/i.test(s)],
]);

// A value as a warning shows it: no control, format or surrogate character, at most 80 code points.
const shownValue = v => [...String(v).slice(0, 2 * AGENTS_POLICY_WARNING_VALUE_CHARS).replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, '')]
  .slice(0, AGENTS_POLICY_WARNING_VALUE_CHARS).join('');

// One pass over the lines: fences, comments, headings, the sections' directives, and the prose paragraphs for hints.
function scanAgentsMd(text) {
  const rules = {...AGENTS_POLICY_DEFAULT_RULES};
  const explicit = new Set();
  const hints = new Set();
  const warnings = [];
  let fence = null;
  let comment = false;
  let section = 0;
  let sectionFound = false;
  let paragraph = [];
  const prose = p => {
    for (const [name, test] of HINT_TESTS) if (!hints.has(name) && test(p)) hints.add(name);
  };
  const flush = () => {
    if (paragraph.length && hints.size < HINT_TESTS.length) prose(paragraph.join(' '));
    paragraph = [];
  };
  const warn = (key, value, reason, line) => {
    if (warnings.length >= AGENTS_POLICY_MAX_WARNINGS) return;
    if (warnings.length === AGENTS_POLICY_MAX_WARNINGS - 1) warnings.push({key: null, value: null, reason: 'too_many_warnings', line: null});
    else warnings.push({key, value: shownValue(value), reason, line});
  };
  // gitbills' preflight and vouch rules, each its first valid value: they set agents when no agents line does.
  const agentsFrom = {};
  const directive = (line, lineNo) => {
    const d = directiveOf(line);
    if (!d) return;
    // The directive a line sets: its own key, or what DIALECT_KEYS reads it as (undefined: no directive).
    const target = KEY_SET.has(d.key) ? d.key : Object.hasOwn(DIALECT_KEYS, d.key) ? DIALECT_KEYS[d.key] : undefined;
    if (d.indent >= 4) {
      if (target !== undefined) warn(d.key, d.value, 'indented_too_deep', lineNo);
      return;
    }
    if (target === undefined) {
      if (d.key.includes('_')) warn(d.key, d.value, 'unknown_key', lineNo);
      return;
    }
    const r = readValue(target, d.value);
    if (target === null) {
      if (!r.ok) warn(d.key, d.value, r.reason, lineNo);
      return;
    }
    if (target === 'preflight' || target === 'vouch') {
      if (Object.hasOwn(agentsFrom, target)) {
        if (!r.ok || r.value !== agentsFrom[target]) warn(d.key, d.value, 'duplicate_key', lineNo);
      } else if (!r.ok) warn(d.key, d.value, r.reason, lineNo);
      else agentsFrom[target] = r.value;
      return;
    }
    if (explicit.has(target)) {
      if (!r.ok || r.value !== rules[target]) warn(d.key, d.value, 'duplicate_key', lineNo);
      return;
    }
    if (!r.ok) {
      warn(d.key, d.value, r.reason, lineNo);
      return;
    }
    rules[target] = r.value;
    explicit.add(target);
  };
  const n = text.length;
  // Whether a --> ends at or after a position: the file's last one is enough to know.
  const lastClose = text.lastIndexOf('-->');
  let pos = 0;
  let lineNo = 0;
  while (pos <= n) {
    let end = text.indexOf('\n', pos);
    if (end === -1) end = n;
    const line = text.slice(pos, end);
    const lineStart = pos;
    pos = end + 1;
    lineNo++;
    if (fence) {
      if (closingFence(line, fence)) fence = null;
      continue;
    }
    if (!comment) {
      const opened = openingFence(line);
      if (opened) {
        flush();
        fence = opened;
        continue;
      }
    }
    let visible = line;
    if (comment || line.includes('<!--')) {
      const stripped = stripComments(line, comment, at => lastClose >= lineStart + at);
      visible = stripped.text;
      comment = stripped.open;
    }
    if (visible.trim() === '') {
      flush();
      continue;
    }
    const heading = atxHeading(visible);
    if (heading) {
      flush();
      if (section && heading.level <= section) section = 0;
      if (!section && (heading.level === 2 || heading.level === 3) && HEADING_SET.has(normalizeHeading(heading.text))) {
        section = heading.level;
        sectionFound = true;
      }
      if (hints.size < HINT_TESTS.length) prose(heading.text);
      continue;
    }
    if (section) directive(visible, lineNo);
    paragraph.push(visible);
  }
  flush();
  // An agents line wins. Else a required vouch holds pull requests for one, a preflight turned off welcomes them, and a
  // preflight expected (or a vouch made optional) asks for a preflight first.
  if (!explicit.has('agents') && (Object.hasOwn(agentsFrom, 'preflight') || Object.hasOwn(agentsFrom, 'vouch'))) {
    rules.agents = agentsFrom.vouch === true ? 'vouch_required' : agentsFrom.preflight === false ? 'welcome' : 'allowed_with_preflight';
    explicit.add('agents');
  }
  return {rules, explicit, hints, warnings, sectionFound};
}

const POLICY_PATH_RE = new RegExp(AGENTS_POLICY_PATH_PATTERN);
const policyPathOk = p => typeof p === 'string' && POLICY_PATH_RE.test(p) && p.split('/').every(s => s !== '.' && s !== '..');

function policyResult({present, path, source, truncated, rules, explicit, hints, warnings}) {
  const ordered = orderedRules(rules);
  return deepFreeze({
    protocol: AGENTS_POLICY_PROTOCOL,
    present,
    path,
    source,
    truncated,
    rules: ordered,
    explicit_keys: AGENTS_POLICY_RULE_KEYS.filter(k => explicit.has(k)),
    inferred_hints: AGENTS_POLICY_HINTS.filter(h => hints.has(h)),
    parse_warnings: warnings,
    policy_sha256: policySha256(ordered),
  });
}

/**
 * The gitbills-agents-policy/1 policy of one AGENTS.md text (see the header): {protocol, present, path, source,
 * truncated, rules, explicit_keys, inferred_hints, parse_warnings, policy_sha256}, frozen. options: path (the file's path
 * in the repository, as given; null or undefined: AGENTS.md) and truncated (true when the caller already cut the text).
 * Throws AgentsPolicyError with code invalid_options, invalid_path or invalid_markdown.
 */
export function parseAgentsMdPolicy(markdownText, options = {}) {
  const o = options === undefined || options === null ? {} : options;
  if (!isObj(o)) fail('invalid_options', 'Pass the options as an object: {path?, truncated?}.');
  for (const key of Object.keys(o)) {
    if (key !== 'path' && key !== 'truncated') fail('invalid_options', 'Unknown option: parseAgentsMdPolicy takes only path and truncated.');
  }
  const path = o.path === undefined || o.path === null ? 'AGENTS.md' : o.path;
  if (!policyPathOk(path)) fail('invalid_path', 'path must be a repository file path such as AGENTS.md or .github/AGENTS.md.');
  if (markdownText === null || markdownText === undefined || markdownText === '') {
    return policyResult({present: false, path, source: 'default', truncated: false, rules: AGENTS_POLICY_DEFAULT_RULES,
      explicit: new Set(), hints: new Set(), warnings: []});
  }
  if (typeof markdownText !== 'string') fail('invalid_markdown', 'markdownText must be the AGENTS.md text as a string, or null when there is no file.');
  const bounded = boundUtf8(markdownText);
  let text = bounded.text;
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  const scan = scanAgentsMd(text.replace(/\r\n?/g, '\n'));
  const source = scan.sectionFound ? 'explicit_section' : scan.hints.size ? 'inferred_prose' : 'prose_only';
  return policyResult({present: true, path, source, truncated: o.truncated === true || bounded.cut, rules: scan.rules,
    explicit: scan.explicit, hints: scan.hints, warnings: scan.warnings});
}

// ---------------------------------------------------------------------------------------------------------------------
// Checking a pull request.
// An issue a title or body names: #123 or owner/repo#123 after white space, a bracket or punctuation (never inside a word,
// an HTML entity or an address), GH-123, or an issue's address on github.com.
const ISSUE_REF_RE = /(?:^|[\s([{,;:>"'])(?:[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100})?#[1-9][0-9]{0,9}(?![0-9A-Za-z_])/;
const GH_REF_RE = /(?:^|[\s([{,;:>"'])GH-[1-9][0-9]{0,9}(?![0-9A-Za-z_])/i;
const ISSUE_URL_RE = /https:\/\/github\.com\/[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}\/issues\/[1-9][0-9]{0,9}(?![0-9])/i;
const namesIssue = text => ISSUE_REF_RE.test(text) || GH_REF_RE.test(text) || ISSUE_URL_RE.test(text);
// Agent work disclosed: AI-assisted, agent-authored or a preflight, a Co-authored-by trailer (its colon, then anything),
// or a GitBills PR receipt's address.
const DISCLOSURE_RE = /\b(?:ai[- ]assisted|agent[- ]authored|preflight)\b|\bco-authored-by:|gitbills\.com\/[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}\/pull\/[0-9]+/i;

// A policy as the evaluator reads it: each rule checked again (a value it cannot hold is its default), the hints it
// knows, and the digest of the rules it applies.
function policyForEvaluation(policy) {
  if (policy === null || policy === undefined) return parseAgentsMdPolicy(null);
  if (!isObj(policy)) fail('invalid_policy', 'policy must be the object parseAgentsMdPolicy returns (or null for the default policy).');
  const given = own(policy, 'rules', null);
  const rules = {};
  for (const key of AGENTS_POLICY_RULE_KEYS) {
    const r = isObj(given) && Object.hasOwn(given, key) ? coerceRuleValue(key, given[key]) : {ok: false};
    rules[key] = r.ok ? r.value : AGENTS_POLICY_DEFAULT_RULES[key];
  }
  const hints = own(policy, 'inferred_hints', []);
  const known = Array.isArray(hints) ? new Set(hints.filter(h => typeof h === 'string')) : new Set();
  return {rules, inferred_hints: AGENTS_POLICY_HINTS.filter(h => known.has(h)), policy_sha256: policySha256(rules)};
}

const PR_FACTS = Object.freeze(['author_association', 'author_is_bot', 'has_maintainer_vouch', 'has_scout_aval', 'has_review_bond',
  'has_preflight_receipt', 'open_prs_by_author', 'diff_lines', 'touches_code', 'touches_tests', 'is_vendor_pr', 'title', 'body']);

// A pull request's facts, own data only, each under its camelCase name (the server's) or its snake_case name (camelCase
// first): a fact that is missing or of another type is its default (a flag counts only when it is true, a count only
// when it is a whole number of 0 or more).
function prFacts(pr) {
  const p = pr === null || pr === undefined ? {} : pr;
  if (!isObj(p)) fail('invalid_pr', 'Pass the pull request as an object of facts (camelCase or snake_case names).');
  const get = (snake, fallback) => {
    const c = camel(snake);
    return Object.hasOwn(p, c) ? p[c] : own(p, snake, fallback);
  };
  const flag = k => get(k, false) === true;
  const count = k => {
    const v = get(k, null);
    return Number.isSafeInteger(v) && v >= 0 ? v + 0 : null;
  };
  const text = (k, max) => {
    const v = get(k, '');
    return typeof v === 'string' ? v.slice(0, max) : '';
  };
  const assoc = get('author_association', 'NONE');
  return {
    authorAssociation: typeof assoc === 'string' ? assoc.trim().toUpperCase() : 'NONE',
    authorIsBot: flag('author_is_bot'),
    hasMaintainerVouch: flag('has_maintainer_vouch'),
    hasScoutAval: flag('has_scout_aval'),
    hasReviewBond: flag('has_review_bond'),
    hasPreflightReceipt: flag('has_preflight_receipt'),
    openPrsByAuthor: count('open_prs_by_author'),
    diffLines: count('diff_lines'),
    touchesCode: flag('touches_code'),
    touchesTests: flag('touches_tests'),
    isVendorPr: flag('is_vendor_pr'),
    title: text('title', AGENTS_POLICY_MAX_TITLE_CHARS),
    body: text('body', AGENTS_POLICY_MAX_BODY_CHARS),
  };
}

/**
 * One pull request against a policy (parseAgentsMdPolicy's result; null for the default policy): {protocol, compliant,
 * status, exempt, violations [{code, rule, severity, status, message}], inferred_hints, policy_sha256}, frozen. pr
 * facts, camelCase or snake_case: authorAssociation ('NONE'), authorIsBot, hasMaintainerVouch, hasScoutAval,
 * hasReviewBond, hasPreflightReceipt (counts as a disclosure), openPrsByAuthor (this one included) and diffLines (null:
 * unknown), touchesCode, touchesTests, isVendorPr, title and body. Throws AgentsPolicyError invalid_policy or invalid_pr
 * for a policy or pull request that is no object.
 */
export function evaluatePrAgainstAgentsPolicy(policy, pr = {}) {
  const p = policyForEvaluation(policy);
  const f = prFacts(pr);
  if (MAINTAINERS.has(f.authorAssociation) && !f.authorIsBot) {
    return deepFreeze({protocol: AGENTS_POLICY_PROTOCOL, compliant: true, status: 'pass', exempt: 'maintainer', violations: [],
      inferred_hints: [...p.inferred_hints], policy_sha256: p.policy_sha256});
  }
  const r = p.rules;
  const violations = [];
  const add = code => violations.push({code, ...AGENTS_POLICY_VIOLATIONS[code]});
  const vouched = f.hasMaintainerVouch;
  if (r.agents === 'maintainers_only' && !vouched) add('agents_maintainers_only');
  if (r.agents === 'vouch_required' && !vouched && !(f.hasScoutAval && r.scout_vouches === 'allow')) add('vouch_required_by_policy');
  if (r.max_open_prs_per_author !== null && f.openPrsByAuthor !== null && f.openPrsByAuthor > r.max_open_prs_per_author && !vouched) add('max_open_prs_exceeded');
  if (r.max_diff_lines !== null && f.diffLines !== null && f.diffLines > r.max_diff_lines && !vouched) add('max_diff_lines_exceeded');
  const text = `${f.title}\n${f.body}`;
  if (r.require_linked_issue === true && !vouched && !namesIssue(text)) add('missing_linked_issue');
  if (r.require_disclosure === true && f.authorIsBot && !f.hasPreflightReceipt && !DISCLOSURE_RE.test(text)) add('missing_agent_disclosure');
  if (r.require_tests_for_code === true && f.touchesCode && !f.touchesTests && !vouched) add('missing_tests_for_code');
  if (f.isVendorPr) {
    if (r.commercial_vendor_prs === 'require_bond' && !f.hasReviewBond && !vouched) add('vendor_pr_requires_bond');
    if (r.commercial_vendor_prs === 'require_vouch' && !vouched && !f.hasReviewBond) add('vendor_pr_requires_vouch');
  }
  const status = violations.reduce((s, v) => (STATUS_RANK[v.status] > STATUS_RANK[s] ? v.status : s), 'pass');
  return deepFreeze({protocol: AGENTS_POLICY_PROTOCOL, compliant: violations.length === 0, status, exempt: null, violations,
    inferred_hints: [...p.inferred_hints], policy_sha256: p.policy_sha256});
}

// ---------------------------------------------------------------------------------------------------------------------
// The block for AGENTS.md.
/**
 * The "## Pull requests from agents" block for AGENTS.md (no trailing newline): the heading, then "- key: value" for the
 * five rules of AGENTS_POLICY_SNIPPET_STARTER and any other an override sets, in rule order (six lines without
 * overrides). overrides: {key: value} (snake_case or camelCase; a value as a line gives it, or a boolean, a whole number
 * or null). Throws AgentsPolicyError invalid_overrides for an unknown rule or a value it does not take.
 */
export function renderAgentsMdSnippet(overrides = {}) {
  const o = overrides === undefined || overrides === null ? {} : overrides;
  if (!isPlain(o)) fail('invalid_overrides', 'Pass the overrides as an object of rule values.');
  const byName = new Map(AGENTS_POLICY_RULE_KEYS.flatMap(k => [[k, k], [camel(k), k]]));
  const values = {...AGENTS_POLICY_SNIPPET_STARTER};
  for (const name of Object.keys(o)) {
    const key = byName.get(name);
    if (key === undefined) {
      fail('invalid_overrides', `Unknown rule: use ${AGENTS_POLICY_RULE_KEYS.slice(0, -1).join(', ')} and ${AGENTS_POLICY_RULE_KEYS.at(-1)}.`);
    }
    const r = coerceRuleValue(key, o[name]);
    if (!r.ok) fail('invalid_overrides', `${key}: ${r.reason}.`);
    values[key] = r.value;
  }
  return [AGENTS_POLICY_SNIPPET_HEADING, ...AGENTS_POLICY_RULE_KEYS.filter(k => Object.hasOwn(values, k))
    .map(k => `- ${k}: ${formatValue(values[k])}`)].join('\n');
}

const HINT_SUGGESTS = Object.freeze({
  single_open_pr: Object.freeze({max_open_prs_per_author: 1}),
  link_issue: Object.freeze({require_linked_issue: true}),
  disclose_ai: Object.freeze({require_disclosure: true}),
  run_tests: Object.freeze({agents: 'allowed_with_preflight'}),
  maintainers_only_prose: Object.freeze({agents: 'maintainers_only'}),
});

/** The rule values a policy's prose hints suggest, as overrides for renderAgentsMdSnippet (the server's own mapping). */
export function agentsPolicyOverridesFromHints(hints) {
  const has = new Set(Array.isArray(hints) ? hints : []);
  const out = {};
  for (const hint of ['run_tests', 'maintainers_only_prose', 'single_open_pr', 'link_issue', 'disclose_ai']) {
    if (has.has(hint)) Object.assign(out, HINT_SUGGESTS[hint]);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------
// What a CLI knows of a pull request from its diff.
const HUNK_RE = /^@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@/;
const TEST_DIRS = new Set(['test', 'tests', '__tests__', 'spec', 'specs', 'testing', 'e2e']);
const TEST_NAME_RE = /^test_|_test\.|\.test\.|_spec\.|\.spec\.|^test\.|^tests\.|^conftest\.py$/;
const CAMEL_TEST_RE = /[a-z0-9]Tests?\.[A-Za-z0-9]+$/;
const CODE_EXTENSIONS = new Set(['c', 'cc', 'cjs', 'clj', 'cljs', 'cpp', 'cs', 'cts', 'cxx', 'dart', 'erl', 'ex', 'exs', 'fs', 'go',
  'h', 'hpp', 'hs', 'java', 'jl', 'js', 'jsx', 'kt', 'kts', 'lua', 'm', 'mjs', 'ml', 'mm', 'mts', 'nim', 'php', 'pl', 'pm', 'py',
  'pyi', 'r', 'rb', 'rs', 'scala', 'sol', 'svelte', 'swift', 'ts', 'tsx', 'vue', 'zig']);

function isTestPath(p) {
  const parts = p.split('/');
  if (parts.slice(0, -1).some(seg => TEST_DIRS.has(asciiLower(seg)))) return true;
  const base = parts[parts.length - 1];
  return TEST_NAME_RE.test(asciiLower(base)) || CAMEL_TEST_RE.test(base);
}

function isCodePath(p) {
  const base = p.slice(p.lastIndexOf('/') + 1);
  const dot = base.lastIndexOf('.');
  return dot > 0 && CODE_EXTENSIONS.has(asciiLower(base.slice(dot + 1)));
}

// A hunk header's line count; more than 15 digits reads as 10^15 (Python's int() refuses very long digit strings).
const hunkCount = s => (s === undefined ? 1 : s.length > 15 ? 1e15 : Number(s));

const headerPath = raw => {
  let s = raw.split('\t', 1)[0];
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) s = s.slice(1, -1);
  if (s === '/dev/null') return null;
  return s.replace(/^[ab]\//, '') || null;
};

/**
 * {diff_lines, touches_code, touches_tests, changed_files} of a unified diff: the added and removed lines inside hunks
 * (what GitHub counts as additions and deletions), and whether a changed path is a test (a test, tests, __tests__,
 * spec, specs, testing or e2e folder; test_*, *_test.*, *.test.*, *_spec.*, *.spec.*, test.*, tests.*, conftest.py, or
 * FooTest.ext) or code (a source extension, outside tests). Throws AgentsPolicyError invalid_diff for a non-string.
 */
export function summarizeDiffForAgentsPolicy(diff) {
  if (typeof diff !== 'string') fail('invalid_diff', 'diff must be a unified diff as a string.');
  const paths = new Set();
  let lines = 0, inHunk = false, oldRem = 0, newRem = 0;
  const rows = diff.split('\n');
  for (let i = 0; i < rows.length; i++) {
    const line = rows[i].endsWith('\r') ? rows[i].slice(0, -1) : rows[i];
    if (line.startsWith('diff --git ')) {
      const rest = line.slice(11);
      const quoted = rest.lastIndexOf(' "b/');
      const bare = rest.lastIndexOf(' b/');
      const p = quoted >= 0 ? rest.slice(quoted + 4).replace(/"$/, '') : bare >= 0 ? rest.slice(bare + 3) : '';
      if (p) paths.add(p);
      inHunk = false;
      continue;
    }
    if (!inHunk || (oldRem <= 0 && newRem <= 0)) {
      if (line.startsWith('+++ ')) {
        const p = headerPath(line.slice(4));
        if (p !== null) paths.add(p);
        inHunk = false;
        continue;
      }
      if (line.startsWith('--- ')) {
        inHunk = false;
        continue;
      }
    }
    if (line.startsWith('@@ ')) {
      const m = HUNK_RE.exec(line);
      inHunk = m !== null;
      if (m) {
        oldRem = hunkCount(m[1]);
        newRem = hunkCount(m[2]);
      }
      continue;
    }
    if (!inHunk) continue;
    if (line.startsWith('+')) { lines++; newRem--; }
    else if (line.startsWith('-')) { lines++; oldRem--; }
    else if (line.startsWith(' ') || (line === '' && i < rows.length - 1 && (oldRem > 0 || newRem > 0))) { oldRem--; newRem--; }
    else if (!line.startsWith('\\')) inHunk = false;
  }
  const all = [...paths];
  return {
    diff_lines: lines,
    touches_code: all.some(p => !isTestPath(p) && isCodePath(p)),
    touches_tests: all.some(isTestPath),
    changed_files: all.length,
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering.
const str = v => (typeof v === 'string' ? v : '');
const SOURCE_TEXT = Object.freeze({
  default: () => 'no AGENTS.md: the default rules apply',
  explicit_section: path => `the policy section of ${path}`,
  inferred_prose: path => `${path} has no policy section: the default rules apply (prose hints below)`,
  prose_only: path => `${path} has no policy section: the default rules apply`,
});
const ruleText = v => (v === null ? 'no limit' : typeof v === 'boolean' || Number.isSafeInteger(v) ? String(v) : displayText(str(v), 40) || '?');
const CHECK_ADVICE = Object.freeze({
  blocked_policy: '  Blocked by AGENTS.md: fix each blocking violation above before you open the pull request.',
  needs_bond: '  Under AGENTS.md this pull request needs a review bond (a commercial vendor pull request).',
  needs_vouch: "  Under AGENTS.md this pull request needs a maintainer's vouch: fix the violations above, or ask a maintainer to vouch.",
});

/**
 * A policy, and optionally its check of a pull request, as terminal lines: the source, each rule (and whether AGENTS.md
 * sets it), the prose hints, ignored directives, the digest, the check and its violations. options.command ('valun' or
 * 'gitbills') names the CLI in the advice; options.brief (preflight's block) leaves out the rules, the digest and the
 * advice, and counts the ignored directives. Every text is one line, hidden characters shown as [U+XXXX]. Python's
 * format_agents_policy_terminal gives the same text.
 */
export function formatAgentsPolicyTerminal(policy, evaluation = null, options = {}) {
  const p = isObj(policy) ? policy : {};
  const o = isObj(options) ? options : {};
  const cmd = o.command === 'gitbills' ? 'gitbills' : 'valun';
  const brief = o.brief === true;
  const t = (v, max = 300) => displayText(str(v), max);
  const path = t(p.path, 512) || 'AGENTS.md';
  const source = typeof p.source === 'string' && Object.hasOwn(SOURCE_TEXT, p.source) ? p.source : 'default';
  const lines = [`AGENTS.md policy (${t(p.protocol, 40) || '?'}): ${SOURCE_TEXT[source](path)}`];
  if (p.truncated === true) lines.push(`  Note: ${path} is over ${AGENTS_POLICY_MAX_BYTES} bytes: only the first ${AGENTS_POLICY_MAX_BYTES} were read`);
  const rules = isObj(p.rules) ? p.rules : {};
  const explicit = Array.isArray(p.explicit_keys) ? p.explicit_keys : [];
  for (const key of brief ? [] : AGENTS_POLICY_RULE_KEYS) {
    const v = Object.hasOwn(rules, key) ? rules[key] : AGENTS_POLICY_DEFAULT_RULES[key];
    lines.push(`  ${key}: ${ruleText(v)}${explicit.includes(key) ? ` (set in ${path})` : ''}`);
  }
  const hints = Array.isArray(p.inferred_hints) ? p.inferred_hints.filter(h => AGENTS_POLICY_HINTS.includes(h)) : [];
  if (hints.length) lines.push(`  Prose hints (advice, never enforced): ${hints.join(', ')}`);
  const warnings = Array.isArray(p.parse_warnings) ? p.parse_warnings.filter(isObj) : [];
  if (brief && warnings.length) lines.push(`  Ignored ${warnings.length} directive line(s): ${cmd} policy lists them`);
  for (const w of brief ? [] : warnings.slice(0, AGENTS_POLICY_MAX_WARNINGS)) {
    if (w.reason === 'too_many_warnings') {
      lines.push('  Ignored: more lines than these (too_many_warnings)');
      continue;
    }
    const at = Number.isSafeInteger(w.line) ? ` line ${w.line}` : '';
    lines.push(`  Ignored${at}: ${t(w.key, 64) || '?'}: ${JSON.stringify(t(w.value, AGENTS_POLICY_WARNING_VALUE_CHARS))} (${t(w.reason, 40) || '?'})`);
  }
  if (!brief && typeof p.policy_sha256 === 'string' && HEX64_RE.test(p.policy_sha256)) lines.push(`  Policy sha256 ${p.policy_sha256}`);
  if (!brief && source !== 'explicit_section') {
    lines.push(p.present === true
      ? `  Add a policy: ${cmd} policy --init prints a "${AGENTS_POLICY_SNIPPET_HEADING}" block for ${path}`
      : `  Add a policy: ${cmd} policy --init --write creates AGENTS.md with a "${AGENTS_POLICY_SNIPPET_HEADING}" block`);
  }
  if (isObj(evaluation)) {
    const violations = Array.isArray(evaluation.violations) ? evaluation.violations.filter(isObj) : [];
    const status = t(evaluation.status, 40) || '?';
    lines.push(evaluation.exempt === 'maintainer'
      ? `  Pull request: ${status} (a maintainer is exempt)`
      : `  Pull request: ${status} (${violations.length} violation(s))`);
    for (const v of violations.slice(0, 16)) {
      lines.push(`  - ${t(v.severity, 12) || '?'} ${t(v.code, 60) || '?'}: ${t(v.message, 300)}`);
    }
    if (evaluation.exempt !== 'maintainer' && typeof evaluation.status === 'string' && Object.hasOwn(CHECK_ADVICE, evaluation.status)) {
      lines.push(CHECK_ADVICE[evaluation.status]);
    }
  }
  return lines.join('\n');
}

const mdCode = (value, max = 80) => `\`${displayText(str(value), max).replace(/`/g, "'").replace(/\|/g, '/') || '?'}\``;

/**
 * One Markdown line for a pull request description (the preflight receipt's third line): the check's status, its
 * violation count, the policy's source and the first 12 characters of its digest, each value in a code span.
 */
export function agentsPolicyMarkdownLine(policy, evaluation) {
  const p = isObj(policy) ? policy : {};
  const e = isObj(evaluation) ? evaluation : {};
  const n = Array.isArray(e.violations) ? e.violations.length : 0;
  const digest = typeof p.policy_sha256 === 'string' && HEX64_RE.test(p.policy_sha256) ? p.policy_sha256.slice(0, 12) : '';
  return `**AGENTS.md policy:** ${mdCode(e.status, 40)}, ${n} violation(s) (${mdCode(AGENTS_POLICY_PROTOCOL)}, `
    + `${mdCode(p.source, 40)} in ${mdCode(p.path, 512)}, policy ${mdCode(digest)})`;
}
