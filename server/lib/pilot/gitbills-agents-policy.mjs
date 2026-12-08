// GET /policy and GET /policy/<owner>/<repo> (gitbills-agents-policy/1): a repository's AGENTS.md read as executable
// policy for pull requests from agents, a robots.txt for pull requests. Most busy queues already commit an AGENTS.md (19
// of the 22 the study profiled: Cohort 2, lib/pilot/gitbills-study.mjs), and a bot that opens slop never reads its
// prose. One short section of it, under a level-2 or level-3 heading named "Pull requests from agents", "Agent pull
// requests", "GitBills" or "GitBills policy" (any case), holds `key: value` lines that GitBills reads as rules:
//   agents                   welcome | allowed_with_preflight | vouch_required | maintainers_only   (allowed_with_preflight)
//   max_open_prs_per_author  1..20 or null                                                        (null: no limit)
//   max_diff_lines           10..10000 or null                                                    (null)
//   require_linked_issue     true | false (or yes | no, required... | optional...)                (false)
//   require_disclosure       true | false                                                         (false)
//   require_tests_for_code   true | false                                                         (false)
//   commercial_vendor_prs    allow | require_vouch | require_bond                                 (require_vouch)
//   scout_vouches            allow | disabled                                                     (allow)
//
// W81 (#279): the dialect the standalone fitzss/gitbills CLI and Action write (`- Max lines changed: 800`, `- Tests:
// required for code changes`, `- Preflight: run ...`) reads the same: its key names (DIALECT_KEYS) set the directive they
// name, a key may be several words (`Max lines changed`, read as max_lines_changed) when they name a directive or one of
// those keys, a boolean takes a value that starts with required, must or always (true) or optional, not required, never
// or off (false) beside true, false, yes and no, and agents and scout_vouches take gitbills' names for their choices.
// gitbills' preflight and vouch (first_time_contributors) rules set agents when no agents line does: a required vouch
// gives vouch_required, else a preflight turned off welcome, else allowed_with_preflight. The rules only gitbills
// enforces (files changed, protected paths, dependencies) are read without a warning and set nothing here. The eight
// directives and policy_sha256 are unchanged.
//
// parseAgentsMdPolicy is the parser: deterministic, linear in its input, and never thrown off by what a file holds. It
// reads at most AGENTS_POLICY_MAX_BYTES (262,144) bytes of UTF-8 (truncated: true past them) and skips HTML comments (a
// linear scan with no regular expression over the text; a <!-- inside a code span is text, stripComments has the rest)
// and fenced code blocks (``` or ~~~, at most 3 spaces in, closed by a fence of the same character at least as long, or
// by the end of the file), so a sample section inside a code block or a line commented out never applies. Under a matched heading, up to the next heading of the same or a higher level, a line
// indented at most 3 spaces, with an optional "- " or "* " list marker, is a directive: its key in any case (- read as
// _), optionally in backticks or bold, then ":" and the value, a trailing # comment (after white space, outside quotes)
// dropped and one pair of quotes or backticks taken off. A value outside its directive's range is ignored and listed in
// parse_warnings ({key, value, reason, line}); the first valid value of a key applies. Prose is advice only:
// inferred_hints names the rules the file states in prose (one PR at a time, an issue first, disclosing AI help,
// running the tests, no AI-generated pull requests), never enforced. source says which reading applied: default (no
// file), prose_only, inferred_prose or explicit_section. policy_sha256 is the sha256 of the JSON {protocol, rules} (rules
// in the order above), so the same rules hash the same whatever file states them.
//
// evaluatePrAgainstAgentsPolicy checks one pull request's facts against a policy. Maintainers (OWNER, MEMBER or
// COLLABORATOR, not a bot account) are exempt; anyone else gets the violations the rules name, each with its severity
// and status, and the strongest of those statuses (blocked_policy, then needs_bond, then needs_vouch; pass with none).
// It reads only the facts it is given, and echoes none of the title or body it searches for an issue or a disclosure.
// Wave 83: a caller that keeps no text (a PR receipt's cache) gives what the text says as two booleans instead
// (hasLinkedIssue, hasAgentDisclosure: agentsPolicyTextFacts), and what the changed paths touch by the GitHub App's own
// rules (touchesCode, touchesTests: agentsPolicyPathFacts).
//
// renderAgentsMdSnippet writes the section to paste: AGENTS_POLICY_SNIPPET_HEADING and one line per directive, the five
// of AGENTS_POLICY_SNIPPET_DEFAULTS and any other a caller sets.
//
// fetchDefaultBranchAgentsMd reads AGENTS.md (then .github/AGENTS.md on a 404) from a public repository's default branch
// through raw.githubusercontent.com only: owner, repo and ref checked before any read, redirects refused, at most
// 262,144 bytes read, a timeout. It sends no credential: raw.githubusercontent.com serves a private repository's file to
// any credential that can read it, and these pages are public (W73-01's lesson), so githubCredential is accepted and
// never sent or echoed.
//
// createAgentsPolicyResponse answers GET /policy (the reader: a plain form, the section to paste, the directives) and
// GET /policy/<owner>/<repo> (one repository's policy: the page, or JSON with ?format=json or the format option).
// createAgentsPolicyCache keeps each repository's outcome 5 minutes (GitHub's limit and failures 1 minute), at most 512,
// least recently used first, and shares a read in flight. Only a read GitHub has to answer spends the budgets, 10 a
// minute for one address and 30 for everyone, so anonymous callers cannot spend the server's GitHub allowance. The page
// has no script, no inline style and no event-handler attribute (AGENTS_POLICY_CSP is /study's), wears GITBILLS_NAV on
// gitbills.com and PRODUCT_NAV elsewhere, and its own words keep to the gate's word list; what a repository wrote (its
// name, a value it gave a directive) is shown escaped, as written. A query or a name it cannot take answers 400 with
// fixed text that echoes nothing. Nothing is written anywhere (persisted: false, github_writes: 0).
//
// Wiring: matchAgentsPolicyPath names the paths (/policy and /gitbills/policy as pages, /api/v1/policy and
// /pilot/v1/gitbills/policy as JSON, each with /<owner>/<repo>); lib/http.mjs and lib/pilot/http.mjs route them here.
//
// The shield (Wave 83, createAgentsPolicyBadgeResponse): GET /badge/policy/<owner>/<repo>.svg (matchAgentsPolicyBadgePath),
// a README badge of what the repository's AGENTS.md gives GitBills to read: `AGENTS.md enforced` (a section GitBills reads
// as rules, the only kind the GitHub App applies), `AGENTS.md active` (a file whose rules for agents are prose, or none:
// advice, never enforced) or `live PR queue` (no AGENTS.md, or GitHub not answering). Fixed words only: nothing of the
// repository's name or file is ever in it. It shares createAgentsPolicyCache's outcomes with the policy routes, so a
// README's views, the page and the JSON cost one read; only a read GitHub has to answer spends the caller's budgets
// (admit). policyBadgeMarkdown writes the README line: the shield, linked to the repository's live queue.
import {createHash} from 'node:crypto';
import {PilotError} from './core.mjs';
import {productNav, gitBillsNav} from './product-nav.mjs';
import {EMPIRICAL_STUDY_DATA, STUDY_CSP} from './gitbills-study.mjs';
import {cleanGateOrigin} from './slop-gate.mjs';
import {keepCodeWhole} from '../code-words.mjs';

// ------------------------------------------------------------------------------------------------ helpers
const deepFreeze = o => {
  for (const v of Object.values(o)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
};
const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const ownDataKeys = o => Reflect.ownKeys(o).every(k => typeof k === 'string' && Object.hasOwn(Object.getOwnPropertyDescriptor(o, k), 'value'));
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const BACKSLASH = String.fromCharCode(92);
// JSON for a response body, in plain ASCII: <, > and & and every character outside space..~ written as escapes.
const safeJson = v => JSON.stringify(v).replace(/[<>&]|[^ -~]/g, c => `${BACKSLASH}u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const code = v => `<code>${esc(v)}</code>`;
const commas = n => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const plural = (n, one, many = `${one}s`) => `${commas(n)} ${n === 1 ? one : many}`;
const isBlank = c => c === 32 || c === 9;
const isLetter = c => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
const isKeyChar = c => isLetter(c) || (c >= 48 && c <= 57) || c === 95 || c === 45;
const own = (o, key, fallback) => (Object.hasOwn(o, key) ? o[key] : fallback);

// ------------------------------------------------------------------------------------------------ the protocol
export const AGENTS_POLICY_PROTOCOL = 'gitbills-agents-policy/1';
export const AGENTS_POLICY_MAX_BYTES = 262_144;
export const AGENTS_POLICY_PAGE_PATH = '/policy';
export const AGENTS_POLICY_API_PREFIX = '/api/v1/policy';
export const AGENTS_POLICY_PILOT_PREFIX = '/pilot/v1/gitbills/policy';
// Where a repository keeps the file, in the order they are tried, and the one host they are read from.
export const AGENTS_POLICY_FILE_PATHS = Object.freeze(['AGENTS.md', '.github/AGENTS.md']);
export const AGENTS_POLICY_RAW_ORIGIN = 'https://raw.githubusercontent.com';
export const AGENTS_POLICY_FETCH_TIMEOUT_MS = 6000;
// The headings a section may have, as normalizeHeading writes them.
export const AGENTS_POLICY_HEADINGS = Object.freeze(['pull requests from agents', 'agent pull requests', 'gitbills', 'gitbills policy']);
export const AGENTS_POLICY_DEFAULTS = Object.freeze({
  agents: 'allowed_with_preflight',
  max_open_prs_per_author: null,
  max_diff_lines: null,
  require_linked_issue: false,
  require_disclosure: false,
  require_tests_for_code: false,
  commercial_vendor_prs: 'require_vouch',
  scout_vouches: 'allow',
});
export const AGENTS_POLICY_KEYS = Object.freeze(Object.keys(AGENTS_POLICY_DEFAULTS));
export const AGENTS_POLICY_CHOICES = deepFreeze({
  agents: ['welcome', 'allowed_with_preflight', 'vouch_required', 'maintainers_only'],
  commercial_vendor_prs: ['allow', 'require_vouch', 'require_bond'],
  scout_vouches: ['allow', 'disabled'],
});
export const AGENTS_POLICY_RANGES = deepFreeze({max_open_prs_per_author: [1, 20], max_diff_lines: [10, 10000]});
const BOOLEAN_KEYS = new Set(['require_linked_issue', 'require_disclosure', 'require_tests_for_code']);
const KEY_SET = new Set(AGENTS_POLICY_KEYS);
const HEADING_SET = new Set(AGENTS_POLICY_HEADINGS);
// The words an integer directive takes for "no limit".
const NULL_WORDS = new Set(['null', 'none', 'unlimited', '~']);
// W81 (#279): the standalone fitzss/gitbills CLI and Action (src/policy.js KEYS, v0.1.1) write the same rules under
// other names (`Max lines changed: 800`, `Tests: required for code changes`). Each name, as directiveOf writes a key, is
// read as the directive it sets; preflight and vouch are gitbills' own rules, which set agents here; null marks a rule
// only gitbills enforces (files changed, protected paths, dependencies): read without a warning, never a rule here.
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
const CHOICE_ALIASES = deepFreeze({
  agents: {allowed: 'welcome', vouched_only: 'vouch_required'},
  scout_vouches: {maintainers_only: 'disabled'},
});
// A boolean is true when its value starts with one of these words and false when it starts with the others, as gitbills
// writes them (`required for code changes`); anything else is no boolean. gitbills' own rules read as it reads them:
// preflight is expected unless the value starts with a negative word, and a vouch is required when one of its required
// words appears and no negative word leads.
const TRUE_WORDS_RE = /^(?:required|must|always|yes|true)\b/i;
const NEGATIVE_WORDS_RE = /^(?:optional|not[ \t]+required|no|never|off|false)\b/i;
const REQUIRED_WORD_RE = /\b(?:required|require|must|yes|always|on|true)\b/i;
export const AGENTS_POLICY_HINTS = Object.freeze(['single_open_pr', 'link_issue', 'disclose_ai', 'run_tests', 'maintainers_only_prose']);
export const AGENTS_POLICY_SOURCES = Object.freeze(['default', 'prose_only', 'inferred_prose', 'explicit_section']);
export const AGENTS_POLICY_STATUSES = Object.freeze(['pass', 'needs_vouch', 'needs_bond', 'blocked_policy']);
export const AGENTS_POLICY_WARNING_REASONS = Object.freeze(['unknown_key', 'empty_value', 'invalid_choice', 'not_a_boolean', 'not_an_integer',
  'out_of_range', 'duplicate_key', 'value_too_long', 'indented_too_deep', 'too_many_warnings']);
export const MAX_PARSE_WARNINGS = 50;
const MAX_VALUE_CHARS = 200;
const SHOWN_VALUE_CHARS = 80;
export const MAINTAINER_ASSOCIATIONS = Object.freeze(['OWNER', 'MEMBER', 'COLLABORATOR']);
const MAINTAINERS = new Set(MAINTAINER_ASSOCIATIONS);

// Each violation the evaluator can report: the rule it comes from, its severity, the status it gives the pull request,
// and its fixed words (nothing of the pull request is ever put into them).
export const AGENTS_POLICY_VIOLATIONS = deepFreeze({
  agents_maintainers_only: {rule: 'agents', severity: 'high', status: 'blocked_policy',
    message: 'The repository takes pull requests from agents only with a maintainer vouch.'},
  vouch_required_by_policy: {rule: 'agents', severity: 'medium', status: 'needs_vouch',
    message: 'The repository holds pull requests from agents for a maintainer vouch, or a scout vouch where its policy allows them.'},
  max_open_prs_exceeded: {rule: 'max_open_prs_per_author', severity: 'high', status: 'blocked_policy',
    message: 'The author has more open pull requests here than the repository allows at once.'},
  max_diff_lines_exceeded: {rule: 'max_diff_lines', severity: 'medium', status: 'needs_vouch',
    message: 'The diff has more changed lines than the repository takes without a maintainer vouch.'},
  missing_linked_issue: {rule: 'require_linked_issue', severity: 'high', status: 'blocked_policy',
    message: 'The repository asks every pull request to name an issue (#123, owner/repo#123, GH-123 or an issue URL).'},
  missing_agent_disclosure: {rule: 'require_disclosure', severity: 'medium', status: 'needs_vouch',
    message: 'The repository asks bot accounts to say the work is agent work (AI-assisted, agent-authored, a Co-authored-by trailer, a GitBills PR receipt link or a preflight).'},
  missing_tests_for_code: {rule: 'require_tests_for_code', severity: 'medium', status: 'needs_vouch',
    message: 'The repository asks for test changes with every code change.'},
  vendor_pr_requires_bond: {rule: 'commercial_vendor_prs', severity: 'high', status: 'needs_bond',
    message: 'The repository asks a commercial vendor for a review bond.'},
  vendor_pr_requires_vouch: {rule: 'commercial_vendor_prs', severity: 'medium', status: 'needs_vouch',
    message: 'The repository asks a commercial vendor for a maintainer vouch or a review bond.'},
});
const STATUS_RANK = Object.freeze({pass: 0, needs_vouch: 1, needs_bond: 2, blocked_policy: 3});

// The section the page suggests: the heading and five directives (a caller's overrides change them or add others).
export const AGENTS_POLICY_SNIPPET_HEADING = '## Pull requests from agents';
export const AGENTS_POLICY_SNIPPET_DEFAULTS = Object.freeze({
  agents: 'allowed_with_preflight',
  max_open_prs_per_author: 2,
  require_linked_issue: true,
  require_disclosure: true,
  commercial_vendor_prs: 'require_vouch',
});

// What each directive does, in a few words (the rules table) and in full (the reference).
const DIRECTIVE_SUMMARY = deepFreeze({
  agents: 'Who may open pull requests from agents',
  max_open_prs_per_author: 'Open pull requests one author may have at once',
  max_diff_lines: 'Changed lines a pull request may have without a vouch',
  require_linked_issue: 'Every pull request names an issue',
  require_disclosure: 'Bot accounts say the work is agent work',
  require_tests_for_code: 'Code changes come with test changes',
  commercial_vendor_prs: 'Pull requests that promote a product or service',
  scout_vouches: 'Whether a scout vouch counts',
});
const DIRECTIVE_INFO = deepFreeze({
  agents: 'Who may open pull requests from agents. welcome and allowed_with_preflight: anyone (the second asks for a preflight first). vouch_required: each waits for a maintainer vouch, or a scout vouch where scout_vouches allows. maintainers_only: only with a maintainer vouch.',
  max_open_prs_per_author: 'The most open pull requests one author may have here at once, the one checked included. More are blocked unless a maintainer vouches. null: no limit.',
  max_diff_lines: 'The most changed lines (added and removed) a pull request may have before it waits for a maintainer vouch. null: no limit.',
  require_linked_issue: 'Every pull request names an issue in its title or body: #123, owner/repo#123, GH-123 or an issue URL. Without one it is blocked unless a maintainer vouches.',
  require_disclosure: 'A pull request from a bot account says it is agent work: AI-assisted, agent-authored, a Co-authored-by trailer, a GitBills PR receipt link or a preflight. Without that it waits for a vouch.',
  require_tests_for_code: 'A pull request that changes code changes tests too, or waits for a maintainer vouch.',
  commercial_vendor_prs: 'Pull requests that promote a commercial product or service. allow: taken like any other. require_vouch: held for a maintainer vouch or a review bond. require_bond: held for a review bond or a maintainer vouch.',
  scout_vouches: 'Whether a scout vouch counts where agents is vouch_required. allow: it does. disabled: only a maintainer vouch does.',
});
// The prose rules the parser recognizes, and the line each suggests.
const HINT_INFO = deepFreeze({
  single_open_pr: {text: 'Asks for one open pull request at a time.', suggests: {max_open_prs_per_author: 1}},
  link_issue: {text: 'Asks contributors to open or link an issue first.', suggests: {require_linked_issue: true}},
  disclose_ai: {text: 'Asks contributors to disclose AI or agent help.', suggests: {require_disclosure: true}},
  run_tests: {text: 'Asks contributors to run the tests before opening a pull request.', suggests: {agents: 'allowed_with_preflight'}},
  maintainers_only_prose: {text: 'Says no AI-generated or agent-authored pull requests.', suggests: {agents: 'maintainers_only'}},
});
const REASON_TEXT = deepFreeze({
  unknown_key: 'not a GitBills directive',
  empty_value: 'no value given',
  invalid_choice: 'not one of the values this directive takes',
  not_a_boolean: 'not true, false, yes, no, required or optional',
  not_an_integer: 'not a whole number',
  out_of_range: 'outside the range this directive takes',
  duplicate_key: 'given again: the first valid value applies',
  value_too_long: 'longer than 200 characters',
  indented_too_deep: 'indented 4 or more spaces, so read as code',
  too_many_warnings: 'more lines were ignored than this list shows',
});
const STATUS_INFO = deepFreeze({
  pass: 'It meets every rule, or comes from a maintainer (an owner, member or collaborator that is not a bot account).',
  needs_vouch: 'It goes ahead once a maintainer vouches for it.',
  needs_bond: 'It goes ahead with a review bond, or a maintainer vouch.',
  blocked_policy: 'It breaks a rule the repository states: fix the pull request, or a maintainer vouches for it anyway.',
});
const SOURCE_INFO = deepFreeze({
  default: 'no AGENTS.md on the default branch, so every directive keeps its default',
  prose_only: 'an AGENTS.md with no rules for pull requests from agents',
  inferred_prose: 'rules stated in prose only: advice, never enforced',
  explicit_section: 'a section GitBills reads as rules',
});

// ------------------------------------------------------------------------------------------------ values
const formatValue = v => (v === null ? 'null' : String(v));

// A value as a line gives it (cleaned, case kept) for one directive: {ok: true, value} or {ok: false, reason}. key is a
// directive, or a DIALECT_KEYS target: preflight and vouch (true when the rule applies), null (any value; no rule here).
function readValue(key, value) {
  if (value === '') return {ok: false, reason: 'empty_value'};
  if (value.length > MAX_VALUE_CHARS) return {ok: false, reason: 'value_too_long'};
  if (key === null) return {ok: true, value: null};
  if (key === 'preflight') return {ok: true, value: !NEGATIVE_WORDS_RE.test(value)};
  if (key === 'vouch') return {ok: true, value: !NEGATIVE_WORDS_RE.test(value) && REQUIRED_WORD_RE.test(value)};
  const lower = value.toLowerCase();
  if (Object.hasOwn(AGENTS_POLICY_CHOICES, key)) {
    const written = lower.replace(/[\s-]+/g, '_');
    const choice = Object.hasOwn(CHOICE_ALIASES, key) && Object.hasOwn(CHOICE_ALIASES[key], written) ? CHOICE_ALIASES[key][written] : written;
    return AGENTS_POLICY_CHOICES[key].includes(choice) ? {ok: true, value: choice} : {ok: false, reason: 'invalid_choice'};
  }
  if (BOOLEAN_KEYS.has(key)) {
    if (TRUE_WORDS_RE.test(value)) return {ok: true, value: true};
    if (NEGATIVE_WORDS_RE.test(value)) return {ok: true, value: false};
    return {ok: false, reason: 'not_a_boolean'};
  }
  if (NULL_WORDS.has(lower)) return {ok: true, value: null};
  if (!/^(?:0|[1-9][0-9]*)$/.test(lower)) return {ok: false, reason: 'not_an_integer'};
  const number = Number(lower);
  const [min, max] = AGENTS_POLICY_RANGES[key];
  return number >= min && number <= max ? {ok: true, value: number} : {ok: false, reason: 'out_of_range'};
}

// A value a caller gives in code (a string as a line would give it, a boolean, an integer or null).
function coerceRuleValue(key, value) {
  if (typeof value === 'string') return readValue(key, value.trim());
  if (BOOLEAN_KEYS.has(key)) return typeof value === 'boolean' ? {ok: true, value} : {ok: false, reason: 'not_a_boolean'};
  if (Object.hasOwn(AGENTS_POLICY_RANGES, key)) {
    if (value === null) return {ok: true, value: null};
    if (!Number.isSafeInteger(value)) return {ok: false, reason: 'not_an_integer'};
    const [min, max] = AGENTS_POLICY_RANGES[key];
    return value >= min && value <= max ? {ok: true, value} : {ok: false, reason: 'out_of_range'};
  }
  return {ok: false, reason: 'invalid_choice'};
}

const orderedRules = rules => Object.fromEntries(AGENTS_POLICY_KEYS.map(k => [k, rules[k]]));
const policySha256 = rules => createHash('sha256').update(JSON.stringify({protocol: AGENTS_POLICY_PROTOCOL, rules: orderedRules(rules)})).digest('hex');

// ------------------------------------------------------------------------------------------------ the parser
const ENCODER = new TextEncoder();
const BOUND_BUFFER = new Uint8Array(AGENTS_POLICY_MAX_BYTES);
// The longest prefix of text whose UTF-8 fits AGENTS_POLICY_MAX_BYTES, whole characters only, and whether any was cut.
function boundUtf8(text) {
  if (text.length * 3 <= AGENTS_POLICY_MAX_BYTES) return {text, cut: false};
  const {read} = ENCODER.encodeInto(text, BOUND_BUFFER);
  return read >= text.length ? {text, cut: false} : {text: text.slice(0, read), cut: true};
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
// CommonMark reads it. A code span (a run of backticks up to the next run of the same length) is text, so a <!-- inside
// one starts no comment. Elsewhere <!-- starts a comment that the next --> ends, on this line or a later one (<!--> and
// <!---> end at once, as HTML ends them). A <!-- that no later --> closes (closable(i) is false for this line's
// position i) hides the rest of the file when it starts the line, an HTML block, and is plain text anywhere else. Each
// search moves forward only, so a line costs time linear in its length.
function stripComments(line, open, closable) {
  let out = '';
  let i = 0;
  let nextOpen = -2;
  let closeLeft = true;
  let spans = null;
  let t = 0;
  while (true) {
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
  for (const ch of text.toLowerCase()) {
    if (ch === '*' || ch === '_' || ch === '`' || ch === '~') continue;
    if (ch.trim() === '') {
      space = out !== '';
      continue;
    }
    if (space) out += ' ';
    space = false;
    out += ch;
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

// A directive line: its indentation (a tab to the next multiple of 4), an optional "- " or "* " marker, the key (a
// letter, then letters, digits, _ and -; at most 64), optionally in backticks or ** / __ with the colon inside or
// outside (or the whole directive inside), then ":" and the value. Anything else is no directive. A key of several such
// words with blanks between them (64 characters in all), as gitbills writes its rules (`Max lines changed`), reads as
// the words joined by _ and counts only when that names a directive or a DIALECT_KEYS rule: any other is prose.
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
  const key = line.slice(start, i).toLowerCase().replace(/[ \t]+|-/g, '_');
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
// anywhere after it in the same paragraph, which is the same test.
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

// A value as a warning shows it: no control or format character, at most 80 characters.
const shownValue = v => [...String(v).slice(0, 2 * SHOWN_VALUE_CHARS).replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, '')].slice(0, SHOWN_VALUE_CHARS).join('');

// One pass over the lines: fences, comments, headings, the section's directives, and the prose paragraphs for hints.
function scanAgentsMd(text) {
  const rules = {...AGENTS_POLICY_DEFAULTS};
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
    if (warnings.length >= MAX_PARSE_WARNINGS) return;
    if (warnings.length === MAX_PARSE_WARNINGS - 1) warnings.push({key: null, value: null, reason: 'too_many_warnings', line: null});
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

const POLICY_PATH_RE = /^[A-Za-z0-9_.-]{1,100}(?:\/[A-Za-z0-9_.-]{1,100}){0,4}$/;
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
    explicit_keys: AGENTS_POLICY_KEYS.filter(k => explicit.has(k)),
    inferred_hints: AGENTS_POLICY_HINTS.filter(h => hints.has(h)),
    parse_warnings: warnings,
    policy_sha256: policySha256(ordered),
  });
}

/**
 * A repository's AGENTS.md as policy: {protocol, present, path, source, truncated, rules, explicit_keys, inferred_hints,
 * parse_warnings, policy_sha256}, frozen. markdownText: the file's text; null, undefined or '' for no file (the default
 * policy, present: false, source: 'default'); anything else that is not a string is a TypeError. Options: path (the
 * file's path in the repository, reported as given), truncated (true when the caller already cut the text: a bounded
 * read).
 */
export function parseAgentsMdPolicy(markdownText, {path = 'AGENTS.md', truncated = false} = {}) {
  if (!policyPathOk(path)) throw new TypeError('path must be a repository file path such as AGENTS.md');
  if (markdownText === null || markdownText === undefined || markdownText === '') {
    return policyResult({present: false, path, source: 'default', truncated: false, rules: AGENTS_POLICY_DEFAULTS, explicit: new Set(), hints: new Set(), warnings: []});
  }
  if (typeof markdownText !== 'string') throw new TypeError('markdownText must be a string, null or undefined');
  const bounded = boundUtf8(markdownText);
  let text = bounded.text;
  if (text.charCodeAt(0) === 65279) text = text.slice(1);
  const scan = scanAgentsMd(text.replace(/\r\n?/g, '\n'));
  const source = scan.sectionFound ? 'explicit_section' : scan.hints.size ? 'inferred_prose' : 'prose_only';
  return policyResult({present: true, path, source, truncated: truncated === true || bounded.cut, rules: scan.rules, explicit: scan.explicit,
    hints: scan.hints, warnings: scan.warnings});
}

// ------------------------------------------------------------------------------------------------ the evaluator
// An issue a title or body names: #123 or owner/repo#123 after white space, a bracket or punctuation (never inside a word,
// an HTML entity or an address), GH-123, or an issue's address on github.com.
const ISSUE_REF_RE = /(?:^|[\s([{,;:>"'])(?:[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100})?#[1-9][0-9]{0,9}(?![0-9A-Za-z_])/;
const GH_REF_RE = /(?:^|[\s([{,;:>"'])GH-[1-9][0-9]{0,9}(?![0-9A-Za-z_])/i;
const ISSUE_URL_RE = /https:\/\/github\.com\/[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}\/issues\/[1-9][0-9]{0,9}(?![0-9])/i;
const namesIssue = text => ISSUE_REF_RE.test(text) || GH_REF_RE.test(text) || ISSUE_URL_RE.test(text);
// Agent work disclosed: AI-assisted, agent-authored or a preflight, a Co-authored-by trailer (its colon, then anything),
// or a GitBills PR receipt's address.
const DISCLOSURE_RE = /\b(?:ai[- ]assisted|agent[- ]authored|preflight)\b|\bco-authored-by:|gitbills\.com\/[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}\/pull\/[0-9]+/i;
const TITLE_MAX = 1024;
const BODY_MAX = 65_536;

/**
 * What a pull request's title and body say, read as evaluatePrAgainstAgentsPolicy reads them (each to the same bound),
 * as two booleans a caller can keep without the text: {hasLinkedIssue, hasAgentDisclosure}, frozen. pr: {title, body},
 * own data only; anything that is not a string is ''.
 */
export function agentsPolicyTextFacts(pr) {
  const p = plain(pr) ? pr : {};
  const part = (k, max) => {
    const v = own(p, k, '');
    return typeof v === 'string' ? v.slice(0, max) : '';
  };
  const text = `${part('title', TITLE_MAX)}\n${part('body', BODY_MAX)}`;
  return Object.freeze({hasLinkedIssue: namesIssue(text), hasAgentDisclosure: DISCLOSURE_RE.test(text)});
}

// Whether a changed path is a test or a code file, by the GitHub App's own rules (gitbills-app-webhook.mjs, from the slop
// gate's): test, tests, __tests__, spec or specs as a directory, or a test or spec file name; a code extension that is
// neither a test nor a type declaration.
const TEST_DIRS = new Set(['test', 'tests', '__tests__', 'spec', 'specs']);
const CODE_FILE_RE = /\.(?:js|mjs|cjs|ts|tsx|jsx|py|rs|go|zig|java|kt|scala|swift|c|cc|cpp|h|hpp|rb|php|cs|lua|ex|exs)$/;
const isTestPath = path => {
  const parts = path.toLowerCase().split('/');
  return parts.some(part => TEST_DIRS.has(part)) || /(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_)/.test(parts.at(-1));
};
const isCodePath = path => {
  const low = path.toLowerCase();
  return CODE_FILE_RE.test(low) && !low.endsWith('.d.ts') && !isTestPath(low);
};
export const AGENTS_POLICY_MAX_PATHS = 10_000;

/**
 * What a pull request's changed paths touch, by the GitHub App's rules: {touchesCode, touchesTests}, frozen. paths: the
 * diff's paths (gitbills-audit.mjs auditPrDiff's, as the App's gate reads them); at most AGENTS_POLICY_MAX_PATHS are read,
 * and anything that is not a string is skipped.
 */
export function agentsPolicyPathFacts(paths) {
  const list = Array.isArray(paths) ? paths.slice(0, AGENTS_POLICY_MAX_PATHS).filter(p => typeof p === 'string' && p.length <= 4096) : [];
  return Object.freeze({touchesCode: list.some(isCodePath), touchesTests: list.some(isTestPath)});
}

// A policy as the evaluator reads it: each rule checked again (a value out of range is its default), the hints it
// knows, and the hash of the rules it applies.
function policyForEvaluation(policy) {
  if (policy === null || policy === undefined) return parseAgentsMdPolicy(null);
  if (typeof policy !== 'object' || Array.isArray(policy)) throw new TypeError('policy must be what parseAgentsMdPolicy returns');
  const given = own(policy, 'rules', null);
  const rules = {};
  for (const key of AGENTS_POLICY_KEYS) {
    const r = given !== null && typeof given === 'object' && Object.hasOwn(given, key) ? coerceRuleValue(key, given[key]) : {ok: false};
    rules[key] = r.ok ? r.value : AGENTS_POLICY_DEFAULTS[key];
  }
  const hints = own(policy, 'inferred_hints', []);
  const known = Array.isArray(hints) ? new Set(hints.filter(h => typeof h === 'string')) : new Set();
  return {rules, inferred_hints: AGENTS_POLICY_HINTS.filter(h => known.has(h)), policy_sha256: policySha256(rules)};
}

// A pull request's facts, own data only: a fact that is missing or of another type is its default (a flag counts only
// when it is true, a count only when it is a whole number of 0 or more).
function prFacts(pr) {
  if (pr === null || pr === undefined) pr = {};
  if (typeof pr !== 'object' || Array.isArray(pr)) throw new TypeError('pr must be an object of pull request facts');
  const flag = k => own(pr, k, false) === true;
  // A fact that stands for the text: true or false when given as a boolean, else null (the text decides).
  const known = k => {
    const v = own(pr, k, null);
    return typeof v === 'boolean' ? v : null;
  };
  const count = k => {
    const v = own(pr, k, null);
    return Number.isSafeInteger(v) && v >= 0 ? v : null;
  };
  const text = (k, max) => {
    const v = own(pr, k, '');
    return typeof v === 'string' ? v.slice(0, max) : '';
  };
  const assoc = own(pr, 'authorAssociation', 'NONE');
  return {
    authorAssociation: typeof assoc === 'string' ? assoc.trim().toUpperCase() : 'NONE',
    authorIsBot: flag('authorIsBot'),
    hasMaintainerVouch: flag('hasMaintainerVouch'),
    hasScoutAval: flag('hasScoutAval'),
    hasReviewBond: flag('hasReviewBond'),
    hasPreflightReceipt: flag('hasPreflightReceipt'),
    openPrsByAuthor: count('openPrsByAuthor'),
    diffLines: count('diffLines'),
    touchesCode: flag('touchesCode'),
    touchesTests: flag('touchesTests'),
    isVendorPr: flag('isVendorPr'),
    hasLinkedIssue: known('hasLinkedIssue'),
    hasAgentDisclosure: known('hasAgentDisclosure'),
    title: text('title', TITLE_MAX),
    body: text('body', BODY_MAX),
  };
}

/**
 * One pull request against a policy (parseAgentsMdPolicy's result; null or undefined for the default policy):
 * {protocol, compliant, status, exempt, violations, inferred_hints, policy_sha256}, frozen. pr: {authorAssociation,
 * authorIsBot, hasMaintainerVouch, hasScoutAval, hasReviewBond, hasPreflightReceipt, openPrsByAuthor (this one
 * included), diffLines, touchesCode, touchesTests, isVendorPr, title, body}. A GitBills preflight receipt
 * (hasPreflightReceipt) counts as a disclosure. hasLinkedIssue and hasAgentDisclosure, when given as booleans, stand
 * for what the title and body say (agentsPolicyTextFacts), and the text is then not searched for them.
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
  const add = c => violations.push({code: c, ...AGENTS_POLICY_VIOLATIONS[c]});
  const vouched = f.hasMaintainerVouch;
  if (r.agents === 'maintainers_only' && !vouched) add('agents_maintainers_only');
  if (r.agents === 'vouch_required' && !vouched && !(f.hasScoutAval && r.scout_vouches === 'allow')) add('vouch_required_by_policy');
  if (r.max_open_prs_per_author !== null && f.openPrsByAuthor !== null && f.openPrsByAuthor > r.max_open_prs_per_author && !vouched) add('max_open_prs_exceeded');
  if (r.max_diff_lines !== null && f.diffLines !== null && f.diffLines > r.max_diff_lines && !vouched) add('max_diff_lines_exceeded');
  const text = `${f.title}\n${f.body}`;
  if (r.require_linked_issue === true && !vouched && !(f.hasLinkedIssue ?? namesIssue(text))) add('missing_linked_issue');
  if (r.require_disclosure === true && f.authorIsBot && !f.hasPreflightReceipt && !(f.hasAgentDisclosure ?? DISCLOSURE_RE.test(text))) add('missing_agent_disclosure');
  if (r.require_tests_for_code === true && f.touchesCode && !f.touchesTests && !vouched) add('missing_tests_for_code');
  if (f.isVendorPr) {
    if (r.commercial_vendor_prs === 'require_bond' && !f.hasReviewBond && !vouched) add('vendor_pr_requires_bond');
    if (r.commercial_vendor_prs === 'require_vouch' && !vouched && !f.hasReviewBond) add('vendor_pr_requires_vouch');
  }
  const status = violations.reduce((s, v) => (STATUS_RANK[v.status] > STATUS_RANK[s] ? v.status : s), 'pass');
  return deepFreeze({protocol: AGENTS_POLICY_PROTOCOL, compliant: violations.length === 0, status, exempt: null, violations,
    inferred_hints: [...p.inferred_hints], policy_sha256: p.policy_sha256});
}

// ------------------------------------------------------------------------------------------------ the snippet
/**
 * The section to paste into AGENTS.md: AGENTS_POLICY_SNIPPET_HEADING, then "- key: value" for the five directives of
 * AGENTS_POLICY_SNIPPET_DEFAULTS and any other overrides sets, in AGENTS_POLICY_KEYS order (six lines without
 * overrides). overrides: {key: value}; an unknown directive or a value it does not take is a TypeError.
 */
export function renderAgentsMdSnippet(overrides = {}) {
  if (overrides === null || typeof overrides !== 'object' || Array.isArray(overrides)) throw new TypeError('overrides must be an object of GitBills directives');
  const values = {...AGENTS_POLICY_SNIPPET_DEFAULTS};
  for (const key of Object.keys(overrides)) {
    if (!KEY_SET.has(key)) throw new TypeError('overrides names a directive GitBills does not read');
    const r = coerceRuleValue(key, overrides[key]);
    if (!r.ok) throw new TypeError(`overrides gives ${key} a value it does not take`);
    values[key] = r.value;
  }
  return [AGENTS_POLICY_SNIPPET_HEADING, ...AGENTS_POLICY_KEYS.filter(k => Object.hasOwn(values, k)).map(k => `- ${k}: ${formatValue(values[k])}`)].join('\n');
}

/** The directives a policy's prose hints suggest (maintainers_only_prose before run_tests for agents). */
export function agentsPolicyOverridesFromHints(hints) {
  const has = new Set(Array.isArray(hints) ? hints : []);
  const out = {};
  for (const hint of ['run_tests', 'maintainers_only_prose', 'single_open_pr', 'link_issue', 'disclose_ai']) {
    if (has.has(hint)) Object.assign(out, HINT_INFO[hint].suggests);
  }
  return out;
}

// ------------------------------------------------------------------------------------------------ the reader
const OWNER_RE = /^[A-Za-z0-9_.-]{1,39}$/;
const NAME_RE = /^[A-Za-z0-9_.-]{1,100}$/;
// One ref segment as git takes it, conservatively: letters, digits, ., _ and -, never a leading . or -, no "..", no
// closing . or .lock (so no /, ?, #, %, \ or white space).
const REF_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$/;
const segmentOk = (v, re) => typeof v === 'string' && re.test(v) && v !== '.' && v !== '..';
const refOk = v => typeof v === 'string' && REF_RE.test(v) && !v.includes('..') && !v.endsWith('.') && !v.endsWith('.lock');
const REPO_HELP = 'Name a public GitHub repository as owner/repo: letters, digits, dots, dashes and underscores, never . or .. as a part.';
const USER_AGENT = `${AGENTS_POLICY_PROTOCOL} (+https://gitbills.com${AGENTS_POLICY_PAGE_PATH})`;

function rawFileUrl(owner, repo, ref, file) {
  const url = `${AGENTS_POLICY_RAW_ORIGIN}/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(ref)}/${file}`;
  const parsed = new URL(url);
  if (parsed.origin !== AGENTS_POLICY_RAW_ORIGIN || parsed.pathname !== `/${owner}/${repo}/${ref}/${file}` || parsed.search || parsed.hash) {
    throw new PilotError('invalid_repo', REPO_HELP, 400);
  }
  return url;
}

// A response whose body is not wanted: released rather than left to the garbage collector.
async function discardBody(res) {
  try { await res?.body?.cancel?.(); } catch { /* nothing to release */ }
}

const DECODER = new TextDecoder('utf-8');
// Bytes as text; a cut read loses a last character it holds only part of.
function decodeUtf8(bytes, cut) {
  let end = bytes.length;
  if (cut) {
    let k = end - 1;
    let back = 0;
    while (k >= 0 && back < 3 && (bytes[k] & 0xc0) === 0x80) {
      k--;
      back++;
    }
    if (k >= 0) {
      const lead = bytes[k];
      const need = lead < 0x80 ? 1 : lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : lead >= 0xc0 ? 2 : 1;
      if (k + need > end) end = k;
    }
  }
  return DECODER.decode(bytes.subarray(0, end));
}

// A response body, at most maxBytes of it: {text, bytes, truncated}, or null for a body that is not bytes or text.
async function readBounded(res, maxBytes) {
  const body = res.body;
  if (body && typeof body.getReader === 'function') {
    const reader = body.getReader();
    const chunks = [];
    let total = 0;
    let cut = false;
    let failed = true;
    try {
      while (true) {
        const {done, value} = await reader.read();
        if (done) break;
        if (!(value instanceof Uint8Array)) return null;
        const room = maxBytes - total;
        if (value.length > room) {
          if (room > 0) chunks.push(value.subarray(0, room));
          total = maxBytes;
          cut = true;
          break;
        }
        chunks.push(value);
        total += value.length;
      }
      failed = false;
    } finally {
      if (cut || failed) {
        try { await reader.cancel(); } catch { /* already closed */ }
      }
      try { reader.releaseLock(); } catch { /* already released */ }
    }
    const bytes = new Uint8Array(total);
    let at = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, at);
      at += chunk.length;
    }
    return {text: decodeUtf8(bytes, cut), bytes: total, truncated: cut};
  }
  if (typeof res.text === 'function') {
    const raw = await res.text();
    if (typeof raw !== 'string') return null;
    const bounded = boundUtf8(raw);
    return {text: bounded.text, bytes: Buffer.byteLength(bounded.text, 'utf8'), truncated: bounded.cut};
  }
  return null;
}

/**
 * The AGENTS.md of a public repository's default branch (defaultBranch: HEAD, or one ref segment), read from
 * raw.githubusercontent.com only: AGENTS.md, then .github/AGENTS.md when that answers 404. An owner, repo or ref it
 * cannot take is a PilotError invalid_repo (400) before any read. Returns {state: 'found', path, url, text, bytes,
 * truncated, requests}, {state: 'absent', ...} (404 twice), {state: 'limited', status, requests} (GitHub's 429 or 403)
 * or {state: 'unavailable', status, requests} (a network error, a timeout, a redirect or any other status); it never
 * throws for what GitHub does. githubCredential is never sent (see the module note).
 */
export async function fetchDefaultBranchAgentsMd(owner, repo, defaultBranch = 'HEAD', {fetchImpl = globalThis.fetch, githubCredential = null,
  timeoutMs = AGENTS_POLICY_FETCH_TIMEOUT_MS} = {}) {
  void githubCredential;
  if (!segmentOk(owner, OWNER_RE) || !segmentOk(repo, NAME_RE) || !refOk(defaultBranch)) throw new PilotError('invalid_repo', REPO_HELP, 400);
  if (typeof fetchImpl !== 'function') throw new TypeError('fetchImpl must be a function');
  const timeout = Number.isSafeInteger(timeoutMs) && timeoutMs >= 1 && timeoutMs <= 60_000 ? timeoutMs : AGENTS_POLICY_FETCH_TIMEOUT_MS;
  let requests = 0;
  for (const file of AGENTS_POLICY_FILE_PATHS) {
    const url = rawFileUrl(owner, repo, defaultBranch, file);
    requests++;
    let res;
    try {
      res = await fetchImpl(url, {method: 'GET', headers: {Accept: 'text/plain', 'User-Agent': USER_AGENT}, redirect: 'error', signal: AbortSignal.timeout(timeout)});
    } catch {
      return {state: 'unavailable', status: null, requests};
    }
    const status = res !== null && typeof res === 'object' && Number.isSafeInteger(res.status) ? res.status : null;
    if (status === 404) {
      await discardBody(res);
      continue;
    }
    if (status === 200) {
      let read = null;
      try { read = await readBounded(res, AGENTS_POLICY_MAX_BYTES); } catch { read = null; }
      if (!read) return {state: 'unavailable', status, requests};
      return {state: 'found', path: file, url, text: read.text, bytes: read.bytes, truncated: read.truncated, requests};
    }
    await discardBody(res);
    return {state: status === 429 || status === 403 ? 'limited' : 'unavailable', status, requests};
  }
  return {state: 'absent', path: null, url: null, status: 404, requests};
}

// ------------------------------------------------------------------------------------------------ the cache
export const AGENTS_POLICY_CACHE_MS = 300_000;
export const AGENTS_POLICY_RETRY_MS = 60_000;
export const AGENTS_POLICY_CACHE_MAX = 512;
export const AGENTS_POLICY_IP_PER_MINUTE = 10;
export const AGENTS_POLICY_GLOBAL_PER_MINUTE = 30;
const WINDOW_MS = 60_000;

/**
 * The repositories' outcome cache and the budgets of reads GitHub has to answer. peek(key): the entry in flight or still
 * fresh (now most recently used), else null. begin(key, run): runs run() and keeps its outcome from when it settles, a
 * policy for ttlMs and anything else for retryMs, in at most max entries (least recently used first); a run that
 * throws leaves no entry. admit(address): {admitted: true}, counted in the address's window and everyone's, or
 * {admitted: false, retry_after_ms, scope} ('address' or 'global'), counted in neither. clock: the time in ms (tests).
 */
export function createAgentsPolicyCache({max = AGENTS_POLICY_CACHE_MAX, ttlMs = AGENTS_POLICY_CACHE_MS, retryMs = AGENTS_POLICY_RETRY_MS,
  ipPerMinute = AGENTS_POLICY_IP_PER_MINUTE, globalPerMinute = AGENTS_POLICY_GLOBAL_PER_MINUTE, clock = Date.now} = {}) {
  for (const [name, v] of [['max', max], ['ttlMs', ttlMs], ['retryMs', retryMs], ['ipPerMinute', ipPerMinute], ['globalPerMinute', globalPerMinute]]) {
    if (!Number.isSafeInteger(v) || v < 1) throw new TypeError(`${name} must be a positive integer`);
  }
  if (typeof clock !== 'function') throw new TypeError('clock must be a function');
  const kept = new Map();
  const inflight = new Map();
  const addresses = new Map();
  let everyone = [];
  const live = (times, now) => times.filter(t => t <= now && now - t < WINDOW_MS);
  return Object.freeze({
    max, ttlMs, retryMs, ipPerMinute, globalPerMinute, clock,
    peek(key) {
      const pending = inflight.get(key);
      if (pending) return pending;
      const entry = kept.get(key);
      if (!entry) return null;
      kept.delete(key);
      const now = clock();
      if (!(now >= entry.at && now - entry.at < entry.keepMs)) return null;
      kept.set(key, entry);
      return entry;
    },
    begin(key, run) {
      const entry = {at: clock(), keepMs: retryMs, settled: false, promise: null};
      entry.promise = Promise.resolve().then(run).then(outcome => {
        if (inflight.get(key) === entry) inflight.delete(key);
        entry.at = clock();
        entry.keepMs = outcome !== null && typeof outcome === 'object' && outcome.kind === 'policy' ? ttlMs : retryMs;
        entry.settled = true;
        kept.delete(key);
        kept.set(key, entry);
        while (kept.size > max) kept.delete(kept.keys().next().value);
        return outcome;
      }, error => {
        if (inflight.get(key) === entry) inflight.delete(key);
        throw error;
      });
      inflight.set(key, entry);
      while (inflight.size > max) inflight.delete(inflight.keys().next().value);
      return entry;
    },
    admit(address) {
      const now = clock();
      for (const [key, times] of addresses) {
        const left = live(times, now);
        if (left.length) addresses.set(key, left);
        else addresses.delete(key);
      }
      everyone = live(everyone, now);
      const mine = addresses.get(address) ?? [];
      if (mine.length >= ipPerMinute) return {admitted: false, retry_after_ms: Math.max(1000, mine[0] + WINDOW_MS - now), scope: 'address'};
      if (everyone.length >= globalPerMinute) return {admitted: false, retry_after_ms: Math.max(1000, everyone[0] + WINDOW_MS - now), scope: 'global'};
      addresses.set(address, [...mine, now]);
      everyone.push(now);
      return {admitted: true};
    },
    get size() { return kept.size + inflight.size; },
  });
}
let sharedCache = null;
const defaultCache = () => (sharedCache ??= createAgentsPolicyCache());
const isPolicyCache = c => c !== null && typeof c === 'object' && ['peek', 'begin', 'admit'].every(m => typeof c[m] === 'function');

// ------------------------------------------------------------------------------------------------ the routes
export const AGENTS_POLICY_CSP = STUDY_CSP;
export const AGENTS_POLICY_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': AGENTS_POLICY_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=300',
});
export const AGENTS_POLICY_JSON_HEADERS = Object.freeze({...AGENTS_POLICY_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*'});
const PATH_SHAPES = Object.freeze([
  [AGENTS_POLICY_PAGE_PATH, 'html'], ['/gitbills/policy', 'html'], [AGENTS_POLICY_API_PREFIX, 'json'], [AGENTS_POLICY_PILOT_PREFIX, 'json'],
].map(Object.freeze));

/**
 * The policy routes: /policy and /gitbills/policy (pages), /api/v1/policy and /pilot/v1/gitbills/policy (JSON), each
 * alone or with /<owner>/<repo>. Returns {repoParam: null | 'owner/repo' (as the path gives it, checked by the
 * response), format: 'html' | 'json'}, or null for any other path (a trailing slash, an empty or a third segment).
 */
export function matchAgentsPolicyPath(pathname) {
  if (typeof pathname !== 'string' || pathname.length > 400) return null;
  for (const [prefix, format] of PATH_SHAPES) {
    if (pathname === prefix) return {repoParam: null, format};
    if (!pathname.startsWith(`${prefix}/`)) continue;
    const parts = pathname.slice(prefix.length + 1).split('/');
    return parts.length === 2 && parts[0] && parts[1] ? {repoParam: `${parts[0]}/${parts[1]}`, format} : null;
  }
  return null;
}

const GITBILLS_SITE = 'https://gitbills.com';
const VALUN_SITE = 'https://valun.tech';
// The site's own origin for links: an https origin (http on a loopback name) with no path, else the host's default.
function siteOrigin(origin, gitBills) {
  const fallback = gitBills ? GITBILLS_SITE : VALUN_SITE;
  if (typeof origin !== 'string' || !origin.trim()) return fallback;
  const cleaned = cleanGateOrigin(origin);
  return cleaned === VALUN_SITE && !/^\s*https:\/\/valun\.tech\/?\s*$/i.test(origin) ? fallback : cleaned;
}

const REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
const repoOk = v => typeof v === 'string' && REPO_RE.test(v) && v.split('/').every(s => s !== '.' && s !== '..');
// What the form's repo field may hold: owner/repo, or a github.com (or gitbills.com) address of the repository.
function formRepo(raw) {
  const s = raw.trim();
  if (s.length > 200) return null;
  const m = /^(?:https?:\/\/)?(?:www\.)?(?:github|gitbills)\.com\/([^?#]+)$/i.exec(s);
  let name = m ? m[1] : s;
  if (name.endsWith('/')) name = name.slice(0, -1);
  if (m && name.toLowerCase().endsWith('.git')) name = name.slice(0, -4);
  return repoOk(name) ? name : null;
}

const PAGE_FIELDS = new Set(['format', 'repo']);
// W74-RT-11's rule: the link-tracking parameters sharing adds by itself are ignored, their values unread.
const TRACKING_PARAM_RE = /^(?:utm_[a-z_]{1,32}|fbclid|gclid|msclkid|mc_[ce]id|ref|ref_src|s)$/;
const QUERY_MAX = 512;
const QUERY_HELP = 'This page takes only format=html or format=json and, on /policy, repo=owner/repo, each at most once. Link-tracking parameters such as utm_source are ignored.';

// format and repo, each at most once; nothing else but ignored link-tracking parameters. An empty value is no value.
// Returns {format, repo} (repo as given, checked later), or null for a query the page cannot take.
function parsePolicyQuery(query) {
  const out = {format: null, repo: null};
  if (query === undefined || query === null || query === '') return out;
  let entries;
  if (typeof query === 'string') {
    if (query.length > QUERY_MAX || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) return null;
    entries = [...new URLSearchParams(query)];
  } else if (query instanceof URLSearchParams) {
    if (query.toString().length > QUERY_MAX) return null;
    entries = [...query];
  } else if (plain(query)) {
    if (!ownDataKeys(query)) return null;
    entries = Object.entries(query);
  } else return null;
  const seen = new Set();
  for (const [key, raw] of entries) {
    if (TRACKING_PARAM_RE.test(key)) continue;
    if (!PAGE_FIELDS.has(key) || seen.has(key) || typeof raw !== 'string') return null;
    seen.add(key);
    const value = raw.trim();
    if (value === '') continue;
    if (key === 'format') {
      if (value !== 'html' && value !== 'json') return null;
      out.format = value;
    } else out.repo = value;
  }
  return out;
}

// Whether a query the page refused asked for JSON (a format whose trimmed value is json), read without calling a getter.
function asksForJson(query) {
  try {
    let entries = [];
    if (typeof query === 'string') entries = new URLSearchParams(query);
    else if (query instanceof URLSearchParams) entries = query;
    else if (plain(query)) {
      const d = Object.getOwnPropertyDescriptor(query, 'format');
      entries = d && Object.hasOwn(d, 'value') ? [['format', d.value]] : [];
    }
    for (const [key, value] of entries) if (key === 'format' && typeof value === 'string' && value.trim() === 'json') return true;
  } catch { /* unreadable: not a JSON request */ }
  return false;
}

// ------------------------------------------------------------------------------------------------ the payloads
const STUDY = EMPIRICAL_STUDY_DATA.cohort2_live_queues;
const HEADING_WORDS = 'Pull requests from agents, Agent pull requests, GitBills or GitBills policy';
// The pull request the page checks every policy against: a drive-by from an agent account.
export const AGENTS_POLICY_SAMPLE_PR = Object.freeze({
  authorAssociation: 'NONE', authorIsBot: true, hasMaintainerVouch: false, hasScoutAval: false, hasReviewBond: false, hasPreflightReceipt: false,
  openPrsByAuthor: 3, diffLines: 1200, touchesCode: true, touchesTests: false, isVendorPr: false,
  title: 'Refactor the request parser', body: 'Cleans up the parser and its helpers.',
});
const VERDICTS = deepFreeze({
  explicit_section: {tone: 'ready', label: 'EXECUTABLE POLICY'},
  inferred_prose: {tone: 'awaiting', label: 'PROSE RULES ONLY'},
  prose_only: {tone: 'awaiting', label: 'NO PULL REQUEST RULES'},
  default: {tone: 'attention', label: 'NO AGENTS.MD'},
});
const STATUS_TONES = Object.freeze({pass: 'ready', needs_vouch: 'awaiting', needs_bond: 'awaiting', blocked_policy: 'attention'});

function verdictSentence(policy) {
  if (policy.source === 'explicit_section') {
    return `${policy.path} has a section GitBills reads, with ${policy.explicit_keys.length} of the ${AGENTS_POLICY_KEYS.length} directives set; the others keep their defaults.`;
  }
  if (policy.source === 'inferred_prose') {
    return `${policy.path} states ${plural(policy.inferred_hints.length, 'rule')} in prose but has no section GitBills can check. The section below turns them into lines.`;
  }
  if (policy.source === 'prose_only') return `${policy.path} is there, with no rules for pull requests from agents. The defaults apply until it has a section.`;
  return 'Neither AGENTS.md nor .github/AGENTS.md is on the default branch. The defaults apply.';
}

function snippetFor(policy) {
  if (policy.source === 'explicit_section') {
    const keys = AGENTS_POLICY_KEYS.filter(k => Object.hasOwn(AGENTS_POLICY_SNIPPET_DEFAULTS, k) || policy.explicit_keys.includes(k));
    return renderAgentsMdSnippet(Object.fromEntries(keys.map(k => [k, policy.rules[k]])));
  }
  if (policy.source === 'inferred_prose') return renderAgentsMdSnippet(agentsPolicyOverridesFromHints(policy.inferred_hints));
  return renderAgentsMdSnippet();
}
const snippetPayload = text => ({file: 'AGENTS.md', heading: AGENTS_POLICY_SNIPPET_HEADING, text, lines: text.split('\n').length});

function directiveRows() {
  return AGENTS_POLICY_KEYS.map(key => ({
    key,
    type: Object.hasOwn(AGENTS_POLICY_CHOICES, key) ? 'choice' : BOOLEAN_KEYS.has(key) ? 'boolean' : 'integer',
    values: Object.hasOwn(AGENTS_POLICY_CHOICES, key) ? [...AGENTS_POLICY_CHOICES[key]] : BOOLEAN_KEYS.has(key) ? [true, false] : null,
    range: Object.hasOwn(AGENTS_POLICY_RANGES, key) ? {min: AGENTS_POLICY_RANGES[key][0], max: AGENTS_POLICY_RANGES[key][1], nullable: true} : null,
    default: AGENTS_POLICY_DEFAULTS[key],
    summary: DIRECTIVE_SUMMARY[key],
    description: DIRECTIVE_INFO[key],
  }));
}

function landingPayload(site, store) {
  const pagePath = AGENTS_POLICY_PAGE_PATH;
  return {
    protocol: AGENTS_POLICY_PROTOCOL,
    origin: site,
    canonical_url: `${site}${pagePath}`,
    json_url: `${site}${pagePath}?format=json`,
    repo: null,
    study: {cohort: 'cohort2_live_queues', repos_profiled: STUDY.repos_profiled, agents_md: STUDY.repo_files.agents_md, page_url: `${site}/study`},
    headings: [...AGENTS_POLICY_HEADINGS],
    file_paths: [...AGENTS_POLICY_FILE_PATHS],
    max_bytes: AGENTS_POLICY_MAX_BYTES,
    directives: directiveRows(),
    hints: AGENTS_POLICY_HINTS.map(name => ({name, description: HINT_INFO[name].text, suggests: {...HINT_INFO[name].suggests}})),
    statuses: AGENTS_POLICY_STATUSES.map(status => ({status, description: STATUS_INFO[status]})),
    maintainer_associations: [...MAINTAINER_ASSOCIATIONS],
    snippet: snippetPayload(renderAgentsMdSnippet()),
    endpoints: {
      page: `${site}${pagePath}/{owner}/{repo}`,
      json: `${site}${pagePath}/{owner}/{repo}?format=json`,
      api: `${site}${AGENTS_POLICY_API_PREFIX}/{owner}/{repo}`,
      pilot: `${site}${AGENTS_POLICY_PILOT_PREFIX}/{owner}/{repo}`,
    },
    read: {host: 'raw.githubusercontent.com', kept_ms: store.ttlMs, retry_ms: store.retryMs, per_address_per_minute: store.ipPerMinute, global_per_minute: store.globalPerMinute},
    persisted: false,
    github_writes: 0,
  };
}

function repoPayload(repo, outcome, entry, site, store) {
  const policy = outcome.policy;
  const pagePath = `${AGENTS_POLICY_PAGE_PATH}/${repo}`;
  const at = Number.isFinite(entry.at) ? new Date(entry.at).toISOString() : null;
  return {
    protocol: AGENTS_POLICY_PROTOCOL,
    origin: site,
    canonical_url: `${site}${pagePath}`,
    json_url: `${site}${pagePath}?format=json`,
    api_url: `${site}${AGENTS_POLICY_API_PREFIX}/${repo}`,
    repo,
    github_url: `https://github.com/${repo}`,
    file: {
      present: policy.present,
      path: outcome.path,
      url: outcome.path ? `https://github.com/${repo}/blob/HEAD/${outcome.path}` : null,
      truncated: policy.truncated,
    },
    verdict: {source: policy.source, label: VERDICTS[policy.source].label, sentence: verdictSentence(policy)},
    policy,
    sample_check: {pr: {...AGENTS_POLICY_SAMPLE_PR}, result: evaluatePrAgainstAgentsPolicy(policy, AGENTS_POLICY_SAMPLE_PR)},
    snippet: snippetPayload(snippetFor(policy)),
    read: {at, host: 'raw.githubusercontent.com', github_reads: outcome.requests, kept_ms: store.ttlMs},
    links: {reader: `${site}${AGENTS_POLICY_PAGE_PATH}`, radar: `${site}/radar`, triage: `${site}/triage?repo=${repo}`},
    persisted: false,
    github_writes: 0,
  };
}

// ------------------------------------------------------------------------------------------------ the pages
const DOT = ' &middot; ';
const brandOf = gitBills => (gitBills ? 'GitBills' : 'Valun');
const nav = gitBills => (gitBills ? gitBillsNav(AGENTS_POLICY_PAGE_PATH) : productNav(AGENTS_POLICY_PAGE_PATH));
const minutes = ms => plural(Math.max(1, Math.round(ms / 60_000)), 'minute');

function pageShell({title, description = null, canonical = null, origin = null, noindex = false, gitBills, main}) {
  const brand = brandOf(gitBills);
  const site = origin ?? (gitBills ? GITBILLS_SITE : VALUN_SITE);
  const ogImage = `${site}/og/gitbills.png`;
  const head = [
    noindex ? '<meta name="robots" content="noindex">' : null,
    `<title>${esc(title)} &middot; ${brand}</title>`,
    description ? `<meta name="description" content="${esc(description)}">` : null,
    canonical ? `<link rel="canonical" href="${esc(canonical)}">` : null,
    '<link rel="icon" href="/favicon.svg" type="image/svg+xml">',
    canonical ? `<meta property="og:type" content="website">\n<meta property="og:site_name" content="${brand}">\n<meta property="og:url" content="${esc(canonical)}">` : null,
    canonical ? `<meta property="og:title" content="${esc(title)}">` : null,
    canonical && description ? `<meta property="og:description" content="${esc(description)}">` : null,
    canonical ? `<meta property="og:image" content="${esc(ogImage)}">\n<meta property="og:image:type" content="image/png">\n<meta property="og:image:width" content="1200">\n<meta property="og:image:height" content="630">` : null,
    canonical ? `<meta name="twitter:card" content="summary_large_image">\n<meta name="twitter:site" content="@gitbills">\n<meta name="twitter:creator" content="@Fitz_Doud">\n<meta name="twitter:title" content="${esc(title)}">${description ? `\n<meta name="twitter:description" content="${esc(description)}">` : ''}\n<meta name="twitter:image" content="${esc(ogImage)}">` : null,
  ].filter(Boolean).join('\n');
  const gateLink = gitBills ? '' : `${DOT}<a href="/gate">PR Gate</a>`;
  return keepCodeWhole(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(AGENTS_POLICY_CSP)}">
<meta name="referrer" content="no-referrer">
${head}
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${nav(gitBills)}</nav></header>
<main id="main" class="bill">
${main}
</main>
<footer class="foot"><p>${AGENTS_POLICY_PROTOCOL}${DOT}<a href="${AGENTS_POLICY_PAGE_PATH}">Policy reader</a>${DOT}<a href="${AGENTS_POLICY_PAGE_PATH}?format=json">The reader as JSON</a>${DOT}<a href="/radar">Radar</a>${DOT}<a href="/triage">Triage</a>${gateLink}</p></footer>
</body>
</html>`);
}

function inspectorSection(store, again) {
  return `<section aria-labelledby="policy-read-head">
<h2 id="policy-read-head">${again ? 'Read another repository' : 'Read a repository&#39;s policy'}</h2>
<form method="get" action="${AGENTS_POLICY_PAGE_PATH}" class="pr-form">
<label for="policy-repo">Public GitHub repository (owner/repo or its github.com address)</label>
<input class="pr-input" id="policy-repo" name="repo" type="text" required maxlength="200" placeholder="owner/repo" autocomplete="off" autocapitalize="off" spellcheck="false">
<button type="submit">Read its AGENTS.md</button>
</form>
<p class="small">A plain form: this page runs no script. GitBills reads ${code('AGENTS.md')}, or ${code('.github/AGENTS.md')} when there is none, from the default branch through ${code('raw.githubusercontent.com')}: at most ${AGENTS_POLICY_MAX_BYTES / 1024} KiB, nothing written, the answer kept ${minutes(store.ttlMs)}.</p>
</section>`;
}

function snippetSection(text, note) {
  return `<section aria-labelledby="policy-snippet-head">
<h2 id="policy-snippet-head">The section to paste</h2>
<p class="measure">${note}</p>
<pre class="bill-cmd" aria-label="AGENTS.md section"><code>${esc(text)}</code></pre>
<p class="small">Any level-2 or level-3 heading named ${esc(HEADING_WORDS)} works. Each line is optional: a directive left out keeps its default, and a line GitBills cannot read is ignored and listed, never guessed.</p>
</section>`;
}

const valuesWords = (d, gitBills = false) => {
  if (d.type === 'choice') {
    const vals = gitBills && d.key === 'commercial_vendor_prs' ? d.values.filter(v => v !== 'require_bond') : d.values;
    return vals.map(code).join(' | ');
  }
  return d.type === 'boolean'
    ? `${code('true')} | ${code('false')} (or ${code('yes')} | ${code('no')}, ${code('required')} | ${code('optional')})`
    : `${code(`${d.range.min}..${d.range.max}`)} or ${code('null')}`;
};
const directiveDesc = (d, gitBills = false) => (gitBills && d.key === 'commercial_vendor_prs'
  ? 'Pull requests that promote a commercial product, vendor SDK or provider listing: allow them, or require a maintainer vouch.'
  : d.description);

function directivesTable(rows, gitBills = false) {
  return `<div class="table-wrap"><table class="plain">
<caption>${AGENTS_POLICY_PROTOCOL}: the ${rows.length} directives</caption>
<thead><tr><th scope="col">Directive</th><th scope="col">Values</th><th scope="col">Default</th><th scope="col">What it does</th></tr></thead>
<tbody>
${rows.map(d => `<tr><th scope="row">${code(d.key)}</th><td>${valuesWords(d, gitBills)}</td><td>${code(formatValue(gitBills && d.key === 'commercial_vendor_prs' && d.default === 'require_bond' ? 'require_vouch' : d.default))}</td><td>${esc(directiveDesc(d, gitBills))}</td></tr>`).join('\n')}
</tbody>
</table></div>`;
}

function howSection() {
  return `<section aria-labelledby="policy-how-head">
<h2 id="policy-how-head">How GitBills reads the file</h2>
<ol class="list">
<li><strong>Only the section counts.</strong> Directives are read under a level-2 or level-3 heading named ${esc(HEADING_WORDS)}, in any case, up to the next heading of the same or a higher level.</li>
<li><strong>Examples stay examples.</strong> Fenced code blocks (${code('```')} or ${code('~~~')}) and HTML comments are skipped, so a sample section inside a code block, or a line commented out, never applies.</li>
<li><strong>Strict values.</strong> A value a directive does not take is ignored and listed as a warning, and the directive keeps its default. When a directive is given twice, its first valid value applies.</li>
<li><strong>The gitbills CLI's lines count too.</strong> The standalone gitbills CLI and Action write the same rules their own way: ${code('Max lines changed: 800')}, ${code('Tests: required for code changes')} and ${code('Preflight: ...')}. GitBills reads each as the directive it names. Its preflight and vouch lines set ${code('agents')} when no ${code('agents')} line does, and the rules only gitbills itself checks (files changed, protected paths, dependencies) are read without a warning.</li>
<li><strong>Prose is advice.</strong> Without a section, GitBills notes the rules the file states in prose (one PR at a time, an issue first, disclosing AI help, running the tests, no AI-generated pull requests) and suggests lines for them. It never enforces prose.</li>
<li><strong>Maintainers pass.</strong> Owners, members and collaborators pass every rule, unless the account is a bot.</li>
<li><strong>Read-only.</strong> The file comes from the default branch, never from a pull request, so a pull request cannot loosen the rules it is checked against. Nothing is written anywhere.</li>
</ol>
</section>`;
}

function statusesSection(gitBills = false) {
  const shown = gitBills ? AGENTS_POLICY_STATUSES.filter(s => s !== 'needs_bond') : AGENTS_POLICY_STATUSES;
  return `<section aria-labelledby="policy-status-head">
<h2 id="policy-status-head">What a check answers</h2>
<dl class="facts">
${shown.map(s => `<div><dt>${code(s)}</dt><dd>${esc(STATUS_INFO[s])}</dd></div>`).join('\n')}
</dl>
</section>`;
}

function renderLandingPage(p, {gitBills, store}) {
  const s = p.study;
  const main = `<article class="bill-card" aria-labelledby="policy-title">
<header class="bill-head">
<p class="eyebrow">${AGENTS_POLICY_PROTOCOL}${DOT}robots.txt for pull requests</p>
<h1 id="policy-title">Make AGENTS.md executable</h1>
<p class="lede">${s.agents_md} of the ${s.repos_profiled} busy open-source queues GitBills profiled already commit an ${code('AGENTS.md')}, and a bot that opens slop never reads the prose. Add one short section and GitBills reads it as policy for pull requests from agents: who may send them, how many at once, how large, and what each one must carry. Like ${code('robots.txt')}, the file states the rules; GitBills reads them and shows how a pull request measures up.</p>
</header>
${inspectorSection(store, false)}
${snippetSection(p.snippet.text, 'GitBills&#39; suggested starting point, six lines for the end of your AGENTS.md. Change any value; every directive and its range is below.')}
<section aria-labelledby="policy-directives-head">
<h2 id="policy-directives-head">The ${p.directives.length} directives</h2>
${directivesTable(p.directives, gitBills)}
</section>
${howSection()}
${statusesSection(gitBills)}
</article>`;
  return pageShell({
    title: 'AGENTS.md policy: robots.txt for pull requests',
    description: 'Add one short section to AGENTS.md and GitBills reads it as policy for pull requests from agents: who may send them, how many at once, how large, and what each one must carry.',
    canonical: p.canonical_url,
    origin: p.origin,
    gitBills,
    main,
  });
}

function hintsSection(policy) {
  if (!policy.inferred_hints.length) return '';
  const rows = policy.inferred_hints.map(h => {
    const line = Object.entries(HINT_INFO[h].suggests).map(([k, v]) => `${k}: ${formatValue(v)}`).join(', ');
    return `<tr><th scope="row">${code(h)}</th><td>${esc(HINT_INFO[h].text)}</td><td>${code(line)}</td></tr>`;
  }).join('\n');
  return `<section aria-labelledby="policy-hints-head">
<h2 id="policy-hints-head">Rules the prose states</h2>
<p class="measure">Advice only: GitBills never enforces prose. Each rule suggests a line for the section.</p>
<div class="table-wrap"><table class="plain">
<caption>Prose hints in ${esc(policy.path)}</caption>
<thead><tr><th scope="col">Hint</th><th scope="col">What the file asks</th><th scope="col">Suggested line</th></tr></thead>
<tbody>
${rows}
</tbody>
</table></div>
</section>`;
}

function warningsSection(policy) {
  if (!policy.parse_warnings.length) return '';
  const rows = policy.parse_warnings.map(w => `<tr><td class="num">${w.line === null ? '-' : w.line}</td><td>${w.key === null ? '-' : code(w.key)}</td>`
    + `<td>${w.value === null ? '-' : w.value === '' ? '(none)' : code(w.value)}</td><td>${esc(REASON_TEXT[w.reason])}</td></tr>`).join('\n');
  return `<section aria-labelledby="policy-warnings-head">
<h2 id="policy-warnings-head">Lines GitBills ignored</h2>
<p class="measure">GitBills ignored each of these lines: its directive keeps its default, or the first valid value an earlier line gave it. What the file wrote is shown as written.</p>
<div class="table-wrap"><table class="plain">
<caption>Warnings in ${esc(policy.path)}</caption>
<thead><tr><th scope="col" class="num">Line</th><th scope="col">Directive</th><th scope="col">Value</th><th scope="col">Why</th></tr></thead>
<tbody>
${rows}
</tbody>
</table></div>
</section>`;
}

function sampleSection(check, gitBills = false) {
  const pr = check.pr;
  const result = check.result;
  const shownStatus = gitBills && result.status === 'needs_bond' ? 'needs_vouch' : result.status;
  const list = result.violations.length
    ? `<ul class="list">\n${result.violations.map(v => {
      const st = gitBills && v.status === 'needs_bond' ? 'needs_vouch' : v.status;
      const msg = gitBills ? v.message.replace(/review bond/gi, 'maintainer vouch') : v.message;
      return `<li><span class="tag">${esc(v.severity)}</span> ${code(v.code)} (${code(st)}): ${esc(msg)}</li>`;
    }).join('\n')}\n</ul>`
    : '<p>It meets every rule of this policy.</p>';
  const noVouchTail = gitBills ? 'and has no vouch' : 'and has no vouch and no bond';
  return `<section aria-labelledby="policy-sample-head">
<h2 id="policy-sample-head">A drive-by pull request from an agent, checked</h2>
<p class="measure">An agent account (GitHub association ${code(pr.authorAssociation)}) with ${pr.openPrsByAuthor} open pull requests here sends ${commas(pr.diffLines)} changed lines of code without tests, names no issue, says nothing of agent work, ${noVouchTail}. Against this policy:</p>
<p class="receipt-verdict ${STATUS_TONES[shownStatus]}"><strong>${esc(shownStatus)}</strong> <span>${esc(STATUS_INFO[shownStatus])}</span></p>
${list}
</section>`;
}

const SNIPPET_NOTES = deepFreeze({
  explicit_section: 'Your section as GitBills reads it, in the canonical form, with the five suggested directives spelled out. Pasting it in place of the current one changes no rule.',
  inferred_prose: 'Built from the prose rules above, with GitBills&#39; suggested values for the rest. Read it over, then paste it into AGENTS.md.',
  prose_only: 'GitBills&#39; suggested starting point. Read it over, then paste it into AGENTS.md.',
  default: 'GitBills&#39; suggested starting point, for a new AGENTS.md at the root of the repository.',
});

function renderRepoPage(p, {gitBills, store}) {
  const policy = p.policy;
  const verdict = VERDICTS[policy.source];
  const ruleRows = AGENTS_POLICY_KEYS.map(k => {
    const rawVal = policy.rules[k];
    const shownVal = gitBills && k === 'commercial_vendor_prs' && rawVal === 'require_bond' ? 'require_vouch' : rawVal;
    return `<tr><th scope="row">${code(k)}</th><td>${code(formatValue(shownVal))}</td>`
      + `<td>${policy.explicit_keys.includes(k) ? code(policy.path) : 'default'}</td><td>${esc(DIRECTIVE_SUMMARY[k])}</td></tr>`;
  }).join('\n');
  const file = p.file.present
    ? `<a href="${esc(p.file.url)}" rel="noopener noreferrer">${code(p.file.path)}</a> on the default branch${p.file.truncated ? `${DOT}only its first ${AGENTS_POLICY_MAX_BYTES / 1024} KiB read` : ''}`
    : `none on the default branch (${code('AGENTS.md')} and ${code('.github/AGENTS.md')} tried)`;
  const main = `<article class="bill-card" aria-labelledby="policy-title">
<header class="bill-head">
<p class="eyebrow">GitBills agent policy${DOT}${AGENTS_POLICY_PROTOCOL}</p>
<h1 id="policy-title">${esc(p.repo)}</h1>
<p class="receipt-verdict ${verdict.tone}" id="policy-verdict"><strong>${esc(verdict.label)}</strong> <span>${esc(p.verdict.sentence)}</span></p>
</header>
<section aria-labelledby="policy-file-head">
<h2 id="policy-file-head">The file</h2>
<dl class="facts">
<div><dt>Repository</dt><dd><a href="${esc(p.github_url)}" rel="noopener noreferrer">github.com/${esc(p.repo)}</a></dd></div>
<div><dt>File</dt><dd>${file}</dd></div>
<div><dt>Read as</dt><dd>${code(policy.source)}: ${esc(SOURCE_INFO[policy.source])}</dd></div>
<div><dt>Read</dt><dd>${p.read.at ? esc(p.read.at) : 'just now'}${DOT}${plural(p.read.github_reads, 'read')} of ${code(p.read.host)}${DOT}kept ${minutes(store.ttlMs)}</dd></div>
<div><dt>Policy sha256</dt><dd>${code(policy.policy_sha256)}</dd></div>
</dl>
</section>
<section aria-labelledby="policy-rules-head">
<h2 id="policy-rules-head">The rules GitBills reads</h2>
<div class="table-wrap"><table class="plain">
<caption>${esc(p.repo)}: ${policy.explicit_keys.length} of ${AGENTS_POLICY_KEYS.length} directives set in the file</caption>
<thead><tr><th scope="col">Directive</th><th scope="col">Value</th><th scope="col">From</th><th scope="col">What it covers</th></tr></thead>
<tbody>
${ruleRows}
</tbody>
</table></div>
</section>
${hintsSection(policy)}${warningsSection(policy)}${sampleSection(p.sample_check, gitBills)}
${snippetSection(p.snippet.text, SNIPPET_NOTES[policy.source])}
${inspectorSection(store, true)}
<details>
<summary>The ${AGENTS_POLICY_KEYS.length} directives</summary>
${directivesTable(directiveRows(), gitBills)}
</details>
</article>`;
  return pageShell({
    title: `${p.repo}: agent policy`,
    description: `${p.verdict.label}: ${p.verdict.sentence}`,
    canonical: p.canonical_url,
    origin: p.origin,
    noindex: true,
    gitBills,
    main,
  });
}

// ------------------------------------------------------------------------------------------------ the answers
const REFUSALS = deepFreeze({
  invalid_query: {status: 400, heading: 'This policy link is not valid', message: QUERY_HELP},
  invalid_repo: {status: 400, heading: 'This repository name is not valid', message: REPO_HELP},
  github_rate_limited: {status: 429, heading: 'GitHub is limiting reads right now',
    message: 'GitHub is not serving more files to GitBills at the moment. GitBills keeps this answer a minute; try again then.'},
  github_fetch_failed: {status: 502, heading: 'GitHub did not answer',
    message: 'GitHub did not answer with the file. GitBills keeps this answer a minute; try again then.'},
});
const limitedHelp = store => `GitBills reads at most ${store.ipPerMinute} repositories a minute for one address and ${store.globalPerMinute} for everyone, so that GitHub keeps answering. A repository read in the last ${minutes(store.ttlMs)} answers at once.`;
const limitedBody = (store, wait) => ({error: 'rate_limited', message: limitedHelp(store), retry_after_ms: wait});

function refusalPage({heading, message, repo, gitBills}) {
  const links = repo
    ? `<a class="btn primary" href="${esc(`${AGENTS_POLICY_PAGE_PATH}/${repo}`)}">Try ${esc(repo)} again</a> <a class="btn" href="https://github.com/${esc(repo)}" rel="noopener noreferrer">Open on GitHub</a>`
    : `<a class="btn primary" href="${AGENTS_POLICY_PAGE_PATH}">Open the policy reader</a> <a class="btn" href="/radar">Open the radar</a>`;
  const main = `<article class="bill-card" aria-labelledby="policy-refusal-title">
<header class="bill-head">
<p class="eyebrow">GitBills agent policy${repo ? `${DOT}${esc(repo)}` : ''}</p>
<h1 id="policy-refusal-title">${esc(heading)}</h1>
<p class="lede">${esc(message)}</p>
</header>
<p class="cta">${links}</p>
</article>`;
  return pageShell({title: heading, noindex: true, gitBills, main});
}

function refusalAnswer(codeName, {json, gitBills, repo = null, retryAfterMs = null}) {
  const r = REFUSALS[codeName];
  const wait = r.status === 429 ? Math.max(1000, retryAfterMs ?? AGENTS_POLICY_RETRY_MS) : null;
  const headers = {...(json ? AGENTS_POLICY_JSON_HEADERS : AGENTS_POLICY_HEADERS), 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex',
    ...(wait ? {'Retry-After': String(Math.ceil(wait / 1000))} : {})};
  const error = {code: codeName, message: r.message};
  const body = json ? safeJson({error: codeName, message: r.message, ...(wait ? {retry_after_ms: wait} : {})}) : refusalPage({heading: r.heading, message: r.message, repo, gitBills});
  return {status: r.status, headers, body, payload: null, error};
}

function limitedAnswer(store, wait, {json, gitBills}) {
  const headers = {...(json ? AGENTS_POLICY_JSON_HEADERS : AGENTS_POLICY_HEADERS), 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex', 'Retry-After': String(Math.ceil(wait / 1000))};
  const data = limitedBody(store, wait);
  const body = json ? safeJson(data) : refusalPage({heading: 'Too many policy reads right now', message: `${data.message} Try again in ${plural(Math.ceil(wait / 1000), 'second')}.`, gitBills});
  return {status: 429, headers, body, payload: null, error: {code: data.error, message: data.message}};
}

// One repository's outcome, as the cache keeps it: the parsed policy (never the file's text), or a refusal's code.
// readDoc: (owner, repo) => fetchDefaultBranchAgentsMd's answer for the default branch.
async function readRepoPolicy(repo, readDoc) {
  const [owner, name] = repo.split('/');
  const read = await readDoc(owner, name);
  if (read.state === 'found') return {kind: 'policy', policy: parseAgentsMdPolicy(read.text, {path: read.path, truncated: read.truncated}), path: read.path, requests: read.requests};
  if (read.state === 'absent') return {kind: 'policy', policy: parseAgentsMdPolicy(null), path: null, requests: read.requests};
  return {kind: 'refused', code: read.state === 'limited' ? 'github_rate_limited' : 'github_fetch_failed', requests: read.requests};
}

/**
 * GET /policy (repoParam null: the reader, or with ?repo= the repository it names) and GET /policy/<owner>/<repo>
 * (repoParam 'owner/repo'), as HTML, or as JSON with ?format=json or format: 'json' (the API routes). Options: origin,
 * isGitBillsHost, cache (createAgentsPolicyCache's; a shared one by default), fetchImpl, clientIpKey (the address the
 * budgets count, as lib/ipkey.mjs cuts it), format. Returns {status, headers, body, payload}; a refusal has payload null
 * and error {code, message}. A fresh outcome answers with no budget spent and no read.
 */
export async function createAgentsPolicyResponse({repoParam = null, query, origin = GITBILLS_SITE, isGitBillsHost = true, cache, fetchImpl = globalThis.fetch,
  clientIpKey = 'local', format = 'html'} = {}) {
  const gitBills = isGitBillsHost === true;
  const store = cache === undefined || cache === null ? defaultCache() : cache;
  if (!isPolicyCache(store)) throw new TypeError('cache must come from createAgentsPolicyCache');
  if (typeof fetchImpl !== 'function') throw new TypeError('fetchImpl must be a function');
  const site = siteOrigin(origin, gitBills);
  const fallback = format === 'json' ? 'json' : 'html';
  const q = parsePolicyQuery(query);
  if (!q) return refusalAnswer('invalid_query', {json: fallback === 'json' || asksForJson(query), gitBills});
  const json = (q.format ?? fallback) === 'json';
  const view = {json, gitBills};
  const onRepoPath = repoParam !== null && repoParam !== undefined;
  if (onRepoPath && q.repo !== null) return refusalAnswer('invalid_query', view);
  const repo = onRepoPath ? (repoOk(repoParam) ? repoParam : null) : q.repo === null ? null : formRepo(q.repo);
  if ((onRepoPath || q.repo !== null) && !repo) return refusalAnswer('invalid_repo', view);
  if (!repo) {
    const payload = landingPayload(site, store);
    if (json) return {status: 200, headers: AGENTS_POLICY_JSON_HEADERS, body: safeJson(payload), payload};
    return {status: 200, headers: AGENTS_POLICY_HEADERS, body: renderLandingPage(payload, {gitBills, store}), payload};
  }
  const key = repo.toLowerCase();
  let entry = store.peek(key);
  if (!entry) {
    const admitted = store.admit(typeof clientIpKey === 'string' && clientIpKey.length >= 1 && clientIpKey.length <= 100 ? clientIpKey : 'unknown');
    if (!admitted.admitted) return limitedAnswer(store, admitted.retry_after_ms, view);
    entry = store.begin(key, () => readRepoPolicy(repo, (owner, name) => fetchDefaultBranchAgentsMd(owner, name, 'HEAD', {fetchImpl})));
  }
  const outcome = await entry.promise;
  if (outcome.kind !== 'policy') {
    const left = entry.settled ? entry.keepMs - (store.clock() - entry.at) : store.retryMs;
    return refusalAnswer(outcome.code, {...view, repo, retryAfterMs: left});
  }
  const payload = repoPayload(repo, outcome, entry, site, store);
  const headers = {...(json ? AGENTS_POLICY_JSON_HEADERS : AGENTS_POLICY_HEADERS), 'X-Robots-Tag': 'noindex'};
  return {status: 200, headers, body: json ? safeJson(payload) : renderRepoPage(payload, {gitBills, store}), payload};
}

// ------------------------------------------------------------------------------------------------ the shield
export const POLICY_BADGE_PREFIX = '/badge/policy/';
// The triage and standing shields' policy: an image that runs nothing and loads nothing.
export const AGENTS_POLICY_BADGE_HEADERS = Object.freeze({
  'Content-Type': 'image/svg+xml; charset=utf-8',
  'Content-Security-Policy': "default-src 'none'; style-src 'none'; sandbox",
  'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'public, max-age=300',
});
// A shield GitHub did not answer for, kept a minute rather than five.
const BADGE_RETRY_CACHE = 'public, max-age=60';
// What the shield says, by status: fixed words on Tailwind's 700 shades (white text 5.0:1 or more), the label on slate 800.
export const AGENTS_POLICY_BADGE_STATES = deepFreeze({
  enforced: {text: 'AGENTS.md enforced', color: '#047857'},
  active: {text: 'AGENTS.md active', color: '#047857'},
  live_queue: {text: 'live PR queue', color: '#1d4ed8'},
  invalid: {text: 'invalid repo', color: '#4b5563'},
});
const BADGE_LABEL = 'GitBills';
const BADGE_LABEL_COLOR = '#1e293b';
// The width of a line of 11px Verdana, near enough for a badge (wide letters count more), as the triage shield's.
const badgeTextWidth = s => Math.ceil([...s].reduce((w, ch) => w + (/[mwMW@%]/.test(ch) ? 10 : /[A-Z0-9#]/.test(ch) ? 7.5 : /[il.,:;'|! ]/.test(ch) ? 3.6 : 6.4), 0));
function badgeSvg(state) {
  const lw = badgeTextWidth(BADGE_LABEL) + 12, rw = badgeTextWidth(state.text) + 12, w = lw + rw;
  const words = esc(`${BADGE_LABEL}: ${state.text}`);
  const text = (x, s) => `<text x="${x}" y="14" fill="#ffffff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">${esc(s)}</text>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" viewBox="0 0 ${w} 20" role="img" aria-label="${words}">`
    + `<title>${words}</title>`
    + `<rect width="${lw}" height="20" fill="${BADGE_LABEL_COLOR}" shape-rendering="crispEdges"/>`
    + `<rect x="${lw}" width="${rw}" height="20" fill="${state.color}" shape-rendering="crispEdges"/>`
    + `${text(lw / 2, BADGE_LABEL)}${text(lw + rw / 2, state.text)}</svg>\n`;
}
// Each status's shield, drawn once: nothing a request gives ever reaches one.
const BADGE_SVGS = Object.freeze(Object.fromEntries(Object.entries(AGENTS_POLICY_BADGE_STATES).map(([status, state]) => [status, badgeSvg(state)])));

/**
 * The shield's SVG for a status (a key of AGENTS_POLICY_BADGE_STATES: enforced, active, live_queue or invalid; anything
 * else is live_queue): <svg>, <title>, <rect> and <text> only, fixed words, every attribute a constant or a number.
 */
export function renderAgentsPolicyBadgeSvg(options = {}) {
  const status = plain(options) ? own(options, 'status', 'live_queue') : 'live_queue';
  return typeof status === 'string' && Object.hasOwn(BADGE_SVGS, status) ? BADGE_SVGS[status] : BADGE_SVGS.live_queue;
}

/**
 * GET /badge/policy/<owner>/<repo>.svg: {owner, repo} as the path names them (no decoding: a GitHub name needs none), or
 * null for any other path (a third segment, an empty one, an encoded character, . or .., a name GitHub would refuse).
 */
export function matchAgentsPolicyBadgePath(pathname) {
  if (typeof pathname !== 'string' || pathname.length > 200 || !pathname.startsWith(POLICY_BADGE_PREFIX) || !pathname.endsWith('.svg')) return null;
  const parts = pathname.slice(POLICY_BADGE_PREFIX.length, -'.svg'.length).split('/');
  if (parts.length !== 2) return null;
  const [owner, repo] = parts;
  return repoOk(`${owner}/${repo}`) ? {owner, repo} : null;
}

// What the shield says of a repository's policy: the source GitBills reads it from, never the rules themselves.
const badgeStatusOf = policy => (policy?.present !== true ? 'live_queue' : policy.source === 'explicit_section' ? 'enforced' : 'active');
const badgeAnswer = (status, badge, headers) => ({status, headers, body: BADGE_SVGS[badge]});
// A file reader's answer as the cache may keep it, whatever the reader gave back: a file only at one of the two paths.
function sanedDoc(doc) {
  const requests = plain(doc) && Number.isSafeInteger(doc.requests) && doc.requests >= 0 ? doc.requests : 0;
  const state = plain(doc) ? doc.state : null;
  if (state === 'found' && typeof doc.text === 'string' && AGENTS_POLICY_FILE_PATHS.includes(doc.path)) {
    return {state, path: doc.path, text: doc.text, truncated: doc.truncated === true, requests};
  }
  if (state === 'absent') return {state, requests};
  return {state: state === 'limited' ? 'limited' : 'unavailable', requests};
}

/**
 * GET /badge/policy/<owner>/<repo>.svg on the network: {status, headers, body}.
 *   repoInput  'owner/repo', or matchAgentsPolicyBadgePath's {owner, repo}; anything the policy routes would refuse is the
 *              400 `invalid repo` shield, no-store, with no read.
 *   cache      createAgentsPolicyCache's (a shared one by default): the policy routes' own outcomes.
 *   fetchDoc   (owner, repo, 'HEAD') => fetchDefaultBranchAgentsMd's answer (the default); what it throws or gives back
 *              that is not such an answer is GitHub not answering.
 *   admit      called once before a read starts ({invalid: false}) and before a 400 ({invalid: true}): the caller's
 *              budgets. A PilotError with status 429 it throws is a 429 `live PR queue` shield (no-store, Retry-After);
 *              anything else it throws is thrown.
 * Answers 200 (AGENTS_POLICY_BADGE_HEADERS, kept 5 minutes): `AGENTS.md enforced`, `AGENTS.md active` or `live PR queue`
 * (no file); GitHub's limit or a failure is `live PR queue` kept a minute. A fresh outcome answers with no read and no
 * budget spent.
 */
export async function createAgentsPolicyBadgeResponse(repoInput, {cache, fetchDoc = fetchDefaultBranchAgentsMd, admit = () => {}} = {}) {
  const limited = error => {
    if (!(error instanceof PilotError) || error.status !== 429) throw error;
    const wait = Math.max(1000, Number.isSafeInteger(error.extra?.retry_after_ms) ? error.extra.retry_after_ms : AGENTS_POLICY_RETRY_MS);
    return badgeAnswer(429, 'live_queue', {...AGENTS_POLICY_BADGE_HEADERS, 'Cache-Control': 'no-store', 'Retry-After': String(Math.ceil(wait / 1000))});
  };
  const owner = plain(repoInput) ? own(repoInput, 'owner', null) : null;
  const name = plain(repoInput) ? own(repoInput, 'repo', null) : null;
  const repo = typeof repoInput === 'string' ? repoInput : typeof owner === 'string' && typeof name === 'string' ? `${owner}/${name}` : null;
  if (!repoOk(repo)) {
    try { admit({invalid: true}); } catch (error) { return limited(error); }
    return badgeAnswer(400, 'invalid', {...AGENTS_POLICY_BADGE_HEADERS, 'Cache-Control': 'no-store'});
  }
  const store = cache === undefined || cache === null ? defaultCache() : cache;
  if (!isPolicyCache(store)) throw new TypeError('cache must come from createAgentsPolicyCache');
  if (typeof fetchDoc !== 'function') throw new TypeError('fetchDoc must be a function');
  const key = repo.toLowerCase();
  let entry = store.peek(key);
  if (!entry) {
    try { admit({invalid: false}); } catch (error) { return limited(error); }
    const readDoc = async (o, n) => {
      try { return sanedDoc(await fetchDoc(o, n, 'HEAD')); } catch { return sanedDoc(null); }
    };
    entry = store.begin(key, () => readRepoPolicy(repo, readDoc));
  }
  let outcome = null;
  try { outcome = await entry.promise; } catch { outcome = null; }
  if (outcome?.kind !== 'policy') return badgeAnswer(200, 'live_queue', {...AGENTS_POLICY_BADGE_HEADERS, 'Cache-Control': BADGE_RETRY_CACHE});
  return badgeAnswer(200, badgeStatusOf(outcome.policy), AGENTS_POLICY_BADGE_HEADERS);
}

/**
 * A repository's policy shield as one line of README Markdown: the shield, linked to the repository's live queue on the
 * site (https://gitbills.com/owner/repo, or https://valun.tech/gitbills/owner/repo). repo: owner/repo (anything else is a
 * TypeError); origin: the site's (an origin it cannot take is gitbills.com).
 */
export function policyBadgeMarkdown(repo, origin = GITBILLS_SITE) {
  if (!repoOk(repo)) throw new TypeError('repo must be owner/repo');
  const site = siteOrigin(origin, true);
  const queue = site === VALUN_SITE ? `${site}/gitbills/${repo}` : `${site}/${repo}`;
  return `[![PR Policy: GitBills](${site}${POLICY_BADGE_PREFIX}${repo}.svg)](${queue})`;
}
