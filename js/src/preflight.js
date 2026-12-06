/**
 * Contributor and coding-agent pre-flight (valun-preflight/1, Wave 77): the checks a pull request meets on GitBills,
 * run on the contributor's own machine before the pull request is opened. Browser-safe: no Node built-in, no
 * dependency, no network. Reading git and files is left to cli.js (and cli.py), as gh.js leaves it for `gate doctor`.
 *
 * evaluatePrPreflight({diff, title, body, repo, prNumber, knownAiConfigRoots, origin, allowEmpty}) puts one unified diff
 * (at most 262,144 UTF-8 bytes) through the local Diff X-Ray (checkDiffLocal: the 14 static security rules, the diff
 * audit's secret, Trojan Source bidi, path and hunk checks) and Layer 1 anti-slop (evaluatePrSlopGate,
 * valun-slop-gate/2, with the AI-config roots the base branch already tracks, so maintenance of them is no slop), and
 * answers one deterministic report:
 *   - verdict: blocked_security (a critical or high security signal, a confirmed secret, a Trojan Source bidi
 *     character, an unsafe path or a symlink), else blocked_slop (Layer 1 scores slop), else review_recommended (any
 *     finding above `info`), else ready; empty_diff for a blank diff when allowEmpty. ok is false exactly when blocked.
 *   - a secret pattern of the audit counts only where Layer 1's boundary-aware key pattern confirms it on an added
 *     line, and not as an obvious fake key in a test or fixture file (as the server's triage counts it): a kebab-case
 *     word such as `risk-...` is no OpenAI key. Unconfirmed ones are listed at `info`. So are a code-sink rule inside a
 *     test file (W74-D3), a skipIf / skipUnless / skipif that takes a condition (Layer 1's W74-T5 reading: platform or
 *     version gating), and an AI-tool-only change under roots the base branch tracks; none of them blocks.
 *   - risk_score: the security and audit findings at 35 (critical), 25 (high) and 10 (medium) points, capped at 100,
 *     graded as the 14-rule scan grades (A 0, B to 20, C to 45, D to 74, F above).
 *   - signals [{source, rule, severity, line, path, remediation}]: critical first, then high, medium, low and info;
 *     security before audit before slop; at most 64. line is a line of the new file (or null); every path is the
 *     Diff X-Ray's display text (hidden characters as [U+XXXX], key shapes redacted).
 *   - diff_sha256: SHA-256 of the diff's UTF-8 with each CRLF read as LF ('' for an empty diff); slop_gate_sha256: Layer
 *     1's gate_sha256; urls: the "replace hub with bills" pages, https://gitbills.com/<owner>/<repo>[/pull/<n>];
 *     markdown_receipt: two lines for a pull request description, every value from the diff in a code span, no HTML.
 * formatPreflightTerminal(report) and renderClaudePreflightRule({version, repo}) render it and the CLAUDE.md / AGENTS.md
 * rule. Python's valun.preflight gives the same report, byte for byte once written as JSON, and the same texts.
 *
 * This file is plain ASCII.
 */
import {sha256} from './engine_common.js';
import {utf8} from './bytes.js';
import {checkDiffLocal} from './security_scan.js';
import {cleanGateOrigin, evaluatePrSlopGate} from './slop_gate.js';
import {triageDisplayText} from './triage.js';

export const PREFLIGHT_PROTOCOL = 'valun-preflight/1';
export const PREFLIGHT_DEFAULT_ORIGIN = 'https://gitbills.com';
export const PREFLIGHT_NPM_PACKAGE = '@fitzdoud/valun';
export const PREFLIGHT_MAX_DIFF_BYTES = 262_144;
export const PREFLIGHT_MAX_TITLE_CHARS = 1000;
export const PREFLIGHT_MAX_BODY_CHARS = 65_536;
export const PREFLIGHT_MAX_PR_NUMBER = 9_999_999;
export const PREFLIGHT_MAX_SIGNALS = 64;
export const PREFLIGHT_MAX_KNOWN_ROOTS = 256;
export const PREFLIGHT_MAX_KNOWN_ROOT_CHARS = 256;
/** The verdicts, from the best to the worst; empty_diff only with allowEmpty. */
export const PREFLIGHT_VERDICTS = Object.freeze(['ready', 'review_recommended', 'blocked_slop', 'blocked_security', 'empty_diff']);
export const PREFLIGHT_SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);

export class PreflightError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PreflightError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new PreflightError(code, message);
}

// ---------------------------------------------------------------------------------------------------------------------
// What each finding means and how to fix it.
const SEV_RANK = Object.freeze({critical: 0, high: 1, medium: 2, low: 3, info: 4});
const SOURCE_RANK = Object.freeze({security: 0, audit: 1, slop: 2});
const POINTS = Object.freeze({critical: 35, high: 25, medium: 10, low: 0, info: 0});
// Layer 1's reasons with their points (slop_gate.js addReason): 90 or more is critical, 50 or more (slop on its own)
// high, 30 or more medium, less low.
const SLOP_REASONS = Object.freeze({
  empty_or_unparseable_diff: [80, 'Check a real unified diff (git diff output): Layer 1 found no file change it can read in this one.'],
  diff_truncated_at_scan_cap: [20, 'Split the change into smaller pull requests so that every line is read.'],
  homoglyph_or_invisible_path_obfuscation: [80, 'Rename the file in plain ASCII: lookalike letters or invisible characters in a path hide what it is.'],
  ai_scratch_or_solution_artifact: [75, 'Leave AI scratch and agent files (CLAUDE.md, .cursor/, .aider*, solution.md, stray .patch files) out of the commit; list them in .git/info/exclude.'],
  autonomous_spam_agent_signature: [65, 'Remove the autonomous-agent signature from the title and body; say what changed and why.'],
  bounty_payout_wallet_spam: [65, 'Remove payout, wallet and bounty-claim lines from the title and body.'],
  escaped_newline_bot_template: [65, 'Rewrite the body as plain Markdown: it reads as a bot template with escaped newlines.'],
  leaked_llm_refusal_or_placeholder: [85, 'Delete the leaked model refusal or placeholder text, and finish the change.'],
  leaked_llm_tool_call_stub: [85, 'Delete the files that hold only an unexecuted tool call (read_file, write_file, run_terminal_cmd).'],
  gitignore_ai_tool_bounty_spam: [75, 'Keep AI-tool ignore lines out of a fix: use .git/info/exclude, or send them as a chore pull request of their own.'],
  config_only_claiming_code_fix: [70, 'Only config or ignore files change here: drop the fix claim from the title and body, or include the code change.'],
  unexplained_config_ignore_driveby: [60, 'Explain the config or ignore change in the pull request body, or leave it out.'],
  docs_only_claiming_code_bounty: [65, 'Docs alone fix no code issue: include the code and test change, or title the pull request as docs.'],
  cosmetic_or_comment_only_bugfix_claim: [60, 'Comments, renames and whitespace fix no bug: make the real code change, with a test.'],
  trivial_comment_typo_farming: [55, 'Fold small comment or typo edits into a meaningful change instead of a pull request of their own.'],
  lockfile_or_generated_only_bloat: [65, 'Lockfile or generated changes alone fix no issue: include the source change, or title it chore(deps).'],
  test_skip_or_only_introduced: [70, 'Remove the added skip or only marker, and fix the test instead of silencing it.'],
  test_assertion_deletion_sabotage: [70, 'Restore the deleted assertions: weakening a test is no fix.'],
  tautology_only_test_assertions: [70, 'Replace the always-true assertions (assert True, 1 == 1) with checks of real behavior.'],
  unsolicited_dependency_in_zero_dep_repo: [65, 'This repository takes no runtime dependency: use the standard library, or ask the maintainers first.'],
  hallucinated_codebase_path_or_framework: [65, 'Check that every new path, import and claim matches this codebase; remove invented frameworks, files and CVSS scores.'],
  generic_llm_pr_boilerplate: [35, 'Replace the generic AI pull request text with what changed, why, and how it was tested.'],
  secret_credential_in_diff: [90, 'Remove the key from the change, rotate it now, and load it from the environment or a secret store.'],
  trojan_source_bidi_in_diff: [90, 'Delete the hidden bidirectional control characters (Trojan Source): they make code read differently than it runs.'],
});
const SLOP_OTHER = [50, 'Fix this Layer 1 finding before opening the pull request.'];
const slopSeverity = points => (points >= 90 ? 'critical' : points >= 50 ? 'high' : points >= 30 ? 'medium' : 'low');

const REGENERATE = 'Regenerate the diff with git diff: this part of it cannot be read as a unified diff.';
const SUBMODULE = 'Explain the submodule change in the pull request body: reviewers must check the commit it points to.';
const AUDIT_FINDINGS = Object.freeze({
  trojan_source_bidi: ['critical', 'Delete the hidden bidirectional control characters (Trojan Source): they make code read differently than it runs.'],
  unsafe_path: ['high', 'Keep every path inside the repository: no absolute path, .. segment, .git folder or control character.'],
  symlink_mode: ['high', 'Commit the file itself instead of a symbolic link, which can point outside the repository.'],
  focused_or_skipped_test_added: ['medium', 'Remove the added .only or skip marker so that the whole suite runs.'],
  ai_tool_artifact_only: ['medium', 'Only AI-tool files change here: leave them out, or explain why the repository needs them.'],
  submodule_mode: ['medium', SUBMODULE],
  submodule_diff: ['medium', SUBMODULE],
  truncated_diff: ['medium', 'Split the change into smaller pull requests so that every line is checked.'],
  binary_diff: ['low', 'Say what each binary file is and how it was made: reviewers cannot read it.'],
  hunk_count_mismatch: ['low', 'Regenerate the diff with git diff: a hunk holds more or fewer lines than its header says.'],
  malformed_hunk: ['low', REGENERATE],
  malformed_hunk_line: ['low', REGENERATE],
  malformed_file_header: ['low', REGENERATE],
  malformed_file_path: ['low', REGENERATE],
  malformed_diff: ['low', REGENERATE],
  missing_file_header: ['low', REGENERATE],
  change_outside_hunk: ['low', REGENERATE],
  additional_problems_omitted: ['low', 'More diff problems were found than are listed: regenerate the diff with git diff.'],
});
const AUDIT_OTHER = ['low', 'Check this part of the diff by hand.'];
// ai_tool_artifact_only when every changed path lies under an AI-config root the base branch already tracks.
const AI_CONFIG_MAINTENANCE = ['info', 'Only AI config the base branch already tracks changes here: maintenance, not slop.'];
// focused_or_skipped_test_added for a line whose only skip takes a condition: skipIf, skipUnless and skipif gate a test by
// platform or version unless the condition is a literal True or 1 (Layer 1's W74-T5 reading, slop_gate.js).
const UNCONDITIONAL_FOCUS_RE = /\.\s*only\s*\(|\b(?:it|test|describe)\s*\.\s*skip\s*\(|@\s*(?:unittest\s*\.\s*skip|pytest\s*\.\s*mark\s*\.\s*skip)\b/;
const CONDITIONAL_SKIP_RE = /(?:skipif|skipIf|skipUnless)[ \t]*\((?![ \t]*(?:True|1)[ \t]*[,)])/;
const CONDITIONAL_SKIP = ['info', 'A conditional skip (skipIf, skipUnless or skipif) gates a test by platform or version: listed, not counted.'];
const SENSITIVE_PATH = ['low', 'Call this file out in the pull request body: reviewers check CI, build, dependency and key files by hand.'];
const SECRET_CONFIRMED = ['critical', 'Remove the key from the change, rotate it now, and load it from the environment or a secret store.'];
const SECRET_UNCONFIRMED = ['info', 'Read as a test fixture or part of a word, so not counted: make sure it is no real key.'];
const riskGrade = score => (score === 0 ? 'A' : score <= 20 ? 'B' : score <= 45 ? 'C' : score <= 74 ? 'D' : 'F');

// ---------------------------------------------------------------------------------------------------------------------
// Arguments.
const OPTION_KEYS = new Set(['diff', 'title', 'body', 'repo', 'prNumber', 'knownAiConfigRoots', 'origin', 'allowEmpty']);
const RULE_KEYS = new Set(['version', 'repo']);
const LONE_SURROGATE_RE = /[\ud800-\udbff](?![\udc00-\udfff])|(?:^|[^\ud800-\udbff])[\udc00-\udfff]/;
const OWNER_RE = /^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,38}$/;
const NAME_RE = /^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,99}$/;
const REPO_URL_RE = /^https:\/\/(?:github\.com|gitbills\.com)\/([^/?#]+)\/([^/?#]+?)(?:\.git)?\/?$/i;
const REPO_ERROR = 'repo must be OWNER/REPO (or https://github.com/OWNER/REPO): ASCII letters, digits, ., _ and -, neither part starting with - nor being . or ..';
const ROOT_RE = /^[\x20-\x7e]+$/;
const VERSION_RE = /^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:-[0-9A-Za-z][0-9A-Za-z.-]{0,39})?$/;
// An origin both runtimes read alike: https and a lowercase DNS name whose last label starts with a letter (no IPv4
// reading, no IDNA), or http on loopback; a port only when it is not the scheme's default.
const ORIGIN_RE = /^(https):\/\/((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?)(?::([1-9][0-9]{0,4}))?$|^(http):\/\/(localhost|127\.0\.0\.1|\[::1\])(?::([1-9][0-9]{0,4}))?$/;
const asciiLower = s => s.replace(/[A-Z]+/g, m => m.toLowerCase());
// What String.prototype.trim removes is the blank test; the 262,144-byte cap is on UTF-8.
const utf8Length = s => (s.length > PREFLIGHT_MAX_DIFF_BYTES ? PREFLIGHT_MAX_DIFF_BYTES + 1 : utf8(s).length);

/** owner/repo, ASCII-lowercased (https://github.com/OWNER/REPO[.git] and https://gitbills.com/OWNER/REPO too); null for none. */
export function cleanPreflightRepo(repo) {
  if (repo === undefined || repo === null) return null;
  if (typeof repo !== 'string') fail('invalid_repo', REPO_ERROR);
  let s = repo.replace(/^[ \t]+|[ \t]+$/g, '');
  const url = REPO_URL_RE.exec(s);
  if (url) s = `${url[1]}/${url[2]}`;
  const parts = s.split('/');
  if (parts.length !== 2 || !OWNER_RE.test(parts[0]) || !NAME_RE.test(parts[1]) || parts.some(p => p === '.' || p === '..')) {
    fail('invalid_repo', REPO_ERROR);
  }
  return asciiLower(s);
}

/** The origin the receipt URLs use: `origin` when it is a clean https origin (http on loopback), else https://gitbills.com. */
export function cleanPreflightOrigin(origin) {
  if (typeof origin !== 'string') return PREFLIGHT_DEFAULT_ORIGIN;
  const candidate = asciiLower(origin.replace(/^[ \t]+|[ \t]+$/g, '')).replace(/\/+$/, '');
  const m = candidate.length <= 253 ? ORIGIN_RE.exec(candidate) : null;
  if (!m) return PREFLIGHT_DEFAULT_ORIGIN;
  const host = m[2] ?? m[5];
  const port = m[3] ?? m[6];
  if (port !== undefined && (Number(port) > 65_535 || port === (m[1] ? '443' : '80'))) return PREFLIGHT_DEFAULT_ORIGIN;
  if (/(?:^|\.)xn--/.test(host)) return PREFLIGHT_DEFAULT_ORIGIN;
  return cleanGateOrigin(candidate) === candidate ? candidate : PREFLIGHT_DEFAULT_ORIGIN;
}

function cleanPrNumber(value) {
  if (value === undefined || value === null) return null;
  if (!Number.isSafeInteger(value) || value < 1 || value > PREFLIGHT_MAX_PR_NUMBER) {
    fail('invalid_pr_number', `prNumber must be a whole number from 1 to ${PREFLIGHT_MAX_PR_NUMBER}.`);
  }
  return value;
}

// Each root names a file or a folder the base branch tracks: both the path and the path with `/` reach the gate.
function cleanKnownRoots(value) {
  if (value === undefined || value === null) return [];
  const message = `knownAiConfigRoots must be an array of at most ${PREFLIGHT_MAX_KNOWN_ROOTS} paths, each 1 to `
    + `${PREFLIGHT_MAX_KNOWN_ROOT_CHARS} printable ASCII characters.`;
  if (!Array.isArray(value) || value.length > PREFLIGHT_MAX_KNOWN_ROOTS) fail('invalid_field', message);
  const out = [];
  for (const root of value) {
    if (typeof root !== 'string' || root.length > PREFLIGHT_MAX_KNOWN_ROOT_CHARS || !ROOT_RE.test(root)) fail('invalid_field', message);
    const base = root.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (base && !out.includes(base)) out.push(base, `${base}/`);
  }
  return out;
}

function readText(name, value, max) {
  const text = value === undefined || value === null ? '' : value;
  if (typeof text !== 'string' || text.length > max) fail('invalid_field', `${name} must be a string of at most ${max} characters.`);
  return text;
}

// ---------------------------------------------------------------------------------------------------------------------
// Secret confirmation (the server's gitbills-triage.mjs diffExtras, rule for rule): an audit rule counts when its
// boundary-aware pattern matches an added line, and not as an obvious fake key in a test or fixture file (W74-T6).
const SECRET_CONFIRM_RES = Object.freeze({
  aws_access_key: /(?:^|[^A-Za-z0-9_])AKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}(?![0-9A-Z])/g,
  github_token: /(?:^|[^A-Za-z0-9_])gh[pousr]_[A-Za-z0-9_]{20,}/g,
  github_pat: /(?:^|[^A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}/g,
  anthropic_api_key: /(?:^|[^A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}/g,
  openai_api_key: /(?:^|[^A-Za-z0-9_-])sk-(?:proj-)?[A-Za-z0-9_-]{20,}/g,
  stripe_live_key: /(?:^|[^A-Za-z0-9_])[rs]k_live_[A-Za-z0-9_]{16,}/g,
  private_key: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
});
const FAKE_SECRET_HINT_RE = /test|fake|dummy|example|sample|placeholder|mock|xxxx|0000|not-?real|invalid|redacted|change-?me|your[-_]/i;
const SECRET_PREFIX_RE = /^(?:sk-ant-|sk-proj-|sk-|gh[pousr]_|github_pat_|[rs]k_live_|vp[aoe]_|AKIA)/i;
const TEST_SEGMENTS = new Set(['test', 'tests', '__tests__', 'spec', 'specs']);
const HUNK_RE = /^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@/;

const isFixturePath = p => {
  const low = asciiLower(p ?? '');
  const parts = low.split('/');
  return parts.some(seg => TEST_SEGMENTS.has(seg)) || /(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_)/.test(parts.at(-1)) || low.includes('fixture');
};
const looksLikeFixtureSecret = tok => {
  const core = tok.replace(/^[^A-Za-z0-9]+/, '').replace(SECRET_PREFIX_RE, '');
  const words = core.split(/[-_]/);
  return FAKE_SECRET_HINT_RE.test(core) || (words.length >= 2 && words.every(w => /^[a-z]+$/.test(w)));
};
const headerPath = raw => {
  let s = raw.split('\t', 1)[0];
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) s = s.slice(1, -1);
  if (s === '/dev/null') return null;
  return s.replace(/^[ab]\//, '') || null;
};

function confirmSecretRules(diff, auditRules) {
  const wanted = auditRules.filter(r => Object.hasOwn(SECRET_CONFIRM_RES, r));
  const confirmed = new Set();
  const rows = wanted.length ? diff.split('\n') : [];
  let path = null, inHunk = false, oldRem = 0, newRem = 0;
  for (let i = 0; i < rows.length && confirmed.size < wanted.length; i++) {
    const line = rows[i].endsWith('\r') ? rows[i].slice(0, -1) : rows[i];
    if (line.startsWith('diff --git ')) {
      const rest = line.slice(11);
      const quoted = rest.lastIndexOf(' "b/');
      const bare = rest.lastIndexOf(' b/');
      path = quoted >= 0 ? rest.slice(quoted + 4).replace(/"$/, '') : (bare >= 0 ? rest.slice(bare + 3) : null);
      inHunk = false;
      oldRem = 0;
      newRem = 0;
      continue;
    }
    if (!inHunk || (oldRem <= 0 && newRem <= 0)) {
      if (line.startsWith('+++ ')) { path = headerPath(line.slice(4)) ?? path; inHunk = false; continue; }
      if (line.startsWith('--- ')) { inHunk = false; continue; }
      if (line.startsWith('new file mode') || line.startsWith('rename to ')) continue;
    }
    if (line.startsWith('@@ ')) {
      const m = HUNK_RE.exec(line);
      inHunk = m !== null;
      if (m) {
        oldRem = m[2] === undefined ? 1 : Number(m[2]);
        newRem = m[4] === undefined ? 1 : Number(m[4]);
      }
      continue;
    }
    // An added line, in a hunk or (as the audit counts it too) outside one; the whole line is read.
    if (line.startsWith('+')) {
      if (inHunk) newRem--;
      const text = line.slice(1);
      const fixture = isFixturePath(path);
      for (const rule of wanted) {
        if (confirmed.has(rule)) continue;
        for (const m of text.matchAll(SECRET_CONFIRM_RES[rule])) {
          if (!fixture || !looksLikeFixtureSecret(m[0])) {
            confirmed.add(rule);
            break;
          }
        }
      }
      continue;
    }
    if (!inHunk) continue;
    if (line.startsWith('-')) oldRem--;
    else if (line.startsWith(' ') || (line === '' && i < rows.length - 1 && (oldRem > 0 || newRem > 0))) {
      oldRem--;
      newRem--;
    } else if (line !== '\\ No newline at end of file') inHunk = false;
  }
  // An audit rule with no pattern here is kept: a secret is never dropped for want of a second opinion.
  for (const r of auditRules) if (!Object.hasOwn(SECRET_CONFIRM_RES, r)) confirmed.add(r);
  return confirmed;
}

// The new-file line of each added line, keyed by its line in the diff: runDeepStaticSignals' walk (security_scan.js
// newFileLines), so an audit finding on an added line names the line of the file it sits on.
function newFileLines(diff) {
  const rows = diff.split('\n');
  const at = new Map();
  let inHunk = false, oldRem = 0, newRem = 0, next = 0;
  for (let i = 0; i < rows.length; i++) {
    const line = rows[i].endsWith('\r') ? rows[i].slice(0, -1) : rows[i];
    if (line.startsWith('diff --git ')) { inHunk = false; oldRem = 0; newRem = 0; continue; }
    if ((!inHunk || (oldRem <= 0 && newRem <= 0)) && (line.startsWith('+++ b/') || line.startsWith('--- '))) {
      inHunk = false;
      continue;
    }
    if (line.startsWith('@@ ')) {
      const m = HUNK_RE.exec(line);
      inHunk = m !== null;
      if (m) {
        oldRem = m[2] === undefined ? 1 : Number(m[2]);
        newRem = m[4] === undefined ? 1 : Number(m[4]);
        next = Number(m[3]);
      }
      continue;
    }
    if (!inHunk) continue;
    if (line.startsWith('+')) { newRem--; at.set(i + 1, next); next++; }
    else if (line.startsWith('-')) oldRem--;
    else if (line.startsWith(' ') || (line === '' && i < rows.length - 1 && (oldRem > 0 || newRem > 0))) { oldRem--; newRem--; next++; }
    else if (line !== '\\ No newline at end of file') inHunk = false;
  }
  return at;
}

// ---------------------------------------------------------------------------------------------------------------------
// The report.
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const str = v => (typeof v === 'string' ? v : '');
const int = v => (Number.isSafeInteger(v) ? String(v) : '?');
/** Untrusted text as one Markdown code span, as valun triage writes it (a backtick as ', a pipe as /); '?' for nothing. */
const mdCode = (value, max = 120) => {
  const s = triageDisplayText(str(value), max).replace(/`/g, "'").replace(/\|/g, '/');
  return `\`${s || '?'}\``;
};

function receiptMarkdown(r) {
  const url = r.urls.pr_receipt_url ?? r.urls.repo_triage_url;
  const first = r.verdict === 'empty_diff'
    ? `**Valun pre-flight:** ${mdCode(r.verdict)}: no changes to check.`
    : `**Valun pre-flight:** ${mdCode(r.verdict)}, Grade ${mdCode(r.risk_grade)} (security risk ${r.risk_score}/100), `
      + `slop ${r.slop_score}/100, ${r.signals.length} signal(s), diff ${mdCode(r.diff_sha256.slice(0, 12))}`;
  // The link is built from a checked origin, owner/repo and pull request number only, so it can carry no Markdown.
  const tail = url === null ? '' : ` GitBills: [${mdCode(url.replace(/^https?:\/\//, ''), 200)}](${url})`;
  return `${first}\nChecked offline with ${mdCode(`npx ${PREFLIGHT_NPM_PACKAGE} preflight`)} (${mdCode(PREFLIGHT_PROTOCOL)}, nothing sent).${tail}`;
}

function finish(fields) {
  const report = {protocol: PREFLIGHT_PROTOCOL, ...fields};
  report.markdown_receipt = receiptMarkdown(report);
  return report;
}

/**
 * The pre-flight report (valun-preflight/1; see the header) of one unified diff. Throws PreflightError with code
 * invalid_options, invalid_diff, diff_too_large, invalid_field, invalid_repo or invalid_pr_number for arguments it cannot
 * read; an origin that is not a clean https origin (http on loopback) reads as https://gitbills.com.
 */
export function evaluatePrPreflight(options = {}) {
  const o = options === undefined || options === null ? {} : options;
  if (!isObj(o)) fail('invalid_options', 'Pass the options as an object: {diff, title?, body?, repo?, prNumber?, knownAiConfigRoots?, origin?, allowEmpty?}.');
  for (const key of Object.keys(o)) {
    if (!OPTION_KEYS.has(key)) fail('invalid_options', `Unknown option ${JSON.stringify(key).slice(0, 40)}: use diff, title, body, repo, prNumber, knownAiConfigRoots, origin and allowEmpty.`);
  }
  const allowEmpty = o.allowEmpty === undefined || o.allowEmpty === null ? false : o.allowEmpty;
  if (typeof allowEmpty !== 'boolean') fail('invalid_field', 'allowEmpty must be true or false.');
  const diff = o.diff === undefined || o.diff === null ? (allowEmpty ? '' : null) : o.diff;
  if (typeof diff !== 'string') fail('invalid_diff', 'Provide the unified diff as a string in diff.');
  if (utf8Length(diff) > PREFLIGHT_MAX_DIFF_BYTES) {
    fail('diff_too_large', `The diff is over ${PREFLIGHT_MAX_DIFF_BYTES} bytes (UTF-8). Check it in smaller parts.`);
  }
  const title = readText('title', o.title, PREFLIGHT_MAX_TITLE_CHARS);
  const body = readText('body', o.body, PREFLIGHT_MAX_BODY_CHARS);
  for (const [name, value] of [['diff', diff], ['title', title], ['body', body]]) {
    if (LONE_SURROGATE_RE.test(value)) fail(name === 'diff' ? 'invalid_diff' : 'invalid_field', `${name} is not valid Unicode (a lone surrogate).`);
  }
  const empty = diff.trim() === '';
  if (empty && !allowEmpty) fail('invalid_diff', 'Provide a non-empty unified diff in diff.');
  const repo = cleanPreflightRepo(o.repo);
  const prNumber = cleanPrNumber(o.prNumber);
  const roots = cleanKnownRoots(o.knownAiConfigRoots);
  const origin = cleanPreflightOrigin(o.origin === undefined || o.origin === null ? PREFLIGHT_DEFAULT_ORIGIN : o.origin);
  const repoUrl = repo === null ? null : `${origin}/${repo}`;
  const urls = {repo_triage_url: repoUrl, pr_receipt_url: repoUrl !== null && prNumber !== null ? `${repoUrl}/pull/${prNumber}` : null};
  if (empty) {
    return finish({ok: true, verdict: 'empty_diff', risk_grade: 'A', risk_score: 0, slop_score: 0, slop_reasons: [],
      security_signal_count: 0, secret_finding_count: 0, signals: [], diff_sha256: '', slop_gate_sha256: '',
      repo, pr_number: prNumber, urls});
  }

  let check;
  try {
    check = checkDiffLocal({diff, title, body});
  } catch (e) {
    fail(typeof e?.code === 'string' ? e.code : 'invalid_diff', String(e?.message ?? e));
  }
  const slop = evaluatePrSlopGate({diff, title, body, repo: repo ?? '', known_ai_config_roots: roots});
  const auditSecrets = check.audit.secret_findings;
  const confirmed = confirmSecretRules(diff, auditSecrets);
  const fileLines = check.audit.hunk_problems.length ? newFileLines(diff) : new Map();
  const lowRoots = roots.map(asciiLower);
  const underKnownRoot = p => {
    const low = asciiLower(p);
    return lowRoots.some(r => (r.endsWith('/') ? low.startsWith(r) : low === r));
  };
  const knownConfigOnly = lowRoots.length > 0 && slop.changed_paths.length > 0 && slop.changed_paths.every(underKnownRoot);

  const found = [];
  const add = (source, rule, severity, line, path, remediation) => found.push({source, rule, severity, line, path, remediation});
  for (const s of check.security.signals) add('security', s.rule, s.severity, s.line, s.file, s.remediation);
  for (const rule of auditSecrets) {
    const [severity, fix] = confirmed.has(rule) ? SECRET_CONFIRMED : SECRET_UNCONFIRMED;
    add('audit', rule, severity, null, null, fix);
  }
  let rows = null;
  const addedText = n => {
    rows ??= diff.split('\n');
    const row = n >= 1 && n <= rows.length ? rows[n - 1] : '';
    return (row.endsWith('\r') ? row.slice(0, -1) : row).slice(1);
  };
  for (const p of check.audit.hunk_problems) {
    let finding = Object.hasOwn(AUDIT_FINDINGS, p.rule) ? AUDIT_FINDINGS[p.rule] : AUDIT_OTHER;
    if (p.rule === 'ai_tool_artifact_only' && knownConfigOnly) finding = AI_CONFIG_MAINTENANCE;
    else if (p.rule === 'focused_or_skipped_test_added') {
      const text = addedText(p.line);
      if (!UNCONDITIONAL_FOCUS_RE.test(text) && CONDITIONAL_SKIP_RE.test(text)) finding = CONDITIONAL_SKIP;
    }
    add('audit', p.rule, finding[0], fileLines.get(p.line) ?? null, p.path, finding[1]);
  }
  for (const p of check.audit.sensitive_paths) add('audit', 'sensitive_path', SENSITIVE_PATH[0], null, p, SENSITIVE_PATH[1]);
  for (const code of slop.reason_codes) {
    const [points, fix] = Object.hasOwn(SLOP_REASONS, code) ? SLOP_REASONS[code] : SLOP_OTHER;
    add('slop', code, slopSeverity(points), null, null, fix);
  }
  const ranked = found
    .map((s, i) => [SEV_RANK[s.severity] ?? 4, SOURCE_RANK[s.source], i, s])
    .sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2])
    .map(entry => entry[3]);
  const securityBlocked = found.some(s => s.source !== 'slop' && (s.severity === 'critical' || s.severity === 'high'));
  const verdict = securityBlocked ? 'blocked_security' : slop.slop_detected ? 'blocked_slop'
    : found.some(s => s.severity !== 'info') ? 'review_recommended' : 'ready';
  const riskScore = Math.min(100, found.reduce((acc, s) => acc + (s.source === 'slop' ? 0 : POINTS[s.severity] ?? 0), 0));
  return finish({
    ok: !securityBlocked && !slop.slop_detected,
    verdict,
    risk_grade: riskGrade(riskScore),
    risk_score: riskScore,
    slop_score: slop.score,
    slop_reasons: [...slop.reason_codes],
    security_signal_count: check.security.signal_count,
    secret_finding_count: auditSecrets.filter(r => confirmed.has(r)).length,
    signals: ranked.slice(0, PREFLIGHT_MAX_SIGNALS),
    diff_sha256: sha256(utf8(diff.replace(/\r\n/g, '\n'))),
    slop_gate_sha256: slop.gate_sha256,
    repo,
    pr_number: prNumber,
    urls,
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering.
const TERMINAL_SIGNALS_SHOWN = 20;
const ADVICE = Object.freeze({
  blocked_security: 'Blocked: fix every critical and high finding above, then run valun preflight again.',
  blocked_slop: 'Blocked: fix the Layer 1 findings above, then run valun preflight again.',
  review_recommended: 'Review recommended: fix each finding above, or explain it in the pull request description (valun preflight --markdown prints a receipt).',
  ready: 'Ready: valun preflight --markdown prints a receipt for the pull request description.',
  empty_diff: 'No changes to check: commit your work and run valun preflight --base origin/main, or pass --diff FILE.',
});

/**
 * A pre-flight report as terminal lines: the verdict, the grade and scores, each signal with its fix, what to do next,
 * and last the "replace hub with bills" URL when the repository is known. Every text is one line with control, bidi
 * and other hidden characters shown as [U+XXXX] (valun triage's display text). Python's format_preflight_terminal
 * gives the same text. options.command ('valun', the default, or 'gitbills': Wave 78) names the CLI in the advice.
 */
export function formatPreflightTerminal(report, options = {}) {
  const r = isObj(report) ? report : {};
  const cmd = isObj(options) && options.command === 'gitbills' ? 'gitbills' : 'valun';
  const t = (v, max = 300) => triageDisplayText(str(v), max);
  const verdict = t(r.verdict, 40) || '?';
  const lines = [`Valun pre-flight (${t(r.protocol, 40) || '?'}): ${verdict}, nothing sent`];
  if (verdict !== 'empty_diff') {
    lines.push(`  Grade ${t(r.risk_grade, 4) || '?'}: security risk ${int(r.risk_score)}/100 (${int(r.security_signal_count)} security `
      + `signal(s), ${int(r.secret_finding_count)} secret(s)); slop ${int(r.slop_score)}/100`);
    lines.push(`  Diff sha256 ${t(r.diff_sha256, 64) || 'none'}`);
  }
  const signals = Array.isArray(r.signals) ? r.signals.filter(isObj) : [];
  for (const s of signals.slice(0, TERMINAL_SIGNALS_SHOWN)) {
    const path = t(s.path, 200);
    const where = `${path ? ` in ${path}` : ''}${Number.isSafeInteger(s.line) ? ` line ${s.line}` : ''}`;
    lines.push(`  - ${t(s.severity, 12) || '?'} ${t(s.source, 12) || '?'} ${t(s.rule, 80) || '?'}${where}: ${t(s.remediation, 300)}`);
  }
  if (signals.length > TERMINAL_SIGNALS_SHOWN) {
    lines.push(`  - ${signals.length - TERMINAL_SIGNALS_SHOWN} more signal(s): ${cmd} preflight --json lists every one`);
  }
  if (Object.hasOwn(ADVICE, verdict)) lines.push(`  ${ADVICE[verdict].replaceAll('valun preflight', `${cmd} preflight`)}`);
  const urls = isObj(r.urls) ? r.urls : {};
  const url = t(urls.pr_receipt_url, 300) || t(urls.repo_triage_url, 300);
  if (url) lines.push(`  Replace "hub" with "bills": ${url}`);
  return lines.join('\n');
}

/**
 * The four-line Markdown rule for CLAUDE.md or AGENTS.md: run `npx --yes @fitzdoud/valun@<version> preflight` before
 * opening or updating any pull request, never open one while it is blocked, and paste its receipt. version is X.Y.Z
 * (null: unpinned); repo, when given, adds the repository's "replace hub with bills" page. Throws PreflightError
 * (invalid_options, invalid_field or invalid_repo).
 */
export function renderClaudePreflightRule(options = {}) {
  const o = options === undefined || options === null ? {} : options;
  if (!isObj(o) || Object.keys(o).some(k => !RULE_KEYS.has(k))) fail('invalid_options', 'Pass {version?, repo?}.');
  const version = o.version === undefined ? null : o.version;
  if (version !== null && (typeof version !== 'string' || !VERSION_RE.test(version))) {
    fail('invalid_field', 'version must be a release version such as 1.2.3.');
  }
  const repo = cleanPreflightRepo(o.repo);
  const npx = `npx --yes ${PREFLIGHT_NPM_PACKAGE}${version === null ? '' : `@${version}`} preflight --base origin/main`;
  const uvx = `uvx valun${version === null ? '' : `@${version}`} preflight --base origin/main`;
  const page = repo === null ? '' : ` Replace "hub" with "bills" to see this repository on GitBills: ${PREFLIGHT_DEFAULT_ORIGIN}/${repo}`;
  // (Each source line keeps "update" apart from a template value: the 14 rules would read the pair as SQL.)
  return [
    '## Pull request pre-flight (Valun)',
    'Before you open or update any pull request, run '
      + `\`${npx}\` from the repository root (use the pull request's base `
      + `branch; \`${uvx}\` is the same check). It reads only the local diff and sends nothing.`,
    'If it exits with any status other than 0 (1: `blocked_slop` or `blocked_security`; 2: it could not check the change), '
      + 'fix what it reports and run it again: never open or update a pull request until it exits 0.',
    `Paste what \`${npx} --markdown\` prints into the pull request description, and explain there any finding that `
      + `remains.${page}`,
  ].join('\n');
}
