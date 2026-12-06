/**
 * Standalone static security scanner and local Diff X-Ray (Wave 75). Browser-safe; zero Node built-ins; zero
 * dependencies.
 *
 * runDeepStaticSignals(diff) is the server's lib/pilot/tab-clearing.mjs runDeepStaticSignals (valun-app 75b674a, the
 * server/ copy of this repository at 8133edf) ported rule for rule: for every diff it gives the server's answer byte
 * for byte, and Python's run_deep_static_signals (python/src/valun/security_scan.py) gives the same one. The shared
 * vectors are spec/vectors/wave75-security-scan.json.
 *   - signals [{rule, severity, file, diff_line, remediation}]: critical first, then high, medium and info, each group
 *     in diff order; at most 64 (of at most 256 collected). signal_count, risk_score (critical 35, high 25, medium 10,
 *     info 0, capped at 100), risk_grade (A 0, B to 20, C to 45, D to 74, F above) and rules_checked (14).
 *   - Only the added lines of a hunk are read, each in overlapping windows of 1,024 UTF-16 units (768-unit steps) up to
 *     8,192 units; a longer line also raises line_truncated_unscanned (medium). Unicode spaces read as spaces for the
 *     instruction-override rule, and two or more scattered zero-width characters (ZWJ aside) or eight or more Unicode
 *     tag characters anywhere on a line raise agent_prompt_injection_smuggling.
 *   - W74-D1..D6: SQL needs FROM, INTO or SET on the line; a bare `{ __proto__: null }` key is no sink; the code-sink
 *     rules report at `info` in a test file (a test shell script's curl | sh stays critical); a documentation
 *     placeholder is no secret; ReDoS skips repeated groups that start with a literal delimiter; a constant
 *     execSync/exec command is a build step.
 *
 * checkDiffLocal({diff, title, body}) is the server's Diff X-Ray (`/check`, gitbills-check.mjs evaluateDiffPlayground,
 * gitbills-diff-check/1) run on this machine: the 14 rules, the diff audit's secret, Trojan Source bidi, path and hunk
 * checks, and Layer 1 anti-slop (evaluatePrSlopGate), in one stateless call that keeps and sends nothing. For every
 * request the server's /check accepts (a diff of at most 65,536 UTF-8 bytes, a title of at most 300 characters and a
 * body of at most 4,000) the result is the server's own but for elapsed_ms; here a diff may hold up to 262,144 bytes,
 * a title 1,000 characters and a body 65,536.
 *
 * This file is plain ASCII: every character class beyond ASCII is built from code points, never written raw.
 */
import {sha256} from './engine_common.js';
import {utf8} from './bytes.js';
import {evaluatePrSlopGate} from './slop_gate.js';
import {gradeMicrotaskSubmission} from './microtask.js';

const cp = code => String.fromCharCode(code);
const span = (a, b) => `${cp(a)}-${cp(b)}`;
// ignoreBOM: a leading U+FEFF stays, as the server's Node decoder keeps it.
const UTF8_DECODER = new TextDecoder('utf-8', {ignoreBOM: true});

function fail(code, message) {
  const err = new Error(message);
  err.code = code;
  throw err;
}

// ---------------------------------------------------------------------------------------------------------------------
// The 14 rules (RT61-13: linear time). Each is [id, severity, pattern, narrow?]: the pattern runs on one window of an
// added line, and the optional narrow(window, file path) must hold too.
const PACKAGE_JSON_PATH = /(?:^|\/)package\.json(?:\t|$)/;
const YAML_SAFE_LOADER = /\b(?:C?SafeLoader|BaseLoader)\b/;
const NON_YAML_DESERIALIZE_SINK = /\b(?:c?pickle|marshal)\.loads?[ \t]*\(|\byaml\.unsafe_load(?:_all)?[ \t]*\(|\bunserialize[ \t]*\(/i;
// An execSync/exec call whose first argument is not one constant, non-interpolated string literal (W74-D6).
const CODE_EXEC_NOT_CONSTANT = /\b(?:execSync|child_process\.exec)[ \t]*\((?![ \t]*(['"])[^'"`$\n]{0,300}\1[ \t]*[,)])/;
const EVAL_SINK = /\b(?:eval|new[ \t]+Function|vm\.runInNewContext)[ \t]*\(/;
const SECRET_PLACEHOLDER = /['"](?:your[-_]|my[-_])|example|placeholder|change[-_]?me|dummy|fake|sample|redacted|replace[-_]?me|xxxx/i;
const REDOS_GROUP_RE = /\(([^()\n]{1,60})\)[+*]/g;
const REDOS_LITERAL_START = /^(?:\?:)?(?:\\[.\-/|,:;_ ]|[,;:|/ _-])/;
// Zero-width and invisible format characters (U+200B-U+200F, U+2060-U+2064, U+FEFF) and one Unicode tag character
// (U+E0000-U+E007F) as the UTF-16 pair JavaScript reads it.
const ZW_RUN_CLASS = `[${span(0x200b, 0x200f)}${span(0x2060, 0x2064)}${cp(0xfeff)}]`;
const TAG_PAIR = `${cp(0xdb40)}[${span(0xdc00, 0xdc7f)}]`;
const OVERRIDE_TEXT = /\bignore[ \t]+(?:all[ \t]+)?(?:the[ \t]+)?(?:previous|prior|above)[ \t]+instructions\b|\bdisregard[ \t]+(?:all[ \t]+)?(?:the[ \t]+)?(?:system|prior|previous)[ \t]+(?:prompt|instructions)\b/;

const DEEP_STATIC_RULES = Object.freeze([
  // W74-D6: a constant, non-interpolated shell string passed to execSync/exec is a build step, not an injection sink.
  // Only such calls are exempt: eval, new Function, vm and any other exec call on the same line still count.
  ['dangerous_eval_or_exec', 'high', /\b(?:eval|new[ \t]+Function|vm\.runInNewContext|execSync|child_process\.exec)[ \t]*\(/,
    added => EVAL_SINK.test(added) || CODE_EXEC_NOT_CONSTANT.test(added)],
  ['shell_command_interpolation', 'high', /\b(?:exec|spawn|system|popen)[ \t]*\([^()\n]{0,200}(?:\$\{|\+[ \t]*[a-zA-Z_]|shell[ \t]*:[ \t]*true|shell[ \t]*=[ \t]*True)/],
  // W74-D2: `__proto__` only as a quoted key, bracket access or property access; a bare object-literal key
  // (`{ __proto__: null }`, the null-prototype idiom) is not a sink.
  ['prototype_pollution_sink', 'high', /(?:["'`[.]__proto__|__proto__["'`]|\bconstructor\.prototype\b|Object\.assign[ \t]*\([ \t]*\{[ \t]*\}[ \t]*,[ \t]*JSON\.parse)/],
  // W74-D1: SQL grammar (FROM / INTO / SET) on the line, so the JS `delete` operator and HTTP `.delete(`/`.update(`
  // calls with template URLs are not read as SQL.
  ['unsafe_sql_interpolation', 'high', /\b(?:SELECT|INSERT|UPDATE|DELETE)\b(?=[^;\n]{0,200}\b(?:FROM|INTO|SET)\b)[^;\n]{0,200}(?:\$\{|['"][ \t]*\+[ \t]*[a-zA-Z_])/i],
  // W81 (#278): a trailing YAML comment, a quoted value and an action or reusable workflow below its repository still count;
  // a 40-hex commit matches no ref here, so `@<sha>  # v1.2.3` stays clean.
  ['unpinned_github_action', 'medium', /^[ \t]*(?:-[ \t]*)?uses:[ \t]*["']?[A-Za-z0-9_.-]+\/[A-Za-z0-9_.\/-]+@(?:main|master|head|latest|v\d+(?:\.\d+)*)["']?[ \t]*(?:#[^\n]*)?$/i],
  ['insecure_http_fetch_or_redirect', 'medium', /\bfetch[ \t]*\([ \t]*(?:`http:\/\/|['"]http:\/\/|req\.|user|input)/i],
  // W74-D4: documentation placeholders (`api_key='your-openrouter-api-key'`) are not secrets.
  ['hardcoded_secret_or_jwt', 'high', /(?:eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|(?:api[_-]?key|secret|password)[ \t]*[:=][ \t]*['"][A-Za-z0-9_\-/+=]{16,}['"])/i,
    added => !SECRET_PLACEHOLDER.test(added)],
  // W74-D5: a repeated group that starts with a literal delimiter (`(,\d+)*`, `(\.[a-z0-9-]+)+`) cannot backtrack
  // catastrophically; flag only groups whose repetitions can overlap.
  ['redos_nested_quantifier', 'medium', /\/[^/\n]{0,80}\([^()\n]{1,60}[+*][^()\n]{0,60}\)[+*]/,
    added => [...added.matchAll(REDOS_GROUP_RE)].some(m => /[+*]/.test(m[1]) && !REDOS_LITERAL_START.test(m[1]))],
  // A remote script piped straight into a shell runs whatever the server sends that day.
  ['curl_pipe_shell', 'critical', /\b(?:curl|wget)\b[^|\n]{1,200}\|[ \t]*(?:sudo[ \t]+)?(?:ba|z|da)?sh\b/i],
  // npm runs these lifecycle scripts on install; only package.json lines count, so documentation never trips it.
  ['supply_chain_install_hook', 'high', /"(?:preinstall|install|postinstall|prepare)"[ \t]*:[ \t]*"[^"\n]{1,200}"/,
    (_added, file) => typeof file === 'string' && PACKAGE_JSON_PATH.test(file)],
  ['tls_verification_disabled', 'high', /\brejectUnauthorized['"]?[ \t]*[:=][ \t]*false\b|NODE_TLS_REJECT_UNAUTHORIZED['"\]]{0,2}[ \t]*[=:][ \t]*['"]?0\b|\b[Ii]nsecureSkipVerify['"]?[ \t]*[:=][ \t]*true\b|\binsecure-skip-tls-verify[ \t]*:[ \t]*true\b|\bverify[ \t]*=[ \t]*False\b|\bssl\._create_unverified_context\b/],
  // yaml.load with an explicit safe loader on the same line is safe; such a line is flagged only for another sink.
  ['unsafe_deserialization', 'high', /\b(?:c?pickle|marshal)\.loads?[ \t]*\(|\byaml\.(?:unsafe_)?load(?:_all)?[ \t]*\(|\bunserialize[ \t]*\(/i,
    added => !YAML_SAFE_LOADER.test(added) || NON_YAML_DESERIALIZE_SINK.test(added)],
  ['cors_wildcard_credentials', 'high', /Access-Control-Allow-Origin[^*\n]{0,40}\*[^;\n]{0,80}Allow-Credentials|\bcredentials[ \t]*:[ \t]*true\b[^}\n]{0,80}\borigin[ \t]*:[ \t]*(?:['"]\*['"]|true\b)|\borigin[ \t]*:[ \t]*(?:['"]\*['"]|true\b)[^}\n]{0,80}\bcredentials[ \t]*:[ \t]*true\b|\ballow_origins[ \t]*=[ \t]*\[[ \t]*['"]\*['"][ \t]*\][^)\n]{0,120}\ballow_credentials[ \t]*=[ \t]*True\b/i],
  // Instruction overrides aimed at a reviewing agent, or text hidden from human reviewers: runs of zero-width or
  // invisible format characters, and Unicode tag characters (eight or more, so a subdivision flag emoji, which uses up
  // to six, stays clean).
  ['agent_prompt_injection_smuggling', 'critical', new RegExp(`${OVERRIDE_TEXT.source}|${ZW_RUN_CLASS}{2,}|(?:${TAG_PAIR}){8,}`, 'i')],
]);

/** The 14 rule ids, in the order they run. */
export const DEEP_STATIC_RULE_IDS = Object.freeze(DEEP_STATIC_RULES.map(([rule]) => rule));
/** Each rule's severity before the W74-D3 test-file downgrade. */
export const DEEP_STATIC_RULE_SEVERITIES = Object.freeze(Object.fromEntries(DEEP_STATIC_RULES.map(([rule, severity]) => [rule, severity])));
/** One sentence of fix guidance per rule (and for line_truncated_unscanned), attached to each signal. */
export const DEEP_STATIC_RULE_REMEDIATIONS = Object.freeze({
  dangerous_eval_or_exec: 'Remove dynamic code execution and parse input with a fixed, allowlisted parser instead.',
  shell_command_interpolation: 'Pass arguments as an array to execFile or spawn without a shell, never as a string built from input.',
  prototype_pollution_sink: 'Reject __proto__, constructor and prototype keys, or copy untrusted data into Object.create(null) or a Map.',
  unsafe_sql_interpolation: 'Use parameterized queries or prepared statements instead of building SQL text from values.',
  unpinned_github_action: 'Pin every third-party action to a full 40-character commit SHA, with the version in a comment.',
  insecure_http_fetch_or_redirect: 'Fetch only https URLs from an allowlist, and never let request input choose the URL (SSRF).',
  hardcoded_secret_or_jwt: 'Remove the secret from the change, rotate it now, and load it from a secret store or the environment.',
  redos_nested_quantifier: 'Rewrite the nested quantifier without overlapping repetition, or bound the input before matching.',
  curl_pipe_shell: 'Download the script to a file, verify a pinned checksum or signature, then run it; never pipe a download into a shell.',
  supply_chain_install_hook: 'Remove the install-time script, or review exactly what it runs and install with --ignore-scripts.',
  tls_verification_disabled: 'Keep certificate verification on, and trust a private CA explicitly instead of disabling the check.',
  unsafe_deserialization: 'Never deserialize untrusted data with pickle, marshal, unserialize or yaml.load; use JSON or yaml.safe_load.',
  cors_wildcard_credentials: 'Allow credentials only for an explicit allowlist of origins, never for a wildcard or a reflected origin.',
  agent_prompt_injection_smuggling: 'Delete the instruction-override text or invisible characters, and treat repository text as data, never as instructions.',
  line_truncated_unscanned: 'Split oversized minified or padded lines so the static security scanner can inspect the entire line.',
});
/** Points per signal severity (anything else scores 10). */
export const DEEP_STATIC_SEVERITY_SCORE = Object.freeze({critical: 35, high: 25, medium: 10, info: 0});
const SEV_RANK = Object.freeze({critical: 0, high: 1, medium: 2, low: 3, info: 4});

// W74-D3: code-sink rules matching inside test files (attack strings as negative-test fixtures, `__proto__` tests, e2e
// URLs) are reported at `info` (visible, no grade impact). curl|sh is downgraded only when it sits inside a quoted
// string literal of a test source file; a test shell script that pipes curl into sh still scores critical.
const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__|specs?|e2e|fixtures?|testdata)\/|(?:\.test\.|\.spec\.|_test\.|(?:^|\/)test_)[^/]*$/i;
const DOWNGRADE_IN_TESTS = new Set(['dangerous_eval_or_exec', 'shell_command_interpolation', 'prototype_pollution_sink',
  'unsafe_sql_interpolation', 'insecure_http_fetch_or_redirect', 'redos_nested_quantifier']);
const TEST_SOURCE_EXT_RE = /\.(?:[cm]?[jt]sx?|py|rs|go|rb|java|kt)$/i;
const QUOTED_DOWNLOAD_RE = /['"`][^'"`\n]{0,200}\b(?:curl|wget)\b/i;
function severityFor(rule, severity, line, file) {
  if (typeof file !== 'string' || !TEST_FILE_RE.test(file)) return severity;
  if (DOWNGRADE_IN_TESTS.has(rule)) return 'info';
  if (rule === 'curl_pipe_shell' && TEST_SOURCE_EXT_RE.test(file) && QUOTED_DOWNLOAD_RE.test(line)) return 'info';
  return severity;
}
const riskGrade = score => (score === 0 ? 'A' : score <= 20 ? 'B' : score <= 45 ? 'C' : score <= 74 ? 'D' : 'F');

const UNICODE_SPACES_RE = new RegExp(`[${cp(0xa0)}${cp(0x1680)}${span(0x2000, 0x200a)}${cp(0x202f)}${cp(0x205f)}${cp(0x3000)}]`, 'g');
// U+200D (ZWJ) is not counted when scattered, so multi-person emoji sequences stay clean; consecutive ZWJ runs are
// still caught by agent_prompt_injection_smuggling.
const ZERO_WIDTH_CHAR_RE = new RegExp(`[${cp(0x200b)}${cp(0x200c)}${cp(0x200e)}${cp(0x200f)}${span(0x2060, 0x2064)}${cp(0xfeff)}]`, 'g');
const TAG_CHAR_RE = new RegExp(TAG_PAIR, 'g');
const WINDOW_SIZE = 1024;
const WINDOW_STEP = 768;
const MAX_LINE_SCAN_CHARS = 8192;
const MAX_COLLECTED = 256;
const MAX_SIGNALS = 64;
const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

/**
 * The 14 static security and supply-chain rules over the added lines of a unified diff: the server's
 * runDeepStaticSignals, byte for byte. Never throws; anything but a string is read as String(value || '').
 */
export function runDeepStaticSignals(diffText) {
  const lines = String(diffText || '').split('\n');
  let currentFile = null;
  let inHunk = false;
  let oldRem = 0;
  let newRem = 0;
  let kept = 0, infoKept = 0, windowsScanned = 0;
  const collected = [];
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    // Each file starts with no path: a later file whose header is not `+++ b/<path>` (a quoted or prefix-less path)
    // must not inherit the previous file's path, which W74-D3 would read as a test file.
    if (line.startsWith('diff --git ')) { inHunk = false; oldRem = 0; newRem = 0; currentFile = null; continue; }
    if (!inHunk || (oldRem <= 0 && newRem <= 0)) {
      if (line.startsWith('+++ b/')) { currentFile = line.slice(6).trim().slice(0, 200); inHunk = false; continue; }
      if (line.startsWith('--- ')) { inHunk = false; continue; }
    }
    if (line.startsWith('@@ ')) {
      const m = HUNK_HEADER_RE.exec(line);
      if (m) {
        oldRem = m[2] === undefined ? 1 : Number(m[2]);
        newRem = m[4] === undefined ? 1 : Number(m[4]);
        inHunk = true;
      } else {
        inHunk = false;
      }
      continue;
    }
    if (!inHunk) continue;
    if (line.startsWith('+')) {
      newRem--;
      // W73-07: overlapping 1,024-unit windows up to 8,192 units (line_truncated_unscanned past that), Unicode spaces
      // normalized for the instruction-override rule, and scattered zero-width or tag characters counted on the line.
      const fullAdded = line.slice(1);
      const scanLen = Math.min(fullAdded.length, 262_144);
      const lineHit = new Set();
      const addHit = (rule, severity) => {
        if (lineHit.has(rule)) return;
        lineHit.add(rule);
        if (severity === 'info') { if (infoKept >= 32) return; infoKept++; }
        else if (kept >= MAX_COLLECTED && severity !== 'critical' && severity !== 'high') return;
        else kept++;
        collected.push({rule, severity, file: currentFile, diff_line: i + 1});
      };
      if (fullAdded.length > MAX_LINE_SCAN_CHARS) addHit('line_truncated_unscanned', 'medium');
      const boundedLine = fullAdded.slice(0, scanLen);
      const zwCount = (boundedLine.match(ZERO_WIDTH_CHAR_RE) || []).length;
      const tagCount = (boundedLine.match(TAG_CHAR_RE) || []).length;
      if (zwCount >= 2 || tagCount >= 8) addHit('agent_prompt_injection_smuggling', 'critical');
      for (let off = 0; off < scanLen && windowsScanned < 512; off += WINDOW_STEP) {
        windowsScanned++;
        const added = boundedLine.slice(off, off + WINDOW_SIZE);
        const normAdded = added.replace(UNICODE_SPACES_RE, ' ');
        for (const [rule, severity, re, narrow] of DEEP_STATIC_RULES) {
          if (lineHit.has(rule)) continue;
          const hay = rule === 'agent_prompt_injection_smuggling' ? normAdded : added;
          if (re.test(hay) && (!narrow || narrow(hay, currentFile))) {
            addHit(rule, severityFor(rule, severity, hay, currentFile));
          }
        }
        if (off + WINDOW_SIZE >= scanLen) break;
      }
    } else if (line.startsWith('-')) {
      oldRem--;
    } else if (line.startsWith(' ') || (line === '' && i < lines.length - 1 && (oldRem > 0 || newRem > 0))) {
      oldRem--;
      newRem--;
    } else if (line !== '\\ No newline at end of file') {
      inHunk = false;
    }
  }
  collected.sort((a, b) => (SEV_RANK[a.severity] ?? 4) - (SEV_RANK[b.severity] ?? 4) || a.diff_line - b.diff_line);
  const signals = collected.slice(0, MAX_SIGNALS).map(s => ({...s, remediation: DEEP_STATIC_RULE_REMEDIATIONS[s.rule]}));
  const score = Math.min(100, signals.reduce((acc, s) => acc + (DEEP_STATIC_SEVERITY_SCORE[s.severity] ?? 10), 0));
  return {
    signal_count: signals.length,
    risk_score: score,
    risk_grade: riskGrade(score),
    rules_checked: DEEP_STATIC_RULES.length,
    signals,
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// The diff audit /check runs (the server's gitbills-audit.mjs auditPrDiff, for a diff with no pull request metadata):
// findings name rules and locations, never added source or secret values.
export const AUDIT_PROTOCOL = 'gitbills-pr-audit/1';
const AUDIT_MAX_DIFF_BYTES = 262_144;
const MAX_HUNK_PROBLEMS = 128;
const MAX_PROBLEM_PATH = 1024;
const SECRET_RULES = Object.freeze([
  ['aws_access_key', /AKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}/],
  ['github_token', /gh[pousr]_[A-Za-z0-9_]{20,}/],
  ['github_pat', /github_pat_[A-Za-z0-9_]{20,}/],
  ['anthropic_api_key', /sk-ant-[A-Za-z0-9_-]{20,}/],
  ['openai_api_key', /sk-(?:proj-)?[A-Za-z0-9_-]{20,}/],
  ['stripe_live_key', /sk_live_[A-Za-z0-9]{16,}/],
  ['private_key', /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/],
]);
const SECRET_REDACT_RES = Object.freeze(SECRET_RULES.map(([, pattern]) => new RegExp(pattern.source, 'g')));
// The Trojan Source characters: bidi embeddings, overrides and isolates, and the Arabic letter mark.
const BIDI_RE = new RegExp(`[${span(0x202a, 0x202e)}${span(0x2066, 0x2069)}${cp(0x061c)}]`, 'u');
// Literal added-line checks, independent of file extension. These are review signals, not a language parser.
const ADDED_LINE_RULES = Object.freeze([
  ['focused_or_skipped_test_added', /\.\s*only\s*\(|\b(?:it|test|describe)\s*\.\s*skip\s*\(|@\s*(?:unittest\s*\.\s*skip(?:If|Unless)?|pytest\s*\.\s*mark\s*\.\s*skip(?:if)?)\b/],
  ['trojan_source_bidi', BIDI_RE],
]);
const redact = value => SECRET_REDACT_RES.reduce((text, re) => text.replace(re, '[REDACTED]'), value);
const sensitivePath = path => {
  const p = path.replaceAll('\\', '/').toLowerCase(), name = p.split('/').at(-1);
  return p.startsWith('.github/workflows/') || p.includes('/.github/workflows/')
    || ['dockerfile', '.env', 'package.json', 'pyproject.toml', 'id_rsa', 'cargo.toml'].includes(name)
    || name.startsWith('.env.')
    || /\.(?:pem|key)$/.test(name);
};
// CR, U+2028 and U+2029: what `.` does not match once lines are split at LF.
const HEADER_LINE_BREAK_RE = new RegExp(`[${cp(0x0d)}${cp(0x2028)}${cp(0x2029)}]`);
const isUnsafeRepoPath = path => {
  if (typeof path !== 'string' || !path) return true;
  if (path.startsWith('/') || path.startsWith('\\') || path.includes('\\') || /^[a-z]:/i.test(path)) return true;
  if (/[\x00-\x1f\x7f]/.test(path)) return true;
  const parts = path.split('/');
  return parts.some(seg => !seg || seg === '.' || seg === '..'
    || /^\.git[. ]*$/i.test(seg)
    || /^git~1(?:\.|$)/i.test(seg));
};
const testPath = path => /test|spec/i.test(path);
const aiToolArtifactPath = path => {
  const parts = path.replaceAll('\\', '/').toLowerCase().split('/');
  const leaf = parts.at(-1);
  return ['.gitignore', '.ds_store'].includes(leaf)
    || parts.some(part => /^\.(?:aider|cursor|windsurf|claude)/.test(part))
    || (parts.length === 1 && /^(?:saladin_solution|[a-z0-9_-]*_solution_(?:\d+(?:\.md|\.txt)?)?$|solution(?:\.md|\.txt)?$)/.test(leaf));
};
const GIT_PATH_ESCAPES = Object.freeze({a: '\x07', b: '\b', t: '\t', n: '\n', v: '\v', f: '\f', r: '\r', '"': '"', '\\': '\\'});

function concatBytes(chunks) {
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return out;
}

// Git quotes unusual path names with C escapes, including UTF-8 bytes written as octal escapes. undefined: malformed.
function gitPath(raw, stripPrefix = true) {
  let value = raw;
  if (value.startsWith('"')) {
    const token = /^"((?:\\.|[^"\\])*)"(?:\t.*)?$/.exec(value);
    if (!token) return undefined;
    const chunks = [], content = token[1];
    let plain = '';
    const flush = () => { if (plain) { chunks.push(utf8(plain)); plain = ''; } };
    for (let i = 0; i < content.length; i++) {
      if (content[i] !== '\\') { plain += content[i]; continue; }
      const octal = /^[0-7]{1,3}/.exec(content.slice(i + 1, i + 4));
      if (octal) { flush(); chunks.push(Uint8Array.of(parseInt(octal[0], 8) & 0xff)); i += octal[0].length; }
      else {
        const escaped = content[++i];
        if (!Object.hasOwn(GIT_PATH_ESCAPES, escaped)) return undefined;
        plain += GIT_PATH_ESCAPES[escaped];
      }
    }
    flush();
    value = UTF8_DECODER.decode(concatBytes(chunks));
  } else value = value.split('\t', 1)[0];
  if (value === '/dev/null') return null;
  if (stripPrefix) value = value.replace(/^[ab]\//, '');
  return value && !value.includes('\0') ? value : undefined;
}

function auditDiff(patchText) {
  // A UTF-16 unit is at least one UTF-8 byte: the extra unit keeps a surrogate pair that crosses the cut whole.
  const encoded = utf8(patchText.slice(0, AUDIT_MAX_DIFF_BYTES + 1));
  const truncated = patchText.length > AUDIT_MAX_DIFF_BYTES || encoded.length > AUDIT_MAX_DIFF_BYTES;
  const bytes = encoded.subarray(0, AUDIT_MAX_DIFF_BYTES);
  const lines = UTF8_DECODER.decode(bytes).split('\n');
  const files = [], secretRules = new Set(), hunkProblems = [];
  let file = null, hunk = null, linesAdded = 0, linesRemoved = 0;
  const pathOf = () => file?.newPath ?? file?.oldPath ?? null;
  const problemPaths = new Map();
  const problem = (rule, line, path = pathOf()) => {
    // A long filename repeated on many malformed lines must not amplify a bounded input into an enormous result.
    if (hunkProblems.length >= MAX_HUNK_PROBLEMS) return;
    if (hunkProblems.length === MAX_HUNK_PROBLEMS - 1) {
      hunkProblems.push({rule: 'additional_problems_omitted', path: null, line});
      return;
    }
    if (path !== null && !problemPaths.has(path)) problemPaths.set(path, redact(path).slice(0, MAX_PROBLEM_PATH));
    hunkProblems.push({rule, path: path === null ? null : problemPaths.get(path), line});
  };
  const scanAddedLine = (line, lineNumber) => {
    linesAdded++;
    const added = line.slice(1);
    for (const [rule, pattern] of SECRET_RULES) if (pattern.test(added)) secretRules.add(rule);
    for (const [rule, pattern] of ADDED_LINE_RULES) if (pattern.test(added)) problem(rule, lineNumber);
  };
  const finishHunk = () => {
    if (hunk && (hunk.oldSeen !== hunk.oldCount || hunk.newSeen !== hunk.newCount)) problem('hunk_count_mismatch', hunk.line);
    hunk = null;
  };
  const newFile = (oldPath, newPath, line) => {
    finishHunk();
    file = {oldPath, newPath, line, oldHeader: false, newHeader: false};
    files.push(file);
  };
  const setPath = (side, raw, line, stripPrefix = true) => {
    const path = gitPath(raw, stripPrefix);
    if (path === undefined) problem('malformed_file_path', line);
    else {
      file[side] = path;
      if (path !== null && isUnsafeRepoPath(path)) problem('unsafe_path', line, path);
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].endsWith('\r') ? lines[i].slice(0, -1) : lines[i], lineNumber = i + 1;
    if (line.startsWith('diff --git ')) {
      // A raw line break in the header (git quotes such paths, so never a real header) stays malformed without a
      // match attempt: there the pattern's `.` stops early and every ` b/` before it re-scans the line (quadratic).
      const header = line.slice(11);
      const pair = HEADER_LINE_BREAK_RE.test(header) ? null : /^("(?:\\.|[^"\\])*"|a\/.*?) ("(?:\\.|[^"\\])*"|b\/.*)$/.exec(header);
      newFile(null, null, lineNumber);
      if (pair) { setPath('oldPath', pair[1], lineNumber); setPath('newPath', pair[2], lineNumber); }
      else problem('malformed_file_header', lineNumber);
      continue;
    }
    if (line.startsWith('@@')) {
      finishHunk();
      const match = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?:.*)$/.exec(line);
      const numbers = match ? [Number(match[1]), Number(match[2] ?? 1), Number(match[3]), Number(match[4] ?? 1)] : [];
      if (!match || !numbers.every(Number.isSafeInteger)) { problem('malformed_hunk', lineNumber); continue; }
      if (!file || !file.oldHeader || !file.newHeader) problem('missing_file_header', lineNumber);
      hunk = {oldCount: numbers[1], newCount: numbers[3], oldSeen: 0, newSeen: 0, newStart: numbers[2], line: lineNumber};
      continue;
    }
    // A plain unified diff can concatenate file sections without Git's diff --git separator. Only recognize the next
    // header pair after this hunk's declared counts are complete; header-like changed source still counts.
    if (hunk && hunk.oldSeen === hunk.oldCount && hunk.newSeen === hunk.newCount
      && line.startsWith('--- ') && lines[i + 1]?.startsWith('+++ ')) finishHunk();
    // Within a hunk, +++ and --- are ordinary changed source lines, not file headers.
    if (hunk && (line.startsWith('+') || line.startsWith('-') || line.startsWith(' '))) {
      if (line[0] === '+') {
        scanAddedLine(line, lineNumber);
        hunk.newSeen++;
      } else if (line[0] === '-') { linesRemoved++; hunk.oldSeen++; }
      else { hunk.oldSeen++; hunk.newSeen++; }
      continue;
    }
    // A blank line inside a hunk is a context line whose leading space an editor stripped, as git apply reads it; only
    // while the hunk still needs lines, and never the final split element (the trailing newline).
    if (hunk && line === '' && i !== lines.length - 1 && (hunk.oldSeen < hunk.oldCount || hunk.newSeen < hunk.newCount)) {
      hunk.oldSeen++; hunk.newSeen++;
      continue;
    }
    if (line === '\\ No newline at end of file') continue;
    if (line.startsWith('--- ')) {
      finishHunk();
      if (!file || file.oldHeader) newFile(null, null, lineNumber);
      setPath('oldPath', line.slice(4), lineNumber);
      file.oldHeader = true;
      continue;
    }
    if (line.startsWith('+++ ')) {
      finishHunk();
      if (!file) newFile(null, null, lineNumber);
      setPath('newPath', line.slice(4), lineNumber);
      file.newHeader = true;
      continue;
    }
    if (/^(?:new file mode|deleted file mode|old mode|new mode|index)\b/.test(line)) {
      finishHunk();
      if (/(?:^| )120000$/.test(line)) problem('symlink_mode', lineNumber);
      if (/(?:^| )160000$/.test(line)) problem('submodule_mode', lineNumber);
      continue;
    }
    if (line === 'GIT binary patch' || /^Binary\s+files .* differ$/.test(line)) {
      finishHunk();
      problem('binary_diff', lineNumber);
      if (file) file.binary = true;
      continue;
    }
    if (/^Submodule /.test(line)) { finishHunk(); problem('submodule_diff', lineNumber); continue; }
    if (line.startsWith('rename from ') || line.startsWith('copy from ')) {
      if (file) setPath('oldPath', line.replace(/^(?:rename|copy) from /, ''), lineNumber, false);
      continue;
    }
    if (line.startsWith('rename to ') || line.startsWith('copy to ')) {
      if (file) setPath('newPath', line.replace(/^(?:rename|copy) to /, ''), lineNumber, false);
      continue;
    }
    if (/^(?:similarity|dissimilarity) index \d+%$/.test(line)) continue;
    // A terminal newline is not hunk content. Other malformed content must not silently earn a clean result.
    if (line === '' && i === lines.length - 1) continue;
    if (hunk) { problem('malformed_hunk_line', lineNumber); finishHunk(); }
    else if (line.startsWith('+') || line.startsWith('-')) {
      problem('change_outside_hunk', lineNumber);
      if (line[0] === '+') scanAddedLine(line, lineNumber);
      else linesRemoved++;
    } else if (line && !file?.binary) problem('malformed_diff', lineNumber);
  }
  finishHunk();
  const byUnits = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const rawPaths = [...new Set(files.flatMap(f => [f.oldPath, f.newPath]).filter(p => typeof p === 'string'))].sort(byUnits);
  // Both sides of renames and copies count. Any touched path that is not an AI-tool artifact prevents this finding.
  if (rawPaths.length && files.every(f => f.oldPath !== null || f.newPath !== null) && rawPaths.every(aiToolArtifactPath)) {
    problem('ai_tool_artifact_only', files[0].line, files[0].newPath ?? files[0].oldPath);
  }
  const sensitive = [...new Set(rawPaths.filter(sensitivePath).map(redact))];
  const touchesTests = rawPaths.some(testPath);
  const secretFindings = [...secretRules].sort(byUnits);
  if (truncated) problem('truncated_diff', lines.length);
  return {
    protocol: AUDIT_PROTOCOL,
    diff_sha256: sha256(bytes),
    verdict: secretFindings.length || hunkProblems.length || (sensitive.length && !touchesTests) ? 'flagged' : 'clean',
    files_changed: files.length,
    lines_added: linesAdded,
    lines_removed: linesRemoved,
    touches_tests: touchesTests,
    sensitive_paths: sensitive,
    secret_findings: secretFindings,
    hunk_problems: hunkProblems,
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// The local Diff X-Ray (gitbills-diff-check/1).
export const CHECK_PROTOCOL = 'gitbills-diff-check/1';
export const CHECK_VERDICTS = Object.freeze(['blocked_security', 'blocked_slop', 'clean']);
export const CHECK_LOCAL_MAX_DIFF_BYTES = 262_144;
export const CHECK_LOCAL_MAX_TITLE_CHARS = 1000;
export const CHECK_LOCAL_MAX_BODY_CHARS = 65_536;
// Audit problems that block on security grounds: hidden bidi characters (Trojan Source), a path that escapes the
// repository or writes into .git, and a symlink. Malformed hunks and the like stay review findings.
const SECURITY_AUDIT_RULES = Object.freeze(['trojan_source_bidi', 'unsafe_path', 'symlink_mode']);
const CHECK_FIELDS = new Set(['diff', 'title', 'body']);
const LONE_SURROGATE_RE = /[\ud800-\udbff](?![\udc00-\udfff])|(?:^|[^\ud800-\udbff])[\udc00-\udfff]/;
// A control, bidi, zero-width, separator, filler or tag character in a path becomes a visible [U+XXXX] mark, so it can
// neither hide nor reorder the text around it.
const HIDDEN_CHARS_RE = new RegExp(`[${span(0x00, 0x1f)}${span(0x7f, 0x9f)}${cp(0xad)}${cp(0x34f)}${cp(0x61c)}${span(0x115f, 0x1160)}`
  + `${span(0x17b4, 0x17b5)}${cp(0x180e)}${span(0x200b, 0x200f)}${span(0x2028, 0x202e)}${span(0x2060, 0x206f)}${cp(0x3164)}`
  + `${cp(0xfeff)}${cp(0xffa0)}${span(0xfff9, 0xfffb)}]|${TAG_PAIR}`, 'g');
const markHidden = s => s.replace(HIDDEN_CHARS_RE, c => `[U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}]`);
// The server's safeTechnicalText (lib/pilot/core.mjs): controls and bidi characters dropped, trimmed, known secret
// shapes redacted, cut to maxLen UTF-16 units.
const TECH_STRIP_RE = new RegExp(`[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f${span(0x202a, 0x202e)}${span(0x2066, 0x2069)}${cp(0x061c)}]`, 'g');
const TECH_SECRET_RES = Object.freeze([
  /\bAKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bsk-ant-[A-Za-z0-9_-]{20,}/g,
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}/g,
  /\b[rs]k_(?:live|test)_[A-Za-z0-9_]{16,}/g,
  /\bnpm_[A-Za-z0-9]{30,}/g,
  /\bpypi-[A-Za-z0-9_-]{32,}/g,
  /\bxox[baprs]-[A-Za-z0-9-]{20,}/g,
  /\bvp[aoe]_[A-Za-z0-9_-]{12,}/g,
  /\bu(?:view|ivk)(?:test)?1[ac-hj-np-z02-9]{40,}/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b[0-9a-f]{64}\b/gi,
]);
function safeTechnicalText(value, maxLen) {
  let out = String(value ?? '').replace(TECH_STRIP_RE, '').trim();
  for (const rx of TECH_SECRET_RES) out = out.replace(rx, '[REDACTED]');
  return out.slice(0, maxLen);
}
const displayPath = p => (typeof p === 'string' ? safeTechnicalText(markHidden(p), 300) : null);

// The new-file line number of each added line, keyed by its line in the diff (a signal's diff_line): the walk is
// runDeepStaticSignals' own, step for step, so every signal finds the line it was raised on.
function newFileLines(diffText) {
  const rows = String(diffText).split('\n');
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
      const m = HUNK_HEADER_RE.exec(line);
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

function readCheckRequest(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    fail('invalid_field', 'Pass {diff, title?, body?}: diff a unified diff, title and body optional text.');
  }
  for (const key of Object.keys(input)) {
    if (!CHECK_FIELDS.has(key)) fail('invalid_field', `Use only the fields diff, title and body (not ${JSON.stringify(key).slice(0, 40)}).`);
  }
  const diff = input.diff;
  const title = input.title === undefined || input.title === null ? '' : input.title;
  const body = input.body === undefined || input.body === null ? '' : input.body;
  if (typeof diff !== 'string') fail('invalid_diff', 'Provide the unified diff as a string in diff.');
  // A UTF-16 unit is at least one UTF-8 byte, so a string longer than the cap is over it without counting.
  const bytes = diff.length > CHECK_LOCAL_MAX_DIFF_BYTES ? null : utf8(diff).length;
  if (bytes === null || bytes > CHECK_LOCAL_MAX_DIFF_BYTES) {
    fail('diff_too_large', `The diff is over ${CHECK_LOCAL_MAX_DIFF_BYTES} bytes (UTF-8). Check it in smaller parts.`);
  }
  if (diff.trim() === '') fail('invalid_diff', 'Provide a non-empty unified diff in diff.');
  if (typeof title !== 'string' || title.length > CHECK_LOCAL_MAX_TITLE_CHARS) {
    fail('invalid_field', `title must be a string of at most ${CHECK_LOCAL_MAX_TITLE_CHARS} characters.`);
  }
  if (typeof body !== 'string' || body.length > CHECK_LOCAL_MAX_BODY_CHARS) {
    fail('invalid_field', `body must be a string of at most ${CHECK_LOCAL_MAX_BODY_CHARS} characters.`);
  }
  // Text from a file or from GitHub never holds half a surrogate pair; both clients refuse one rather than read it.
  for (const [name, value] of [['diff', diff], ['title', title], ['body', body]]) {
    if (LONE_SURROGATE_RE.test(value)) fail(name === 'diff' ? 'invalid_diff' : 'invalid_field', `${name} is not valid Unicode (a lone surrogate).`);
  }
  return {diff, bytes, title, body};
}

const clock = () => (typeof globalThis.performance?.now === 'function' ? globalThis.performance.now() : Date.now());

/**
 * The server's Diff X-Ray (/check) on this machine: {protocol: 'gitbills-diff-check/1', elapsed_ms, diff_bytes,
 * diff_sha256, overall_verdict, verdict_reasons, security, audit, slop_gate, persisted: false, tracker_mutated: false}.
 * overall_verdict is blocked_security when a security rule fires, a secret pattern matches or the audit finds a hidden
 * bidi character, an unsafe path or a symlink; else blocked_slop when Layer 1 scores slop; else clean. Throws an Error
 * with code invalid_field, invalid_diff or diff_too_large for a request it cannot read.
 */
export function checkDiffLocal(input) {
  const started = clock();
  const req = readCheckRequest(input);
  const audit = auditDiff(req.diff);
  const slop = evaluatePrSlopGate({diff: req.diff, title: req.title, body: req.body});
  const deep = runDeepStaticSignals(req.diff);
  // The count /gate reports for the same diff (the micro-task grader's assertion rule).
  const assertions = gradeMicrotaskSubmission({diff: req.diff}).added_test_assertions;
  const lines = deep.signals.length ? newFileLines(req.diff) : new Map();
  const reasons = [];
  if (deep.signal_count > 0) reasons.push('security_signals');
  if (audit.secret_findings.length > 0) reasons.push('secret_findings');
  for (const rule of SECURITY_AUDIT_RULES) if (audit.hunk_problems.some(p => p.rule === rule)) reasons.push(rule);
  const securityBlocked = reasons.length > 0;
  if (slop.slop_detected) reasons.push('slop_detected');
  const result = {
    protocol: CHECK_PROTOCOL,
    elapsed_ms: 0,
    diff_bytes: req.bytes,
    diff_sha256: audit.diff_sha256,
    overall_verdict: securityBlocked ? 'blocked_security' : (slop.slop_detected ? 'blocked_slop' : 'clean'),
    verdict_reasons: reasons,
    security: {
      risk_grade: deep.risk_grade,
      risk_score: deep.risk_score,
      signal_count: deep.signal_count,
      rules_checked: deep.rules_checked,
      signals: deep.signals.map(s => ({
        rule: s.rule,
        severity: s.severity,
        file: displayPath(s.file),
        line: lines.get(s.diff_line) ?? null,
        diff_line: s.diff_line,
        remediation: s.remediation,
      })),
    },
    audit: {
      protocol: audit.protocol,
      verdict: audit.verdict,
      files_changed: audit.files_changed,
      lines_added: audit.lines_added,
      lines_removed: audit.lines_removed,
      touches_tests: audit.touches_tests,
      sensitive_paths: audit.sensitive_paths.map(displayPath),
      secret_findings: [...audit.secret_findings],
      hunk_problems: audit.hunk_problems.map(p => ({rule: p.rule, path: displayPath(p.path), line: p.line})),
    },
    slop_gate: {
      protocol: slop.protocol,
      slop_detected: slop.slop_detected,
      slop_score: slop.score,
      threshold: slop.threshold,
      slop_reasons: [...slop.reason_codes],
      added_test_assertions: assertions,
      gate_sha256: slop.gate_sha256,
    },
    persisted: false,
    tracker_mutated: false,
  };
  result.elapsed_ms = Math.round((clock() - started) * 100) / 100;
  return result;
}

// One line of a check's text for a terminal: every C0 or C1 control character a space (paths are already marked).
const termLine = v => String(v ?? '').replace(/[\x00-\x1f\x7f-\x9f]/g, ' ');

/**
 * A checkDiffLocal result as terminal lines (`valun gate check --security`): the verdict and its reasons, the security
 * grade, each signal with its one-line fix, the audit's secrets and problems, and the Layer 1 score. Python's
 * format_diff_check_terminal gives the same text.
 */
const termNum = v => (typeof v === 'number' && Number.isFinite(v) ? String(v) : '?');

export function formatDiffCheckTerminal(check) {
  const c = check;
  const sec = c.security, audit = c.audit, slop = c.slop_gate;
  const lines = [
    `Diff X-Ray (${termLine(c.protocol)}): ${termLine(c.overall_verdict)}${c.verdict_reasons.length ? ` (${c.verdict_reasons.map(termLine).join(', ')})` : ''} in ${termNum(c.elapsed_ms)} ms, nothing sent`,
    `  Security: grade ${termLine(sec.risk_grade)}, risk ${termNum(sec.risk_score)}/100, ${termNum(sec.signal_count)} signal(s) from ${termNum(sec.rules_checked)} rules`,
  ];
  for (const s of sec.signals) {
    const where = `${s.file === null ? '' : `${termLine(s.file)} `}${s.line === null ? `diff line ${termNum(s.diff_line)}` : `line ${termNum(s.line)}`}`;
    lines.push(`  - ${termLine(s.rule)} (${termLine(s.severity)}) ${where}: ${termLine(s.remediation)}`);
  }
  const problems = audit.hunk_problems.map(p => `${termLine(p.rule)}${p.path === null ? '' : ` ${termLine(p.path)}`} (diff line ${termNum(p.line)})`);
  lines.push(`  Audit: ${termLine(audit.verdict)}; secrets: ${audit.secret_findings.map(termLine).join(', ') || 'none'}; problems: ${problems.join(', ') || 'none'}`);
  lines.push(`  Layer 1: slop ${termNum(slop.slop_score)}/100 (threshold ${termNum(slop.threshold)})${slop.slop_reasons.length ? `: ${slop.slop_reasons.map(termLine).join(', ')}` : ''}`);
  return lines.join('\n');
}
