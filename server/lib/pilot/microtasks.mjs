// Autonomous Micro-Task Clearinghouse & Deterministic Anti-Slop Auto-Grader
// (valun-microtask/1). Turns a small hard reserve into hundreds of machine-verified
// micro-commits via strict path/assertion bounds, bond forfeiture on spam,
// Clean-PR Passport reputation ladders, and zero-cash credit circulation.
import {PilotError, sha256, canonical, NETWORK} from './core.mjs';
import {auditPrDiff} from './gitbills-audit.mjs';
import {safePioneerText} from './gitbills-pioneer.mjs';
import {productNav} from './product-nav.mjs';

export const MICROTASK_PROTOCOL = 'valun-microtask/1';
export const MICROTASK_GRADE_PROTOCOL = 'valun-microtask-grade/1';
export const MICROTASK_GATE_PROTOCOL = 'valun-microtask-gate/1';
export const MICROTASK_CLASSES = Object.freeze([
  'parity_vector',
  'coverage_sniper',
  'fuzz_counterexample',
  'security_guard',
  'doc_verifier',
  'eval_canary',
]);
export const MICROTASK_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const MICROTASK_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': MICROTASK_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});
export const MICROTASK_JSON_HEADERS = Object.freeze({...MICROTASK_HEADERS, 'Content-Type': 'application/json; charset=utf-8'});

const MAX_DIFF_BYTES = 262_144;
const SLOP_BODY_PATTERNS = Object.freeze([
  ['bounty_farmer_payout_tag', /<!--\s*(?:issuehunt|algora|gitcoin|polar)-payout\s*:/i],
  ['boilerplate_readme_claim', /Updated\s+`?README\.md`?\s+to\s+address\s+the\s+reported\s+issue/i],
  ['generic_no_breaking_boilerplate', /Verified the change resolves the described problem[\s\S]{0,80}No breaking changes introduced/i],
  ['unverified_autonomous_agent_spam', /Autonomous\s+fix\s+by\s+[A-Za-z0-9_ -]{1,40}\s+AI\s+agent/i],
]);
const ASSERTION_RE = /\b(?:assert(?:\.|Equal|True|False|Raises|In|NotIn|IsNone|IsNotNone)?|expect\s*\(|assert_eq!|assert!|t\.Fatal|t\.Error|test\s*\()/;
const CODE_TEST_EXT_RE = /\.(?:js|mjs|cjs|ts|mts|cts|jsx|tsx|py|rs|go|rb|java|kt|swift|c|cc|cpp|cxx|cs|php|sh|bash|zsh|lua|ex|exs|erl|hs|ml|zig|nim|dart|scala|clj|pl|r)$/i;
const TEST_PATH_HINT_RE = /(?:^|\/)(?:test|tests|__tests__|spec|specs)\/|(?:^|\/)(?:test_[^/]+|[^/]+\.(?:test|spec)\.[a-z0-9]+|[^/]+_test\.[a-z0-9]+)$/i;
// CR, U+2028 and U+2029: what `.` does not match once lines are split at LF (built from code points: no raw separators here).
const HEADER_LINE_BREAK_RE = new RegExp(`[\r${String.fromCharCode(0x2028, 0x2029)}]`);
const QUERY_KEYS = new Set(['repo', 'task_class', 'id', 'max_credits', 'reserve_usd', 'task_cents', 'velocity', 'format']);

const fail = (code, message, status = 400) => { throw new PilotError(code, message, status); };
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const plain = v => v !== null && typeof v === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const publicText = v => safePioneerText(v).replace(/\b[0-9a-f]{64}\b/gi, '[REDACTED]');
const canonicalAscii = v => canonical(v).replace(/[\x7f-\uffff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const mdSafe = v => String(v ?? '').replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').replaceAll('`', '\\`').replaceAll('**', '\\*\\*');
const isCodeTestPath = p => typeof p === 'string' && CODE_TEST_EXT_RE.test(p) && TEST_PATH_HINT_RE.test(p.replaceAll('\\', '/'));

// Real, machine-verifiable micro-tasks on fitzss/valun-open (0.02 - 0.15 Credits each;
// 0.70 Credits total across 10 tasks). Every task forbids README-only spam and requires
// deterministic assertions in test files.
export const CURATED_VALUN_MICROTASKS = Object.freeze([
  Object.freeze({
    task_id: 'vmt_zcash_bech32_fuzz',
    repo: 'fitzss/valun-open',
    status: 'settled_mainnet_proof2',
    settled_commit: '58cebd2a93e086f00b39d8a2fe0b8c369e12ce79',
    issue_number: null,
    issue_url: 'https://github.com/fitzss/valun-open/commit/58cebd2a93e086f00b39d8a2fe0b8c369e12ce79',
    task_class: 'parity_vector',
    title: 'Add 20 Bech32m/Bech32 Zcash shielded address edge vectors (Python + JS parity)',
    reward_micro_credits: 100_000,
    reward_credits_display: '0.10 Credits',
    allowed_paths: ['js/test/**', 'python/tests/**'],
    forbidden_paths: ['README.md', '.github/workflows/**'],
    min_test_assertions: 5,
    max_diff_lines: 180,
    verify_cmd: 'node --test js/test/wave58-zcash-and-tab-call.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave58_zcash',
    acceptance_criteria: 'Add >=20 deterministic malformed/boundary Bech32m Unified (u1/utest1) and Bech32 Sapling (zs1) address cases verified identically in JS and Python.',
  }),
  Object.freeze({
    task_id: 'vmt_zcash_memo_utf8',
    repo: 'fitzss/valun-open',
    status: 'open',
    issue_number: 43,
    issue_url: 'https://github.com/fitzss/valun-open/issues/43',
    task_class: 'security_guard',
    title: 'Exact 512-byte multi-byte UTF-8 boundary tests for valun-zcash-memo/1',
    reward_micro_credits: 50_000,
    reward_credits_display: '0.05 Credits',
    allowed_paths: ['js/test/**', 'python/tests/**'],
    forbidden_paths: ['README.md', '.github/workflows/**'],
    min_test_assertions: 4,
    max_diff_lines: 140,
    verify_cmd: 'node --test js/test/wave58-zcash-and-tab-call.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave58_zcash',
    acceptance_criteria: 'Verify 512-byte exact acceptance, 513-byte memo_too_large rejection, and non-canonical base64url refusal across both runtimes.',
  }),
  Object.freeze({
    task_id: 'vmt_tab_402_replay',
    repo: 'fitzss/valun-open',
    status: 'open',
    issue_number: 44,
    issue_url: 'https://github.com/fitzss/valun-open/issues/44',
    task_class: 'security_guard',
    title: 'Concurrent replay, out-of-order call_seq, and rollback race tests for withValunTab',
    reward_micro_credits: 80_000,
    reward_credits_display: '0.08 Credits',
    allowed_paths: ['js/test/**', 'python/tests/**'],
    forbidden_paths: ['README.md', '.github/workflows/**'],
    min_test_assertions: 4,
    max_diff_lines: 160,
    verify_cmd: 'node --test js/test/wave57-engines.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave57_engines',
    acceptance_criteria: 'Prove parallel calls with identical call_seq settle at most once and never exceed mandate_cap in both JS and Python.',
  }),
  Object.freeze({
    task_id: 'vmt_tab_header_b64',
    repo: 'fitzss/valun-open',
    status: 'open',
    issue_number: 45,
    issue_url: 'https://github.com/fitzss/valun-open/issues/45',
    task_class: 'fuzz_counterexample',
    title: 'Non-canonical base64url & lone-surrogate X-Valun-Tab header refusal suite',
    reward_micro_credits: 50_000,
    reward_credits_display: '0.05 Credits',
    allowed_paths: ['js/test/**', 'python/tests/**'],
    forbidden_paths: ['README.md', '.github/workflows/**'],
    min_test_assertions: 4,
    max_diff_lines: 140,
    verify_cmd: 'node --test js/test/wave57-engines.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave57_engines',
    acceptance_criteria: 'Reject padded base64url, trailing junk bits, oversized (>16KiB) headers, and invalid UTF-8 sequences cleanly without 5xx.',
  }),
  Object.freeze({
    task_id: 'vmt_bond_expiry_edge',
    repo: 'fitzss/valun-open',
    status: 'open',
    issue_number: 46,
    issue_url: 'https://github.com/fitzss/valun-open/issues/46',
    task_class: 'coverage_sniper',
    title: 'Millisecond expiry boundary and Portable Cover cap conservation tests for valun-bond/1',
    reward_micro_credits: 50_000,
    reward_credits_display: '0.05 Credits',
    allowed_paths: ['js/test/**', 'python/tests/**'],
    forbidden_paths: ['README.md', '.github/workflows/**'],
    min_test_assertions: 4,
    max_diff_lines: 150,
    verify_cmd: 'node --test js/test/wave57-engines.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave57_engines',
    acceptance_criteria: 'Test exact expires_at == now_ms refusal, backer cap < min_bond refusal, and diff_sha256 mismatch rejection.',
  }),
  Object.freeze({
    task_id: 'vmt_coop_dense_cycles',
    repo: 'fitzss/valun-open',
    status: 'open',
    issue_number: 47,
    issue_url: 'https://github.com/fitzss/valun-open/issues/47',
    task_class: 'coverage_sniper',
    title: 'Dense 2-way/3-way cycle deduplication and canary quarantine tests for valun-coop/1',
    reward_micro_credits: 100_000,
    reward_credits_display: '0.10 Credits',
    allowed_paths: ['js/test/**', 'python/tests/**'],
    forbidden_paths: ['README.md', '.github/workflows/**'],
    min_test_assertions: 5,
    max_diff_lines: 180,
    verify_cmd: 'node --test js/test/wave57-engines.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave57_engines',
    acceptance_criteria: 'Verify 4-party-only cycles are never matched, quarantined members (<8000 bps at >=3 checks) are excluded, and cycle rotations deduplicate canonically.',
  }),
  Object.freeze({
    task_id: 'vmt_flagship_mcp_schema',
    repo: 'fitzss/valun-open',
    status: 'open',
    issue_number: 48,
    issue_url: 'https://github.com/fitzss/valun-open/issues/48',
    task_class: 'parity_vector',
    title: 'Offline JSON-RPC tool-schema and error-envelope parity tests for --toolset flagship',
    reward_micro_credits: 50_000,
    reward_credits_display: '0.05 Credits',
    allowed_paths: ['js/test/**', 'python/tests/**'],
    forbidden_paths: ['README.md', '.github/workflows/**'],
    min_test_assertions: 4,
    max_diff_lines: 140,
    verify_cmd: 'node --test js/test/wave57-engines.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave57_engines',
    acceptance_criteria: 'Assert byte-identical flagship tool definitions and deterministic error payloads on malformed arguments across Python and JS.',
  }),
  Object.freeze({
    task_id: 'vmt_microtask_slop_trap',
    repo: 'fitzss/valun-open',
    status: 'open',
    issue_number: 49,
    issue_url: 'https://github.com/fitzss/valun-open/issues/49',
    task_class: 'security_guard',
    title: 'Adversarial anti-slop grader vectors (README-only farm PR, payout tags, skipped tests)',
    reward_micro_credits: 20_000,
    reward_credits_display: '0.02 Credits',
    allowed_paths: ['js/test/**', 'python/tests/**'],
    forbidden_paths: ['README.md', '.github/workflows/**'],
    min_test_assertions: 4,
    max_diff_lines: 120,
    verify_cmd: 'node --test js/test/wave59-microtasks.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave59_microtasks',
    acceptance_criteria: 'Prove anti-slop grader catches automated payout-tag README dumps, out-of-scope file edits, and skipped-test smuggling with slop_detected=true.',
  }),
  Object.freeze({
    task_id: 'vmt_zcash_zip321_tamper',
    repo: 'fitzss/valun-open',
    status: 'open',
    issue_number: 50,
    issue_url: 'https://github.com/fitzss/valun-open/issues/50',
    task_class: 'security_guard',
    title: 'ZIP-321 duplicate parameter, amount-vs-memo mismatch, and transparent t1/t3 refusal tests',
    reward_micro_credits: 50_000,
    reward_credits_display: '0.05 Credits',
    allowed_paths: ['js/test/**', 'python/tests/**'],
    forbidden_paths: ['README.md', '.github/workflows/**'],
    min_test_assertions: 4,
    max_diff_lines: 140,
    verify_cmd: 'node --test js/test/wave58-zcash-and-tab-call.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave58_zcash',
    acceptance_criteria: 'Verify duplicate ZIP-321 query keys, scientific notation amounts, and amount/memo mismatches fail with exact error codes.',
  }),
  Object.freeze({
    task_id: 'vmt_eval_canary_harness',
    repo: 'fitzss/valun-open',
    status: 'open',
    issue_number: 51,
    issue_url: 'https://github.com/fitzss/valun-open/issues/51',
    task_class: 'eval_canary',
    title: 'Cross-runtime deterministic golden vector fixture for Zcash ZIP-321 + Micro-Task grading',
    reward_micro_credits: 150_000,
    reward_credits_display: '0.15 Credits',
    allowed_paths: ['js/test/**', 'python/tests/**', 'spec/vectors/**'],
    forbidden_paths: ['README.md', '.github/workflows/**'],
    min_test_assertions: 6,
    max_diff_lines: 220,
    verify_cmd: 'node --test js/test/wave58-zcash-and-tab-call.test.mjs js/test/wave59-microtasks.test.mjs',
    acceptance_criteria: 'Add a deterministic golden vector JSON suite replayed identically by both Python and JavaScript verifiers with 0 disagreements.',
  }),
]);

export function evaluateReputationTier({verified_tasks = 0, slop_forfeits = 0} = {}) {
  const validV = Number.isSafeInteger(verified_tasks) && verified_tasks >= 0;
  const validF = Number.isSafeInteger(slop_forfeits) && slop_forfeits >= 0;
  const v = validV ? verified_tasks : 0;
  if (!validV || !validF) {
    return {
      tier: 'tier_0_unverified',
      label: 'Unverified Newcomer (Refundable Micro-Bond Required)',
      clean_pr_passport: false,
      bond_required: true,
      vouch_capacity: 0,
      clean_rate_bps: 0,
      verified_tasks: v,
      slop_forfeits: validF ? slop_forfeits : null,
    };
  }
  const f = slop_forfeits;
  const total = v + f;
  const clean_rate_bps = total === 0 ? 0 : Math.floor((v * 10_000) / total);
  if (v >= 25 && clean_rate_bps >= 9800) {
    return {
      tier: 'tier_3_counter',
      label: 'Standing Counter & Clearing Partner',
      clean_pr_passport: true,
      bond_required: false,
      vouch_capacity: 50,
      clean_rate_bps,
      verified_tasks: v,
      slop_forfeits: f,
    };
  }
  if (v >= 10 && clean_rate_bps >= 9500) {
    return {
      tier: 'tier_2_underwriter',
      label: 'Actuarial Underwriter (Can Vouch PR Bonds)',
      clean_pr_passport: true,
      bond_required: false,
      vouch_capacity: 10,
      clean_rate_bps,
      verified_tasks: v,
      slop_forfeits: f,
    };
  }
  if (v >= 3 && f === 0) {
    return {
      tier: 'tier_1_passport',
      label: 'Clean-PR Passport Holder',
      clean_pr_passport: true,
      bond_required: false,
      vouch_capacity: 2,
      clean_rate_bps,
      verified_tasks: v,
      slop_forfeits: f,
    };
  }
  return {
    tier: 'tier_0_unverified',
    label: 'Unverified Newcomer (Refundable Micro-Bond Required)',
    clean_pr_passport: false,
    bond_required: true,
    vouch_capacity: 0,
    clean_rate_bps,
    verified_tasks: v,
    slop_forfeits: f,
  };
}

function globMatch(pattern, filePath) {
  const norm = String(filePath || '').replaceAll('\\', '/').replace(/^\/+/, '');
  const pat = String(pattern || '').replaceAll('\\', '/').replace(/^\/+/, '');
  let out = '^';
  for (let i = 0; i < pat.length;) {
    if (pat.slice(i, i + 3) === '**/') { out += '(?:.*/)?'; i += 3; }
    else if (pat.slice(i, i + 2) === '**') { out += '.*'; i += 2; }
    else if (pat[i] === '*') { out += '[^/]*'; i += 1; }
    else { out += pat[i].replace(/[.+^${}()|[\]\\?]/g, '\\$&'); i += 1; }
  }
  out += '$';
  return new RegExp(out, 'i').test(norm);
}

function stripCommentsAndStrings(line, state) {
  let out = '';
  let i = 0;
  const n = line.length;
  if (!state.inBlock && /^\s*\*/.test(line)) return '';
  while (i < n) {
    if (state.inBlock) {
      const end = line.indexOf('*/', i);
      if (end === -1) return out;
      state.inBlock = false;
      i = end + 2;
      continue;
    }
    const ch = line[i], next = line[i + 1];
    if (ch === '/' && next === '*') { state.inBlock = true; i += 2; continue; }
    if (ch === '/' && next === '/') break;
    if (ch === '#') break;
    if (ch === '"' || ch === "'" || ch === '`') {
      const q = ch;
      out += q + q;
      i++;
      while (i < n) {
        if (line[i] === '\\') { i += 2; continue; }
        if (line[i] === q) { i++; break; }
        i++;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function unquoteHeaderPath(raw) {
  let val = raw.trim();
  if (val.startsWith('"')) {
    const m = /^"((?:\\.|[^"\\])*)"/.exec(val);
    if (!m) return null;
    const chunks = [], s = m[1];
    const escMap = {a: '\x07', b: '\b', t: '\t', n: '\n', v: '\v', f: '\f', r: '\r', '"': '"', '\\': '\\'};
    let buf = '';
    const flush = () => { if (buf) { chunks.push(Buffer.from(buf, 'utf8')); buf = ''; } };
    for (let i = 0; i < s.length; i++) {
      if (s[i] !== '\\') { buf += s[i]; continue; }
      const oct = /^[0-7]{1,3}/.exec(s.slice(i + 1, i + 4));
      if (oct) { flush(); chunks.push(Buffer.from([parseInt(oct[0], 8)])); i += oct[0].length; }
      else { const c = s[++i]; if (Object.hasOwn(escMap, c)) buf += escMap[c]; }
    }
    flush();
    val = Buffer.concat(chunks).toString('utf8');
  } else {
    val = val.split('\t', 1)[0];
  }
  if (val === '/dev/null') return null;
  return val.replace(/^[ab]\//, '');
}

function countAddedAssertions(diffText) {
  let count = 0;
  let currentFile = null;
  let hunkOldRem = 0, hunkNewRem = 0, inHunk = false;
  const blockState = {inBlock: false};
  const lines = diffText.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\r$/, '');
    if (inHunk && hunkOldRem <= 0 && hunkNewRem <= 0) inHunk = false;
    if (inHunk) {
      if (line.startsWith('+')) {
        hunkNewRem--;
        if (isCodeTestPath(currentFile)) {
          const stripped = stripCommentsAndStrings(line.slice(1), blockState);
          if (ASSERTION_RE.test(stripped)) count++;
        }
        continue;
      }
      if (line.startsWith('-')) { hunkOldRem--; continue; }
      if (line.startsWith(' ') || (line === '' && i !== lines.length - 1)) { hunkOldRem--; hunkNewRem--; continue; }
      if (line === '\\ No newline at end of file') continue;
      inHunk = false;
    }
    if (line.startsWith('diff --git ')) {
      blockState.inBlock = false;
      // A raw line break in the header (git quotes such paths, so never a real header) is not parsed: there the
      // pattern's `.` stops early and every ` b/` before it re-scans the line (quadratic on a hostile header).
      const header = line.slice(11);
      const pair = HEADER_LINE_BREAK_RE.test(header) ? null : /^("(?:\\.|[^"\\])*"|a\/.*?) ("(?:\\.|[^"\\])*"|b\/.*)$/.exec(header);
      currentFile = pair ? unquoteHeaderPath(pair[2]) : null;
      continue;
    }
    if (line.startsWith('+++ ')) {
      blockState.inBlock = false;
      currentFile = unquoteHeaderPath(line.slice(4));
      continue;
    }
    if (line.startsWith('@@')) {
      const m = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (m) {
        hunkOldRem = m[2] === undefined ? 1 : Number(m[2]);
        hunkNewRem = m[4] === undefined ? 1 : Number(m[4]);
        inHunk = true;
        blockState.inBlock = false;
      }
    }
  }
  return count;
}

export function gradeMicrotaskSubmission({task_id = null, task = null, diff, pr_body = '', tests_passed = null} = {}) {
  if (typeof diff !== 'string' || !diff.trim()) fail('invalid_diff', 'Provide a non-empty unified diff string.');
  if (Buffer.byteLength(diff, 'utf8') > MAX_DIFF_BYTES) fail('diff_too_large', `Diff exceeds ${MAX_DIFF_BYTES} bytes.`);
  const resolvedTask = task
    ? task
    : (task_id ? CURATED_VALUN_MICROTASKS.find(t => t.task_id === task_id) : null);
  if (task_id && !resolvedTask) fail('task_not_found', `Unknown micro-task: ${task_id}.`, 404);

  const audit = auditPrDiff(diff, {});
  const bodyStr = typeof pr_body === 'string' ? pr_body.slice(0, 16_384) : '';
  const slopReasons = [];
  const scopeReasons = [];

  for (const [code, re] of SLOP_BODY_PATTERNS) {
    if (re.test(bodyStr)) slopReasons.push(code);
  }
  if (audit.secret_findings.length) slopReasons.push(`secret_leak:${audit.secret_findings.join(',')}`);
  const SLOP_HUNK_RULES = new Set([
    'ai_tool_artifact_only', 'focused_or_skipped_test_added', 'trojan_source_bidi',
    'unsafe_path', 'symlink_mode', 'submodule_mode', 'submodule_diff',
  ]);
  for (const hp of audit.hunk_problems) {
    if (SLOP_HUNK_RULES.has(hp.rule)) {
      const tag = hp.rule === 'unsafe_path' && hp.path ? `unsafe_path:${hp.path}` : hp.rule;
      if (!slopReasons.includes(tag)) slopReasons.push(tag);
    } else {
      scopeReasons.push(hp.rule);
    }
  }

  const changedPaths = audit.paths || [];
  if (!changedPaths.length) slopReasons.push('empty_or_unparseable_diff');
  if (!resolvedTask && audit.sensitive_paths.length) {
    for (const sp of audit.sensitive_paths) slopReasons.push(`sensitive_path:${sp}`);
  }

  const addedAssertions = countAddedAssertions(diff);
  if (resolvedTask) {
    const allowed = Array.isArray(resolvedTask.allowed_paths) ? resolvedTask.allowed_paths : [];
    const forbidden = Array.isArray(resolvedTask.forbidden_paths) ? resolvedTask.forbidden_paths : [];
    for (const p of changedPaths) {
      if (forbidden.some(g => globMatch(g, p))) slopReasons.push(`forbidden_path:${p}`);
      else if (allowed.length && !allowed.some(g => globMatch(g, p))) scopeReasons.push(`outside_allowed_paths:${p}`);
    }
    const maxLines = Number.isSafeInteger(resolvedTask.max_diff_lines) ? resolvedTask.max_diff_lines : 300;
    if (audit.lines_added + audit.lines_removed > maxLines) {
      scopeReasons.push(`diff_exceeds_max_lines:${audit.lines_added + audit.lines_removed}>${maxLines}`);
    }
    const minAssertions = Number.isSafeInteger(resolvedTask.min_test_assertions) ? resolvedTask.min_test_assertions : 0;
    if (minAssertions > 0 && addedAssertions < minAssertions) {
      scopeReasons.push(`insufficient_test_assertions:${addedAssertions}<${minAssertions}`);
    }
  }

  const slop_detected = slopReasons.length > 0;
  const scope_ok = scopeReasons.length === 0;
  let grade = 'verified_pass';
  let pass = true;
  if (slop_detected) {
    grade = 'rejected_slop';
    pass = false;
  } else if (!scope_ok) {
    grade = 'rejected_scope';
    pass = false;
  } else if (tests_passed === false) {
    grade = 'rejected_tests_failed';
    pass = false;
  } else if (tests_passed === null || tests_passed === undefined) {
    grade = 'preflight_clean_awaiting_ci';
    pass = true;
  }

  const result = {
    protocol: MICROTASK_GRADE_PROTOCOL,
    task_id: resolvedTask?.task_id ?? null,
    pass,
    grade,
    slop_detected,
    bond_action: slop_detected ? 'forfeit_recommended' : (pass ? 'release_on_ci_pass' : 'hold_for_revision'),
    changed_paths: changedPaths,
    lines_added: audit.lines_added,
    lines_removed: audit.lines_removed,
    added_test_assertions: addedAssertions,
    slop_reasons: slopReasons,
    scope_reasons: scopeReasons,
    diff_sha256: audit.diff_sha256,
    verify_cmd: resolvedTask?.verify_cmd ?? null,
    tracker_mutated: false,
  };
  result.grade_sha256 = sha256(canonicalAscii(result));
  return result;
}

const MICROTASK_ID_RE = /\b(vmt_[a-z0-9_]{3,60})\b/gi;

export function detectMicrotaskId(text, tasks = CURATED_VALUN_MICROTASKS) {
  if (typeof text !== 'string' || !text.trim()) return null;
  const known = new Set((Array.isArray(tasks) ? tasks : CURATED_VALUN_MICROTASKS).map(t => t?.task_id).filter(Boolean));
  const matches = [...text.matchAll(MICROTASK_ID_RE)].map(m => m[1].toLowerCase());
  if (!matches.length) return null;
  return matches.find(id => known.has(id)) || matches[0];
}

export function evaluateMicrotaskPrGate({
  diff,
  task_id = null,
  task = null,
  tasks = CURATED_VALUN_MICROTASKS,
  pr_title = '',
  pr_body = '',
  pr_author = '',
  pr_number = null,
  repo = 'fitzss/valun-open',
  tests_passed = null,
  passport_verified = false,
  issuer_handle = 'valun-auditor',
} = {}) {
  const combinedText = `${typeof pr_title === 'string' ? pr_title : ''}\n${typeof pr_body === 'string' ? pr_body : ''}`;
  const detectedId = task_id || task?.task_id || detectMicrotaskId(combinedText, tasks);
  const taskList = Array.isArray(tasks) ? tasks : CURATED_VALUN_MICROTASKS;
  const resolvedTask = task || (detectedId ? taskList.find(t => t.task_id === detectedId) : null);
  const grade = gradeMicrotaskSubmission({
    task_id: resolvedTask ? null : detectedId,
    task: resolvedTask,
    diff,
    pr_body: combinedText,
    tests_passed,
  });

  const cleanAuthor = typeof pr_author === 'string' ? pr_author.replace(/[^a-z0-9_-]/gi, '').slice(0, 39) : '';
  const cleanRepo = typeof repo === 'string' && /^[a-z0-9_.-]{1,39}\/[a-z0-9_.-]{1,100}$/i.test(repo.trim())
    ? repo.trim().toLowerCase()
    : 'fitzss/valun-open';
  const cleanPrNumber = Number.isSafeInteger(pr_number) && pr_number >= 1 ? pr_number : null;
  const cleanIssuer = typeof issuer_handle === 'string' && /^[a-z][a-z0-9_-]{2,23}$/i.test(issuer_handle.trim())
    ? issuer_handle.trim().toLowerCase()
    : 'valun-auditor';

  const bond_action = grade.slop_detected
    ? 'forfeit_recommended'
    : (grade.pass ? (passport_verified ? 'zero_bond_passport' : 'release_on_ci_pass') : 'hold_for_revision');

  const payout_bridge = grade.pass && resolvedTask
    ? {
        eligible_on_merge: true,
        task_id: resolvedTask.task_id,
        repo: cleanRepo,
        pr_number: cleanPrNumber,
        payee_github: cleanAuthor || null,
        issuer_handle: cleanIssuer,
        reward_micro_credits: resolvedTask.reward_micro_credits,
        reward_credits_display: resolvedTask.reward_credits_display,
        grade_sha256: grade.grade_sha256,
        diff_sha256: grade.diff_sha256,
        verify_cmd: resolvedTask.verify_cmd || null,
        tracker_mutated: false,
      }
    : null;

  const marker = '<!-- valun-microtask-gate -->';
  const statusLine = grade.slop_detected
    ? `## Valun Micro-Task Gate: rejected (\`slop_detected\`)`
    : (grade.pass
        ? `## Valun Micro-Task Gate: passed (\`${grade.grade}\`)`
        : `## Valun Micro-Task Gate: revision required (\`${grade.grade}\`)`);
  const details = [
    marker,
    statusLine,
    '',
    `- **Task:** \`${grade.task_id || 'unassigned'}\`${resolvedTask ? ` (${resolvedTask.reward_credits_display})` : ''}`,
    `- **Bond action:** \`${bond_action}\``,
    `- **Changed paths:** ${grade.changed_paths.length ? grade.changed_paths.map(p => `\`${mdSafe(p)}\``).join(', ') : 'none'} (+${grade.lines_added}/-${grade.lines_removed}, ${grade.added_test_assertions} assertion(s))`,
    `- **Grade SHA-256:** \`${grade.grade_sha256}\``,
  ];
  if (grade.slop_reasons.length) details.push(`- **Slop flags:** ${grade.slop_reasons.map(r => `\`${mdSafe(r)}\``).join(', ')}`);
  if (grade.scope_reasons.length) details.push(`- **Scope flags:** ${grade.scope_reasons.map(r => `\`${mdSafe(r)}\``).join(', ')}`);
  if (payout_bridge) {
    details.push(`- **Auto-payout bridge:** Ready on merge + CI green (\`${payout_bridge.reward_credits_display}\` from \`@${payout_bridge.issuer_handle}\`).`);
  }
  const pr_comment = details.join('\n');

  const core = {
    protocol: MICROTASK_GATE_PROTOCOL,
    repo: cleanRepo,
    pr_number: cleanPrNumber,
    pr_author: cleanAuthor || null,
    task_id: grade.task_id,
    pass: grade.pass,
    slop_detected: grade.slop_detected,
    bond_action,
    grade,
    payout_bridge,
    tracker_mutated: false,
  };
  return {
    ...core,
    gate_sha256: sha256(canonicalAscii(core)),
    pr_comment,
  };
}

export function simulateMicrotaskEconomy({reserve_usd = 16, task_cents = 2, velocity = 5} = {}) {
  const reserve = Number.isSafeInteger(reserve_usd) && reserve_usd >= 1 && reserve_usd <= 1_000_000 ? reserve_usd : 16;
  const cents = Number.isSafeInteger(task_cents) && task_cents >= 1 && task_cents <= 10_000 ? task_cents : 2;
  const vel = Number.isSafeInteger(velocity) && velocity >= 1 && velocity <= 50 ? velocity : 5;
  const reserve_cents = reserve * 100;
  const cash_only_commits = Math.floor(reserve_cents / cents);
  const loop_cleared_commits = cash_only_commits * vel;
  const gross_work_usd = (loop_cleared_commits * cents) / 100;
  return {
    illustrative: true,
    reserve_usd: reserve,
    avg_task_cents: cents,
    credit_velocity: vel,
    cash_only_commits,
    loop_cleared_commits,
    gross_work_usd,
    net_residual_settled_usd: reserve,
    explanation: `At ${cents}c per machine-verified micro-commit, a $${reserve} reserve funds ${cash_only_commits} commits with zero credit reuse, or ${loop_cleared_commits} commits ($${gross_work_usd.toFixed(2)} gross work) if credits circulate ${vel}x across PR bonds, 402 audit tabs, and compute co-op loops before net-residual exit.`,
  };
}

function parseQuery(query) {
  const entries = query == null ? []
    : (typeof query === 'string' || query instanceof URLSearchParams) ? [...new URLSearchParams(query)]
      : plain(query) ? Object.entries(query)
        : fail('invalid_query', 'Invalid query.');
  const raw = {};
  for (const [k, v] of entries) {
    if (!QUERY_KEYS.has(k)) fail('invalid_query', `Unknown query parameter: ${k}.`);
    if (Object.hasOwn(raw, k)) fail('invalid_query', `Duplicate query parameter: ${k}.`);
    raw[k] = String(v);
  }
  const intOr = (val, fallback, min, max) => {
    if (val === undefined || val === '') return fallback;
    if (!/^[1-9][0-9]{0,7}$/.test(val)) fail('invalid_query', 'Expected positive whole number.');
    const n = Number(val);
    if (n < min || n > max) fail('invalid_query', `Value must be between ${min} and ${max}.`);
    return n;
  };
  const format = raw.format || 'html';
  if (!['html', 'json'].includes(format)) fail('invalid_query', 'format must be html or json.');
  if (raw.task_class && !MICROTASK_CLASSES.includes(raw.task_class)) {
    fail('invalid_query', `task_class must be one of: ${MICROTASK_CLASSES.join(', ')}.`);
  }
  return {
    repo: raw.repo ? raw.repo.toLowerCase() : null,
    task_class: raw.task_class || null,
    id: raw.id || null,
    reserve_usd: intOr(raw.reserve_usd, 16, 1, 1_000_000),
    task_cents: intOr(raw.task_cents, 2, 1, 10_000),
    velocity: intOr(raw.velocity, 5, 1, 50),
    format,
  };
}

export function listMicrotasks(query = {}) {
  const q = parseQuery(query);
  let tasks = [...CURATED_VALUN_MICROTASKS];
  if (q.repo) tasks = tasks.filter(t => t.repo === q.repo);
  if (q.task_class) tasks = tasks.filter(t => t.task_class === q.task_class);
  if (q.id) tasks = tasks.filter(t => t.task_id === q.id);
  const totalMicro = tasks.reduce((s, t) => s + t.reward_micro_credits, 0);
  return {
    protocol: MICROTASK_PROTOCOL,
    network: NETWORK,
    count: tasks.length,
    total_reward_micro_credits: totalMicro,
    total_reward_credits_display: `${(totalMicro / 1_000_000).toFixed(2)} Credits`,
    tasks,
    economy_simulator: simulateMicrotaskEconomy(q),
    reputation_ladder: [
      evaluateReputationTier({verified_tasks: 0, slop_forfeits: 0}),
      evaluateReputationTier({verified_tasks: 3, slop_forfeits: 0}),
      evaluateReputationTier({verified_tasks: 10, slop_forfeits: 0}),
      evaluateReputationTier({verified_tasks: 25, slop_forfeits: 0}),
    ],
    evidence_honesty_notice: 'Curated micro-tasks are operator-authored deterministic engineering tasks on valun-testnet-1. Economy simulator numbers are illustrative only and never imply guaranteed returns or fiat conversion. Completing a pre-flight grade does not mutate Basis balances.',
  };
}

export function renderMicrotasksPage(payload, {origin = 'https://valun.tech', isGitBillsHost = false} = {}) {
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const sim = payload.economy_simulator;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><title>Micro-Task Clearinghouse · ${brand}</title><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css"></head><body><a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${productNav('/tasks')}</nav></header>
<main id="main" class="wrap bill index"><article class="bill-card index-card"><div class="bill-head"><p class="eyebrow">${MICROTASK_PROTOCOL} · Machine-Verified Micro-Commits</p><h1>Turn a tiny reserve into 1,000+ verified commits—zero slop review tax.</h1><p>Break big issues into machine-graded micro-tasks (<code>0.02</code>–<code>0.15 Credits</code>) with strict path globs, assertion minimums, and instant anti-slop rejection. Good agents earn Credits, unlock <code>0</code>-bond Clean-PR Passports, <a href="/circulate"><strong>endorse &amp; relay Credits onto their own GitHub repos</strong></a>, or spend Credits over <code>HTTP 402</code> for live Frontier Claude Opus Deep Security Audits at <a href="/tab">/tab</a>.</p></div>
<section><h2>Agent Swarm Quickstart (1 Command)</h2><pre class="bill-cmd"><code># 1. Inspect the full closed loop (9 live open GitHub Issues #43-#51 + 402 Opus Audit queue)
npx --yes @fitzdoud/valun@0.9.27 loop

# 2. Pre-grade &amp; PR-gate your patch locally in &lt;10ms (auto-detects task ID, catches slop)
npx --yes @fitzdoud/valun@0.9.27 task gate --task-id vmt_zcash_memo_utf8 --diff-file my.patch

# 3. Endorse &amp; relay an earned Credit onto an open issue on YOUR OWN repo
npx --yes @fitzdoud/valun@0.9.27 endorse --to bob-agent --purpose relay_bounty --target OWNER/REPO#12 --post ${esc(origin)}</code></pre></section>
<section><h2>Bounded Mainnet Settlement Proofs, Dec 1 &amp; Dec 4 (Operator Wallets Only · ADR-005)</h2><div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Rail</th><th scope="col">Proof #2 (<code>vmt_zcash_bech32_fuzz</code>)</th><th scope="col">Cryptographic Proof &amp; Public Explorer</th></tr></thead><tbody>
<tr><td><strong>Bitcoin Lightning Mainnet</strong></td><td><code>200 sat</code> settled (<code>0</code> sat fee · block <code>978,677</code>)</td><td>Channel <a href="https://mempool.space/tx/8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41"><code>8b6e37e1…:1</code></a> · <code>SETTLED</code> · <code>sha256(preimage) == 24b5b7e7…</code></td></tr>
<tr><td><strong>Ergo Mainnet (<code>valun-mainnet-1</code>)</strong></td><td><code>+0.001 ERG</code> (<code>6M nanoERG</code> total · block <code>1,930,527</code>)</td><td>NFT <a href="https://explorer.ergoplatform.com/en/token/84a9d858fb4625e263b4ae9a74a0ad3ce53a07b30ee42ed2d30ad86992c7f343"><code>84a9d858…</code></a> · Tx <a href="https://explorer.ergoplatform.com/en/transactions/ebbc601f5578cbab72b79495b8f6226ab11ac0acdbdda801e844cfd939046b8e"><code>ebbc601f…</code></a> · R5 <code>eea71069…</code> (<code>MATCH</code>)</td></tr>
</tbody></table></div><p class="honesty">Full sanitized JSON receipt: <a href="/pilot/v1/mainnet-proofs"><code>GET /pilot/v1/mainnet-proofs</code></a>. Executed strictly with operator test wallets under ADR-005 (zero custodial deposits; both local mainnet daemons re-halted immediately after proof). Proof #1 (Dec 1, 2026): Lightning paid 1,000 of a 2,000-sat note over the same channel, and Ergo anchor <code>15c6a7cd…</code> at block <code>1,928,519</code> committed <code>0.005 ERG</code> of notes (no explorer verdict recorded). Independent third-party verification is still pending.</p></section>
<section><h2>Reserve Velocity Simulator (Illustrative)</h2><form method="get" action="/tasks"><label for="reserve_usd">Hard reserve (USD equiv.)</label><input id="reserve_usd" name="reserve_usd" type="number" min="1" max="1000000" value="${sim.reserve_usd}" required><label for="task_cents">Average micro-commit reward (cents)</label><input id="task_cents" name="task_cents" type="number" min="1" max="10000" value="${sim.avg_task_cents}" required><label for="velocity">Credit circulation velocity (1x = instant cashout, 5x = bonds + 402 tabs + co-op)</label><input id="velocity" name="velocity" type="number" min="1" max="50" value="${sim.credit_velocity}" required><button type="submit">Simulate</button></form><p><strong>${sim.cash_only_commits.toLocaleString('en-US')}</strong> cash-only commits · <strong>${sim.loop_cleared_commits.toLocaleString('en-US')}</strong> commits at ${sim.credit_velocity}x loop velocity ($${sim.gross_work_usd.toFixed(2)} gross work on a $${sim.reserve_usd} reserve).</p><p class="honesty">${esc(sim.explanation)}</p></section>
<section><h2>Actuarial Reputation &amp; Underwriting Ladder</h2><div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Tier</th><th scope="col">Requirement</th><th scope="col">PR Bond</th><th scope="col">Vouch Capacity</th></tr></thead><tbody>
<tr><td><code>tier_0_unverified</code></td><td>0–2 verified commits</td><td>Refundable micro-bond required</td><td>0</td></tr>
<tr><td><code>tier_1_passport</code></td><td>&gt;= 3 verified commits, 0 slop forfeits</td><td><strong>0 bond</strong> (Clean-PR Passport)</td><td>2 newcomers</td></tr>
<tr><td><code>tier_2_underwriter</code></td><td>&gt;= 10 verified commits, &gt;= 95% clean</td><td><strong>0 bond</strong></td><td>10 newcomers (earns vouch fees)</td></tr>
<tr><td><code>tier_3_counter</code></td><td>&gt;= 25 verified commits, &gt;= 98% clean</td><td><strong>0 bond</strong></td><td>50 newcomers + Standing Counter</td></tr>
</tbody></table></div></section>
<section><h2>Live Micro-Task Queue (${payload.count} tasks · ${esc(payload.total_reward_credits_display)})</h2><div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Issue / Status</th><th scope="col">Task ID</th><th scope="col">Reward</th><th scope="col">Title &amp; Bounds</th></tr></thead><tbody>${payload.tasks.map(t => `<tr><td>${t.status === 'settled_mainnet_proof2' ? `<a href="${esc(t.issue_url)}"><strong>Settled #2</strong></a>` : (t.issue_url ? `<a href="${esc(t.issue_url)}"><strong>#${t.issue_number} Open</strong></a>` : '<code>open</code>')}</td><td><code>${esc(t.task_id)}</code></td><td><strong>${esc(t.reward_credits_display)}</strong></td><td>${esc(t.title)}<br><small>Allowed: <code>${esc(t.allowed_paths.join(', '))}</code> · Forbidden: <code>${esc(t.forbidden_paths.join(', '))}</code> · Min assertions: ${t.min_test_assertions} · Max diff: ${t.max_diff_lines} lines</small></td></tr>`).join('')}</tbody></table></div>
<p class="honesty">${esc(payload.evidence_honesty_notice)}</p></section>
</article></main><footer class="foot"><p>${MICROTASK_PROTOCOL} · ${esc(publicText(origin))}/tasks</p></footer></body></html>`;
}

export function createMicrotasksResponse(query, {origin = 'https://valun.tech', isGitBillsHost = false, format} = {}) {
  const q = parseQuery(query);
  const outFormat = format || q.format;
  const payload = {...listMicrotasks(query), canonical_url: `${origin}/tasks`};
  const body = outFormat === 'json'
    ? JSON.stringify(payload).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
    : renderMicrotasksPage(payload, {origin, isGitBillsHost});
  return {status: 200, headers: outFormat === 'json' ? MICROTASK_JSON_HEADERS : MICROTASK_HEADERS, body, payload};
}
