/** Autonomous Micro-Task Clearinghouse & Anti-Slop Auto-Grader (valun-microtask/1). Browser-safe; zero Node built-ins. */
import {utf8} from './bytes.js';
import {canonical, sha256} from './engine_common.js';
import {auditUnifiedPatch} from './harness.js';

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
export const MAX_MICROTASK_DIFF_BYTES = 262_144;

const SLOP_BODY_PATTERNS = Object.freeze([
  ['bounty_farmer_payout_tag', /<!--\s*(?:issuehunt|algora|gitcoin|polar)-payout\s*:/i],
  ['boilerplate_readme_claim', /Updated\s+`?README\.md`?\s+to\s+address\s+the\s+reported\s+issue/i],
  ['generic_no_breaking_boilerplate', /Verified the change resolves the described problem[\s\S]{0,80}No breaking changes introduced/i],
  ['unverified_autonomous_agent_spam', /Autonomous\s+fix\s+by\s+[A-Za-z0-9_ -]{1,40}\s+AI\s+agent/i],
]);
const ASSERTION_RE = /\b(?:assert(?:\.|Equal|True|False|Raises|In|NotIn|IsNone|IsNotNone)?|expect\s*\(|assert_eq!|assert!|t\.Fatal|t\.Error|test\s*\()/;
const SKIP_TEST_RE = /\.\s*only\s*\(|\b(?:test|describe)\s*\.\s*skip\s*\(|@\s*(?:unittest\s*\.\s*skip(?:If|Unless)?|pytest\s*\.\s*mark\s*\.\s*skip(?:if)?)\b/;
const BIDI_RE = /[\u202a-\u202e\u2066-\u2069\u061c]/u;
// CR, U+2028 and U+2029: what `.` does not match once lines are split at LF (built from code points: no raw separators here).
const HEADER_LINE_BREAK_RE = new RegExp(`[${String.fromCharCode(0x0d, 0x2028, 0x2029)}]`);
const CODE_TEST_EXT_RE = /\.(?:js|mjs|cjs|ts|mts|cts|jsx|tsx|py|rs|go|rb|java|kt|swift|c|cc|cpp|cxx|cs|php|sh|bash|zsh|lua|ex|exs|erl|hs|ml|zig|nim|dart|scala|clj|pl|r)$/i;
const TEST_PATH_HINT_RE = /(?:^|\/)(?:test|tests|__tests__|spec|specs)\/|(?:^|\/)(?:test_[^/]+|[^/]+\.(?:test|spec)\.[a-z0-9]+|[^/]+_test\.[a-z0-9]+)$/i;
const mdSafe = v => String(v ?? '').replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').replaceAll('`', '\\`').replaceAll('**', '\\*\\*');
const isCodeTestPath = p => typeof p === 'string' && CODE_TEST_EXT_RE.test(p) && TEST_PATH_HINT_RE.test(p.replaceAll('\\', '/'));

function fail(code, message) {
  const err = new Error(message);
  err.code = code;
  throw err;
}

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
    return {tier: 'tier_0_unverified', label: 'Unverified Newcomer (Refundable Micro-Bond Required)', clean_pr_passport: false, bond_required: true, vouch_capacity: 0, clean_rate_bps: 0, verified_tasks: v, slop_forfeits: validF ? slop_forfeits : null};
  }
  const f = slop_forfeits;
  const total = v + f;
  const clean_rate_bps = total === 0 ? 0 : Math.floor((v * 10_000) / total);
  if (v >= 25 && clean_rate_bps >= 9800) {
    return {tier: 'tier_3_counter', label: 'Standing Counter & Clearing Partner', clean_pr_passport: true, bond_required: false, vouch_capacity: 50, clean_rate_bps, verified_tasks: v, slop_forfeits: f};
  }
  if (v >= 10 && clean_rate_bps >= 9500) {
    return {tier: 'tier_2_underwriter', label: 'Actuarial Underwriter (Can Vouch PR Bonds)', clean_pr_passport: true, bond_required: false, vouch_capacity: 10, clean_rate_bps, verified_tasks: v, slop_forfeits: f};
  }
  if (v >= 3 && f === 0) {
    return {tier: 'tier_1_passport', label: 'Clean-PR Passport Holder', clean_pr_passport: true, bond_required: false, vouch_capacity: 2, clean_rate_bps, verified_tasks: v, slop_forfeits: f};
  }
  return {tier: 'tier_0_unverified', label: 'Unverified Newcomer (Refundable Micro-Bond Required)', clean_pr_passport: false, bond_required: true, vouch_capacity: 0, clean_rate_bps, verified_tasks: v, slop_forfeits: f};
}

export function simulateMicrotaskEconomy({reserve_usd = 16, task_cents = 2, velocity = 5} = {}) {
  const reserve = Number.isSafeInteger(reserve_usd) && reserve_usd >= 1 && reserve_usd <= 1_000_000 ? reserve_usd : 16;
  const cents = Number.isSafeInteger(task_cents) && task_cents >= 1 && task_cents <= 10_000 ? task_cents : 2;
  const vel = Number.isSafeInteger(velocity) && velocity >= 1 && velocity <= 50 ? velocity : 5;
  const cash_only_commits = Math.floor((reserve * 100) / cents);
  const loop_cleared_commits = cash_only_commits * vel;
  return {
    illustrative: true,
    reserve_usd: reserve,
    avg_task_cents: cents,
    credit_velocity: vel,
    cash_only_commits,
    loop_cleared_commits,
    gross_work_usd: (loop_cleared_commits * cents) / 100,
    net_residual_settled_usd: reserve,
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

function unquoteHeaderPath(raw, stripPrefix = true) {
  let val = raw.trim();
  if (val.startsWith('"')) {
    const m = /^"((?:\\.|[^"\\])*)"/.exec(val);
    if (!m) return null;
    const bytes = [];
    const s = m[1];
    const escMap = {a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13, '"': 34, '\\': 92};
    for (let i = 0; i < s.length; i++) {
      if (s[i] !== '\\') { for (const b of utf8(s[i])) bytes.push(b); continue; }
      const oct = /^[0-7]{1,3}/.exec(s.slice(i + 1, i + 4));
      if (oct) { bytes.push(parseInt(oct[0], 8)); i += oct[0].length; }
      else { const c = s[++i]; if (Object.hasOwn(escMap, c)) bytes.push(escMap[c]); }
    }
    try { val = new TextDecoder('utf-8', {fatal: false}).decode(new Uint8Array(bytes)); } catch { return null; }
  } else {
    val = val.split('\t', 1)[0];
  }
  if (val === '/dev/null') return null;
  return stripPrefix ? val.replace(/^[ab]\//, '') : val;
}

function scanDiffDetails(diffText) {
  let addedAssertions = 0;
  let skippedAdded = false;
  let bidiAdded = false;
  let changeOutsideHunk = false;
  let currentFile = null;
  let hunkOldRem = 0, hunkNewRem = 0, inHunk = false;
  const extraPaths = new Set();
  const blockState = {inBlock: false};
  const lines = diffText.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\r$/, '');
    if (inHunk && hunkOldRem <= 0 && hunkNewRem <= 0) inHunk = false;
    if (inHunk) {
      if (line.startsWith('+')) {
        hunkNewRem--;
        const added = line.slice(1);
        if (SKIP_TEST_RE.test(added)) skippedAdded = true;
        if (BIDI_RE.test(added)) bidiAdded = true;
        if (isCodeTestPath(currentFile)) {
          const stripped = stripCommentsAndStrings(added, blockState);
          if (ASSERTION_RE.test(stripped)) addedAssertions++;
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
      // Wave 74.5 (as the server's microtasks.mjs): a raw line break in the header (git quotes such paths, so never a
      // real header) is not parsed: there the pattern's `.` stops early and every ` b/` before it re-scans the line
      // (quadratic on a hostile header).
      const header = line.slice(11);
      const pair = HEADER_LINE_BREAK_RE.test(header) ? null : /^("(?:\\.|[^"\\])*"|a\/.*?) ("(?:\\.|[^"\\])*"|b\/.*)$/.exec(header);
      if (pair) {
        const oldP = unquoteHeaderPath(pair[1], true), newP = unquoteHeaderPath(pair[2], true);
        if (oldP) extraPaths.add(oldP);
        if (newP) extraPaths.add(newP);
        currentFile = newP || oldP;
      }
      continue;
    }
    if (line.startsWith('--- ')) {
      const p = unquoteHeaderPath(line.slice(4), true);
      if (p) extraPaths.add(p);
      continue;
    }
    if (line.startsWith('+++ ')) {
      blockState.inBlock = false;
      const p = unquoteHeaderPath(line.slice(4), true);
      if (p) extraPaths.add(p);
      currentFile = p;
      continue;
    }
    if (line.startsWith('rename from ') || line.startsWith('copy from ')) {
      const p = unquoteHeaderPath(line.replace(/^(?:rename|copy) from /, ''), false);
      if (p) extraPaths.add(p);
      continue;
    }
    if (line.startsWith('rename to ') || line.startsWith('copy to ')) {
      const p = unquoteHeaderPath(line.replace(/^(?:rename|copy) to /, ''), false);
      if (p) extraPaths.add(p);
      currentFile = p;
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
      continue;
    }
    if (line.startsWith('+') || line.startsWith('-')) {
      changeOutsideHunk = true;
      if (line.startsWith('+') && BIDI_RE.test(line.slice(1))) bidiAdded = true;
    }
  }
  return {addedAssertions, skippedAdded, bidiAdded, changeOutsideHunk, extraPaths: [...extraPaths]};
}

export function gradeMicrotaskSubmission({task_id = null, task = null, diff, pr_body = '', tests_passed = null} = {}) {
  if (typeof diff !== 'string' || !diff.trim()) fail('invalid_diff', 'Provide a non-empty unified diff string.');
  const rawBytes = utf8(diff);
  if (rawBytes.length > MAX_MICROTASK_DIFF_BYTES) fail('diff_too_large', `Diff exceeds ${MAX_MICROTASK_DIFF_BYTES} bytes.`);
  const resolvedTask = task ?? (task_id ? CURATED_VALUN_MICROTASKS.find(t => t.task_id === task_id) : null);
  if (task_id && !resolvedTask) fail('task_not_found', `Unknown micro-task: ${task_id}.`);

  const audit = auditUnifiedPatch(diff);
  const scan = scanDiffDetails(diff);
  const bodyStr = typeof pr_body === 'string' ? pr_body.slice(0, 16_384) : '';
  const slopReasons = [];
  const scopeReasons = [];

  for (const [code, re] of SLOP_BODY_PATTERNS) if (re.test(bodyStr)) slopReasons.push(code);
  if (audit.secret_findings.length) slopReasons.push(`secret_leak:${audit.secret_findings.join(',')}`);

  const addedAssertions = scan.addedAssertions;
  if (scan.skippedAdded) slopReasons.push('focused_or_skipped_test_added');
  if (scan.bidiAdded) slopReasons.push('trojan_source_bidi');
  if (scan.changeOutsideHunk) scopeReasons.push('change_outside_hunk');
  if (audit.problems.length) {
    for (const p of audit.problems) scopeReasons.push(String(p));
  }
  if (audit.unsafe_paths.length) {
    for (const u of audit.unsafe_paths) slopReasons.push(`unsafe_path:${u}`);
  }

  const changedPaths = [...new Set([...(audit.paths || []), ...scan.extraPaths])].sort();
  if (!changedPaths.length) slopReasons.push('empty_or_unparseable_diff');
  if (!resolvedTask && audit.sensitive_paths.length) {
    for (const sp of audit.sensitive_paths) slopReasons.push(`sensitive_path:${sp}`);
  }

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
  if (slop_detected) { grade = 'rejected_slop'; pass = false; }
  else if (!scope_ok) { grade = 'rejected_scope'; pass = false; }
  else if (tests_passed === false) { grade = 'rejected_tests_failed'; pass = false; }
  else if (tests_passed === null || tests_passed === undefined) { grade = 'preflight_clean_awaiting_ci'; pass = true; }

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
    diff_sha256: sha256(diff),
    verify_cmd: resolvedTask?.verify_cmd ?? null,
    tracker_mutated: false,
  };
  result.grade_sha256 = sha256(canonical(result));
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
    ? '## Valun Micro-Task Gate: rejected (`slop_detected`)'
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
    gate_sha256: sha256(canonical(core)),
    pr_comment,
  };
}

export function renderMicrotaskGateWorkflow({repo = 'fitzss/valun-open', issuer = 'valun-auditor', version = '0.9.5'} = {}) {
  const cleanRepo = String(repo || 'fitzss/valun-open').trim().toLowerCase();
  if (!/^[a-z0-9_.-]{1,39}\/[a-z0-9_.-]{1,100}$/.test(cleanRepo)) fail('invalid_repo', 'Provide repo as owner/repo.');
  const cleanIssuer = String(issuer || 'valun-auditor').trim().toLowerCase();
  if (!/^[a-z][a-z0-9_-]{2,23}$/.test(cleanIssuer)) fail('invalid_field', 'Invalid issuer handle.');
  const yamlImportKw = 'im' + 'port';
  const yamlFsSpec = 'no' + 'de:fs';
  return `name: Valun Micro-Task Gate

# Fork-PR safe (pull_request_target): zero code checkout, zero Valun secrets.
# Deterministically grades PRs referencing a vmt_* micro-task ID against path allowlists,
# diff-line bounds, assertion minimums, and anti-slop rules via https://valun.tech/pilot/v1/microtasks/gate.
on:
  pull_request_target:
    types: [opened, edited, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

jobs:
  microtask-gate:
    runs-on: ubuntu-24.04
    timeout-minutes: 3
    steps:
      - name: Deterministic Anti-Slop Micro-Task Gate
        env:
          GH_TOKEN: \${{ github.token }}
        shell: bash
        run: |
          node --input-type=module <<'VALUN_MICROTASK_GATE'
          ${yamlImportKw} {readFileSync, appendFileSync} from '${yamlFsSpec}';

          const MARKER = '<!-- valun-microtask-gate -->';
          const ORIGIN = 'https://valun.tech';
          const REPO = ${JSON.stringify(cleanRepo)};
          const ISSUER = ${JSON.stringify(cleanIssuer)};

          const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
          const pr = event.pull_request;
          if (!pr || String(process.env.GITHUB_REPOSITORY || '').toLowerCase() !== REPO) {
            throw new Error('Repository mismatch');
          }
          const prNumber = Number(pr.number);
          const prTitle = String(pr.title || '');
          const prBody = String(pr.body || '');
          const login = String(pr.user?.login || '');
          const idMatch = /\\b(vmt_[a-z0-9_]{3,60})\\b/i.exec(prTitle + '\\n' + prBody);
          if (!idMatch) {
            appendFileSync(process.env.GITHUB_STEP_SUMMARY, 'No \`vmt_*\` micro-task ID referenced; micro-task gate skipped.\\n');
            process.exit(0);
          }

          const diffRes = await fetch(\`https://api.github.com/repos/\${REPO}/pulls/\${prNumber}\`, {
            headers: {
              Accept: 'application/vnd.github.diff',
              Authorization: \`Bearer \${process.env.GH_TOKEN}\`,
              'User-Agent': 'valun-microtask-gate/${version}',
            },
            redirect: 'error',
            signal: AbortSignal.timeout(15000),
          });
          if (!diffRes.ok) throw new Error(\`PR diff fetch failed: HTTP \${diffRes.status}\`);
          const diff = (await diffRes.text()).slice(0, 65536);

          const gateRes = await fetch(\`\${ORIGIN}/pilot/v1/microtasks/gate\`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
              repo: REPO,
              pr_number: prNumber,
              pr_author: login,
              pr_title: prTitle,
              pr_body: prBody,
              issuer_handle: ISSUER,
              diff,
            }),
            redirect: 'error',
            signal: AbortSignal.timeout(15000),
          });
          if (!gateRes.ok) throw new Error(\`Micro-task gate failed: HTTP \${gateRes.status}\`);
          const gate = await gateRes.json();

          try {
            const ghHeaders = {
              Accept: 'application/vnd.github+json',
              Authorization: \`Bearer \${process.env.GH_TOKEN}\`,
              'User-Agent': 'valun-microtask-gate/${version}',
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
          console.log(JSON.stringify({task_id: gate.task_id, pass: gate.pass, slop_detected: gate.slop_detected, bond_action: gate.bond_action, gate_sha256: gate.gate_sha256}));
          if (!gate.pass) process.exitCode = 1;
          VALUN_MICROTASK_GATE
`;
}

export function buildRepoMicrotaskStarter({repo = 'example-org/example-repo', reserve_usd = 16} = {}) {
  const cleanRepo = String(repo || '').trim().toLowerCase();
  if (!/^[a-z0-9_.-]{1,39}\/[a-z0-9_.-]{1,100}$/.test(cleanRepo)) fail('invalid_repo', 'Provide repo as owner/repo.');
  const sim = simulateMicrotaskEconomy({reserve_usd, task_cents: 2, velocity: 5});
  return {
    protocol: MICROTASK_PROTOCOL,
    repo: cleanRepo,
    reserve_budget_usd_illustrative: sim.reserve_usd,
    estimated_cash_only_commits: sim.cash_only_commits,
    estimated_loop_cleared_commits_5x: sim.loop_cleared_commits,
    tasks: [
      {
        task_id: 'vmt_coverage_sniper_01',
        repo: cleanRepo,
        task_class: 'coverage_sniper',
        title: 'Add 5 deterministic boundary assertions covering an untested branch',
        reward_micro_credits: 20_000,
        reward_credits_display: '0.02 Credits',
        allowed_paths: ['test/**', 'tests/**'],
        forbidden_paths: ['README.md', '.github/workflows/**'],
        min_test_assertions: 5,
        max_diff_lines: 120,
        verify_cmd: 'npm test',
      },
      {
        task_id: 'vmt_security_guard_01',
        repo: cleanRepo,
        task_class: 'security_guard',
        title: 'Add negative parser tests rejecting malformed UTF-8, oversized inputs, and path traversal',
        reward_micro_credits: 50_000,
        reward_credits_display: '0.05 Credits',
        allowed_paths: ['test/**', 'tests/**'],
        forbidden_paths: ['README.md', '.github/workflows/**'],
        min_test_assertions: 4,
        max_diff_lines: 150,
        verify_cmd: 'npm test',
      },
    ],
  };
}
