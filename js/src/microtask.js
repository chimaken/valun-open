/** Autonomous Micro-Task Clearinghouse & Anti-Slop Auto-Grader (valun-microtask/1). Browser-safe; zero Node built-ins. */
import {utf8} from './bytes.js';
import {canonical, sha256} from './engine_common.js';
import {auditUnifiedPatch} from './harness.js';

export const MICROTASK_PROTOCOL = 'valun-microtask/1';
export const MICROTASK_GRADE_PROTOCOL = 'valun-microtask-grade/1';
export const MICROTASK_CLASSES = Object.freeze([
  'parity_vector',
  'coverage_sniper',
  'fuzz_counterexample',
  'security_guard',
  'doc_verifier',
  'eval_canary',
]);
export const MAX_MICROTASK_DIFF_BYTES = 65_536;

const SLOP_BODY_PATTERNS = Object.freeze([
  ['bounty_farmer_payout_tag', /<!--\s*(?:issuehunt|algora|gitcoin|polar)-payout\s*:/i],
  ['boilerplate_readme_claim', /Updated\s+`?README\.md`?\s+to\s+address\s+the\s+reported\s+issue/i],
  ['generic_no_breaking_boilerplate', /Verified the change resolves the described problem[\s\S]{0,80}No breaking changes introduced/i],
]);
const ASSERTION_RE = /\b(?:assert(?:\.|Equal|True|False|Raises|In|NotIn|IsNone|IsNotNone)?|expect\s*\(|assert_eq!|assert!|t\.Fatal|t\.Error|test\s*\()/;
const SKIP_TEST_RE = /\.\s*only\s*\(|\b(?:test|describe)\s*\.\s*skip\s*\(|@\s*(?:unittest\s*\.\s*skip(?:If|Unless)?|pytest\s*\.\s*mark\s*\.\s*skip(?:if)?)\b/;
const BIDI_RE = /[\u202a-\u202e\u2066-\u2069\u061c]/u;

function fail(code, message) {
  const err = new Error(message);
  err.code = code;
  throw err;
}

export const CURATED_VALUN_MICROTASKS = Object.freeze([
  Object.freeze({
    task_id: 'vmt_zcash_bech32_fuzz',
    repo: 'fitzss/valun-open',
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
  const v = Number.isSafeInteger(verified_tasks) && verified_tasks >= 0 ? verified_tasks : 0;
  const f = Number.isSafeInteger(slop_forfeits) && slop_forfeits >= 0 ? slop_forfeits : 0;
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
  const escaped = pat.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*\*\//g, '(?:.*/)?').replace(/\*\*/g, '.*').replace(/\*/g, '[^/]*');
  return new RegExp(`^${escaped}$`, 'i').test(norm);
}

export function gradeMicrotaskSubmission({task_id = null, task = null, diff, pr_body = '', tests_passed = null} = {}) {
  if (typeof diff !== 'string' || !diff.trim()) fail('invalid_diff', 'Provide a non-empty unified diff string.');
  const rawBytes = utf8(diff);
  if (rawBytes.length > MAX_MICROTASK_DIFF_BYTES) fail('diff_too_large', `Diff exceeds ${MAX_MICROTASK_DIFF_BYTES} bytes.`);
  const resolvedTask = task ?? (task_id ? CURATED_VALUN_MICROTASKS.find(t => t.task_id === task_id) : null);
  if (task_id && !resolvedTask) fail('task_not_found', `Unknown micro-task: ${task_id}.`);

  const audit = auditUnifiedPatch(diff);
  const bodyStr = typeof pr_body === 'string' ? pr_body.slice(0, 16_384) : '';
  const slopReasons = [];
  const scopeReasons = [];

  for (const [code, re] of SLOP_BODY_PATTERNS) if (re.test(bodyStr)) slopReasons.push(code);
  if (audit.secret_findings.length) slopReasons.push(`secret_leak:${audit.secret_findings.join(',')}`);

  let addedAssertions = 0;
  let skippedAdded = false;
  let bidiAdded = false;
  for (const line of diff.split('\n')) {
    if (line.startsWith('+') && !line.startsWith('+++')) {
      const added = line.slice(1);
      if (ASSERTION_RE.test(added)) addedAssertions++;
      if (SKIP_TEST_RE.test(added)) skippedAdded = true;
      if (BIDI_RE.test(added)) bidiAdded = true;
    }
  }
  if (skippedAdded) slopReasons.push('focused_or_skipped_test_added');
  if (bidiAdded) slopReasons.push('trojan_source_bidi');
  if (audit.problems.length) {
    for (const p of audit.problems) scopeReasons.push(String(p));
  }
  if (audit.unsafe_paths.length) {
    for (const u of audit.unsafe_paths) slopReasons.push(`unsafe_path:${u}`);
  }

  const changedPaths = [...(audit.paths || [])].sort();
  if (!changedPaths.length) slopReasons.push('empty_or_unparseable_diff');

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
