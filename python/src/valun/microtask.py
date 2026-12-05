"""Autonomous Micro-Task Clearinghouse & Anti-Slop Auto-Grader (valun-microtask/1). Standard library only."""
import re
from ._engine_common import canonical, sha256
from .harness import audit_unified_patch

MICROTASK_PROTOCOL = 'valun-microtask/1'
MICROTASK_GRADE_PROTOCOL = 'valun-microtask-grade/1'
MICROTASK_GATE_PROTOCOL = 'valun-microtask-gate/1'
MICROTASK_CLASSES = (
    'parity_vector',
    'coverage_sniper',
    'fuzz_counterexample',
    'security_guard',
    'doc_verifier',
    'eval_canary',
)
MAX_MICROTASK_DIFF_BYTES = 262_144

_SLOP_BODY_PATTERNS = (
    ('bounty_farmer_payout_tag', re.compile(r'<!--\s*(?:issuehunt|algora|gitcoin|polar)-payout\s*:', re.I)),
    ('boilerplate_readme_claim', re.compile(r'Updated\s+`?README\.md`?\s+to\s+address\s+the\s+reported\s+issue', re.I)),
    ('generic_no_breaking_boilerplate', re.compile(r'Verified the change resolves the described problem[\s\S]{0,80}No breaking changes introduced', re.I)),
    ('unverified_autonomous_agent_spam', re.compile(r'Autonomous\s+fix\s+by\s+[A-Za-z0-9_ -]{1,40}\s+AI\s+agent', re.I)),
)
_ASSERTION_RE = re.compile(r'\b(?:assert(?:\.|Equal|True|False|Raises|In|NotIn|IsNone|IsNotNone)?|expect\s*\(|assert_eq!|assert!|t\.Fatal|t\.Error|test\s*\()')
_SKIP_TEST_RE = re.compile(r'\.\s*only\s*\(|\b(?:test|describe)\s*\.\s*skip\s*\(|@\s*(?:unittest\s*\.\s*skip(?:If|Unless)?|pytest\s*\.\s*mark\s*\.\s*skip(?:if)?)\b')
_BIDI_RE = re.compile(r'[\u202a-\u202e\u2066-\u2069\u061c]')
# CR, U+2028 and U+2029: what JavaScript's `.` does not match once lines are split at LF (Python's `.` matches them).
_HEADER_LINE_BREAK_RE = re.compile('[' + chr(0x0D) + chr(0x2028) + chr(0x2029) + ']')
_CODE_TEST_EXT_RE = re.compile(r'\.(?:js|mjs|cjs|ts|mts|cts|jsx|tsx|py|rs|go|rb|java|kt|swift|c|cc|cpp|cxx|cs|php|sh|bash|zsh|lua|ex|exs|erl|hs|ml|zig|nim|dart|scala|clj|pl|r)$', re.I)
_TEST_PATH_HINT_RE = re.compile(r'(?:^|/)(?:test|tests|__tests__|spec|specs)/|(?:^|/)(?:test_[^/]+|[^/]+\.(?:test|spec)\.[a-z0-9]+|[^/]+_test\.[a-z0-9]+)$', re.I)
_MAX_SAFE_INT = 9007199254740991


def _md_safe(value) -> str:
    return re.sub(r'[\r\n\x00-\x1f\x7f]+', ' ', str(value if value is not None else '')).replace('`', '\\`').replace('**', '\\*\\*')


def _is_code_test_path(path) -> bool:
    if not isinstance(path, str):
        return False
    norm = path.replace('\\', '/')
    return bool(_CODE_TEST_EXT_RE.search(norm) and _TEST_PATH_HINT_RE.search(norm))


class MicrotaskError(ValueError):
    """Typed micro-task error matching JS err.code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


CURATED_VALUN_MICROTASKS = (
    {
        'task_id': 'vmt_zcash_bech32_fuzz',
        'repo': 'fitzss/valun-open',
        'status': 'settled_mainnet_proof2',
        'settled_commit': '58cebd2a93e086f00b39d8a2fe0b8c369e12ce79',
        'issue_number': None,
        'issue_url': 'https://github.com/fitzss/valun-open/commit/58cebd2a93e086f00b39d8a2fe0b8c369e12ce79',
        'task_class': 'parity_vector',
        'title': 'Add 20 Bech32m/Bech32 Zcash shielded address edge vectors (Python + JS parity)',
        'reward_micro_credits': 100_000,
        'reward_credits_display': '0.10 Credits',
        'allowed_paths': ['js/test/**', 'python/tests/**'],
        'forbidden_paths': ['README.md', '.github/workflows/**'],
        'min_test_assertions': 5,
        'max_diff_lines': 180,
        'verify_cmd': 'node --test js/test/wave58-zcash-and-tab-call.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave58_zcash',
        'acceptance_criteria': 'Add >=20 deterministic malformed/boundary Bech32m Unified (u1/utest1) and Bech32 Sapling (zs1) address cases verified identically in JS and Python.',
    },
    {
        'task_id': 'vmt_zcash_memo_utf8',
        'repo': 'fitzss/valun-open',
        'status': 'open',
        'issue_number': 43,
        'issue_url': 'https://github.com/fitzss/valun-open/issues/43',
        'task_class': 'security_guard',
        'title': 'Exact 512-byte multi-byte UTF-8 boundary tests for valun-zcash-memo/1',
        'reward_micro_credits': 50_000,
        'reward_credits_display': '0.05 Credits',
        'allowed_paths': ['js/test/**', 'python/tests/**'],
        'forbidden_paths': ['README.md', '.github/workflows/**'],
        'min_test_assertions': 4,
        'max_diff_lines': 140,
        'verify_cmd': 'node --test js/test/wave58-zcash-and-tab-call.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave58_zcash',
        'acceptance_criteria': 'Verify 512-byte exact acceptance, 513-byte memo_too_large rejection, and non-canonical base64url refusal across both runtimes.',
    },
    {
        'task_id': 'vmt_tab_402_replay',
        'repo': 'fitzss/valun-open',
        'status': 'open',
        'issue_number': 44,
        'issue_url': 'https://github.com/fitzss/valun-open/issues/44',
        'task_class': 'security_guard',
        'title': 'Concurrent replay, out-of-order call_seq, and rollback race tests for withValunTab',
        'reward_micro_credits': 80_000,
        'reward_credits_display': '0.08 Credits',
        'allowed_paths': ['js/test/**', 'python/tests/**'],
        'forbidden_paths': ['README.md', '.github/workflows/**'],
        'min_test_assertions': 4,
        'max_diff_lines': 160,
        'verify_cmd': 'node --test js/test/wave57-engines.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave57_engines',
        'acceptance_criteria': 'Prove parallel calls with identical call_seq settle at most once and never exceed mandate_cap in both JS and Python.',
    },
    {
        'task_id': 'vmt_tab_header_b64',
        'repo': 'fitzss/valun-open',
        'status': 'open',
        'issue_number': 45,
        'issue_url': 'https://github.com/fitzss/valun-open/issues/45',
        'task_class': 'fuzz_counterexample',
        'title': 'Non-canonical base64url & lone-surrogate X-Valun-Tab header refusal suite',
        'reward_micro_credits': 50_000,
        'reward_credits_display': '0.05 Credits',
        'allowed_paths': ['js/test/**', 'python/tests/**'],
        'forbidden_paths': ['README.md', '.github/workflows/**'],
        'min_test_assertions': 4,
        'max_diff_lines': 140,
        'verify_cmd': 'node --test js/test/wave57-engines.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave57_engines',
        'acceptance_criteria': 'Reject padded base64url, trailing junk bits, oversized (>16KiB) headers, and invalid UTF-8 sequences cleanly without 5xx.',
    },
    {
        'task_id': 'vmt_bond_expiry_edge',
        'repo': 'fitzss/valun-open',
        'status': 'open',
        'issue_number': 46,
        'issue_url': 'https://github.com/fitzss/valun-open/issues/46',
        'task_class': 'coverage_sniper',
        'title': 'Millisecond expiry boundary and Portable Cover cap conservation tests for valun-bond/1',
        'reward_micro_credits': 50_000,
        'reward_credits_display': '0.05 Credits',
        'allowed_paths': ['js/test/**', 'python/tests/**'],
        'forbidden_paths': ['README.md', '.github/workflows/**'],
        'min_test_assertions': 4,
        'max_diff_lines': 150,
        'verify_cmd': 'node --test js/test/wave57-engines.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave57_engines',
        'acceptance_criteria': 'Test exact expires_at == now_ms refusal, backer cap < min_bond refusal, and diff_sha256 mismatch rejection.',
    },
    {
        'task_id': 'vmt_coop_dense_cycles',
        'repo': 'fitzss/valun-open',
        'status': 'open',
        'issue_number': 47,
        'issue_url': 'https://github.com/fitzss/valun-open/issues/47',
        'task_class': 'coverage_sniper',
        'title': 'Dense 2-way/3-way cycle deduplication and canary quarantine tests for valun-coop/1',
        'reward_micro_credits': 100_000,
        'reward_credits_display': '0.10 Credits',
        'allowed_paths': ['js/test/**', 'python/tests/**'],
        'forbidden_paths': ['README.md', '.github/workflows/**'],
        'min_test_assertions': 5,
        'max_diff_lines': 180,
        'verify_cmd': 'node --test js/test/wave57-engines.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave57_engines',
        'acceptance_criteria': 'Verify 4-party-only cycles are never matched, quarantined members (<8000 bps at >=3 checks) are excluded, and cycle rotations deduplicate canonically.',
    },
    {
        'task_id': 'vmt_flagship_mcp_schema',
        'repo': 'fitzss/valun-open',
        'status': 'open',
        'issue_number': 48,
        'issue_url': 'https://github.com/fitzss/valun-open/issues/48',
        'task_class': 'parity_vector',
        'title': 'Offline JSON-RPC tool-schema and error-envelope parity tests for --toolset flagship',
        'reward_micro_credits': 50_000,
        'reward_credits_display': '0.05 Credits',
        'allowed_paths': ['js/test/**', 'python/tests/**'],
        'forbidden_paths': ['README.md', '.github/workflows/**'],
        'min_test_assertions': 4,
        'max_diff_lines': 140,
        'verify_cmd': 'node --test js/test/wave57-engines.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave57_engines',
        'acceptance_criteria': 'Assert byte-identical flagship tool definitions and deterministic error payloads on malformed arguments across Python and JS.',
    },
    {
        'task_id': 'vmt_microtask_slop_trap',
        'repo': 'fitzss/valun-open',
        'status': 'open',
        'issue_number': 49,
        'issue_url': 'https://github.com/fitzss/valun-open/issues/49',
        'task_class': 'security_guard',
        'title': 'Adversarial anti-slop grader vectors (README-only farm PR, payout tags, skipped tests)',
        'reward_micro_credits': 20_000,
        'reward_credits_display': '0.02 Credits',
        'allowed_paths': ['js/test/**', 'python/tests/**'],
        'forbidden_paths': ['README.md', '.github/workflows/**'],
        'min_test_assertions': 4,
        'max_diff_lines': 120,
        'verify_cmd': 'node --test js/test/wave59-microtasks.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave59_microtasks',
        'acceptance_criteria': 'Prove anti-slop grader catches automated payout-tag README dumps, out-of-scope file edits, and skipped-test smuggling with slop_detected=true.',
    },
    {
        'task_id': 'vmt_zcash_zip321_tamper',
        'repo': 'fitzss/valun-open',
        'status': 'open',
        'issue_number': 50,
        'issue_url': 'https://github.com/fitzss/valun-open/issues/50',
        'task_class': 'security_guard',
        'title': 'ZIP-321 duplicate parameter, amount-vs-memo mismatch, and transparent t1/t3 refusal tests',
        'reward_micro_credits': 50_000,
        'reward_credits_display': '0.05 Credits',
        'allowed_paths': ['js/test/**', 'python/tests/**'],
        'forbidden_paths': ['README.md', '.github/workflows/**'],
        'min_test_assertions': 4,
        'max_diff_lines': 140,
        'verify_cmd': 'node --test js/test/wave58-zcash-and-tab-call.test.mjs && PYTHONPATH=python/src python -m unittest tests.test_wave58_zcash',
        'acceptance_criteria': 'Verify duplicate ZIP-321 query keys, scientific notation amounts, and amount/memo mismatches fail with exact error codes.',
    },
    {
        'task_id': 'vmt_eval_canary_harness',
        'repo': 'fitzss/valun-open',
        'status': 'open',
        'issue_number': 51,
        'issue_url': 'https://github.com/fitzss/valun-open/issues/51',
        'task_class': 'eval_canary',
        'title': 'Cross-runtime deterministic golden vector fixture for Zcash ZIP-321 + Micro-Task grading',
        'reward_micro_credits': 150_000,
        'reward_credits_display': '0.15 Credits',
        'allowed_paths': ['js/test/**', 'python/tests/**', 'spec/vectors/**'],
        'forbidden_paths': ['README.md', '.github/workflows/**'],
        'min_test_assertions': 6,
        'max_diff_lines': 220,
        'verify_cmd': 'node --test js/test/wave58-zcash-and-tab-call.test.mjs js/test/wave59-microtasks.test.mjs',
        'acceptance_criteria': 'Add a deterministic golden vector JSON suite replayed identically by both Python and JavaScript verifiers with 0 disagreements.',
    },
)


def evaluate_reputation_tier(*, verified_tasks: int = 0, slop_forfeits: int = 0) -> dict:
    valid_v = not isinstance(verified_tasks, bool) and isinstance(verified_tasks, int) and 0 <= verified_tasks <= _MAX_SAFE_INT
    valid_f = not isinstance(slop_forfeits, bool) and isinstance(slop_forfeits, int) and 0 <= slop_forfeits <= _MAX_SAFE_INT
    v = verified_tasks if valid_v else 0
    if not valid_v or not valid_f:
        return {'tier': 'tier_0_unverified', 'label': 'Unverified Newcomer (Refundable Micro-Bond Required)', 'clean_pr_passport': False, 'bond_required': True, 'vouch_capacity': 0, 'clean_rate_bps': 0, 'verified_tasks': v, 'slop_forfeits': slop_forfeits if valid_f else None}
    f = slop_forfeits
    total = v + f
    clean_rate_bps = 0 if total == 0 else (v * 10_000) // total
    if v >= 25 and clean_rate_bps >= 9800:
        return {'tier': 'tier_3_counter', 'label': 'Standing Counter & Clearing Partner', 'clean_pr_passport': True, 'bond_required': False, 'vouch_capacity': 50, 'clean_rate_bps': clean_rate_bps, 'verified_tasks': v, 'slop_forfeits': f}
    if v >= 10 and clean_rate_bps >= 9500:
        return {'tier': 'tier_2_underwriter', 'label': 'Actuarial Underwriter (Can Vouch PR Bonds)', 'clean_pr_passport': True, 'bond_required': False, 'vouch_capacity': 10, 'clean_rate_bps': clean_rate_bps, 'verified_tasks': v, 'slop_forfeits': f}
    if v >= 3 and f == 0:
        return {'tier': 'tier_1_passport', 'label': 'Clean-PR Passport Holder', 'clean_pr_passport': True, 'bond_required': False, 'vouch_capacity': 2, 'clean_rate_bps': clean_rate_bps, 'verified_tasks': v, 'slop_forfeits': f}
    return {'tier': 'tier_0_unverified', 'label': 'Unverified Newcomer (Refundable Micro-Bond Required)', 'clean_pr_passport': False, 'bond_required': True, 'vouch_capacity': 0, 'clean_rate_bps': clean_rate_bps, 'verified_tasks': v, 'slop_forfeits': f}


def simulate_microtask_economy(*, reserve_usd: int = 16, task_cents: int = 2, velocity: int = 5) -> dict:
    reserve = reserve_usd if not isinstance(reserve_usd, bool) and isinstance(reserve_usd, int) and 1 <= reserve_usd <= 1_000_000 else 16
    cents = task_cents if not isinstance(task_cents, bool) and isinstance(task_cents, int) and 1 <= task_cents <= 10_000 else 2
    vel = velocity if not isinstance(velocity, bool) and isinstance(velocity, int) and 1 <= velocity <= 50 else 5
    cash_only = (reserve * 100) // cents
    loop_cleared = cash_only * vel
    return {
        'illustrative': True,
        'reserve_usd': reserve,
        'avg_task_cents': cents,
        'credit_velocity': vel,
        'cash_only_commits': cash_only,
        'loop_cleared_commits': loop_cleared,
        'gross_work_usd': (loop_cleared * cents) / 100,
        'net_residual_settled_usd': reserve,
    }


def _glob_match(pattern: str, file_path: str) -> bool:
    norm = str(file_path or '').replace('\\', '/').lstrip('/')
    pat = str(pattern or '').replace('\\', '/').lstrip('/')
    out = []
    i = 0
    while i < len(pat):
        if pat[i:i + 3] == '**/':
            out.append('(?:.*/)?')
            i += 3
        elif pat[i:i + 2] == '**':
            out.append('.*')
            i += 2
        elif pat[i] == '*':
            out.append('[^/]*')
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    return re.match('^' + ''.join(out) + '$', norm, re.I) is not None


def _strip_comments_and_strings(line: str, state: dict) -> str:
    if not state['in_block'] and re.match(r'^\s*\*', line):
        return ''
    out = []
    i, n = 0, len(line)
    while i < n:
        if state['in_block']:
            end = line.find('*/', i)
            if end == -1:
                return ''.join(out)
            state['in_block'] = False
            i = end + 2
            continue
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ''
        if ch == '/' and nxt == '*':
            state['in_block'] = True
            i += 2
            continue
        if ch == '/' and nxt == '/':
            break
        if ch == '#':
            break
        if ch in ('"', "'", '`'):
            q = ch
            out.append(q + q)
            i += 1
            while i < n:
                if line[i] == '\\':
                    i += 2
                    continue
                if line[i] == q:
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return ''.join(out)


def _unquote_header_path(raw: str, strip_prefix: bool = True):
    val = raw.strip()
    if val.startswith('"'):
        m = re.match(r'^"((?:\\.|[^"\\])*)"', val)
        if not m:
            return None
        s = m.group(1)
        esc_map = {'a': 7, 'b': 8, 't': 9, 'n': 10, 'v': 11, 'f': 12, 'r': 13, '"': 34, '\\': 92}
        buf = bytearray()
        i = 0
        while i < len(s):
            if s[i] != '\\':
                buf.extend(s[i].encode('utf-8'))
                i += 1
                continue
            oct_m = re.match(r'^[0-7]{1,3}', s[i + 1:i + 4])
            if oct_m:
                # A byte as JavaScript's Uint8Array keeps it: `\777` (511) is 255, never a ValueError (Wave 75).
                buf.append(int(oct_m.group(0), 8) & 0xFF)
                i += 1 + len(oct_m.group(0))
            else:
                i += 1
                if i < len(s) and s[i] in esc_map:
                    buf.append(esc_map[s[i]])
                i += 1
        val = buf.decode('utf-8', errors='replace')
    else:
        val = val.split('\t', 1)[0]
    if val == '/dev/null':
        return None
    if strip_prefix and (val.startswith('a/') or val.startswith('b/')):
        val = val[2:]
    return val


def _scan_diff_details(diff_text: str) -> dict:
    added_assertions = 0
    skipped_added = False
    bidi_added = False
    change_outside_hunk = False
    current_file = None
    hunk_old_rem = 0
    hunk_new_rem = 0
    in_hunk = False
    extra_paths = set()
    block_state = {'in_block': False}
    lines = diff_text.split('\n')
    for idx, raw_line in enumerate(lines):
        line = raw_line[:-1] if raw_line.endswith('\r') else raw_line
        if in_hunk and hunk_old_rem <= 0 and hunk_new_rem <= 0:
            in_hunk = False
        if in_hunk:
            if line.startswith('+'):
                hunk_new_rem -= 1
                added = line[1:]
                if _SKIP_TEST_RE.search(added):
                    skipped_added = True
                if _BIDI_RE.search(added):
                    bidi_added = True
                if _is_code_test_path(current_file):
                    stripped = _strip_comments_and_strings(added, block_state)
                    if _ASSERTION_RE.search(stripped):
                        added_assertions += 1
                continue
            if line.startswith('-'):
                hunk_old_rem -= 1
                continue
            if line.startswith(' ') or (line == '' and idx != len(lines) - 1):
                hunk_old_rem -= 1
                hunk_new_rem -= 1
                continue
            if line == '\\ No newline at end of file':
                continue
            in_hunk = False
        if line.startswith('diff --git '):
            block_state['in_block'] = False
            # Wave 74.5 (as the server's microtasks.mjs): a raw line break in the header (git quotes such paths, so never
            # a real header) is not parsed: there the pattern's `.` stops early (in JavaScript) and every ` b/` before it
            # re-scans the line (quadratic on a hostile header).
            header = line[11:]
            pair = None if _HEADER_LINE_BREAK_RE.search(header) else re.match(r'^("(?:\\.|[^"\\])*"|a/.*?) ("(?:\\.|[^"\\])*"|b/.*)$', header)
            if pair:
                old_p = _unquote_header_path(pair.group(1), True)
                new_p = _unquote_header_path(pair.group(2), True)
                if old_p:
                    extra_paths.add(old_p)
                if new_p:
                    extra_paths.add(new_p)
                current_file = new_p or old_p
            continue
        if line.startswith('--- '):
            p = _unquote_header_path(line[4:], True)
            if p:
                extra_paths.add(p)
            continue
        if line.startswith('+++ '):
            block_state['in_block'] = False
            p = _unquote_header_path(line[4:], True)
            if p:
                extra_paths.add(p)
            current_file = p
            continue
        if line.startswith('rename from ') or line.startswith('copy from '):
            p = _unquote_header_path(re.sub(r'^(?:rename|copy) from ', '', line), False)
            if p:
                extra_paths.add(p)
            continue
        if line.startswith('rename to ') or line.startswith('copy to '):
            p = _unquote_header_path(re.sub(r'^(?:rename|copy) to ', '', line), False)
            if p:
                extra_paths.add(p)
            current_file = p
            continue
        if line.startswith('@@'):
            m = re.match(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', line)
            if m:
                def _mt_num(s):
                    t = s.lstrip('0')
                    return float(int(t or '0')) if len(t) <= 20 else float('inf')
                hunk_old_rem = 1 if m.group(2) is None else _mt_num(m.group(2))
                hunk_new_rem = 1 if m.group(4) is None else _mt_num(m.group(4))
                in_hunk = True
                block_state['in_block'] = False
            continue
        if line.startswith('+') or line.startswith('-'):
            change_outside_hunk = True
            if line.startswith('+') and _BIDI_RE.search(line[1:]):
                bidi_added = True
    return {
        'added_assertions': added_assertions,
        'skipped_added': skipped_added,
        'bidi_added': bidi_added,
        'change_outside_hunk': change_outside_hunk,
        'extra_paths': sorted(extra_paths),
    }


def grade_microtask_submission(*, diff: str, task_id=None, task=None, pr_body: str = '', tests_passed=None) -> dict:
    if not isinstance(diff, str) or not diff.strip():
        raise MicrotaskError('invalid_diff', 'Provide a non-empty unified diff string.')
    if len(diff.encode('utf-8')) > MAX_MICROTASK_DIFF_BYTES:
        raise MicrotaskError('diff_too_large', f'Diff exceeds {MAX_MICROTASK_DIFF_BYTES} bytes.')
    resolved = task if task is not None else (next((t for t in CURATED_VALUN_MICROTASKS if t['task_id'] == task_id), None) if task_id else None)
    if task_id and resolved is None:
        raise MicrotaskError('task_not_found', f'Unknown micro-task: {task_id}.')

    audit = audit_unified_patch(diff)
    scan = _scan_diff_details(diff)
    body_str = pr_body[:16_384] if isinstance(pr_body, str) else ''
    slop_reasons = []
    scope_reasons = []

    for code, pat in _SLOP_BODY_PATTERNS:
        if pat.search(body_str):
            slop_reasons.append(code)
    if audit['secret_findings']:
        slop_reasons.append('secret_leak:' + ','.join(audit['secret_findings']))

    added_assertions = scan['added_assertions']
    if scan['skipped_added']:
        slop_reasons.append('focused_or_skipped_test_added')
    if scan['bidi_added']:
        slop_reasons.append('trojan_source_bidi')
    if scan['change_outside_hunk']:
        scope_reasons.append('change_outside_hunk')
    for p in audit['problems']:
        scope_reasons.append(str(p))
    for u in audit['unsafe_paths']:
        slop_reasons.append(f'unsafe_path:{u}')

    changed_paths = sorted(set(audit['paths']) | set(scan['extra_paths']))
    if not changed_paths:
        slop_reasons.append('empty_or_unparseable_diff')
    if not resolved and audit['sensitive_paths']:
        for sp in audit['sensitive_paths']:
            slop_reasons.append(f'sensitive_path:{sp}')

    if resolved:
        allowed = resolved.get('allowed_paths') or []
        forbidden = resolved.get('forbidden_paths') or []
        for p in changed_paths:
            if any(_glob_match(g, p) for g in forbidden):
                slop_reasons.append(f'forbidden_path:{p}')
            elif allowed and not any(_glob_match(g, p) for g in allowed):
                scope_reasons.append(f'outside_allowed_paths:{p}')
        max_lines = resolved.get('max_diff_lines', 300)
        if audit['lines_added'] + audit['lines_removed'] > max_lines:
            scope_reasons.append(f'diff_exceeds_max_lines:{audit["lines_added"] + audit["lines_removed"]}>{max_lines}')
        min_assertions = resolved.get('min_test_assertions', 0)
        if min_assertions > 0 and added_assertions < min_assertions:
            scope_reasons.append(f'insufficient_test_assertions:{added_assertions}<{min_assertions}')

    slop_detected = len(slop_reasons) > 0
    scope_ok = len(scope_reasons) == 0
    if slop_detected:
        grade, passed = 'rejected_slop', False
    elif not scope_ok:
        grade, passed = 'rejected_scope', False
    elif tests_passed is False:
        grade, passed = 'rejected_tests_failed', False
    elif tests_passed is None:
        grade, passed = 'preflight_clean_awaiting_ci', True
    else:
        grade, passed = 'verified_pass', True

    result = {
        'protocol': MICROTASK_GRADE_PROTOCOL,
        'task_id': resolved['task_id'] if resolved else None,
        'pass': passed,
        'grade': grade,
        'slop_detected': slop_detected,
        'bond_action': 'forfeit_recommended' if slop_detected else ('release_on_ci_pass' if passed else 'hold_for_revision'),
        'changed_paths': changed_paths,
        'lines_added': audit['lines_added'],
        'lines_removed': audit['lines_removed'],
        'added_test_assertions': added_assertions,
        'slop_reasons': slop_reasons,
        'scope_reasons': scope_reasons,
        'diff_sha256': sha256(diff),
        'verify_cmd': resolved.get('verify_cmd') if resolved else None,
        'tracker_mutated': False,
    }
    result['grade_sha256'] = sha256(canonical(result))
    return result


_MICROTASK_ID_RE = re.compile(r'\b(vmt_[a-z0-9_]{3,60})\b', re.I)


def detect_microtask_id(text: str, tasks=CURATED_VALUN_MICROTASKS):
    if not isinstance(text, str) or not text.strip():
        return None
    known = {t.get('task_id') for t in (tasks or CURATED_VALUN_MICROTASKS) if isinstance(t, dict) and t.get('task_id')}
    matches = [m.lower() for m in _MICROTASK_ID_RE.findall(text)]
    if not matches:
        return None
    for mid in matches:
        if mid in known:
            return mid
    return matches[0]


def evaluate_microtask_pr_gate(
    *,
    diff: str,
    task_id=None,
    task=None,
    tasks=CURATED_VALUN_MICROTASKS,
    pr_title: str = '',
    pr_body: str = '',
    pr_author: str = '',
    pr_number=None,
    repo: str = 'fitzss/valun-open',
    tests_passed=None,
    passport_verified: bool = False,
    issuer_handle: str = 'valun-auditor',
) -> dict:
    combined_text = f'{pr_title if isinstance(pr_title, str) else ""}\n{pr_body if isinstance(pr_body, str) else ""}'
    detected_id = task_id or (task.get('task_id') if isinstance(task, dict) else None) or detect_microtask_id(combined_text, tasks)
    task_list = list(tasks) if tasks is not None else list(CURATED_VALUN_MICROTASKS)
    resolved_task = task if task is not None else (next((t for t in task_list if t.get('task_id') == detected_id), None) if detected_id else None)
    grade = grade_microtask_submission(
        diff=diff,
        task_id=None if resolved_task is not None else detected_id,
        task=resolved_task,
        pr_body=combined_text,
        tests_passed=tests_passed,
    )

    clean_author = re.sub(r'[^a-z0-9_-]', '', pr_author, flags=re.I)[:39] if isinstance(pr_author, str) else ''
    clean_repo = repo.strip().lower() if isinstance(repo, str) and re.fullmatch(r'[a-z0-9_.-]{1,39}/[a-z0-9_.-]{1,100}', repo.strip(), re.I) else 'fitzss/valun-open'
    clean_pr_number = pr_number if (not isinstance(pr_number, bool) and isinstance(pr_number, int) and pr_number >= 1) else None
    clean_issuer = issuer_handle.strip().lower() if isinstance(issuer_handle, str) and re.fullmatch(r'[a-z][a-z0-9_-]{2,23}', issuer_handle.strip(), re.I) else 'valun-auditor'

    bond_action = 'forfeit_recommended' if grade['slop_detected'] else (('zero_bond_passport' if passport_verified else 'release_on_ci_pass') if grade['pass'] else 'hold_for_revision')

    payout_bridge = (
        {
            'eligible_on_merge': True,
            'task_id': resolved_task['task_id'],
            'repo': clean_repo,
            'pr_number': clean_pr_number,
            'payee_github': clean_author or None,
            'issuer_handle': clean_issuer,
            'reward_micro_credits': resolved_task['reward_micro_credits'],
            'reward_credits_display': resolved_task['reward_credits_display'],
            'grade_sha256': grade['grade_sha256'],
            'diff_sha256': grade['diff_sha256'],
            'verify_cmd': resolved_task.get('verify_cmd'),
            'tracker_mutated': False,
        }
        if grade['pass'] and resolved_task
        else None
    )

    marker = '<!-- valun-microtask-gate -->'
    status_line = (
        '## Valun Micro-Task Gate: rejected (`slop_detected`)'
        if grade['slop_detected']
        else (f'## Valun Micro-Task Gate: passed (`{grade["grade"]}`)' if grade['pass'] else f'## Valun Micro-Task Gate: revision required (`{grade["grade"]}`)')
    )
    changed_fmt = ', '.join(f'`{_md_safe(p)}`' for p in grade['changed_paths']) if grade['changed_paths'] else 'none'
    reward_suffix = f' ({resolved_task["reward_credits_display"]})' if resolved_task else ''
    details = [
        marker,
        status_line,
        '',
        f'- **Task:** `{grade["task_id"] or "unassigned"}`{reward_suffix}',
        f'- **Bond action:** `{bond_action}`',
        f'- **Changed paths:** {changed_fmt} (+{grade["lines_added"]}/-{grade["lines_removed"]}, {grade["added_test_assertions"]} assertion(s))',
        f'- **Grade SHA-256:** `{grade["grade_sha256"]}`',
    ]
    if grade['slop_reasons']:
        details.append('- **Slop flags:** ' + ', '.join(f'`{_md_safe(r)}`' for r in grade['slop_reasons']))
    if grade['scope_reasons']:
        details.append('- **Scope flags:** ' + ', '.join(f'`{_md_safe(r)}`' for r in grade['scope_reasons']))
    if payout_bridge:
        details.append(f'- **Auto-payout bridge:** Ready on merge + CI green (`{payout_bridge["reward_credits_display"]}` from `@{payout_bridge["issuer_handle"]}`).')
    pr_comment = '\n'.join(details)

    core = {
        'protocol': MICROTASK_GATE_PROTOCOL,
        'repo': clean_repo,
        'pr_number': clean_pr_number,
        'pr_author': clean_author or None,
        'task_id': grade['task_id'],
        'pass': grade['pass'],
        'slop_detected': grade['slop_detected'],
        'bond_action': bond_action,
        'grade': grade,
        'payout_bridge': payout_bridge,
        'tracker_mutated': False,
    }
    return {
        **core,
        'gate_sha256': sha256(canonical(core)),
        'pr_comment': pr_comment,
    }


def render_microtask_gate_workflow(*, repo: str = 'fitzss/valun-open', issuer: str = 'valun-auditor', version: str = '0.9.5') -> str:
    clean_repo = str(repo or 'fitzss/valun-open').strip().lower()
    if not re.fullmatch(r'[a-z0-9_.-]{1,39}/[a-z0-9_.-]{1,100}', clean_repo):
        raise MicrotaskError('invalid_repo', 'Provide repo as owner/repo.')
    clean_issuer = str(issuer or 'valun-auditor').strip().lower()
    if not re.fullmatch(r'[a-z][a-z0-9_-]{2,23}', clean_issuer):
        raise MicrotaskError('invalid_field', 'Invalid issuer handle.')
    return (
        'name: Valun Micro-Task Gate\n\n'
        '# Fork-PR safe (pull_request_target): zero code checkout, zero Valun secrets.\n'
        'on:\n  pull_request_target:\n    types: [opened, edited, synchronize, reopened]\n\n'
        'permissions:\n  contents: read\n  pull-requests: write\n\n'
        'jobs:\n  microtask-gate:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 3\n    steps:\n'
        '      - name: Deterministic Anti-Slop Micro-Task Gate\n'
        '        env:\n          GH_TOKEN: ${{ github.token }}\n'
        '        shell: bash\n        run: |\n'
        f'          npx --yes @fitzdoud/valun@{version} task gate --repo {clean_repo} --issuer {clean_issuer} --github-event\n'
    )


def build_repo_microtask_starter(*, repo: str = 'example-org/example-repo', reserve_usd: int = 16) -> dict:
    clean_repo = str(repo or '').strip().lower()
    if not re.fullmatch(r'[a-z0-9_.-]{1,39}/[a-z0-9_.-]{1,100}', clean_repo):
        raise MicrotaskError('invalid_repo', 'Provide repo as owner/repo.')
    sim = simulate_microtask_economy(reserve_usd=reserve_usd, task_cents=2, velocity=5)
    return {
        'protocol': MICROTASK_PROTOCOL,
        'repo': clean_repo,
        'reserve_budget_usd_illustrative': sim['reserve_usd'],
        'estimated_cash_only_commits': sim['cash_only_commits'],
        'estimated_loop_cleared_commits_5x': sim['loop_cleared_commits'],
        'tasks': [
            {
                'task_id': 'vmt_coverage_sniper_01',
                'repo': clean_repo,
                'task_class': 'coverage_sniper',
                'title': 'Add 5 deterministic boundary assertions covering an untested branch',
                'reward_micro_credits': 20_000,
                'reward_credits_display': '0.02 Credits',
                'allowed_paths': ['test/**', 'tests/**'],
                'forbidden_paths': ['README.md', '.github/workflows/**'],
                'min_test_assertions': 5,
                'max_diff_lines': 120,
                'verify_cmd': 'npm test',
            },
            {
                'task_id': 'vmt_security_guard_01',
                'repo': clean_repo,
                'task_class': 'security_guard',
                'title': 'Add negative parser tests rejecting malformed UTF-8, oversized inputs, and path traversal',
                'reward_micro_credits': 50_000,
                'reward_credits_display': '0.05 Credits',
                'allowed_paths': ['test/**', 'tests/**'],
                'forbidden_paths': ['README.md', '.github/workflows/**'],
                'min_test_assertions': 4,
                'max_diff_lines': 150,
                'verify_cmd': 'npm test',
            },
        ],
    }
