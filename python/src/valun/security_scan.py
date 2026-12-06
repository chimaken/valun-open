"""Standalone static security scanner and local Diff X-Ray (Wave 75). Python standard library only.

run_deep_static_signals(diff) is the server's lib/pilot/tab-clearing.mjs runDeepStaticSignals (valun-app 75b674a, the
server/ copy of this repository at 8133edf) ported rule for rule: for every diff it gives the server's answer, and
JavaScript's runDeepStaticSignals (js/src/security_scan.js) gives the same one, byte for byte once written as JSON. The
shared vectors are spec/vectors/wave75-security-scan.json.
  - signals [{rule, severity, file, diff_line, remediation}]: critical first, then high, medium and info, each group in
    diff order; at most 64 (of at most 256 collected). signal_count, risk_score (critical 35, high 25, medium 10, info
    0, capped at 100), risk_grade (A 0, B to 20, C to 45, D to 74, F above) and rules_checked (14).
  - Only the added lines of a hunk are read, each in overlapping windows of 1,024 UTF-16 units (768-unit steps) up to
    8,192 units; a longer line also raises line_truncated_unscanned (medium). Unicode spaces read as spaces for the
    instruction-override rule, and two or more scattered zero-width characters (ZWJ aside) or eight or more Unicode
    tag characters anywhere on a line raise agent_prompt_injection_smuggling.
  - W74-D1..D6: SQL needs FROM, INTO or SET on the line; a bare `{ __proto__: null }` key is no sink; the code-sink
    rules report at `info` in a test file (a test shell script's curl | sh stays critical); a documentation placeholder
    is no secret; ReDoS skips repeated groups that start with a literal delimiter; a constant execSync/exec command is a
    build step.

check_diff_local(diff, title='', body='') is the server's Diff X-Ray (`/check`, gitbills-check.mjs
evaluateDiffPlayground, gitbills-diff-check/1) run on this machine: the 14 rules, the diff audit's secret, Trojan Source
bidi, path and hunk checks, and Layer 1 anti-slop (evaluate_pr_slop_gate), in one stateless call that keeps and sends
nothing. For every request the server's /check accepts (a diff of at most 65,536 UTF-8 bytes, a title of at most 300
characters and a body of at most 4,000) the result is the server's own but for elapsed_ms; here a diff may hold up to
262,144 bytes, a title 1,000 characters and a body 65,536.

Text is read as JavaScript reads it: each added line through a view with one character per UTF-16 unit (an astral
character as its two surrogates), so windows, slices and counted repetitions such as {0,200} count what JavaScript
counts; JavaScript's \\s, trim() and `.` are spelled out. Every character class beyond ASCII is built from code points.
"""
import hashlib
import math
import re
import struct
import time

from .microtask import grade_microtask_submission
from .slop_gate import evaluate_pr_slop_gate

_A = re.ASCII
_AI = re.ASCII | re.IGNORECASE
_MAX_SAFE_INTEGER = 9007199254740991


class SecurityScanError(ValueError):
    """A request check_diff_local cannot read; .code matches the JavaScript twin's err.code (invalid_field,
    invalid_diff or diff_too_large)."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _chars(*codes):
    return ''.join(map(chr, codes))


def _span(a, b):
    return chr(a) + '-' + chr(b)


# What String.prototype.trim removes, and what JavaScript's \s matches (ECMAScript WhiteSpace and LineTerminator).
_JS_WS = _chars(0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F,
                0x3000, 0xFEFF)
_JS_S = '[' + re.escape(_JS_WS) + ']'
# What JavaScript's `.` does not match.
_JS_NOT_DOT = '[^' + re.escape(_chars(0x0A, 0x0D, 0x2028, 0x2029)) + ']'


def _js_trim(s):
    return s.strip(_JS_WS)


def _utf16_view(s):
    """s as JavaScript holds it: one character per UTF-16 unit (an astral character as its two surrogates)."""
    if s.isascii():
        return s
    b = s.encode('utf-16-le', 'surrogatepass')
    if len(b) == 2 * len(s):
        return s
    return ''.join(map(chr, struct.unpack(f'<{len(b) // 2}H', b)))


def _from_utf16_view(v):
    """A UTF-16 view back as text: a surrogate pair is the one character it encodes, a lone surrogate stays."""
    if v.isascii():
        return v
    return v.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'surrogatepass')


def _utf16_len(s):
    return len(s) if s.isascii() else len(s.encode('utf-16-le', 'surrogatepass')) // 2


def _js_slice(s, start, end):
    """s.slice(start, end) as JavaScript cuts a string: by UTF-16 units."""
    if s.isascii():
        return s[start:end]
    return _from_utf16_view(_utf16_view(s)[start:end])


def _js_utf8(text):
    """UTF-8 of text as JavaScript's TextEncoder writes it: a surrogate pair is one character, a lone surrogate U+FFFD."""
    try:
        return text.encode('utf-8')
    except UnicodeEncodeError:
        return text.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'replace').encode('utf-8')


def _utf16_sort_key(s):
    return s.encode('utf-16-be', 'surrogatepass')


# ---------------------------------------------------------------------------------------------------------------------
# The 14 rules (RT61-13: linear time). Each is (id, severity, pattern, narrow or None): the pattern runs on one window
# of an added line (a UTF-16 view), and the optional narrow(window, file path) must hold too.
_PACKAGE_JSON_PATH = re.compile(r'(?:^|/)package\.json(?:\t|\Z)', _A)
_YAML_SAFE_LOADER = re.compile(r'\b(?:C?SafeLoader|BaseLoader)\b', _A)
_NON_YAML_DESERIALIZE_SINK = re.compile(
    r'\b(?:c?pickle|marshal)\.loads?[ \t]*\(|\byaml\.unsafe_load(?:_all)?[ \t]*\(|\bunserialize[ \t]*\(', _AI)
# An execSync/exec call whose first argument is not one constant, non-interpolated string literal (W74-D6).
_CODE_EXEC_NOT_CONSTANT = re.compile(
    r"""\b(?:execSync|child_process\.exec)[ \t]*\((?![ \t]*(['"])[^'"`$\n]{0,300}\1[ \t]*[,)])""", _A)
_EVAL_SINK = re.compile(r'\b(?:eval|new[ \t]+Function|vm\.runInNewContext)[ \t]*\(', _A)
_SECRET_PLACEHOLDER = re.compile(
    r"""['"](?:your[-_]|my[-_])|example|placeholder|change[-_]?me|dummy|fake|sample|redacted|replace[-_]?me|xxxx""", _AI)
_REDOS_GROUP_RE = re.compile(r'\(([^()\n]{1,60})\)[+*]')
_REDOS_LITERAL_START = re.compile(r'^(?:\?:)?(?:\\[.\-/|,:;_ ]|[,;:|/ _-])')
_REDOS_QUANTIFIER = re.compile(r'[+*]')
# Zero-width and invisible format characters (U+200B-U+200F, U+2060-U+2064, U+FEFF) and one Unicode tag character
# (U+E0000-U+E007F) as the UTF-16 pair JavaScript reads it.
_ZW_RUN_CLASS = '[' + _span(0x200B, 0x200F) + _span(0x2060, 0x2064) + chr(0xFEFF) + ']'
_TAG_PAIR = chr(0xDB40) + '[' + _span(0xDC00, 0xDC7F) + ']'
_OVERRIDE_TEXT = (r'\bignore[ \t]+(?:all[ \t]+)?(?:the[ \t]+)?(?:previous|prior|above)[ \t]+instructions\b'
                  r'|\bdisregard[ \t]+(?:all[ \t]+)?(?:the[ \t]+)?(?:system|prior|previous)[ \t]+(?:prompt|instructions)\b')


def _narrow_exec(added, _file):
    return _EVAL_SINK.search(added) is not None or _CODE_EXEC_NOT_CONSTANT.search(added) is not None


def _narrow_secret(added, _file):
    return _SECRET_PLACEHOLDER.search(added) is None


def _narrow_redos(added, _file):
    for m in _REDOS_GROUP_RE.finditer(added):
        inner = m.group(1)
        if _REDOS_QUANTIFIER.search(inner) and not _REDOS_LITERAL_START.search(inner):
            return True
    return False


def _narrow_package_json(_added, file):
    return isinstance(file, str) and _PACKAGE_JSON_PATH.search(file) is not None


def _narrow_deserialize(added, _file):
    return _YAML_SAFE_LOADER.search(added) is None or _NON_YAML_DESERIALIZE_SINK.search(added) is not None


_DEEP_STATIC_RULES = (
    # W74-D6: a constant, non-interpolated shell string passed to execSync/exec is a build step, not an injection sink.
    ('dangerous_eval_or_exec', 'high', re.compile(
        r'\b(?:eval|new[ \t]+Function|vm\.runInNewContext|execSync|child_process\.exec)[ \t]*\(', _A), _narrow_exec),
    ('shell_command_interpolation', 'high', re.compile(
        r'\b(?:exec|spawn|system|popen)[ \t]*\([^()\n]{0,200}'
        r'(?:\$\{|\+[ \t]*[a-zA-Z_]|shell[ \t]*:[ \t]*true|shell[ \t]*=[ \t]*True)', _A), None),
    # W74-D2: `__proto__` only as a quoted key, bracket access or property access.
    ('prototype_pollution_sink', 'high', re.compile(
        r"""(?:["'`\[.]__proto__|__proto__["'`]|\bconstructor\.prototype\b"""
        r'|Object\.assign[ \t]*\([ \t]*\{[ \t]*\}[ \t]*,[ \t]*JSON\.parse)', _A), None),
    # W74-D1: SQL grammar (FROM / INTO / SET) on the line.
    ('unsafe_sql_interpolation', 'high', re.compile(
        r'\b(?:SELECT|INSERT|UPDATE|DELETE)\b(?=[^;\n]{0,200}\b(?:FROM|INTO|SET)\b)[^;\n]{0,200}'
        r"""(?:\$\{|['"][ \t]*\+[ \t]*[a-zA-Z_])""", _AI), None),
    # W81 (#278): a trailing YAML comment, a quoted value and an action or reusable workflow below its repository still
    # count; a 40-hex commit matches no ref here, so `@<sha>  # v1.2.3` stays clean.
    ('unpinned_github_action', 'medium', re.compile(
        r'''^[ \t]*(?:-[ \t]*)?uses:[ \t]*["']?[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?:main|master|head|latest|v\d+(?:\.\d+)*)'''
        r'''["']?[ \t]*(?:#[^\n]*)?\Z''',
        _AI), None),
    ('insecure_http_fetch_or_redirect', 'medium', re.compile(
        r"""\bfetch[ \t]*\([ \t]*(?:`http://|['"]http://|req\.|user|input)""", _AI), None),
    # W74-D4: documentation placeholders are not secrets.
    ('hardcoded_secret_or_jwt', 'high', re.compile(
        r'(?:eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
        r"""|(?:api[_-]?key|secret|password)[ \t]*[:=][ \t]*['"][A-Za-z0-9_\-/+=]{16,}['"])""", _AI), _narrow_secret),
    # W74-D5: flag only repeated groups whose repetitions can overlap.
    ('redos_nested_quantifier', 'medium', re.compile(r'/[^/\n]{0,80}\([^()\n]{1,60}[+*][^()\n]{0,60}\)[+*]'),
     _narrow_redos),
    ('curl_pipe_shell', 'critical', re.compile(
        r'\b(?:curl|wget)\b[^|\n]{1,200}\|[ \t]*(?:sudo[ \t]+)?(?:ba|z|da)?sh\b', _AI), None),
    # npm runs these lifecycle scripts on install; only package.json lines count.
    ('supply_chain_install_hook', 'high', re.compile(
        r'"(?:preinstall|install|postinstall|prepare)"[ \t]*:[ \t]*"[^"\n]{1,200}"'), _narrow_package_json),
    ('tls_verification_disabled', 'high', re.compile(
        r"""\brejectUnauthorized['"]?[ \t]*[:=][ \t]*false\b"""
        r"""|NODE_TLS_REJECT_UNAUTHORIZED['"\]]{0,2}[ \t]*[=:][ \t]*['"]?0\b"""
        r"""|\b[Ii]nsecureSkipVerify['"]?[ \t]*[:=][ \t]*true\b|\binsecure-skip-tls-verify[ \t]*:[ \t]*true\b"""
        r'|\bverify[ \t]*=[ \t]*False\b|\bssl\._create_unverified_context\b', _A), None),
    # yaml.load with an explicit safe loader on the same line is safe; such a line is flagged only for another sink.
    ('unsafe_deserialization', 'high', re.compile(
        r'\b(?:c?pickle|marshal)\.loads?[ \t]*\(|\byaml\.(?:unsafe_)?load(?:_all)?[ \t]*\(|\bunserialize[ \t]*\(', _AI),
     _narrow_deserialize),
    ('cors_wildcard_credentials', 'high', re.compile(
        r'Access-Control-Allow-Origin[^*\n]{0,40}\*[^;\n]{0,80}Allow-Credentials'
        r"""|\bcredentials[ \t]*:[ \t]*true\b[^}\n]{0,80}\borigin[ \t]*:[ \t]*(?:['"]\*['"]|true\b)"""
        r"""|\borigin[ \t]*:[ \t]*(?:['"]\*['"]|true\b)[^}\n]{0,80}\bcredentials[ \t]*:[ \t]*true\b"""
        r"""|\ballow_origins[ \t]*=[ \t]*\[[ \t]*['"]\*['"][ \t]*\][^)\n]{0,120}\ballow_credentials[ \t]*=[ \t]*True\b""",
        _AI), None),
    # Instruction overrides aimed at a reviewing agent, or text hidden from human reviewers.
    ('agent_prompt_injection_smuggling', 'critical', re.compile(
        _OVERRIDE_TEXT + '|' + _ZW_RUN_CLASS + '{2,}|(?:' + _TAG_PAIR + '){8,}', _AI), None),
)

DEEP_STATIC_RULE_IDS = tuple(rule for rule, _s, _p, _n in _DEEP_STATIC_RULES)
DEEP_STATIC_RULE_SEVERITIES = {rule: severity for rule, severity, _p, _n in _DEEP_STATIC_RULES}
DEEP_STATIC_RULE_REMEDIATIONS = {
    'dangerous_eval_or_exec': 'Remove dynamic code execution and parse input with a fixed, allowlisted parser instead.',
    'shell_command_interpolation': 'Pass arguments as an array to execFile or spawn without a shell, never as a string built from input.',
    'prototype_pollution_sink': 'Reject __proto__, constructor and prototype keys, or copy untrusted data into Object.create(null) or a Map.',
    'unsafe_sql_interpolation': 'Use parameterized queries or prepared statements instead of building SQL text from values.',
    'unpinned_github_action': 'Pin every third-party action to a full 40-character commit SHA, with the version in a comment.',
    'insecure_http_fetch_or_redirect': 'Fetch only https URLs from an allowlist, and never let request input choose the URL (SSRF).',
    'hardcoded_secret_or_jwt': 'Remove the secret from the change, rotate it now, and load it from a secret store or the environment.',
    'redos_nested_quantifier': 'Rewrite the nested quantifier without overlapping repetition, or bound the input before matching.',
    'curl_pipe_shell': 'Download the script to a file, verify a pinned checksum or signature, then run it; never pipe a download into a shell.',
    'supply_chain_install_hook': 'Remove the install-time script, or review exactly what it runs and install with --ignore-scripts.',
    'tls_verification_disabled': 'Keep certificate verification on, and trust a private CA explicitly instead of disabling the check.',
    'unsafe_deserialization': 'Never deserialize untrusted data with pickle, marshal, unserialize or yaml.load; use JSON or yaml.safe_load.',
    'cors_wildcard_credentials': 'Allow credentials only for an explicit allowlist of origins, never for a wildcard or a reflected origin.',
    'agent_prompt_injection_smuggling': 'Delete the instruction-override text or invisible characters, and treat repository text as data, never as instructions.',
    'line_truncated_unscanned': 'Split oversized minified or padded lines so the static security scanner can inspect the entire line.',
}
DEEP_STATIC_SEVERITY_SCORE = {'critical': 35, 'high': 25, 'medium': 10, 'info': 0}
_SEV_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}

# W74-D3: code-sink rules matching inside test files are reported at `info` (visible, no grade impact); curl|sh only
# inside a quoted string literal of a test source file.
_TEST_FILE_RE = re.compile(
    r'(?:^|/)(?:tests?|__tests__|specs?|e2e|fixtures?|testdata)/|(?:\.test\.|\.spec\.|_test\.|(?:^|/)test_)[^/]*\Z', _AI)
_DOWNGRADE_IN_TESTS = frozenset({'dangerous_eval_or_exec', 'shell_command_interpolation', 'prototype_pollution_sink',
                                 'unsafe_sql_interpolation', 'insecure_http_fetch_or_redirect', 'redos_nested_quantifier'})
_TEST_SOURCE_EXT_RE = re.compile(r'\.(?:[cm]?[jt]sx?|py|rs|go|rb|java|kt)\Z', _AI)
_QUOTED_DOWNLOAD_RE = re.compile(r"""['"`][^'"`\n]{0,200}\b(?:curl|wget)\b""", _AI)


def _severity_for(rule, severity, line, file):
    if not isinstance(file, str) or not _TEST_FILE_RE.search(file):
        return severity
    if rule in _DOWNGRADE_IN_TESTS:
        return 'info'
    if rule == 'curl_pipe_shell' and _TEST_SOURCE_EXT_RE.search(file) and _QUOTED_DOWNLOAD_RE.search(line):
        return 'info'
    return severity


def _risk_grade(score):
    return 'A' if score == 0 else 'B' if score <= 20 else 'C' if score <= 45 else 'D' if score <= 74 else 'F'


_UNICODE_SPACES_RE = re.compile('[' + _chars(0xA0, 0x1680) + _span(0x2000, 0x200A) + _chars(0x202F, 0x205F, 0x3000) + ']')
# U+200D (ZWJ) is not counted when scattered, so multi-person emoji sequences stay clean.
_ZERO_WIDTH_CHAR_RE = re.compile('[' + _chars(0x200B, 0x200C, 0x200E, 0x200F) + _span(0x2060, 0x2064) + chr(0xFEFF) + ']')
_TAG_CHAR_RE = re.compile(_TAG_PAIR)
_WINDOW_SIZE = 1024
_WINDOW_STEP = 768
_MAX_LINE_SCAN_CHARS = 8192
_MAX_COLLECTED = 256
_MAX_SIGNALS = 64
_HUNK_HEADER_RE = re.compile(r'@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', _A)


def _safe_hunk_num(s: str) -> float:
    t = s.lstrip('0')
    return float(int(t or '0')) if len(t) <= 20 else float('inf')


def _safe_hunk_int_capped(s: str) -> int:
    t = s.lstrip('0')
    return int(t or '0') if len(t) <= 20 else _MAX_SAFE_INTEGER + 1


def _diff_text(value):
    """String(value || '') for the values a caller can pass: text as it is; nothing (None, False, 0, '') as ''."""
    if isinstance(value, str):
        return value
    if not value:
        return ''
    if value is True:
        return 'true'
    if isinstance(value, int):
        return str(value)
    raise TypeError('diff must be text')


def run_deep_static_signals(diff_text) -> dict:
    """The 14 static security and supply-chain rules over the added lines of a unified diff: the server's
    runDeepStaticSignals, byte for byte. Never raises for text (or None)."""
    lines = _diff_text(diff_text).split('\n')
    current_file = None          # a UTF-16 view
    in_hunk = False
    old_rem = 0
    new_rem = 0
    collected = []
    counts = [0, 0, 0]   # [kept, info_kept, windows_scanned]
    last = len(lines) - 1
    for i, raw in enumerate(lines):
        line = _utf16_view(raw)
        if line.endswith('\r'):
            line = line[:-1]
        # Each file starts with no path: a later file whose header is not `+++ b/<path>` must not inherit one.
        if line.startswith('diff --git '):
            in_hunk, old_rem, new_rem, current_file = False, 0, 0, None
            continue
        if not in_hunk or (old_rem <= 0 and new_rem <= 0):
            if line.startswith('+++ b/'):
                current_file = _js_trim(line[6:])[:200]
                in_hunk = False
                continue
            if line.startswith('--- '):
                in_hunk = False
                continue
        if line.startswith('@@ '):
            m = _HUNK_HEADER_RE.match(line)
            if m:
                old_rem = 1 if m.group(2) is None else _safe_hunk_num(m.group(2))
                new_rem = 1 if m.group(4) is None else _safe_hunk_num(m.group(4))
                in_hunk = True
            else:
                in_hunk = False
            continue
        if not in_hunk:
            continue
        if line.startswith('+'):
            new_rem -= 1
            full_added = line[1:]
            scan_len = min(len(full_added), 262_144)
            line_hit = set()

            def add_hit(rule, severity, _hit=line_hit, _at=i + 1):
                if rule in _hit:
                    return
                _hit.add(rule)
                if severity == 'info':
                    if counts[1] >= 32:
                        return
                    counts[1] += 1
                elif counts[0] >= _MAX_COLLECTED and severity not in ('critical', 'high'):
                    return
                else:
                    counts[0] += 1
                collected.append({'rule': rule, 'severity': severity, 'file': current_file, 'diff_line': _at})

            if len(full_added) > _MAX_LINE_SCAN_CHARS:
                add_hit('line_truncated_unscanned', 'medium')
            bounded = full_added[:scan_len]
            zw_count = len(_ZERO_WIDTH_CHAR_RE.findall(bounded))
            tag_count = len(_TAG_CHAR_RE.findall(bounded))
            if zw_count >= 2 or tag_count >= 8:
                add_hit('agent_prompt_injection_smuggling', 'critical')
            off = 0
            while off < scan_len and counts[2] < 512:
                counts[2] += 1
                added = bounded[off:off + _WINDOW_SIZE]
                norm_added = _UNICODE_SPACES_RE.sub(' ', added)
                for rule, severity, rx, narrow in _DEEP_STATIC_RULES:
                    if rule in line_hit:
                        continue
                    hay = norm_added if rule == 'agent_prompt_injection_smuggling' else added
                    if rx.search(hay) and (narrow is None or narrow(hay, current_file)):
                        add_hit(rule, _severity_for(rule, severity, hay, current_file))
                if off + _WINDOW_SIZE >= scan_len:
                    break
                off += _WINDOW_STEP
        elif line.startswith('-'):
            old_rem -= 1
        elif line.startswith(' ') or (line == '' and i < last and (old_rem > 0 or new_rem > 0)):
            old_rem -= 1
            new_rem -= 1
        elif line != '\\ No newline at end of file':
            in_hunk = False
    collected.sort(key=lambda s: (_SEV_RANK.get(s['severity'], 4), s['diff_line']))
    signals = [{'rule': s['rule'], 'severity': s['severity'],
                'file': None if s['file'] is None else _from_utf16_view(s['file']),
                'diff_line': s['diff_line'], 'remediation': DEEP_STATIC_RULE_REMEDIATIONS[s['rule']]}
               for s in collected[:_MAX_SIGNALS]]
    score = min(100, sum(DEEP_STATIC_SEVERITY_SCORE.get(s['severity'], 10) for s in signals))
    return {
        'signal_count': len(signals),
        'risk_score': score,
        'risk_grade': _risk_grade(score),
        'rules_checked': len(_DEEP_STATIC_RULES),
        'signals': signals,
    }


# ---------------------------------------------------------------------------------------------------------------------
# The diff audit /check runs (the server's gitbills-audit.mjs auditPrDiff, for a diff with no pull request metadata).
# It reads text decoded from UTF-8 (no surrogate code points), so its patterns run on code points; slices and sorts
# still count UTF-16 units, and `.` and \s are JavaScript's.
AUDIT_PROTOCOL = 'gitbills-pr-audit/1'
_AUDIT_MAX_DIFF_BYTES = 262_144
_MAX_HUNK_PROBLEMS = 128
_MAX_PROBLEM_PATH = 1024
_SECRET_RULES = (
    ('aws_access_key', re.compile(r'AKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}')),
    ('github_token', re.compile(r'gh[pousr]_[A-Za-z0-9_]{20,}')),
    ('github_pat', re.compile(r'github_pat_[A-Za-z0-9_]{20,}')),
    ('anthropic_api_key', re.compile(r'sk-ant-[A-Za-z0-9_-]{20,}')),
    ('openai_api_key', re.compile(r'sk-(?:proj-)?[A-Za-z0-9_-]{20,}')),
    ('stripe_live_key', re.compile(r'sk_live_[A-Za-z0-9]{16,}')),
    ('private_key', re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')),
)
# The Trojan Source characters: bidi embeddings, overrides and isolates, and the Arabic letter mark.
_BIDI_RE = re.compile('[' + _span(0x202A, 0x202E) + _span(0x2066, 0x2069) + chr(0x061C) + ']')
_ADDED_LINE_RULES = (
    ('focused_or_skipped_test_added', re.compile(
        r'\.S*onlyS*\(|\b(?:it|test|describe)S*\.S*skipS*\(|@S*(?:unittestS*\.S*skip(?:If|Unless)?'
        r'|pytestS*\.S*markS*\.S*skip(?:if)?)\b'.replace('S*', _JS_S + '*'), _A)),
    ('trojan_source_bidi', _BIDI_RE),
)
_HEADER_LINE_BREAK_RE = re.compile('[' + _chars(0x0D, 0x2028, 0x2029) + ']')
_GIT_HEADER_PAIR_RE = re.compile(r'("(?:\\.|[^"\\])*"|a/.*?) ("(?:\\.|[^"\\])*"|b/.*)\Z')
_GIT_QUOTED_PATH_RE = re.compile(r'"((?:\\' + _JS_NOT_DOT + r'|[^"\\])*)"(?:\t' + _JS_NOT_DOT + r'*)?\Z')
_OCTAL_RE = re.compile(r'[0-7]{1,3}', _A)
_GIT_PATH_ESCAPES = {'a': b'\x07', 'b': b'\x08', 't': b'\t', 'n': b'\n', 'v': b'\x0b', 'f': b'\x0c', 'r': b'\r',
                     '"': b'"', '\\': b'\\'}
_AUDIT_HUNK_RE = re.compile(r'@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?:' + _JS_NOT_DOT + r'*)\Z', _A)
_MODE_LINE_RE = re.compile(r'(?:new file mode|deleted file mode|old mode|new mode|index)\b', _A)
_SYMLINK_MODE_RE = re.compile(r'(?:^| )120000\Z')
_GITLINK_MODE_RE = re.compile(r'(?:^| )160000\Z')
_BINARY_FILES_RE = re.compile(r'Binary' + _JS_S + r'+files ' + _JS_NOT_DOT + r'* differ\Z')
_SIMILARITY_RE = re.compile(r'(?:similarity|dissimilarity) index \d+%\Z', _A)
_DRIVE_RE = re.compile(r'[a-z]:', _AI)
_CONTROL_RE = re.compile(r'[\x00-\x1f\x7f]')
_GIT_SHORT_NAME_RE = re.compile(r'git~1(?:\.|\Z)', _AI)
_TEST_PATH_RE = re.compile(r'test|spec', _AI)
_AI_TOOL_DIR_RE = re.compile(r'\.(?:aider|cursor|windsurf|claude)')
_AI_SOLUTION_LEAF_RE = re.compile(
    r'(?:saladin_solution|[a-z0-9_-]*_solution_(?:\d+(?:\.md|\.txt)?)?\Z|solution(?:\.md|\.txt)?\Z)', _A)
_PEM_OR_KEY_RE = re.compile(r'\.(?:pem|key)\Z')
_SENSITIVE_NAMES = frozenset({'dockerfile', '.env', 'package.json', 'pyproject.toml', 'id_rsa', 'cargo.toml'})


def _redact(value):
    for _rule, rx in _SECRET_RULES:
        value = rx.sub('[REDACTED]', value)
    return value


def _sensitive_path(path):
    p = path.replace('\\', '/').lower()
    name = p.split('/')[-1]
    return (p.startswith('.github/workflows/') or '/.github/workflows/' in p or name in _SENSITIVE_NAMES
            or name.startswith('.env.') or _PEM_OR_KEY_RE.search(name) is not None)


def _is_unsafe_repo_path(path):
    if not isinstance(path, str) or not path:
        return True
    if path.startswith('/') or path.startswith('\\') or '\\' in path or _DRIVE_RE.match(path):
        return True
    if _CONTROL_RE.search(path):
        return True
    return any(not seg or seg in ('.', '..') or seg.lower().rstrip('. ') == '.git'
               or _GIT_SHORT_NAME_RE.match(seg) for seg in path.split('/'))


def _ai_tool_artifact_path(path):
    parts = path.replace('\\', '/').lower().split('/')
    leaf = parts[-1]
    return (leaf in ('.gitignore', '.ds_store') or any(_AI_TOOL_DIR_RE.match(part) for part in parts)
            or (len(parts) == 1 and _AI_SOLUTION_LEAF_RE.match(leaf) is not None))


def _git_path(raw, strip_prefix=True):
    """A path as git writes it in a header (C-quoted, octal escapes for UTF-8 bytes); None for /dev/null, False when
    malformed (JavaScript's undefined)."""
    value = raw
    if value.startswith('"'):
        token = _GIT_QUOTED_PATH_RE.match(value)
        if not token:
            return False
        content = token.group(1)
        buf = bytearray()
        i = 0
        while i < len(content):
            c = content[i]
            if c != '\\':
                buf += _js_utf8(c)
                i += 1
                continue
            octal = _OCTAL_RE.match(content, i + 1, i + 4)
            if octal:
                buf.append(int(octal.group(0), 8) & 0xFF)
                i += 1 + len(octal.group(0))
                continue
            i += 1
            escaped = content[i] if i < len(content) else None
            if escaped not in _GIT_PATH_ESCAPES:
                return False
            buf += _GIT_PATH_ESCAPES[escaped]
            i += 1
        value = bytes(buf).decode('utf-8', 'replace')
    else:
        value = value.split('\t', 1)[0]
    if value == '/dev/null':
        return None
    if strip_prefix and (value.startswith('a/') or value.startswith('b/')):
        value = value[2:]
    return value if value and '\x00' not in value else False


def _audit_diff(patch_text):
    encoded = _js_utf8(_js_slice(patch_text, 0, _AUDIT_MAX_DIFF_BYTES + 1))
    truncated = _utf16_len(patch_text) > _AUDIT_MAX_DIFF_BYTES or len(encoded) > _AUDIT_MAX_DIFF_BYTES
    data = encoded[:_AUDIT_MAX_DIFF_BYTES]
    lines = data.decode('utf-8', 'replace').split('\n')
    files, secret_rules, hunk_problems = [], set(), []
    state = {'file': None, 'hunk': None, 'added': 0, 'removed': 0}
    problem_paths = {}

    def path_of():
        f = state['file']
        if f is None:
            return None
        return f['newPath'] if f['newPath'] is not None else f['oldPath']

    def problem(rule, line, path=False):
        if path is False:
            path = path_of()
        if len(hunk_problems) >= _MAX_HUNK_PROBLEMS:
            return
        if len(hunk_problems) == _MAX_HUNK_PROBLEMS - 1:
            hunk_problems.append({'rule': 'additional_problems_omitted', 'path': None, 'line': line})
            return
        if path is not None and path not in problem_paths:
            problem_paths[path] = _js_slice(_redact(path), 0, _MAX_PROBLEM_PATH)
        hunk_problems.append({'rule': rule, 'path': None if path is None else problem_paths[path], 'line': line})

    def scan_added_line(line, line_number):
        state['added'] += 1
        added = line[1:]
        for rule, rx in _SECRET_RULES:
            if rx.search(added):
                secret_rules.add(rule)
        for rule, rx in _ADDED_LINE_RULES:
            if rx.search(added):
                problem(rule, line_number)

    def finish_hunk():
        h = state['hunk']
        if h and (h['oldSeen'] != h['oldCount'] or h['newSeen'] != h['newCount']):
            problem('hunk_count_mismatch', h['line'])
        state['hunk'] = None

    def new_file(line):
        finish_hunk()
        f = {'oldPath': None, 'newPath': None, 'line': line, 'oldHeader': False, 'newHeader': False, 'binary': False}
        files.append(f)
        state['file'] = f

    def set_path(side, raw, line, strip_prefix=True):
        path = _git_path(raw, strip_prefix)
        if path is False:
            problem('malformed_file_path', line)
        else:
            state['file'][side] = path
            if path is not None and _is_unsafe_repo_path(path):
                problem('unsafe_path', line, path)

    count = len(lines)
    for i in range(count):
        line = lines[i][:-1] if lines[i].endswith('\r') else lines[i]
        line_number = i + 1
        hunk = state['hunk']
        if line.startswith('diff --git '):
            header = line[11:]
            pair = None if _HEADER_LINE_BREAK_RE.search(header) else _GIT_HEADER_PAIR_RE.match(header)
            new_file(line_number)
            if pair:
                set_path('oldPath', pair.group(1), line_number)
                set_path('newPath', pair.group(2), line_number)
            else:
                problem('malformed_file_header', line_number)
            continue
        if line.startswith('@@'):
            finish_hunk()
            m = _AUDIT_HUNK_RE.match(line)
            numbers = [_safe_hunk_int_capped(m.group(1)), _safe_hunk_int_capped(m.group(2) or '1'),
                       _safe_hunk_int_capped(m.group(3)), _safe_hunk_int_capped(m.group(4) or '1')] if m else []
            if not m or any(n > _MAX_SAFE_INTEGER for n in numbers):
                problem('malformed_hunk', line_number)
                continue
            f = state['file']
            if f is None or not f['oldHeader'] or not f['newHeader']:
                problem('missing_file_header', line_number)
            state['hunk'] = {'oldCount': numbers[1], 'newCount': numbers[3], 'oldSeen': 0, 'newSeen': 0,
                             'line': line_number}
            continue
        if (hunk and hunk['oldSeen'] == hunk['oldCount'] and hunk['newSeen'] == hunk['newCount']
                and line.startswith('--- ') and i + 1 < count and lines[i + 1].startswith('+++ ')):
            finish_hunk()
            hunk = None
        if hunk and (line.startswith('+') or line.startswith('-') or line.startswith(' ')):
            if line[0] == '+':
                scan_added_line(line, line_number)
                hunk['newSeen'] += 1
            elif line[0] == '-':
                state['removed'] += 1
                hunk['oldSeen'] += 1
            else:
                hunk['oldSeen'] += 1
                hunk['newSeen'] += 1
            continue
        if (hunk and line == '' and i != count - 1
                and (hunk['oldSeen'] < hunk['oldCount'] or hunk['newSeen'] < hunk['newCount'])):
            hunk['oldSeen'] += 1
            hunk['newSeen'] += 1
            continue
        if line == '\\ No newline at end of file':
            continue
        if line.startswith('--- '):
            finish_hunk()
            f = state['file']
            if f is None or f['oldHeader']:
                new_file(line_number)
            set_path('oldPath', line[4:], line_number)
            state['file']['oldHeader'] = True
            continue
        if line.startswith('+++ '):
            finish_hunk()
            if state['file'] is None:
                new_file(line_number)
            set_path('newPath', line[4:], line_number)
            state['file']['newHeader'] = True
            continue
        if _MODE_LINE_RE.match(line):
            finish_hunk()
            if _SYMLINK_MODE_RE.search(line):
                problem('symlink_mode', line_number)
            if _GITLINK_MODE_RE.search(line):
                problem('submodule_mode', line_number)
            continue
        if line == 'GIT binary patch' or _BINARY_FILES_RE.match(line):
            finish_hunk()
            problem('binary_diff', line_number)
            if state['file'] is not None:
                state['file']['binary'] = True
            continue
        if line.startswith('Submodule '):
            finish_hunk()
            problem('submodule_diff', line_number)
            continue
        if line.startswith('rename from ') or line.startswith('copy from '):
            if state['file'] is not None:
                set_path('oldPath', line[len('rename from '):] if line.startswith('rename from ') else line[len('copy from '):],
                         line_number, False)
            continue
        if line.startswith('rename to ') or line.startswith('copy to '):
            if state['file'] is not None:
                set_path('newPath', line[len('rename to '):] if line.startswith('rename to ') else line[len('copy to '):],
                         line_number, False)
            continue
        if _SIMILARITY_RE.match(line):
            continue
        if line == '' and i == count - 1:
            continue
        if hunk:
            problem('malformed_hunk_line', line_number)
            finish_hunk()
        elif line.startswith('+') or line.startswith('-'):
            problem('change_outside_hunk', line_number)
            if line[0] == '+':
                scan_added_line(line, line_number)
            else:
                state['removed'] += 1
        elif line and not (state['file'] is not None and state['file']['binary']):
            problem('malformed_diff', line_number)
    finish_hunk()
    raw_paths = sorted({p for f in files for p in (f['oldPath'], f['newPath']) if isinstance(p, str)}, key=_utf16_sort_key)
    if (raw_paths and all(f['oldPath'] is not None or f['newPath'] is not None for f in files)
            and all(_ai_tool_artifact_path(p) for p in raw_paths)):
        first = files[0]
        problem('ai_tool_artifact_only', first['line'], first['newPath'] if first['newPath'] is not None else first['oldPath'])
    sensitive = list(dict.fromkeys(_redact(p) for p in raw_paths if _sensitive_path(p)))
    touches_tests = any(_TEST_PATH_RE.search(p) for p in raw_paths)
    secret_findings = sorted(secret_rules, key=_utf16_sort_key)
    if truncated:
        problem('truncated_diff', len(lines))
    return {
        'protocol': AUDIT_PROTOCOL,
        'diff_sha256': hashlib.sha256(data).hexdigest(),
        'verdict': 'flagged' if secret_findings or hunk_problems or (sensitive and not touches_tests) else 'clean',
        'files_changed': len(files),
        'lines_added': state['added'],
        'lines_removed': state['removed'],
        'touches_tests': touches_tests,
        'sensitive_paths': sensitive,
        'secret_findings': secret_findings,
        'hunk_problems': hunk_problems,
    }


# ---------------------------------------------------------------------------------------------------------------------
# The local Diff X-Ray (gitbills-diff-check/1).
CHECK_PROTOCOL = 'gitbills-diff-check/1'
CHECK_VERDICTS = ('blocked_security', 'blocked_slop', 'clean')
CHECK_LOCAL_MAX_DIFF_BYTES = 262_144
CHECK_LOCAL_MAX_TITLE_CHARS = 1000
CHECK_LOCAL_MAX_BODY_CHARS = 65_536
# Audit problems that block on security grounds: hidden bidi characters (Trojan Source), a path that escapes the
# repository or writes into .git, and a symlink.
_SECURITY_AUDIT_RULES = ('trojan_source_bidi', 'unsafe_path', 'symlink_mode')
_LONE_SURROGATE_RE = re.compile('[' + _span(0xD800, 0xDBFF) + '](?![' + _span(0xDC00, 0xDFFF) + '])|(?<![' + _span(0xD800, 0xDBFF)
                                + '])[' + _span(0xDC00, 0xDFFF) + ']')
# A control, bidi, zero-width, separator, filler or tag character in a path becomes a visible [U+XXXX] mark.
_HIDDEN_CHARS_RE = re.compile(
    '[' + _span(0x00, 0x1F) + _span(0x7F, 0x9F) + _chars(0xAD, 0x34F, 0x61C) + _span(0x115F, 0x1160) + _span(0x17B4, 0x17B5)
    + chr(0x180E) + _span(0x200B, 0x200F) + _span(0x2028, 0x202E) + _span(0x2060, 0x206F) + _chars(0x3164, 0xFEFF, 0xFFA0)
    + _span(0xFFF9, 0xFFFB) + _span(0xE0000, 0xE007F) + ']')
_TECH_STRIP_RE = re.compile('[' + _span(0x00, 0x08) + _chars(0x0B, 0x0C) + _span(0x0E, 0x1F) + chr(0x7F) + _span(0x202A, 0x202E)
                            + _span(0x2066, 0x2069) + chr(0x061C) + ']')
_TECH_SECRET_RES = (
    re.compile(r'\bAKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}\b', _A),
    re.compile(r'\bgh[pousr]_[A-Za-z0-9_]{20,}', _A),
    re.compile(r'\bgithub_pat_[A-Za-z0-9_]{20,}', _A),
    re.compile(r'\bsk-ant-[A-Za-z0-9_-]{20,}', _A),
    re.compile(r'\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}', _A),
    re.compile(r'\b[rs]k_(?:live|test)_[A-Za-z0-9_]{16,}', _A),
    re.compile(r'\bnpm_[A-Za-z0-9]{30,}', _A),
    re.compile(r'\bpypi-[A-Za-z0-9_-]{32,}', _A),
    re.compile(r'\bxox[baprs]-[A-Za-z0-9-]{20,}', _A),
    re.compile(r'\bvp[aoe]_[A-Za-z0-9_-]{12,}', _A),
    re.compile(r'\bu(?:view|ivk)(?:test)?1[ac-hj-np-z02-9]{40,}', _A),
    re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'),
    re.compile(r'\b[0-9a-f]{64}\b', _AI),
)


def _mark_hidden(s):
    return _HIDDEN_CHARS_RE.sub(lambda m: '[U+%04X]' % ord(m.group(0)), s)


def _safe_technical_text(value, max_len):
    out = _js_trim(_TECH_STRIP_RE.sub('', value))
    for rx in _TECH_SECRET_RES:
        out = rx.sub('[REDACTED]', out)
    return _js_slice(out, 0, max_len)


def _display_path(p):
    return _safe_technical_text(_mark_hidden(p), 300) if isinstance(p, str) else None


def _js_number_out(x):
    """A JavaScript number as JSON.stringify writes it, as the Python value json.dumps writes alike."""
    if not math.isfinite(x):
        return None
    if x == int(x) and abs(x) < 1e21:
        if abs(x) <= 2 ** 53:
            return int(x)
        from decimal import Decimal
        return int(Decimal(repr(x)))
    return x


def _new_file_lines(diff_text):
    """The new-file line number of each added line, keyed by its line in the diff (a signal's diff_line): the walk is
    run_deep_static_signals' own. Line numbers are JavaScript numbers (doubles), as the server counts them."""
    rows = diff_text.split('\n')
    at = {}
    in_hunk, old_rem, new_rem, nxt = False, 0, 0, 0.0
    last = len(rows) - 1
    for i, raw in enumerate(rows):
        line = raw[:-1] if raw.endswith('\r') else raw
        if line.startswith('diff --git '):
            in_hunk, old_rem, new_rem = False, 0, 0
            continue
        if (not in_hunk or (old_rem <= 0 and new_rem <= 0)) and (line.startswith('+++ b/') or line.startswith('--- ')):
            in_hunk = False
            continue
        if line.startswith('@@ '):
            m = _HUNK_HEADER_RE.match(line)
            in_hunk = m is not None
            if m:
                old_rem = 1 if m.group(2) is None else _safe_hunk_num(m.group(2))
                new_rem = 1 if m.group(4) is None else _safe_hunk_num(m.group(4))
                nxt = float(m.group(3))
            continue
        if not in_hunk:
            continue
        if line.startswith('+'):
            new_rem -= 1
            at[i + 1] = _js_number_out(nxt)
            nxt += 1
        elif line.startswith('-'):
            old_rem -= 1
        elif line.startswith(' ') or (line == '' and i < last and (old_rem > 0 or new_rem > 0)):
            old_rem -= 1
            new_rem -= 1
            nxt += 1
        elif line != '\\ No newline at end of file':
            in_hunk = False
    return at


def _read_check_request(diff, title, body):
    title = '' if title is None else title
    body = '' if body is None else body
    if not isinstance(diff, str):
        raise SecurityScanError('invalid_diff', 'Provide the unified diff as a string in diff.')
    size = None if _utf16_len(diff) > CHECK_LOCAL_MAX_DIFF_BYTES else len(_js_utf8(diff))
    if size is None or size > CHECK_LOCAL_MAX_DIFF_BYTES:
        raise SecurityScanError('diff_too_large', f'The diff is over {CHECK_LOCAL_MAX_DIFF_BYTES} bytes (UTF-8). Check '
                                                  'it in smaller parts.')
    if _js_trim(diff) == '':
        raise SecurityScanError('invalid_diff', 'Provide a non-empty unified diff in diff.')
    if not isinstance(title, str) or _utf16_len(title) > CHECK_LOCAL_MAX_TITLE_CHARS:
        raise SecurityScanError('invalid_field', f'title must be a string of at most {CHECK_LOCAL_MAX_TITLE_CHARS} characters.')
    if not isinstance(body, str) or _utf16_len(body) > CHECK_LOCAL_MAX_BODY_CHARS:
        raise SecurityScanError('invalid_field', f'body must be a string of at most {CHECK_LOCAL_MAX_BODY_CHARS} characters.')
    # Text from a file or from GitHub never holds half a surrogate pair; both clients refuse one rather than read it.
    for name, value in (('diff', diff), ('title', title), ('body', body)):
        if _LONE_SURROGATE_RE.search(_utf16_view(value)):
            raise SecurityScanError('invalid_diff' if name == 'diff' else 'invalid_field',
                                    f'{name} is not valid Unicode (a lone surrogate).')
    # A pair Python holds as two halves is the one character JavaScript reads.
    return _from_utf16_view(diff), size, _from_utf16_view(title), _from_utf16_view(body)


def check_diff_local(diff, title='', body='') -> dict:
    """The server's Diff X-Ray (/check) on this machine: {protocol: 'gitbills-diff-check/1', elapsed_ms, diff_bytes,
    diff_sha256, overall_verdict, verdict_reasons, security, audit, slop_gate, persisted: False, tracker_mutated: False}.
    overall_verdict is blocked_security when a security rule fires, a secret pattern matches or the audit finds a hidden
    bidi character, an unsafe path or a symlink; else blocked_slop when Layer 1 scores slop; else clean. Raises
    SecurityScanError (code invalid_field, invalid_diff or diff_too_large) for a request it cannot read."""
    started = time.perf_counter()
    diff, size, title, body = _read_check_request(diff, title, body)
    audit = _audit_diff(diff)
    slop = evaluate_pr_slop_gate({'diff': diff, 'title': title, 'body': body})
    deep = run_deep_static_signals(diff)
    # The count /gate reports for the same diff (the micro-task grader's assertion rule).
    assertions = grade_microtask_submission(diff=diff)['added_test_assertions']
    lines = _new_file_lines(diff) if deep['signals'] else {}
    reasons = []
    if deep['signal_count'] > 0:
        reasons.append('security_signals')
    if audit['secret_findings']:
        reasons.append('secret_findings')
    for rule in _SECURITY_AUDIT_RULES:
        if any(p['rule'] == rule for p in audit['hunk_problems']):
            reasons.append(rule)
    security_blocked = bool(reasons)
    if slop['slop_detected']:
        reasons.append('slop_detected')
    result = {
        'protocol': CHECK_PROTOCOL,
        'elapsed_ms': 0,
        'diff_bytes': size,
        'diff_sha256': audit['diff_sha256'],
        'overall_verdict': 'blocked_security' if security_blocked else ('blocked_slop' if slop['slop_detected'] else 'clean'),
        'verdict_reasons': reasons,
        'security': {
            'risk_grade': deep['risk_grade'],
            'risk_score': deep['risk_score'],
            'signal_count': deep['signal_count'],
            'rules_checked': deep['rules_checked'],
            'signals': [{
                'rule': s['rule'],
                'severity': s['severity'],
                'file': _display_path(s['file']),
                'line': lines.get(s['diff_line']),
                'diff_line': s['diff_line'],
                'remediation': s['remediation'],
            } for s in deep['signals']],
        },
        'audit': {
            'protocol': audit['protocol'],
            'verdict': audit['verdict'],
            'files_changed': audit['files_changed'],
            'lines_added': audit['lines_added'],
            'lines_removed': audit['lines_removed'],
            'touches_tests': audit['touches_tests'],
            'sensitive_paths': [_display_path(p) for p in audit['sensitive_paths']],
            'secret_findings': list(audit['secret_findings']),
            'hunk_problems': [{'rule': p['rule'], 'path': _display_path(p['path']), 'line': p['line']}
                              for p in audit['hunk_problems']],
        },
        'slop_gate': {
            'protocol': slop['protocol'],
            'slop_detected': slop['slop_detected'],
            'slop_score': slop['score'],
            'threshold': slop['threshold'],
            'slop_reasons': list(slop['reason_codes']),
            'added_test_assertions': assertions,
            'gate_sha256': slop['gate_sha256'],
        },
        'persisted': False,
        'tracker_mutated': False,
    }
    ms = math.floor((time.perf_counter() - started) * 1000 * 100 + 0.5) / 100
    result['elapsed_ms'] = int(ms) if ms == int(ms) else ms
    return result


_TERM_CONTROL_RE = re.compile(r'[\x00-\x1f\x7f-\x9f]')


def _term_line(v):
    return _TERM_CONTROL_RE.sub(' ', '' if v is None else str(v))


def _term_num(v) -> str:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return '?'
    return str(v)


def format_diff_check_terminal(check) -> str:
    """A check_diff_local result as terminal lines (`valun gate check --security`): the verdict and its reasons, the
    security grade, each signal with its one-line fix, the audit's secrets and problems, and the Layer 1 score.
    JavaScript's formatDiffCheckTerminal gives the same text."""
    c = check
    sec, audit, slop = c['security'], c['audit'], c['slop_gate']
    reasons = f" ({', '.join(_term_line(r) for r in c['verdict_reasons'])})" if c['verdict_reasons'] else ''
    lines = [
        f"Diff X-Ray ({_term_line(c['protocol'])}): {_term_line(c['overall_verdict'])}{reasons} in {_term_num(c['elapsed_ms'])} ms, nothing sent",
        f"  Security: grade {_term_line(sec['risk_grade'])}, risk {_term_num(sec['risk_score'])}/100, {_term_num(sec['signal_count'])} signal(s) "
        f"from {_term_num(sec['rules_checked'])} rules",
    ]
    for s in sec['signals']:
        where = ('' if s['file'] is None else _term_line(s['file']) + ' ') + (
            f"diff line {_term_num(s['diff_line'])}" if s['line'] is None else f"line {_term_num(s['line'])}")
        lines.append(f"  - {_term_line(s['rule'])} ({_term_line(s['severity'])}) {where}: {_term_line(s['remediation'])}")
    problems = [_term_line(p['rule']) + ('' if p['path'] is None else ' ' + _term_line(p['path'])) + f" (diff line {_term_num(p['line'])})"
                for p in audit['hunk_problems']]
    lines.append(f"  Audit: {_term_line(audit['verdict'])}; secrets: {', '.join(_term_line(x) for x in audit['secret_findings']) or 'none'}; "
                 f"problems: {', '.join(problems) or 'none'}")
    lines.append(f"  Layer 1: slop {_term_num(slop['slop_score'])}/100 (threshold {_term_num(slop['threshold'])})"
                 + (f": {', '.join(_term_line(x) for x in slop['slop_reasons'])}" if slop['slop_reasons'] else ''))
    return '\n'.join(lines)
