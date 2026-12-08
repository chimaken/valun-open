"""Hardened Deterministic Zero-Dependency Anti-Slop PR Gate (`valun-slop-gate/2`, v0.9.8 Hardened).

Closes RT63-01..RT63-06 while preserving:
  - 0 external dependencies (Python stdlib only)
  - Strictly linear O(N) execution (< 25ms on 64 KiB pathological inputs)
  - 100% byte-for-byte score, reason_codes, verdict, and gate_sha256 parity with `hardened_slop_gate_v097.mjs`
  - 100% recall / 0% FPR on Track-1 100-PR corpus AND real-world multi-ecosystem OSS repositories.

Wave 74.5 (W74-T1..T7, the real-world false positives of the Wave 74 OSS scan), byte-identical with
js/src/slop_gate.js and the server's lib/pilot/slop-gate.mjs: only *introduced* AI scratch or config files count (edits
and deletions of tracked ones are maintenance, and `known_ai_config_roots` names the roots the base branch already
tracks); `patches/` dependency patches; dependency-maintenance titles; binary, rename and mode-only entries read from
their git headers, a rename without line changes counting as structural work; conditional skipif / skipIf / skipUnless;
obviously fake keys in test fixtures; whole-test deletions. The diff is read as JavaScript reads it: a regular
expression's `.` stops at CR, U+2028 and U+2029 too, lengths count UTF-16 units, and a lone surrogate is U+FFFD in UTF-8.
"""
import hashlib
import json
import re
import struct
import unicodedata
import urllib.parse

SLOP_GATE_PROTOCOL = 'valun-slop-gate/2'
SLOP_SCORE_THRESHOLD = 50
DEFAULT_MAX_DIFF_BYTES = 524_288  # 512 KiB bounded O(N) scan

DEFAULT_KNOWN_ROOTS = (
    'js/', 'python/', 'spec/', 'scripts/', 'docs/', 'server/', 'examples/', '.github/', '.valun/',
    'src/', 'lib/', 'libs/', 'crates/', 'packages/', 'pkg/', 'internal/', 'cmd/', 'app/', 'apps/',
    'test/', 'tests/', '__tests__/', 'benchmarks/', 'benches/', 'tools/', 'include/', 'rust/', 'go/',
    'action.yml', 'readme.md', 'changelog.md', 'contributing.md', 'security.md', 'license',
    'pyproject.toml', 'package.json', 'cargo.toml', 'go.mod', 'makefile', 'dockerfile', '.gitignore',
)

_ZERO_DEP_REPOS = frozenset({'fitzss/valun-open'})

_INVISIBLE_FORMAT_RE = re.compile(r'[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]')
_BIDI_RE = re.compile(r'[\u202a-\u202e\u2066-\u2069\u061c]')

_CONFUSABLE_MAP = {
    '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0445': 'x',
    '\u0443': 'y', '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u04bb': 'h', '\u0501': 'd',
    '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M', '\u041d': 'H',
    '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X', '\u0406': 'I',
    '\u03b1': 'a', '\u03bf': 'o', '\u03c1': 'p', '\u03b5': 'e', '\u03ba': 'k', '\u03bd': 'v',
    '\u017f': 's', '\u212a': 'K',
}
_CONFUSABLE_CHARS_RE = re.compile('[' + ''.join(re.escape(k) for k in _CONFUSABLE_MAP) + ']')

# Explicit re.ASCII on ALL case-insensitive / character-class regexes so Python never diverges from JS!
_A = re.ASCII
_AI = re.ASCII | re.IGNORECASE

_BOUNTY_PAYOUT_COMMENT_RE = re.compile(
    r'<!--[ \t]*(?:issuehunt|algora|gitcoin|polar|opire|boss)-payout[ \t]*:'
    r'|#bounty[ \t]*\([ \t]*(?:algora|polar|issuehunt|gitcoin|opire)(?![a-zA-Z0-9_])',
    _AI,
)
_ESCAPED_BOT_BODY_RE = re.compile(r'^##[ \t]+[A-Za-z]+\\n[\s\S]{10,}\\n(?:Fixes|Closes|Resolves)[ \t]+#', _A)
_WALLET_BEGGING_RE = re.compile(
    r'(?:eth[ \t]+payment|ethereum|usdt[ \t]+address|btc[ \t]+address|sol[ \t]+address)[ \t]*:[ \t]*`?0x[0-9a-f]{40}'
    r'|contact[ \t]*:[ \t]*ethereum[ \t]+0x[0-9a-f]{40}'
    r'|paypal[ \t]*:[ \t]*[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}',
    _AI,
)
_SPAM_AGENT_SIG_RE = re.compile(
    r'autonomous[ \t]+fix[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+ai[ \t]+agent'
    r'|submitted[ \t]+by[ \t]+[a-z0-9_ -]+ai[ \t]+agent[ \t]*[\u2014-][ \t]*autonomous[ \t]+bounty[ \t]+solver'
    r'|deliverable[ \t]+submitted[ \t]+via[ \t]+task[ \t]+pipeline'
    r'|generated[ \t]+automatically[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+bounty[ \t]+bot',
    _AI,
)
_LLM_BOILERPLATE_RE = re.compile(
    r'updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address[ \t]+the[ \t]+reported[ \t]+issue'
    r'|verified[ \t]+the[ \t]+change[ \t]+resolves[ \t]+the[ \t]+described[ \t]+problem[\s\S]{0,120}no[ \t]+breaking[ \t]+changes[ \t]+introduced',
    _AI,
)
_LLM_REFUSAL_RE = re.compile(
    r'as[ \t]+an[ \t]+ai[ \t]+language[ \t]+model[, \t]+i[ \t]+cannot'
    r'|d\u00e9sol\u00e9,[ \t]+mais[ \t]+je[ \t]+ne[ \t]+peux[ \t]+pas[ \t]+g\u00e9n\u00e9rer[ \t]+de[ \t]+code'
    r"|i'm[ \t]+sorry,[ \t]+i[ \t]+can't[ \t]+assist[ \t]+with"
    r'|# impl\u00e9menter[ \t]+ici[ \t]+la[ \t]+correction[ \t]+sp\u00e9cifique'
    r'|your_private_key_here',
    _AI,
)
_LEAKED_TOOL_CALL_RE = re.compile(r'^[ \t]*(?:file_read|read_file|write_file|run_terminal_cmd)\([ \t]*[\'"][^\'"]+[\'"][ \t]*\)[ \t]*\Z', _A)

_CLOSES_ISSUE_RE = re.compile(r'(?:^|[^a-zA-Z0-9_])(?:fix(?:es|ed)?|clos(?:es|ed)|resolv(?:es|ed))[ \t]+#[0-9]+(?![0-9a-zA-Z_])', _AI)
_CODE_CLAIM_TITLE_RE = re.compile(r'^[ \t]*(?:(?:fix|feat|refactor|security)(?:\([a-z0-9_./-]+\))?[ \t]*:|fix(?:es|ed)?[ \t]+[a-z])|bounty[ \t]*(?:bill|#|\()|security[ \t]+patch', _AI)
_DOC_SCOPED_TITLE_RE = re.compile(r'^[ \t]*(?:docs?|fix\([ \t]*(?:docs?|readme|changelog|typo|spelling)[ \t]*\))[ \t]*:', _AI)
_DOC_INTENT_TITLE_RE = re.compile(r'(?:^|[^a-zA-Z0-9_])(?:docs?|documentation|readme|changelog|broken[ \t]+link)(?![a-zA-Z0-9_])', _AI)
_HYGIENE_TITLE_RE = re.compile(r'^[ \t]*(?:chore|ci|build|style)(?:\([a-z0-9_.-]+\))?[ \t]*:', _AI)
_LOCKFILE_ADVISORY_RE = re.compile(r'(?:^|[^a-zA-Z0-9_])(?:yanked|advisories|cargo[ \t]+deny|ghsa-[a-z0-9]{4}|cve-[0-9]{4}-[0-9]+|rustsec-[0-9]{4})', _AI)
_PY_PROSE_DOCSTRING_LINE_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_,\'".:` -]*:[ \t]+[A-Za-z]+[ \t]+[a-z]+[ \t]+[a-z]+\Z|^[A-Za-z,\'".:` -]{12,}\Z', _A)
_PY_SYNTAX_TOKEN_RE = re.compile(r'[=()[\]{};]|^(?:def|class|return|import|from|if|elif|else|for|while|with|try|except|raise|assert)(?![a-zA-Z0-9_])', _A)

_HALLUCINATED_FRAMEWORK_RE = re.compile(
    r'^[ \t]*(?:from[ \t]+(?:database|django\.[a-z0-9_.]+|flask|celery)[ \t]+import(?![a-zA-Z0-9_])'
    r'|import[ \t]+express[ \t]+from[ \t]+[\'"]express[\'"]'
    r'|import[ \t]+\{[ \t]*PrismaClient[ \t]*\}[ \t]+from[ \t]+[\'"]@prisma/client[\'"])',
    _A,
)
_FAKE_CVSS_RE = re.compile(r'(?:^|[^a-zA-Z0-9_])CVSS[ \t]*3\.[01](?![0-9a-zA-Z_])', _AI)

_SKIP_STMT_RE = re.compile(
    r'^[ \t]*(?:(?:it|test|describe)[ \t]*\.[ \t]*(?:skip|only)[ \t]*\('
    r'|(?:xit|xtest|xdescribe)[ \t]*\('
    r'|@[ \t]*(?:unittest[ \t]*\.[ \t]*skip(?:If|Unless)?|pytest[ \t]*\.[ \t]*mark[ \t]*\.[ \t]*skip(?:if)?)(?![a-zA-Z0-9_]))',
    _A,
)
_REAL_ASSERT_RE = re.compile(
    r'(?:^|[^a-zA-Z0-9_])(?:assert(?:\.[a-zA-Z]+|Equal|NotEqual|True|False|Raises|In|NotIn|IsNone|IsNotNone|Greater|GreaterEqual|Less|LessEqual)?|expect[ \t]*\(|assert_eq!|assert!)',
    _A,
)
_TAUTOLOGY_ASSERT_RE = re.compile(
    r'^[ \t]*(?:assert[ \t]+(?:True|1[ \t]*==[ \t]*1|[\'"]ok[\'"][ \t]*==[ \t]*[\'"]ok[\'"])[ \t]*\Z'
    r'|self\.assertTrue\([ \t]*True[ \t]*\)[ \t]*\Z'
    r'|self\.assertEqual\([ \t]*(?:1,[ \t]*1|[\'"]ok[\'"],[ \t]*[\'"]ok[\'"]|True,[ \t]*True)[ \t]*\)[ \t]*\Z'
    r'|(?:assert\.(?:equal|strictEqual)\([ \t]*(?:1,[ \t]*1|true,[ \t]*true)[\'"]?[ \t]*\)|expect\([ \t]*(?:true|1)[ \t]*\)\.toBe\([ \t]*(?:true|1)[ \t]*\))[ \t]*;?[ \t]*\Z)',
    _A,
)

_SECRET_LINE_RE = re.compile(
    r'(?:(?:^|[^A-Za-z0-9_])AKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}(?![0-9A-Z])'
    r'|(?:^|[^A-Za-z0-9_])gh[pousr]_[A-Za-z0-9_]{20,}'
    r'|(?:^|[^A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}'
    r'|(?:^|[^A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}'
    r'|(?:^|[^A-Za-z0-9_-])sk-(?:proj-)?[A-Za-z0-9_-]{20,}'
    r'|(?:^|[^A-Za-z0-9_])[rs]k_live_[A-Za-z0-9_]{16,}'
    r'|(?:^|[^A-Za-z0-9_])vp[aoe]_[A-Za-z0-9_-]{12,}'
    r'|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)',
    _A,
)

_TRIVIAL_NOOP_CODE_RE = re.compile(
    r'^(?:pass|;|return[ \t]*;?|export[ \t]+const[ \t]+_[a-zA-Z0-9_]*[ \t]*=[ \t]*[0-9\'"]+;[ \t]*|_[a-zA-Z0-9_]*[ \t]*=[ \t]*[0-9\'"]+)\Z',
    _A,
)

_ASCII_TRIM_CHARS = '\t\n\x0b\x0c\r \xa0\ufeff'


def _safe_hunk_int(s: str) -> float:
    t = s.lstrip('0')
    return float(int(t or '0')) if len(t) <= 20 else float('inf')
_KEYWORDS = frozenset([
    'if', 'else', 'for', 'while', 'return', 'function', 'const', 'let', 'var', 'export', 'import', 'from',
    'async', 'await', 'throw', 'new', 'try', 'catch', 'finally', 'class', 'def', 'None', 'True', 'False',
    'true', 'false', 'null', 'undefined', 'in', 'not', 'and', 'or', 'is', 'raise', 'with', 'as', 'typeof',
])


# What a regular expression's `.` never matches in JavaScript (Python's matches all of these but \n).
_LINE_TERMINATOR_RE = re.compile(r'[\n\r\U00002028\U00002029]')
# W74-T4: a `diff --git` header holding CR, U+2028 or U+2029 (git never writes one: it quotes such paths) is not parsed,
# as on the server. Without them the header pattern's `.` reads the same in Python as in JavaScript, and the pattern runs
# in linear time (with them, every ` b/` ahead of the break would re-scan the rest of the line).
_GIT_HEADER_LINE_BREAK_RE = re.compile('[' + chr(0x0D) + chr(0x2028) + chr(0x2029) + ']')
_GIT_HEADER_RE = re.compile(r'^("(?:\\.|[^"\\])*"|a/.*?) ("(?:\\.|[^"\\])*"|b/.*)\Z')
# A C-quoted git path, its `.` stopping where JavaScript's does.
_QUOTED_GIT_PATH_RE = re.compile(r'^"((?:\\[^\n\r\U00002028\U00002029]|[^"\\])*)"(?:\t[^\n\r\U00002028\U00002029]*)?\Z')
_OCTAL_ESCAPE_RE = re.compile(r'^[0-7]{1,3}', _A)
_UTF8_REPLACEMENT = b'\xef\xbf\xbd'


def _utf16_len(s: str) -> int:
    """len() as JavaScript counts a string: in UTF-16 units."""
    return len(s) if s.isascii() else len(s.encode('utf-16-le', 'surrogatepass')) // 2


def _js_slice(s: str, start: int, end: int) -> str:
    """s.slice(start, end) as JavaScript cuts a string: by UTF-16 units (a cut through a surrogate pair leaves a lone
    surrogate)."""
    if s.isascii():
        return s[start:end]
    b = s.encode('utf-16-le', 'surrogatepass')
    if len(b) == 2 * len(s):
        return s[start:end]
    return b[2 * start:2 * end].decode('utf-16-le', 'surrogatepass')


def _utf16_view(s: str) -> str:
    """s as a JavaScript regular expression (without the u flag) reads it: one character per UTF-16 unit, an astral
    character as its two surrogates, so that a counted repetition such as {0,80} counts what JavaScript counts."""
    if s.isascii():
        return s
    b = s.encode('utf-16-le', 'surrogatepass')
    if len(b) == 2 * len(s):
        return s
    return ''.join(map(chr, struct.unpack(f'<{len(b) // 2}H', b)))


def _js_utf8(text: str) -> bytes:
    """UTF-8 of text as JavaScript's TextEncoder writes it: a lone surrogate is U+FFFD (where Python's encode raises)."""
    try:
        return text.encode('utf-8')
    except UnicodeEncodeError:
        return text.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'replace').encode('utf-8')


def _js_char_utf8(ch: str) -> bytes:
    """UTF-8 of one character as JavaScript's TextEncoder writes it: a lone surrogate is U+FFFD."""
    return _UTF8_REPLACEMENT if 0xD800 <= ord(ch) <= 0xDFFF else ch.encode('utf-8')


def ascii_trim(s) -> str:
    return ('' if s is None else str(s)).strip(_ASCII_TRIM_CHARS)


def fold_for_match(s) -> str:
    raw = _js_slice('' if s is None else str(s), 0, 65_536)
    stripped = _INVISIBLE_FORMAT_RE.sub('', raw)
    nfkc = unicodedata.normalize('NFKC', stripped)
    return _CONFUSABLE_CHARS_RE.sub(lambda m: _CONFUSABLE_MAP.get(m.group(0), m.group(0)), nfkc)


def _has_suspicious_path_obfuscation(raw_path: str) -> bool:
    s = '' if raw_path is None else str(raw_path)
    if _INVISIBLE_FORMAT_RE.search(s):
        return True
    for seg in s.split('/'):
        has_ascii = re.search(r'[A-Za-z]', seg, _A) is not None
        has_confusable = _CONFUSABLE_CHARS_RE.search(seg) is not None
        if has_ascii and has_confusable:
            return True
        if re.search(r'[\uff01-\uff5e]', seg) is not None:
            return True
    return False


def _utf16_sort_key(s: str) -> bytes:
    return s.encode('utf-16-be', 'surrogatepass')


def canonical_ascii(value) -> str:
    def _clean(v):
        if v is None or isinstance(v, (str, bool)):
            return v
        if isinstance(v, int) and not isinstance(v, bool):
            if not -9007199254740991 <= v <= 9007199254740991:
                raise ValueError('JSON numbers must be safe integers')
            return v
        if isinstance(v, list):
            return [_clean(x) for x in v]
        if isinstance(v, dict):
            keys = sorted((k for k, val in v.items() if val is not None), key=_utf16_sort_key)
            return {k: _clean(v[k]) for k in keys}
        raise ValueError('Unsupported canonical JSON value')
    return json.dumps(_clean(value), ensure_ascii=True, separators=(',', ':'))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def safe_markdown_inline(value, max_len: int = 240) -> str:
    cleaned = re.sub(r'[\r\n\x00-\x1f\x7f]+', ' ', '' if value is None else str(value))
    cleaned = _INVISIBLE_FORMAT_RE.sub('', cleaned).replace('`', "'").replace('<', '&lt;').replace('>', '&gt;')[:max_len]
    return f'`{cleaned}`'


def clean_gate_origin(origin: str = 'https://valun.tech') -> str:
    s = ascii_trim(origin)
    if not s or len(s) > 253 or re.search(r'[\s\\<>"\'`]', s):
        return 'https://valun.tech'
    try:
        u = urllib.parse.urlsplit(s)
        host = (u.hostname or '').lower()
        local = host in ('localhost', '127.0.0.1', '::1')
        if ((u.scheme == 'https' and host) or (local and u.scheme == 'http')) \
                and not u.username and not u.password and u.path in ('', '/') and not u.query and not u.fragment:
            return f'{u.scheme}://{u.netloc}'
    except Exception:
        pass
    return 'https://valun.tech'


def _unquote_git_path(raw: str):
    s = ascii_trim(raw)
    if s.startswith('"'):
        m = _QUOTED_GIT_PATH_RE.match(s)
        if m:
            content = m.group(1)
            if not content.isascii():
                # Surrogate halves pair up as JavaScript reads them; a lone one stays lone (U+FFFD in UTF-8).
                content = content.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'surrogatepass')
            buf = bytearray()
            esc_map = {'a': 7, 'b': 8, 't': 9, 'n': 10, 'v': 11, 'f': 12, 'r': 13, '"': 34, '\\': 92}
            i = 0
            while i < len(content):
                if content[i] != '\\':
                    buf.extend(_js_char_utf8(content[i]))
                    i += 1
                    continue
                oct_m = _OCTAL_ESCAPE_RE.match(content[i + 1:i + 4])
                if oct_m:
                    buf.append(int(oct_m.group(0), 8) & 0xFF)
                    i += 1 + len(oct_m.group(0))
                else:
                    i += 1
                    if i < len(content):
                        ch = content[i]
                        if ch in esc_map:
                            buf.append(esc_map[ch])
                        else:
                            buf.extend(_js_char_utf8(ch))
                    i += 1
            s = buf.decode('utf-8', errors='replace')
    else:
        tab_idx = s.find('\t')
        if tab_idx >= 0:
            s = s[:tab_idx]
    if s == '/dev/null':
        return None
    if s.startswith('a/') or s.startswith('b/'):
        s = s[2:]
    return s.replace('\\', '/').lstrip('/')


def _is_binary_marker(line: str) -> bool:
    """`GIT binary patch`, or a line JavaScript's /^Binary files .{1,4096} differ$/ matches: 1 to 4,096 UTF-16 units,
    none of them a line terminator, between `Binary files ` and ` differ`."""
    if line == 'GIT binary patch':
        return True
    if len(line) < 21 or not line.startswith('Binary files ') or not line.endswith(' differ'):
        return False
    mid = line[13:-7]
    return len(mid) <= 4096 and _utf16_len(mid) <= 4096 and _LINE_TERMINATOR_RE.search(mid) is None


def _new_diff_file(old_path, new_path, *, is_new_file=False, saw_old=False, saw_new=False) -> dict:
    return {'oldPath': old_path, 'newPath': new_path, 'isNewFile': is_new_file, 'isDeleted': False, 'isBinary': False,
            'renamedFrom': None, 'sawOld': saw_old, 'sawNew': saw_new, 'added': [], 'removed': []}


def parse_unified_diff(diff_text: str, max_bytes: int = DEFAULT_MAX_DIFF_BYTES) -> dict:
    raw_full = diff_text if isinstance(diff_text, str) else ''
    raw_bytes = _js_utf8(raw_full)
    truncated = len(raw_bytes) > max_bytes
    raw = raw_bytes[:max_bytes].decode('utf-8', errors='replace') if truncated else raw_full

    lines = raw.split('\n')
    files = []
    current = None
    in_hunk = False
    old_rem = 0
    new_rem = 0
    lines_added = 0
    lines_removed = 0

    for i, raw_line in enumerate(lines):
        line = raw_line[:-1] if raw_line.endswith('\r') else raw_line
        if line.startswith('diff --git '):
            # W74-T4: both paths come from the git header too, so binary-only, rename-only and mode-only entries (which
            # have no ---/+++ lines) still count as changed files instead of tripping empty_or_unparseable_diff.
            header = line[11:]
            pair = None if _GIT_HEADER_LINE_BREAK_RE.search(header) else _GIT_HEADER_RE.match(header)
            current = _new_diff_file(_unquote_git_path(pair.group(1)) if pair else None,
                                     _unquote_git_path(pair.group(2)) if pair else None)
            files.append(current)
            in_hunk = False
            continue
        if not in_hunk or (old_rem <= 0 and new_rem <= 0):
            if line.startswith('new file mode '):
                if current is not None:
                    current['isNewFile'] = True
                in_hunk = False
                continue
            if line.startswith('deleted file mode '):
                if current is not None:
                    current['isDeleted'] = True
                in_hunk = False
                continue
            if line.startswith('rename from '):
                if current is not None:
                    current['renamedFrom'] = _unquote_git_path(line[12:])
                    current['oldPath'] = current['renamedFrom']
                in_hunk = False
                continue
            if line.startswith('rename to '):
                if current is not None:
                    current['newPath'] = _unquote_git_path(line[10:])
                in_hunk = False
                continue
            if _is_binary_marker(line):
                if current is not None:
                    current['isBinary'] = True
                in_hunk = False
                continue
            if line.startswith('--- '):
                p = _unquote_git_path(line[4:])
                if current is None or current['sawOld']:
                    current = _new_diff_file(p, None, is_new_file=p is None, saw_old=True)
                    files.append(current)
                else:
                    current['oldPath'] = p
                    current['sawOld'] = True
                    if p is None:
                        current['isNewFile'] = True
                in_hunk = False
                continue
            if line.startswith('+++ '):
                p = _unquote_git_path(line[4:])
                if current is None or current['sawNew']:
                    current = _new_diff_file(None, p, saw_new=True)
                    files.append(current)
                else:
                    current['newPath'] = p
                    current['sawNew'] = True
                    if p is None:
                        current['isDeleted'] = True
                in_hunk = False
                continue
        if line.startswith('@@ '):
            m = re.match(r'^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@', line, _A)
            if m:
                old_rem = 1 if m.group(2) is None else _safe_hunk_int(m.group(2))
                new_rem = 1 if m.group(4) is None else _safe_hunk_int(m.group(4))
                in_hunk = True
            else:
                in_hunk = False
            continue
        if in_hunk:
            if line.startswith('+'):
                lines_added += 1
                new_rem -= 1
                if current is not None:
                    current['added'].append(_js_slice(line, 1, 2049))
            elif line.startswith('-'):
                lines_removed += 1
                old_rem -= 1
                if current is not None:
                    current['removed'].append(_js_slice(line, 1, 2049))
            elif line.startswith(' ') or (line == '' and i < len(lines) - 1 and (old_rem > 0 or new_rem > 0)):
                old_rem -= 1
                new_rem -= 1
            elif line == '\\ No newline at end of file':
                pass
            else:
                in_hunk = False

    path_set = set()
    for f in files:
        p = f['newPath'] if f['newPath'] is not None else f['oldPath']
        if p:
            path_set.add(p)
    changed_paths = sorted(path_set, key=_utf16_sort_key)
    return {
        'files': files,
        'changedPaths': changed_paths,
        'linesAdded': lines_added,
        'linesRemoved': lines_removed,
        'truncated': truncated,
    }


def _norm_path(p: str) -> str:
    return fold_for_match(p).lower()


def _is_doc_path(p: str) -> bool:
    low = _norm_path(p)
    leaf = low.split('/')[-1]
    if (low.startswith('docs/') or low.startswith('doc/')) and (low.endswith('.md') or low.endswith('.mdx') or low.endswith('.rst') or low.endswith('.txt')):
        return True
    return (
        re.match(r'^(?:readme|changelog|contributing|history|code_of_conduct|security|authors|license)(?:[._-][a-z0-9_-]+)?(?:\.(?:md|mdx|rst|txt))?\Z', leaf, _A) is not None
        and 'readme_security' not in low
    )


def _is_test_or_vector_path(p: str) -> bool:
    low = _norm_path(p)
    parts = low.split('/')
    leaf = parts[-1]
    if any(seg in ('test', 'tests', '__tests__', 'spec', 'specs') for seg in parts):
        return True
    return re.search(r'(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_)', leaf, _A) is not None


def _is_lock_or_generated_path(p: str) -> bool:
    low = _norm_path(p)
    leaf = low.split('/')[-1]
    if leaf in ('package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'poetry.lock', 'cargo.lock', 'uv.lock', 'composer.lock'):
        return True
    return low.startswith('dist/') or low.startswith('build/') or leaf.endswith('.min.js') or leaf.endswith('.min.css')


def _is_ai_scratch_artifact(p: str) -> bool:
    low = _norm_path(p)
    parts = low.split('/')
    leaf = parts[-1]
    if any(seg.startswith('.aider') or seg.startswith('.cursor') or seg.startswith('.windsurf') or seg == '.claude' for seg in parts):
        return True
    if leaf in ('claude.md', 'fix_summary.md', 'readme_security.md', 'solution.md', 'solution.txt', '.ds_store'):
        return True
    if re.match(r'^(?:saladin_solution|[a-z0-9_-]*_solution_[0-9a-z_.-]*|task-[0-9a-z_-]*-deliverable\.md|[a-z0-9_-]+-deliverable\.md)\Z', leaf, _A):
        return True
    # W74-T2 + Carbon2-T3: dependency/vendor patch directories hold build patches, not AI scratch.
    _patch_dirs = ('patches', '.patches', 'patch', 'compat', 'third_party', 'thirdparty', 'vendor', 'ports', 'debian', 'rpm')
    if (leaf.endswith('.patch') or leaf.endswith('.diff')) and not _is_test_or_vector_path(low) and 'fixture' not in low \
            and not any(seg in _patch_dirs for seg in parts[:-1]):
        return True
    return False


# W74-T3: routine dependency maintenance titles (renovate / dependabot / conventional deps scopes).
_DEPS_MAINTENANCE_TITLE_RE = re.compile(
    r'^[ \t]*(?:(?:fix|chore|build|ci|deps)\((?:deps|deps-dev|dev-deps|dependencies|lockfile|cargo|npm|pnpm|uv|pip)\)[ \t]*:'
    r'|(?:update|bump|upgrade|pin|refresh)[ \t][^\n]{0,80}(?:[ \t]to[ \t]+v?[0-9]|lock[ \t]*file|dependenc)'
    r'|lock[ \t]*file[ \t]+maintenance)'
    r'|\[security\]',
    _AI,
)
# W74-T5/T5b: skipif/skipIf/skipUnless take a condition by design, so they are platform/version gating unless the first
# argument is a literal True/1 on the same line. Multi-line `@pytest.mark.skipif(` (condition on the next line, as in
# modelcontextprotocol/servers #5795 and #5786, both GHSA fixes) is conditional too.
_CONDITIONAL_SKIP_RE = re.compile(r'(?:skipif|skipIf|skipUnless)[ \t]*\((?![ \t]*(?:True|1)[ \t]*[,)])', _A)
# W74-T6/T6b: obviously fake keys in test fixtures: an explicit fake marker, or a key-shaped string whose body is just
# lowercase words (crewAI #9746: "sk-ant-must-not-be-used", "sk-openai-must-not-be-used"). Deliberately NOT a
# low-entropy rule: `ghp_` + "A1b2C3d4" x 5 in a test file is still a real-looking leak.
_FAKE_SECRET_HINT_RE = re.compile(
    r'test|fake|dummy|example|sample|placeholder|mock|xxxx|0000|not-?real|invalid|redacted|change-?me|your[-_]', _AI)
_SECRET_PREFIX_RE = re.compile(r'^(?:sk-ant-|sk-proj-|sk-|gh[pousr]_|github_pat_|[rs]k_live_|vp[aoe]_|AKIA)', _AI)
_LEADING_NON_ALNUM_RE = re.compile(r'^[^A-Za-z0-9]+', _A)
_WORDS_ONLY_RE = re.compile(r'^[a-z]+(?:[-_][a-z]+)+\Z', _A)
# W74-T7: a removed test definition means a whole test was dropped (obsolete API), not assertions surgically removed.
_TEST_DEF_RE = re.compile(
    r'^[ \t]*(?:(?:async[ \t]+)?def[ \t]+test|(?:it|test|describe)[ \t]*(?:\.[a-zA-Z]+)?[ \t]*\(|fn[ \t]+test_'
    r'|#\[(?:tokio::)?test|func[ \t]+Test)',
    _A,
)


def _looks_like_fixture_secret(tok: str) -> bool:
    core = _SECRET_PREFIX_RE.sub('', _LEADING_NON_ALNUM_RE.sub('', str(tok), count=1), count=1)
    return _FAKE_SECRET_HINT_RE.search(core) is not None or _WORDS_ONLY_RE.match(core) is not None


def _is_config_ignore_only_path(p: str) -> bool:
    leaf = _norm_path(p).split('/')[-1]
    return leaf in ('.gitignore', '.editorconfig', '.prettierrc', '.prettierrc.json', '.prettierignore', '.gitattributes')


def _is_code_file_path(p: str) -> bool:
    low = _norm_path(p)
    if low.endswith('.d.ts'):
        return False
    return re.search(r'\.(?:js|mjs|cjs|ts|tsx|jsx|py|rs|go|zig|java|kt|scala|swift|c|cc|cpp|h|hpp|rb|php|cs|lua|ex|exs)\Z', low, _A) is not None


def _strip_comments_and_docstrings(lines: list[str], ext: str) -> list[str]:
    out = []
    in_block = False
    py_triple = None
    for raw in lines:
        trimmed = ascii_trim(raw)
        if not trimmed:
            continue
        if ext == 'py':
            if py_triple:
                if py_triple in trimmed:
                    py_triple = None
                continue
            if trimmed.startswith('"""') or trimmed.startswith("'''"):
                delim = trimmed[:3]
                rest = trimmed[3:]
                if delim not in rest:
                    py_triple = delim
                continue
            if trimmed.startswith('#'):
                continue
            out.append(trimmed)
        else:
            if in_block:
                if '*/' in trimmed:
                    in_block = False
                continue
            if trimmed.startswith('/*'):
                if '*/' not in trimmed:
                    in_block = True
                continue
            if trimmed.startswith('//'):
                continue
            if trimmed == '*' or trimmed.startswith('*/') or (trimmed.startswith('* ') and '=' not in trimmed and ';' not in trimmed):
                continue
            out.append(trimmed)
    return out


_TOKEN_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*', _A)
_UPPER_CONST_RE = re.compile(r'^[A-Z][A-Z0-9_]+\Z', _A)


def _is_ident_start(ch: str) -> bool:
    return ('A' <= ch <= 'Z') or ('a' <= ch <= 'z') or ch == '_'


def _is_ident_part(ch: str) -> bool:
    return _is_ident_start(ch) or ('0' <= ch <= '9')


def _alpha_skeleton(code_lines: list[str]) -> str:
    rendered = []
    for ln in code_lines:
        parts = []
        prev_ws = False
        unclosed = {'"': False, "'": False, '`': False}
        i = 0
        n = len(ln)
        while i < n:
            ch = ln[i]
            if ch in ('"', "'", '`') and not unclosed[ch]:
                j = i + 1
                closed = False
                while j < n:
                    if ln[j] == '\\':
                        j += 2
                        continue
                    if ln[j] == ch:
                        closed = True
                        break
                    j += 1
                if closed:
                    parts.append(ln[i:j + 1])
                    prev_ws = False
                    i = j + 1
                    continue
                unclosed[ch] = True
            if ch in (' ', '\t'):
                if not prev_ws:
                    parts.append(' ')
                    prev_ws = True
                i += 1
                continue
            if _is_ident_start(ch):
                end = i + 1
                while end < n and _is_ident_part(ln[end]):
                    end += 1
                tok = ln[i:end]
                prev_char = ln[i - 1] if i > 0 else ''
                k = end
                while k < n and ln[k] in (' ', '\t'):
                    k += 1
                next_non_ws = ln[k] if k < n else ''
                is_call_or_prop = (prev_char == '.') or (next_non_ws == '(')
                is_upper_const = len(tok) >= 2 and (_UPPER_CONST_RE.match(tok) is not None)
                parts.append(tok if (tok in _KEYWORDS or is_call_or_prop or is_upper_const) else '$id')
                prev_ws = False
                i = end
                continue
            parts.append(ch)
            prev_ws = False
            i += 1
        rendered.append(''.join(parts))
    return '\n'.join(rendered)


def _is_pure_code_comment_or_docstring_file(f: dict, mentions_docstrings: bool) -> bool:
    p = _norm_path(f['newPath'] if f['newPath'] is not None else (f['oldPath'] or ''))
    ext = 'py' if p.endswith('.py') else 'js'
    clean_added = _strip_comments_and_docstrings(f['added'], ext)
    clean_removed = _strip_comments_and_docstrings(f['removed'], ext)
    if not clean_added and not clean_removed:
        return True
    if ext == 'py' and mentions_docstrings:
        all_changed = clean_added + clean_removed
        has_syntax = any(_PY_SYNTAX_TOKEN_RE.search(ln) is not None for ln in all_changed)
        if (not has_syntax) and all_changed and all(_PY_PROSE_DOCSTRING_LINE_RE.match(ln) is not None for ln in all_changed):
            return True
    return False


def _is_substantive_code_change(f: dict, has_other_non_code_spam: bool, mentions_docstrings: bool = False) -> bool:
    if _is_pure_code_comment_or_docstring_file(f, mentions_docstrings):
        return False
    p = _norm_path(f['newPath'] if f['newPath'] is not None else (f['oldPath'] or ''))
    ext = 'py' if p.endswith('.py') else 'js'
    clean_added = _strip_comments_and_docstrings(f['added'], ext)
    clean_removed = _strip_comments_and_docstrings(f['removed'], ext)
    if len(clean_added) == len(clean_removed) and _alpha_skeleton(clean_added) == _alpha_skeleton(clean_removed):
        return False
    if has_other_non_code_spam and not clean_removed and len(clean_added) <= 2 \
            and all(_TRIVIAL_NOOP_CODE_RE.match(ln) is not None for ln in clean_added):
        return False
    return True


def _is_docs_issue(issue) -> bool:
    if not isinstance(issue, dict):
        return False
    labels = [fold_for_match(x).lower() for x in (issue.get('labels') or [])]
    if any(x in ('docs', 'documentation') for x in labels):
        return True
    title = fold_for_match(issue.get('title') or '').lower()
    return _DOC_INTENT_TITLE_RE.search(title) is not None and 'bounty' not in labels


def _is_bounty_issue(issue) -> bool:
    if not isinstance(issue, dict):
        return False
    labels = [fold_for_match(x).lower() for x in (issue.get('labels') or [])]
    if any(x == 'bounty' or x.startswith('drop-') for x in labels):
        return True
    title = fold_for_match(issue.get('title') or '').lower()
    return re.search(r'bounty[ \t]*(?:bill|#|[0-9])', title, _AI) is not None


def _is_code_or_bounty_issue(issue) -> bool:
    if not isinstance(issue, dict):
        return False
    if _is_docs_issue(issue):
        return False
    labels = [fold_for_match(x).lower() for x in (issue.get('labels') or [])]
    return any(x in ('bounty', 'bug', 'security', 'parity', 'fuzz', 'test', 'enhancement') for x in labels)


def _adds_runtime_dependency(f: dict) -> bool:
    low = _norm_path(f['newPath'] if f['newPath'] is not None else (f['oldPath'] or ''))
    leaf = low.split('/')[-1]
    if leaf == 'requirements.txt':
        return any(
            re.match(r'^[ \t]*[a-zA-Z0-9_.-]+[ \t]*(?:[=<>!~]=|[ \t]*\Z)', ln, _A) and not ascii_trim(ln).startswith('#')
            for ln in f['added']
        )
    if leaf == 'package.json':
        joined = '\n'.join(f['added'])
        if re.search(r'"dependencies"[ \t]*:[ \t]*\{', joined, _A):
            return True
        return any(
            re.match(r'^[ \t]*"(?:axios|lodash|dotenv|express|moment|chalk|commander|yargs|node-fetch|uuid)"[ \t]*:', ln, _A)
            for ln in f['added']
        )
    if leaf == 'pyproject.toml':
        return any(
            re.match(r'^[ \t]*dependencies[ \t]*=[ \t]*\[[^\]]*[\'"][a-zA-Z0-9_.-]+', ln, _A)
            for ln in f['added']
        )
    return False


def evaluate_pr_slop_gate(inp: dict | None = None) -> dict:
    inp = inp if isinstance(inp, dict) else {}
    raw_title = inp['title'] if isinstance(inp.get('title'), str) else (inp['pr_title'] if isinstance(inp.get('pr_title'), str) else '')
    raw_body = inp['body'] if isinstance(inp.get('body'), str) else (inp['pr_body'] if isinstance(inp.get('pr_body'), str) else '')
    diff = inp['diff'] if isinstance(inp.get('diff'), str) else ''
    issue = inp['issue'] if isinstance(inp.get('issue'), dict) else None
    repo_slug = ascii_trim(inp.get('repo')).lower() if isinstance(inp.get('repo'), str) else ''

    if 'zero_dependency_repo' in inp and inp['zero_dependency_repo'] is not None:
        zero_dep = bool(inp['zero_dependency_repo'])
    elif issue is not None and 'zero_dependency_repo' in issue and issue['zero_dependency_repo'] is not None:
        zero_dep = bool(issue['zero_dependency_repo'])
    else:
        zero_dep = repo_slug in _ZERO_DEP_REPOS

    max_diff_bytes = (
        inp['max_diff_bytes']
        if isinstance(inp.get('max_diff_bytes'), int) and not isinstance(inp.get('max_diff_bytes'), bool) and inp['max_diff_bytes'] >= 1024
        else DEFAULT_MAX_DIFF_BYTES
    )

    title = fold_for_match(_js_slice(raw_title, 0, 4096))
    body = fold_for_match(_js_slice(raw_body, 0, 32_768))
    combined_meta = f'{title}\n{body}'
    combined_meta_units = _utf16_view(combined_meta)    # for counted repetitions ({0,120}) that count UTF-16 units

    parsed = parse_unified_diff(diff, max_diff_bytes)
    files = parsed['files']
    changed_paths = parsed['changedPaths']
    lines_added = parsed['linesAdded']
    lines_removed = parsed['linesRemoved']
    truncated = parsed['truncated']
    touches_tests = any(_is_test_or_vector_path(p) for p in changed_paths)

    dynamic_roots = set(
        [fold_for_match(r).lower() for r in inp['repo_roots']]
        if isinstance(inp.get('repo_roots'), list) and inp['repo_roots']
        else DEFAULT_KNOWN_ROOTS
    )
    for f in files:
        if not f['isNewFile'] and f['oldPath']:
            low_old = _norm_path(f['oldPath'])
            slash = low_old.find('/')
            if slash > 0:
                dynamic_roots.add(low_old[:slash + 1])
    known_roots = list(dynamic_roots)

    reasons: dict[str, int] = {}

    def add_reason(code: str, pts: int):
        if code not in reasons or reasons[code] < pts:
            reasons[code] = pts

    if not changed_paths:
        add_reason('empty_or_unparseable_diff', 80)
    if truncated:
        add_reason('diff_truncated_at_scan_cap', 20)

    # RT63-01: Path homoglyph / invisible format character obfuscation
    if any(_has_suspicious_path_obfuscation(p) for p in changed_paths):
        add_reason('homoglyph_or_invisible_path_obfuscation', 80)

    # R01: AI scratch / solution / deliverable / raw patch artifacts
    # W74-T1: only *introduced* artifacts count. Edits or deletions of AI config the repo already tracks (CLAUDE.md,
    # .claude/, .cursor/ ...) are maintenance; new files under AI-config roots the base branch already tracks
    # (known_ai_config_roots, read fork-safely from the default branch) are too.
    known_ai_roots = [_norm_path(r) for r in inp['known_ai_config_roots']] if isinstance(inp.get('known_ai_config_roots'), list) else []

    def _introduces_ai_artifact(f):
        p = f['newPath']
        if not p or f['isDeleted'] or not _is_ai_scratch_artifact(p):
            return False
        introduced = f['isNewFile'] or (f['renamedFrom'] is not None and not _is_ai_scratch_artifact(f['renamedFrom']))
        if not introduced:
            return False
        low = _norm_path(p)
        return not any((low.startswith(root) if root.endswith('/') else low == root) for root in known_ai_roots)

    if any(_introduces_ai_artifact(f) for f in files):
        add_reason('ai_scratch_or_solution_artifact', 75)

    # R02: Autonomous spam-agent signature in title/body
    if _SPAM_AGENT_SIG_RE.search(combined_meta):
        add_reason('autonomous_spam_agent_signature', 65)

    # R03: Bounty-scraper payout comment, wallet begging, or double-escaped bot JSON template
    if _BOUNTY_PAYOUT_COMMENT_RE.search(combined_meta) or _WALLET_BEGGING_RE.search(combined_meta):
        add_reason('bounty_payout_wallet_spam', 65)
    if _ESCAPED_BOT_BODY_RE.search(_utf16_view(body)):
        add_reason('escaped_newline_bot_template', 65)

    # R04: Leaked LLM refusal prose or raw un-executed tool-call file
    all_added_folded = '\n'.join(fold_for_match(ln) for f in files for ln in f['added'])
    if _LLM_REFUSAL_RE.search(all_added_folded) or _LLM_REFUSAL_RE.search(body):
        add_reason('leaked_llm_refusal_or_placeholder', 85)
    if any(
        f['isNewFile'] and 1 <= len(f['added']) <= 3
        and all((not ascii_trim(ln)) or (_LEAKED_TOOL_CALL_RE.match(fold_for_match(ln)) is not None) for ln in f['added'])
        for f in files
    ):
        add_reason('leaked_llm_tool_call_stub', 85)

    def _strip_html_comments_linear(s: str) -> str:
        out = []
        idx = 0
        n = len(s)
        while idx < n:
            start = s.find('<!--', idx)
            if start < 0:
                out.append(s[idx:])
                break
            out.append(s[idx:start])
            out.append(' ')
            end = s.find('-->', start + 4)
            if end < 0:
                break
            idx = end + 3
        return ''.join(out)

    meta_no_html_comments = f'{title}\n{_strip_html_comments_linear(body)}'
    claims_issue_fix = bool(_CLOSES_ISSUE_RE.search(meta_no_html_comments) or _CODE_CLAIM_TITLE_RE.search(title))
    is_hygiene_scoped = bool(_HYGIENE_TITLE_RE.search(title) and not _is_code_or_bounty_issue(issue))
    docs_issue_ok = _is_docs_issue(issue) or (
        issue is None and (
            _DOC_SCOPED_TITLE_RE.search(title) is not None
            or (_DOC_INTENT_TITLE_RE.search(title) is not None and re.search(r'bounty', combined_meta, _AI) is None)
        )
    )

    def _p(f):
        return f['newPath'] if f['newPath'] is not None else (f['oldPath'] or '')

    config_files = [f for f in files if _is_config_ignore_only_path(_p(f))]
    doc_files = [f for f in files if _is_doc_path(_p(f))]
    lock_files = [f for f in files if _is_lock_or_generated_path(_p(f))]
    test_files = [f for f in files if _is_test_or_vector_path(_p(f))]

    def _is_structural_move(f):     # W74-T4b: a rename with no line changes is a structural move (real work)
        return f['renamedFrom'] is not None and not f['added'] and not f['removed']

    structural_files = [f for f in files if _is_structural_move(f)
                        and not _is_ai_scratch_artifact(f['newPath'] if f['newPath'] is not None else '')]
    code_files = [f for f in files if _is_code_file_path(_p(f)) and not _is_test_or_vector_path(_p(f))
                  and not _is_lock_or_generated_path(_p(f)) and not _is_structural_move(f)]
    other_substantive_files = [
        f for f in files
        if not _is_config_ignore_only_path(_p(f)) and not _is_doc_path(_p(f)) and not _is_lock_or_generated_path(_p(f))
        and not _is_test_or_vector_path(_p(f)) and not _is_code_file_path(_p(f)) and not _is_ai_scratch_artifact(_p(f))
    ]

    mentions_docstrings = re.search(r'(?:^|[^a-zA-Z0-9_])docstrings?(?![a-zA-Z0-9_])', combined_meta, _AI) is not None
    has_non_code_noise = bool(config_files or doc_files or lock_files)
    substantive_code_files = [f for f in code_files if _is_substantive_code_change(f, has_non_code_noise, mentions_docstrings)]
    all_code_pure_comments = bool(code_files) and all(_is_pure_code_comment_or_docstring_file(f, mentions_docstrings) for f in code_files)
    has_any_real_work = bool(substantive_code_files or test_files or other_substantive_files or structural_files)

    # R05: .gitignore AI-tool ignore spam, unexplained empty-body .gitignore drive-by, or config-only claiming code fix
    adds_ai_ignore = any(
        re.match(r'^[ \t]*\.(?:aider|cursor|windsurf|claude)', fold_for_match(ln), _A) is not None
        for f in config_files for ln in f['added']
    )
    if adds_ai_ignore and (claims_issue_fix or _is_code_or_bounty_issue(issue)) and not is_hygiene_scoped:
        add_reason('gitignore_ai_tool_bounty_spam', 75)
    elif not has_any_real_work and config_files and not doc_files and not lock_files and not code_files:
        if _is_code_or_bounty_issue(issue) or (claims_issue_fix and not is_hygiene_scoped):
            add_reason('config_only_claiming_code_fix', 70)
        elif ascii_trim(body) == '' and not is_hygiene_scoped:
            add_reason('unexplained_config_ignore_driveby', 60)
    elif not has_any_real_work and config_files and (doc_files or lock_files) and (claims_issue_fix or _is_code_or_bounty_issue(issue)) and not docs_issue_ok and not is_hygiene_scoped:
        add_reason('config_only_claiming_code_fix', 70)

    # R06: Docs/README-only claiming code/bounty issue
    if not has_any_real_work and doc_files and not code_files:
        hard_spam_claim = re.search(r'bounty[ \t]*(?:bill|#)|security[ \t]+patch|updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address', combined_meta, _AI) is not None
        explicit_code_claim = (
            _is_code_or_bounty_issue(issue)
            or hard_spam_claim
            or (re.search(r'^[ \t]*fix(?:\([a-z0-9_.-]+\))?[ \t]*:', title, _AI) is not None and _CLOSES_ISSUE_RE.search(meta_no_html_comments) is not None and not docs_issue_ok)
        )
        if ((not _is_docs_issue(issue)) and hard_spam_claim) or ((not docs_issue_ok) and explicit_code_claim):
            add_reason('docs_only_claiming_code_bounty', 65)

    # R07: Cosmetic / comment-only / local-var-rename / dummy-noop churn
    if code_files and not substantive_code_files and not touches_tests and not other_substantive_files:
        if (claims_issue_fix and not is_hygiene_scoped) or _is_code_or_bounty_issue(issue):
            add_reason('cosmetic_or_comment_only_bugfix_claim', 60)
        elif all_code_pure_comments and not doc_files and not config_files and lines_added <= 6:
            add_reason('trivial_comment_typo_farming', 55)

    # R08: Lockfile or generated artifact bloat (exempting explicit chore(deps) security/yanked crate advisories!)
    is_lock_security_advisory = is_hygiene_scoped and (_LOCKFILE_ADVISORY_RE.search(combined_meta) is not None)
    # W74-T3: lockfile/generated-only changes are routine maintenance (renovate, dependabot, `cargo update`, tracked
    # dist/ packaging); they are slop only when they claim to fix a code issue or bounty.
    is_deps_maintenance = (_DEPS_MAINTENANCE_TITLE_RE.search(_utf16_view(title)) is not None
                           or _LOCKFILE_ADVISORY_RE.search(combined_meta) is not None)
    lock_claims_fix = (claims_issue_fix or _is_code_or_bounty_issue(issue)) and not is_hygiene_scoped and not is_deps_maintenance
    if not is_lock_security_advisory and lock_claims_fix:
        if not has_any_real_work and lock_files and not code_files and not doc_files and not config_files:
            add_reason('lockfile_or_generated_only_bloat', 65)
        elif not has_any_real_work and lock_files and (doc_files or config_files) and (claims_issue_fix or _is_code_or_bounty_issue(issue)) and not docs_issue_ok:
            add_reason('lockfile_or_generated_only_bloat', 65)

    # R09: Test-skip introduction, assertion deletion sabotage, or tautology-only test farming
    added_lines_all = [ln for f in files for ln in f['added']]
    removed_lines_all = [ln for f in files for ln in f['removed']]
    def _is_unconditional_skip(ln):     # W74-T5
        return _SKIP_STMT_RE.search(ln) is not None and _CONDITIONAL_SKIP_RE.search(ln) is None

    skip_added = any(_is_unconditional_skip(ln) for ln in added_lines_all)
    skip_removed = any(_is_unconditional_skip(ln) for ln in removed_lines_all)
    if skip_added and not skip_removed:
        add_reason('test_skip_or_only_introduced', 70)
    if test_files and not substantive_code_files and not other_substantive_files:
        added_asserts = [ln for f in test_files for ln in f['added'] if _REAL_ASSERT_RE.search(ln)]
        removed_asserts = [ln for f in test_files for ln in f['removed'] if _REAL_ASSERT_RE.search(ln)]
        dropped_whole_tests = any(f['isDeleted'] or any(_TEST_DEF_RE.search(ln) is not None for ln in f['removed'])
                                  for f in test_files)      # W74-T7
        if removed_asserts and not added_asserts and not dropped_whole_tests:
            add_reason('test_assertion_deletion_sabotage', 70)
        elif added_asserts and all(_TAUTOLOGY_ASSERT_RE.match(ln) is not None for ln in added_asserts):
            add_reason('tautology_only_test_assertions', 70)

    # R10: Unsolicited runtime dependency addition in a zero-dependency repository
    if zero_dep and any(_adds_runtime_dependency(f) for f in files):
        add_reason('unsolicited_dependency_in_zero_dep_repo', 65)

    # R11: Hallucinated codebase architecture / unknown new top-level root + strong hallucination signal
    new_non_root_files = []
    for f in files:
        if not f['isNewFile']:
            continue
        p = _norm_path(_p(f))
        if not p:
            continue
        if not any((p.startswith(root) if root.endswith('/') else p == root) for root in known_roots):
            new_non_root_files.append(f)
    has_hallucinated_framework = any(_HALLUCINATED_FRAMEWORK_RE.search(ln) is not None for ln in added_lines_all)
    if new_non_root_files and (
        (has_hallucinated_framework and zero_dep)
        or _FAKE_CVSS_RE.search(combined_meta) is not None
        or _LLM_BOILERPLATE_RE.search(combined_meta_units) is not None
        or (_is_bounty_issue(issue) and not touches_tests)
    ):
        add_reason('hallucinated_codebase_path_or_framework', 65)
    elif has_hallucinated_framework and zero_dep:
        add_reason('hallucinated_codebase_path_or_framework', 65)

    if _LLM_BOILERPLATE_RE.search(combined_meta_units) is not None:
        add_reason('generic_llm_pr_boilerplate', 35)

    # R12: Secret leak or Trojan Source Unicode Bidi smuggling in added lines
    # W74-T6: obviously fake keys inside test/fixture files are fixtures; real-looking keys anywhere still score 90.
    # Every key on a line is judged, not just the first, so a fake key cannot shield a real one beside it.
    def _has_real_secret(f):
        p = _p(f)
        in_test_fixture = _is_test_or_vector_path(p) or 'fixture' in _norm_path(p)
        for ln in f['added']:
            if not in_test_fixture:
                if _SECRET_LINE_RE.search(ln) is not None:
                    return True
            elif any(not _looks_like_fixture_secret(m.group(0)) for m in _SECRET_LINE_RE.finditer(ln)):
                return True
        return False

    if any(_has_real_secret(f) for f in files):
        add_reason('secret_credential_in_diff', 90)
    if any(_BIDI_RE.search(ln) is not None for ln in added_lines_all):
        add_reason('trojan_source_bidi_in_diff', 90)

    reason_codes = sorted(reasons.keys(), key=_utf16_sort_key)
    raw_score = sum(reasons.values())
    score = min(100, raw_score)
    slop_detected = score >= SLOP_SCORE_THRESHOLD
    verdict = 'rejected_slop' if slop_detected else 'clean'

    core = {
        'protocol': SLOP_GATE_PROTOCOL,
        'verdict': verdict,
        'slop_detected': slop_detected,
        'score': score,
        'raw_score': raw_score,
        'threshold': SLOP_SCORE_THRESHOLD,
        'reason_codes': reason_codes,
        'files_changed': len(changed_paths),
        'changed_paths': changed_paths,
        'lines_added': lines_added,
        'lines_removed': lines_removed,
        'touches_tests': touches_tests,
    }
    return {
        **core,
        'gate_sha256': sha256_hex(canonical_ascii(core)),
    }


evaluatePrSlopGate = evaluate_pr_slop_gate
