"""Unified Fork-Safe GitHub PR Endorsement, Anti-Slop Passport, & Review-Bond Gate (`valun-gate/1`). Standard library only."""
import json
import re
import time
import urllib.parse
from ._engine_common import canonical, sha256
from .bond import evaluate_bond_gate
from .endorse import verify_endorsement_hop
from .microtask import CURATED_VALUN_MICROTASKS, detect_microtask_id, grade_microtask_submission
from .slop_gate import SLOP_GATE_PROTOCOL, evaluate_pr_slop_gate, safe_markdown_inline, clean_gate_origin, fold_for_match

GATE_PROTOCOL = 'valun-gate/1'
_REPO_RE = re.compile(r'^[a-z0-9_.-]{1,39}/[a-z0-9_.-]{1,100}$', re.I | re.A)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}$')
_MAINTAINER_ASSOC = frozenset({'OWNER', 'MEMBER', 'COLLABORATOR'})
_CLAIM_FIX_RE = re.compile(r'\b(?:fixes|closes|resolves|bounty)\s*#?\d+\b', re.I)
_DOC_ONLY_RE = re.compile(r'\.(?:md|markdown|txt|rst)$', re.I)
_AI_ARTIFACT_LEAF = frozenset({'.gitignore', '.ds_store'})
_AI_DIR_RE = re.compile(r'^\.(?:aider|cursor|windsurf|claude)')
_SOLUTION_RE = re.compile(r'^(?:saladin_solution|[a-z0-9_-]*_solution_(?:\d+(?:\.md|\.txt)?)?$|solution(?:\.md|\.txt)?$)')

# Wave 74: mitchellh/vouch `VOUCHED.td` (Trustdown) lists (valun-vouch-td/1). W74-RT-01: parse_vouched_td and
# lookup_vouched_td are the server's own algorithm (valun-app lib/pilot/vouch-td.mjs, W74-RT-19 included), ported rule
# for rule here and in JavaScript's parseVouchedTd, so one list gives one verdict and one list_sha256 in all three. The
# shared vectors are spec/vectors/wave74-vouch-td-parity.json.
VOUCH_TD_PROTOCOL = 'valun-vouch-td/1'
VOUCH_TD_MAX_BYTES = 262_144
VOUCH_TD_MAX_LINES = 10_000
VOUCH_FILE_MAX_CHARS = 120
_VOUCH_TD_PLATFORM = 'github'
_TD_GITHUB_LOGIN_RE = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?')
_TD_ASCII_LOGIN_RE = re.compile(r'[A-Za-z0-9-]{1,39}')
_TD_PLATFORM_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,31}')
_TD_OTHER_LOGIN_RE = re.compile(r'[A-Za-z0-9._-]{1,95}')     # another platform's handle (`gitlab:bob.smith`); not a URL
_TD_MAX_HANDLE_CHARS = 128
# W74-RT-19: the most code points of a line the denouncement fold reads. A dash, one space, an `@` and the longest
# handle _td_read_handle reads all fit, so the cut can never shorten a handle into another one it reads.
_TD_MAX_FOLD_CODE_POINTS = 256
_TD_BOM = chr(0xFEFF)
_VOUCH_FILE_RE = re.compile(r'[A-Za-z0-9_./-]+')
# W74-RT-12: a git config line longer than this (in UTF-16 units, as JavaScript counts) is skipped unread.
_GIT_CONFIG_MAX_LINE_CHARS = 8192
# Wave 74.5 (L2-3, as the server's lib/pilot/gate-eval.mjs): the maintenance bots `fast_track_known_bots` passes on a
# clean diff. Each is a GitHub App login (`<app>[bot]`), which no person can register.
KNOWN_MAINTENANCE_BOTS = ('dependabot[bot]', 'renovate[bot]', 'github-actions[bot]', 'pre-commit-ci[bot]', 'weblate[bot]',
                          'changeset-bot[bot]', 'mergify[bot]', 'allcontributors[bot]')
_KNOWN_MAINTENANCE_BOT_SET = frozenset(KNOWN_MAINTENANCE_BOTS)
# Wave 74.5 (W74-T1): `known_ai_config_roots` bounds (the slop gate checks each introduced AI-config file against each).
_MAX_KNOWN_AI_CONFIG_ROOTS = 256
_MAX_KNOWN_AI_CONFIG_ROOT_CHARS = 256
# What a repository name, URL or version is trimmed of, by code point (Unicode White_Space and U+FEFF, a byte-order
# mark): listed so that both clients trim exactly the same characters, which str.strip and String.prototype.trim do not.
_TD_WS = ''.join(map(chr, (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029,
                           0x202F, 0x205F, 0x3000, 0xFEFF)))
# What JavaScript's String.prototype.trim removes, and what its \s matches: the same, but for U+0085 (not ECMAScript
# white space). Python's own \s and str.strip differ (U+001C..U+001F and U+0085 in, U+FEFF out).
_JS_TRIM_WS = _TD_WS.replace(chr(0x85), '')


def _td_class(ranges, negate=False):
    """A regular-expression character class of the code point ranges ((first, last), ...), written as escapes so that
    this file stays plain ASCII."""
    return '[' + ('^' if negate else '') + ''.join(rf'\U{a:08x}-\U{b:08x}' for a, b in ranges) + ']'


# A line ends at CRLF, LF, VT, FF, CR, NEL, LS or PS, so a Unicode line separator cannot tuck an entry into another's
# details.
_TD_LINE_BREAK_RE = re.compile(r'\r\n|' + _td_class(((0x0A, 0x0D), (0x85, 0x85), (0x2028, 0x2029))))
# Characters that can hide or reorder text: C0 controls but TAB, DEL, C1 controls, bidi controls and invisible format
# characters (the set valun-slop-gate/2 strips), plus Hangul and Khmer fillers and tag characters.
_TD_UNSAFE_RE = re.compile(_td_class((
    (0x00, 0x08), (0x0A, 0x1F), (0x7F, 0x9F), (0xAD, 0xAD), (0x34F, 0x34F), (0x61C, 0x61C), (0x115F, 0x1160),
    (0x17B4, 0x17B5), (0x180E, 0x180E), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF9, 0xFFFB), (0xE0000, 0xE007F))))
# Hyphen, non-breaking hyphen, figure dash, en and em dashes, horizontal bar, minus sign, small and fullwidth
# hyphen-minus: each reads as `-`.
_TD_DASHES_RE = re.compile(_td_class(((0x2010, 0x2015), (0x2212, 0x2212), (0xFE58, 0xFE58), (0xFE63, 0xFE63), (0xFF0D, 0xFF0D))))
_JS_SPACE_RANGES = tuple((ord(c), ord(c)) for c in _JS_TRIM_WS)
_TD_WHITESPACE_RUN_RE = re.compile(_td_class(_JS_SPACE_RANGES) + '+')                         # JavaScript's /\s+/
_TD_DENOUNCE_RE = re.compile('-' + _td_class(_JS_SPACE_RANGES) + '*@?(' + _td_class(_JS_SPACE_RANGES, negate=True) + '+)')
_ASCII_LOWER = str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')
_REMOTE_URL_RE = re.compile(r'(?:https?|ssh|git|git\+ssh|ssh\+git|git\+https)://(?:[^@/?#\x00-\x20\x7f]+@)?(?:www\.|ssh\.)?'
                            r'github\.com(?::[0-9]{1,5})?/([^?#\x00-\x20\x7f]+)', re.I | re.A)
_REMOTE_SCP_RE = re.compile(r'(?:[A-Za-z0-9._-]+@)?(?:ssh\.)?github\.com:(?!//)/?([^?#\x00-\x20\x7f]+)', re.I | re.A)
_GIT_SECTION_RE = re.compile(r'\[[ \t]*([A-Za-z0-9.-]+)(?:[ \t]+"((?:[^"\\]|\\[\s\S])*)")?[ \t]*\]')
_GIT_KV_RE = re.compile(r'([A-Za-z][A-Za-z0-9-]*)[ \t]*=([\s\S]*)')
_ACTION_VERSION_RE = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?')
# Wave 76: the commit each fitzss/valun-open release tag names (`git rev-parse vX.Y.Z^{commit}`, the same as
# `git ls-remote https://github.com/fitzss/valun-open refs/tags/vX.Y.Z^{}`). `valun gate init --read-only` pins the
# newest of them at or below its own version by full commit SHA: a tag can be moved, and the Diff X-Ray grades a tag pin
# B (unpinned_github_action). A release cannot name its own commit, so each release adds the one before it. Releases
# before 0.9.17 are left out: their Action has no vouch-file input. JavaScript's GATE_ACTION_RELEASE_COMMITS is the same.
GATE_ACTION_RELEASE_COMMITS = {
    '0.9.17': '2ab4b3cf9a5a002b8f1db7f65a9e5a8df2bdd6fb',
    '0.9.18': '554369ee8a1ab948be6f591c238dcd65d574cf79',
    '0.9.19': '2635df2b07c05760a7f2aaff901f3f6931019ef2',
    '0.9.20': '0326e0c1d841488f1aa69bb26e642189006b0408',
    '0.9.21': '5fd775e1b95e53bf236e8766fa16838ceca8a61c',
    '0.9.22': 'f01a21ab826d1d47649562c462f1af309f0f4625',
    '0.9.23': 'b678e3cdb928d518a541e8d71f4a6907ba344c44',
    '0.9.24': '13d3b687f44fed649bf17822bca8b32073813e6b',
    '0.9.25': '2b2fd255ad370ab13847bb01b910c239e911c3c9',
    '0.9.26': '8453335ea726b73ecc3d45bd6932dadd1c61e193',
    '0.9.27': '9ecb95cb4b42876bb1175097fe7d410faf3af119',
    '0.9.28': 'ed5e6f91367b2517675ce1da6b2e6c2dd6181537',
    '0.9.29': 'cbfa875021e3a5c1a0e04d39e005b30b78fbb218',
}
_ACTION_SHA_RE = re.compile(r'[0-9a-f]{40}')
_RELEASE_VERSION_RE = re.compile(r'([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(?:-[A-Za-z0-9.-]+)?', re.A)


class GateError(ValueError):
    """Typed gate validation error matching JS err.code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _ascii_lower(s: str) -> str:
    """ASCII-only lowercasing: no Unicode case mapping (the Kelvin sign is not a k), so both clients fold alike."""
    return s.translate(_ASCII_LOWER)


def _td_trim(s: str) -> str:
    return s.strip(_TD_WS)


def _js_utf8(text: str) -> bytes:
    """UTF-8 bytes of text as JavaScript's TextEncoder writes them: a surrogate pair is one character, a lone surrogate
    U+FFFD."""
    return text.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'replace').encode('utf-8')


def _js_len(s: str) -> int:
    """len() as JavaScript counts a string: in UTF-16 code units."""
    return len(s.encode('utf-16-le', 'surrogatepass')) // 2


def _utf16_code_points(text: str) -> str:
    """text as JavaScript's regular expressions with the u flag read it: a surrogate pair is the one code point it
    encodes (Python keeps a pair built from two halves as two code points), and a lone surrogate stays."""
    if text.isascii():
        return text
    return text.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'surrogatepass')


def _td_read_handle(handle: str, platform: str):
    """`[platform:]login` -> ('login', login) for a GitHub login, ('other', None) for another platform's entry, else
    (None, None)."""
    if not handle or _js_len(handle) > _TD_MAX_HANDLE_CHARS:
        return None, None
    colon = handle.find(':')
    entry_platform, login = _VOUCH_TD_PLATFORM, handle    # a bare login is a GitHub login
    if colon >= 0:
        prefix, login = handle[:colon], handle[colon + 1:]
        if not _TD_PLATFORM_RE.fullmatch(prefix) or not login or ':' in login:
            return None, None
        entry_platform = prefix.lower()
    if entry_platform != platform:
        return ('other', None) if _TD_OTHER_LOGIN_RE.fullmatch(login) else (None, None)
    if not _TD_ASCII_LOGIN_RE.fullmatch(login):    # ASCII first: no Unicode case mapping reaches a login
        return None, None
    login = login.lower()
    return ('login', login) if _TD_GITHUB_LOGIN_RE.fullmatch(login) else (None, None)


def _td_folded_denouncement(line: str, platform: str):
    """A line that does not vouch as written may still denounce: drop the characters that hide or reorder text, read each
    whitespace run as one space (a leading one dropped), fold the first _TD_MAX_FOLD_CODE_POINTS code points for NFKC and
    confusables as valun-slop-gate/2 does, read dashes as `-`, and accept `- login` and `-@login`. W74-RT-19: `-`, then
    70,000 no-break spaces, then `mallory` denounces `mallory`, and the fold costs the same on any line."""
    compact = _TD_WHITESPACE_RUN_RE.sub(' ', _TD_UNSAFE_RE.sub('', line))
    head = (compact[1:] if compact.startswith(' ') else compact)[:_TD_MAX_FOLD_CODE_POINTS]
    folded = _TD_DASHES_RE.sub('-', _TD_UNSAFE_RE.sub('', fold_for_match(head))).strip(_JS_TRIM_WS)
    m = _TD_DENOUNCE_RE.match(folded)
    if not m:
        return None
    kind, login = _td_read_handle(m.group(1), platform)
    return login if kind == 'login' else None


def _td_login(value):
    """A GitHub login as lookup_vouched_td reads one (trimmed as JavaScript trims, an optional leading `@`, ASCII,
    case-insensitive, GitHub's login syntax), or None: `dependabot[bot]` or a Valun handle with `_` is never listed."""
    login = value.strip(_JS_TRIM_WS) if isinstance(value, str) else ''
    if login.startswith('@'):
        login = login[1:]
    if not _TD_ASCII_LOGIN_RE.fullmatch(login):
        return None
    login = login.lower()
    return login if _TD_GITHUB_LOGIN_RE.fullmatch(login) else None


def parse_vouched_td(text, platform='github') -> dict:
    """Parse a mitchellh/vouch `VOUCHED.td` list (valun-vouch-td/1): the server's lib/pilot/vouch-td.mjs rule for rule,
    and JavaScript's parseVouchedTd, in linear time. The free text is never stored, hashed or echoed.

    - Bounds: at most 262,144 UTF-8 bytes and 10,000 lines. Past either, only the whole lines inside it are kept and
      `truncated` is True (the line the byte bound cuts is dropped, never parsed). evaluate_pr_gate refuses such a list,
      as the server does: a denouncement may sit past the cut.
    - Lines end at LF, CRLF, CR, VT, FF, NEL, LS or PS; a byte-order mark that starts the file is dropped. Blank lines,
      and lines whose first character after spaces and tabs is `#`, are skipped.
    - Entry: `[-][platform:]login[ details]`; the handle ends at the first space. A bare login is a GitHub login; another
      platform's entry (`gitlab:bob`) is counted in other_platform_lines. Logins are ASCII, case-insensitive.
    - Vouches fail closed: a line with control, bidi or invisible characters (counted in unsafe_lines), or one that does
      not parse as written, never vouches. It still denounces when it reads as a denouncement once those characters are
      dropped, NFKC and confusables are folded and dashes read as `-` (`-mal<U+200B>lory`, `- mallory`, `-@mallory` and
      `<U+2013>mallory` all denounce `mallory`); any other such line is counted in ignored_lines.
    - A denouncement anywhere in the file beats every vouch for the same login.
    - list_sha256 is the SHA-256 of the canonical {protocol, platform, vouched, denounced}: order, comments, details and
      letter case never change it.

    Only platform 'github' is read (anything else: GateError invalid_platform)."""
    if not isinstance(text, str):
        raise GateError('invalid_vouched_td', 'VOUCHED.td must be text.')
    target = platform.strip(_JS_TRIM_WS).lower() if isinstance(platform, str) else ''
    if target != _VOUCH_TD_PLATFORM:
        raise GateError('invalid_platform', f'{VOUCH_TD_PROTOCOL} reads GitHub entries only (platform "github").')
    # At most MAX + 1 characters are encoded to measure the text: each is at least one UTF-8 byte, and their bytes begin
    # with the same MAX bytes the whole text's would (JavaScript cuts by UTF-16 units; the kept lines are the same).
    head = _js_utf8(text[:VOUCH_TD_MAX_BYTES + 1] if len(text) > VOUCH_TD_MAX_BYTES else text)
    truncated = len(head) > VOUCH_TD_MAX_BYTES
    body = head[:VOUCH_TD_MAX_BYTES].decode('utf-8', 'replace') if truncated else _utf16_code_points(text)
    lines = _TD_LINE_BREAK_RE.split(body)
    # The last piece is the line the byte bound cut (dropped, never parsed) or the empty rest after a final line break.
    if truncated or lines[-1] == '':
        lines.pop()
    if len(lines) > VOUCH_TD_MAX_LINES:
        del lines[VOUCH_TD_MAX_LINES:]
        truncated = True
    if lines and lines[0].startswith(_TD_BOM):
        lines[0] = lines[0][1:]

    vouched, denounced = set(), set()
    ignored = other_platform = unsafe = 0
    for raw in lines:
        line = raw.strip(' \t')
        if not line or line.startswith('#'):
            continue
        if _TD_UNSAFE_RE.search(line):
            unsafe += 1
        else:
            denounce = line.startswith('-')
            kind, login = _td_read_handle((line[1:] if denounce else line).split(' ', 1)[0], target)
            if kind == 'login':
                (denounced if denounce else vouched).add(login)
                continue
            if kind == 'other':
                other_platform += 1
                continue
        login = _td_folded_denouncement(line, target)
        if login:
            denounced.add(login)
        else:
            ignored += 1
    d = sorted(denounced)
    v = sorted(vouched - denounced)
    return {
        'protocol': VOUCH_TD_PROTOCOL,
        'platform': target,
        'vouched': v,
        'denounced': d,
        'vouched_count': len(v),
        'denounced_count': len(d),
        'ignored_lines': ignored,
        'other_platform_lines': other_platform,
        'unsafe_lines': unsafe,
        'truncated': truncated,
        'list_sha256': sha256(canonical({'protocol': VOUCH_TD_PROTOCOL, 'platform': target, 'vouched': v, 'denounced': d})),
    }


def lookup_vouched_td(vouch_list, login, platform='github') -> str:
    """Where `login` stands in a VOUCHED.td list: 'denounced', 'vouched' or 'unlisted' (a denouncement wins). vouch_list
    is the file's text or a parse_vouched_td result. As the server reads it, the login is trimmed, may carry one leading
    `@`, and is case-insensitive; a value that is not a GitHub login (`dependabot[bot]`) is 'unlisted'."""
    parsed = parse_vouched_td(vouch_list, platform=platform) if isinstance(vouch_list, str) else vouch_list
    if not isinstance(parsed, dict) or not isinstance(parsed.get('vouched'), list) or not isinstance(parsed.get('denounced'), list):
        raise GateError('invalid_vouched_td', 'Provide the VOUCHED.td text or a parse_vouched_td result.')
    who = _td_login(login)
    if who is None:
        return 'unlisted'

    def has(arr):
        return any(isinstance(x, str) and _ascii_lower(x) == who for x in arr)
    if has(parsed['denounced']):
        return 'denounced'
    return 'vouched' if has(parsed['vouched']) else 'unlisted'


def clean_vouch_file_path(value) -> str:
    """A `vouch-file` path as the Action and `valun gate init` accept it: relative, at most 120 characters of
    [A-Za-z0-9_./-], no leading `/`, and no empty, `.` or `..` segment. GateError invalid_vouch_file otherwise."""
    p = value if isinstance(value, str) else ''
    if (not p or len(p) > VOUCH_FILE_MAX_CHARS or not _VOUCH_FILE_RE.fullmatch(p) or p.startswith('/')
            or any(seg in ('', '.', '..') for seg in p.split('/'))):
        raise GateError('invalid_vouch_file', 'vouch-file must be a relative path (at most 120 characters of A-Z a-z 0-9 _ . / -, '
                                              'no leading /, no . or .. segment), such as .github/VOUCHED.td.')
    return p


def parse_github_remote_url(url):
    """owner/repo (lowercase) of a GitHub remote URL: https://github.com/OWNER/REPO(.git), git@github.com:OWNER/REPO(.git),
    ssh://git@github.com/OWNER/REPO(.git) or git://github.com/OWNER/REPO(.git); None for anything else (another host, a
    path that is not exactly OWNER/REPO). Credentials in the URL are never returned."""
    if not isinstance(url, str) or _js_len(url) > 2048:
        return None
    s = _td_trim(url)
    m = _REMOTE_URL_RE.fullmatch(s) or _REMOTE_SCP_RE.fullmatch(s)
    if not m:
        return None
    p = m.group(1).rstrip('/')
    if _ascii_lower(p).endswith('.git'):
        p = p[:-4]
    parts = p.split('/')
    if len(parts) != 2:
        return None
    repo = _ascii_lower(f'{parts[0]}/{parts[1]}')
    if not _REPO_RE.fullmatch(repo) or any(seg in ('.', '..') for seg in parts):
        return None
    return repo


def _git_config_value(raw: str) -> str:
    out, quoted, i = [], False, 0
    while i < len(raw):
        c = raw[i]
        if c == '"':
            quoted = not quoted
        elif c == '\\' and i + 1 < len(raw):
            i += 1
            out.append({'n': '\n', 't': '\t', 'b': '\b'}.get(raw[i], raw[i]))
        elif not quoted and c in '#;':
            break
        else:
            out.append(c)
        i += 1
    return ''.join(out).strip(' \t')


def parse_git_config_origin_url(text):
    """The first `url` of `[remote "origin"]` in the text of a git config file, or None. Linear time, as JavaScript's
    parseGitConfigOriginUrl (W74-RT-12): a line longer than 8,192 characters is skipped unread there and here."""
    if not isinstance(text, str):
        return None
    in_origin = False
    for raw in text.split('\n')[:100_000]:
        if len(raw) > _GIT_CONFIG_MAX_LINE_CHARS // 2 and _js_len(raw) > _GIT_CONFIG_MAX_LINE_CHARS:
            continue
        line = raw.lstrip(' \t').rstrip(' \t\r')
        if not line or line[0] in '#;':
            continue
        if line[0] == '[':
            h = _GIT_SECTION_RE.match(line)
            in_origin = bool(h and h.group(1).lower() == 'remote' and h.group(2) is not None
                             and re.sub(r'\\([\s\S])', r'\1', h.group(2)) == 'origin')
            continue
        if not in_origin:
            continue
        kv = _GIT_KV_RE.fullmatch(line)
        if kv and kv.group(1).lower() == 'url':
            return _git_config_value(kv.group(2))
    return None


def _version_key(v):
    m = _RELEASE_VERSION_RE.fullmatch(_td_trim(v)) if isinstance(v, str) else None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def gate_action_release_pin(version):
    """Wave 76: {'version', 'sha'} of the newest GATE_ACTION_RELEASE_COMMITS release at or below `version` (X.Y.Z; a
    pre-release suffix is ignored), or None when there is none (or `version` is not X.Y.Z)."""
    want = _version_key(version)
    if want is None:
        return None
    best = None
    for v, sha in GATE_ACTION_RELEASE_COMMITS.items():
        k = _version_key(v)
        if k <= want and (best is None or k > _version_key(best['version'])):
            best = {'version': v, 'sha': sha}
    return best


def gate_action_release_of(sha):
    """Wave 76: the release whose tag GATE_ACTION_RELEASE_COMMITS records at commit `sha` (40 lowercase hex), or None."""
    if not isinstance(sha, str):
        return None
    s = _ascii_lower(sha)
    for v, c in GATE_ACTION_RELEASE_COMMITS.items():
        if c == s:
            return v
    return None


def gate_readme_badge_markdown(*, repo, origin: str = 'https://valun.tech') -> str:
    """The README badge Markdown of a repository's Valun PR gate (the live scan page's badge, as the /gate page shows
    it)."""
    clean_repo = _ascii_lower(_td_trim(str(repo or '')))
    if not _REPO_RE.fullmatch(clean_repo) or any(s in ('.', '..') for s in clean_repo.split('/')):
        raise GateError('invalid_repo', 'Provide repo as owner/repo.')
    clean_origin = clean_gate_origin(origin)
    q = urllib.parse.quote(clean_repo, safe='-_.!~*\'()')
    return (f'[![Valun PR Gate]({clean_origin}/badge/gate.svg?decision=pass_clean_pr_passport&score=0&repo={q})]'
            f'({clean_origin}/gate?scan={q})')


def _md_safe(value) -> str:
    return re.sub(r'[\r\n\x00-\x1f\x7f]+', ' ', str(value if value is not None else '')).replace('`', '\\`').replace('**', '\\*\\*')


def _is_ai_artifact_path(path: str) -> bool:
    parts = str(path or '').replace('\\', '/').lower().split('/')
    leaf = parts[-1] if parts else ''
    return (
        leaf in _AI_ARTIFACT_LEAF
        or any(_AI_DIR_RE.match(seg) for seg in parts)
        or (len(parts) == 1 and bool(_SOLUTION_RE.match(leaf)))
    )


def evaluate_pr_gate(
    *,
    diff: str,
    repo: str = 'fitzss/valun-open',
    pr_number=None,
    pr_author: str = '',
    author_association: str = 'NONE',
    author_is_bot: bool = False,
    valun_handle=None,
    maintainer_handle: str = 'valun-auditor',
    min_bond_units: int = 1_000_000,
    pr_title: str = '',
    pr_body: str = '',
    issue=None,
    zero_dependency_repo=None,
    repo_roots=None,
    task_id=None,
    tests_passed=None,
    passport=None,
    endorsement_hop=None,
    bond=None,
    origin: str = 'https://valun.tech',
    now_ms=None,
    vouched_td=None,
    vouch_file=None,
    known_ai_config_roots=None,
    fast_track_contributors: bool = False,
    fast_track_known_bots: bool = False,
) -> dict:
    if not isinstance(diff, str) or not diff.strip():
        raise GateError('invalid_diff', 'Provide a non-empty unified diff string.')
    if vouched_td is not None and not isinstance(vouched_td, str):
        raise GateError('invalid_vouched_td', 'vouched_td must be the text of a VOUCHED.td file.')
    # W74-RT-02, refused as the server refuses it (HTTP 400): an author is never judged against part of a list, since a
    # denouncement may sit past the cut.
    vouch_list = parse_vouched_td(vouched_td) if isinstance(vouched_td, str) else None
    if vouch_list is not None and vouch_list['truncated']:
        raise GateError('invalid_vouched_td', 'vouched_td exceeds maximum size; refusing to judge an author against a partial list '
                                              f'(at most {VOUCH_TD_MAX_BYTES} UTF-8 bytes and {VOUCH_TD_MAX_LINES} lines).')
    # W74-RT-15: the path the list was read from (a client-side input the server does not take; None: nothing changes).
    # A pull request that changes that file is flagged touches_vouch_list and is never passed by the list itself.
    clean_vouch_file = None if vouch_file is None or vouch_file == '' else clean_vouch_file_path(vouch_file)

    # Wave 74.5, refused as the server refuses them: the opt-in Layer 2 fast tracks (L2-2, L2-3) are off unless True
    # (None: off), so every call without them keeps its decision and gate_sha256.
    def _optional_flag(name, v):
        if v is None:
            return False
        if not isinstance(v, bool):
            raise GateError('invalid_field', f'{name} must be true or false.')
        return v

    fast_track_contributors = _optional_flag('fast_track_contributors', fast_track_contributors)
    fast_track_known_bots = _optional_flag('fast_track_known_bots', fast_track_known_bots)
    # W74-T1: AI-config paths the repository's default branch already tracks (`.claude/`, `CLAUDE.md`, ...): new files
    # under them are maintenance, not AI scratch. Read by the caller from the default branch, never from the PR head.
    known_roots = None
    if known_ai_config_roots is not None:
        if (not isinstance(known_ai_config_roots, list) or len(known_ai_config_roots) > _MAX_KNOWN_AI_CONFIG_ROOTS
                or not all(isinstance(r, str) and 1 <= _js_len(r) <= _MAX_KNOWN_AI_CONFIG_ROOT_CHARS for r in known_ai_config_roots)):
            raise GateError('invalid_field', f'known_ai_config_roots must be an array of at most {_MAX_KNOWN_AI_CONFIG_ROOTS} paths, '
                                             f'each a string of 1 to {_MAX_KNOWN_AI_CONFIG_ROOT_CHARS} characters.')
        known_roots = list(known_ai_config_roots)
    raw_repo = str(repo or '').strip()
    if not _REPO_RE.fullmatch(raw_repo) or any(s in ('.', '..') for s in raw_repo.split('/')):
        raise GateError('invalid_repo', 'Provide repo as owner/repo.')
    clean_repo = raw_repo.lower()
    clean_pr = pr_number if (not isinstance(pr_number, bool) and isinstance(pr_number, int) and pr_number >= 1) else None
    clean_author = re.sub(r'[^a-z0-9_-]', '', pr_author, flags=re.I)[:39] if isinstance(pr_author, str) else ''
    assoc = author_association.strip().upper() if isinstance(author_association, str) else 'NONE'
    is_bot = (author_is_bot is True) or bool(re.search(r'\[bot\]\Z', str(pr_author or ''), re.I))
    clean_valun_handle = valun_handle.strip() if isinstance(valun_handle, str) and _HANDLE_RE.fullmatch(valun_handle.strip()) else None
    clean_origin = clean_gate_origin(origin)
    now_val = int(time.time() * 1000) if now_ms is None else now_ms
    combined_text = f'{pr_title if isinstance(pr_title, str) else ""}\n{pr_body if isinstance(pr_body, str) else ""}'

    detected_task_id = task_id.strip().lower() if isinstance(task_id, str) and task_id.strip() else detect_microtask_id(combined_text, CURATED_VALUN_MICROTASKS)
    resolved_task = next((t for t in CURATED_VALUN_MICROTASKS if t['task_id'] == detected_task_id), None) if detected_task_id else None

    grade = grade_microtask_submission(
        diff=diff,
        task_id=None if resolved_task is not None else (task_id or None),
        task=resolved_task,
        pr_body=combined_text,
        tests_passed=tests_passed,
    )

    slop_gate = evaluate_pr_slop_gate({
        'repo': clean_repo,
        'title': pr_title if isinstance(pr_title, str) else '',
        'body': pr_body if isinstance(pr_body, str) else '',
        'diff': diff,
        'issue': issue if isinstance(issue, dict) else None,
        'zero_dependency_repo': zero_dependency_repo,
        'repo_roots': repo_roots if isinstance(repo_roots, list) else None,
        'known_ai_config_roots': known_roots,
    })
    integrity_re = re.compile(r'^(?:unsafe_path:|patch_integrity:|change_outside_hunk)')
    slop_reasons = list(grade['slop_reasons']) if resolved_task is not None else [r for r in grade['slop_reasons'] if integrity_re.match(r)]
    scope_reasons = [
        'binary_diff' if norm == 'binary_patch' else norm
        for norm in (re.sub(r' at line \d+$', '', str(p)) for p in grade['scope_reasons'])
    ]
    paths = list(grade['changed_paths'])
    touches_vouch_list = clean_vouch_file is not None and clean_vouch_file in paths
    if touches_vouch_list:
        scope_reasons.append('touches_vouch_list')
    if slop_gate['slop_detected']:
        for rc in slop_gate['reason_codes']:
            if rc not in slop_reasons:
                slop_reasons.append(rc)
        if any(rc in ('gitignore_ai_tool_bounty_spam', 'config_only_claiming_code_fix', 'ai_scratch_or_solution_artifact') for rc in slop_gate['reason_codes']) and 'ai_tool_artifact_only' not in slop_reasons:
            slop_reasons.append('ai_tool_artifact_only')
        if 'autonomous_spam_agent_signature' in slop_gate['reason_codes'] and 'unverified_autonomous_agent_spam' not in slop_reasons:
            slop_reasons.append('unverified_autonomous_agent_spam')
        if 'docs_only_claiming_code_bounty' in slop_gate['reason_codes'] and 'readme_only_claim_spam' not in slop_reasons:
            slop_reasons.append('readme_only_claim_spam')
    slop_reasons.sort()
    slop_detected = bool(slop_gate['slop_detected']) or len(slop_reasons) > 0

    verified_endorsement = None
    if isinstance(endorsement_hop, dict):
        target_exact = f'{clean_repo}#{clean_pr}' if clean_pr else None
        hop_target = str(endorsement_hop.get('target_ref') or '').lower()
        purpose_ok = endorsement_hop.get('purpose') in ('vouch_pr', 'relay_bounty')
        target_ok = bool(
            (target_exact and hop_target == target_exact)
            or (endorsement_hop.get('purpose') == 'vouch_pr' and hop_target == clean_repo
                and clean_valun_handle and endorsement_hop.get('endorsee_handle') == clean_valun_handle)
        )
        not_self = (not clean_valun_handle) or (endorsement_hop.get('endorser_handle') != clean_valun_handle)
        if purpose_ok and target_ok and not_self and verify_endorsement_hop(endorsement_hop, now_ms=now_val):
            cid = endorsement_hop['chain_id']
            hop_idx = endorsement_hop['hop_index']
            plural = '' if hop_idx == 1 else 's'
            verified_endorsement = {
                'chain_id': cid,
                'purpose': endorsement_hop['purpose'],
                'endorser_handle': endorsement_hop['endorser_handle'],
                'endorsee_handle': endorsement_hop['endorsee_handle'],
                'hop_index': hop_idx,
                'target_ref': endorsement_hop['target_ref'],
                'badge_url': f'{clean_origin}/badge/endorse/{cid}.svg',
                'page_url': f'{clean_origin}/circulate?chain={cid}',
                'markdown_badge': f'[![Valun Circulating Bill ({hop_idx} endorsement{plural})]({clean_origin}/badge/endorse/{cid}.svg)]({clean_origin}/circulate?chain={cid})',
            }

    passport_ok = bool(
        isinstance(passport, dict)
        and passport.get('verified') is True
        and (passport.get('clean_pr') is True or passport.get('zero_bond_eligible') is True)
        and not passport.get('forfeited_bonds')
    )
    bond_decision = (
        evaluate_bond_gate(
            diff_audit={'clean': not slop_detected, 'diff_sha256': grade['diff_sha256']},
            bond=bond,
            min_bond_units=min_bond_units,
            now_ms=now_val,
        )
        if bond
        else {'pass': False}
    )

    # Wave 74: the maintainers' VOUCHED.td (the caller reads it from the default branch, never the PR head). W74-RT-01: the
    # author is looked up as the server looks them up, from pr_author as given (trimmed, one leading `@` allowed).
    vouch_td = None
    if vouch_list is not None:
        vouch_td = {
            'protocol': VOUCH_TD_PROTOCOL,
            'status': lookup_vouched_td(vouch_list, pr_author),
            'author_login': _td_login(pr_author),
            'list_sha256': vouch_list['list_sha256'],
            'vouched_count': vouch_list['vouched_count'],
            'denounced_count': vouch_list['denounced_count'],
            'ignored_lines': vouch_list['ignored_lines'],
            'other_platform_lines': vouch_list['other_platform_lines'],
            'unsafe_lines': vouch_list['unsafe_lines'],
            'truncated': vouch_list['truncated'],
        }

    # The server's order (lib/pilot/gate-eval.mjs), so the decision and gate_sha256 match it. Layer 1 slop is rejected
    # first, vouched or not. A denouncement then overrides every pass, fail-closed (owners, members, collaborators,
    # endorsements, passports, bonds, fast tracks), so a compromised account is caught too. A vouch, and then the opt-in
    # fast tracks (Wave 74.5: returning contributors, known maintenance bots), pass a clean diff only where nothing else did.
    vouch_status = vouch_td['status'] if vouch_td is not None else None
    denounced_author = vouch_status == 'denounced'
    # L2-3 reads the login as GitHub gives it, trimmed and lowercased as JavaScript does (pr_author keeps only
    # [a-z0-9_-] for the report, which would drop `[bot]`).
    author_login = pr_author.strip(_JS_TRIM_WS).lower() if isinstance(pr_author, str) else ''
    known_maintenance_bot = is_bot and author_login in _KNOWN_MAINTENANCE_BOT_SET
    svg_badge_markdown = None
    if slop_detected:
        decision, passed, bond_action = 'reject_slop', False, 'forfeit_recommended'
        headline = 'Rejected (`slop_detected`)'
    elif denounced_author:
        decision, passed, bond_action = 'reject_denounced_author', False, 'reject_denounced'
        headline = 'Rejected (`denounced_author` in VOUCHED.td)'
    elif resolved_task and not grade['pass']:
        decision, passed, bond_action = 'revision_required_microtask', False, 'hold_for_revision'
        headline = f'Revision required (`{grade["grade"]}`)'
    elif assoc in _MAINTAINER_ASSOC and not is_bot:
        decision, passed, bond_action = 'pass_maintainer', True, 'maintainer_exempt'
        headline = 'Passed (`maintainer_exempt`)'
    elif verified_endorsement:
        decision, passed, bond_action = 'pass_endorsed_pr', True, 'endorsed_vouch_pr'
        headline = f'Passed via Cryptographic Endorsement ({safe_markdown_inline("@" + str(verified_endorsement["endorser_handle"]))} -> {safe_markdown_inline("@" + str(verified_endorsement["endorsee_handle"]))})'
        svg_badge_markdown = verified_endorsement['markdown_badge']
    elif passport_ok:
        decision, passed, bond_action = 'pass_clean_pr_passport', True, 'zero_bond_passport'
        headline = 'Passed at 0 Bond (Clean-PR Passport)'
    elif bond_decision['pass']:
        decision, passed, bond_action = 'pass_refundable_bond', True, 'release_on_ci_pass'
        headline = f'Passed via Refundable Review Bond (`{bond_decision["reason"]}`)'
    elif resolved_task and grade['pass']:
        decision, passed, bond_action = 'pass_microtask_clean', True, 'release_on_ci_pass'
        headline = f'Passed Micro-Task Pre-Flight (`{resolved_task["task_id"]}`)'
    elif vouch_status == 'vouched' and not is_bot and not touches_vouch_list:
        # W74-RT-16: a bot is never waived by a vouch, as on the server. W74-RT-15: nor is a pull request that edits the list.
        decision, passed, bond_action = 'pass_vouched_td', True, 'waived_vouched_td'
        headline = f'Passed via VOUCHED.td ({safe_markdown_inline("@" + str(vouch_td["author_login"]))})'
    elif fast_track_contributors and assoc == 'CONTRIBUTOR' and not is_bot:
        # L2-2: GitHub's CONTRIBUTOR (the author has commits in this repository already); after the explicit vouch.
        decision, passed, bond_action = 'pass_returning_contributor', True, 'returning_contributor_exempt'
        headline = 'Passed (Returning Contributor, `returning_contributor_exempt`)'
    elif fast_track_known_bots and known_maintenance_bot:
        # L2-3: a well-known maintenance bot (Dependabot, Renovate, ...) with a clean diff.
        decision, passed, bond_action = 'pass_allowlisted_bot', True, 'allowlisted_bot_exempt'
        headline = 'Passed (Known Maintenance Bot, `allowlisted_bot_exempt`)'
    else:
        decision, passed, bond_action = 'needs_endorsement_or_bond', False, 'bond_or_vouch_required'
        headline = 'Endorsement or Refundable Bond Required (Clean Diff)'

    target_ref = f'{clean_repo}#{clean_pr}' if clean_pr else clean_repo
    endorsee_hint = clean_valun_handle or (clean_author.lower() if clean_author and _HANDLE_RE.fullmatch(clean_author.lower()) else 'contributor-handle')
    vouch_cmd = f'npx --yes @fitzdoud/valun endorse --to {endorsee_hint} --purpose vouch_pr --target {target_ref} --post {clean_origin}'
    q_target = urllib.parse.quote(target_ref, safe='-_.!~*\'()')
    q_repo = urllib.parse.quote(clean_repo, safe='-_.!~*\'()')
    q_dec = urllib.parse.quote(decision, safe='-_.!~*\'()')
    scorecard_url = f'{clean_origin}/gate?pr={q_target}' if clean_pr else f'{clean_origin}/gate?repo={q_repo}'
    gate_badge_url = f'{clean_origin}/badge/gate.svg?decision={q_dec}&score={slop_gate["score"]}&repo={q_repo}' + (f'&pr={clean_pr}' if clean_pr else '')

    changed_fmt = ', '.join(safe_markdown_inline(p) for p in paths) if paths else 'none'
    lines = ['<!-- valun-gate -->', f'## Valun PR Gate: {headline}', '']
    # W74-RT-06, as the server: a denounced author's comment carries no gate badge, so no red DENOUNCED shield is ever
    # minted on the contributor's own pull request.
    if decision != 'reject_denounced_author':
        lines.extend([f'[![Valun PR Gate]({gate_badge_url})]({scorecard_url})', ''])
    if svg_badge_markdown:
        lines.extend([svg_badge_markdown, ''])
    lines.extend([
        f'- **Decision:** `{decision}` · **Bond action:** `{bond_action}`',
        f'- **Diff audit:** {changed_fmt} (+{grade["lines_added"]}/-{grade["lines_removed"]}, {grade["added_test_assertions"]} test assertion(s), sha256 `{grade["diff_sha256"][:16]}…`)',
    ])
    if vouch_td is not None:
        lines.append(
            f'- **VOUCHED.td:** `{vouch_td["status"]}` ({vouch_td["vouched_count"]} vouched, {vouch_td["denounced_count"]} denounced'
            f'; list sha256 `{vouch_td["list_sha256"][:16]}…`)'
        )
    if slop_reasons:
        lines.append('- **Slop flags:** ' + ', '.join(safe_markdown_inline(r) for r in slop_reasons))
    if scope_reasons:
        lines.append('- **Scope flags:** ' + ', '.join(safe_markdown_inline(r) for r in scope_reasons))
    if decision == 'needs_endorsement_or_bond':
        lines.extend([
            '',
            '### Pass at `$0` Cash (Pick One)',
            f'1. **Peer Endorsement (`valun-endorse/1`):** `{vouch_cmd}`',
            f'2. **Clean-PR Passport (`0` bond):** {clean_origin}/tasks',
            f'3. **Refundable PR Bond:** {clean_origin}/bond',
        ])
        if vouch_td is not None:
            lines.append(f'4. **VOUCHED.td:** this pull request edits {safe_markdown_inline(clean_vouch_file)}, so the list cannot '
                         'pass it: a maintainer comments `/valun vouch` to pass this commit'
                         if touches_vouch_list else
                         '4. **VOUCHED.td:** a maintainer adds your GitHub handle to VOUCHED.td on the default branch '
                         '(or comments `/valun vouch` to pass this commit)')
    lines.extend(['', f'<sub>Fork-safe deterministic check (zero untrusted code execution) · [Live Scorecard]({scorecard_url}) · [Install in 30s]({clean_origin}/gate)</sub>'])

    core = {
        'protocol': GATE_PROTOCOL,
        'repo': clean_repo,
        'pr_number': clean_pr,
        'pr_author': clean_author or None,
        'valun_handle': clean_valun_handle,
        'decision': decision,
        'pass': passed,
        'slop_detected': slop_detected,
        'slop_score': slop_gate['score'],
        'slop_gate_protocol': SLOP_GATE_PROTOCOL,
        'slop_gate_sha256': slop_gate['gate_sha256'],
        'bond_action': bond_action,
        'task_id': resolved_task['task_id'] if resolved_task else None,
        'diff_sha256': grade['diff_sha256'],
        'changed_paths': paths,
        'lines_added': grade['lines_added'],
        'lines_removed': grade['lines_removed'],
        'added_test_assertions': grade['added_test_assertions'],
        'slop_reasons': slop_reasons,
        'scope_reasons': scope_reasons,
        'endorsement': verified_endorsement,
        'vouch_command': vouch_cmd,
        'svg_badge_markdown': svg_badge_markdown,
        'tracker_mutated': False,
    }
    # Wave 74.5: with a VOUCHED.td, only its verdict and list digest join the hashed core (the two keys the server's
    # lib/pilot/gate-eval.mjs hashes), so gate_sha256 is one value across the server and both clients; the full vouch_td
    # report (counts, ignored lines, truncation) is returned beside it, unhashed. Without one the core is unchanged.
    if vouch_td is not None:
        core['vouch_td_status'] = vouch_td['status']
        core['vouch_td_sha256'] = vouch_td['list_sha256']
    return {
        **core,
        **({'vouch_td': vouch_td} if vouch_td is not None else {}),
        'gate_sha256': sha256(canonical(core)),
        'pr_comment': '\n'.join(lines),
    }


def render_unified_gate_workflow(
    *,
    repo: str = 'example-org/example-repo',
    maintainer: str = 'valun-auditor',
    min_bond_units: int = 1_000_000,
    origin: str = 'https://valun.tech',
    version: str = '0.9.5',
) -> str:
    clean_repo = str(repo or '').strip().lower()
    if not _REPO_RE.fullmatch(clean_repo) or any(s in ('.', '..') for s in clean_repo.split('/')):
        raise GateError('invalid_repo', 'Provide repo as owner/repo.')
    clean_maintainer = str(maintainer or '').strip().lower()
    if not _HANDLE_RE.fullmatch(clean_maintainer):
        raise GateError('invalid_field', 'Invalid maintainer handle.')
    if isinstance(min_bond_units, bool) or not isinstance(min_bond_units, int) or not 1 <= min_bond_units <= 1_000_000_000:
        raise GateError('invalid_field', 'min_bond_units must be an integer between 1 and 1000000000.')
    clean_origin = clean_gate_origin(origin)
    if not isinstance(version, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?', version.strip()):
        raise GateError('invalid_field', 'Invalid semver version for gate workflow.')
    clean_version = version.strip()
    return (
        'name: Valun PR Endorsement & Anti-Slop Gate\n\n'
        '# Fork-PR safe (pull_request_target): zero untrusted code checkout, zero Valun secrets.\n'
        f'# Evaluates every PR via {clean_origin}/pilot/v1/gate/evaluate:\n'
        '#   1. Blocks AI slop (.gitignore-only, .aider*, SALADIN_SOLUTION_*, README claim spam, payout tags, secrets)\n'
        '#   2. Fast-tracks maintainers, Clean-PR Passport holders, & peer-endorsed PRs (live Bill-of-Exchange SVG card!)\n'
        '#   3. Accepts refundable review bonds or machine-graded vmt_* micro-tasks\n'
        'on:\n'
        '  pull_request_target:\n'
        '    types: [opened, edited, synchronize, reopened]\n\n'
        'permissions:\n'
        '  contents: read\n'
        '  pull-requests: write\n\n'
        'concurrency:\n'
        '  group: valun-gate-${{ github.event.pull_request.number }}\n'
        '  cancel-in-progress: true\n\n'
        'jobs:\n'
        '  valun-gate:\n'
        '    runs-on: ubuntu-24.04\n'
        '    timeout-minutes: 3\n'
        '    steps:\n'
        '      - name: Valun Unified PR Endorsement & Anti-Slop Gate\n'
        '        env:\n'
        '          GH_TOKEN: ${{ github.token }}\n'
        '          VALUN_IDENTITIES: ${{ vars.VALUN_BOND_IDENTITIES }}\n'
        '        shell: bash\n'
        '        run: |\n'
        "          node --input-type=module <<'VALUN_GATE'\n"
        "          import {readFileSync, appendFileSync} from 'node:fs';\n\n"
        "          const MARKER = '<!-- valun-gate -->';\n"
        f'          const ORIGIN = {json.dumps(clean_origin)};\n'
        f'          const REPO = {json.dumps(clean_repo)};\n'
        f'          const MAINTAINER = {json.dumps(clean_maintainer)};\n'
        f'          const MIN_BOND_UNITS = {min_bond_units};\n\n'
        "          const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));\n"
        '          const pr = event.pull_request;\n'
        "          if (!pr || String(process.env.GITHUB_REPOSITORY || '').toLowerCase() !== REPO) {\n"
        "            throw new Error('Repository mismatch');\n"
        '          }\n'
        '          const prNumber = Number(pr.number);\n'
        "          const login = String(pr.user?.login || '');\n"
        '          let identities = {};\n'
        "          try { identities = JSON.parse(process.env.VALUN_IDENTITIES || '{}'); } catch {}\n"
        '          const valunHandle = Object.hasOwn(identities, login.toLowerCase()) ? identities[login.toLowerCase()] : null;\n\n'
        '          const diffRes = await fetch(`https://api.github.com/repos/${REPO}/pulls/${prNumber}`, {\n'
        '            headers: {\n'
        "              Accept: 'application/vnd.github.diff',\n"
        '              Authorization: `Bearer ${process.env.GH_TOKEN}`,\n'
        f"              'User-Agent': 'valun-gate/{clean_version}',\n"
        '            },\n'
        "            redirect: 'error',\n"
        '            signal: AbortSignal.timeout(15000),\n'
        '          });\n'
        '          if (!diffRes.ok) throw new Error(`PR diff fetch failed: HTTP ${diffRes.status}`);\n'
        '          const rawBuf = Buffer.from(await diffRes.arrayBuffer());\n'
        '          let dEnd = Math.min(rawBuf.length, 262144);\n'
        '          while (dEnd > 0 && (rawBuf[dEnd - 1] & 0xc0) === 0x80) dEnd--;\n'
        '          if (dEnd > 0) {\n'
        '            const lead = rawBuf[dEnd - 1];\n'
        '            const need = lead < 0x80 ? 1 : (lead & 0xe0) === 0xc0 ? 2 : (lead & 0xf0) === 0xe0 ? 3 : 4;\n'
        '            if (dEnd - 1 + need > Math.min(rawBuf.length, 262144)) dEnd--;\n'
        '          }\n'
        "          let diff = rawBuf.subarray(0, dEnd).toString('utf8');\n"
        "          if (Buffer.byteLength(diff, 'utf8') > 262144) {\n"
        "            const reBuf = Buffer.from(diff, 'utf8');\n"
        '            let rEnd = 262144;\n'
        '            while (rEnd > 0 && (reBuf[rEnd - 1] & 0xc0) === 0x80) rEnd--;\n'
        "            diff = reBuf.subarray(0, rEnd).toString('utf8');\n"
        '          }\n\n'
        '          const gateRes = await fetch(`${ORIGIN}/pilot/v1/gate/evaluate`, {\n'
        "            method: 'POST',\n"
        "            headers: {'Content-Type': 'application/json'},\n"
        '            body: JSON.stringify({\n'
        '              repo: REPO,\n'
        '              pr_number: prNumber,\n'
        '              pr_author: login,\n'
        "              author_association: pr.author_association || 'NONE',\n"
        "              author_is_bot: pr.user?.type === 'Bot',\n"
        "              valun_handle: typeof valunHandle === 'string' ? valunHandle : undefined,\n"
        '              maintainer_handle: MAINTAINER,\n'
        '              min_bond_units: MIN_BOND_UNITS,\n'
        "              pr_title: String(pr.title || ''),\n"
        "              pr_body: String(pr.body || ''),\n"
        '              diff,\n'
        '            }),\n'
        "            redirect: 'error',\n"
        '            signal: AbortSignal.timeout(15000),\n'
        '          });\n'
        '          if (!gateRes.ok) throw new Error(`Valun gate API error: HTTP ${gateRes.status}`);\n'
        '          const gate = await gateRes.json();\n\n'
        '          try {\n'
        '            const ghHeaders = {\n'
        "              Accept: 'application/vnd.github+json',\n"
        '              Authorization: `Bearer ${process.env.GH_TOKEN}`,\n'
        f"              'User-Agent': 'valun-gate/{clean_version}',\n"
        '            };\n'
        '            const listRes = await fetch(`https://api.github.com/repos/${REPO}/issues/${prNumber}/comments?per_page=100`, {\n'
        "              headers: ghHeaders, redirect: 'error', signal: AbortSignal.timeout(12000),\n"
        '            });\n'
        '            if (listRes.ok) {\n'
        '              const comments = await listRes.json();\n'
        "              const existing = comments.find(c => c?.user?.login === 'github-actions[bot]' && typeof c.body === 'string' && c.body.startsWith(MARKER));\n"
        '              if (existing) {\n'
        '                if (existing.body !== gate.pr_comment) {\n'
        '                  await fetch(`https://api.github.com/repos/${REPO}/issues/comments/${existing.id}`, {\n'
        "                    method: 'PATCH', headers: {...ghHeaders, 'Content-Type': 'application/json'}, body: JSON.stringify({body: gate.pr_comment}),\n"
        '                  });\n'
        '                }\n'
        '              } else {\n'
        '                await fetch(`https://api.github.com/repos/${REPO}/issues/${prNumber}/comments`, {\n'
        "                  method: 'POST', headers: {...ghHeaders, 'Content-Type': 'application/json'}, body: JSON.stringify({body: gate.pr_comment}),\n"
        '                });\n'
        '              }\n'
        '            }\n'
        '          } catch {}\n\n'
        '          appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${gate.pr_comment}\\n`);\n'
        '          console.log(JSON.stringify({decision: gate.decision, pass: gate.pass, slop_detected: gate.slop_detected, bond_action: gate.bond_action, gate_sha256: gate.gate_sha256}));\n'
        '          if (!gate.pass) process.exitCode = 1;\n'
        '          VALUN_GATE\n'
    )


def render_unified_gate_action_workflow(
    *,
    repo: str = 'example-org/example-repo',
    maintainer: str = 'valun-auditor',
    min_bond_units: int = 1_000_000,
    origin: str = 'https://valun.tech',
    version=None,
    vouch_file=None,
    read_only=False,
    action_sha=None,
) -> str:
    """The canonical fork-safe `.github/workflows/valun-gate.yml` (Wave 74, `valun gate init` default): this repository's
    composite Action pinned at fitzss/valun-open@v{version} in mode unified-gate, on pull_request_target and on
    `/gitbills vouch` and `/valun vouch` pull-request comments (W78-RT M2: the job's `if:` admits both commands, which the
    Action's runner reads as the GitBills App does). Zero checkout of pull-request code and zero Valun secrets; every value goes
    through `with:` (the Action hands each to its runner through `env:`). The gate step runs only in `repo` itself
    (W74-RT-03): in a fork both steps skip, and in any other repository the first step fails, so a workflow generated for
    the wrong repository is a red check, never a skipped job GitHub reports as Success. With vouch_file, the Action reads
    that VOUCHED.td from the default branch through the GitHub API, never the PR head. min_bond_units must be whole
    Credits (the Action's min-bond input). version is required: the pin is never guessed.

    Wave 76: action_sha (40 lowercase hex, the commit of the v{version} release tag) pins the Action by full commit SHA
    (`uses: fitzss/valun-open@<sha> # v{version}`) instead of by tag. read_only writes the read-only flavor: pull_request
    only (no issue_comment), `contents: read` and `pull-requests: read` (no write permission at all), post-comment
    'false' (the scorecard is each run's Job Summary). Without either, the output is byte for byte the Wave 74
    workflow. JavaScript's renderUnifiedGateActionWorkflow gives the same text."""
    clean_repo = _ascii_lower(_td_trim(str(repo or '')))
    if not _REPO_RE.fullmatch(clean_repo) or any(s in ('.', '..') for s in clean_repo.split('/')):
        raise GateError('invalid_repo', 'Provide repo as owner/repo.')
    clean_maintainer = _ascii_lower(_td_trim(str(maintainer or '')))
    if not _HANDLE_RE.fullmatch(clean_maintainer):
        raise GateError('invalid_field', 'Invalid maintainer handle.')
    if isinstance(min_bond_units, bool) or not isinstance(min_bond_units, int) or not 1 <= min_bond_units <= 1_000_000_000:
        raise GateError('invalid_field', 'min_bond_units must be an integer between 1 and 1000000000.')
    if min_bond_units % 1_000_000:
        raise GateError('invalid_field', 'min_bond_units must be whole Credits (a multiple of 1000000) for the Action workflow.')
    clean_origin = clean_gate_origin(origin)
    if not isinstance(version, str) or not _ACTION_VERSION_RE.fullmatch(_td_trim(version)):
        raise GateError('invalid_field', 'Provide the valun release version (X.Y.Z) the workflow pins.')
    clean_version = _td_trim(version)
    clean_vouch = None if vouch_file is None or vouch_file == '' else clean_vouch_file_path(vouch_file)
    if not isinstance(read_only, bool):
        raise GateError('invalid_field', 'readOnly must be true or false.')
    clean_sha = None
    if action_sha is not None and action_sha != '':
        clean_sha = _ascii_lower(_td_trim(action_sha)) if isinstance(action_sha, str) else ''
        if not _ACTION_SHA_RE.fullmatch(clean_sha):
            raise GateError('invalid_field', 'actionSha must be the full 40-hex commit SHA of the fitzss/valun-open release.')
    uses = f'fitzss/valun-open@{clean_sha} # v{clean_version}' if clean_sha else f'fitzss/valun-open@v{clean_version}'
    lines = ['name: Valun PR Gate', '']
    if read_only:
        pin = f'fitzss/valun-open v{clean_version} by commit SHA' if clean_sha else f'fitzss/valun-open@v{clean_version}'
        lines.extend([
            f'# Read-only pull-request gate: {pin} (mode unified-gate) on pull_request.',
            '# No write permission at all (contents: read, pull-requests: read): it posts no comment, and each run writes its',
            "# scorecard to the run's Job Summary. Zero checkout of pull-request code, zero Valun secrets: every value below",
            '# reaches the Action through `with:` and its runner through `env:`, never a shell line.',
            "# pull_request runs this file as the pull request's own merge commit has it, so a pull request can change its own",
            '# check: review every change to .github/workflows/ (a CODEOWNERS entry for it, for example).',
        ])
    elif clean_sha:
        lines.extend([
            f'# Fork-safe pull-request gate: fitzss/valun-open v{clean_version} by commit SHA (mode unified-gate) on pull_request_target and on',
            '# `/gitbills vouch` and `/valun vouch` pull-request comments. Zero checkout of pull-request code, zero Valun secrets:',
            '# every value below reaches the Action through `with:` and its runner through `env:`, never a shell line.',
        ])
    else:
        lines.extend([
            f'# Fork-safe pull-request gate: fitzss/valun-open@v{clean_version} (mode unified-gate) on pull_request_target and on',
            '# `/gitbills vouch` and `/valun vouch` pull-request comments. Zero checkout of pull-request code, zero Valun secrets:',
            '# every value below reaches the Action through `with:` and its runner through `env:`, never a shell line.',
        ])
    lines.extend([
        f'# The gate runs in {clean_repo} only: a fork skips it, and any other repository fails the first step (a skipped job',
        '# would report Success and pass a required check without gating anything).',
    ])
    if clean_vouch:
        lines.append(f'# VOUCHED.td ({clean_vouch}) is read from the default branch through the GitHub API, never from the pull request head.')
    lines.extend([f'# README badge: {gate_readme_badge_markdown(repo=clean_repo, origin=clean_origin)}', 'on:'])
    if read_only:
        lines.extend([
            '  pull_request:',
            '    types: [opened, edited, synchronize, reopened]',
            '',
            'permissions:',
            '  contents: read',
            '  pull-requests: read',
            '',
            'jobs:',
            '  valun-gate:',
            '    runs-on: ubuntu-24.04',
            '    timeout-minutes: 5',
            '    concurrency:',
            '      group: valun-gate-${{ github.event.pull_request.number }}',
            '      cancel-in-progress: true',
        ])
    else:
        lines.extend([
            '  pull_request_target:',
            '    types: [opened, edited, synchronize, reopened]',
            '  issue_comment:',
            '    types: [created]',
            '',
            'permissions:',
            '  contents: read',
            '  pull-requests: write',
            '',
            'jobs:',
            '  valun-gate:',
            "    if: github.event_name == 'pull_request_target' || (github.event.issue.pull_request && (contains(github.event.comment.body, '/valun vouch') || contains(github.event.comment.body, '/gitbills vouch')))",
            '    runs-on: ubuntu-24.04',
            '    timeout-minutes: 5',
            '    concurrency:',
            '      group: valun-gate-${{ github.event.pull_request.number || github.event.issue.number }}',
            '      cancel-in-progress: false',
        ])
    lines.extend([
        '    steps:',
        '      - name: Refuse a gate generated for another repository',
        f"        if: github.repository != '{clean_repo}' && github.event.repository.fork != true",
        '        run: |',
        f'          echo "::error::valun-gate.yml was generated for {clean_repo}; re-run \'valun gate init\' in this repository."',
        '          exit 1',
        '      - name: Valun unified PR gate (read-only)' if read_only else '      - name: Valun unified PR gate',
        f"        if: github.repository == '{clean_repo}'",
        f'        uses: {uses}',
        '        with:',
        "          mode: 'unified-gate'",
        f"          payee: '{clean_maintainer}'",
        f"          min-bond: '{min_bond_units // 1_000_000}'",
        "          policy-mode: 'advisory'",
        "          fail-on-slop: 'true'",
        "          post-comment: 'false'" if read_only else "          post-comment: 'true'",
    ])
    if clean_origin != 'https://valun.tech':
        lines.append(f"          server: '{clean_origin}'")
    if clean_vouch:
        lines.append(f"          vouch-file: '{clean_vouch}'")
    lines.extend(['          valun-identities: ${{ vars.VALUN_BOND_IDENTITIES }}', ''])
    return '\n'.join(lines)


evaluate_unified_pr_gate = evaluate_pr_gate

