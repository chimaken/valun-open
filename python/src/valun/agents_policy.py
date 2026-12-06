"""Executable AGENTS.md policy (gitbills-agents-policy/1, Wave 78): the "## Pull requests from agents" section of a
repository's AGENTS.md read as machine rules, a pull request checked against them, and the block maintainers paste.
Python standard library only; no network, no file. Reading AGENTS.md is left to cli.py and cli.js.

The server's engine (valun-app lib/pilot/gitbills-agents-policy.mjs, Wave 79) is the reference: parse_agents_md_policy,
evaluate_pr_against_agents_policy and render_agents_md_snippet give its answers byte for byte once written as JSON, for
the same file and the same facts, and JavaScript's js/src/agents_policy.js gives the same answers and texts. Text is
read as JavaScript reads it: its \\s and trim, string lengths and cuts in UTF-16 units, ASCII-only case folding in the
expressions. What the client adds: snake_case names for every fact and override, AgentsPolicyError (code and message)
where the server throws a TypeError, summarize_diff_for_agents_policy and the terminal and Markdown renderers.

parse_agents_md_policy(markdown_text, path='AGENTS.md', truncated=False) (see js/src/agents_policy.js for the whole
reading): at most 262,144 UTF-8 bytes, cut at a whole character; a leading byte order mark skipped; CRLF and a lone CR as
LF; fenced code blocks and HTML comments never apply (a linear scan, code spans are text, an unclosed <!-- hides the rest
only when it starts a line); a section under a level-2 or level-3 heading named "pull requests from agents", "agent pull
requests", "gitbills" or "gitbills policy" (lowercased, emphasis and code marks dropped, a closing colon or period
dropped); directives indented at most 3 columns, keys maybe in backticks or bold, the first valid value of a key
applying; parse_warnings [{key, value, reason, line}] (at most 50); the five prose hints over paragraphs and headings;
policy_sha256 the SHA-256 of JSON {protocol, rules}. W81 (#279): the standalone fitzss/gitbills dialect reads the same
(`- Max lines changed: 800`, `- Tests: required for code changes`, `- Preflight: run ...`): its key names, keys of several
words that name a directive or one of them, booleans that start with required or optional words, gitbills' names for
the agents and scout_vouches choices, and its preflight and vouch rules setting agents when no agents line does (see
js/src/agents_policy.js).

This file is plain ASCII.
"""
import hashlib
import json
import re
import unicodedata

AGENTS_POLICY_PROTOCOL = 'gitbills-agents-policy/1'
AGENTS_POLICY_MAX_BYTES = 262_144
AGENTS_POLICY_MAX_WARNINGS = 50
AGENTS_POLICY_MAX_VALUE_CHARS = 200
AGENTS_POLICY_WARNING_VALUE_CHARS = 80
AGENTS_POLICY_MAX_TITLE_CHARS = 1024
AGENTS_POLICY_MAX_BODY_CHARS = 65_536
AGENTS_POLICY_FILE_PATHS = ('AGENTS.md', '.github/AGENTS.md')
# A policy's path: at most 5 parts of 1 to 100 letters, digits, ., _ or - (never . or ..), joined by /.
AGENTS_POLICY_PATH_PATTERN = '^[A-Za-z0-9_.-]{1,100}(?:/[A-Za-z0-9_.-]{1,100}){0,4}$'
AGENTS_POLICY_MAX_PATH_CHARS = 504
AGENTS_POLICY_HEADINGS = ('pull requests from agents', 'agent pull requests', 'gitbills', 'gitbills policy')
AGENTS_POLICY_RULE_KEYS = ('agents', 'max_open_prs_per_author', 'max_diff_lines', 'require_linked_issue',
                           'require_disclosure', 'require_tests_for_code', 'commercial_vendor_prs', 'scout_vouches')
AGENTS_POLICY_AGENTS_VALUES = ('welcome', 'allowed_with_preflight', 'vouch_required', 'maintainers_only')
AGENTS_POLICY_VENDOR_VALUES = ('allow', 'require_vouch', 'require_bond')
AGENTS_POLICY_SCOUT_VALUES = ('allow', 'disabled')
AGENTS_POLICY_DEFAULT_RULES = {
    'agents': 'allowed_with_preflight',
    'max_open_prs_per_author': None,
    'max_diff_lines': None,
    'require_linked_issue': False,
    'require_disclosure': False,
    'require_tests_for_code': False,
    'commercial_vendor_prs': 'require_vouch',
    'scout_vouches': 'allow',
}
# The limits' ranges, inclusive.
AGENTS_POLICY_LIMITS = {'max_open_prs_per_author': (1, 20), 'max_diff_lines': (10, 10_000)}
# The words a limit takes for "no limit".
AGENTS_POLICY_NULL_WORDS = ('null', 'none', 'unlimited', '~')
AGENTS_POLICY_HINTS = ('single_open_pr', 'link_issue', 'disclose_ai', 'run_tests', 'maintainers_only_prose')
AGENTS_POLICY_SOURCES = ('default', 'prose_only', 'inferred_prose', 'explicit_section')
# The statuses, from the best to the worst.
AGENTS_POLICY_STATUSES = ('pass', 'needs_vouch', 'needs_bond', 'blocked_policy')
AGENTS_POLICY_WARNING_REASONS = ('unknown_key', 'empty_value', 'invalid_choice', 'not_a_boolean', 'not_an_integer',
                                 'out_of_range', 'duplicate_key', 'value_too_long', 'indented_too_deep', 'too_many_warnings')
AGENTS_POLICY_MAINTAINER_ASSOCIATIONS = ('OWNER', 'MEMBER', 'COLLABORATOR')
# Each violation: the rule it comes from, its severity, the status it gives, and its fixed words (the server's).
AGENTS_POLICY_VIOLATIONS = {
    'agents_maintainers_only': {'rule': 'agents', 'severity': 'high', 'status': 'blocked_policy',
                                'message': 'The repository takes pull requests from agents only with a maintainer vouch.'},
    'vouch_required_by_policy': {'rule': 'agents', 'severity': 'medium', 'status': 'needs_vouch',
                                 'message': 'The repository holds pull requests from agents for a maintainer vouch, or a scout '
                                            'vouch where its policy allows them.'},
    'max_open_prs_exceeded': {'rule': 'max_open_prs_per_author', 'severity': 'high', 'status': 'blocked_policy',
                              'message': 'The author has more open pull requests here than the repository allows at once.'},
    'max_diff_lines_exceeded': {'rule': 'max_diff_lines', 'severity': 'medium', 'status': 'needs_vouch',
                                'message': 'The diff has more changed lines than the repository takes without a maintainer '
                                           'vouch.'},
    'missing_linked_issue': {'rule': 'require_linked_issue', 'severity': 'high', 'status': 'blocked_policy',
                             'message': 'The repository asks every pull request to name an issue (#123, owner/repo#123, GH-123 '
                                        'or an issue URL).'},
    'missing_agent_disclosure': {'rule': 'require_disclosure', 'severity': 'medium', 'status': 'needs_vouch',
                                 'message': 'The repository asks bot accounts to say the work is agent work (AI-assisted, '
                                            'agent-authored, a Co-authored-by trailer, a GitBills PR receipt link or a '
                                            'preflight).'},
    'missing_tests_for_code': {'rule': 'require_tests_for_code', 'severity': 'medium', 'status': 'needs_vouch',
                               'message': 'The repository asks for test changes with every code change.'},
    'vendor_pr_requires_bond': {'rule': 'commercial_vendor_prs', 'severity': 'high', 'status': 'needs_bond',
                                'message': 'The repository asks a commercial vendor for a review bond.'},
    'vendor_pr_requires_vouch': {'rule': 'commercial_vendor_prs', 'severity': 'medium', 'status': 'needs_vouch',
                                 'message': 'The repository asks a commercial vendor for a maintainer vouch or a review bond.'},
}
AGENTS_POLICY_VIOLATION_CODES = tuple(AGENTS_POLICY_VIOLATIONS)
# The values render_agents_md_snippet writes when no override names them: a starter policy, not the defaults.
AGENTS_POLICY_SNIPPET_STARTER = {
    'agents': 'allowed_with_preflight',
    'max_open_prs_per_author': 2,
    'require_linked_issue': True,
    'require_disclosure': True,
    'commercial_vendor_prs': 'require_vouch',
}
AGENTS_POLICY_SNIPPET_HEADING = '## Pull requests from agents'
_MAX_SAFE_INTEGER = 9007199254740991


class AgentsPolicyError(ValueError):
    """Arguments the policy functions cannot read: .code (invalid_path, invalid_markdown, invalid_policy, invalid_pr,
    invalid_overrides or invalid_diff) and .message are the JavaScript twin's own."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _fail(code, message):
    raise AgentsPolicyError(code, message)


# ---------------------------------------------------------------------------------------------------------------------
# Helpers: text as JavaScript holds it.
def _chars(*codes):
    return ''.join(map(chr, codes))


def _span(a, b):
    return chr(a) + '-' + chr(b)


# What String.prototype.trim removes, and what JavaScript's \s matches (ECMAScript WhiteSpace and LineTerminator).
_JS_WS = _chars(0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F,
                0x3000, 0xFEFF)
_S = '[' + re.escape(_JS_WS) + ']'
_AI = re.ASCII | re.IGNORECASE
_ASCII_LOWER = {c: c + 32 for c in range(65, 91)}
_BOOLEAN_KEYS = ('require_linked_issue', 'require_disclosure', 'require_tests_for_code')
_CHOICES = {
    'agents': AGENTS_POLICY_AGENTS_VALUES,
    'commercial_vendor_prs': AGENTS_POLICY_VENDOR_VALUES,
    'scout_vouches': AGENTS_POLICY_SCOUT_VALUES,
}
_STATUS_RANK = {'pass': 0, 'needs_vouch': 1, 'needs_bond': 2, 'blocked_policy': 3}
_HEX64_RE = re.compile(r'[0-9a-f]{64}')
# W81 (#279), as the server reads it: the standalone fitzss/gitbills CLI and Action (src/policy.js KEYS, v0.1.1) write the
# same rules under other names. Each name, as _directive_of writes a key, is read as the directive it sets; preflight and
# vouch are gitbills' own rules, which set agents here; None marks a rule only gitbills enforces (files changed, protected
# paths, dependencies): read without a warning, never a rule here.
_DIALECT_KEYS = {
    'agent_prs': 'agents', 'ai_prs': 'agents', 'max_open_prs': 'max_open_prs_per_author',
    'max_lines_changed': 'max_diff_lines', 'max_changed_lines': 'max_diff_lines', 'max_lines': 'max_diff_lines',
    'tests': 'require_tests_for_code', 'tests_required': 'require_tests_for_code', 'require_tests': 'require_tests_for_code',
    'issue_link': 'require_linked_issue', 'linked_issue': 'require_linked_issue',
    'ai_disclosure': 'require_disclosure', 'disclose_ai': 'require_disclosure', 'disclosure': 'require_disclosure',
    'vendor_prs': 'commercial_vendor_prs',
    'preflight': 'preflight', 'vouch': 'vouch', 'first_time_contributors': 'vouch',
    'max_files_changed': None, 'max_changed_files': None, 'max_files': None, 'protected_paths': None, 'forbidden_paths': None,
    'do_not_touch': None, 'dependencies': None, 'new_dependencies': None, 'runtime_dependencies': None,
}
_NO_DIRECTIVE = object()
# The choices gitbills names otherwise (its agents allowed and vouched_only, its scout_vouches maintainers_only).
_CHOICE_ALIASES = {
    'agents': {'allowed': 'welcome', 'vouched_only': 'vouch_required'},
    'scout_vouches': {'maintainers_only': 'disabled'},
}
# A boolean is true when its value starts with one of these words and false when it starts with the others; gitbills'
# preflight is expected unless the value starts with a negative word, and its vouch is required when one of its required
# words appears and no negative word leads. ASCII case folding and an ASCII \b, as JavaScript reads /.../i.
_TRUE_WORDS_RE = re.compile(r'(?:required|must|always|yes|true)\b', _AI)
_NEGATIVE_WORDS_RE = re.compile(r'(?:optional|not[ \t]+required|no|never|off|false)\b', _AI)
_REQUIRED_WORD_RE = re.compile(r'\b(?:required|require|must|yes|always|on|true)\b', _AI)
_KEY_SEP_RE = re.compile(r'[ \t]+|-')


def _ascii_lower(s):
    return s.translate(_ASCII_LOWER)


def _code(s, i):
    """s.charCodeAt(i) for the ASCII tests here: the code point, or -1 past either end."""
    return ord(s[i]) if 0 <= i < len(s) else -1


def _blank(c):
    return c == 32 or c == 9


def _letter(c):
    return 65 <= c <= 90 or 97 <= c <= 122


def _key_char(c):
    return _letter(c) or 48 <= c <= 57 or c == 95 or c == 45


def _js_trim(s):
    return s.strip(_JS_WS)


def _utf16_len(s):
    return len(s) if s.isascii() else len(s.encode('utf-16-le', 'surrogatepass')) // 2


def _js_slice(s, start, end):
    """s.slice(start, end) as JavaScript cuts a string: by UTF-16 units (a cut pair leaves a lone surrogate)."""
    if s.isascii():
        return s[start:end]
    return s.encode('utf-16-le', 'surrogatepass')[2 * start:2 * end].decode('utf-16-le', 'surrogatepass')


def _safe_int(v):
    """Number.isSafeInteger as a JSON value reads in JavaScript: 15 and 15.0 are 15; a boolean is no number."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v if -_MAX_SAFE_INTEGER <= v <= _MAX_SAFE_INTEGER else None
    if isinstance(v, float) and v == v and v not in (float('inf'), float('-inf')) and v.is_integer() \
            and abs(v) <= _MAX_SAFE_INTEGER:
        return int(v)
    return None


def _camel(snake):
    return re.sub(r'_([a-z])', lambda m: m.group(1).upper(), snake)


def _js_re(pattern, flags=_AI):
    """A JavaScript expression in Python: \\s as JavaScript's, \\b on ASCII word characters, ASCII case folding."""
    return re.compile(pattern.replace(r'\s', _S), flags)


# Display text, as valun triage writes it: ANSI CSI and OSC sequences become a space, every whitespace run one space, and
# each control, bidi, zero-width, filler or tag code point a visible [U+XXXX] mark; cut to max_points code points.
_ANSI_RE = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)')
_WS_RUN_RE = re.compile(_S + '+')
_HIDDEN_RE = re.compile(
    '[' + _span(0x00, 0x1F) + _span(0x7F, 0x9F) + _chars(0xAD, 0x34F, 0x61C) + _span(0x115F, 0x1160) + _span(0x17B4, 0x17B5)
    + chr(0x180E) + _span(0x200B, 0x200F) + _span(0x2028, 0x202E) + _span(0x2060, 0x206F) + _chars(0x3164, 0xFEFF, 0xFFA0)
    + _span(0xFFF9, 0xFFFB) + _span(0xE0000, 0xE007F) + _span(0xD800, 0xDFFF) + ']')


def _display_text(value, max_points):
    s = '' if value is None else str(value)
    s = _ANSI_RE.sub(' ', s)
    s = _WS_RUN_RE.sub(' ', s)
    s = _HIDDEN_RE.sub(lambda m: '[U+%04X]' % ord(m.group(0)), s)
    return s.strip(' ')[:max_points]


def _str(v):
    return v if isinstance(v, str) else ''


# ---------------------------------------------------------------------------------------------------------------------
# Rule values.
def _format_value(v):
    return 'null' if v is None else 'true' if v is True else 'false' if v is False else str(v)


_DASH_RUN_RE = re.compile('(?:' + _S + '|-)+')
_WHOLE_RE = re.compile(r'(?:0|[1-9][0-9]*)')


def _read_value(key, value):
    """A value as a line gives it (cleaned, case kept) for one directive: (True, value) or (False, reason). key is a
    directive, or a _DIALECT_KEYS target: preflight and vouch (True when the rule applies), None (any value; no rule
    here)."""
    if value == '':
        return False, 'empty_value'
    if _utf16_len(value) > AGENTS_POLICY_MAX_VALUE_CHARS:
        return False, 'value_too_long'
    if key is None:
        return True, None
    if key == 'preflight':
        return True, _NEGATIVE_WORDS_RE.match(value) is None
    if key == 'vouch':
        return True, _NEGATIVE_WORDS_RE.match(value) is None and _REQUIRED_WORD_RE.search(value) is not None
    lower = value.lower()
    if key in _CHOICES:
        written = _DASH_RUN_RE.sub('_', lower)
        choice = _CHOICE_ALIASES.get(key, {}).get(written, written)
        return (True, choice) if choice in _CHOICES[key] else (False, 'invalid_choice')
    if key in _BOOLEAN_KEYS:
        if _TRUE_WORDS_RE.match(value):
            return True, True
        if _NEGATIVE_WORDS_RE.match(value):
            return True, False
        return False, 'not_a_boolean'
    if lower in AGENTS_POLICY_NULL_WORDS:
        return True, None
    if not _WHOLE_RE.fullmatch(lower):
        return False, 'not_an_integer'
    lo, hi = AGENTS_POLICY_LIMITS[key]
    number = int(lower)
    return (True, number) if lo <= number <= hi else (False, 'out_of_range')


def _coerce_rule_value(key, value):
    """A value a caller gives in code: a string as a line would give it, a boolean, a whole number or None."""
    if isinstance(value, str):
        return _read_value(key, _js_trim(value))
    if key in _BOOLEAN_KEYS:
        return (True, value) if isinstance(value, bool) else (False, 'not_a_boolean')
    if key in AGENTS_POLICY_LIMITS:
        if value is None:
            return True, None
        n = _safe_int(value)
        if n is None:
            return False, 'not_an_integer'
        lo, hi = AGENTS_POLICY_LIMITS[key]
        return (True, n) if lo <= n <= hi else (False, 'out_of_range')
    return False, 'invalid_choice'


def _ordered_rules(rules):
    return {k: rules[k] for k in AGENTS_POLICY_RULE_KEYS}


def _policy_sha256(rules):
    text = json.dumps({'protocol': AGENTS_POLICY_PROTOCOL, 'rules': _ordered_rules(rules)}, separators=(',', ':'))
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


# ---------------------------------------------------------------------------------------------------------------------
# Reading AGENTS.md.
def _bound_utf8(text):
    """The longest prefix of whole characters within 262,144 UTF-8 bytes (a lone surrogate counts as U+FFFD's 3), and
    whether any was cut."""
    if len(text) * 4 <= AGENTS_POLICY_MAX_BYTES:
        return text, False
    data = text.encode('utf-8', 'surrogatepass')
    if len(data) <= AGENTS_POLICY_MAX_BYTES:
        return text, False
    cut = AGENTS_POLICY_MAX_BYTES
    while cut > 0 and (data[cut] & 0xC0) == 0x80:
        cut -= 1
    return data[:cut].decode('utf-8', 'surrogatepass'), True


def _opening_fence(line):
    """(char, length) of an opening code fence (at most 3 spaces in, then 3 or more backticks or tildes; a backtick
    fence's info string holds no backtick), or None."""
    n = len(line)
    i = 0
    while i < n and i < 3 and _code(line, i) == 32:
        i += 1
    c = _code(line, i)
    if c not in (96, 126):
        return None
    length = 0
    while i + length < n and _code(line, i + length) == c:
        length += 1
    if length < 3:
        return None
    if c == 96 and line.find('`', i + length) != -1:
        return None
    return c, length


def _closing_fence(line, fence):
    c, length = fence
    n = len(line)
    i = 0
    while i < n and i < 3 and _code(line, i) == 32:
        i += 1
    run = 0
    while i + run < n and _code(line, i + run) == c:
        run += 1
    if run < length:
        return False
    return all(_blank(ord(x)) for x in line[i + run:])


def _backtick_runs(line):
    """The runs of backticks in a line, [start, length] each, and for each length the indexes of its runs in order."""
    runs = []
    by_length = {}
    i = line.find('`')
    while i != -1:
        j = i + 1
        while j < len(line) and line[j] == '`':
            j += 1
        by_length.setdefault(j - i, []).append(len(runs))
        runs.append((i, j - i))
        i = line.find('`', j)
    return runs, by_length


def _closing_run(spans, t):
    """The index of the first run after run t with the same length (a code span's closing run), or -1."""
    runs, by_length = spans
    lst = by_length[runs[t][1]]
    lo, hi = 0, len(lst)
    while lo < hi:
        mid = (lo + hi) >> 1
        if lst[mid] <= t:
            lo = mid + 1
        else:
            hi = mid
    return lst[lo] if lo < len(lst) else -1


_SPACES_RE = re.compile(' *')


def _strip_comments(line, is_open, closable):
    """The part of a line outside HTML comments, and whether a comment is still open at its end (cli.js stripComments,
    step for step)."""
    out = []
    i = 0
    next_open = -2
    close_left = True
    spans = None
    t = 0
    while True:
        if is_open:
            close = line.find('-->', i) if close_left else -1
            if close == -1:
                return ''.join(out), True
            i = close + 3
            is_open = False
            continue
        if next_open != -1 and next_open < i:
            next_open = line.find('<!--', i)
        if next_open == -1:
            out.append(line[i:])
            return ''.join(out), False
        if spans is None:
            spans = _backtick_runs(line)
        runs = spans[0]
        while t < len(runs) and runs[t][0] < i:
            t += 1
        if t < len(runs) and runs[t][0] < next_open:
            closer = _closing_run(spans, t)
            end = runs[t][0] + runs[t][1] if closer == -1 else runs[closer][0] + runs[closer][1]
            out.append(line[i:end])
            i = end
            t = t + 1 if closer == -1 else closer + 1
            continue
        start = next_open
        close = line.find('-->', start + 2) if close_left else -1
        if close != -1:
            out.append(line[i:start])
            i = close + 3
            continue
        close_left = False
        starts_line = start <= 3 and _SPACES_RE.fullmatch(line[:start]) is not None
        if starts_line or closable(start + 2):
            out.append(line[i:start])
            return ''.join(out), True
        out.append(line[i:start + 4])
        i = start + 4


def _atx_heading(line):
    """(level, text) of an ATX heading (at most 3 spaces in, 1 to 6 #, then a space, a tab or the end; an optional
    closing run of # after white space is not part of its text), or None."""
    n = len(line)
    i = 0
    while i < n and i < 3 and _code(line, i) == 32:
        i += 1
    if i < n and _blank(_code(line, i)):
        return None
    level = 0
    while i < n and level < 7 and _code(line, i) == 35:
        level += 1
        i += 1
    if level == 0 or level > 6:
        return None
    if i < n and not _blank(_code(line, i)):
        return None
    end = n
    while end > i and _blank(_code(line, end - 1)):
        end -= 1
    k = end
    while k > i and _code(line, k - 1) == 35:
        k -= 1
    if k < end and (k == i or _blank(_code(line, k - 1))):
        end = k
        while end > i and _blank(_code(line, end - 1)):
            end -= 1
    start = i
    while start < end and _blank(_code(line, start)):
        start += 1
    return level, line[start:end]


def _normalize_heading(text):
    """A heading's text as AGENTS_POLICY_HEADINGS writes it: lowercase, emphasis and code marks dropped, white space as
    one space, a closing colon or period dropped. A heading over 200 characters never matches."""
    if _utf16_len(text) > 200:
        return ''
    out = []
    space = False
    for c in text.lower():
        if c in '*_`~':
            continue
        if c in _JS_WS:
            space = bool(out)
            continue
        if space:
            out.append(' ')
        space = False
        out.append(c)
    s = ''.join(out)
    while s.endswith(':') or s.endswith('.'):
        s = s[:-1].rstrip(_JS_WS)
    return s


def _only_comment_after(raw, start):
    m = start
    while m < len(raw) and _blank(_code(raw, m)):
        m += 1
    return m == len(raw) or (_code(raw, m) == 35 and m > start)


def _clean_value(raw):
    """A value as the line gives it: one pair of quotes or backticks taken off, else a # comment after white space."""
    n = len(raw)
    k = 0
    while k < n and _blank(_code(raw, k)):
        k += 1
    q = _code(raw, k)
    if q in (34, 39, 96):
        close = raw.find(raw[k], k + 1)
        if close != -1 and _only_comment_after(raw, close + 1):
            return _js_trim(raw[k + 1:close])
    end = n
    for m in range(k, n):
        if _code(raw, m) == 35 and (m == 0 or _blank(_code(raw, m - 1))):
            end = m
            break
    return _js_trim(raw[k:end])


def _directive_of(line):
    """(indent, key, value) of a directive line, or None (cli.js directiveOf, step for step)."""
    n = len(line)
    i = 0
    indent = 0
    while i < n:
        c = _code(line, i)
        if c == 32:
            indent += 1
        elif c == 9:
            indent += 4 - (indent % 4)
        else:
            break
        i += 1
    if _code(line, i) in (45, 42) and _blank(_code(line, i + 1)):
        i += 2
        while i < n and _blank(_code(line, i)):
            i += 1
    wrap = ''
    if line.startswith('**', i) or line.startswith('__', i):
        wrap = line[i:i + 2]
    elif _code(line, i) == 96:
        wrap = '`'
    i += len(wrap)
    start = i
    # The key: words (a letter, then letters, digits, _ and -) with blanks between them, 64 characters in all.
    last = i
    while True:
        if not _letter(_code(line, i)):
            return None
        last = i
        while i < n and i - start < 64 and _key_char(_code(line, i)):
            i += 1
        if i < n and _key_char(_code(line, i)):
            return None
        k = i
        while k < n and k - start < 64 and _blank(_code(line, k)):
            k += 1
        if k == i or not _letter(_code(line, k)):
            break
        i = k
    if wrap == '__' and i - last > 2 and line.startswith('__', i - 2):
        i -= 2
    key = _KEY_SEP_RE.sub('_', _ascii_lower(line[start:i]))
    # Several words (`Max lines changed`, as gitbills writes its rules) are a key only when they name a directive or a
    # _DIALECT_KEYS rule: any other is prose.
    if last > start and key not in AGENTS_POLICY_DEFAULT_RULES and key not in _DIALECT_KEYS:
        return None
    j = i
    while j < n and _blank(_code(line, j)):
        j += 1
    colon = False
    if _code(line, j) == 58:
        colon = True
        i = j + 1
    if wrap:
        if line.startswith(wrap, i):
            i += len(wrap)
        elif colon:
            whole = line[i:].rstrip(_JS_WS)
            if not whole.endswith(wrap):
                return None
            return indent, key, _clean_value(whole[:len(whole) - len(wrap)])
        else:
            return None
    if not colon:
        while i < n and _blank(_code(line, i)):
            i += 1
        if _code(line, i) != 58:
            return None
        i += 1
    return indent, key, _clean_value(line[i:])


# The prose hints (the protocol's own expressions); disclose_ai's .* taken out, as the server takes it out.
_DISCLOSE_AI_RE = _js_re(r'\bdisclose\s+(?:ai|agent|llm)\b')
_AI_NOTE_RE = _js_re(r'\bai[- ](?:generated|assisted)\b')
_DISCLOS_RE = re.compile('disclos', _AI)


def _note_then_disclose(s):
    m = _AI_NOTE_RE.search(s)
    return m is not None and _DISCLOS_RE.search(s, m.end()) is not None


_HINT_TESTS = (
    ('single_open_pr', _js_re(r'\b(?:one|1)\s+(?:open\s+)?(?:pr|pull\s+request)\s+at\s+a\s+time\b').search),
    ('link_issue', _js_re(r'\b(?:link(?:ed)?\s+(?:an?\s+)?issue|open\s+an?\s+issue\s+first|discuss\s+in\s+an?\s+issue)\b').search),
    ('disclose_ai', lambda s: _DISCLOSE_AI_RE.search(s) is not None or _note_then_disclose(s)),
    ('run_tests', _js_re(r'\brun\s+(?:the\s+)?tests?\s+before\s+(?:submitting|opening)\b').search),
    ('maintainers_only_prose', _js_re(r'\bno\s+(?:ai|llm|agent)[- ](?:generated|authored)\s+(?:prs?|pull\s+requests?|contributions?)\b').search),
)


def _shown_value(v):
    """A value as a warning shows it: no control, format or surrogate character, at most 80 code points (of its first 160
    UTF-16 units)."""
    s = _js_slice(str(v), 0, 2 * AGENTS_POLICY_WARNING_VALUE_CHARS)
    return ''.join(c for c in s if unicodedata.category(c) not in ('Cc', 'Cf', 'Cs'))[:AGENTS_POLICY_WARNING_VALUE_CHARS]


def _scan_agents_md(text):
    """One pass over the lines: fences, comments, headings, the sections' directives, and the paragraphs for hints."""
    rules = dict(AGENTS_POLICY_DEFAULT_RULES)
    explicit = set()
    hints = set()
    warnings = []
    state = {'fence': None, 'comment': False, 'section': 0, 'found': False}
    paragraph = []

    def prose(p):
        for name, test in _HINT_TESTS:
            if name not in hints and test(p):
                hints.add(name)

    def flush():
        if paragraph and len(hints) < len(_HINT_TESTS):
            prose(' '.join(paragraph))
        paragraph.clear()

    def warn(key, value, reason, line_no):
        if len(warnings) >= AGENTS_POLICY_MAX_WARNINGS:
            return
        if len(warnings) == AGENTS_POLICY_MAX_WARNINGS - 1:
            warnings.append({'key': None, 'value': None, 'reason': 'too_many_warnings', 'line': None})
        else:
            warnings.append({'key': key, 'value': _shown_value(value), 'reason': reason, 'line': line_no})

    # gitbills' preflight and vouch rules, each its first valid value: they set agents when no agents line does.
    agents_from = {}

    def directive(line, line_no):
        d = _directive_of(line)
        if d is None:
            return
        indent, key, value = d
        # The directive a line sets: its own key, or what _DIALECT_KEYS reads it as (_NO_DIRECTIVE: none).
        target = key if key in AGENTS_POLICY_DEFAULT_RULES else _DIALECT_KEYS.get(key, _NO_DIRECTIVE)
        if indent >= 4:
            if target is not _NO_DIRECTIVE:
                warn(key, value, 'indented_too_deep', line_no)
            return
        if target is _NO_DIRECTIVE:
            if '_' in key:
                warn(key, value, 'unknown_key', line_no)
            return
        ok, result = _read_value(target, value)
        if target is None:
            if not ok:
                warn(key, value, result, line_no)
            return
        if target in ('preflight', 'vouch'):
            if target in agents_from:
                if not ok or result != agents_from[target]:
                    warn(key, value, 'duplicate_key', line_no)
            elif not ok:
                warn(key, value, result, line_no)
            else:
                agents_from[target] = result
            return
        if target in explicit:
            if not ok or result != rules[target] or isinstance(result, bool) != isinstance(rules[target], bool):
                warn(key, value, 'duplicate_key', line_no)
            return
        if not ok:
            warn(key, value, result, line_no)
            return
        rules[target] = result
        explicit.add(target)

    last_close = text.rfind('-->')
    line_start = 0
    for line_no, line in enumerate(text.split('\n'), 1):
        start_here = line_start
        line_start += len(line) + 1
        if state['fence'] is not None:
            if _closing_fence(line, state['fence']):
                state['fence'] = None
            continue
        if not state['comment']:
            opened = _opening_fence(line)
            if opened is not None:
                flush()
                state['fence'] = opened
                continue
        visible = line
        if state['comment'] or '<!--' in line:
            visible, state['comment'] = _strip_comments(line, state['comment'], lambda at: last_close >= start_here + at)
        if _js_trim(visible) == '':
            flush()
            continue
        heading = _atx_heading(visible)
        if heading is not None:
            level, heading_text = heading
            flush()
            if state['section'] and level <= state['section']:
                state['section'] = 0
            if not state['section'] and level in (2, 3) and _normalize_heading(heading_text) in AGENTS_POLICY_HEADINGS:
                state['section'] = level
                state['found'] = True
            if len(hints) < len(_HINT_TESTS):
                prose(heading_text)
            continue
        if state['section']:
            directive(visible, line_no)
        paragraph.append(visible)
    flush()
    # An agents line wins. Else a required vouch holds pull requests for one, a preflight turned off welcomes them, and a
    # preflight expected (or a vouch made optional) asks for a preflight first.
    if 'agents' not in explicit and ('preflight' in agents_from or 'vouch' in agents_from):
        rules['agents'] = ('vouch_required' if agents_from.get('vouch') is True
                           else 'welcome' if agents_from.get('preflight') is False else 'allowed_with_preflight')
        explicit.add('agents')
    return rules, explicit, hints, warnings, state['found']


_POLICY_PATH_RE = re.compile(AGENTS_POLICY_PATH_PATTERN[1:-1])


def _policy_path_ok(p):
    return isinstance(p, str) and _POLICY_PATH_RE.fullmatch(p) is not None and all(s not in ('.', '..') for s in p.split('/'))


def _policy_result(present, path, source, truncated, rules, explicit, hints, warnings):
    ordered = _ordered_rules(rules)
    return {
        'protocol': AGENTS_POLICY_PROTOCOL,
        'present': present,
        'path': path,
        'source': source,
        'truncated': truncated,
        'rules': ordered,
        'explicit_keys': [k for k in AGENTS_POLICY_RULE_KEYS if k in explicit],
        'inferred_hints': [h for h in AGENTS_POLICY_HINTS if h in hints],
        'parse_warnings': warnings,
        'policy_sha256': _policy_sha256(ordered),
    }


def parse_agents_md_policy(markdown_text, *, path='AGENTS.md', truncated=False):
    """The gitbills-agents-policy/1 policy of one AGENTS.md text (see the module): {protocol, present, path, source,
    truncated, rules, explicit_keys, inferred_hints, parse_warnings, policy_sha256}. path: the file's path in the
    repository (None: AGENTS.md); truncated: True when the caller already cut the text. Raises AgentsPolicyError with
    code invalid_path or invalid_markdown."""
    path = 'AGENTS.md' if path is None else path
    if not _policy_path_ok(path):
        _fail('invalid_path', 'path must be a repository file path such as AGENTS.md or .github/AGENTS.md.')
    if markdown_text is None or markdown_text == '':
        return _policy_result(False, path, 'default', False, AGENTS_POLICY_DEFAULT_RULES, set(), set(), [])
    if not isinstance(markdown_text, str):
        _fail('invalid_markdown', 'markdownText must be the AGENTS.md text as a string, or null when there is no file.')
    text, cut = _bound_utf8(markdown_text)
    if text.startswith(chr(0xFEFF)):
        text = text[1:]
    rules, explicit, hints, warnings, found = _scan_agents_md(re.sub(r'\r\n?', '\n', text))
    source = 'explicit_section' if found else 'inferred_prose' if hints else 'prose_only'
    return _policy_result(True, path, source, truncated is True or cut, rules, explicit, hints, warnings)


# ---------------------------------------------------------------------------------------------------------------------
# Checking a pull request.
_REF_LEAD = '(?:^|[' + re.escape(_JS_WS) + r'(\[{,;:>"' + "'" + '])'
_ISSUE_REF_RE = re.compile(_REF_LEAD + r'(?:[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100})?#[1-9][0-9]{0,9}(?![0-9A-Za-z_])')
_GH_REF_RE = re.compile(_REF_LEAD + r'GH-[1-9][0-9]{0,9}(?![0-9A-Za-z_])', _AI)
_ISSUE_URL_RE = re.compile(r'https://github\.com/[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}/issues/[1-9][0-9]{0,9}(?![0-9])', _AI)
_DISCLOSURE_RE = re.compile(r'\b(?:ai[- ]assisted|agent[- ]authored|preflight)\b|\bco-authored-by:|gitbills\.com/'
                            r'[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}/pull/[0-9]+', _AI)


def _names_issue(text):
    return bool(_ISSUE_REF_RE.search(text) or _GH_REF_RE.search(text) or _ISSUE_URL_RE.search(text))


def _policy_for_evaluation(policy):
    """A policy as the evaluator reads it: each rule checked again (a value it cannot hold is its default), the hints it
    knows, and the digest of the rules it applies."""
    if policy is None:
        return _policy_for_evaluation(parse_agents_md_policy(None))
    if not isinstance(policy, dict):
        _fail('invalid_policy', 'policy must be the object parseAgentsMdPolicy returns (or null for the default policy).')
    given = policy.get('rules')
    rules = {}
    for key in AGENTS_POLICY_RULE_KEYS:
        ok, value = _coerce_rule_value(key, given[key]) if isinstance(given, dict) and key in given else (False, None)
        rules[key] = value if ok else AGENTS_POLICY_DEFAULT_RULES[key]
    hints = policy.get('inferred_hints', [])
    known = {h for h in hints if isinstance(h, str)} if isinstance(hints, list) else set()
    return {'rules': rules, 'inferred_hints': [h for h in AGENTS_POLICY_HINTS if h in known], 'policy_sha256': _policy_sha256(rules)}


def _pr_facts(pr):
    """A pull request's facts, each under its camelCase name (the server's) or its snake_case name (camelCase first): a
    fact that is missing or of another type is its default."""
    p = {} if pr is None else pr
    if not isinstance(p, dict):
        _fail('invalid_pr', 'Pass the pull request as an object of facts (camelCase or snake_case names).')

    def get(snake, fallback):
        c = _camel(snake)
        return p[c] if c in p else p.get(snake, fallback)

    def flag(k):
        return get(k, False) is True

    def count(k):
        n = _safe_int(get(k, None))
        return n if n is not None and n >= 0 else None

    def text(k, max_units):
        v = get(k, '')
        return _js_slice(v, 0, max_units) if isinstance(v, str) else ''

    assoc = get('author_association', 'NONE')
    return {
        'authorAssociation': _js_trim(assoc).upper() if isinstance(assoc, str) else 'NONE',
        'authorIsBot': flag('author_is_bot'),
        'hasMaintainerVouch': flag('has_maintainer_vouch'),
        'hasScoutAval': flag('has_scout_aval'),
        'hasReviewBond': flag('has_review_bond'),
        'hasPreflightReceipt': flag('has_preflight_receipt'),
        'openPrsByAuthor': count('open_prs_by_author'),
        'diffLines': count('diff_lines'),
        'touchesCode': flag('touches_code'),
        'touchesTests': flag('touches_tests'),
        'isVendorPr': flag('is_vendor_pr'),
        'title': text('title', AGENTS_POLICY_MAX_TITLE_CHARS),
        'body': text('body', AGENTS_POLICY_MAX_BODY_CHARS),
    }


def evaluate_pr_against_agents_policy(policy, pr=None):
    """One pull request against a policy (parse_agents_md_policy's result; None for the default policy): {protocol,
    compliant, status, exempt, violations [{code, rule, severity, status, message}], inferred_hints, policy_sha256}. pr
    facts, camelCase or snake_case: authorAssociation ('NONE'), authorIsBot, hasMaintainerVouch, hasScoutAval,
    hasReviewBond, hasPreflightReceipt (counts as a disclosure), openPrsByAuthor (this one included) and diffLines (None:
    unknown), touchesCode, touchesTests, isVendorPr, title and body. Raises AgentsPolicyError invalid_policy or
    invalid_pr for a policy or pull request that is no object."""
    p = _policy_for_evaluation(policy)
    f = _pr_facts(pr)
    if f['authorAssociation'] in AGENTS_POLICY_MAINTAINER_ASSOCIATIONS and not f['authorIsBot']:
        return {'protocol': AGENTS_POLICY_PROTOCOL, 'compliant': True, 'status': 'pass', 'exempt': 'maintainer', 'violations': [],
                'inferred_hints': list(p['inferred_hints']), 'policy_sha256': p['policy_sha256']}
    r = p['rules']
    violations = []

    def add(code):
        violations.append({'code': code, **AGENTS_POLICY_VIOLATIONS[code]})

    vouched = f['hasMaintainerVouch']
    if r['agents'] == 'maintainers_only' and not vouched:
        add('agents_maintainers_only')
    if r['agents'] == 'vouch_required' and not vouched and not (f['hasScoutAval'] and r['scout_vouches'] == 'allow'):
        add('vouch_required_by_policy')
    if (r['max_open_prs_per_author'] is not None and f['openPrsByAuthor'] is not None
            and f['openPrsByAuthor'] > r['max_open_prs_per_author'] and not vouched):
        add('max_open_prs_exceeded')
    if r['max_diff_lines'] is not None and f['diffLines'] is not None and f['diffLines'] > r['max_diff_lines'] and not vouched:
        add('max_diff_lines_exceeded')
    text = f['title'] + '\n' + f['body']
    if r['require_linked_issue'] is True and not vouched and not _names_issue(text):
        add('missing_linked_issue')
    if r['require_disclosure'] is True and f['authorIsBot'] and not f['hasPreflightReceipt'] and not _DISCLOSURE_RE.search(text):
        add('missing_agent_disclosure')
    if r['require_tests_for_code'] is True and f['touchesCode'] and not f['touchesTests'] and not vouched:
        add('missing_tests_for_code')
    if f['isVendorPr']:
        if r['commercial_vendor_prs'] == 'require_bond' and not f['hasReviewBond'] and not vouched:
            add('vendor_pr_requires_bond')
        if r['commercial_vendor_prs'] == 'require_vouch' and not vouched and not f['hasReviewBond']:
            add('vendor_pr_requires_vouch')
    status = 'pass'
    for v in violations:
        if _STATUS_RANK[v['status']] > _STATUS_RANK[status]:
            status = v['status']
    return {'protocol': AGENTS_POLICY_PROTOCOL, 'compliant': not violations, 'status': status, 'exempt': None,
            'violations': violations, 'inferred_hints': list(p['inferred_hints']), 'policy_sha256': p['policy_sha256']}


# ---------------------------------------------------------------------------------------------------------------------
# The block for AGENTS.md.
def render_agents_md_snippet(overrides=None):
    """The "## Pull requests from agents" block for AGENTS.md (no trailing newline): the heading, then "- key: value" for
    the five rules of AGENTS_POLICY_SNIPPET_STARTER and any other an override sets, in rule order (six lines without
    overrides). overrides: {key: value} (snake_case or camelCase; a value as a line gives it, or a boolean, a whole number
    or None). Raises AgentsPolicyError invalid_overrides for an unknown rule or a value it does not take."""
    o = {} if overrides is None else overrides
    if not isinstance(o, dict):
        _fail('invalid_overrides', 'Pass the overrides as an object of rule values.')
    by_name = {}
    for k in AGENTS_POLICY_RULE_KEYS:
        by_name[k] = k
        by_name[_camel(k)] = k
    values = dict(AGENTS_POLICY_SNIPPET_STARTER)
    for name in o:
        key = by_name.get(name) if isinstance(name, str) else None
        if key is None:
            _fail('invalid_overrides', f"Unknown rule: use {', '.join(AGENTS_POLICY_RULE_KEYS[:-1])} and {AGENTS_POLICY_RULE_KEYS[-1]}.")
        ok, value = _coerce_rule_value(key, o[name])
        if not ok:
            _fail('invalid_overrides', f'{key}: {value}.')
        values[key] = value
    return '\n'.join([AGENTS_POLICY_SNIPPET_HEADING] + [f'- {k}: {_format_value(values[k])}' for k in AGENTS_POLICY_RULE_KEYS
                                                         if k in values])


_HINT_SUGGESTS = {
    'single_open_pr': {'max_open_prs_per_author': 1},
    'link_issue': {'require_linked_issue': True},
    'disclose_ai': {'require_disclosure': True},
    'run_tests': {'agents': 'allowed_with_preflight'},
    'maintainers_only_prose': {'agents': 'maintainers_only'},
}


def agents_policy_overrides_from_hints(hints):
    """The rule values a policy's prose hints suggest, as overrides for render_agents_md_snippet (the server's own
    mapping)."""
    has = set(h for h in hints if isinstance(h, str)) if isinstance(hints, list) else set()
    out = {}
    for hint in ('run_tests', 'maintainers_only_prose', 'single_open_pr', 'link_issue', 'disclose_ai'):
        if hint in has:
            out.update(_HINT_SUGGESTS[hint])
    return out


# ---------------------------------------------------------------------------------------------------------------------
# What a CLI knows of a pull request from its diff.
_HUNK_RE = re.compile(r'@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@')
_TEST_DIRS = ('test', 'tests', '__tests__', 'spec', 'specs', 'testing', 'e2e')
_TEST_NAME_RE = re.compile(r'\Atest_|_test\.|\.test\.|_spec\.|\.spec\.|\Atest\.|\Atests\.|\Aconftest\.py\Z')
_CAMEL_TEST_RE = re.compile(r'[a-z0-9]Tests?\.[A-Za-z0-9]+\Z')
_CODE_EXTENSIONS = frozenset(('c', 'cc', 'cjs', 'clj', 'cljs', 'cpp', 'cs', 'cts', 'cxx', 'dart', 'erl', 'ex', 'exs', 'fs',
                              'go', 'h', 'hpp', 'hs', 'java', 'jl', 'js', 'jsx', 'kt', 'kts', 'lua', 'm', 'mjs', 'ml', 'mm',
                              'mts', 'nim', 'php', 'pl', 'pm', 'py', 'pyi', 'r', 'rb', 'rs', 'scala', 'sol', 'svelte',
                              'swift', 'ts', 'tsx', 'vue', 'zig'))


def _is_test_path(p):
    parts = p.split('/')
    if any(_ascii_lower(seg) in _TEST_DIRS for seg in parts[:-1]):
        return True
    base = parts[-1]
    return bool(_TEST_NAME_RE.search(_ascii_lower(base)) or _CAMEL_TEST_RE.search(base))


def _is_code_path(p):
    base = p[p.rfind('/') + 1:]
    dot = base.rfind('.')
    return dot > 0 and _ascii_lower(base[dot + 1:]) in _CODE_EXTENSIONS


def _header_path(raw):
    s = raw.split('\t', 1)[0]
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        s = s[1:-1]
    if s == '/dev/null':
        return None
    return re.sub(r'\A[ab]/', '', s) or None


def _hunk_count(s):
    return 1 if s is None else 10 ** 15 if len(s) > 15 else int(s)


def summarize_diff_for_agents_policy(diff):
    """{diff_lines, touches_code, touches_tests, changed_files} of a unified diff: the added and removed lines inside
    hunks (what GitHub counts as additions and deletions), and whether a changed path is a test (a test, tests, __tests__,
    spec, specs, testing or e2e folder; test_*, *_test.*, *.test.*, *_spec.*, *.spec.*, test.*, tests.*, conftest.py, or
    FooTest.ext) or code (a source extension, outside tests). Raises AgentsPolicyError invalid_diff for a non-string."""
    if not isinstance(diff, str):
        _fail('invalid_diff', 'diff must be a unified diff as a string.')
    paths = []
    seen = set()

    def add_path(p):
        if p and p not in seen:
            seen.add(p)
            paths.append(p)

    lines, in_hunk, old_rem, new_rem = 0, False, 0, 0
    rows = diff.split('\n')
    for i, row in enumerate(rows):
        line = row[:-1] if row.endswith('\r') else row
        if line.startswith('diff --git '):
            rest = line[11:]
            quoted = rest.rfind(' "b/')
            bare = rest.rfind(' b/')
            if quoted >= 0:
                p = rest[quoted + 4:]
                p = p[:-1] if p.endswith('"') else p
            else:
                p = rest[bare + 3:] if bare >= 0 else ''
            add_path(p)
            in_hunk = False
            continue
        if not in_hunk or (old_rem <= 0 and new_rem <= 0):
            if line.startswith('+++ '):
                add_path(_header_path(line[4:]))
                in_hunk = False
                continue
            if line.startswith('--- '):
                in_hunk = False
                continue
        if line.startswith('@@ '):
            m = _HUNK_RE.match(line)
            in_hunk = m is not None
            if m:
                old_rem, new_rem = _hunk_count(m.group(1)), _hunk_count(m.group(2))
            continue
        if not in_hunk:
            continue
        if line.startswith('+'):
            lines += 1
            new_rem -= 1
        elif line.startswith('-'):
            lines += 1
            old_rem -= 1
        elif line.startswith(' ') or (line == '' and i < len(rows) - 1 and (old_rem > 0 or new_rem > 0)):
            old_rem -= 1
            new_rem -= 1
        elif not line.startswith('\\'):
            in_hunk = False
    return {
        'diff_lines': lines,
        'touches_code': any(not _is_test_path(p) and _is_code_path(p) for p in paths),
        'touches_tests': any(_is_test_path(p) for p in paths),
        'changed_files': len(paths),
    }


# ---------------------------------------------------------------------------------------------------------------------
# Rendering.
_SOURCE_TEXT = {
    'default': lambda path: 'no AGENTS.md: the default rules apply',
    'explicit_section': lambda path: f'the policy section of {path}',
    'inferred_prose': lambda path: f'{path} has no policy section: the default rules apply (prose hints below)',
    'prose_only': lambda path: f'{path} has no policy section: the default rules apply',
}
_CHECK_ADVICE = {
    'blocked_policy': '  Blocked by AGENTS.md: fix each blocking violation above before you open the pull request.',
    'needs_bond': '  Under AGENTS.md this pull request needs a review bond (a commercial vendor pull request).',
    'needs_vouch': "  Under AGENTS.md this pull request needs a maintainer's vouch: fix the violations above, or ask a maintainer to vouch.",
}


def _rule_text(v):
    if v is None:
        return 'no limit'
    if isinstance(v, bool):
        return 'true' if v else 'false'
    n = _safe_int(v)
    if n is not None:
        return str(n)
    return _display_text(_str(v), 40) or '?'


def format_agents_policy_terminal(policy, evaluation=None, command='valun', brief=False):
    """A policy, and optionally its check of a pull request, as terminal lines: the source, each rule (and whether
    AGENTS.md sets it), the prose hints, ignored directives, the digest, the check and its violations. command ('valun' or
    'gitbills') names the CLI in the advice; brief (preflight's block) leaves out the rules, the digest and the advice,
    and counts the ignored directives. Every text is one line, hidden characters shown as [U+XXXX]. JavaScript's
    formatAgentsPolicyTerminal gives the same text."""
    p = policy if isinstance(policy, dict) else {}
    cmd = 'gitbills' if command == 'gitbills' else 'valun'
    brief = brief is True

    def t(v, max_points=300):
        return _display_text(_str(v), max_points)

    path = t(p.get('path'), 512) or 'AGENTS.md'
    source = p.get('source') if isinstance(p.get('source'), str) and p.get('source') in _SOURCE_TEXT else 'default'
    lines = [f"AGENTS.md policy ({t(p.get('protocol'), 40) or '?'}): {_SOURCE_TEXT[source](path)}"]
    if p.get('truncated') is True:
        lines.append(f'  Note: {path} is over {AGENTS_POLICY_MAX_BYTES} bytes: only the first {AGENTS_POLICY_MAX_BYTES} were read')
    rules = p.get('rules') if isinstance(p.get('rules'), dict) else {}
    explicit = p.get('explicit_keys') if isinstance(p.get('explicit_keys'), list) else []
    for key in () if brief else AGENTS_POLICY_RULE_KEYS:
        v = rules[key] if key in rules else AGENTS_POLICY_DEFAULT_RULES[key]
        lines.append(f'  {key}: {_rule_text(v)}' + (f' (set in {path})' if key in explicit else ''))
    raw_hints = p.get('inferred_hints') if isinstance(p.get('inferred_hints'), list) else []
    hints = [h for h in raw_hints if isinstance(h, str) and h in AGENTS_POLICY_HINTS]
    if hints:
        lines.append(f"  Prose hints (advice, never enforced): {', '.join(hints)}")
    raw_warnings = p.get('parse_warnings') if isinstance(p.get('parse_warnings'), list) else []
    warnings = [w for w in raw_warnings if isinstance(w, dict)]
    if brief and warnings:
        lines.append(f'  Ignored {len(warnings)} directive line(s): {cmd} policy lists them')
    for w in [] if brief else warnings[:AGENTS_POLICY_MAX_WARNINGS]:
        if w.get('reason') == 'too_many_warnings':
            lines.append('  Ignored: more lines than these (too_many_warnings)')
            continue
        line_no = _safe_int(w.get('line'))
        at = f' line {line_no}' if line_no is not None else ''
        value = json.dumps(t(w.get('value'), AGENTS_POLICY_WARNING_VALUE_CHARS), ensure_ascii=False)
        lines.append(f"  Ignored{at}: {t(w.get('key'), 64) or '?'}: {value} ({t(w.get('reason'), 40) or '?'})")
    digest = p.get('policy_sha256')
    if not brief and isinstance(digest, str) and _HEX64_RE.fullmatch(digest):
        lines.append(f'  Policy sha256 {digest}')
    if not brief and source != 'explicit_section':
        lines.append(f'  Add a policy: {cmd} policy --init prints a "{AGENTS_POLICY_SNIPPET_HEADING}" block for {path}'
                     if p.get('present') is True else
                     f'  Add a policy: {cmd} policy --init --write creates AGENTS.md with a "{AGENTS_POLICY_SNIPPET_HEADING}" block')
    if isinstance(evaluation, dict):
        raw_violations = evaluation.get('violations') if isinstance(evaluation.get('violations'), list) else []
        violations = [v for v in raw_violations if isinstance(v, dict)]
        status = t(evaluation.get('status'), 40) or '?'
        lines.append(f'  Pull request: {status} (a maintainer is exempt)' if evaluation.get('exempt') == 'maintainer'
                     else f'  Pull request: {status} ({len(violations)} violation(s))')
        for v in violations[:16]:
            lines.append(f"  - {t(v.get('severity'), 12) or '?'} {t(v.get('code'), 60) or '?'}: {t(v.get('message'), 300)}")
        status_value = evaluation.get('status')
        if evaluation.get('exempt') != 'maintainer' and isinstance(status_value, str) and status_value in _CHECK_ADVICE:
            lines.append(_CHECK_ADVICE[status_value])
    return '\n'.join(lines)


def _md_code(value, max_points=80):
    s = _display_text(_str(value), max_points).replace('`', "'").replace('|', '/')
    return '`' + (s or '?') + '`'


def agents_policy_markdown_line(policy, evaluation):
    """One Markdown line for a pull request description (the preflight receipt's third line): the check's status, its
    violation count, the policy's source and the first 12 characters of its digest, each value in a code span."""
    p = policy if isinstance(policy, dict) else {}
    e = evaluation if isinstance(evaluation, dict) else {}
    n = len(e['violations']) if isinstance(e.get('violations'), list) else 0
    digest = p.get('policy_sha256')
    digest = digest[:12] if isinstance(digest, str) and _HEX64_RE.fullmatch(digest) else ''
    return (f"**AGENTS.md policy:** {_md_code(e.get('status'), 40)}, {n} violation(s) ({_md_code(AGENTS_POLICY_PROTOCOL)}, "
            f"{_md_code(p.get('source'), 40)} in {_md_code(p.get('path'), 512)}, policy {_md_code(digest)})")
