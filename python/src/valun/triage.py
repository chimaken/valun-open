"""Standalone GitHub pull-request queue triage (valun-triage/1, Wave 75). Python standard library only.

triage_github_repo(repo, limit=15, token=None) reads one repository's open pull requests from the GitHub REST API, and
only from https://api.github.com (redirects refused, every read bounded and timed, a token sent nowhere else), judges
each one offline and sorts the queue for its maintainers:
  - each diff (at most 262,144 bytes; GitHub's HTTP 406 for a larger one lands in skipped_too_large) goes through the
    unified gate (valun-gate/1: Layer 1 anti-slop, the repository's VOUCHED.td from the default branch, returning
    contributors and known maintenance bots fast-tracked) and the 14-rule static security scan
    (run_deep_static_signals);
  - L2-1: GitHub reports a maintainer whose organization membership is private as CONTRIBUTOR or NONE to everyone else.
    An author who merged one of the 15 most recently closed pull requests (merged_by), or whom the default branch's
    CODEOWNERS names (@login, never a team), is read as a COLLABORATOR;
  - queue-level detectors: micro_pr_burst (three or more open pull requests from one author who is neither a maintainer
    nor a bot, opened within 24 hours, or each adding at most 12 lines) and vendor_integration_listing (an unvouched
    newcomer adding files under providers/, integrations/, vendors/, partners/, plugins/, community/, llms/, models/ or
    adapters/, or titling the change as a provider or integration);
  - buckets: attention_required, ready_for_review, batch_triage_bursts_and_vendors and newcomers_awaiting_vouch.
Nothing is written, posted or kept. JavaScript's triageGithubRepo (js/src/triage.js) gives the same result for the same
GitHub answers, byte for byte once written as JSON; format_triage_terminal and format_triage_markdown render it, every
title, login and path sanitized (terminal CSI/OSC sequences stripped, hidden and bidi characters shown as [U+XXXX],
Markdown escaped so a pasted report renders no HTML and mentions nobody).
"""
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from .gate import evaluate_pr_gate, lookup_vouched_td, parse_vouched_td
from .security_scan import _js_slice, _utf16_view, run_deep_static_signals
from .slop_gate import parse_unified_diff

TRIAGE_PROTOCOL = 'valun-triage/1'
TRIAGE_GITHUB_API = 'https://api.github.com'
TRIAGE_DEFAULT_LIMIT = 15
TRIAGE_MAX_LIMIT = 50
TRIAGE_MCP_MAX_LIMIT = 20
TRIAGE_MAX_DIFF_BYTES = 262_144
TRIAGE_RECENT_CLOSED = 15
TRIAGE_BUCKETS = ('attention_required', 'ready_for_review', 'batch_triage_bursts_and_vendors', 'newcomers_awaiting_vouch')
VOUCHED_TD_PATHS = ('.github/VOUCHED.td', 'VOUCHED.td')
CODEOWNERS_PATHS = ('.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS')
VENDOR_DIRECTORIES = ('providers', 'integrations', 'vendors', 'partners', 'plugins', 'community', 'llms', 'models', 'adapters')

_USER_AGENT = 'valun-triage/1'
_API_VERSION = '2022-11-28'
_TIMEOUT_S = 15
_REPO_JSON_MAX = 1_048_576
_PR_JSON_MAX = 1_048_576
_LIST_BASE_MAX = 65_536
_LIST_PER_PR_MAX = 262_144
_CONTENTS_MAX = 262_144
_MAX_TITLE_UNITS = 1000
_MAX_BODY_UNITS = 16_384
_TITLE_SHOW_CODE_POINTS = 200
_SIGNALS_SHOWN = 5
_BURST_MIN = 3
_BURST_WINDOW_S = 86_400
_MICRO_MAX_ADDED = 12
_MAX_SAFE = 9007199254740991
_MAINTAINER_ASSOC = frozenset({'OWNER', 'MEMBER', 'COLLABORATOR'})
_NEWCOMER_ASSOC = frozenset({'NONE', 'FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER'})
_VENDOR_DIR_SET = frozenset(VENDOR_DIRECTORIES)
_A = re.ASCII
_OWNER_RE = re.compile(r'[A-Za-z0-9_.-]{1,39}', _A)
_NAME_RE = re.compile(r'[A-Za-z0-9_.-]{1,100}', _A)
_LOGIN_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})', _A)
_BOT_LOGIN_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\[bot\]', _A)
_ASSOC_RE = re.compile(r'[A-Z_]{1,32}', _A)
_TOKEN_RE = re.compile(r'[\x21-\x7e]{1,512}')
_ISO_RE = re.compile(r'(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z', _A)
_CODEOWNER_RE = re.compile(r'@([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))', _A)
_REPO_URL_RE = re.compile(r'https://github\.com/([^/?#]+)/([^/?#]+?)(?:\.git)?/?', _A | re.IGNORECASE)
_BRANCH_CHARS_RE = re.compile(r'[A-Za-z0-9._/-]+', _A)
_BRANCH_BAD_RE = re.compile(r'^[./-]|[./]\Z|\.\.|//|/\.|\.lock\Z')
# Run on the title's UTF-16 view, so {0,80} counts what JavaScript counts.
_VENDOR_TITLE_RE = re.compile(
    r'\b(?:add(?:s|ed|ing)?|new|introduc(?:e|es|ed|ing)|integrat(?:e|es|ed|ing)|support(?:s|ed|ing)?)\b[^\n]{0,80}?'
    r'\b(?:providers?|integrations?|plugins?|adapters?|connectors?|vendors?|partners?)\b'
    r'|^[ \t]*[a-z]+\([ \t]*(?:providers?|integrations?|plugins?|adapters?|vendors?|partners?|community|llms?|models?'
    r'|connectors?)[ \t]*\)[ \t]*!?:', _A | re.IGNORECASE)
_WS_SPLIT_RE = re.compile(r'[ \t\r]+')
# The statuses that stop a triage wherever they come from.
_FATAL = frozenset({'github_unauthorized', 'github_rate_limited', 'redirect_refused', 'network_error'})

_ERRORS = {
    'invalid_repo': 'Provide the repository as OWNER/REPO (or https://github.com/OWNER/REPO).',
    'invalid_limit': f'limit must be a whole number from 1 to {TRIAGE_MAX_LIMIT}.',
    'invalid_token': 'The GitHub token holds characters a token never has (1 to 512 printable ASCII characters, no spaces); nothing was sent.',
    'repo_not_found': 'GitHub found no such repository (or this token cannot read it).',
    'private_repo_refused': 'This repository is private: the MCP tool triages public repositories only (run valun triage yourself to read a private one).',
    'github_unauthorized': 'GitHub refused the token (HTTP 401): check GITHUB_TOKEN, GH_TOKEN or --token.',
    'github_rate_limited': 'GitHub API rate limit reached: set GITHUB_TOKEN or GH_TOKEN (or pass --token) for 5,000 requests an hour, or lower --limit.',
    'github_forbidden': 'GitHub refused the request (HTTP 403).',
    'github_fetch_failed': 'GitHub answered with an unexpected status.',
    'redirect_refused': 'GitHub answered with a redirect, which triage refuses (a renamed or transferred repository: use its current OWNER/REPO).',
    'network_error': 'GitHub could not be reached (network error or timeout).',
    'too_large': 'A GitHub answer exceeded its size limit.',
    'bad_response': 'GitHub returned an answer triage cannot read.',
}


class TriageError(Exception):
    """A triage that could not be completed: .code matches the JavaScript twin's (invalid_repo, invalid_limit,
    invalid_token, repo_not_found, private_repo_refused, github_unauthorized, github_rate_limited, github_forbidden,
    github_fetch_failed, redirect_refused, network_error, too_large, bad_response), .message its words."""

    def __init__(self, code, message=None):
        self.code = code
        self.message = _ERRORS.get(code, code) if message is None else message
        super().__init__(self.message)


def _ascii_lower(s):
    return s.lower() if s.isascii() else ''.join(c.lower() if 'A' <= c <= 'Z' else c for c in s)


def _safe_int(v):
    """Number.isSafeInteger as a JSON value reads in JavaScript: 15 and 15.0 are 15; a boolean is no number."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v if -_MAX_SAFE <= v <= _MAX_SAFE else None
    if isinstance(v, float) and v == v and v not in (float('inf'), float('-inf')) and v.is_integer() and abs(v) <= _MAX_SAFE:
        return int(v)
    return None


def _chars(*codes):
    return ''.join(map(chr, codes))


def _span(a, b):
    return chr(a) + '-' + chr(b)


# What String.prototype.trim removes (ECMAScript WhiteSpace and LineTerminator), by code point.
_JS_WS = _chars(0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F,
                0x3000, 0xFEFF)


def _is_blank(s):
    return s.strip(_JS_WS) == ''


# ---------------------------------------------------------------------------------------------------------------------
# Display text: one line, terminal-safe and Markdown-ready once escaped.
_ANSI_RE = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)')
_WS_RUN_RE = re.compile('[' + re.escape(_JS_WS) + ']+')
_HIDDEN_RE = re.compile(
    '[' + _span(0x00, 0x1F) + _span(0x7F, 0x9F) + _chars(0xAD, 0x34F, 0x61C) + _span(0x115F, 0x1160) + _span(0x17B4, 0x17B5)
    + chr(0x180E) + _span(0x200B, 0x200F) + _span(0x2028, 0x202E) + _span(0x2060, 0x206F) + _chars(0x3164, 0xFEFF, 0xFFA0)
    + _span(0xFFF9, 0xFFFB) + _span(0xE0000, 0xE007F) + _span(0xD800, 0xDFFF) + ']')
_MD_PUNCT_RE = re.compile(r'[!-/:-@\[-`{-~]')


def triage_display_text(value, max_points=_TITLE_SHOW_CODE_POINTS):
    """One line of untrusted text as triage shows it: ANSI CSI and OSC sequences become a space, every whitespace run
    one space, and each control, bidi, zero-width, filler, tag or lone surrogate code point a visible [U+XXXX] mark;
    cut to max_points code points."""
    s = '' if value is None else str(value)
    s = _ANSI_RE.sub(' ', s)
    s = _WS_RUN_RE.sub(' ', s)
    s = _HIDDEN_RE.sub(lambda m: '[U+%04X]' % ord(m.group(0)), s)
    return s.strip(' ')[:max_points]


def _md_escape(s):
    return _MD_PUNCT_RE.sub(lambda m: '\\' + m.group(0), s)


def _md_code(v):
    s = triage_display_text(v, 300).replace('`', "'").replace('|', '/')
    return '`' + (s if s else '?') + '`'


# ---------------------------------------------------------------------------------------------------------------------
# Arguments.
def _clean_repo(repo):
    s = repo.strip(' \t') if isinstance(repo, str) else ''
    url = _REPO_URL_RE.fullmatch(s)
    if url:
        s = f'{url.group(1)}/{url.group(2)}'
    parts = s.split('/')
    if (len(parts) != 2 or not _OWNER_RE.fullmatch(parts[0]) or not _NAME_RE.fullmatch(parts[1])
            or any(p in ('.', '..') for p in parts)):
        raise TriageError('invalid_repo')
    return _ascii_lower(parts[0]), _ascii_lower(parts[1])


def _clean_limit(limit, max_limit):
    if limit is None:
        return min(TRIAGE_DEFAULT_LIMIT, max_limit)
    n = _safe_int(limit)
    if n is None or n < 1 or n > max_limit:
        raise TriageError('invalid_limit', f'limit must be a whole number from 1 to {max_limit}.')
    return n


def resolve_github_token(token=None, env=None):
    """The token triage sends: token, else GITHUB_TOKEN, else GH_TOKEN, each without surrounding spaces or line breaks;
    None for none (anonymous). Raises TriageError('invalid_token') for a value no token has; it is never echoed."""
    env = os.environ if env is None else env
    for value in (token, env.get('GITHUB_TOKEN'), env.get('GH_TOKEN')):
        v = value.strip(' \t\r\n') if isinstance(value, str) else ''
        if v:
            if not _TOKEN_RE.fullmatch(v):
                raise TriageError('invalid_token')
            return v
    return None


def _safe_branch(ref):
    return (isinstance(ref, str) and 1 <= len(ref) <= 100 and _BRANCH_CHARS_RE.fullmatch(ref) is not None
            and not _BRANCH_BAD_RE.search(ref))


# ---------------------------------------------------------------------------------------------------------------------
# GitHub transport: GET https://api.github.com only, no redirects, every answer read within a byte cap and a deadline.
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            fp.close()
        except Exception:
            pass
        raise TriageError('redirect_refused')


def _default_open():
    """The transport triage uses when no opener is given: urllib with redirects refused (tests replace this function)."""
    return urllib.request.build_opener(_NoRedirect()).open


def _status_code(status, headers):
    if status == 401:
        return 'github_unauthorized'
    remaining = None
    try:
        remaining = headers.get('x-ratelimit-remaining') if headers is not None else None
    except Exception:
        remaining = None
    if status == 429 or (status == 403 and remaining == '0'):
        return 'github_rate_limited'
    if status == 403:
        return 'github_forbidden'
    if status == 404:
        return 'not_found'
    if status == 406:
        return 'not_acceptable'
    return 'github_fetch_failed'


def _read_capped(response, cap, deadline):
    chunks, size = [], 0
    while True:
        if time.monotonic() > deadline:
            raise TriageError('network_error')
        try:
            chunk = response.read(min(65536, cap + 1 - size))
        except TriageError:
            raise
        except Exception:
            raise TriageError('network_error') from None
        if not isinstance(chunk, (bytes, bytearray)):
            raise TriageError('bad_response')
        if not chunk:
            break
        chunks.append(bytes(chunk))
        size += len(chunk)
        if size > cap:
            return b''.join(chunks)[:cap], True
    return b''.join(chunks), False


def _gh_request(ctx, path, accept, read):
    url = TRIAGE_GITHUB_API + path
    headers = {'Accept': accept, 'User-Agent': _USER_AGENT, 'X-GitHub-Api-Version': _API_VERSION}
    if ctx['token']:
        headers['Authorization'] = 'Bearer ' + ctx['token']
    ctx['requests'] += 1
    req = urllib.request.Request(url, method='GET', headers=headers)
    deadline = time.monotonic() + ctx['timeout']
    response = None
    try:
        try:
            response = ctx['open'](req, timeout=ctx['timeout'])
        except urllib.error.HTTPError as e:
            status, hdrs = e.code, e.headers
            try:
                e.close()
            except Exception:
                pass
            if 300 <= status < 400:
                raise TriageError('redirect_refused') from None
            return read(None, _status_code(status, hdrs), status, deadline)
        except TriageError:
            raise
        except Exception:
            raise TriageError('network_error') from None
        status = getattr(response, 'status', None)
        if not isinstance(status, int) or isinstance(status, bool):
            raise TriageError('bad_response')
        try:
            final = response.geturl() if callable(getattr(response, 'geturl', None)) else url
        except Exception:
            final = None
        if 300 <= status < 400 or final != url:
            raise TriageError('redirect_refused')
        if status != 200:
            return read(None, _status_code(status, getattr(response, 'headers', None)), status, deadline)
        return read(response, None, 200, deadline)
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass


def _reject_constant(_name):
    raise ValueError('non-finite JSON number')


def _parse_json(data):
    try:
        return json.loads(data.decode('utf-8'), parse_constant=_reject_constant)
    except (ValueError, UnicodeError, RecursionError):
        raise TriageError('bad_response') from None


def _get_json(ctx, path, cap, not_found='github_fetch_failed'):
    def read(response, code, status, deadline):
        if response is None:
            if code == 'not_found':
                raise TriageError(not_found)
            if code in ('github_fetch_failed', 'not_acceptable'):
                raise TriageError('github_fetch_failed', f'GitHub answered HTTP {status}.')
            raise TriageError(code)
        data, over = _read_capped(response, cap, deadline)
        if over:
            raise TriageError('too_large')
        return _parse_json(data)
    return _gh_request(ctx, path, 'application/vnd.github+json', read)


_UNDEFINED = object()


def _optional(fn, *args):
    """A best-effort read (L2-1): _UNDEFINED when it fails for a reason that does not stop the triage."""
    try:
        return fn(*args)
    except TriageError as e:
        if e.code in _FATAL:
            raise
        return _UNDEFINED


def _get_default_branch_file(ctx, path):
    """A file of the default branch through the contents API (raw): its text; _UNDEFINED for 404 (try the next place);
    None for anything else that is not a file to read. 401, 429 and an exhausted rate limit stop the triage."""
    if not _safe_branch(ctx['branch']):
        return None

    def read(response, code, status, deadline):
        if response is None:
            if code in _FATAL:
                raise TriageError(code)
            return _UNDEFINED if code == 'not_found' else None
        data, over = _read_capped(response, _CONTENTS_MAX, deadline)
        if over:
            return None
        text = data.decode('utf-8', 'replace')
        return None if _is_blank(text) else text
    ref = urllib.parse.quote(ctx['branch'], safe='')
    return _gh_request(ctx, f"/repos/{ctx['owner']}/{ctx['name']}/contents/{path}?ref={ref}",
                       'application/vnd.github.raw+json', read)


def _first_default_branch_file(ctx, paths):
    for path in paths:
        text = _get_default_branch_file(ctx, path)
        if text is _UNDEFINED:
            continue
        return None if text is None else (path, text)
    return None


def _utf8_boundary(buf, cap):
    end = min(len(buf), cap)
    while end > 0 and (buf[end - 1] & 0xC0) == 0x80:
        end -= 1
    if end > 0:
        lead = buf[end - 1]
        need = 1 if lead < 0x80 else 2 if (lead & 0xE0) == 0xC0 else 3 if (lead & 0xF0) == 0xE0 else 4
        if end - 1 + need > min(len(buf), cap):
            end -= 1
    return end


def _bounded_utf8(data, cap):
    decoded = data[:_utf8_boundary(data, cap)].decode('utf-8', 'replace')
    again = decoded.encode('utf-8')
    return decoded if len(again) <= cap else again[:_utf8_boundary(again, cap)].decode('utf-8', 'replace')


def _get_diff(ctx, number):
    def read(response, code, status, deadline):
        if response is None:
            # GitHub refuses a diff past its limits (300 files or 20,000 lines): listed, never dropped.
            if code == 'not_acceptable':
                return {'skipped': True}
            if code in _FATAL:
                raise TriageError(code)
            return {'error': f'http_{status}'}
        data, over = _read_capped(response, TRIAGE_MAX_DIFF_BYTES, deadline)
        text = _bounded_utf8(data, TRIAGE_MAX_DIFF_BYTES) if over else data.decode('utf-8', 'replace')
        return {'text': text, 'bytes': len(data), 'truncated': over}
    return _gh_request(ctx, f"/repos/{ctx['owner']}/{ctx['name']}/pulls/{number}", 'application/vnd.github.diff', read)


# ---------------------------------------------------------------------------------------------------------------------
# Reading GitHub's objects.
def _login_of(user):
    login = user.get('login') if isinstance(user, dict) and isinstance(user.get('login'), str) else ''
    return login if _LOGIN_RE.fullmatch(login) or _BOT_LOGIN_RE.fullmatch(login) else None


def _iso_seconds(value):
    m = _ISO_RE.fullmatch(value) if isinstance(value, str) else None
    if not m:
        return None
    y, mo, d, h, mi, s = (int(g) for g in m.groups())
    if mo < 1 or mo > 12 or d < 1 or d > 31 or h > 23 or mi > 59 or s > 59:
        return None
    # Days from the civil date (proleptic Gregorian, UTC): the same arithmetic in both clients.
    yy = y - 1 if mo <= 2 else y
    era = yy // 400
    yoe = yy - era * 400
    doy = (153 * (mo - 3 if mo > 2 else mo + 9) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return (era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + s


def _read_open_pr(pr):
    user = pr.get('user') if isinstance(pr.get('user'), dict) else None
    login = _login_of(user)
    assoc_raw = pr.get('author_association') if isinstance(pr.get('author_association'), str) else ''
    created_at = pr.get('created_at') if _iso_seconds(pr.get('created_at')) is not None else None
    return {
        'number': _safe_int(pr.get('number')),
        'login': login,
        'loginKey': None if login is None else _ascii_lower(login),
        'isBot': (user is not None and user.get('type') == 'Bot') or (login is not None and _BOT_LOGIN_RE.fullmatch(login) is not None),
        'assoc': assoc_raw if _ASSOC_RE.fullmatch(assoc_raw) else 'NONE',
        'title': _js_slice(pr['title'], 0, _MAX_TITLE_UNITS) if isinstance(pr.get('title'), str) else '',
        'body': _js_slice(pr['body'], 0, _MAX_BODY_UNITS) if isinstance(pr.get('body'), str) else '',
        'draft': pr.get('draft') is True,
        'createdAt': created_at,
        'createdSeconds': None if created_at is None else _iso_seconds(created_at),
        'effectiveAssoc': None,
        'maintainerSource': None,
    }


def parse_codeowners_logins(text):
    """The individual owners a CODEOWNERS file names (@login; never @org/team or an e-mail address), ASCII-lowercased,
    sorted, unique. A line whose first token starts with `#` is a comment, and so is the rest of a line from such a
    token."""
    if not isinstance(text, str):
        return []
    found = set()
    for raw in text.split('\n')[:10_000]:
        tokens = [t for t in _WS_SPLIT_RE.split(raw) if t]
        if not tokens or tokens[0].startswith('#'):
            continue
        for token in tokens[1:]:
            if token.startswith('#'):
                break
            m = _CODEOWNER_RE.fullmatch(token)
            if m:
                found.add(_ascii_lower(m.group(1)))
    return sorted(found)


# ---------------------------------------------------------------------------------------------------------------------
# One pull request: the unified gate and the 14 rules.
def _new_file_paths(diff):
    try:
        return [f['newPath'] for f in parse_unified_diff(diff)['files'] if f.get('isNewFile') and isinstance(f.get('newPath'), str)]
    except Exception:
        return []


def _adds_vendor_files(paths):
    return any(any(_ascii_lower(seg) in _VENDOR_DIR_SET for seg in p.split('/')[:-1]) for p in paths)


def _signal_view(s):
    return {'rule': s['rule'], 'severity': s['severity'],
            'file': None if s['file'] is None else triage_display_text(s['file'], 300),
            'diff_line': s['diff_line'], 'remediation': s['remediation']}


def _assess_pr(ctx, pr, fetched, severities):
    base = {
        'pr_number': pr['number'],
        'pr_url': f"https://github.com/{ctx['owner']}/{ctx['name']}/pull/{pr['number']}",
        'title': triage_display_text(pr['title']),
        'author': pr['login'],
        'author_association': pr['assoc'],
        'effective_association': pr['effectiveAssoc'],
        'maintainer_source': pr['maintainerSource'],
        'author_is_bot': pr['isBot'],
        'draft': pr['draft'],
        'created_at': pr['createdAt'],
    }
    empty = _is_blank(fetched['text'])
    vouch = ctx['vouchTd']
    if empty:
        # As the server's scan answers an empty diff: Layer 1 slop (empty_or_unparseable_diff), no digest.
        ev = {'decision': 'reject_slop', 'pass': False, 'bond_action': 'forfeit_recommended', 'slop_detected': True,
              'slop_score': 80, 'slop_reasons': ['empty_or_unparseable_diff'], 'scope_reasons': [],
              'vouch_td_status': lookup_vouched_td(vouch['parsed'], pr['login'] or '') if vouch else None,
              'changed_paths': [], 'lines_added': 0, 'lines_removed': 0, 'diff_sha256': None, 'gate_sha256': None}
    else:
        kwargs = {
            'diff': fetched['text'],
            'repo': f"{ctx['owner']}/{ctx['name']}",
            'pr_number': pr['number'],
            'pr_author': pr['login'] or '',
            'author_association': pr['effectiveAssoc'],
            'author_is_bot': pr['isBot'],
            'pr_title': pr['title'],
            'pr_body': pr['body'],
            'fast_track_contributors': True,
            'fast_track_known_bots': True,
        }
        if vouch:
            kwargs['vouched_td'] = vouch['text']
            kwargs['vouch_file'] = vouch['path']
        g = evaluate_pr_gate(**kwargs)
        ev = dict(g)
        ev['vouch_td_status'] = g['vouch_td']['status'] if 'vouch_td' in g else None
    sec = run_deep_static_signals('' if empty else fetched['text'])
    severities[pr['number']] = {s['severity'] for s in sec['signals']}
    scope = list(ev['scope_reasons'])
    if fetched['truncated'] and 'truncated_diff_manual_review' not in scope:
        scope.append('truncated_diff_manual_review')
    entry = dict(base)
    entry.update({
        'bucket': None,
        'reasons': [],
        'queue_flags': [],
        'decision': ev['decision'],
        'pass': ev['pass'],
        'bond_action': ev['bond_action'],
        'slop_detected': ev['slop_detected'],
        'slop_score': ev['slop_score'],
        'slop_reasons': list(ev['slop_reasons']),
        'scope_reasons': scope,
        'vouch_td_status': ev['vouch_td_status'],
        'security': {
            'risk_grade': sec['risk_grade'],
            'risk_score': sec['risk_score'],
            'signal_count': sec['signal_count'],
            'signals': [_signal_view(s) for s in sec['signals'][:_SIGNALS_SHOWN]],
        },
        'files_changed': len(ev['changed_paths']),
        'lines_added': ev['lines_added'],
        'lines_removed': ev['lines_removed'],
        'diff_bytes': fetched['bytes'],
        'truncated_diff': fetched['truncated'],
        'diff_sha256': ev['diff_sha256'],
        'gate_sha256': ev['gate_sha256'],
    })
    return entry


def _attention_reasons(entry, severities):
    out = []
    if entry['decision'] == 'reject_slop':
        out.append('slop_detected')
    if entry['decision'] == 'reject_denounced_author':
        out.append('denounced_author')
    if 'critical' in severities:
        out.append('security_critical')
    if 'high' in severities:
        out.append('security_high')
    if entry['truncated_diff']:
        out.append('diff_truncated_manual_review')
    if entry['decision'] == 'revision_required_microtask':
        out.append('microtask_revision_required')
    if 'touches_vouch_list' in entry['scope_reasons']:
        out.append('touches_vouch_list')
    return out


# ---------------------------------------------------------------------------------------------------------------------
# The queue.
def _recognize_maintainers(ctx, prs):
    candidates = {p['loginKey'] for p in prs if p['loginKey'] is not None and not p['isBot'] and p['assoc'] not in _MAINTAINER_ASSOC}
    codeowners, mergers = set(), set()
    known = {'codeowners': codeowners, 'mergers': mergers, 'codeownersPath': None, 'mergedChecked': 0}
    if not candidates:
        return known
    found = _first_default_branch_file(ctx, CODEOWNERS_PATHS)
    if found:
        known['codeownersPath'] = found[0]
        codeowners.update(parse_codeowners_logins(found[1]))

    def unresolved():
        return any(c not in codeowners and c not in mergers for c in candidates)
    if not unresolved():
        return known
    closed = _optional(_get_json, ctx,
                       f"/repos/{ctx['owner']}/{ctx['name']}/pulls?state=closed&per_page={TRIAGE_RECENT_CLOSED}&sort=updated&direction=desc",
                       _LIST_BASE_MAX + TRIAGE_RECENT_CLOSED * _LIST_PER_PR_MAX)
    if not isinstance(closed, list):
        return known

    def note_merger(user):
        login = _login_of(user)
        if login is not None and not _BOT_LOGIN_RE.fullmatch(login) and user.get('type') != 'Bot':
            mergers.add(_ascii_lower(login))
    for item in closed[:TRIAGE_RECENT_CLOSED]:
        if not unresolved():
            break
        number = _safe_int(item.get('number')) if isinstance(item, dict) else None
        if number is None or number < 1 or not isinstance(item.get('merged_at'), str):
            continue
        known['mergedChecked'] += 1
        # A list item carries merged_by on some GitHub servers; api.github.com sends it with the pull request itself.
        if isinstance(item.get('merged_by'), dict):
            note_merger(item['merged_by'])
            continue
        full = _optional(_get_json, ctx, f"/repos/{ctx['owner']}/{ctx['name']}/pulls/{number}", _PR_JSON_MAX)
        if isinstance(full, dict) and isinstance(full.get('merged_by'), dict):
            note_merger(full['merged_by'])
    return known


def _detect_bursts(prs, entries):
    by_author = {}
    for p in prs:
        if p['loginKey'] is None or p['isBot'] or p['effectiveAssoc'] in _MAINTAINER_ASSOC:
            continue
        by_author.setdefault(p['loginKey'], []).append(p)
    bursts = []
    for key in sorted(by_author):
        group = by_author[key]
        if len(group) < _BURST_MIN:
            continue
        times = sorted(p['createdSeconds'] for p in group if p['createdSeconds'] is not None)
        within = 1 if times else 0
        i = 0
        for j in range(len(times)):
            while times[j] - times[i] > _BURST_WINDOW_S:
                i += 1
            within = max(within, j - i + 1)
        micro = sum(1 for p in group if p['number'] in entries and entries[p['number']]['lines_added'] <= _MICRO_MAX_ADDED)
        if within < _BURST_MIN and micro < _BURST_MIN:
            continue
        bursts.append({'author': group[0]['login'], 'pr_numbers': [p['number'] for p in group], 'within_24h': within,
                       'micro_prs': micro})
    return bursts


def triage_github_repo(repo, limit=None, token=None, *, opener=None, env=None, public_only=False,
                       max_limit=TRIAGE_MAX_LIMIT, timeout=_TIMEOUT_S) -> dict:
    """Triage a GitHub repository's open pull requests: {protocol: 'valun-triage/1', repo, full_name, default_branch,
    private, limit, authenticated, github_requests, summary, buckets, prs, skipped_too_large, failed, micro_pr_bursts,
    tracker_mutated: False}. limit is 1 to 50 (15 by default). token defaults to GITHUB_TOKEN, then GH_TOKEN of env
    (os.environ); without one GitHub allows 60 requests an hour, and a 15-PR triage takes up to 38. A private repository
    is read when the token can read it, unless public_only (the MCP tool) refuses it. opener(request, timeout=...) may
    supply a test transport. Raises TriageError."""
    owner, name = _clean_repo(repo)
    max_n = max_limit if _safe_int(max_limit) is not None and 1 <= max_limit <= TRIAGE_MAX_LIMIT else TRIAGE_MAX_LIMIT
    n = _clean_limit(limit, max_n)
    if opener is not None and not callable(opener):
        raise TriageError('network_error', 'opener must be callable.')
    ctx = {'owner': owner, 'name': name, 'token': resolve_github_token(token, env),
           'open': opener or _default_open(),
           'timeout': timeout if isinstance(timeout, (int, float)) and not isinstance(timeout, bool) and timeout > 0 else _TIMEOUT_S,
           'requests': 0, 'branch': None, 'vouchTd': None}

    meta = _get_json(ctx, f'/repos/{owner}/{name}', _REPO_JSON_MAX, 'repo_not_found')
    if not isinstance(meta, dict):
        raise TriageError('bad_response')
    is_private = meta.get('private') is not False
    if public_only and is_private:
        raise TriageError('private_repo_refused')
    full_parts = meta['full_name'].split('/') if isinstance(meta.get('full_name'), str) else []
    full_name = (meta['full_name'] if len(full_parts) == 2 and _OWNER_RE.fullmatch(full_parts[0])
                 and _NAME_RE.fullmatch(full_parts[1]) else None)
    ctx['branch'] = meta.get('default_branch') if _safe_branch(meta.get('default_branch')) else None

    listed = _get_json(ctx, f'/repos/{owner}/{name}/pulls?state=open&per_page={n}&sort=created&direction=desc',
                       _LIST_BASE_MAX + n * _LIST_PER_PR_MAX)
    if not isinstance(listed, list):
        raise TriageError('bad_response')
    seen, prs = set(), []
    for item in listed[:n]:
        number = _safe_int(item.get('number')) if isinstance(item, dict) else None
        if number is None or number < 1 or number in seen:
            continue
        seen.add(number)
        prs.append(_read_open_pr(item))

    known = {'codeowners': set(), 'mergers': set(), 'codeownersPath': None, 'mergedChecked': 0}
    if prs:
        found = _first_default_branch_file(ctx, VOUCHED_TD_PATHS)
        if found:
            # A list past the bounds is no list: the gate never judges an author against part of one.
            try:
                parsed = parse_vouched_td(found[1])
            except Exception:
                parsed = None
            if parsed and not parsed['truncated']:
                ctx['vouchTd'] = {'path': found[0], 'text': found[1], 'parsed': parsed}
        known = _recognize_maintainers(ctx, prs)
    recognized = 0
    for p in prs:
        p['effectiveAssoc'] = p['assoc']
        if p['loginKey'] is not None and not p['isBot'] and p['assoc'] not in _MAINTAINER_ASSOC:
            source = ('merged_by' if p['loginKey'] in known['mergers']
                      else 'codeowners' if p['loginKey'] in known['codeowners'] else None)
            if source:
                p['effectiveAssoc'] = 'COLLABORATOR'
                p['maintainerSource'] = source
                recognized += 1

    fetched = {p['number']: _get_diff(ctx, p['number']) for p in prs}

    entries, severities, skipped, failed = {}, {}, [], []
    for p in prs:
        f = fetched[p['number']]
        if f.get('skipped'):
            skipped.append({'pr_number': p['number'], 'title': triage_display_text(p['title']), 'author': p['login'],
                            'reason': 'github_diff_too_large'})
            continue
        if f.get('error'):
            failed.append({'pr_number': p['number'], 'error': f['error']})
            continue
        try:
            entries[p['number']] = _assess_pr(ctx, p, f, severities)
        except Exception as e:  # noqa: BLE001 - one pull request never stops the queue
            code = getattr(e, 'code', None)
            failed.append({'pr_number': p['number'],
                           'error': code if isinstance(code, str) and re.fullmatch(r'[a-z_]{1,40}', code) else 'evaluation_failed'})

    bursts = _detect_bursts(prs, entries)
    for b in bursts:
        for num in b['pr_numbers']:
            if num in entries:
                entries[num]['queue_flags'].append('micro_pr_burst')
    vendor_count = 0
    for p in prs:
        e = entries.get(p['number'])
        if not e or p['isBot'] or p['effectiveAssoc'] not in _NEWCOMER_ASSOC or e['vouch_td_status'] == 'vouched':
            continue
        if (_adds_vendor_files(_new_file_paths(fetched[p['number']]['text']))
                or _VENDOR_TITLE_RE.search(_utf16_view(p['title']))):
            e['queue_flags'].append('vendor_integration_listing')
            vendor_count += 1

    buckets = {b: [] for b in TRIAGE_BUCKETS}
    for p in prs:
        e = entries.get(p['number'])
        if not e:
            continue
        attention = _attention_reasons(e, severities[p['number']])
        if attention:
            e['bucket'], e['reasons'] = 'attention_required', attention
        elif e['queue_flags']:
            e['bucket'], e['reasons'] = 'batch_triage_bursts_and_vendors', list(e['queue_flags'])
        elif e['pass']:
            e['bucket'], e['reasons'] = 'ready_for_review', [e['decision']]
        else:
            e['bucket'], e['reasons'] = 'newcomers_awaiting_vouch', [e['decision']]
        buckets[e['bucket']].append(e['pr_number'])
    rows = [entries[p['number']] for p in prs if p['number'] in entries]
    vouch = ctx['vouchTd']
    return {
        'protocol': TRIAGE_PROTOCOL,
        'repo': f'{owner}/{name}',
        'full_name': full_name,
        'default_branch': ctx['branch'],
        'private': is_private,
        'limit': n,
        'authenticated': ctx['token'] is not None,
        'github_requests': ctx['requests'],
        'summary': {
            'open_prs': len(prs),
            'evaluated': len(rows),
            'skipped_too_large': len(skipped),
            'failed': len(failed),
            'attention_required': len(buckets['attention_required']),
            'ready_for_review': len(buckets['ready_for_review']),
            'batch_triage_bursts_and_vendors': len(buckets['batch_triage_bursts_and_vendors']),
            'newcomers_awaiting_vouch': len(buckets['newcomers_awaiting_vouch']),
            'slop_flagged': sum(1 for e in rows if e['slop_detected']),
            'security_flagged': sum(1 for e in rows if 'security_critical' in e['reasons'] or 'security_high' in e['reasons']),
            'micro_pr_bursts': len(bursts),
            'vendor_integration_listings': vendor_count,
            'maintainers_recognized': recognized,
            'recent_merges_checked': known['mergedChecked'],
            'codeowners_path': known['codeownersPath'],
            'vouched_td_path': vouch['path'] if vouch else None,
            'vouched_td_sha256': vouch['parsed']['list_sha256'] if vouch else None,
        },
        'buckets': buckets,
        'prs': rows,
        'skipped_too_large': skipped,
        'failed': failed,
        'micro_pr_bursts': bursts,
        'tracker_mutated': False,
    }


# ---------------------------------------------------------------------------------------------------------------------
# Reports.
_BUCKET_TITLES = {
    'attention_required': 'Attention required',
    'ready_for_review': 'Ready for review',
    'batch_triage_bursts_and_vendors': 'Batch triage: bursts and vendor listings',
    'newcomers_awaiting_vouch': 'Newcomers awaiting a vouch',
}


def _author_text(login, source):
    return 'unknown' if login is None else f"@{login}{f' ({source})' if source else ''}"


def _pad_end(s, n):
    return s if len(s) >= n else s + ' ' * (n - len(s))


def _counts_line(r):
    s = r['summary']
    return (f"{s['open_prs']} open PR(s): {s['attention_required']} attention required, {s['ready_for_review']} ready for "
            f"review, {s['batch_triage_bursts_and_vendors']} batch triage, {s['newcomers_awaiting_vouch']} newcomers "
            f"awaiting a vouch"
            + (f", {s['skipped_too_large']} too large to scan" if s['skipped_too_large'] else '')
            + (f", {s['failed']} not read" if s['failed'] else ''))


def format_triage_terminal(result) -> str:
    """The triage as a terminal table: plain text, every untrusted string sanitized (no control or escape sequence)."""
    r = result

    def t(v, max_points=300):
        return triage_display_text(v, max_points)
    s = r['summary']
    lines = [f"Valun PR queue triage: {t(r['repo'])} ({_counts_line(r)})"]
    facts = [
        f"VOUCHED.td {t(s['vouched_td_path'])} ({t(str(s['vouched_td_sha256'])[:12])})" if s['vouched_td_path'] else 'no VOUCHED.td',
        f"CODEOWNERS {t(s['codeowners_path'])}" if s['codeowners_path'] else 'no CODEOWNERS',
        f"{s['maintainers_recognized']} maintainer(s) recognized from merges or CODEOWNERS",
        f"{r['github_requests']} GitHub request(s), {'authenticated' if r['authenticated'] else 'anonymous'}",
    ]
    lines.append('  ' + ' | '.join(facts))
    by_number = {e['pr_number']: e for e in r['prs']}
    for bucket in TRIAGE_BUCKETS:
        nums = [x for x in r['buckets'].get(bucket, []) if x in by_number]
        lines += ['', f'{_BUCKET_TITLES[bucket].upper()} ({len(nums)})']
        if not nums:
            lines.append('  (none)')
            continue
        for num in nums:
            e = by_number[num]
            grade = e['security']['risk_grade'] + (f" {e['security']['risk_score']}" if e['security']['risk_score'] else '')
            lines.append(f"  #{_pad_end(str(e['pr_number']), 6)} sec {_pad_end(grade, 5)} slop {_pad_end(str(e['slop_score']), 4)}"
                         f"{_pad_end(t(_author_text(e['author'], e['maintainer_source']), 40), 28)} {t(e['title'], 70)}"
                         + (' (draft)' if e['draft'] else ''))
            lines.append('           ' + ', '.join(t(x) for x in e['reasons']))
            if bucket == 'attention_required':
                for sig in [x for x in e['security']['signals'] if x['severity'] != 'info'][:3]:
                    lines.append(f"           - {t(sig['rule'])} ({t(sig['severity'])})"
                                 + ('' if sig['file'] is None else f" {t(sig['file'])}") + f" diff line {sig['diff_line']}")
                if e['slop_reasons']:
                    lines.append('           - slop: ' + ', '.join(t(x) for x in e['slop_reasons']))
    if r['skipped_too_large']:
        lines += ['', f"TOO LARGE TO SCAN ({len(r['skipped_too_large'])}): GitHub refused the diff (over 300 files or 20,000 lines)"]
        for k in r['skipped_too_large']:
            lines.append(f"  #{_pad_end(str(k['pr_number']), 6)} {_pad_end(t(_author_text(k['author'], None), 40), 28)} {t(k['title'], 70)}")
    if r['failed']:
        lines += ['', f"NOT READ ({len(r['failed'])})"]
        for k in r['failed']:
            lines.append(f"  #{k['pr_number']} {t(k['error'])}")
    if r['micro_pr_bursts']:
        lines += ['', 'MICRO-PR BURSTS']
        for b in r['micro_pr_bursts']:
            lines.append(f"  {t(_author_text(b['author'], None))}: {len(b['pr_numbers'])} open PRs ({b['within_24h']} within 24h, "
                         f"{b['micro_prs']} of 12 lines or fewer): " + ' '.join(f'#{x}' for x in b['pr_numbers']))
    lines += ['', f"GitHub report: valun triage {t(r['repo'])} --markdown | gate every PR: npx --yes @fitzdoud/valun gate init --write"]
    return '\n'.join(lines)


def format_triage_markdown(result) -> str:
    """The triage as GitHub Markdown, ready to paste into an issue or discussion: titles escaped inside links to their own
    pull requests, logins, codes and paths in code spans, so the report renders no HTML, opens no other link and
    mentions nobody."""
    r = result
    s = r['summary']

    def link(num, title):
        return f"[#{num} {_md_escape(triage_display_text(title, 90))}](https://github.com/{r['repo']}/pull/{num})"

    def author(login, source):
        return 'unknown' if login is None else _md_code(f'@{login}') + (f' ({_md_code(source)})' if source else '')

    def ref(num):
        return f"[#{num}](https://github.com/{r['repo']}/pull/{num})"
    lines = [f"## Valun PR queue triage: {_md_code(r['repo'])}", '', f'**{_md_escape(_counts_line(r))}**', '']
    facts = [
        f"VOUCHED.td {_md_code(s['vouched_td_path'])}" if s['vouched_td_path'] else 'no VOUCHED.td',
        f"CODEOWNERS {_md_code(s['codeowners_path'])}" if s['codeowners_path'] else 'no CODEOWNERS',
        f"{s['maintainers_recognized']} maintainer(s) recognized from merges or CODEOWNERS",
        f"{s['security_flagged']} with critical or high security signals",
        f"{s['slop_flagged']} flagged as slop",
    ]
    lines.append(f"> {'; '.join(facts)}. Advisory, deterministic and offline ({_md_code(TRIAGE_PROTOCOL)}): nothing was "
                 'posted, merged or closed.')
    by_number = {e['pr_number']: e for e in r['prs']}
    for bucket in TRIAGE_BUCKETS:
        nums = [x for x in r['buckets'].get(bucket, []) if x in by_number]
        lines += ['', f'### {_BUCKET_TITLES[bucket]} ({len(nums)})', '']
        if not nums:
            lines.append('_None._')
            continue
        lines += ['| Pull request | Security | Slop | Author | Why |', '| --- | --- | --- | --- | --- |']
        for num in nums:
            e = by_number[num]
            lines.append(f"| {link(e['pr_number'], e['title'])}{' (draft)' if e['draft'] else ''} | "
                         f"{_md_code(e['security']['risk_grade'])} {e['security']['risk_score']} | {e['slop_score']} | "
                         f"{author(e['author'], e['maintainer_source'])} | {', '.join(_md_code(x) for x in e['reasons'])} |")
        if bucket == 'attention_required':
            lines.append('')
            for num in nums:
                e = by_number[num]
                notes = []
                for sig in [x for x in e['security']['signals'] if x['severity'] != 'info'][:3]:
                    where = '' if sig['file'] is None else f" in {_md_code(sig['file'])}"
                    notes.append(f"{_md_code(sig['rule'])} ({_md_code(sig['severity'])}{where}): {_md_escape(sig['remediation'])}")
                if e['slop_reasons']:
                    notes.append('slop: ' + ', '.join(_md_code(x) for x in e['slop_reasons']))
                if notes:
                    lines.append(f"- **{ref(e['pr_number'])}**: " + '; '.join(notes))
    if r['skipped_too_large']:
        lines += ['', f"### Too large to scan ({len(r['skipped_too_large'])})", '',
                  'GitHub refused these diffs (over 300 files or 20,000 lines): review them by hand.', '']
        for k in r['skipped_too_large']:
            lines.append(f"- {link(k['pr_number'], k['title'])} by {author(k['author'], None)}")
    if r['micro_pr_bursts']:
        lines += ['', '### Micro-PR bursts', '']
        for b in r['micro_pr_bursts']:
            lines.append(f"- {author(b['author'], None)}: {len(b['pr_numbers'])} open pull requests ({b['within_24h']} within "
                         f"24 hours, {b['micro_prs']} adding 12 lines or fewer): " + ', '.join(ref(x) for x in b['pr_numbers']))
    lines += ['', f"<sub>Generated by {_md_code('valun triage')} ({_md_code(TRIAGE_PROTOCOL)}). Gate every pull request: "
                  f"{_md_code('npx --yes @fitzdoud/valun gate init --write')}</sub>"]
    return '\n'.join(lines)
