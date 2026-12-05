"""Unified Fork-Safe GitHub PR Endorsement, Anti-Slop Passport, & Review-Bond Gate (`valun-gate/1`). Standard library only."""
import json
import re
import time
import urllib.parse
from ._engine_common import canonical, sha256
from .bond import evaluate_bond_gate
from .endorse import verify_endorsement_hop
from .microtask import CURATED_VALUN_MICROTASKS, detect_microtask_id, grade_microtask_submission
from .slop_gate import SLOP_GATE_PROTOCOL, evaluate_pr_slop_gate, safe_markdown_inline, clean_gate_origin

GATE_PROTOCOL = 'valun-gate/1'
_REPO_RE = re.compile(r'^[a-z0-9_.-]{1,39}/[a-z0-9_.-]{1,100}$', re.I)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}$')
_MAINTAINER_ASSOC = frozenset({'OWNER', 'MEMBER', 'COLLABORATOR'})
_CLAIM_FIX_RE = re.compile(r'\b(?:fixes|closes|resolves|bounty)\s*#?\d+\b', re.I)
_DOC_ONLY_RE = re.compile(r'\.(?:md|markdown|txt|rst)$', re.I)
_AI_ARTIFACT_LEAF = frozenset({'.gitignore', '.ds_store'})
_AI_DIR_RE = re.compile(r'^\.(?:aider|cursor|windsurf|claude)')
_SOLUTION_RE = re.compile(r'^(?:saladin_solution|[a-z0-9_-]*_solution_(?:\d+(?:\.md|\.txt)?)?$|solution(?:\.md|\.txt)?$)')

# Wave 74: mitchellh/vouch `VOUCHED.td` (Trustdown) lists, read the same way by both clients (valun-vouch-td/1).
VOUCH_TD_PROTOCOL = 'valun-vouch-td/1'
VOUCH_TD_MAX_BYTES = 262_144
VOUCH_TD_MAX_LINES = 10_000
VOUCH_FILE_MAX_CHARS = 120
_VOUCH_TD_HANDLE_RE = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?')
_VOUCH_TD_PLATFORM_RE = re.compile(r'[a-z][a-z0-9-]{0,31}')
_VOUCH_FILE_RE = re.compile(r'[A-Za-z0-9_./-]+')
# Wave 74.5 (L2-3, as the server's lib/pilot/gate-eval.mjs): the maintenance bots `fast_track_known_bots` passes on a
# clean diff. Each is a GitHub App login (`<app>[bot]`), which no person can register.
KNOWN_MAINTENANCE_BOTS = ('dependabot[bot]', 'renovate[bot]', 'github-actions[bot]', 'pre-commit-ci[bot]', 'weblate[bot]',
                          'changeset-bot[bot]', 'mergify[bot]', 'allcontributors[bot]')
_KNOWN_MAINTENANCE_BOT_SET = frozenset(KNOWN_MAINTENANCE_BOTS)
# Wave 74.5 (W74-T1): `known_ai_config_roots` bounds (the slop gate checks each introduced AI-config file against each).
_MAX_KNOWN_AI_CONFIG_ROOTS = 256
_MAX_KNOWN_AI_CONFIG_ROOT_CHARS = 256
# What a VOUCHED.td line is trimmed of, by code point (Unicode White_Space and U+FEFF, a byte-order mark): listed so that
# both clients trim exactly the same characters, which str.strip and String.prototype.trim do not.
_TD_WS = ''.join(map(chr, (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029,
                           0x202F, 0x205F, 0x3000, 0xFEFF)))
# What JavaScript's String.prototype.trim removes: the same, but for U+0085 (not ECMAScript white space).
_JS_TRIM_WS = _TD_WS.replace(chr(0x85), '')
_ASCII_LOWER = str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')
_REMOTE_URL_RE = re.compile(r'(?:https?|ssh|git|git\+ssh|ssh\+git|git\+https)://(?:[^@/?#\x00-\x20\x7f]+@)?(?:www\.|ssh\.)?'
                            r'github\.com(?::[0-9]{1,5})?/([^?#\x00-\x20\x7f]+)', re.I | re.A)
_REMOTE_SCP_RE = re.compile(r'(?:[A-Za-z0-9._-]+@)?(?:ssh\.)?github\.com:(?!//)/?([^?#\x00-\x20\x7f]+)', re.I | re.A)
_GIT_SECTION_RE = re.compile(r'\[[ \t]*([A-Za-z0-9.-]+)(?:[ \t]+"((?:[^"\\]|\\[\s\S])*)")?[ \t]*\]')
_GIT_KV_RE = re.compile(r'([A-Za-z][A-Za-z0-9-]*)[ \t]*=([\s\S]*)')
_ACTION_VERSION_RE = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?')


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


def parse_vouched_td(text, platform='github') -> dict:
    """Parse a mitchellh/vouch `VOUCHED.td` list (valun-vouch-td/1), deterministically and identically to JavaScript's
    parseVouchedTd. One entry per line: `[-][platform:]handle[ details]`; a leading `-` denounces, a missing platform is
    `github`, and lines for another platform are skipped. Blank lines and `#` comments are ignored; a malformed handle
    (not [a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])? after ASCII lowercasing) is counted in ignored_lines. A denouncement always
    overrides a vouch for the same handle, wherever it appears in the file. Bounded: past 262,144 UTF-8 bytes only the
    complete lines in the first 262,144 bytes are read, and only the first 10,000 lines (truncated: True when either
    cut). list_sha256 is the SHA-256 of the canonical {protocol, platform, vouched, denounced}: the same list in another
    order, with other comments, hashes alike."""
    if not isinstance(text, str):
        raise GateError('invalid_vouched_td', 'VOUCHED.td must be text.')
    want = _ascii_lower(_td_trim(platform)) if isinstance(platform, str) else ''
    if not _VOUCH_TD_PLATFORM_RE.fullmatch(want):
        raise GateError('invalid_platform', 'platform must be a platform name such as github.')
    # At most MAX + 1 characters are encoded: each is at least one byte, so a longer text still reads as too long, and
    # the first MAX bytes are the same bytes the whole text would give.
    data = _js_utf8(text[:VOUCH_TD_MAX_BYTES + 1] if len(text) > VOUCH_TD_MAX_BYTES else text)
    truncated = False
    if len(data) > VOUCH_TD_MAX_BYTES:
        head = data[:VOUCH_TD_MAX_BYTES]
        data = head[:head.rfind(b'\n') + 1]
        truncated = True
    lines = data.decode('utf-8').split('\n')
    if lines[-1] == '':
        lines.pop()
    if len(lines) > VOUCH_TD_MAX_LINES:
        lines = lines[:VOUCH_TD_MAX_LINES]
        truncated = True
    vouched, denounced = set(), set()
    ignored = 0
    for raw in lines:
        line = _td_trim(raw)
        if not line or line.startswith('#'):
            continue
        deny = line.startswith('-')
        rest = line[1:] if deny else line
        space = rest.find(' ')
        handle = _ascii_lower(rest[:space] if space >= 0 else rest)
        colon = handle.find(':')
        line_platform = handle[:colon] if colon >= 0 else 'github'
        user = handle[colon + 1:] if colon >= 0 else handle
        if line_platform != want or not _VOUCH_TD_HANDLE_RE.fullmatch(user):
            ignored += 1
            continue
        (denounced if deny else vouched).add(user)
    vouched -= denounced
    v, d = sorted(vouched), sorted(denounced)
    return {
        'protocol': VOUCH_TD_PROTOCOL,
        'platform': want,
        'vouched': v,
        'denounced': d,
        'vouched_count': len(v),
        'denounced_count': len(d),
        'ignored_lines': ignored,
        'truncated': truncated,
        'list_sha256': sha256(canonical({'protocol': VOUCH_TD_PROTOCOL, 'platform': want, 'vouched': v, 'denounced': d})),
    }


def lookup_vouched_td(vouch_list, login, platform='github') -> str:
    """Where `login` stands in a VOUCHED.td list: 'denounced', 'vouched' or 'unlisted' (a denouncement wins). vouch_list
    is the file's text or a parse_vouched_td result; a login that is not a GitHub handle is 'unlisted'."""
    parsed = parse_vouched_td(vouch_list, platform=platform) if isinstance(vouch_list, str) else vouch_list
    if not isinstance(parsed, dict) or not isinstance(parsed.get('vouched'), list) or not isinstance(parsed.get('denounced'), list):
        raise GateError('invalid_vouched_td', 'Provide the VOUCHED.td text or a parse_vouched_td result.')
    who = _ascii_lower(_td_trim(login)) if isinstance(login, str) else ''
    if not _VOUCH_TD_HANDLE_RE.fullmatch(who):
        return 'unlisted'

    def has(arr):
        return any(isinstance(x, str) and _ascii_lower(x) == who for x in arr)
    if has(parsed['denounced']):
        return 'denounced'
    if has(parsed['vouched']):
        return 'vouched'
    return 'unlisted'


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
    """The first `url` of `[remote "origin"]` in the text of a git config file, or None."""
    if not isinstance(text, str):
        return None
    in_origin = False
    for raw in text.split('\n')[:100_000]:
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
    known_ai_config_roots=None,
    fast_track_contributors: bool = False,
    fast_track_known_bots: bool = False,
) -> dict:
    if not isinstance(diff, str) or not diff.strip():
        raise GateError('invalid_diff', 'Provide a non-empty unified diff string.')
    if vouched_td is not None and not isinstance(vouched_td, str):
        raise GateError('invalid_vouched_td', 'vouched_td must be the text of a VOUCHED.td file.')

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

    # Wave 74: the maintainers' VOUCHED.td (the caller reads it from the default branch, never the PR head).
    login = _ascii_lower(_td_trim(pr_author)) if isinstance(pr_author, str) else ''
    vouch_td = None
    if isinstance(vouched_td, str):
        vlist = parse_vouched_td(vouched_td)
        vouch_td = {
            'protocol': VOUCH_TD_PROTOCOL,
            'status': lookup_vouched_td(vlist, login),
            'author_login': login if _VOUCH_TD_HANDLE_RE.fullmatch(login) else None,
            'list_sha256': vlist['list_sha256'],
            'vouched_count': vlist['vouched_count'],
            'denounced_count': vlist['denounced_count'],
            'ignored_lines': vlist['ignored_lines'],
            'truncated': vlist['truncated'],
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
    elif vouch_status == 'vouched' and not is_bot:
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
    lines = [
        '<!-- valun-gate -->',
        f'## Valun PR Gate: {headline}',
        '',
        f'[![Valun PR Gate]({gate_badge_url})]({scorecard_url})',
        '',
    ]
    if svg_badge_markdown:
        lines.extend([svg_badge_markdown, ''])
    lines.extend([
        f'- **Decision:** `{decision}` · **Bond action:** `{bond_action}`',
        f'- **Diff audit:** {changed_fmt} (+{grade["lines_added"]}/-{grade["lines_removed"]}, {grade["added_test_assertions"]} test assertion(s), sha256 `{grade["diff_sha256"][:16]}…`)',
    ])
    if vouch_td is not None:
        lines.append(
            f'- **VOUCHED.td:** `{vouch_td["status"]}` ({vouch_td["vouched_count"]} vouched, {vouch_td["denounced_count"]} denounced'
            f'{", truncated" if vouch_td["truncated"] else ""}; list sha256 `{vouch_td["list_sha256"][:16]}…`)'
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
            lines.append('4. **VOUCHED.td:** a maintainer adds your GitHub handle to VOUCHED.td on the default branch '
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
) -> str:
    """The canonical fork-safe `.github/workflows/valun-gate.yml` (Wave 74, `valun gate init` default): this repository's
    composite Action pinned at fitzss/valun-open@v{version} in mode unified-gate, on pull_request_target and on
    `/valun vouch` pull-request comments. Zero checkout of pull-request code and zero Valun secrets; every value goes
    through `with:` (the Action hands each to its runner through `env:`), and the job runs only in `repo` itself. With
    vouch_file, the Action reads that VOUCHED.td from the default branch through the GitHub API, never the PR head.
    min_bond_units must be whole Credits (the Action's min-bond input). version is required: the pin is never guessed."""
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
    lines = [
        'name: Valun PR Gate',
        '',
        f'# Fork-safe pull-request gate: fitzss/valun-open@v{clean_version} (mode unified-gate) on pull_request_target and on',
        '# `/valun vouch` pull-request comments. Zero checkout of pull-request code, zero Valun secrets: every value below',
        '# reaches the Action through `with:` and its runner through `env:`, never a shell line.',
    ]
    if clean_vouch:
        lines.append(f'# VOUCHED.td ({clean_vouch}) is read from the default branch through the GitHub API, never from the pull request head.')
    lines.extend([
        f'# README badge: {gate_readme_badge_markdown(repo=clean_repo, origin=clean_origin)}',
        'on:',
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
        f"    if: github.repository == '{clean_repo}' && (github.event_name == 'pull_request_target' || (github.event.issue.pull_request && contains(github.event.comment.body, '/valun vouch')))",
        '    runs-on: ubuntu-24.04',
        '    timeout-minutes: 5',
        '    concurrency:',
        '      group: valun-gate-${{ github.event.pull_request.number || github.event.issue.number }}',
        '      cancel-in-progress: false',
        '    steps:',
        '      - name: Valun unified PR gate',
        f'        uses: fitzss/valun-open@v{clean_version}',
        '        with:',
        "          mode: 'unified-gate'",
        f"          payee: '{clean_maintainer}'",
        f"          min-bond: '{min_bond_units // 1_000_000}'",
        "          policy-mode: 'advisory'",
        "          fail-on-slop: 'true'",
        "          post-comment: 'true'",
    ])
    if clean_origin != 'https://valun.tech':
        lines.append(f"          server: '{clean_origin}'")
    if clean_vouch:
        lines.append(f"          vouch-file: '{clean_vouch}'")
    lines.extend(['          valun-identities: ${{ vars.VALUN_BOND_IDENTITIES }}', ''])
    return '\n'.join(lines)


evaluate_unified_pr_gate = evaluate_pr_gate

