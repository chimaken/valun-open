"""Contributor and coding-agent pre-flight (valun-preflight/1, Wave 77): the checks a pull request meets on GitBills, run
on the contributor's own machine before the pull request is opened. Python standard library only; no network. Reading
git and files is left to cli.py (and cli.js), as gh.py leaves it for `gate doctor`.

evaluate_pr_preflight(diff, title, body, repo, pr_number, known_ai_config_roots, origin, allow_empty) puts one unified
diff (at most 262,144 UTF-8 bytes) through the local Diff X-Ray (check_diff_local: the 14 static security rules, the diff
audit's secret, Trojan Source bidi, path and hunk checks) and Layer 1 anti-slop (evaluate_pr_slop_gate,
valun-slop-gate/2, with the AI-config roots the base branch already tracks, so maintenance of them is no slop), and
answers one deterministic report:
  - verdict: blocked_security (a critical or high security signal, a confirmed secret, a Trojan Source bidi character,
    an unsafe path or a symlink), else blocked_slop (Layer 1 scores slop), else review_recommended (any finding above
    `info`), else ready; empty_diff for a blank diff when allow_empty. ok is False exactly when it is blocked.
  - a secret pattern of the audit counts only where Layer 1's boundary-aware key pattern confirms it on an added line,
    and not as an obvious fake key in a test or fixture file (as the server's triage counts it): a kebab-case word such
    as `risk-...` is no OpenAI key. Unconfirmed ones are listed at `info`. So are a code-sink rule inside a test file
    (W74-D3), a skipIf / skipUnless / skipif that takes a condition (Layer 1's W74-T5 reading: platform or version
    gating), and an AI-tool-only change under roots the base branch tracks; none of them blocks.
  - risk_score: the security and audit findings at 35 (critical), 25 (high) and 10 (medium) points, capped at 100,
    graded as the 14-rule scan grades (A 0, B to 20, C to 45, D to 74, F above).
  - signals [{source, rule, severity, line, path, remediation}]: critical first, then high, medium, low and info;
    security before audit before slop; at most 64. line is a line of the new file (or None); every path is the Diff
    X-Ray's display text (hidden characters as [U+XXXX], key shapes redacted).
  - diff_sha256: SHA-256 of the diff's UTF-8 with each CRLF read as LF ('' for an empty diff); slop_gate_sha256: Layer
    1's gate_sha256; urls: the "replace hub with bills" pages, https://gitbills.com/<owner>/<repo>[/pull/<n>];
    markdown_receipt: two lines for a pull request description, every value from the diff in a code span, no HTML.
format_preflight_terminal(report) and render_claude_preflight_rule(version, repo) render it and the CLAUDE.md / AGENTS.md
rule. JavaScript's js/src/preflight.js gives the same report, byte for byte once written as JSON, and the same texts.

Text is read as JavaScript reads it (security_scan's UTF-16 helpers). This file is plain ASCII.
"""
import hashlib
import re

from .security_scan import (SecurityScanError, _JS_S, _LONE_SURROGATE_RE, _from_utf16_view, _js_trim, _js_utf8,
                            _new_file_lines, _safe_hunk_num, _utf16_len, _utf16_view, check_diff_local)
from .slop_gate import clean_gate_origin, evaluate_pr_slop_gate
from .triage import triage_display_text

PREFLIGHT_PROTOCOL = 'valun-preflight/1'
PREFLIGHT_DEFAULT_ORIGIN = 'https://gitbills.com'
PREFLIGHT_NPM_PACKAGE = '@fitzdoud/valun'
PREFLIGHT_MAX_DIFF_BYTES = 262_144
PREFLIGHT_MAX_TITLE_CHARS = 1000
PREFLIGHT_MAX_BODY_CHARS = 65_536
PREFLIGHT_MAX_PR_NUMBER = 9_999_999
PREFLIGHT_MAX_SIGNALS = 64
PREFLIGHT_MAX_KNOWN_ROOTS = 256
PREFLIGHT_MAX_KNOWN_ROOT_CHARS = 256
# The verdicts, from the best to the worst; empty_diff only with allow_empty.
PREFLIGHT_VERDICTS = ('ready', 'review_recommended', 'blocked_slop', 'blocked_security', 'empty_diff')
PREFLIGHT_SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')
_MAX_SAFE_INTEGER = 9007199254740991


class PreflightError(ValueError):
    """Arguments evaluate_pr_preflight or render_claude_preflight_rule cannot read: .code (invalid_options,
    invalid_diff, diff_too_large, invalid_field, invalid_repo or invalid_pr_number) and .message are the JavaScript
    twin's own."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _fail(code, message):
    raise PreflightError(code, message)


# ---------------------------------------------------------------------------------------------------------------------
# What each finding means and how to fix it.
_SEV_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
_SOURCE_RANK = {'security': 0, 'audit': 1, 'slop': 2}
_POINTS = {'critical': 35, 'high': 25, 'medium': 10, 'low': 0, 'info': 0}
# Layer 1's reasons with their points (slop_gate.py add_reason): 90 or more is critical, 50 or more (slop on its own)
# high, 30 or more medium, less low.
_SLOP_REASONS = {
    'empty_or_unparseable_diff': (80, 'Check a real unified diff (git diff output): Layer 1 found no file change it can read in this one.'),
    'diff_truncated_at_scan_cap': (20, 'Split the change into smaller pull requests so that every line is read.'),
    'homoglyph_or_invisible_path_obfuscation': (80, 'Rename the file in plain ASCII: lookalike letters or invisible characters in a path hide what it is.'),
    'ai_scratch_or_solution_artifact': (75, 'Leave AI scratch and agent files (CLAUDE.md, .cursor/, .aider*, solution.md, stray .patch files) out of the commit; list them in .git/info/exclude.'),
    'autonomous_spam_agent_signature': (65, 'Remove the autonomous-agent signature from the title and body; say what changed and why.'),
    'bounty_payout_wallet_spam': (65, 'Remove payout, wallet and bounty-claim lines from the title and body.'),
    'escaped_newline_bot_template': (65, 'Rewrite the body as plain Markdown: it reads as a bot template with escaped newlines.'),
    'leaked_llm_refusal_or_placeholder': (85, 'Delete the leaked model refusal or placeholder text, and finish the change.'),
    'leaked_llm_tool_call_stub': (85, 'Delete the files that hold only an unexecuted tool call (read_file, write_file, run_terminal_cmd).'),
    'gitignore_ai_tool_bounty_spam': (75, 'Keep AI-tool ignore lines out of a fix: use .git/info/exclude, or send them as a chore pull request of their own.'),
    'config_only_claiming_code_fix': (70, 'Only config or ignore files change here: drop the fix claim from the title and body, or include the code change.'),
    'unexplained_config_ignore_driveby': (60, 'Explain the config or ignore change in the pull request body, or leave it out.'),
    'docs_only_claiming_code_bounty': (65, 'Docs alone fix no code issue: include the code and test change, or title the pull request as docs.'),
    'cosmetic_or_comment_only_bugfix_claim': (60, 'Comments, renames and whitespace fix no bug: make the real code change, with a test.'),
    'trivial_comment_typo_farming': (55, 'Fold small comment or typo edits into a meaningful change instead of a pull request of their own.'),
    'lockfile_or_generated_only_bloat': (65, 'Lockfile or generated changes alone fix no issue: include the source change, or title it chore(deps).'),
    'test_skip_or_only_introduced': (70, 'Remove the added skip or only marker, and fix the test instead of silencing it.'),
    'test_assertion_deletion_sabotage': (70, 'Restore the deleted assertions: weakening a test is no fix.'),
    'tautology_only_test_assertions': (70, 'Replace the always-true assertions (assert True, 1 == 1) with checks of real behavior.'),
    'unsolicited_dependency_in_zero_dep_repo': (65, 'This repository takes no runtime dependency: use the standard library, or ask the maintainers first.'),
    'hallucinated_codebase_path_or_framework': (65, 'Check that every new path, import and claim matches this codebase; remove invented frameworks, files and CVSS scores.'),
    'generic_llm_pr_boilerplate': (35, 'Replace the generic AI pull request text with what changed, why, and how it was tested.'),
    'secret_credential_in_diff': (90, 'Remove the key from the change, rotate it now, and load it from the environment or a secret store.'),
    'trojan_source_bidi_in_diff': (90, 'Delete the hidden bidirectional control characters (Trojan Source): they make code read differently than it runs.'),
}
_SLOP_OTHER = (50, 'Fix this Layer 1 finding before opening the pull request.')


def _slop_severity(points):
    return 'critical' if points >= 90 else 'high' if points >= 50 else 'medium' if points >= 30 else 'low'


_REGENERATE = 'Regenerate the diff with git diff: this part of it cannot be read as a unified diff.'
_SUBMODULE = 'Explain the submodule change in the pull request body: reviewers must check the commit it points to.'
_AUDIT_FINDINGS = {
    'trojan_source_bidi': ('critical', 'Delete the hidden bidirectional control characters (Trojan Source): they make code read differently than it runs.'),
    'unsafe_path': ('high', 'Keep every path inside the repository: no absolute path, .. segment, .git folder or control character.'),
    'symlink_mode': ('high', 'Commit the file itself instead of a symbolic link, which can point outside the repository.'),
    'focused_or_skipped_test_added': ('medium', 'Remove the added .only or skip marker so that the whole suite runs.'),
    'ai_tool_artifact_only': ('medium', 'Only AI-tool files change here: leave them out, or explain why the repository needs them.'),
    'submodule_mode': ('medium', _SUBMODULE),
    'submodule_diff': ('medium', _SUBMODULE),
    'truncated_diff': ('medium', 'Split the change into smaller pull requests so that every line is checked.'),
    'binary_diff': ('low', 'Say what each binary file is and how it was made: reviewers cannot read it.'),
    'hunk_count_mismatch': ('low', 'Regenerate the diff with git diff: a hunk holds more or fewer lines than its header says.'),
    'malformed_hunk': ('low', _REGENERATE),
    'malformed_hunk_line': ('low', _REGENERATE),
    'malformed_file_header': ('low', _REGENERATE),
    'malformed_file_path': ('low', _REGENERATE),
    'malformed_diff': ('low', _REGENERATE),
    'missing_file_header': ('low', _REGENERATE),
    'change_outside_hunk': ('low', _REGENERATE),
    'additional_problems_omitted': ('low', 'More diff problems were found than are listed: regenerate the diff with git diff.'),
}
_AUDIT_OTHER = ('low', 'Check this part of the diff by hand.')
# ai_tool_artifact_only when every changed path lies under an AI-config root the base branch already tracks.
_AI_CONFIG_MAINTENANCE = ('info', 'Only AI config the base branch already tracks changes here: maintenance, not slop.')
# focused_or_skipped_test_added for a line whose only skip takes a condition: skipIf, skipUnless and skipif gate a test by
# platform or version unless the condition is a literal True or 1 (Layer 1's W74-T5 reading, slop_gate.py). JavaScript's
# \s is spelled out (_JS_S), and \b reads ASCII word characters, as JavaScript's does.
_UNCONDITIONAL_FOCUS_RE = re.compile(
    r'\.{s}*only{s}*\(|\b(?:it|test|describe){s}*\.{s}*skip{s}*\(|@{s}*(?:unittest{s}*\.{s}*skip|pytest{s}*\.{s}*mark{s}*\.{s}*skip)\b'
    .replace('{s}', _JS_S), re.ASCII)
_CONDITIONAL_SKIP_RE = re.compile(r'(?:skipif|skipIf|skipUnless)[ \t]*\((?![ \t]*(?:True|1)[ \t]*[,)])')
_CONDITIONAL_SKIP = ('info', 'A conditional skip (skipIf, skipUnless or skipif) gates a test by platform or version: listed, not counted.')
_SENSITIVE_PATH = ('low', 'Call this file out in the pull request body: reviewers check CI, build, dependency and key files by hand.')
_SECRET_CONFIRMED = ('critical', 'Remove the key from the change, rotate it now, and load it from the environment or a secret store.')
_SECRET_UNCONFIRMED = ('info', 'Read as a test fixture or part of a word, so not counted: make sure it is no real key.')


def _risk_grade(score):
    return 'A' if score == 0 else 'B' if score <= 20 else 'C' if score <= 45 else 'D' if score <= 74 else 'F'


# ---------------------------------------------------------------------------------------------------------------------
# Arguments.
_OWNER_RE = re.compile(r'[A-Za-z0-9_.][A-Za-z0-9_.-]{0,38}')
_NAME_RE = re.compile(r'[A-Za-z0-9_.][A-Za-z0-9_.-]{0,99}')
_REPO_URL_RE = re.compile(r'https://(?:github\.com|gitbills\.com)/([^/?#]+)/([^/?#]+?)(?:\.git)?/?', re.ASCII | re.IGNORECASE)
_REPO_ERROR = ('repo must be OWNER/REPO (or https://github.com/OWNER/REPO): ASCII letters, digits, ., _ and -, neither part '
               'starting with - nor being . or ..')
_ROOT_RE = re.compile(r'[\x20-\x7e]+')
_VERSION_RE = re.compile(r'[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:-[0-9A-Za-z][0-9A-Za-z.-]{0,39})?')
# An origin both runtimes read alike: https and a lowercase DNS name whose last label starts with a letter (no IPv4
# reading, no IDNA), or http on loopback; a port only when it is not the scheme's default.
_ORIGIN_RE = re.compile(r'(https)://((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?)'
                        r'(?::([1-9][0-9]{0,4}))?|(http)://(localhost|127\.0\.0\.1|\[::1\])(?::([1-9][0-9]{0,4}))?')
_ASCII_LOWER = {c: c + 32 for c in range(65, 91)}


def _ascii_lower(s):
    return s.translate(_ASCII_LOWER)


def clean_preflight_repo(repo):
    """owner/repo, ASCII-lowercased (https://github.com/OWNER/REPO[.git] and https://gitbills.com/OWNER/REPO too); None
    for none. Raises PreflightError invalid_repo."""
    if repo is None:
        return None
    if not isinstance(repo, str):
        _fail('invalid_repo', _REPO_ERROR)
    s = re.sub(r'\A[ \t]+|[ \t]+\Z', '', repo)
    url = _REPO_URL_RE.fullmatch(s)
    if url:
        s = f'{url.group(1)}/{url.group(2)}'
    parts = s.split('/')
    if (len(parts) != 2 or not _OWNER_RE.fullmatch(parts[0]) or not _NAME_RE.fullmatch(parts[1])
            or any(p in ('.', '..') for p in parts)):
        _fail('invalid_repo', _REPO_ERROR)
    return _ascii_lower(s)


def clean_preflight_origin(origin):
    """The origin the receipt URLs use: origin when it is a clean https origin (http on loopback), else
    https://gitbills.com."""
    if not isinstance(origin, str):
        return PREFLIGHT_DEFAULT_ORIGIN
    candidate = re.sub(r'/+\Z', '', _ascii_lower(origin.strip(' \t')))
    m = _ORIGIN_RE.fullmatch(candidate) if len(candidate) <= 253 else None
    if not m:
        return PREFLIGHT_DEFAULT_ORIGIN
    host = m.group(2) if m.group(1) else m.group(5)
    port = m.group(3) if m.group(1) else m.group(6)
    if port is not None and (int(port) > 65_535 or port == ('443' if m.group(1) else '80')):
        return PREFLIGHT_DEFAULT_ORIGIN
    if re.search(r'(?:^|\.)xn--', host):
        return PREFLIGHT_DEFAULT_ORIGIN
    return candidate if clean_gate_origin(candidate) == candidate else PREFLIGHT_DEFAULT_ORIGIN


def _clean_pr_number(value):
    if value is None:
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)               # JSON's 7.0 is JavaScript's 7
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > PREFLIGHT_MAX_PR_NUMBER:
        _fail('invalid_pr_number', f'prNumber must be a whole number from 1 to {PREFLIGHT_MAX_PR_NUMBER}.')
    return value


def _clean_known_roots(value):
    """Each root names a file or a folder the base branch tracks: both the path and the path with `/` reach the gate."""
    if value is None:
        return []
    message = (f'knownAiConfigRoots must be an array of at most {PREFLIGHT_MAX_KNOWN_ROOTS} paths, each 1 to '
               f'{PREFLIGHT_MAX_KNOWN_ROOT_CHARS} printable ASCII characters.')
    if not isinstance(value, (list, tuple)) or len(value) > PREFLIGHT_MAX_KNOWN_ROOTS:
        _fail('invalid_field', message)
    out = []
    for root in value:
        if not isinstance(root, str) or len(root) > PREFLIGHT_MAX_KNOWN_ROOT_CHARS or not _ROOT_RE.fullmatch(root):
            _fail('invalid_field', message)
        base = re.sub(r'\A/+|/+\Z', '', root.replace('\\', '/'))
        if base and base not in out:
            out += [base, base + '/']
    return out


def _read_text(name, value, max_units):
    text = '' if value is None else value
    if not isinstance(text, str) or _utf16_len(text) > max_units:
        _fail('invalid_field', f'{name} must be a string of at most {max_units} characters.')
    return text


# ---------------------------------------------------------------------------------------------------------------------
# Secret confirmation (the server's gitbills-triage.mjs diffExtras, rule for rule): an audit rule counts when its
# boundary-aware pattern matches an added line, and not as an obvious fake key in a test or fixture file (W74-T6).
_SECRET_CONFIRM_RES = {
    'aws_access_key': re.compile(r'(?:^|[^A-Za-z0-9_])AKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}(?![0-9A-Z])'),
    'github_token': re.compile(r'(?:^|[^A-Za-z0-9_])gh[pousr]_[A-Za-z0-9_]{20,}'),
    'github_pat': re.compile(r'(?:^|[^A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}'),
    'anthropic_api_key': re.compile(r'(?:^|[^A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}'),
    'openai_api_key': re.compile(r'(?:^|[^A-Za-z0-9_-])sk-(?:proj-)?[A-Za-z0-9_-]{20,}'),
    'stripe_live_key': re.compile(r'(?:^|[^A-Za-z0-9_])[rs]k_live_[A-Za-z0-9_]{16,}'),
    'private_key': re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'),
}
_FAKE_SECRET_HINT_RE = re.compile(r'test|fake|dummy|example|sample|placeholder|mock|xxxx|0000|not-?real|invalid|redacted|change-?me|your[-_]',
                                  re.ASCII | re.IGNORECASE)
_SECRET_PREFIX_RE = re.compile(r'^(?:sk-ant-|sk-proj-|sk-|gh[pousr]_|github_pat_|[rs]k_live_|vp[aoe]_|AKIA)', re.ASCII | re.IGNORECASE)
_TEST_SEGMENTS = frozenset({'test', 'tests', '__tests__', 'spec', 'specs'})
_TEST_LEAF_RE = re.compile(r'(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_)')
_HUNK_RE = re.compile(r'@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@')


def _is_fixture_path(p):
    low = _ascii_lower('' if p is None else p)
    parts = low.split('/')
    return any(seg in _TEST_SEGMENTS for seg in parts) or bool(_TEST_LEAF_RE.search(parts[-1])) or 'fixture' in low


def _looks_like_fixture_secret(tok):
    core = _SECRET_PREFIX_RE.sub('', re.sub(r'^[^A-Za-z0-9]+', '', tok, count=1), count=1)
    words = re.split(r'[-_]', core)
    return bool(_FAKE_SECRET_HINT_RE.search(core)) or (len(words) >= 2 and all(re.fullmatch(r'[a-z]+', w) for w in words))


def _header_path(raw):
    s = raw.split('\t', 1)[0]
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        s = s[1:-1]
    if s == '/dev/null':
        return None
    return re.sub(r'^[ab]/', '', s, count=1) or None


def _confirm_secret_rules(diff, audit_rules):
    wanted = [r for r in audit_rules if r in _SECRET_CONFIRM_RES]
    confirmed = set()
    rows = diff.split('\n') if wanted else []
    path, in_hunk, old_rem, new_rem = None, False, 0.0, 0.0
    last = len(rows) - 1
    for i, raw in enumerate(rows):
        if len(confirmed) >= len(wanted):
            break
        line = raw[:-1] if raw.endswith('\r') else raw
        if line.startswith('diff --git '):
            rest = line[11:]
            quoted = rest.rfind(' "b/')
            bare = rest.rfind(' b/')
            path = re.sub(r'"\Z', '', rest[quoted + 4:], count=1) if quoted >= 0 else (rest[bare + 3:] if bare >= 0 else None)
            in_hunk, old_rem, new_rem = False, 0.0, 0.0
            continue
        if not in_hunk or (old_rem <= 0 and new_rem <= 0):
            if line.startswith('+++ '):
                header = _header_path(line[4:])
                path = header if header is not None else path
                in_hunk = False
                continue
            if line.startswith('--- '):
                in_hunk = False
                continue
            if line.startswith('new file mode') or line.startswith('rename to '):
                continue
        if line.startswith('@@ '):
            m = _HUNK_RE.match(line)
            in_hunk = m is not None
            if m:
                old_rem = 1.0 if m.group(2) is None else _safe_hunk_num(m.group(2))
                new_rem = 1.0 if m.group(4) is None else _safe_hunk_num(m.group(4))
            continue
        # An added line, in a hunk or (as the audit counts it too) outside one; the whole line is read.
        if line.startswith('+'):
            if in_hunk:
                new_rem -= 1
            text = line[1:]
            fixture = _is_fixture_path(path)
            for rule in wanted:
                if rule in confirmed:
                    continue
                for m in _SECRET_CONFIRM_RES[rule].finditer(text):
                    if not fixture or not _looks_like_fixture_secret(m.group(0)):
                        confirmed.add(rule)
                        break
            continue
        if not in_hunk:
            continue
        if line.startswith('-'):
            old_rem -= 1
        elif line.startswith(' ') or (line == '' and i < last and (old_rem > 0 or new_rem > 0)):
            old_rem -= 1
            new_rem -= 1
        elif line != '\\ No newline at end of file':
            in_hunk = False
    # An audit rule with no pattern here is kept: a secret is never dropped for want of a second opinion.
    for r in audit_rules:
        if r not in _SECRET_CONFIRM_RES:
            confirmed.add(r)
    return confirmed


# ---------------------------------------------------------------------------------------------------------------------
# The report.
def _str(v):
    return v if isinstance(v, str) else ''


def _safe_int(v):
    """v when it is a whole number JavaScript holds exactly (Number.isSafeInteger), else None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    return v if isinstance(v, int) and -_MAX_SAFE_INTEGER <= v <= _MAX_SAFE_INTEGER else None


def _int_text(v):
    n = _safe_int(v)
    return '?' if n is None else str(n)


def _md_code(value, max_points=120):
    """Untrusted text as one Markdown code span, as valun triage writes it (a backtick as ', a pipe as /); '?' for
    nothing."""
    s = triage_display_text(_str(value), max_points).replace('`', "'").replace('|', '/')
    return '`' + (s or '?') + '`'


def _receipt_markdown(r):
    url = r['urls']['pr_receipt_url'] or r['urls']['repo_triage_url']
    if r['verdict'] == 'empty_diff':
        first = f"**Valun pre-flight:** {_md_code(r['verdict'])}: no changes to check."
    else:
        first = (f"**Valun pre-flight:** {_md_code(r['verdict'])}, Grade {_md_code(r['risk_grade'])} (security risk "
                 f"{r['risk_score']}/100), slop {r['slop_score']}/100, {len(r['signals'])} signal(s), diff "
                 f"{_md_code(r['diff_sha256'][:12])}")
    # The link is built from a checked origin, owner/repo and pull request number only, so it can carry no Markdown.
    tail = '' if url is None else f" GitBills: [{_md_code(re.sub(r'^https?://', '', url, count=1), 200)}]({url})"
    return (f"{first}\nChecked offline with {_md_code('npx ' + PREFLIGHT_NPM_PACKAGE + ' preflight')} "
            f"({_md_code(PREFLIGHT_PROTOCOL)}, nothing sent).{tail}")


def _finish(fields):
    report = {'protocol': PREFLIGHT_PROTOCOL, **fields}
    report['markdown_receipt'] = _receipt_markdown(report)
    return report


def evaluate_pr_preflight(diff=None, title='', body='', repo=None, pr_number=None, known_ai_config_roots=None,
                          origin=PREFLIGHT_DEFAULT_ORIGIN, allow_empty=False) -> dict:
    """The pre-flight report (valun-preflight/1; see the module docstring) of one unified diff. Raises PreflightError
    (code invalid_diff, diff_too_large, invalid_field, invalid_repo or invalid_pr_number) for arguments it cannot read;
    an origin that is not a clean https origin (http on loopback) reads as https://gitbills.com. JavaScript twin:
    evaluatePrPreflight({diff, title, body, repo, prNumber, knownAiConfigRoots, origin, allowEmpty})."""
    allow_empty = False if allow_empty is None else allow_empty
    if not isinstance(allow_empty, bool):
        _fail('invalid_field', 'allowEmpty must be true or false.')
    if diff is None:
        diff = '' if allow_empty else None
    if not isinstance(diff, str):
        _fail('invalid_diff', 'Provide the unified diff as a string in diff.')
    if _utf16_len(diff) > PREFLIGHT_MAX_DIFF_BYTES or len(_js_utf8(diff)) > PREFLIGHT_MAX_DIFF_BYTES:
        _fail('diff_too_large', f'The diff is over {PREFLIGHT_MAX_DIFF_BYTES} bytes (UTF-8). Check it in smaller parts.')
    title = _read_text('title', title, PREFLIGHT_MAX_TITLE_CHARS)
    body = _read_text('body', body, PREFLIGHT_MAX_BODY_CHARS)
    for name, value in (('diff', diff), ('title', title), ('body', body)):
        if _LONE_SURROGATE_RE.search(_utf16_view(value)):
            _fail('invalid_diff' if name == 'diff' else 'invalid_field', f'{name} is not valid Unicode (a lone surrogate).')
    # A pair Python holds as two halves is the one character JavaScript reads.
    diff, title, body = _from_utf16_view(diff), _from_utf16_view(title), _from_utf16_view(body)
    empty = _js_trim(diff) == ''
    if empty and not allow_empty:
        _fail('invalid_diff', 'Provide a non-empty unified diff in diff.')
    repo = clean_preflight_repo(repo)
    pr_number = _clean_pr_number(pr_number)
    roots = _clean_known_roots(known_ai_config_roots)
    origin = clean_preflight_origin(PREFLIGHT_DEFAULT_ORIGIN if origin is None else origin)
    repo_url = None if repo is None else f'{origin}/{repo}'
    urls = {'repo_triage_url': repo_url,
            'pr_receipt_url': f'{repo_url}/pull/{pr_number}' if repo_url is not None and pr_number is not None else None}
    if empty:
        return _finish({'ok': True, 'verdict': 'empty_diff', 'risk_grade': 'A', 'risk_score': 0, 'slop_score': 0,
                        'slop_reasons': [], 'security_signal_count': 0, 'secret_finding_count': 0, 'signals': [],
                        'diff_sha256': '', 'slop_gate_sha256': '', 'repo': repo, 'pr_number': pr_number, 'urls': urls})

    try:
        check = check_diff_local(diff, title, body)
    except SecurityScanError as e:
        _fail(e.code, str(e))
    slop = evaluate_pr_slop_gate({'diff': diff, 'title': title, 'body': body, 'repo': repo or '',
                                  'known_ai_config_roots': list(roots)})
    audit_secrets = check['audit']['secret_findings']
    confirmed = _confirm_secret_rules(diff, audit_secrets)
    file_lines = _new_file_lines(diff) if check['audit']['hunk_problems'] else {}
    low_roots = [_ascii_lower(r) for r in roots]

    def under_known_root(p):
        low = _ascii_lower(p)
        return any((low.startswith(r) if r.endswith('/') else low == r) for r in low_roots)

    known_config_only = bool(low_roots) and bool(slop['changed_paths']) and all(under_known_root(p) for p in slop['changed_paths'])

    found = []

    def add(source, rule, severity, line, path, remediation):
        found.append({'source': source, 'rule': rule, 'severity': severity, 'line': line, 'path': path,
                      'remediation': remediation})

    for s in check['security']['signals']:
        add('security', s['rule'], s['severity'], s['line'], s['file'], s['remediation'])
    for rule in audit_secrets:
        severity, fix = _SECRET_CONFIRMED if rule in confirmed else _SECRET_UNCONFIRMED
        add('audit', rule, severity, None, None, fix)
    rows = []

    def added_text(n):
        if not rows:
            rows.extend(diff.split('\n'))
        row = rows[n - 1] if 1 <= n <= len(rows) else ''
        return (row[:-1] if row.endswith('\r') else row)[1:]

    for p in check['audit']['hunk_problems']:
        severity, fix = _AUDIT_FINDINGS.get(p['rule'], _AUDIT_OTHER)
        if p['rule'] == 'ai_tool_artifact_only' and known_config_only:
            severity, fix = _AI_CONFIG_MAINTENANCE
        elif p['rule'] == 'focused_or_skipped_test_added':
            text = added_text(p['line'])
            if not _UNCONDITIONAL_FOCUS_RE.search(text) and _CONDITIONAL_SKIP_RE.search(text):
                severity, fix = _CONDITIONAL_SKIP
        add('audit', p['rule'], severity, file_lines.get(p['line']), p['path'], fix)
    for p in check['audit']['sensitive_paths']:
        add('audit', 'sensitive_path', _SENSITIVE_PATH[0], None, p, _SENSITIVE_PATH[1])
    for code in slop['reason_codes']:
        points, fix = _SLOP_REASONS.get(code, _SLOP_OTHER)
        add('slop', code, _slop_severity(points), None, None, fix)
    ranked = [s for _i, s in sorted(enumerate(found), key=lambda e: (_SEV_RANK.get(e[1]['severity'], 4),
                                                                      _SOURCE_RANK[e[1]['source']], e[0]))]
    security_blocked = any(s['source'] != 'slop' and s['severity'] in ('critical', 'high') for s in found)
    if security_blocked:
        verdict = 'blocked_security'
    elif slop['slop_detected']:
        verdict = 'blocked_slop'
    else:
        verdict = 'review_recommended' if any(s['severity'] != 'info' for s in found) else 'ready'
    risk_score = min(100, sum(0 if s['source'] == 'slop' else _POINTS.get(s['severity'], 0) for s in found))
    return _finish({
        'ok': not security_blocked and not slop['slop_detected'],
        'verdict': verdict,
        'risk_grade': _risk_grade(risk_score),
        'risk_score': risk_score,
        'slop_score': slop['score'],
        'slop_reasons': list(slop['reason_codes']),
        'security_signal_count': check['security']['signal_count'],
        'secret_finding_count': sum(1 for r in audit_secrets if r in confirmed),
        'signals': ranked[:PREFLIGHT_MAX_SIGNALS],
        'diff_sha256': hashlib.sha256(_js_utf8(diff.replace('\r\n', '\n'))).hexdigest(),
        'slop_gate_sha256': slop['gate_sha256'],
        'repo': repo,
        'pr_number': pr_number,
        'urls': urls,
    })


# ---------------------------------------------------------------------------------------------------------------------
# Rendering.
_TERMINAL_SIGNALS_SHOWN = 20
_ADVICE = {
    'blocked_security': 'Blocked: fix every critical and high finding above, then run valun preflight again.',
    'blocked_slop': 'Blocked: fix the Layer 1 findings above, then run valun preflight again.',
    'review_recommended': 'Review recommended: fix each finding above, or explain it in the pull request description '
                          '(valun preflight --markdown prints a receipt).',
    'ready': 'Ready: valun preflight --markdown prints a receipt for the pull request description.',
    'empty_diff': 'No changes to check: commit your work and run valun preflight --base origin/main, or pass --diff FILE.',
}


def format_preflight_terminal(report, command='valun') -> str:
    """A pre-flight report as terminal lines: the verdict, the grade and scores, each signal with its fix, what to do
    next, and last the "replace hub with bills" URL when the repository is known. Every text is one line with control,
    bidi and other hidden characters shown as [U+XXXX] (valun triage's display text). JavaScript's
    formatPreflightTerminal gives the same text. command ('valun', the default, or 'gitbills': Wave 78) names the CLI in
    the advice."""
    r = report if isinstance(report, dict) else {}
    cmd = 'gitbills' if command == 'gitbills' else 'valun'

    def t(v, max_points=300):
        return triage_display_text(_str(v), max_points)

    verdict = t(r.get('verdict'), 40) or '?'
    lines = [f"Valun pre-flight ({t(r.get('protocol'), 40) or '?'}): {verdict}, nothing sent"]
    if verdict != 'empty_diff':
        lines.append(f"  Grade {t(r.get('risk_grade'), 4) or '?'}: security risk {_int_text(r.get('risk_score'))}/100 "
                     f"({_int_text(r.get('security_signal_count'))} security signal(s), "
                     f"{_int_text(r.get('secret_finding_count'))} secret(s)); slop {_int_text(r.get('slop_score'))}/100")
        lines.append(f"  Diff sha256 {t(r.get('diff_sha256'), 64) or 'none'}")
    signals = [s for s in r.get('signals')] if isinstance(r.get('signals'), list) else []
    signals = [s for s in signals if isinstance(s, dict)]
    for s in signals[:_TERMINAL_SIGNALS_SHOWN]:
        path = t(s.get('path'), 200)
        line = _safe_int(s.get('line'))
        where = (f' in {path}' if path else '') + ('' if line is None else f' line {line}')
        lines.append(f"  - {t(s.get('severity'), 12) or '?'} {t(s.get('source'), 12) or '?'} {t(s.get('rule'), 80) or '?'}"
                     f"{where}: {t(s.get('remediation'), 300)}")
    if len(signals) > _TERMINAL_SIGNALS_SHOWN:
        lines.append(f'  - {len(signals) - _TERMINAL_SIGNALS_SHOWN} more signal(s): {cmd} preflight --json lists every one')
    if verdict in _ADVICE:
        lines.append('  ' + _ADVICE[verdict].replace('valun preflight', cmd + ' preflight'))
    urls = r.get('urls') if isinstance(r.get('urls'), dict) else {}
    url = t(urls.get('pr_receipt_url'), 300) or t(urls.get('repo_triage_url'), 300)
    if url:
        lines.append(f'  Replace "hub" with "bills": {url}')
    return '\n'.join(lines)


def render_claude_preflight_rule(version=None, repo=None) -> str:
    """The four-line Markdown rule for CLAUDE.md or AGENTS.md: run `npx --yes @fitzdoud/valun@<version> preflight` before
    opening or updating any pull request, never open one while it is blocked, and paste its receipt. version is X.Y.Z
    (None: unpinned); repo, when given, adds the repository's "replace hub with bills" page. Raises PreflightError
    (invalid_field or invalid_repo). JavaScript twin: renderClaudePreflightRule({version, repo})."""
    if version is not None and (not isinstance(version, str) or not _VERSION_RE.fullmatch(version)):
        _fail('invalid_field', 'version must be a release version such as 1.2.3.')
    repo = clean_preflight_repo(repo)
    pin = '' if version is None else f'@{version}'
    npx = f'npx --yes {PREFLIGHT_NPM_PACKAGE}{pin} preflight --base origin/main'
    uvx = f'uvx valun{pin} preflight --base origin/main'
    page = '' if repo is None else f' Replace "hub" with "bills" to see this repository on GitBills: {PREFLIGHT_DEFAULT_ORIGIN}/{repo}'
    return '\n'.join([
        '## Pull request pre-flight (Valun)',
        f"Before you open or update any pull request, run `{npx}` from the repository root (use the pull request's base "
        f'branch; `{uvx}` is the same check). It reads only the local diff and sends nothing.',
        'If it exits with any status other than 0 (1: `blocked_slop` or `blocked_security`; 2: it could not check the change), '
        'fix what it reports and run it again: never open or update a pull request until it exits 0.',
        f'Paste what `{npx} --markdown` prints into the pull request description, and explain there any finding that '
        f'remains.{page}',
    ])
