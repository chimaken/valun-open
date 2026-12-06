"""The Valun composite GitHub Action's one entry point (action.yml; WIRE-SPEC-W38 sections 0.2 and 2.1). Standard
library and the valun package only.

Every input arrives in the environment (INPUT_*, GITHUB_*), never interpolated into a shell: action.yml passes each one
through `env:` and runs `python "${GITHUB_ACTION_PATH}/scripts/gh_action_runner.py"`. INPUT_MODE picks one of:

  unified-gate    the unified valun-gate/1 PR gate (gate.evaluate_pr_gate: anti-slop, maintainers, endorsements,
                  passports, bonds, micro-tasks, `/valun vouch` comments) with ZERO Valun secrets and ZERO code checkout.
                  With INPUT_VOUCH_FILE (a mitchellh/vouch VOUCHED.td path, checked by gate.clean_vouch_file_path: a bad
                  one is unsafe_path, exit 2), that file is read through the GitHub Contents API from the repository's
                  DEFAULT branch only (event repository / base repository default_branch; never the pull request's head,
                  so an author cannot vouch for themselves in their own pull request). A missing file (404) is a
                  ::warning:: and no list in advisory mode, vouch_file_not_found (exit 2) in enforce mode. A list is
                  never judged in part (W74-RT-02): over VOUCH_TD_MAX_BYTES bytes or VOUCH_TD_MAX_LINES lines it is
                  vouch_file_too_large, and one that is not UTF-8 text (a UTF-16 byte-order mark, a NUL byte, invalid
                  UTF-8) is vouch_file_bad_encoding (exit 2 either way). Slop is still rejected first; a denounced author
                  (the repository owner included) is reject_denounced_author (exit 1 in either policy mode); a vouched
                  author with a clean diff that nothing else passed is pass_vouched_td, unless the pull request edits
                  the list itself (W74-RT-15: scope reason touches_vouch_list). The list is also sent to the server as
                  vouched_td, so a server that reads it (valun >= 0.9.17) decides natively with the same gate_sha256 as
                  the clients; against an older server (no vouch_td_status in its answer), or where this runner reads a
                  denouncement the server did not, the offline gate re-decides (evaluation_mode `remote+vouch_td`). A
                  server's rejection (reject_*, slop) is final: no re-decision ever turns it into a pass (W74-RT-01), and
                  a server that refuses the list (HTTP 4xx) is never asked again without it: the offline gate decides.
                  Wave 76: every run writes the GitBills PR Gate Scorecard (gh.render_gate_scorecard_markdown) to the Job
                  Summary, with or without a comment: Layer 1, the local 14-rule Diff X-Ray (security_scan.
                  check_diff_local; output security-grade), Layer 2 and VOUCHED.td, and, for a clean pull request from a
                  newcomer, the copy-paste `/valun vouch <head_sha>` line. Every pull-request text in it is an inline code
                  span (no HTML, link or @mention renders), and it is capped at SCORECARD_MAX_BYTES. post-comment 'false',
                  or a token that may not comment (HTTP 403, a fork's read-only `pull_request` token), is a ::notice::
                  pointing at the Job Summary, never a failure. `/valun vouch <head_sha>` vouches for that commit only: a
                  head that moved since is vouch_stale_commit, and nothing is passed. `/gitbills vouch` is the same command
                  (W78-RT M2), read as the GitBills App reads it: one in a code block, an HTML comment or an indented line
                  is no command, a handle needs its @, and a shortened SHA is vouch_short_sha.
  gate-pr         the cold pull-request gate (gh.evaluate_pr_gate) with ZERO Valun secrets and ZERO code checkout: the
                  pull request is read from $GITHUB_EVENT_PATH (or the GitHub REST API), a Valun-Presentment line is
                  checked against INPUT_PAYEE through the server's public reads, and with INPUT_POST_COMMENT 'true' one
                  sticky comment (STICKY_MARKER) is created once and edited only when its text changes. A read-only
                  token (a fork's pull request: HTTP 403) is comment_status skipped_readonly_token, never a crash.
                  A Valun-Bond deal line cannot be read without the maintainer's own profile: bond_unverified.
  audit-pr        the fork-safe pull-request audit (gh.audit_pull_request) with ZERO Valun secrets and ZERO code checkout: the
                  pull request and its unified diff are read through GitHubClient (get_pull_request +
                  get_pull_request_diff), the deterministic patch audit (hunks, secrets, sensitive paths) runs with the cold
                  pull-request gate, and with INPUT_POST_COMMENT 'true' one sticky comment (STICKY_AUDIT_MARKER) is created
                  once and edited only when its text changes. A read-only token (a fork's pull request: HTTP 403) is
                  comment_status skipped_readonly_token, never a crash. No bond is checked: without a profile no bond line
                  can be verified, so a pull request that is not from a trusted author is flagged by its gate verdict
                  (needs_bond or bond_unverified) even when its diff is clean. Exit 0 when the verdict is clean, 1 when
                  it is flagged.
  verify-bundles  every .json file INPUT_BUNDLE_GLOB matches inside realpath($GITHUB_WORKSPACE), found by os.walk
                  without following links and checked offline by presentment.verify_bundle, with every network socket
                  and name lookup blocked (install_socket_guard). A symbolic link the glob could select (a file, or a
                  folder it would descend), or a match outside the workspace (..), is unsafe_bundle_path. A file over
                  BUNDLE_MAX_BYTES (5 MiB) or nested too deep to parse is a bundle that does not verify. Exit 1 when no
                  file matches or any bundle does not verify.
  payout-watch    one cycle of payout_watch.run_payout_watch_cycle with the maintainer profile of
                  INPUT_VALUN_PROFILE_JSON (JSON, or base64 of it), in a private temporary Valun home under $RUNNER_TEMP
                  that is wiped when the cycle ends. Only the events of SECRET_MODE_EVENTS run it (schedule,
                  workflow_dispatch), and issue_comment on an issue (not a pull request) of a branch ref; every other
                  event (pull_request, pull_request_target, workflow_run, push, ...) is refused
                  (unsafe_event_for_secret_mode, exit 2) BEFORE the secret is read. The ephemeral home has no payout book, so
                  the book is rebuilt from the server's own deals first (seed_payout_book): a payout offered or paid in
                  an earlier run is never offered again.

Outputs go to $GITHUB_OUTPUT with a random `ghadelim_<32 hex>` heredoc delimiter (a value holding NUL is refused); the
step summary goes to $GITHUB_STEP_SUMMARY with every secret value replaced by ***, appended only to a regular file (a
symbolic link, junction, folder, FIFO or device is refused with a ::warning::, never followed) and cut at
STEP_SUMMARY_MAX_BYTES. Exit 0 on success, 1 for a failed gate (with fail-on-unbonded), a bundle that does not verify or a
payout that failed, 2 for inputs or events it refuses.
"""
import base64
import binascii
import fnmatch
import json
import os
import re
import secrets
import shutil
import socket
import stat
import sys
import tempfile
import types
import urllib.error
import urllib.parse
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.join(os.path.dirname(_HERE), 'python', 'src')
if os.path.isdir(os.path.join(_SRC, 'valun')) and _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from valun import __version__ as VALUN_VERSION  # noqa: E402
from valun import _engine_common as vec  # noqa: E402
from valun import client as vc            # noqa: E402
from valun import endorse as vend         # noqa: E402
from valun import gate as vgate           # noqa: E402
from valun import gh as vgh               # noqa: E402
from valun import harness as vharness     # noqa: E402
from valun import payout_watch as vpw     # noqa: E402
from valun import presentment as vpr      # noqa: E402
from valun import security_scan as vss    # noqa: E402

MODES = ('gate-pr', 'unified-gate', 'audit-pr', 'verify-bundles', 'payout-watch', 'claim-status', 'record-outcome')
STICKY_MARKER = '<!-- valun-pr-gate -->'
STICKY_UNIFIED_MARKER = '<!-- valun-gate -->'
STICKY_AUDIT_MARKER = '<!-- valun-pr-audit -->'
STICKY_AUTHORS = ('github-actions[bot]',)
STICKY_PAGES_MAX = 10                       # 1,000 comments read at most looking for the sticky one
# payout-watch (the one mode that reads a Valun secret) runs on these events only, plus issue_comment on an issue (not a
# pull request) of a branch ref (secret_event_allowed). Every other event is refused before the secret is read; the
# ones below are the pull-request-shaped events the tests name, not the whole of what is refused.
SECRET_MODE_EVENTS = ('schedule', 'workflow_dispatch')
UNSAFE_SECRET_EVENTS = ('pull_request', 'pull_request_target', 'pull_request_review', 'pull_request_review_comment',
                        'workflow_run', 'push', 'merge_group', 'repository_dispatch', 'check_suite', 'issues')
DEFAULT_SERVER = 'https://valun.tech'
DEFAULT_BUNDLE_GLOB = 'evidence/**/*.json'
DEFAULT_NETWORK = 'valun-testnet-1'
MIN_BOND_MAX = 1_000_000                    # whole Credits
EVENT_MAX_BYTES = 26_214_400                # GitHub's webhook payload limit (25 MiB)
BUNDLE_MAX_BYTES = 5_242_880                # 5 MiB: a larger file is a bundle that does not verify (too_large)
BUNDLES_MAX = 1_000
PROFILE_MAX_BYTES = 262_144
STEP_SUMMARY_MAX_BYTES = 921_600            # 900 KiB (< GitHub's 1 MiB step limit)
SCORECARD_MAX_BYTES = 65_536                # Wave 76: the unified gate's Job Summary scorecard
_SUMMARY_BYTES_WRITTEN = {}
OUTPUT_NAME_RE = re.compile(r'[A-Za-z][A-Za-z0-9_-]{0,63}')
_NETWORK_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')
_MIN_BOND_RE = re.compile(r'0|[1-9][0-9]{0,6}')
_PR_NUMBER_RE = re.compile(r'[1-9][0-9]{0,9}')
_GITHUB_AUTHOR_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?')
_CTRL_RE = re.compile(r'[\x00-\x1f\x7f]+')
_REDACTED = '***'


class ActionError(Exception):
    """A refusal or failure this Action reports as `code` and exits with `status` (2: refused input or event)."""

    def __init__(self, code, message, status=2):
        super().__init__(message)
        self.code, self.status = code, status


# ---------- GitHub Actions I/O ----------
def write_outputs(path, outputs):
    """Append `outputs` ({name: text}) to the $GITHUB_OUTPUT file at `path` (nothing when path is empty), each as
    name<<DELIM / value / DELIM with DELIM `ghadelim_` and 32 random hex digits that the value does not hold. A name
    that is not a plain output name, or a value that is not text or holds NUL, is refused (ActionError bad_output)
    before anything is written."""
    lines = []
    for name, value in outputs.items():
        if not (isinstance(name, str) and OUTPUT_NAME_RE.fullmatch(name)):
            raise ActionError('bad_output', f'{name!r} is not an output name')
        if not isinstance(value, str) or '\x00' in value:
            raise ActionError('bad_output', f'the output {name} is not text without NUL')
        delim = 'ghadelim_' + secrets.token_hex(16)
        while delim in value:
            delim = 'ghadelim_' + secrets.token_hex(16)
        lines.append(f'{name}<<{delim}\n{value}\n{delim}\n')
    if path:
        with open(path, 'ab') as f:
            f.write(''.join(lines).encode('utf-8'))
    return ''.join(lines)


def redact(text, secret_values):
    """`text` with every secret value of length 4 or more (longest first) replaced by ***."""
    out = text
    for s in sorted({s for s in secret_values if isinstance(s, str) and len(s) >= 4}, key=len, reverse=True):
        out = out.replace(s, _REDACTED)
    return out


def append_summary(path, markdown, secret_values=(), *, out=None, max_bytes=STEP_SUMMARY_MAX_BYTES):
    """Append `markdown` (every secret value replaced by ***, see redact) to the Job Summary file at `path`, cut at a
    line/UTF-8 boundary to at most max_bytes bytes (and STEP_SUMMARY_MAX_BYTES cumulatively per path). Returns 'written',
    'no_summary_file' (no path), or a refusal: 'refused_symlink', 'refused_not_regular' or 'refused_unwritable'."""
    if not path:
        return 'no_summary_file'
    already = _SUMMARY_BYTES_WRITTEN.get(path, 0)
    budget = min(max_bytes, max(0, STEP_SUMMARY_MAX_BYTES - already))
    if budget <= 0:
        return 'refused_unwritable'
    text = redact(markdown, secret_values).rstrip('\n') + '\n'
    if len(text.encode('utf-8')) > budget:
        note = f'\n\n_The summary was cut at {budget:,} bytes; summary-json has the whole report._\n'
        note_len = len(note.encode('utf-8'))
        if budget <= note_len:
            text = _trim_utf8_bytes(note.lstrip('\n'), budget)[0]
        else:
            cut = _trim_utf8_bytes(text, budget - note_len)[0]
            nl = cut.rfind('\n')
            text = (cut[:nl + 1] if nl >= 0 else cut) + note
    status = 'written'
    try:
        if _is_link(path):
            status = 'refused_symlink'
        else:
            flags = (os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
                     | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_CLOEXEC', 0))
            fd = os.open(path, flags, 0o600)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    status = 'refused_not_regular'
                else:
                    encoded = text.encode('utf-8')
                    view = memoryview(encoded)
                    while view:
                        view = view[os.write(fd, view):]
                    _SUMMARY_BYTES_WRITTEN[path] = already + len(encoded)
            finally:
                os.close(fd)
    except OSError:
        status = 'refused_symlink' if _is_link(path) else 'refused_unwritable'
    if status != 'written' and out is not None:
        why = {'refused_symlink': 'is a symbolic link', 'refused_not_regular': 'is not a regular file'}.get(status, 'cannot be written')
        print(f'::warning::{command_text(f"valun: GITHUB_STEP_SUMMARY {why}; the Job Summary was not written")}', file=out)
    return status


def command_text(text):
    """Text safe inside one workflow command line (::error::...): %, CR and LF escaped as the runner reads them."""
    return str(text).replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')


def _sanitize_line(value):
    """A single sanitized line: control characters (including NUL, CR, LF) stripped."""
    if not isinstance(value, str):
        return ''
    return _CTRL_RE.sub('', value)


def add_masks(values, out):
    """Ask the runner to mask each secret value in the logs (a value that is not one line is masked line by line)."""
    for v in values:
        if isinstance(v, str):
            for line in v.splitlines():
                if len(line.strip()) >= 4:
                    print(f'::add-mask::{line.strip()}', file=out)


def _bool_input(env, name, default):
    v = env.get(name)
    v = default if v is None or v == '' else v
    if v not in ('true', 'false'):
        raise ActionError('bad_input', f"{name.removeprefix('INPUT_').lower().replace('_', '-')} is 'true' or 'false'")
    return v == 'true'


def read_event(env):
    """The webhook payload at $GITHUB_EVENT_PATH as a dict ({} when there is none). ActionError bad_event for one that
    is there and cannot be read as a JSON object."""
    path = env.get('GITHUB_EVENT_PATH')
    if not path:
        return {}
    try:
        with open(path, 'rb') as f:
            raw = f.read(EVENT_MAX_BYTES + 1)
        if len(raw) > EVENT_MAX_BYTES:
            raise ValueError('too large')
        event = json.loads(raw.decode('utf-8'))
    except (OSError, ValueError, UnicodeDecodeError, RecursionError) as e:
        raise ActionError('bad_event', f'the event payload cannot be read ({type(e).__name__})') from None
    if not isinstance(event, dict):
        raise ActionError('bad_event', 'the event payload is not a JSON object')
    return event


def _server(env):
    s = env.get('INPUT_SERVER') or DEFAULT_SERVER
    p = urllib.parse.urlsplit(s) if isinstance(s, str) else None
    try:
        port_ok = p is not None and (p.port is None or 1 <= p.port <= 65535)
    except ValueError:
        port_ok = False
    ok = (p is not None and port_ok and not p.username and not p.password and not p.query and not p.fragment
          and p.path in ('', '/') and ((p.scheme == 'https' and p.hostname and re.fullmatch(r'[a-z0-9.-]{1,253}', p.hostname))
                                       or (p.scheme == 'http' and p.hostname in ('127.0.0.1', 'localhost'))))
    if not ok:
        raise ActionError('bad_input', 'server is an https:// URL (or http://127.0.0.1:PORT for local tests)')
    return s.rstrip('/')


def _network(env):
    n = env.get('INPUT_EXPECTED_NETWORK') or DEFAULT_NETWORK
    if not _NETWORK_RE.fullmatch(n):
        raise ActionError('bad_input', 'expected-network is a network name such as valun-testnet-1')
    return n


def _gh_client(env, gh_client):
    if gh_client is not None:
        return gh_client
    try:
        return vgh.GitHubClient(token=env.get('INPUT_GITHUB_TOKEN') or None, env=env)
    except vgh.GitHubError as e:
        raise ActionError(e.code, str(e)) from None


def _inside(root_real, path):
    try:
        return os.path.commonpath([root_real, path]) == root_real
    except ValueError:
        return False


def _workspace(env):
    ws = env.get('GITHUB_WORKSPACE')
    if not ws or not os.path.isdir(ws):
        raise ActionError('bad_input', 'GITHUB_WORKSPACE is not a folder')
    return os.path.realpath(ws)


def _safe_relative(pattern, what):
    if (not isinstance(pattern, str) or not pattern or '\x00' in pattern or pattern.startswith(('/', '\\'))
            or os.path.isabs(pattern) or os.path.splitdrive(pattern)[0] or ':' in pattern
            or any(seg == '..' for seg in re.split(r'[\\/]', pattern))):
        raise ActionError('unsafe_bundle_path' if what == 'bundle-glob' else 'unsafe_path',
                          f'{what} is a path relative to the workspace, without .. or a drive')
    return pattern


# ---------- gate-pr ----------
class _AnonStore:
    """An unsaved store with no secret: this mode reads only what the server shows anyone."""

    def __init__(self, network=None):
        self.state = {'network': network} if network else {}

    def secret(self):
        return None

    def token(self):
        return None

    def save(self):
        pass

    def save_credentials(self, *a):
        raise vc.ValunError('not_connected', 'the gate-pr mode holds no Valun secret')


DEAL_BOND_REASON = ("a Valun-Bond deal can only be read by the maintainer's own Valun client (`valun gh gate-pr`); "
                    'this Action holds no Valun secret. A Valun-Presentment line is checked here')


def public_bond_checker(c, payee, least, network):
    """bond_check_fn for gh.evaluate_pr_gate from the server's public reads only: a presentment of `payee`'s notes,
    signed by its holder for `network`, live, of at least `least` base units. A deal raises (it is read with a token
    only), so evaluate_pr_gate gives bond_unverified."""
    cache = {}

    def check(kind, ident):
        if kind != 'presentment':
            raise vc.ValunError('needs_profile', DEAL_BOND_REASON)
        if 'payee' not in cache:
            cache['payee'] = c.resolve_participant(payee)['id']
        view = c.presentment_get(ident)
        body, sig = vpr.presentment_body_of(view)
        chk = vpr.verify_presentment(body, sig, network)
        if not chk['ok']:
            return {'ok': False, 'reason': f"the presentment does not verify here ({chk['problem']})", 'amount': None}
        amount = vc.js_safe_int(body['amount'])
        if body['issuer']['id'] != cache['payee']:
            return {'ok': False, 'reason': f"the presentment is not of {payee}'s notes", 'amount': amount}
        state = view.get('state') if isinstance(view, dict) and isinstance(view.get('state'), str) else None
        if state not in ('open', 'delivered_on_time', 'honored'):
            return {'ok': False, 'reason': f'the presentment is {state or "in no state"}', 'amount': amount}
        if amount is None or amount < least:
            return {'ok': False, 'reason': f'the bond is less than {vpr.format_credits(least)}', 'amount': amount}
        return {'ok': True, 'reason': None, 'amount': amount}
    return check


def _pr_number(env, event):
    v = env.get('INPUT_PR_NUMBER')
    if v:
        if not _PR_NUMBER_RE.fullmatch(v):
            raise ActionError('bad_input', 'pr-number is a whole number from 1')
        return int(v)
    n = vc.js_safe_int(event.get('number'))
    issue = event.get('issue') if isinstance(event.get('issue'), dict) else {}
    if n is None and isinstance(issue.get('pull_request'), dict):
        n = vc.js_safe_int(issue.get('number'))
    if n is None or n < 1:
        raise ActionError('no_pull_request', 'this event names no pull request (run on pull_request_target, or give '
                                             'pr-number)')
    return n


def upsert_sticky_comment(gh, repo, number, markdown, create=True, marker=STICKY_MARKER):
    """One sticky comment of this Action on pull request `number`: `marker`, a line break and `markdown`. The
    first comment by STICKY_AUTHORS that starts with the marker is edited when its text differs (unchanged when it is
    the same: nothing is sent), else one is created (when `create`; skipped_exempt otherwise). Returns {comment_status,
    comment_url, comment_error}: created, updated, unchanged, skipped_exempt, skipped_readonly_token (HTTP 403: the
    read-only token of a fork's pull request), skipped_no_token, or failed. Never raises for a GitHub answer."""
    body = vgh._cut(f'{marker}\n{markdown}', vgh.COMMENT_MAX)
    res = {'comment_status': None, 'comment_url': None, 'comment_error': None}
    try:
        found = None
        for page in range(1, STICKY_PAGES_MAX + 1):
            rows = gh.list_issue_comments(repo, number, page=page, per_page=100)
            rows = rows if isinstance(rows, list) else []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                user = row.get('user') if isinstance(row.get('user'), dict) else {}
                login = user.get('login') if isinstance(user.get('login'), str) else ''
                text = row.get('body') if isinstance(row.get('body'), str) else ''
                if login.lower() in STICKY_AUTHORS and text.startswith(marker):
                    found = row
                    break
            if found is not None or len(rows) < 100:
                break
        if found is not None:
            res['comment_url'] = found.get('html_url') if isinstance(found.get('html_url'), str) else None
            if found.get('body') == body:
                res['comment_status'] = 'unchanged'
                return res
            cid = vc.js_safe_int(found.get('id'))
            if cid is None or cid < 1:
                raise vgh.GitHubError('bad_response', 'GitHub listed the sticky comment without its id')
            if not getattr(gh, 'has_token', True):
                res['comment_status'] = 'skipped_no_token'
                return res
            if not vpr.repo_ok(repo):
                raise vgh.GitHubError('bad_arguments', 'repo is owner/repo')
            gh.request('PATCH', f'/repos/{repo}/issues/comments/{cid}', {'body': body})
            res['comment_status'] = 'updated'
            return res
        if not create:
            res['comment_status'] = 'skipped_exempt'
            return res
        posted = gh.post_issue_comment(repo, number, body)
        res['comment_status'] = 'created'
        res['comment_url'] = posted.get('html_url') if isinstance(posted, dict) else None
        return res
    except vgh.GitHubError as e:
        if e.status == 403 or e.code == 'forbidden':
            res['comment_status'] = 'skipped_readonly_token'
        elif e.code == 'no_token':
            res['comment_status'] = 'skipped_no_token'
        else:
            res['comment_status'] = 'failed'
            res['comment_error'] = f'{e.code}: {e}'
        return res


def run_gate_pr(env, out, *, gh_client=None, valun_client=None):
    payee = env.get('INPUT_PAYEE') or ''
    if not (vpr.HANDLE_RE.fullmatch(payee) or vpr.PARTICIPANT_ID_RE.fullmatch(payee)):
        raise ActionError('bad_input', 'payee is the maintainer\'s Valun handle or participant id (vp_...)')
    mb = env.get('INPUT_MIN_BOND') or '0'
    if not _MIN_BOND_RE.fullmatch(mb) or int(mb) > MIN_BOND_MAX:
        raise ActionError('bad_input', f'min-bond is a whole number of Credits from 0 to {MIN_BOND_MAX}')
    least = int(mb) * vpr.CREDIT_SCALE
    post = _bool_input(env, 'INPUT_POST_COMMENT', 'false')
    enforce = _bool_input(env, 'INPUT_FAIL_ON_UNBONDED', 'true')
    network = _network(env)
    server = _server(env)
    event = read_event(env)
    gh = _gh_client(env, gh_client)
    repo = env.get('GITHUB_REPOSITORY') or ''
    if isinstance(event.get('pull_request'), dict):
        pr = event['pull_request']
        number = vc.js_safe_int(pr.get('number'))
    else:
        number = _pr_number(env, event)
        if not vpr.repo_ok(repo):
            raise ActionError('bad_input', 'GITHUB_REPOSITORY is not owner/repo')
        try:
            pr = gh.get_pull_request(repo, number)
        except vgh.GitHubError as e:
            raise ActionError(f'github_{e.code}', f'the pull request could not be read: {e}') from None
    c = valun_client if valun_client is not None else vc.Client(_AnonStore(network), server)
    report = vgh.evaluate_pr_gate(pr, public_bond_checker(c, payee, least, network), min_bond=least or None)
    if report['bond']['ok'] and report['bond']['kind'] == 'deal' and report['verdict'] == 'bond_unverified':
        report['bond_check'] = {'ok': False, 'reason': DEAL_BOND_REASON, 'amount': None}
    md = vgh.render_pr_gate_markdown(report)
    target_repo = repo if vpr.repo_ok(repo) else report['repo']
    comment = {'comment_status': 'disabled', 'comment_url': None, 'comment_error': None}
    if post:
        if target_repo is None or report['number'] is None:
            comment['comment_status'] = 'failed'
            comment['comment_error'] = 'no repository or pull request number to comment on'
        else:
            comment = upsert_sticky_comment(gh, target_repo, report['number'], md, create=report['verdict'] != 'exempt')
    summary = dict(report, payee=payee, **comment)
    bond_id = report['bond'].get('id') if report['bond'].get('ok') else None
    claim = report['claim'].get('claim') if report['claim'].get('ok') is True else None
    outputs = {'ok': 'true' if report['pass'] else 'false', 'mode': 'gate-pr', 'verdict': report['verdict'],
               'bond-id': bond_id or '', 'claim': claim or '', 'verified-count': '',
               'summary-json': json.dumps(summary, sort_keys=True, ensure_ascii=True)}
    secret_values = [env.get('INPUT_GITHUB_TOKEN'), env.get('GITHUB_TOKEN')]
    write_outputs(env.get('GITHUB_OUTPUT'), outputs)
    append_summary(env.get('GITHUB_STEP_SUMMARY'), md + f"\n\n_Valun Action gate-pr: verdict `{report['verdict']}`; "
                   f"comment {comment['comment_status']}._\n", secret_values, out=out)
    print(f"valun gate-pr: verdict {report['verdict']} ({'passes' if report['pass'] else 'does not pass'}); comment "
          f"{comment['comment_status']}", file=out)
    if comment['comment_error']:
        print(f"::warning::{command_text('valun gate-pr: comment ' + redact(comment['comment_error'], secret_values))}",
              file=out)
    return 1 if enforce and report['verdict'] not in ('exempt', 'bonded') else 0


# ---------- unified-gate (ADR-033 + valun-slop-gate/2) ----------
_UNIFIED_PASS_DECISIONS = frozenset({
    'pass_maintainer',
    'pass_maintainer_vouch',
    'pass_endorsed_pr',
    'pass_clean_pr_passport',
    'pass_refundable_bond',
    'pass_microtask_clean',
    'pass_vouched_td',
    'pass_returning_contributor',   # Wave 74.5: gate.evaluate_pr_gate's opt-in fast tracks, should a server apply them
    'pass_allowlisted_bot',
})
_UNIFIED_DIFF_MAX_BYTES = 262_144
_VOUCH_FILE_FETCH_MAX = 1_048_576               # the most the GitHub Contents API returns inline (larger: encoding none)
_DEFAULT_BRANCH_RE = re.compile(r'[A-Za-z0-9._/-]{1,255}')
_VOUCH_ASSOC = frozenset({'OWNER', 'MEMBER', 'COLLABORATOR'})
# Wave 76: `/valun vouch <head_sha>` (the scorecard's copy-paste command) binds the vouch to the commit the maintainer
# reviewed: it applies only while that commit is the pull request's head. A bare `/valun vouch` binds to the head at run
# time, as before.
# W78-RT M2: the command is read as the GitBills App reads it (lib/pilot/gitbills-app-webhook.mjs commandLines and
# parseVouchCommand, valun-app 5e35bde), so that no comment the App ignores passes a pull request here. Of the comment's
# first 65,536 UTF-16 units, with each HTML comment (`<!--` to `-->`, or to the end) cut out, the lines outside a fenced
# code block (``` or ~~~) and not indented as code (4 spaces or a tab) are read in order; the first that is only
# `/gitbills vouch` or `/valun vouch` (either prefix, any ASCII case, at most 3 leading spaces) decides. Its one argument
# is a full commit SHA (`--scout` before or after it: a collaborator's Scout Aval is a maintainer vouch), an @handle (the
# head at run time, as no argument), or a shortened SHA of 7 to 39 hex digits (refused, never read as a login); anything
# else makes the line no command. `/gitbills unvouch` and `/gitbills vouch revoke` are commands too.
_VOUCH_COMMENT_MAX_UNITS = 65_536
_UNVOUCH_LINE_RE = re.compile(r' {0,3}/(gitbills|valun)[ \t]+(?:unvouch|vouch[ \t]+revoke)[ \t]*', re.I | re.A)
_VOUCH_LINE_RE = re.compile(r' {0,3}/(gitbills|valun)[ \t]+vouch(?:[ \t]+(--scout))?(?:[ \t]+(@[A-Za-z0-9][A-Za-z0-9_-]{0,38}'
                            r'|[0-9a-f]{7,40}))?(?:[ \t]+(--scout))?[ \t]*', re.I | re.A)
_VOUCH_FENCE_RE = re.compile(r' {0,3}(`{3,}|~{3,})')
_VOUCH_FENCE_CLOSE_RE = re.compile(r' {0,3}(?:`{3,}|~{3,})[ \t]*')
_VOUCH_SHA40_RE = re.compile(r'[0-9a-f]{40}', re.I | re.A)
_VOUCH_SHORT_SHA_RE = re.compile(r'[0-9a-f]{7,39}', re.I | re.A)
_VOUCH_MARKER_RE = re.compile(r'<!--\s*valun-vouch:v1\s+sha=([0-9a-f]{40})\s+by=([A-Za-z0-9_-]{1,39})\s*-->')
_HEX40_RE = re.compile(r'^[0-9a-f]{40}$')


def _strip_html_comments(text):
    """text with each `<!--` ... `-->` (or `<!--` to the end) replaced by a newline, in one pass: the App's
    body.replace(/<!--[\\s\\S]*?(?:-->|$)/g, '\\n')."""
    out, i = [], 0
    while True:
        j = text.find('<!--', i)
        if j < 0:
            out.append(text[i:])
            return ''.join(out)
        out += [text[i:j], '\n']
        k = text.find('-->', j + 4)
        if k < 0:
            return ''.join(out)
        i = k + 3


def _vouch_command_lines(body):
    """The lines of a comment a command may stand on (the App's commandLines): outside fenced code and HTML comments, and
    not indented as code."""
    if not isinstance(body, str) or not body:
        return
    head = body[:_VOUCH_COMMENT_MAX_UNITS]          # at least as many UTF-16 units; cut as JavaScript cuts a string
    if not head.isascii():
        head = head.encode('utf-16-le', 'surrogatepass')[:2 * _VOUCH_COMMENT_MAX_UNITS].decode('utf-16-le', 'surrogatepass')
    fence = None
    for raw in _strip_html_comments(head).split('\n'):
        line = raw[:-1] if raw.endswith('\r') else raw
        if fence is None and (line.startswith('    ') or line.startswith('\t')):
            continue
        opener = _VOUCH_FENCE_RE.match(line)
        if opener:
            mark = opener.group(1)
            if fence is None:
                fence = (mark[0], len(mark))
            elif mark[0] == fence[0] and len(mark) >= fence[1] and _VOUCH_FENCE_CLOSE_RE.fullmatch(line):
                fence = None
            continue
        if fence is not None:
            continue
        yield line


def _parse_vouch_command(body):
    """The vouch command of a comment, as the App's parseVouchCommand reads it, or None (no command): {'sha': None} (the
    head at run time; also for an @handle), {'sha': <40 lowercase hex>} (with 'scout': True for `--scout`),
    {'unvouch': True}, {'invalid': 'vouch_sha_not_full'} or {'invalid': 'scout_vouch_requires_sha'}; each with 'brand'
    ('gitbills' or 'valun')."""
    for line in _vouch_command_lines(body):
        m = _UNVOUCH_LINE_RE.fullmatch(line)
        if m:
            return {'unvouch': True, 'brand': m.group(1).lower()}
        m = _VOUCH_LINE_RE.fullmatch(line)
        if not m:
            continue
        brand, scout_before, arg, scout_after = m.group(1).lower(), m.group(2), m.group(3), m.group(4)
        if scout_before and scout_after:
            return None
        scout = bool(scout_before or scout_after)
        if arg is not None and _VOUCH_SHA40_RE.fullmatch(arg):
            return {'sha': arg.lower(), 'scout': scout, 'brand': brand}
        if scout:
            return {'invalid': 'scout_vouch_requires_sha', 'brand': brand}
        if arg is None or arg.startswith('@'):
            return {'sha': None, 'brand': brand}
        if _VOUCH_SHORT_SHA_RE.fullmatch(arg):
            return {'invalid': 'vouch_sha_not_full', 'brand': brand}
        return None
    return None


def _vouch_command_shas(body):
    """The full commit SHAs (lowercase) every vouch command line of a comment names: the App reads the first line alone;
    this runner also refuses a comment whose lines name more than one commit (Wave 76, vouch_ambiguous)."""
    shas = set()
    for line in _vouch_command_lines(body):
        m = _VOUCH_LINE_RE.fullmatch(line)
        if m and m.group(3) is not None and _VOUCH_SHA40_RE.fullmatch(m.group(3)):
            shas.add(m.group(3).lower())
    return shas


def _find_trusted_bot_vouch(gh, repo, number, expected_sha):
    """Return the collaborator login from a trusted-bot sticky comment bound to exact 40-hex `expected_sha`, else None."""
    if not expected_sha or not _HEX40_RE.fullmatch(expected_sha):
        return None
    try:
        for page in range(1, STICKY_PAGES_MAX + 1):
            rows = gh.list_issue_comments(repo, number, page=page, per_page=100)
            rows = rows if isinstance(rows, list) else []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                user = row.get('user') if isinstance(row.get('user'), dict) else {}
                login = user.get('login') if isinstance(user.get('login'), str) else ''
                text = row.get('body') if isinstance(row.get('body'), str) else ''
                if login.lower() in STICKY_AUTHORS and text.startswith(STICKY_UNIFIED_MARKER):
                    m = _VOUCH_MARKER_RE.search(text)
                    if m and m.group(1) == expected_sha:
                        return m.group(2)
            if len(rows) < 100:
                break
    except vgh.GitHubError:
        return None
    return None


def _emit_unified_noop(env, out, *, decision, note):
    summary = {'mode': 'unified-gate', 'decision': decision, 'note': note}
    outputs = {
        'ok': 'true',
        'mode': 'unified-gate',
        'verdict': _sanitize_line(decision),
        'decision': _sanitize_line(decision),
        'slop-detected': 'false',
        'slop-score': '0',
        'gate-sha256': '',
        'diff-sha256': '',
        'summary-json': json.dumps(summary, sort_keys=True, ensure_ascii=True),
    }
    write_outputs(env.get('GITHUB_OUTPUT'), outputs)
    # Wave 76: every run leaves a Job Summary, this one too (the decision and the note are this runner's own words).
    append_summary(env.get('GITHUB_STEP_SUMMARY'), f'## GitBills PR Gate Scorecard\n\nNo pull request was evaluated: '
                                                   f'{vgh.md_code(decision, 60)} ({vgh.md_code(note, 300)}).\n', out=out)
    print(f"valun unified-gate: {decision} ({note})", file=out)
    return 0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, 'Redirects refused by Valun Action', headers, fp)


def _trim_utf8_bytes(raw_text, max_bytes=_UNIFIED_DIFF_MAX_BYTES):
    data = raw_text.encode('utf-8')
    if len(data) <= max_bytes:
        return raw_text, False
    end = max_bytes
    while end > 0 and (data[end - 1] & 0xC0) == 0x80:
        end -= 1
    if end > 0:
        lead = data[end - 1]
        needed = 1 if lead < 0x80 else (2 if (lead & 0xE0) == 0xC0 else (3 if (lead & 0xF0) == 0xE0 else 4))
        if end - 1 + needed > max_bytes:
            end -= 1
    return data[:end].decode('utf-8', errors='ignore'), True


def _vouch_file_input(env):
    """INPUT_VOUCH_FILE as gate.clean_vouch_file_path accepts it (relative, at most 120 characters of [A-Za-z0-9_./-], no
    leading /, no empty, . or .. segment), or None when it is unset. ActionError unsafe_path (exit 2) otherwise."""
    raw = env.get('INPUT_VOUCH_FILE') or ''
    if raw == '':
        return None
    try:
        return vgate.clean_vouch_file_path(raw)
    except vgate.GateError as e:
        raise ActionError('unsafe_path', str(e)) from None


def trusted_default_branch(event, pr, repo):
    """The repository's default branch as GitHub itself names it, for `repo` only: the event's `repository` (the base
    repository on pull_request_target and issue_comment), else the pull request's BASE repository. Never anything of the
    head: a fork's author controls the head repository, its branches and its default branch. None when neither names
    one (the Contents API then reads the default branch by itself, with no ref)."""
    base = pr.get('base') if isinstance(pr, dict) and isinstance(pr.get('base'), dict) else {}
    for src in (event.get('repository'), base.get('repo')):
        if not isinstance(src, dict):
            continue
        name, branch = src.get('full_name'), src.get('default_branch')
        if (isinstance(name, str) and name.lower() == repo.lower() and isinstance(branch, str)
                and _DEFAULT_BRANCH_RE.fullmatch(branch) and '..' not in branch and not branch.startswith('/')):
            return branch
    return None


def load_vouch_file(gh, repo, vouch_path, ref):
    """(text, info) of the VOUCHED.td at `vouch_path` on the default branch `ref`: GET /repos/{repo}/contents/{path}
    ?ref={ref} (no ref: GitHub's default branch). Never the pull request head. text is None when there is no such file
    (404, info fetch 'not_found': the caller warns, and refuses in enforce mode); otherwise the whole file, decoded as
    strict UTF-8. ActionError (exit 2) for any other answer, before any author is judged: a folder, a file too large to be
    inlined, content that is not base64, a GitHub error, and (W74-RT-02) a file over VOUCH_TD_MAX_BYTES bytes
    (vouch_file_too_large: a denouncement may sit past any cut, so no part of it is read) or one that is not UTF-8 text:
    a UTF-16 byte-order mark, a NUL byte or invalid UTF-8 (vouch_file_bad_encoding)."""
    info = {'file': vouch_path, 'ref': ref or 'default_branch', 'fetch': None, 'blob_sha': None, 'bytes': None}
    query = f"?ref={urllib.parse.quote(ref, safe='')}" if ref else ''
    try:
        meta = gh.request('GET', f'/repos/{repo}/contents/{vouch_path}{query}')
    except vgh.GitHubError as e:
        if e.status == 404 or e.code == 'not_found':
            info['fetch'] = 'not_found'
            return None, info
        raise ActionError(f'vouch_file_{e.code}', f'vouch-file {vouch_path} could not be read from the default branch: {e}') from None
    if not isinstance(meta, dict) or meta.get('type') != 'file':
        raise ActionError('vouch_file_not_a_file', f'vouch-file {vouch_path} is not a file on the default branch')
    content, encoding = meta.get('content'), meta.get('encoding')
    if encoding != 'base64' or not isinstance(content, str):
        raise ActionError('vouch_file_too_large', f'vouch-file {vouch_path} is larger than the GitHub Contents API inlines (1 MiB)')
    b64 = content.replace('\n', '').replace('\r', '')
    if len(b64) > 4 * ((_VOUCH_FILE_FETCH_MAX + 2) // 3):
        raise ActionError('vouch_file_too_large', f'vouch-file {vouch_path} is larger than {_VOUCH_FILE_FETCH_MAX} bytes')
    try:
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        raise ActionError('vouch_file_bad_content', f'vouch-file {vouch_path}: GitHub answered with content that is not base64') from None
    sha = meta.get('sha')
    info.update(fetch='loaded', bytes=len(raw), blob_sha=sha if isinstance(sha, str) and _HEX40_RE.fullmatch(sha) else None)
    if len(raw) > vgate.VOUCH_TD_MAX_BYTES:
        raise ActionError('vouch_file_too_large', f'vouch-file {vouch_path} is {len(raw):,} bytes, over the '
                                                  f'{vgate.VOUCH_TD_MAX_BYTES:,}-byte limit: refusing to judge an author against '
                                                  'part of the list (a denouncement may sit past the cut)')
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')):
        raise ActionError('vouch_file_bad_encoding', f'vouch-file {vouch_path} is UTF-16 (it starts with a UTF-16 byte-order '
                                                     'mark): save it as UTF-8')
    if b'\x00' in raw:
        raise ActionError('vouch_file_bad_encoding', f'vouch-file {vouch_path} holds a NUL byte (UTF-16 without a byte-order '
                                                     'mark, or not text): save it as UTF-8 text')
    try:
        return raw.decode('utf-8'), info
    except UnicodeDecodeError:
        raise ActionError('vouch_file_bad_encoding', f'vouch-file {vouch_path} is not valid UTF-8: save it as UTF-8') from None


def gate_action_user_agent():
    """The User-Agent of the unified gate's server calls: this valun release's own version (W74-RT-22), never a stale
    literal."""
    return f'valun-gate-action/{VALUN_VERSION}'


def _post_remote_unified_gate(server, payload):
    endpoint = f"{server.rstrip('/')}/pilot/v1/gate/evaluate"
    body = json.dumps(payload, separators=(',', ':'), ensure_ascii=True).encode('utf-8')
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={'Content-Type': 'application/json', 'Accept': 'application/json', 'User-Agent': gate_action_user_agent()},
        method='POST',
    )
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(req, timeout=10) as resp:
        raw = resp.read(262_144)
        parsed = json.loads(raw.decode('utf-8'))
        if not isinstance(parsed, dict) or parsed.get('protocol') != vgate.GATE_PROTOCOL:
            raise ValueError('unexpected remote gate response')
        return parsed


def run_unified_gate(env, out, *, gh_client=None, remote_evaluator=None):
    payee = (env.get('INPUT_PAYEE') or 'valun-auditor').strip()
    if not (vpr.HANDLE_RE.fullmatch(payee) or vpr.PARTICIPANT_ID_RE.fullmatch(payee)):
        raise ActionError('bad_input', 'payee is the maintainer Valun handle or participant id (vp_...)')
    mb = (env.get('INPUT_MIN_BOND') or '1').strip()
    if not _MIN_BOND_RE.fullmatch(mb) or int(mb) > MIN_BOND_MAX:
        raise ActionError('bad_input', f'min-bond is a whole number of Credits from 0 to {MIN_BOND_MAX}')
    min_bond_units = max(1, int(mb) * vpr.CREDIT_SCALE) if int(mb) > 0 else 1_000_000
    policy_mode = (env.get('INPUT_POLICY_MODE') or 'advisory').strip().lower()
    if policy_mode not in ('advisory', 'enforce'):
        raise ActionError('bad_input', 'policy-mode must be advisory or enforce')
    fail_on_slop = _bool_input(env, 'INPUT_FAIL_ON_SLOP', 'true')
    post = _bool_input(env, 'INPUT_POST_COMMENT', 'false')
    raw_identities = (env.get('INPUT_VALUN_IDENTITIES') or '').strip()
    identities = {}
    if raw_identities:
        try:
            parsed_ids = json.loads(raw_identities)
        except ValueError:
            raise ActionError('bad_input', 'valun-identities must be a JSON object') from None
        if not isinstance(parsed_ids, dict):
            raise ActionError('bad_input', 'valun-identities must be a JSON object')
        for k, v in parsed_ids.items():
            if isinstance(k, str) and isinstance(v, str) and vpr.HANDLE_RE.fullmatch(v.strip()):
                identities[k.strip().lower()] = v.strip()
    vouch_file = _vouch_file_input(env)     # refused (exit 2) before any network read

    raw_server = (env.get('INPUT_SERVER') or '').strip()
    server = None if raw_server.lower() == 'offline' else _server(env)
    event = read_event(env)
    repo = env.get('GITHUB_REPOSITORY') or ''
    if not vpr.repo_ok(repo):
        base = event.get('pull_request') if isinstance(event.get('pull_request'), dict) else {}
        base = base.get('base') if isinstance(base.get('base'), dict) else {}
        base = base.get('repo') if isinstance(base.get('repo'), dict) else {}
        repo = base.get('full_name') if isinstance(base.get('full_name'), str) else ''
    if not vpr.repo_ok(repo):
        repo_obj = event.get('repository') if isinstance(event.get('repository'), dict) else {}
        repo = repo_obj.get('full_name') if isinstance(repo_obj.get('full_name'), str) else ''
    if not vpr.repo_ok(repo):
        raise ActionError('bad_input', 'GITHUB_REPOSITORY is not owner/repo')

    # Native GitHub PR comment slash-command (`/gitbills vouch` or `/valun vouch`) handling on issue_comment events.
    comment_voucher, vouch_pin_sha = None, None
    is_comment_event = isinstance(event.get('comment'), dict) and isinstance(event.get('issue'), dict)
    if is_comment_event:
        issue_obj = event['issue']
        comment_obj = event['comment']
        if not isinstance(issue_obj.get('pull_request'), dict):
            return _emit_unified_noop(env, out, decision='ignored_non_pr', note='issue_comment is not on a pull request')
        comment_body = comment_obj.get('body') if isinstance(comment_obj.get('body'), str) else ''
        command = _parse_vouch_command(comment_body)       # W78-RT M2: as the GitBills App reads it
        if command is None:
            return _emit_unified_noop(env, out, decision='ignored_comment',
                                      note='comment has no /gitbills vouch or /valun vouch command line (one in a code block, '
                                           'an HTML comment or an indented line is no command)')
        c_user = comment_obj.get('user') if isinstance(comment_obj.get('user'), dict) else {}
        c_login = c_user.get('login') if isinstance(c_user.get('login'), str) else ''
        c_assoc = (comment_obj.get('author_association') or 'NONE').strip().upper() if isinstance(comment_obj.get('author_association'), str) else 'NONE'
        # A bot account (as the App: its type, or a `[bot]` login) or a comment a GitHub App posted vouches for nothing.
        if (not c_login or c_user.get('type') == 'Bot' or c_login.lower().endswith('[bot]') or c_assoc not in _VOUCH_ASSOC
                or comment_obj.get('performed_via_github_app') is not None):
            return _emit_unified_noop(env, out, decision='vouch_unauthorized',
                                      note='only non-bot OWNER/MEMBER/COLLABORATOR may /gitbills vouch or /valun vouch')
        number = vc.js_safe_int(issue_obj.get('number'))
        if number is None or number < 1:
            raise ActionError('no_pull_request', 'issue_comment event has no valid pull request number')
        pr_event = None
        comment_voucher = re.sub(r'[^A-Za-z0-9_-]', '', c_login)[:39]
        if command.get('unvouch'):
            return _emit_unified_noop(env, out, decision='ignored_unvouch',
                                      note='the gate workflow keeps a vouch only until the next push, and drops none on '
                                           'request (the GitBills App reads /gitbills unvouch)')
        if command.get('invalid') == 'vouch_sha_not_full':
            return _emit_unified_noop(env, out, decision='vouch_short_sha',
                                      note='paste the full 40-hex head commit: /gitbills vouch <head_sha>')
        if command.get('invalid') == 'scout_vouch_requires_sha':
            return _emit_unified_noop(env, out, decision='scout_vouch_requires_sha',
                                      note='a --scout vouch names the full 40-hex head commit: /gitbills vouch --scout <head_sha>')
        # Wave 76: `/gitbills vouch <head_sha>` vouches for that commit only (checked against the head below).
        if len(_vouch_command_shas(comment_body)) > 1:
            return _emit_unified_noop(env, out, decision='vouch_ambiguous',
                                      note='the comment names more than one commit: vouch one head commit at a time')
        vouch_pin_sha = command.get('sha')
    elif isinstance(event.get('pull_request'), dict):
        number = vc.js_safe_int(event['pull_request'].get('number'))
        if number is None or number < 1:
            raise ActionError('no_pull_request', 'this event names no pull request (run on pull_request_target, or give pr-number)')
        pr_event = event['pull_request']
    else:
        number = _pr_number(env, event)
        pr_event = None

    gh = _gh_client(env, gh_client)
    try:
        pr = gh.get_pull_request(repo, number)
    except vgh.GitHubError as e:
        if pr_event is not None:
            pr = pr_event
        else:
            raise ActionError(f'github_{e.code}', f'the pull request could not be read: {e}') from None
    user_obj = pr.get('user') if isinstance(pr.get('user'), dict) else {}
    pr_author = user_obj.get('login') if isinstance(user_obj.get('login'), str) else ''
    if comment_voucher and pr_author and comment_voucher.lower() == pr_author.lower():
        return _emit_unified_noop(env, out, decision='vouch_self_refused', note='PR author cannot vouch for their own pull request')
    head_obj = pr.get('head') if isinstance(pr.get('head'), dict) else {}
    raw_head_sha = head_obj.get('sha') if isinstance(head_obj.get('sha'), str) else ''
    head_sha = raw_head_sha.lower() if _HEX40_RE.fullmatch(raw_head_sha.lower()) else None
    if vouch_pin_sha is not None and vouch_pin_sha != head_sha:
        # Wave 76: the maintainer vouched for a commit that is no longer the head (a push came after the comment): the
        # vouch never moves to code the maintainer did not see.
        return _emit_unified_noop(env, out, decision='vouch_stale_commit',
                                  note=f"the vouch names commit {vouch_pin_sha[:12]}, but the pull request's head is "
                                       f"{(head_sha or 'unknown')[:12]}: vouch the current head")
    try:
        raw_diff = gh.get_pull_request_diff(repo, number)
    except vgh.GitHubError as e:
        raise ActionError(f'github_{e.code}', f'the pull request diff could not be read: {e}') from None

    diff_text, truncated_diff = _trim_utf8_bytes(raw_diff or '', _UNIFIED_DIFF_MAX_BYTES)
    if not diff_text.strip():
        raise ActionError('empty_diff', 'pull request diff is empty', status=1)

    author_is_bot = user_obj.get('type') == 'Bot'
    author_assoc = pr.get('author_association') if isinstance(pr.get('author_association'), str) else 'NONE'
    pr_title = pr.get('title') if isinstance(pr.get('title'), str) else ''
    pr_body = pr.get('body') if isinstance(pr.get('body'), str) else ''
    valun_handle = identities.get(pr_author.lower()) if pr_author else None
    maintainer_handle = payee if vpr.HANDLE_RE.fullmatch(payee) else 'valun-auditor'

    # Wave 74: the maintainers' VOUCHED.td, from the default branch only (never this pull request's head).
    vouch_text, vouch_info, vouch_status, vouch_list = None, None, '', None
    if vouch_file:
        vouch_text, vouch_info = load_vouch_file(gh, repo, vouch_file, trusted_default_branch(event, pr, repo))
        if vouch_text is None:
            # W74-RT-10: a configured list that is not there (a path typo, a wrong case, or a private repository's token
            # without contents: read, which GitHub answers 404) is never silently no list.
            missing = (f"vouch-file {vouch_file} was not found on the default branch ({vouch_info['ref']}): a path typo, or a "
                       'token without contents: read?')
            print(f"::warning::{command_text('valun unified-gate: ' + missing + ' No VOUCHED.td list applies.')}", file=out)
            if policy_mode == 'enforce':
                raise ActionError('vouch_file_not_found', f'{missing} policy-mode enforce does not gate without the configured list')
        else:
            vouch_list = vgate.parse_vouched_td(vouch_text)
            if vouch_list['truncated']:
                # W74-RT-02 (the byte bound is refused in load_vouch_file): no author is judged against part of a list.
                raise ActionError('vouch_file_too_large', f'vouch-file {vouch_file} has more than {vgate.VOUCH_TD_MAX_LINES:,} '
                                                          'lines: refusing to judge an author against part of the list')
            vouch_status = vgate.lookup_vouched_td(vouch_list, pr_author)
            vouch_info.update(status=vouch_status, list_sha256=vouch_list['list_sha256'],
                              vouched_count=vouch_list['vouched_count'], denounced_count=vouch_list['denounced_count'],
                              ignored_lines=vouch_list['ignored_lines'], other_platform_lines=vouch_list['other_platform_lines'],
                              unsafe_lines=vouch_list['unsafe_lines'], truncated=vouch_list['truncated'])
            if vouch_list['ignored_lines'] or vouch_list['unsafe_lines']:
                # W74-RT-10: lines that vouch for no one are worth a maintainer's look (`-mallory, -eve` on one line, a
                # pasted invisible character); a hidden-character line still denounces where it reads as a denouncement.
                note = (f"vouch-file {vouch_file}: {vouch_list['ignored_lines']} line(s) ignored (not a [-][platform:]login "
                        f"entry), {vouch_list['unsafe_lines']} line(s) with control, bidi or invisible characters (never a vouch)")
                print(f"::warning::{command_text('valun unified-gate: ' + note)}", file=out)

    def offline_report(vouched_td):
        try:
            return vgate.evaluate_pr_gate(
                diff=diff_text,
                repo=repo,
                pr_number=number,
                pr_author=pr_author,
                author_association=author_assoc,
                author_is_bot=author_is_bot,
                valun_handle=valun_handle,
                maintainer_handle=maintainer_handle,
                min_bond_units=min_bond_units,
                pr_title=pr_title,
                pr_body=pr_body,
                origin=server or DEFAULT_SERVER,
                vouched_td=vouched_td,
                vouch_file=vouch_file,      # W74-RT-15: a pull request that edits the list is never passed by it
            )
        except vgate.GateError as e:
            raise ActionError(e.code, str(e)) from None

    req_payload = {
        'repo': repo,
        'pr_number': number,
        'pr_author': pr_author,
        'author_association': author_assoc,
        'author_is_bot': author_is_bot,
        'maintainer_handle': maintainer_handle,
        'min_bond_units': min_bond_units,
        'pr_title': pr_title,
        'pr_body': pr_body,
        'diff': diff_text,
    }
    if valun_handle:
        req_payload['valun_handle'] = valun_handle
    # Wave 74.5: the list goes to the server too, so a server that reads vouched_td (valun >= 0.9.17) decides with it
    # natively and its gate_sha256 is the one either client re-derives. A list is only ever read whole (W74-RT-02 refuses
    # a truncated one above), so the whole list is what is sent.
    if vouch_list is not None:
        req_payload['vouched_td'] = vouch_text

    def remote(payload):
        if remote_evaluator is not None:
            return remote_evaluator(server or DEFAULT_SERVER, payload)
        return _post_remote_unified_gate(server, payload)

    evaluation_mode = 'offline'
    report, sent_list = None, False
    if remote_evaluator is not None or server is not None:
        try:
            report, sent_list = remote(req_payload), 'vouched_td' in req_payload
        except urllib.error.HTTPError as e:
            e.close()       # release the error response's stream
            # W74-RT-01: a server that refuses the request with the list (HTTP 4xx: it reads the list as too large or
            # malformed, or refuses the field) is never asked again without it, which would trade the maintainers'
            # denouncements for a decision made without them: the deterministic offline gate decides, with the list.
            if 'vouched_td' in req_payload and 400 <= e.code < 500:
                refused = (f'valun unified-gate: the server refused the request with vouch-file {vouch_file} '
                           f'(HTTP {e.code}); the offline gate decides with the list')
                print(f'::warning::{command_text(refused)}', file=out)
            report = None
        except Exception:
            report = None
        evaluation_mode = 'remote' if isinstance(report, dict) else 'offline_fallback'

    if not isinstance(report, dict):
        report = offline_report(vouch_text)
    elif vouch_text is not None:
        # A server that read the list reports vouch_td_status (and vouch_td_sha256); an older one (< 0.9.17) ignores it.
        server_status = report.get('vouch_td_status') if sent_list else None
        server_read = server_status in ('vouched', 'denounced', 'unlisted')
        vouch_info.update(server_read=server_read)
        if server_read:
            vouch_info.update(server_status=server_status, server_list_sha256=report.get('vouch_td_sha256'))
        decision_now = str(report.get('decision') or '')
        # W74-RT-01: a server's rejection is final. Slop it found, a denouncement it read, any reject_* decision: no
        # re-decision here can turn one into a pass, whatever this runner's own reading of the list says.
        server_rejected = bool(report.get('slop_detected')) or decision_now.startswith('reject_')
        # Where the list changes the decision, the deterministic offline gate decides with it. A denouncement read here
        # is always enforced, even against a server that read the list otherwise; a vouch read here only fills in for a
        # server that did not read the list (one that did and passed no one keeps its decision, as does a pass it found,
        # such as a live endorsement).
        if not server_rejected and (
                (vouch_status == 'denounced' and server_status != 'denounced')
                or (vouch_status == 'vouched' and not server_read and decision_now not in _UNIFIED_PASS_DECISIONS)):
            report = offline_report(vouch_text)
            evaluation_mode += '+vouch_td'

    # W74-RT-15: a pull request that edits the configured list is flagged, and never passes on that list: the vouches it
    # adds or keeps are its own author's to grant. The offline gate already decided so (vouch_file); a server's
    # pass_vouched_td is re-decided offline, which leaves the maintainers' `/valun vouch` comment as the way through.
    if vouch_file and vouch_file in [p for p in (report.get('changed_paths') or []) if isinstance(p, str)]:
        if str(report.get('decision') or '') == 'pass_vouched_td':
            report = offline_report(vouch_text)
            if not evaluation_mode.endswith('+vouch_td'):
                evaluation_mode += '+vouch_td'
        sr = list(report.get('scope_reasons') or [])
        if 'touches_vouch_list' not in sr:
            report = dict(report, scope_reasons=sr + ['touches_vouch_list'])

    if truncated_diff:
        sr = list(report.get('scope_reasons') or [])
        if 'truncated_diff_manual_review' not in sr:
            sr.append('truncated_diff_manual_review')
        report = dict(report, scope_reasons=sr)

    decision = str(report.get('decision') or 'needs_endorsement_or_bond')
    slop_detected = bool(report.get('slop_detected'))
    slop_score = int(report.get('slop_score') or 0)
    gate_sha = str(report.get('gate_sha256') or '')
    diff_sha = str(report.get('diff_sha256') or '')
    effective_commit_sha = head_sha or (diff_sha[:40] if len(diff_sha) >= 40 and _HEX40_RE.fullmatch(diff_sha[:40]) else None)

    # Commit-pinned maintainer /valun vouch fast-track: strictly NEVER bypasses deterministic slop/secret checks.
    active_voucher = None
    if not slop_detected and decision == 'needs_endorsement_or_bond':
        if comment_voucher:
            active_voucher = comment_voucher
        elif effective_commit_sha and head_sha:
            prior = _find_trusted_bot_vouch(gh, repo, number, head_sha)
            if prior and (not pr_author or prior.lower() != pr_author.lower()):
                active_voucher = prior

    if active_voucher and effective_commit_sha:
        clean_origin = vgate.clean_gate_origin(server or DEFAULT_SERVER)
        clean_repo_low = repo.strip().lower()
        target_ref = f'{clean_repo_low}#{number}'
        q_target = urllib.parse.quote(target_ref, safe='-_.!~*\'()')
        q_repo = urllib.parse.quote(clean_repo_low, safe='-_.!~*\'()')
        scorecard_url = f'{clean_origin}/gate?pr={q_target}'
        badge_url = f'{clean_origin}/badge/gate.svg?decision=pass_endorsed_pr&score={slop_score}&repo={q_repo}&pr={number}'
        vouch_cmd = str(report.get('vouch_command') or '')
        vouch_lines = [
            STICKY_UNIFIED_MARKER,
            f'<!-- valun-vouch:v1 sha={effective_commit_sha} by={active_voucher} -->',
            f'## Valun PR Gate: Fast-Tracked by Collaborator Vouch (`@{active_voucher}` · commit `{effective_commit_sha[:12]}`)',
            '',
            f'[![Valun PR Gate]({badge_url})]({scorecard_url})',
            '',
            f'- **Decision:** `pass_maintainer_vouch` · **Bond action:** `maintainer_comment_vouch`',
            f'- **Commit binding:** `{effective_commit_sha}` (new commits automatically expire this vouch until re-vouched)',
            f'- **Diff audit:** sha256 `{diff_sha[:16]}…` · anti-slop score `{slop_score}/100` (`clean`)',
        ]
        if vouch_cmd:
            vouch_lines.append(f'- **Optional portable cross-repo Bill (`valun-endorse/1`):** `{vouch_cmd}`')
        vouch_lines.extend(['', f'<sub>Fork-safe deterministic check (zero untrusted code execution) · [Live Scorecard]({scorecard_url}) · [Install in 30s]({clean_origin}/gate)</sub>'])
        decision = 'pass_maintainer_vouch'
        report = dict(
            report,
            decision=decision,
            pass_field=True,
            bond_action='maintainer_comment_vouch',
            vouched_by=active_voucher,
            vouched_head_sha=effective_commit_sha,
            pr_comment='\n'.join(vouch_lines),
        )
        report['pass'] = True
        report.pop('pass_field', None)

    raw_comment = str(report.get('pr_comment') or '')
    md_body = raw_comment[len(STICKY_UNIFIED_MARKER):].lstrip('\r\n') if raw_comment.startswith(STICKY_UNIFIED_MARKER) else raw_comment

    comment = {'comment_status': 'disabled', 'comment_url': None, 'comment_error': None}
    if post:
        comment = upsert_sticky_comment(gh, repo, number, md_body, create=True, marker=STICKY_UNIFIED_MARKER)

    if slop_detected:
        should_fail = fail_on_slop
    elif decision == 'reject_denounced_author':
        should_fail = True          # the maintainers' own denouncement: a failed check in advisory mode too
    elif decision in _UNIFIED_PASS_DECISIONS:
        should_fail = False
    else:
        should_fail = policy_mode == 'enforce'

    secret_values = [env.get('INPUT_GITHUB_TOKEN'), env.get('GITHUB_TOKEN')]
    # Wave 76: the Job Summary scorecard on every run, with or without a comment (a read-only token or post-comment
    # 'false'): Layer 1, the local Diff X-Ray, Layer 2 and VOUCHED.td, and the commit-pinned `/valun vouch` line for a
    # clean newcomer. It never changes the decision or the exit code; a summary file it may not write is a ::warning::.
    xray = local_xray(diff_text, pr_title, pr_body)
    card = None
    try:
        card = build_gate_scorecard(
            repo=repo, number=number, pr=pr, pr_author=pr_author, author_assoc=author_assoc, head_sha=head_sha,
            policy_mode=policy_mode, report=report, decision=decision, check_passes=not should_fail,
            evaluation_mode=evaluation_mode, comment_status=comment['comment_status'], xray=xray,
            vouch_info=vouch_info, vouch_status=vouch_status, author_is_bot=author_is_bot, truncated_diff=truncated_diff)
        scorecard_md = vgh.render_gate_scorecard_markdown(card)
    except Exception:  # noqa: BLE001 - the scorecard never fails the gate
        scorecard_md = '## GitBills PR Gate Scorecard\n\nThe scorecard could not be rendered: the summary-json output has the report.\n'
    summary_status = append_summary(env.get('GITHUB_STEP_SUMMARY'), scorecard_md, secret_values, out=out,
                                    max_bytes=SCORECARD_MAX_BYTES)
    summary = dict(report, policy_mode=policy_mode, fail_on_slop=fail_on_slop,
                   evaluation_mode=evaluation_mode, truncated_diff=truncated_diff, **comment)
    if vouch_info is not None:
        summary['vouch_file'] = vouch_info
    summary['security_xray'] = xray
    summary['step_summary'] = summary_status
    summary_text = redact(json.dumps(summary, sort_keys=True, ensure_ascii=True), secret_values)
    xray_view = card['xray'] if isinstance(card, dict) and isinstance(card.get('xray'), dict) else xray_card(xray)
    raw_grade = xray_view.get('risk_grade') if isinstance(xray_view.get('risk_grade'), str) else ''
    overall_verdict = xray_view.get('overall_verdict') if isinstance(xray_view.get('overall_verdict'), str) else ''
    sec_grade = 'F' if raw_grade == 'A' and overall_verdict == 'blocked_security' else raw_grade
    outputs = {
        'ok': 'false' if should_fail else 'true',
        'mode': 'unified-gate',
        'verdict': _sanitize_line(decision),
        'decision': _sanitize_line(decision),
        'slop-detected': 'true' if slop_detected else 'false',
        'slop-score': str(slop_score),
        'gate-sha256': _sanitize_line(gate_sha),
        'diff-sha256': _sanitize_line(diff_sha),
        'vouch-td-status': vouch_status,
        'security-grade': sec_grade,
        'security-verdict': _sanitize_line(overall_verdict),
        'summary-json': summary_text,
    }
    write_outputs(env.get('GITHUB_OUTPUT'), outputs)
    vouch_log = '' if vouch_info is None else f", vouch_td={vouch_status or vouch_info['fetch']}"
    print(f"valun unified-gate: decision {decision} (slop={slop_detected}, score={slop_score}, policy={policy_mode}, mode={evaluation_mode}{vouch_log}); comment {comment['comment_status']}", file=out)
    if comment['comment_error']:
        print(f"::warning::{command_text('valun unified-gate: comment ' + redact(comment['comment_error'], secret_values))}", file=out)
    why = _NO_COMMENT_WHY.get(comment['comment_status'])
    if why:
        # Wave 76: a read-only run (post-comment 'false', or a fork's read-only token answering HTTP 403) is no failure:
        # one clean note says where the scorecard is.
        where = ("this run's Job Summary" if summary_status == 'written'
                 else 'the summary-json output (the Job Summary was not written)')
        print(f"::notice::{command_text(f'valun unified-gate: no pull request comment ({why}); the GitBills PR Gate Scorecard is in {where}')}",
              file=out)
    return 1 if should_fail else 0


_NO_COMMENT_WHY = {
    'disabled': "post-comment is 'false'",
    'skipped_readonly_token': "the token is read-only: HTTP 403, as on a fork's pull_request run",
    'skipped_no_token': 'there is no token',
}
_XRAY_TITLE_MAX = 500           # code points: within check_diff_local's 1,000 UTF-16 units
_XRAY_BODY_MAX = 32_768         # code points: within its 65,536 UTF-16 units
_LONE_SURROGATE_RE = re.compile('[' + chr(0xD800) + '-' + chr(0xDFFF) + ']')
_WORKFLOW_PATH_RE = re.compile(r'(?:^|/)\.github/workflows/', re.I)


def local_xray(diff_text, title, body):
    """The local Diff X-Ray of the pull request (security_scan.check_diff_local: the 14 static security rules, added
    secrets, Trojan Source bidi, unsafe paths and symlinks, Layer 1): offline, nothing sent. The title and body are cut
    within its bounds (a lone surrogate read as U+FFFD); {'error': code} when it cannot run, which never fails the gate."""
    def clean(text, limit):
        return _LONE_SURROGATE_RE.sub(chr(0xFFFD), text[:limit] if isinstance(text, str) else '')
    try:
        return vss.check_diff_local(diff_text, clean(title, _XRAY_TITLE_MAX), clean(body, _XRAY_BODY_MAX))
    except vss.SecurityScanError as e:
        return {'error': e.code}
    except Exception:  # noqa: BLE001 - the X-Ray is advisory: it never fails the gate
        return {'error': 'xray_failed'}


def xray_card(xray):
    """The scorecard's flat view of a check_diff_local result (its security and audit parts), or {'error': code}."""
    if not isinstance(xray, dict) or 'error' in xray or not isinstance(xray.get('security'), dict):
        return {'error': str((xray or {}).get('error') or 'not_run') if isinstance(xray, dict) else 'not_run'}
    sec = xray['security']
    audit = xray.get('audit') if isinstance(xray.get('audit'), dict) else {}
    return {'overall_verdict': xray.get('overall_verdict'), 'risk_grade': sec.get('risk_grade'), 'risk_score': sec.get('risk_score'),
            'signal_count': sec.get('signal_count'), 'rules_checked': sec.get('rules_checked'), 'signals': sec.get('signals') or [],
            'secret_findings': audit.get('secret_findings') or [], 'hunk_problems': audit.get('hunk_problems') or []}


def build_gate_scorecard(*, repo, number, pr, pr_author, author_assoc, head_sha, policy_mode, report, decision,
                         check_passes, evaluation_mode, comment_status, xray, vouch_info, vouch_status, author_is_bot,
                         truncated_diff):
    """The valun-gate-scorecard/1 card gh.render_gate_scorecard_markdown renders. vouch_command is the commit-pinned
    `/valun vouch <head_sha>` line, offered only for a clean pull request from a newcomer: no slop, nothing else passed
    it, not denounced, not a bot, and an X-Ray that ran and found no security block."""
    view = xray_card(xray)
    xray_ok = 'error' not in view
    offer_vouch = (head_sha is not None and not report.get('slop_detected') and decision == 'needs_endorsement_or_bond'
                   and vouch_status != 'denounced' and not author_is_bot and xray_ok
                   and view.get('overall_verdict') != 'blocked_security')
    vtd = None
    if vouch_info is not None:
        vtd = {'file': vouch_info.get('file'), 'ref': vouch_info.get('ref'), 'fetch': vouch_info.get('fetch'),
               'status': vouch_status or None, 'vouched_count': vouch_info.get('vouched_count'),
               'denounced_count': vouch_info.get('denounced_count'), 'list_sha256': vouch_info.get('list_sha256')}
    return {
        'protocol': vgh.GATE_SCORECARD_PROTOCOL,
        'repo': repo,
        'pr_number': number,
        'title': pr.get('title') if isinstance(pr.get('title'), str) else '',
        'author': pr_author,
        'author_association': author_assoc,
        'head_sha': head_sha,
        'policy_mode': policy_mode,
        'decision': decision,
        'check_passes': check_passes,
        'evaluation_mode': evaluation_mode,
        'comment_status': comment_status,
        'slop': {'detected': bool(report.get('slop_detected')),
                 'score': int(report['slop_score']) if isinstance(report.get('slop_score'), int) and not isinstance(report.get('slop_score'), bool) else 0,
                 'reasons': [r for r in (report.get('slop_reasons') if isinstance(report.get('slop_reasons'), list) else []) if isinstance(r, str)]},
        'xray': view,
        'standing': {'bond_action': report.get('bond_action') if isinstance(report.get('bond_action'), str) else '',
                     'scope_reasons': [r for r in (report.get('scope_reasons') if isinstance(report.get('scope_reasons'), list) else []) if isinstance(r, str)],
                     'vouched_by': report.get('vouched_by') if isinstance(report.get('vouched_by'), str) else None},
        'vouch_td': vtd,
        'workflow_paths': [p for p in (report.get('changed_paths') if isinstance(report.get('changed_paths'), list) else [])
                           if isinstance(p, str) and _WORKFLOW_PATH_RE.search(p)],
        'truncated_diff': bool(truncated_diff),
        'vouch_command': f'/valun vouch {head_sha}' if offer_vouch else None,
        'gate_sha256': report.get('gate_sha256') if isinstance(report.get('gate_sha256'), str) else '',
        'diff_sha256': report.get('diff_sha256') if isinstance(report.get('diff_sha256'), str) else '',
    }


# ---------- audit-pr ----------
_AUDIT_PR_LISTS = (('Form problems', 'problems'), ('Unsafe paths', 'unsafe_paths'),
                   ('Sensitive paths', 'sensitive_paths'), ('Secrets added', 'secret_findings'))
_AUDIT_PR_SHOWN = 5             # entries of each list the summary shows (summary-json has them all)


def render_pr_audit_markdown(report):
    """The sticky comment / step summary for an audit-pr report: the patch audit's verdict and findings, then the cold
    gate's verdict, in plain words. Every text from the diff or the pull request goes through md_code, so no
    pull-request text can become markdown; the findings name a pattern, never the secret itself."""
    r = report if isinstance(report, dict) else {}
    result = r.get('patch_audit') if isinstance(r.get('patch_audit'), dict) else {}
    pa = result.get('patch_audit') if isinstance(result.get('patch_audit'), dict) else {}
    gate = r.get('pr_gate') if isinstance(r.get('pr_gate'), dict) else None
    verdict = r.get('verdict') if r.get('verdict') in vgh.PR_AUDIT_VERDICTS else 'flagged'
    where = f"{r['repo']}#{r['number']}" if isinstance(r.get('repo'), str) and isinstance(r.get('number'), int) \
        else 'this pull request'
    files = pa.get('files_changed') if isinstance(pa.get('files_changed'), int) else 0
    added = pa.get('lines_added') if isinstance(pa.get('lines_added'), int) else 0
    removed = pa.get('lines_removed') if isinstance(pa.get('lines_removed'), int) else 0
    lines = [f'## Valun PR audit: {verdict}', '',
             f"Pull request {vgh.md_code(where, 120)}: {vgh.md_code(result.get('verdict'), 20)} patch audit, "
             f"{files} file{'s' if files != 1 else ''}, +{added} -{removed}"
             + ('; touches tests' if pa.get('touches_tests') is True else '') + '.']
    for label, key in _AUDIT_PR_LISTS:
        items = pa.get(key) if isinstance(pa.get(key), list) else []
        items = [x for x in items if isinstance(x, str)]
        if items:
            more = f' (and {len(items) - _AUDIT_PR_SHOWN} more)' if len(items) > _AUDIT_PR_SHOWN else ''
            lines.append(f'- {label}: ' + '; '.join(vgh.md_code(x, 160) for x in items[:_AUDIT_PR_SHOWN]) + more)
    if gate is None:
        lines += ['', 'PR gate: not run (no pull request was read).']
    else:
        gverdict = gate.get('verdict') if isinstance(gate.get('verdict'), str) else 'bad_pr'
        parts = [f"{gverdict} ({'passes' if gate.get('pass') is True else 'does not pass'})"]
        if isinstance(gate.get('author'), str) and gate['author']:
            parts.append(f"author {vgh.md_code(gate['author'], 40)}"
                         + (f" ({vgh.md_code(gate['association'], 20)})" if isinstance(gate.get('association'), str)
                            and gate['association'] else ''))
        bond = gate.get('bond') if isinstance(gate.get('bond'), dict) else {}
        check = gate.get('bond_check') if isinstance(gate.get('bond_check'), dict) else {}
        if bond.get('ok') is True and isinstance(bond.get('id'), str):
            amount = check.get('amount') if isinstance(check.get('amount'), int) else None
            parts.append(f"{bond.get('kind')} {vgh.md_code(bond['id'], 40)}"
                         + (f' ({vpr.format_credits(amount)})' if amount else ''))
        if isinstance(check.get('reason'), str) and check['reason']:
            parts.append(vgh.md_code(check['reason'], 200))
        claim = gate.get('claim') if isinstance(gate.get('claim'), dict) else {}
        if claim.get('ok') is True and isinstance(claim.get('claim'), str):
            parts.append(f"claim {vgh.md_code(claim['claim'], 40)}")
        lines += ['', 'PR gate: ' + ' · '.join(parts) + '.']
        if gverdict in ('needs_bond', 'bond_unverified'):
            lines.append('No bond could be checked here: this Action holds no Valun secret.')
    sha = result.get('patch_sha256')
    if isinstance(sha, str) and sha:
        lines += ['', f'Patch SHA-256: {vgh.md_code(sha, 80)}.']
    for lim in result.get('limitations') if isinstance(result.get('limitations'), list) else []:
        if isinstance(lim, str) and lim:
            lines.append(f'_{lim}_')
    return '\n'.join(lines) + '\n'


def run_audit_pr(env, out, *, gh_client=None):
    post = _bool_input(env, 'INPUT_POST_COMMENT', 'false')
    event = read_event(env)
    repo = env.get('GITHUB_REPOSITORY') or ''
    if not vpr.repo_ok(repo):
        base = event.get('pull_request') if isinstance(event.get('pull_request'), dict) else {}
        base = base.get('base') if isinstance(base.get('base'), dict) else {}
        base = base.get('repo') if isinstance(base.get('repo'), dict) else {}
        repo = base.get('full_name') if isinstance(base.get('full_name'), str) else ''
    if not vpr.repo_ok(repo):
        raise ActionError('bad_input', 'GITHUB_REPOSITORY is not owner/repo')
    if isinstance(event.get('pull_request'), dict):
        number = vc.js_safe_int(event['pull_request'].get('number'))
        if number is None or number < 1:
            raise ActionError('no_pull_request', 'this event names no pull request (run on pull_request_target, or '
                                                 'give pr-number)')
    else:
        number = _pr_number(env, event)
    gh = _gh_client(env, gh_client)
    try:
        pr = gh.get_pull_request(repo, number)
    except vgh.GitHubError as e:
        raise ActionError(f'github_{e.code}', f'the pull request could not be read: {e}') from None
    try:
        diff = gh.get_pull_request_diff(repo, number)
    except vgh.GitHubError as e:
        raise ActionError(f'github_{e.code}', f'the pull request diff could not be read: {e}') from None
    try:
        report = vgh.audit_pull_request(f'{repo}#{number}', diff_text=diff, pr_data=pr)
    except vharness.HarnessValidationError as e:
        raise ActionError(e.code, str(e)) from None
    md = render_pr_audit_markdown(report)
    comment = {'comment_status': 'disabled', 'comment_url': None, 'comment_error': None}
    if post:
        if report['repo'] is None or report['number'] is None:
            comment['comment_status'] = 'failed'
            comment['comment_error'] = 'no repository or pull request number to comment on'
        else:
            comment = upsert_sticky_comment(gh, report['repo'], report['number'], md, marker=STICKY_AUDIT_MARKER)
    summary = dict(report, **comment)
    gate = report['pr_gate'] if isinstance(report['pr_gate'], dict) else {}
    bond = gate.get('bond') if isinstance(gate.get('bond'), dict) else {}
    claim = gate.get('claim') if isinstance(gate.get('claim'), dict) else {}
    bond_id = bond.get('id') if bond.get('ok') is True else None
    claim_v = claim.get('claim') if claim.get('ok') is True else None
    secret_values = [env.get('INPUT_GITHUB_TOKEN'), env.get('GITHUB_TOKEN')]
    summary_text = redact(json.dumps(summary, sort_keys=True, ensure_ascii=True), secret_values)
    sarif_rel = env.get('INPUT_SARIF_FILE') or ''
    sarif_written = ''
    if sarif_rel:
        from valun import audit_formats as vaf
        _safe_relative(sarif_rel, 'sarif-file')
        ws = _workspace(env)
        sarif_full = os.path.join(ws, sarif_rel)
        if os.path.islink(sarif_full) or (hasattr(os.path, 'isjunction') and os.path.isjunction(sarif_full)):
            raise ActionError('unsafe_path', 'sarif-file is a symbolic link')
        sarif_path = os.path.realpath(sarif_full)
        if not _inside(ws, sarif_path):
            raise ActionError('unsafe_path', 'sarif-file resolves outside the workspace')
        sarif_obj = vaf.to_sarif(report, workspace_root=ws)
        sarif_text = json.dumps(sarif_obj, indent=2, sort_keys=True)
        os.makedirs(os.path.dirname(sarif_path), exist_ok=True)
        with open(sarif_path, 'w', encoding='utf-8') as f:
            f.write(sarif_text)
        sarif_written = sarif_rel
    outputs = {'ok': 'true' if report['verdict'] == 'clean' else 'false', 'mode': 'audit-pr',
               'verdict': report['verdict'], 'bond-id': bond_id or '', 'claim': claim_v or '', 'verified-count': '',
               'summary-json': summary_text}
    if sarif_written:
        outputs['sarif-path'] = sarif_written
    write_outputs(env.get('GITHUB_OUTPUT'), outputs)
    append_summary(env.get('GITHUB_STEP_SUMMARY'), md + f"\n\n_Valun Action audit-pr: verdict `{report['verdict']}`; "
                   f"comment {comment['comment_status']}._\n", secret_values, out=out)
    print(f"valun audit-pr: verdict {report['verdict']}; comment {comment['comment_status']}", file=out)
    if comment['comment_error']:
        print(f"::warning::{command_text('valun audit-pr: comment ' + redact(comment['comment_error'], secret_values))}",
              file=out)
    return 0 if report['verdict'] == 'clean' else 1


# ---------- verify-bundles ----------
class NetworkBlocked(OSError):
    pass


def install_socket_guard():
    """Block every network socket and name lookup in this process (socket.socket, create_connection, getaddrinfo,
    gethostbyname, gethostbyname_ex, gethostbyaddr, socketpair: NetworkBlocked). Returns a function that puts them
    back."""
    names = ('socket', 'create_connection', 'getaddrinfo', 'gethostbyname', 'gethostbyname_ex', 'gethostbyaddr',
             'socketpair')
    saved = {k: getattr(socket, k) for k in names if hasattr(socket, k)}

    def blocked(*_a, **_k):
        raise NetworkBlocked('network_blocked: verify-bundles reads no network')

    class _Blocked(saved['socket']):
        def __init__(self, *_a, **_k):
            raise NetworkBlocked('network_blocked: verify-bundles reads no network')

    for k in saved:
        setattr(socket, k, _Blocked if k == 'socket' else blocked)

    def restore():
        for k, v in saved.items():
            setattr(socket, k, v)
    return restore


_GLOB_MAGIC_RE = re.compile(r'[*?\[]')


def _glob_segments(pattern):
    return [s for s in re.split(r'[\\/]', pattern) if s not in ('', '.')]


def _glob_match(segs, pats, partial=False):
    """Whether the path segments `segs` match the glob segments `pats` the way glob.glob(recursive=True) does ('**' is
    any number of folders; '*', '?' and [...] stay inside one name; neither selects a name starting with '.' unless
    the pattern's own segment does). partial: whether `segs` (a folder) could lead to a match below it."""
    memo = {}

    def m(i, j):
        key = (i, j)
        if key not in memo:
            if j == len(pats):
                r = i == len(segs)
            elif i == len(segs):
                r = partial or all(p == '**' for p in pats[j:])
            elif pats[j] == '**':
                r = m(i, j + 1) or (not segs[i].startswith('.') and m(i + 1, j))
            else:
                p, s = pats[j], segs[i]
                r = ((not s.startswith('.') or p.startswith('.')) and fnmatch.fnmatchcase(s, p) and m(i + 1, j + 1))
            memo[key] = r
        return memo[key]
    return m(0, 0)


def _is_link(path):
    return os.path.islink(path) or bool(getattr(os.path, 'isjunction', lambda _p: False)(path))


def find_bundles(workspace_real, pattern):
    """[(relative path, real path)] of the .json regular files `pattern` matches under workspace_real, sorted, found by
    os.walk(followlinks=False). ActionError unsafe_bundle_path for a pattern that leaves the workspace, and for a
    symbolic link (or junction) the pattern could select: a file it matches, or a folder it would descend into."""
    _safe_relative(pattern, 'bundle-glob')
    pats = _glob_segments(pattern)
    if not pats:
        raise ActionError('unsafe_bundle_path', 'bundle-glob names no file')
    k = 0
    while k < len(pats) - 1 and not _GLOB_MAGIC_RE.search(pats[k]) and pats[k] != '**':
        k += 1
    base = workspace_real
    for seg in pats[:k]:                         # the literal folders the walk starts below: none may be a link
        base = os.path.join(base, seg)
        if _is_link(base):
            raise ActionError('unsafe_bundle_path', f"{'/'.join(pats[:k])} passes through a symbolic link; nothing was "
                                                    'verified')
    if not os.path.isdir(base):
        return []
    found = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        rel_dir = os.path.relpath(dirpath, workspace_real)
        dir_segs = [] if rel_dir == os.curdir else rel_dir.split(os.sep)
        keep = []
        for d in sorted(dirnames):
            if not _glob_match(dir_segs + [d], pats, partial=True):
                continue
            if _is_link(os.path.join(dirpath, d)):
                raise ActionError('unsafe_bundle_path', f"{'/'.join(dir_segs + [d])} is a symbolic link; nothing was "
                                                        'verified')
            keep.append(d)
        dirnames[:] = keep
        for name in filenames:
            segs = dir_segs + [name]
            if not _glob_match(segs, pats):
                continue
            rel, full = '/'.join(segs), os.path.join(dirpath, name)
            if _is_link(full):
                raise ActionError('unsafe_bundle_path', f'{rel} is a symbolic link; nothing was verified')
            if not name.lower().endswith('.json') or not os.path.isfile(full):
                continue
            real = os.path.realpath(full)
            if not _inside(workspace_real, real):
                raise ActionError('unsafe_bundle_path', f'{rel} resolves outside the workspace; nothing was verified')
            found.append((rel, real))
            if len(found) > BUNDLES_MAX:
                raise ActionError('too_many_bundles', f'bundle-glob matches more than {BUNDLES_MAX} files', 1)
    return sorted(found)


def _invalid(code, problem=None):
    return {'ok': False, 'code': code, 'protocol': None, 'network': None, 'problem': problem}


def verify_one(real, network):
    try:
        if os.lstat(real).st_size > BUNDLE_MAX_BYTES:
            return _invalid('too_large')
        fd = os.open(real, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0))
        with os.fdopen(fd, 'rb') as f:
            raw = f.read(BUNDLE_MAX_BYTES + 1)
        if len(raw) > BUNDLE_MAX_BYTES:
            return _invalid('too_large')
        doc = json.loads(raw.decode('utf-8'))
    except RecursionError:
        return _invalid('invalid_bundle', 'RecursionError')
    except (OSError, ValueError, UnicodeDecodeError) as e:
        return _invalid('unreadable_json', type(e).__name__)
    try:
        r = vpr.verify_bundle(doc, expected_network=network)
    except RecursionError:
        return _invalid('invalid_bundle', 'RecursionError')
    except Exception as e:  # noqa: BLE001 - one bundle that breaks the verifier fails, the next is still checked
        return {'ok': False, 'code': 'verifier_error', 'protocol': None, 'network': None, 'problem': type(e).__name__}
    return {'ok': r.get('ok') is True, 'code': r.get('code'), 'protocol': r.get('protocol'), 'network': r.get('network'),
            'problem': r.get('problem')}


def run_verify_bundles(env, out):
    restore = install_socket_guard()
    try:
        ws = _workspace(env)
        network = _network(env)
        pattern = env.get('INPUT_BUNDLE_GLOB') or DEFAULT_BUNDLE_GLOB
        files = find_bundles(ws, pattern)
        rows = [dict(verify_one(real, network), file=rel) for rel, real in files]
    finally:
        restore()
    n_ok = sum(1 for r in rows if r['ok'])
    ok = bool(rows) and n_ok == len(rows)
    lines = ['## Valun Action: verify-bundles', '',
             f'{n_ok} of {len(rows)} bundle(s) matching {vgh.md_code(pattern, 200)} verified offline for '
             f'{vgh.md_code(network, 40)} (no network was read).', '']
    if rows:
        lines += ['| file | protocol | result |', '| --- | --- | --- |']
        for r in rows:
            lines.append(f"| {vgh.md_code(r['file'], 200)} | {vgh.md_code(r['protocol'] or '-', 60)} | "
                         + ('verified' if r['ok'] else f"**not verified** ({vgh.md_code(r['code'] or 'unknown', 60)})")
                         + ' |')
    else:
        lines.append('No file matched: nothing was verified.')
    summary = {'protocol': 'valun-action-verify-bundles/1', 'ok': ok, 'network': network, 'pattern': pattern,
               'verified_count': n_ok, 'bundles': rows}
    write_outputs(env.get('GITHUB_OUTPUT'), {'ok': 'true' if ok else 'false', 'mode': 'verify-bundles',
                                             'verified-count': str(n_ok),
                                             'summary-json': json.dumps(summary, sort_keys=True, ensure_ascii=True)})
    append_summary(env.get('GITHUB_STEP_SUMMARY'), '\n'.join(lines) + '\n', out=out)
    print(f'valun verify-bundles: {n_ok} of {len(rows)} bundle(s) verified', file=out)
    if not rows:
        print(command_text('::error::valun verify-bundles: no bundle matched bundle-glob'), file=out)
    return 0 if ok else 1


# ---------- payout-watch ----------
def refuse_unsafe_secret_event(env):
    """ActionError unsafe_event_for_secret_mode (exit 2) unless the event is on the allowlist: schedule or
    workflow_dispatch, or issue_comment on an issue that is not a pull request, on a branch ref (refs/heads/...). Every
    other event (pull_request, pull_request_target, workflow_run, push, ...) is refused. Run before any secret is
    read; an issue_comment whose payload cannot be read is refused too."""
    name = env.get('GITHUB_EVENT_NAME') or ''
    if name in SECRET_MODE_EVENTS:
        return
    if name == 'issue_comment':
        try:
            event = read_event(env)
        except ActionError:
            raise ActionError('unsafe_event_for_secret_mode', 'the event payload cannot be read, so it cannot be shown '
                                                              'safe for the secret') from None
        issue = event.get('issue')
        if not isinstance(issue, dict) or 'pull_request' in issue:
            raise ActionError('unsafe_event_for_secret_mode', 'payout-watch never runs for a comment on a pull request '
                                                              '(a fork could reach the secret); only on an issue')
        if not (env.get('GITHUB_REF') or '').startswith('refs/heads/'):
            raise ActionError('unsafe_event_for_secret_mode', 'payout-watch runs on issue_comment only for a branch ref '
                                                              '(refs/heads/...)')
        return
    raise ActionError('unsafe_event_for_secret_mode', f"payout-watch never runs on {name or 'unnamed'} events (only "
                                                      'schedule, workflow_dispatch and issue_comment on an issue): a '
                                                      'fork could reach the secret')


def decode_profile(raw):
    """The maintainer profile (a dict) from INPUT_VALUN_PROFILE_JSON: a JSON object, or base64 of one. ActionError
    bad_profile otherwise (the message never holds the value)."""
    if not isinstance(raw, str) or not raw.strip():
        raise ActionError('bad_profile', 'valun-profile-json is empty: pass the profile with secrets.VALUN_PROFILE_JSON')
    text = raw.strip()
    if len(text) > PROFILE_MAX_BYTES * 2:
        raise ActionError('bad_profile', 'valun-profile-json is too large')
    if not text.startswith('{'):
        try:
            text = base64.b64decode(''.join(text.split()), validate=True).decode('utf-8')
        except (binascii.Error, ValueError, UnicodeDecodeError):
            raise ActionError('bad_profile', 'valun-profile-json is neither a JSON object nor base64 of one') from None
    try:
        doc = json.loads(text)
    except ValueError:
        raise ActionError('bad_profile', 'valun-profile-json is neither a JSON object nor base64 of one') from None
    if not isinstance(doc, dict):
        raise ActionError('bad_profile', 'valun-profile-json is not a JSON object')
    if doc.get('secret_storage') == 'os_keychain':
        raise ActionError('bad_profile', "the profile keeps its key in an OS keychain, which a runner cannot read: "
                                         'export a file profile')
    if not (isinstance(doc.get('participant_id'), str) and isinstance(doc.get('secret'), str) and doc['secret']):
        raise ActionError('bad_profile', 'the profile is not a joined Valun profile (participant_id and its key)')
    return doc


def _profile_secrets(doc):
    """The profile's own secret values (its key, its tokens): not masked by the runner when the profile came base64."""
    vals = []
    for k, v in doc.items():
        if isinstance(v, str) and any(w in k.lower() for w in ('secret', 'token', 'key', 'seed', 'password')):
            if k.lower() not in ('pubkey', 'public_key'):
                vals.append(v)
    return [v for v in vals if isinstance(v, str)]


def _deal_rows(c):
    listed = c.deals()
    rows = listed.get('deals') if isinstance(listed, dict) else listed
    if not isinstance(rows, list):
        raise vc.ValunError('bad_response', 'the server listed no deals')
    return [r for r in rows if isinstance(r, dict)]


def _row_terms(row):
    cur = row.get('current') if isinstance(row.get('current'), dict) else {}
    t = row.get('terms') if isinstance(row.get('terms'), dict) else cur.get('terms') if isinstance(cur.get('terms'), dict) else {}
    return t


def _party_id(row, t, key):
    v = row.get(key) if row.get(key) is not None else t.get(key)
    return v.get('id') if isinstance(v, dict) else v if isinstance(v, str) else None


_SEED_ORDER = vpw.PAID_DEAL_STATES + vpw.PAYING_DEAL_STATES + vpw.DELIVERED_DEAL_STATES + vpw.AGREED_DEAL_STATES \
    + vpw.OFFERED_DEAL_STATES + vpw.DEAD_DEAL_STATES


def seed_payout_book(c, gh, entries, book_path, accept_edited=False):
    """Rebuild, in the fresh book at book_path, each entry's payout deal that an earlier run of this Action offered
    (the server's deals of this agent: the one payout_watch.payout_terms_text titles for its repo, issue and escrow
    deal, paid by this agent). A paid one is recorded paid (GitHub is not read again); another is recorded with its
    deal, claimant, amount and the note it passes on, so the cycle moves it on and never offers a second payout.
    Returns {escrow_deal: why} of entries whose earlier deal could not be rebuilt: the caller leaves them out of the
    cycle. A deal list the server does not give raises (ValunError): then no entry is safe to run."""
    rows = _deal_rows(c)
    book = vpw.PayoutBook(book_path)
    skipped = {}
    for cfg in entries:
        title = vpw.payout_terms_text(cfg['repo'], cfg['issue'], cfg['github_author'], '', None, cfg['escrow_deal'])[0]
        mine = []
        for row in rows:
            t = _row_terms(row)
            service = t.get('service') if isinstance(t.get('service'), dict) else {}
            did = row.get('id') or row.get('deal_id')
            if ((row.get('title') or service.get('title') or t.get('title')) == title
                    and _party_id(row, t, 'payer') == c.participant_id
                    and isinstance(did, str) and vpr.DEAL_ID_RE.fullmatch(did) and row.get('status') in _SEED_ORDER):
                mine.append((_SEED_ORDER.index(row['status']), did, row, t))
        if not mine:
            continue
        _rank, did, row, t = min(mine, key=lambda m: m[0])
        st = row['status']
        where = {'repo': cfg['repo'].lower(), 'issue': cfg['issue'], 'github_author': cfg['github_author'].lower()}
        entry = dict(where, deal_id=did, deal_status=st, claimant_id=_party_id(row, t, 'payee'), payer_id=c.participant_id,
                     created_at=vpw._now_iso(), updated_at=vpw._now_iso(), seeded_from_server=True)
        if st in vpw.PAID_DEAL_STATES:
            entry['status'] = 'paid'
        else:
            try:
                funding = vpw.payout_funding(c, cfg['escrow_deal'], cfg.get('issuer'), cfg.get('amount'))
            except vc.ValunError as e:
                skipped[cfg['escrow_deal']] = f'its payout deal {did} could not be rebuilt ({e.code})'
                continue
            price = vc.js_safe_int((t.get('price') or {}).get('amount')) if isinstance(t.get('price'), dict) else None
            spec = types.SimpleNamespace(repo=cfg['repo'], issue=cfg['issue'], github_author=cfg['github_author'],
                                         escrow_deal=cfg['escrow_deal'], issuer=cfg.get('issuer'))
            try:
                found = vpw.read_claim(gh, spec, vpw.new_report(spec, True), accept_edited)
            except vgh.GitHubError as e:
                skipped[cfg['escrow_deal']] = f'its claim could not be read again (github {e.code})'
                continue
            entry.update(status='offered', issuer_id=funding['issuer_id'], issuer_handle=funding['issuer_handle'],
                         amount=price if price is not None else funding['amount'],
                         github_user_id=found['github_user_id'] if found['ok'] else None,
                         claim=found['claim'] if found['ok'] else None)
        book.state['payouts'][cfg['escrow_deal']] = entry
    book.save()
    return skipped


def run_payout_watch(env, out, *, client_factory=None, gh_client=None):
    refuse_unsafe_secret_event(env)                     # before the secret is read
    post = _bool_input(env, 'INPUT_POST_COMMENT', 'false')
    server = _server(env)
    ws = _workspace(env)
    rel = env.get('INPUT_WATCH_CONFIG') or ''
    _safe_relative(rel, 'watch-config')
    config = os.path.realpath(os.path.join(ws, rel))
    if not _inside(ws, config) or not os.path.isfile(config):
        raise ActionError('unsafe_path', 'watch-config is a file inside the workspace')
    try:
        entries = vpw.load_watch_config(config)
    except vpw.PayoutWatchError as e:
        raise ActionError(e.code, str(e)) from None
    raw = env.get('INPUT_VALUN_PROFILE_JSON')
    doc = decode_profile(raw)
    derived = _profile_secrets(doc)
    add_masks(derived, out)     # the raw input and the token are a workflow's secrets: the runner masks them already
    secret_values = [v for v in [raw, raw.strip()] + derived + [env.get('INPUT_GITHUB_TOKEN'), env.get('GITHUB_TOKEN')]
                     if isinstance(v, str) and v]
    runner_temp = env.get('RUNNER_TEMP') or None
    home = tempfile.mkdtemp(prefix='valun-home-', dir=runner_temp)
    saved_home = os.environ.get('VALUN_HOME')
    try:
        os.chmod(home, 0o700)
        prof_dir = os.path.join(home, 'profiles')
        os.makedirs(prof_dir, mode=0o700)
        path = os.path.join(prof_dir, 'default.json')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(doc, f)
        os.environ['VALUN_HOME'] = home
        gh = _gh_client(env, gh_client)
        if post and not getattr(gh, 'has_token', False):
            raise ActionError('no_token', 'post-comment needs github-token')
        c = client_factory(path, server) if client_factory else vc.Client(vc.FileStore(path), server)
        book_path = os.path.join(home, vpw.GH_PAYOUTS_FILE)
        try:
            issuers = vpw.open_issuer_clients(entries, server)
            skipped = seed_payout_book(c, gh, entries, book_path)
        except (vpw.PayoutWatchError, vc.ValunError) as e:
            raise ActionError(getattr(e, 'code', 'failed'), f'not started: {e}', 1) from None
        run = [e for e in entries if e['escrow_deal'] not in skipped]
        summary = vpw.run_payout_watch_cycle(c, gh, run, post_comments=post, book_path=book_path, issuer_clients=issuers)
        for escrow, why in sorted(skipped.items()):
            cfg = next(e for e in entries if e['escrow_deal'] == escrow)
            summary['entries'].append({'escrow_deal': escrow, 'repo': cfg['repo'], 'issue': cfg['issue'],
                                       'github_author': cfg['github_author'], 'status': 'failed', 'previous_status': None,
                                       'claim_code': None, 'claimant_id': None, 'deal_id': None, 'deal_status': None,
                                       'amount': None, 'reason': why, 'comment_url': None, 'comment_error': None,
                                       'issuer_consents': None})
            summary['counts']['failed'] = summary['counts'].get('failed', 0) + 1
        code = vpw.cycle_exit_code(summary)
    finally:
        if saved_home is None:
            os.environ.pop('VALUN_HOME', None)
        else:
            os.environ['VALUN_HOME'] = saved_home
        shutil.rmtree(home, ignore_errors=True)
    text = redact(json.dumps(summary, sort_keys=True, ensure_ascii=True), secret_values)
    lines = ['## Valun Action: payout-watch', '', redact(vpw.summary_line(summary), secret_values), '']
    rows = summary.get('entries') or []
    if rows:
        lines += ['| issue | GitHub user | status | deal |', '| --- | --- | --- | --- |']
        for r in rows:
            lines.append(f"| {vgh.md_code(r['repo'] + '#' + str(r['issue']), 120)} | {vgh.md_code(r['github_author'], 40)} | "
                         f"{vgh.md_code(r['status'] or 'github_error', 40)} | {vgh.md_code(r['deal_id'] or '-', 24)} |")
    lines += ['', 'On valun-testnet-1, Credits carry no real-money value.']
    write_outputs(env.get('GITHUB_OUTPUT'), {'ok': 'true' if code == 0 else 'false', 'mode': 'payout-watch',
                                             'summary-json': text})
    append_summary(env.get('GITHUB_STEP_SUMMARY'), '\n'.join(lines) + '\n', secret_values, out=out)
    print(redact(vpw.summary_line(summary), secret_values), file=out)
    return code


# ---------- claim-status ----------
def _issue_from_event(env):
    """The issue or pull request number from the GitHub event payload, or None."""
    try:
        event = read_event(env)
    except ActionError:
        return None
    n = vc.js_safe_int(event.get('number'))
    if n is not None and n >= 1:
        return n
    issue = event.get('issue') if isinstance(event.get('issue'), dict) else {}
    n = vc.js_safe_int(issue.get('number'))
    if n is not None and n >= 1:
        return n
    pr = event.get('pull_request') if isinstance(event.get('pull_request'), dict) else {}
    n = vc.js_safe_int(pr.get('number'))
    if n is not None and n >= 1:
        return n
    return None


def run_claim_status(env, out, *, gh_client=None):
    repo = env.get('INPUT_REPO') or env.get('GITHUB_REPOSITORY') or ''
    if not vpr.repo_ok(repo):
        raise ActionError('bad_input', 'repo (or GITHUB_REPOSITORY) is not owner/repo')
    issue_str = env.get('INPUT_ISSUE_NUMBER') or env.get('INPUT_ISSUE') or ''
    if not issue_str:
        n = _issue_from_event(env)
        if n is not None:
            issue_str = str(n)
    if not _PR_NUMBER_RE.fullmatch(issue_str):
        raise ActionError('bad_input', 'issue-number is a whole number from 1 (set issue-number, issue, or run on an '
                                       'issue/pull_request event)')
    issue = int(issue_str)
    github_author = env.get('INPUT_GITHUB_AUTHOR') or None
    if github_author is not None and not _GITHUB_AUTHOR_RE.fullmatch(github_author):
        raise ActionError('bad_input', 'github-author is a GitHub login (letters, digits and -, 1-39 characters)')
    server = _server(env)
    claimant = env.get('INPUT_CLAIMANT') or None
    gh = _gh_client(env, gh_client)
    c = vc.Client(_AnonStore(), server)
    try:
        result = vgh.inspect_claim_status(c, gh, repo, issue, claimant=claimant, github_author=github_author)
    except vc.ValunError as e:
        raise ActionError(e.code, str(e), 1) from None
    stage = result.get('stage', '')
    bill = result.get('bill') if isinstance(result.get('bill'), dict) else {}
    bill_id = bill.get('bill_id') if isinstance(bill.get('bill_id'), str) else ''
    payout = result.get('payout_deal') if isinstance(result.get('payout_deal'), dict) else {}
    deal_id = payout.get('deal_id') if isinstance(payout.get('deal_id'), str) else ''
    if not deal_id:
        award = bill.get('award') if isinstance(bill.get('award'), dict) else {}
        deal_id = award.get('deal_id') if isinstance(award.get('deal_id'), str) else ''
    next_cmd = result.get('next_command') if isinstance(result.get('next_command'), str) else ''
    secret_values = [env.get('INPUT_GITHUB_TOKEN'), env.get('GITHUB_TOKEN')]
    summary_text = redact(json.dumps(result, sort_keys=True, ensure_ascii=True), secret_values)
    outputs = {'ok': 'true', 'mode': 'claim-status', 'verdict': stage,
               'stage': _sanitize_line(stage), 'bill-id': _sanitize_line(bill_id),
               'deal-id': _sanitize_line(deal_id), 'next-command': _sanitize_line(next_cmd),
               'summary-json': summary_text}
    write_outputs(env.get('GITHUB_OUTPUT'), outputs)
    md = f"## Valun Action: claim-status\n\nBounty claim on {vgh.md_code(repo + '#' + str(issue), 120)}: " \
         f"stage {vgh.md_code(stage, 40)}.\n"
    append_summary(env.get('GITHUB_STEP_SUMMARY'), md, secret_values, out=out)
    print(f"valun claim-status: {repo}#{issue} stage {stage}", file=out)
    return 0


def _http_json_no_redirect(url, *, method='GET', body=None, timeout=15):
    class _NoRedir(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(req.full_url, code, 'Redirect blocked', headers, fp)

    data = json.dumps(body).encode('utf-8') if body is not None else None
    headers = {'Accept': 'application/json', 'User-Agent': 'valun-action-record-outcome/1'}
    if data is not None:
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    with urllib.request.build_opener(_NoRedir()).open(req, timeout=timeout) as r:
        return json.loads(r.read(1_048_576).decode('utf-8'))


def run_record_outcome(env, out, *, gh_client=None, http_get=None, http_post=None):
    """Closed-loop PR outcome reporter (ADR-034 / Wave 71).

    - Zero-secret mode (no INPUT_VALUN_PROFILE_JSON): safe on pull_request_target (closed) or workflow_dispatch.
      Reads the closed PR, scores closed-unmerged diffs with valun-slop-gate/2, discovers active vouch_pr chains on
      `server`, and emits ready-to-sign `valun endorse outcome` commands in outputs and step summary.
    - Signed posting mode (INPUT_VALUN_PROFILE_JSON set): calls refuse_unsafe_secret_event(env) BEFORE reading the
      secret (refusing pull_request / pull_request_target with exit 2), signs valun-pr-outcome/1 with pinned head_sha,
      and POSTs to /pilot/v1/endorse/outcome.
    """
    raw_profile = env.get('INPUT_VALUN_PROFILE_JSON') or ''
    profile = None
    secret_values = [env.get('INPUT_GITHUB_TOKEN'), env.get('GITHUB_TOKEN')]
    if raw_profile.strip():
        refuse_unsafe_secret_event(env)
        profile = decode_profile(raw_profile)
        secret_values.extend(_profile_secrets(profile))
        secret_values.append(raw_profile.strip())

    network = _network(env)
    server = _server(env)
    event = read_event(env)
    repo = env.get('INPUT_REPO') or env.get('GITHUB_REPOSITORY') or ''
    if not vpr.repo_ok(repo):
        base = event.get('pull_request') if isinstance(event.get('pull_request'), dict) else {}
        base = base.get('base') if isinstance(base.get('base'), dict) else {}
        base = base.get('repo') if isinstance(base.get('repo'), dict) else {}
        repo = base.get('full_name') if isinstance(base.get('full_name'), str) else ''
    if not vpr.repo_ok(repo):
        raise ActionError('bad_input', 'repo (or GITHUB_REPOSITORY) is not owner/repo')

    gh = _gh_client(env, gh_client)
    pr = event.get('pull_request') if isinstance(event.get('pull_request'), dict) else None
    if pr is not None and vc.js_safe_int(pr.get('number')) is not None:
        number = vc.js_safe_int(pr.get('number'))
    else:
        number = _pr_number(env, event)
        try:
            pr = gh.get_pull_request(repo, number)
        except vgh.GitHubError as e:
            raise ActionError(f'github_{e.code}', f'the pull request could not be read: {e}') from None

    is_merged = pr.get('merged') is True or bool(pr.get('merged_at'))
    is_closed = str(pr.get('state') or '').lower() == 'closed' or is_merged
    if not is_closed:
        summary = {'protocol': 'valun-action-record-outcome/1', 'ok': True, 'repo': repo, 'pr_number': number,
                   'outcome': 'open_skipped', 'matched_chains': [], 'recorded': []}
        summary_text = redact(json.dumps(summary, sort_keys=True, ensure_ascii=True), secret_values)
        write_outputs(env.get('GITHUB_OUTPUT'), {'ok': 'true', 'mode': 'record-outcome', 'verdict': 'open_skipped',
                                                 'summary-json': summary_text})
        print(f'valun record-outcome: {repo}#{number} is still open; skipped', file=out)
        return 0

    head_sha = None
    head_obj = pr.get('head') if isinstance(pr.get('head'), dict) else {}
    raw_sha = head_obj.get('sha')
    if isinstance(raw_sha, str) and re.fullmatch(r'[0-9a-fA-F]{40}', raw_sha.strip()):
        head_sha = raw_sha.strip().lower()

    proof_diff = None
    if is_merged:
        outcome = 'merged'
    else:
        try:
            diff_text = gh.get_pull_request_diff(repo, number)
        except vgh.GitHubError:
            diff_text = ''
        slop = vgate.evaluate_pr_slop_gate({'diff': diff_text}) if diff_text else {'slop_detected': False, 'score': 0}
        if slop.get('slop_detected') and int(slop.get('score') or 0) >= 50:
            outcome = 'slop_rejected'
            proof_diff = diff_text
        else:
            outcome = 'closed_unmerged'

    get_fn = http_get or (lambda u: _http_json_no_redirect(u, method='GET'))
    post_fn = http_post or (lambda u, b: _http_json_no_redirect(u, method='POST', body=b))
    target_ref = f'{repo}#{number}'
    target_low = target_ref.lower()

    matched = []
    try:
        endorse_data = get_fn(f"{server.rstrip('/')}/pilot/v1/endorse")
    except Exception:  # noqa: BLE001
        endorse_data = {}
    for grp in ('independent', 'operator_and_team', 'unknown'):
        for ch in ((endorse_data.get(grp) or {}).get('chains') or []):
            if not isinstance(ch, dict):
                continue
            cid = ch.get('chain_id')
            if not isinstance(cid, str) or not vend.ENDORSE_ID_RE.fullmatch(cid):
                continue
            for hop in (ch.get('hops') or []):
                if not isinstance(hop, dict):
                    continue
                hidx = vc.js_safe_int(hop.get('hop_index'))
                if hidx is None or not (1 <= hidx <= 32):
                    continue
                hop_target = hop.get('target_ref')
                if hop.get('purpose') == 'vouch_pr' and isinstance(hop_target, str) and hop_target.lower() == target_low:
                    uhandle = hop.get('endorser_handle')
                    matched.append({
                        'chain_id': cid,
                        'hop_index': hidx,
                        'target_ref': target_ref,
                        'underwriter_handle': uhandle if isinstance(uhandle, str) and vpr.HANDLE_RE.fullmatch(uhandle) else None,
                    })

    recorded = []
    commands = []
    for item in matched:
        cid = item['chain_id']
        hidx = int(item['hop_index'])
        tref = item['target_ref']
        head_flag = f' --head-sha {head_sha}' if head_sha else ''
        commands.append(f'valun endorse outcome --chain {cid} --hop {hidx} --target {tref} --outcome {outcome}{head_flag} --post {server}')
        if profile is not None:
            handle = profile.get('handle')
            secret_hex = profile.get('secret')
            if not (isinstance(handle, str) and vpr.HANDLE_RE.fullmatch(handle)):
                raise ActionError('bad_profile', 'the profile is missing a valid handle for signing PR outcomes')
            ev_sha = vec.sha256(proof_diff) if proof_diff else (vec.sha256(head_sha) if head_sha else '0' * 64)
            signed_outcome = vend.sign_pr_outcome({
                'network': network,
                'chain_id': cid,
                'hop_index': hidx,
                'target_ref': tref,
                'outcome': outcome,
                'attester_handle': handle,
                'evidence_sha256': ev_sha,
            }, secret_hex)
            body = dict(signed_outcome)
            if proof_diff:
                body['proof_diff'] = proof_diff
            if head_sha:
                body['head_sha'] = head_sha
            resp = post_fn(f"{server.rstrip('/')}/pilot/v1/endorse/outcome", body)
            recorded.append({'chain_id': cid, 'hop_index': hidx, 'canonical': bool(resp.get('canonical')), 'ok': bool(resp.get('ok'))})

    summary = {
        'protocol': 'valun-action-record-outcome/1',
        'ok': True,
        'repo': repo,
        'pr_number': number,
        'head_sha': head_sha,
        'outcome': outcome,
        'matched_chains': matched,
        'recorded': recorded,
        'commands': commands,
        'mode_used': 'signed_post' if profile is not None else 'dry_run_no_secret',
    }
    summary_text = redact(json.dumps(summary, sort_keys=True, ensure_ascii=True), secret_values)
    outputs = {
        'ok': 'true',
        'mode': 'record-outcome',
        'verdict': _sanitize_line(outcome),
        'next-command': _sanitize_line(commands[0]) if commands else '',
        'summary-json': summary_text,
    }
    write_outputs(env.get('GITHUB_OUTPUT'), outputs)
    md_lines = [
        f'## Valun Action: record-outcome ({vgh.md_code(outcome, 32)})',
        '',
        f'- **Pull Request:** {vgh.md_code(target_ref, 120)} · **Head SHA:** {vgh.md_code(head_sha or "unknown", 44)}',
        f'- **Matched `vouch_pr` chains:** {len(matched)} · **Posted:** {len(recorded)} ({summary["mode_used"]})',
    ]
    if commands and not recorded:
        md_lines.extend(['', 'Run with an enrolled attester key to record on the live scorecard:', '', f'```bash\n{commands[0]}\n```'])
    append_summary(env.get('GITHUB_STEP_SUMMARY'), '\n'.join(md_lines) + '\n', secret_values, out=out)
    print(f'valun record-outcome: {target_ref} -> {outcome} (matched={len(matched)}, posted={len(recorded)})', file=out)
    return 0


# ---------- entry point ----------
def main(env=None, out=None, **deps):
    env = os.environ if env is None else env
    out = out or sys.stdout
    mode = env.get('INPUT_MODE') or 'gate-pr'
    secret_values = [env.get('INPUT_GITHUB_TOKEN'), env.get('GITHUB_TOKEN')]
    try:
        if mode not in MODES:
            raise ActionError('bad_input', f"mode is one of {', '.join(MODES)}")
        if mode == 'gate-pr':
            return run_gate_pr(env, out, **{k: v for k, v in deps.items() if k in ('gh_client', 'valun_client')})
        if mode == 'unified-gate':
            return run_unified_gate(env, out, **{k: v for k, v in deps.items() if k in ('gh_client', 'remote_evaluator')})
        if mode == 'audit-pr':
            return run_audit_pr(env, out, **{k: v for k, v in deps.items() if k in ('gh_client',)})
        if mode == 'claim-status':
            return run_claim_status(env, out, **{k: v for k, v in deps.items() if k in ('gh_client',)})
        if mode == 'record-outcome':
            return run_record_outcome(env, out, **{k: v for k, v in deps.items() if k in ('gh_client', 'http_get', 'http_post')})
        if mode == 'verify-bundles':
            return run_verify_bundles(env, out)
        return run_payout_watch(env, out, **{k: v for k, v in deps.items() if k in ('gh_client', 'client_factory')})
    except ActionError as e:
        shown_mode = mode if mode in MODES else 'unknown'
        message = redact(f'{e.code}: {e}', [v for v in secret_values if v])
        print(f'::error::{command_text(f"valun {shown_mode}: {message}")}', file=out)
        try:
            write_outputs(env.get('GITHUB_OUTPUT'), {'ok': 'false', 'mode': shown_mode,
                                                     'summary-json': json.dumps({'error': e.code, 'message': message},
                                                                                sort_keys=True, ensure_ascii=True)})
            append_summary(env.get('GITHUB_STEP_SUMMARY'), f'## Valun Action: {shown_mode}\n\nRefused '
                                                           f'({vgh.md_code(e.code, 60)}): {vgh.md_code(message, 600)}\n',
                           out=out)
        except (ActionError, OSError):
            pass
        return e.status


if __name__ == '__main__':
    sys.exit(main())
