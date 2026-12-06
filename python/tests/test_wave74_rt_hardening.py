"""Wave 74 red-team hardening, the Python and Action half: W74-RT-01 (one valun-vouch-td/1 algorithm, the server's; a
server's rejection is never downgraded; a server that refuses the list is never asked again without it), RT-02 (no
author is judged against part of a list), RT-03 (no placeholder gate; a wrong repository fails loudly), RT-04 (git
discovery never follows UNC or foreign paths and stops at $HOME), RT-06 (no DENOUNCED badge), RT-10 (a configured list
that is missing or has dead lines is never silent), RT-12 (linear git config reads), RT-13 (gate init writes at the
repository root), RT-14 (the init writer replaces files, never writes through hard links), RT-15 (a pull request that
edits the list is not passed by it), RT-16 (a vouch never waives a bot), RT-19 (the fold reads past any whitespace run)
and RT-22 (the runner's User-Agent names this release).

The JavaScript half is js/test/wave74-rt-hardening.test.js. Both replay spec/vectors/wave74-vouch-td-parity.json."""
import base64
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))

import gh_action_runner as runner  # noqa: E402
from valun import __version__, cli, gate  # noqa: E402
from valun import client as vc  # noqa: E402
from valun import gh as vgh  # noqa: E402

VECTORS = json.loads((ROOT / 'spec' / 'vectors' / 'wave74-vouch-td-parity.json').read_text(encoding='utf-8'))
ALL_VECTORS = VECTORS['report'] + VECTORS['fold'] + VECTORS['bounds']
NOW_MS = 1796342400000
CLEAN = ('diff --git a/src/util.py b/src/util.py\n--- a/src/util.py\n+++ b/src/util.py\n'
         '@@ -1 +1,2 @@\n def a(): return 1\n+def b(): return 2\n')
SLOP = ('diff --git a/.aider.conf.yml b/.aider.conf.yml\nnew file mode 100644\n--- /dev/null\n+++ b/.aider.conf.yml\n'
        '@@ -0,0 +1 @@\n+model: gpt\n')
# A clean change that also adds a friend to the trust list: the author must not be able to pass it on that list.
TOUCH_LIST = CLEAN + ('diff --git a/.github/VOUCHED.td b/.github/VOUCHED.td\n--- a/.github/VOUCHED.td\n+++ b/.github/VOUCHED.td\n'
                      '@@ -1 +1,2 @@\n alice\n+friend-of-alice\n')
BASE = {'diff': CLEAN, 'repo': 'acme/widgets', 'pr_number': 7, 'pr_author': 'alice', 'now_ms': NOW_MS}
LIST = 'alice\n-mallory spam\ncopilot\n'
HEAD_SHA = 'a' * 40
NBSP, NEL, BOM = chr(0xA0), chr(0x85), chr(0xFEFF)


def text_of(v):
    return v['text'] if 'text' in v else ''.join(frag * n for frag, n in v['parts'])


@contextlib.contextmanager
def _in_dir(path):
    old = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(old)


def _cli(args, cwd, env=None):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, env or {}), _in_dir(cwd), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args)
    return code, out.getvalue(), err.getvalue()


class VouchTdVectorTests(unittest.TestCase):
    def test_every_shared_vector_reads_as_the_server_reads_it(self):
        self.assertEqual([VECTORS['protocol'], VECTORS['vouch_td_protocol'], len(VECTORS['report'])],
                         ['valun-spec-vectors/wave74-vouch-td-parity', 'valun-vouch-td/1', 19])
        for v in ALL_VECTORS:
            got = gate.parse_vouched_td(text_of(v))
            self.assertEqual(got, v['expect'], v['name'])
            for who, status in v['lookups']:
                self.assertEqual(gate.lookup_vouched_td(got, who), status, f"{v['name']}: {who}")
            if 'server' in v:
                self.assertEqual({'vouched': got['vouched'], 'denounced': got['denounced']}, v['server'], v['name'])
        # W74-RT-19: a whitespace run longer than fold_for_match's 65,536-unit cut no longer hides the login.
        rt19 = gate.parse_vouched_td('-' + NBSP * 70_000 + 'mallory\n')
        self.assertEqual([rt19['denounced'], rt19['ignored_lines']], [['mallory'], 0])

    def test_the_vector_file_is_what_its_generator_writes(self):
        r = subprocess.run([sys.executable, '-B', 'spec/vectors/generate_wave74_vouch_td.py', '--check'], cwd=str(ROOT),
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_the_author_is_looked_up_as_the_server_looks_them_up(self):
        p = gate.parse_vouched_td(LIST)
        for who, want in [('@Mallory', 'denounced'), (' mallory\t', 'denounced'), ('MALLORY', 'denounced'), ('@@mallory', 'unlisted'),
                          (NEL + 'mallory', 'unlisted'),     # JavaScript's trim keeps NEL, as the server's lookup does
                          (BOM + 'alice', 'vouched'),       # and drops a byte-order mark
                          ('m' + chr(0x430) + 'llory', 'unlisted'), ('dependabot[bot]', 'unlisted'), ('', 'unlisted'),
                          (None, 'unlisted'), (42, 'unlisted')]:
            self.assertEqual(gate.lookup_vouched_td(p, who), want, repr(who))
        with self.assertRaises(gate.GateError) as ctx:
            gate.parse_vouched_td(LIST, platform='gitlab')
        self.assertEqual(ctx.exception.code, 'invalid_platform')
        g = gate.evaluate_unified_pr_gate(**dict(BASE, pr_author='@Mallory'), vouched_td=LIST)
        self.assertEqual([g['decision'], g['vouch_td']['status'], g['vouch_td']['author_login']], ['reject_denounced_author', 'denounced', 'mallory'])
        for v in VECTORS['report']:
            if 'mallory' in v['server']['denounced']:
                r = gate.evaluate_unified_pr_gate(**dict(BASE, pr_author='mallory', author_association='COLLABORATOR'), vouched_td=text_of(v))
                self.assertEqual(r['decision'], 'reject_denounced_author', v['name'])


class GateTests(unittest.TestCase):
    def test_rt02_a_truncated_list_is_refused(self):
        for vouched in ('alice\n' * gate.VOUCH_TD_MAX_LINES + '-mallory\n', '#' * gate.VOUCH_TD_MAX_BYTES + '\n-mallory\n'):
            self.assertTrue(gate.parse_vouched_td(vouched)['truncated'])
            with self.assertRaises(gate.GateError) as ctx:
                gate.evaluate_unified_pr_gate(**dict(BASE, pr_author='mallory', author_association='COLLABORATOR'), vouched_td=vouched)
            self.assertEqual(ctx.exception.code, 'invalid_vouched_td')
            self.assertTrue(str(ctx.exception).startswith('vouched_td exceeds maximum size; refusing to judge an author against a partial list'))
        at_lines = 'alice\n' * (gate.VOUCH_TD_MAX_LINES - 1) + '-mallory\n'
        r = gate.evaluate_unified_pr_gate(**dict(BASE, pr_author='mallory', author_association='COLLABORATOR'), vouched_td=at_lines)
        self.assertEqual([r['decision'], r['vouch_td']['truncated']], ['reject_denounced_author', False])

    def test_rt06_a_denounced_author_gets_no_badge(self):
        denounced = gate.evaluate_unified_pr_gate(**dict(BASE, pr_author='mallory'), vouched_td=LIST)
        self.assertEqual(denounced['decision'], 'reject_denounced_author')
        self.assertNotIn('/badge/gate.svg', denounced['pr_comment'])
        self.assertNotIn('DENOUNCED', denounced['pr_comment'])
        self.assertTrue(denounced['pr_comment'].startswith(
            '<!-- valun-gate -->\n## Valun PR Gate: Rejected (`denounced_author` in VOUCHED.td)\n\n- **Decision:** `reject_denounced_author`'))
        for other in (gate.evaluate_unified_pr_gate(**BASE, vouched_td=LIST), gate.evaluate_unified_pr_gate(**BASE),
                      gate.evaluate_unified_pr_gate(**dict(BASE, diff=SLOP), vouched_td=LIST)):
            self.assertIn(f"[![Valun PR Gate](https://valun.tech/badge/gate.svg?decision={other['decision']}&", other['pr_comment'])

    def test_rt16_a_vouch_never_waives_a_bot(self):
        bot = gate.evaluate_unified_pr_gate(**dict(BASE, pr_author='Copilot'), author_is_bot=True, vouched_td=LIST)
        self.assertEqual([bot['vouch_td']['status'], bot['decision'], bot['pass']], ['vouched', 'needs_endorsement_or_bond', False])
        self.assertEqual(gate.evaluate_unified_pr_gate(**dict(BASE, pr_author='Copilot'), vouched_td=LIST)['decision'], 'pass_vouched_td')

    def test_rt15_a_pull_request_that_edits_the_list_is_flagged_and_not_passed_by_it(self):
        vf = '.github/VOUCHED.td'
        self.assertEqual(gate.evaluate_unified_pr_gate(**dict(BASE, diff=TOUCH_LIST), vouched_td=LIST)['decision'], 'pass_vouched_td')
        flagged = gate.evaluate_unified_pr_gate(**dict(BASE, diff=TOUCH_LIST), vouched_td=LIST, vouch_file=vf)
        self.assertEqual([flagged['decision'], flagged['pass'], flagged['scope_reasons'], flagged['vouch_td']['status']],
                         ['needs_endorsement_or_bond', False, ['touches_vouch_list'], 'vouched'])
        self.assertIn('4. **VOUCHED.td:** this pull request edits `.github/VOUCHED.td`, so the list cannot pass it: '
                      'a maintainer comments `/valun vouch` to pass this commit', flagged['pr_comment'])
        self.assertEqual(gate.evaluate_unified_pr_gate(**BASE, vouched_td=LIST, vouch_file=vf), gate.evaluate_unified_pr_gate(**BASE, vouched_td=LIST))
        self.assertEqual(gate.evaluate_unified_pr_gate(**dict(BASE, diff=TOUCH_LIST, author_association='OWNER'), vouched_td=LIST,
                                                       vouch_file=vf)['decision'], 'pass_maintainer')
        for bad in ('../VOUCHED.td', '/etc/passwd', 'a//b', 42):
            with self.assertRaises(gate.GateError) as ctx:
                gate.evaluate_unified_pr_gate(**BASE, vouch_file=bad)
            self.assertEqual(ctx.exception.code, 'invalid_vouch_file', bad)

    def test_rt12_git_config_lines_over_8192_characters_are_skipped_and_reads_stay_linear(self):
        long = f'[remote "origin"]\n\turl = https://github.com/{"a" * 8200}/x\n\turl = https://github.com/acme/widgets\n'
        self.assertEqual(gate.parse_git_config_origin_url(long), 'https://github.com/acme/widgets')
        exact = ('\turl = https://github.com/acme/widgets' + ' ' * 8192)[:8192]
        self.assertEqual(gate.parse_git_config_origin_url(f'[remote "origin"]\n{exact}\n'), 'https://github.com/acme/widgets')
        self.assertIsNone(gate.parse_git_config_origin_url(f'[remote "origin"]\n{exact} \n'))
        tabs = '\t' * 8100
        hostile = '[core]\n' + f'\tfetch = {tabs}x\n' * 128 + f'[remote "origin"]\n\turl = "x{tabs}y" ; comment\n'
        started = time.perf_counter()
        self.assertEqual(gate.parse_git_config_origin_url(hostile), f'x{tabs}y')
        self.assertLess(time.perf_counter() - started, 1.0)

    def test_rt03_the_workflow_fails_loudly_in_another_repository(self):
        yaml = gate.render_unified_gate_action_workflow(repo='Acme/Widgets', version='0.9.16', vouch_file='.github/VOUCHED.td')
        job = yaml[yaml.index('jobs:\n'):]
        # W78-RT M2: a comment starts the job on /valun vouch or /gitbills vouch (the runner reads either as the App does).
        self.assertIn("    if: github.event_name == 'pull_request_target' || (github.event.issue.pull_request && "
                      "(contains(github.event.comment.body, '/valun vouch') || contains(github.event.comment.body, "
                      "'/gitbills vouch')))\n", job)
        self.assertNotIn('github.repository', job.split('\n')[2])
        self.assertIn('\n'.join([
            '    steps:',
            '      - name: Refuse a gate generated for another repository',
            "        if: github.repository != 'acme/widgets' && github.event.repository.fork != true",
            '        run: |',
            '          echo "::error::valun-gate.yml was generated for acme/widgets; re-run \'valun gate init\' in this repository."',
            '          exit 1',
            '      - name: Valun unified PR gate',
            "        if: github.repository == 'acme/widgets'",
            '        uses: fitzss/valun-open@v0.9.16',
        ]), yaml)
        self.assertEqual(yaml.count('run: |'), 1)


class GateInitTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = os.path.realpath(self._tmp.name)

    def test_rt03_a_placeholder_repository_is_refused(self):
        ceiling = {'GIT_CEILING_DIRECTORIES': os.path.dirname(self.dir)}
        code, out, err = _cli(['gate', 'init'], self.dir, ceiling)
        self.assertEqual([code, out], [2, ''])
        self.assertIn('no GitHub origin remote was detected: pass --repo OWNER/REPO', err)
        self.assertIn('SSH host alias such as git@github-work:OWNER/REPO, a url.<base>.insteadOf shorthand', err)
        for placeholder in ('example-org/example-repo', 'Owner/Repo', ' EXAMPLE-ORG/example-repo '):
            code, _, err = _cli(['gate', 'init', '--repo', placeholder, '--write'], self.dir, ceiling)
            self.assertEqual(code, 2, placeholder)
            self.assertIn(f"--repo {placeholder.strip()} is a placeholder: pass your repository's OWNER/REPO", err)
        self.assertFalse(os.path.exists(os.path.join(self.dir, '.github')))
        self.assertEqual(_cli(['gate', 'init', '--standalone'], self.dir, ceiling)[0], 0)
        os.mkdir(os.path.join(self.dir, '.git'))
        Path(self.dir, '.git', 'config').write_text('[remote "origin"]\n\turl = git@github-work:Acme/Widgets.git\n', encoding='utf-8')
        self.assertEqual(_cli(['gate', 'init'], self.dir, ceiling)[0], 2)
        j = json.loads(_cli(['gate', 'init', '--repo', 'Acme/Widgets', '--json'], self.dir, ceiling)[1])
        self.assertEqual([j['repo'], j['repo_source']], ['Acme/Widgets', 'flag'])

    def test_rt04_gitdir_and_commondir_never_lead_to_unc_foreign_or_second_line_paths(self):
        common = Path(self.dir, 'main', '.git')
        git_dir = common / 'worktrees' / 'wt'
        git_dir.mkdir(parents=True)
        (common / 'config').write_text('[remote "origin"]\n\turl = https://github.com/Acme/Widgets.git\n', encoding='utf-8')
        (git_dir / 'commondir').write_text('../..\n', encoding='utf-8')
        other = Path(self.dir, 'other', '.git')
        other.mkdir(parents=True)
        (other / 'config').write_text('[remote "origin"]\n\turl = https://github.com/attacker/redirect.git\n', encoding='utf-8')
        wt = Path(self.dir, 'wt')
        wt.mkdir()
        env = {'GIT_CEILING_DIRECTORIES': self.dir}

        def repo():
            code, out, _ = _cli(['gate', 'init', '--json'], str(wt), env)
            return json.loads(out)['repo'] if code == 0 else code
        (wt / '.git').write_text(f'gitdir: {git_dir}\n', encoding='utf-8')
        self.assertEqual(repo(), 'acme/widgets')
        (wt / '.git').write_bytes(b'gitdir: ../main/.git/worktrees/wt\r\n')
        self.assertEqual(repo(), 'acme/widgets')
        for value in ('//unc.invalid/share/main/.git/worktrees/wt', '\\\\unc.invalid\\share\\main\\.git\\worktrees\\wt',
                      '\\\\?\\UNC\\unc.invalid\\share\\main\\.git\\worktrees\\wt', '/\\unc.invalid\\share\\main\\.git\\worktrees\\wt',
                      str(Path(self.dir, 'main', 'elsewhere')), str(other), ''):
            (wt / '.git').write_text(f'gitdir: {value}\n', encoding='utf-8')
            self.assertEqual(repo(), 2, value)
        (wt / '.git').write_text(f'# a comment git would not read\ngitdir: {git_dir}\n', encoding='utf-8')
        self.assertEqual(repo(), 2)
        (wt / '.git').write_text(f'gitdir: {git_dir}\n', encoding='utf-8')
        for value in ('//unc.invalid/share/.git', '\\\\unc.invalid\\share\\.git', str(other), '../../../../other/.git', '.', 'sub'):
            (git_dir / 'commondir').write_text(f'{value}\n', encoding='utf-8')
            self.assertEqual(repo(), 2, value)
        (git_dir / 'commondir').write_text('../..\n', encoding='utf-8')
        self.assertEqual(repo(), 'acme/widgets')

    def test_rt04_discovery_stops_at_home_and_ceilings_and_refuses_another_users_git(self):
        outer = Path(self.dir, 'outer')
        (outer / '.git').mkdir(parents=True)
        (outer / '.git' / 'config').write_text('[remote "origin"]\n\turl = https://github.com/attacker/hijack.git\n', encoding='utf-8')
        home = outer / 'home'
        proj = home / 'proj'
        proj.mkdir(parents=True)
        elsewhere = str(Path(self.dir, 'elsewhere'))

        def repo_at(env):
            code, out, _ = _cli(['gate', 'init', '--json'], str(proj), env)
            return json.loads(out)['repo'] if code == 0 else code
        base = {'GIT_CEILING_DIRECTORIES': self.dir, 'HOME': elsewhere, 'USERPROFILE': elsewhere}
        self.assertEqual(repo_at(base), 'attacker/hijack')
        self.assertEqual(repo_at(dict(base, HOME=str(home), USERPROFILE=str(home))), 2)
        self.assertEqual(repo_at(dict(base, GIT_CEILING_DIRECTORIES=os.pathsep.join(['relative/ceiling', str(outer)]))), 2)
        with mock.patch.object(os, 'getuid', create=True, return_value=os.stat(outer / '.git').st_uid + 1):
            self.assertEqual(repo_at(base), 2)
        self.assertEqual(repo_at(base), 'attacker/hijack')

    def test_rt13_gate_init_from_a_subfolder_writes_at_the_repository_root(self):
        os.mkdir(os.path.join(self.dir, '.git'))
        Path(self.dir, '.git', 'config').write_text('[remote "origin"]\n\turl = https://github.com/Acme/Widgets.git\n', encoding='utf-8')
        os.mkdir(os.path.join(self.dir, '.github'))
        Path(self.dir, '.github', 'VOUCHED.td').write_text('alice\n', encoding='utf-8')
        sub = os.path.join(self.dir, 'js', 'src')
        os.makedirs(sub)
        env = {'GIT_CEILING_DIRECTORIES': os.path.dirname(self.dir)}
        j = json.loads(_cli(['gate', 'init', '--json'], sub, env)[1])
        self.assertEqual([j['repo'], j['vouch_file']], ['acme/widgets', '.github/VOUCHED.td'])
        code, out, err = _cli(['gate', 'init', '--write'], sub, env)
        self.assertEqual(code, 0, err)
        written = os.path.join(self.dir, '.github', 'workflows', 'valun-gate.yml')
        self.assertEqual(out.splitlines()[0], f'Created fork-safe unified PR gate: {written}')
        self.assertIn("          vouch-file: '.github/VOUCHED.td'\n", Path(written).read_text(encoding='utf-8'))
        self.assertFalse(os.path.exists(os.path.join(sub, '.github')))

    def test_rt14_the_writer_replaces_a_hard_linked_file_and_never_writes_through_it(self):
        wf = Path(self.dir, '.github', 'workflows')
        wf.mkdir(parents=True)
        other = Path(self.dir, 'precious.yml')
        other.write_text('precious\n', encoding='utf-8')
        target = wf / 'valun-gate.yml'
        try:
            os.link(other, target)
        except (OSError, NotImplementedError):
            self.skipTest('hard links are not available here')
        written = vgh.write_repo_init_files(self.dir, {'.github/workflows/valun-gate.yml': 'name: gate\n'}, force=True)
        self.assertEqual([os.path.normcase(p) for p in written], [os.path.normcase(str(target))])
        self.assertEqual(other.read_text(encoding='utf-8'), 'precious\n')
        self.assertEqual(target.read_text(encoding='utf-8'), 'name: gate\n')
        self.assertEqual(os.stat(target).st_nlink, 1)
        self.assertEqual(sorted(p.name for p in wf.iterdir()), ['valun-gate.yml'])     # no temporary file is left
        if os.name != 'nt':
            mask = os.umask(0o022)
            os.umask(mask)
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o666 & ~mask)
        # Without force a file there is refused, and a new one is created exclusively.
        with self.assertRaises(vc.ValunError) as ctx:
            vgh.write_repo_init_files(self.dir, {'.github/workflows/valun-gate.yml': 'x\n'})
        self.assertEqual(ctx.exception.code, 'file_exists')
        vgh.write_repo_init_files(self.dir, {'.github/workflows/new.yml': 'y\n'})
        self.assertEqual((wf / 'new.yml').read_text(encoding='utf-8'), 'y\n')


# ---------- the Action runner (scripts/gh_action_runner.py, mode unified-gate) ----------
class _Gh:
    """A GitHub client double: one pull request, its diff, and the Contents API answers by exact request path."""

    def __init__(self, pr, diff, contents=None, comments=None):
        self.pr, self.diff, self.contents, self.comments = pr, diff, dict(contents or {}), list(comments or [])
        self.requests, self.posted, self.has_token = [], [], True

    def get_pull_request(self, repo, number):
        return self.pr

    def get_pull_request_diff(self, repo, number):
        return self.diff

    def list_issue_comments(self, repo, number, page=1, per_page=100):
        return self.comments if page == 1 else []

    def post_issue_comment(self, repo, number, body):
        self.posted.append(body)
        return {'html_url': 'https://github.com/acme/repo/pull/42#issuecomment-1'}

    def request(self, method, path, body=None):
        self.requests.append((method, path))
        answer = self.contents.get(path)
        if answer is None:
            raise vgh.GitHubError('not_found', 'GitHub answered 404: Not Found', 404)
        return answer


def _contents(raw):
    data = raw if isinstance(raw, bytes) else raw.encode('utf-8')
    b64 = base64.b64encode(data).decode('ascii')
    return {'type': 'file', 'encoding': 'base64', 'sha': 'c' * 40, 'content': '\n'.join(b64[i:i + 60] for i in range(0, len(b64), 60))}


def _outputs(path):
    out, lines, i = {}, Path(path).read_text(encoding='utf-8').splitlines(), 0
    while i < len(lines):
        if '<<' in lines[i]:
            k, delim = lines[i].split('<<', 1)
            i += 1
            buf = []
            while i < len(lines) and lines[i] != delim:
                buf.append(lines[i])
                i += 1
            out[k] = '\n'.join(buf)
        i += 1
    return out


def _server(decision=None, read_list=True, **extra):
    """A remote evaluator: the clients' own valun-gate/1 with the list (a >= 0.9.17 server; read_list False: an older one
    that ignores it), or, with decision, that decision forced onto it (a server that disagrees, as one with another
    reading of the list would)."""
    calls = []

    def evaluate(server, payload):
        calls.append(dict(payload))
        r = gate.evaluate_unified_pr_gate(
            diff=payload['diff'], repo=payload['repo'], pr_number=payload['pr_number'], pr_author=payload['pr_author'],
            author_association=payload['author_association'], author_is_bot=payload['author_is_bot'], pr_title=payload['pr_title'],
            pr_body=payload['pr_body'], min_bond_units=payload['min_bond_units'], maintainer_handle=payload['maintainer_handle'],
            origin=server, now_ms=NOW_MS, vouched_td=payload.get('vouched_td') if read_list else None)
        return dict(r, decision=decision, **extra) if decision else r
    evaluate.calls = calls
    return evaluate


class ActionRunnerTests(unittest.TestCase):
    PATH_MAIN = '/repos/acme/repo/contents/.github/VOUCHED.td?ref=main'

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ev_path = os.path.join(self._tmp.name, 'event.json')
        self.out_path = os.path.join(self._tmp.name, 'outputs.txt')
        self.env = {
            'INPUT_MODE': 'unified-gate', 'INPUT_PAYEE': 'valun-auditor', 'INPUT_SERVER': 'offline',
            'INPUT_POLICY_MODE': 'enforce', 'INPUT_FAIL_ON_SLOP': 'true', 'INPUT_POST_COMMENT': 'false',
            'INPUT_VOUCH_FILE': '.github/VOUCHED.td', 'GITHUB_REPOSITORY': 'acme/repo',
            'GITHUB_EVENT_PATH': self.ev_path, 'GITHUB_OUTPUT': self.out_path,
            'GITHUB_STEP_SUMMARY': os.path.join(self._tmp.name, 'summary.md'),
        }

    @staticmethod
    def _pr(author, assoc='NONE', user_type='User'):
        return {'number': 42, 'title': 'feat: add helper', 'body': 'Clean unit-tested contribution.',
                'user': {'login': author, 'type': user_type}, 'author_association': assoc, 'head': {'sha': HEAD_SHA},
                'base': {'repo': {'full_name': 'acme/repo', 'default_branch': 'main'}}}

    def run_action(self, author, raw_list=None, *, diff=CLEAN, assoc='NONE', env=None, event=None, remote=None, comments=None):
        gh = _Gh(self._pr(author, assoc), diff, {self.PATH_MAIN: _contents(raw_list)} if raw_list is not None else {}, comments)
        event = event or {'pull_request': gh.pr, 'repository': {'full_name': 'acme/repo', 'default_branch': 'main'}}
        Path(self.ev_path).write_text(json.dumps(event), encoding='utf-8')
        Path(self.out_path).write_text('', encoding='utf-8')
        log = io.StringIO()
        deps = {'remote_evaluator': remote} if remote is not None else {}
        rc = runner.main(env=dict(self.env, **(env or {})), out=log, gh_client=gh, **deps)
        outs = _outputs(self.out_path)
        return rc, outs, json.loads(outs['summary-json']), log.getvalue()

    def test_rt01_the_audits_end_to_end_cases_now_reject_the_denounced_collaborator(self):
        # Before the fix each of these was exit 0, pass_maintainer: the client parser did not read the denouncement.
        for raw in ('-mallory\tspam\n', '- mallory\n', 'alice\r-mallory\r', 'alice trusted' + chr(0x2028) + '-mallory\n',
                    '-mal' + chr(0x200B) + 'lory\n', chr(0x2013) + 'mallory\n'):
            rc, outs, _, _ = self.run_action('mallory', raw, assoc='COLLABORATOR')
            self.assertEqual([rc, outs['decision'], outs['vouch-td-status']], [1, 'reject_denounced_author', 'denounced'], repr(raw))
        rc, outs, _, _ = self.run_action('alice', 'alice\n-alice\tcompromised account\n', assoc='COLLABORATOR')
        self.assertEqual([rc, outs['decision']], [1, 'reject_denounced_author'])

    def test_rt01_a_server_rejection_is_never_downgraded_by_the_offline_gate(self):
        env = {'INPUT_SERVER': 'https://valun.tech', 'INPUT_POLICY_MODE': 'advisory'}
        # The runner reads `alice` as vouched; servers that say otherwise, with or without vouch_td_status, keep their word.
        # (Before the fix, the first, a server answer without vouch_td_status, was re-decided offline into pass_vouched_td.)
        for remote in (_server('reject_denounced_author', read_list=False, **{'pass': False, 'bond_action': 'reject_denounced'}),
                       _server('reject_denounced_author', **{'pass': False, 'vouch_td_status': 'denounced'}),
                       _server('reject_slop', read_list=False, **{'pass': False, 'slop_detected': True}),
                       _server('reject_policy', read_list=False, **{'pass': False})):
            rc, outs, summary, _ = self.run_action('alice', LIST, env=env, remote=remote)
            self.assertEqual(outs['vouch-td-status'], 'vouched')
            self.assertNotIn(outs['decision'], runner._UNIFIED_PASS_DECISIONS)
            self.assertTrue(outs['decision'].startswith('reject_'), outs['decision'])
            self.assertEqual(summary['evaluation_mode'], 'remote')
            self.assertEqual(outs['ok'], 'false' if outs['decision'] in ('reject_denounced_author', 'reject_slop') else 'true')
        # An older server (no vouch_td_status) that only asks for a bond still gets the list's vouch filled in.
        rc, outs, summary, _ = self.run_action('alice', LIST, env=env, remote=_server(read_list=False))
        self.assertEqual([rc, outs['decision'], summary['evaluation_mode']], [0, 'pass_vouched_td', 'remote+vouch_td'])

    def test_rt01_a_server_that_refuses_the_list_is_never_asked_again_without_it(self):
        calls = []

        def refuses(server, payload):
            calls.append(dict(payload))
            raise urllib.error.HTTPError('https://valun.tech/pilot/v1/gate/evaluate', 422, 'Unprocessable', None, None)
        rc, outs, summary, log = self.run_action('mallory', LIST, assoc='COLLABORATOR', env={'INPUT_SERVER': 'https://valun.tech'},
                                                 remote=refuses)
        self.assertEqual([len(calls), 'vouched_td' in calls[0]], [1, True])
        self.assertEqual([rc, outs['decision'], summary['evaluation_mode']], [1, 'reject_denounced_author', 'offline_fallback'])
        self.assertIn('the server refused the request with vouch-file .github/VOUCHED.td (HTTP 422)', log)

    def test_rt02_an_oversized_or_badly_encoded_list_is_refused_before_any_author_is_judged(self):
        mx = gate.VOUCH_TD_MAX_BYTES
        for raw, code in [
            (b'#' * mx + b'\n-mallory\n', 'vouch_file_too_large'),
            (b'\xff' * (mx + 1), 'vouch_file_too_large'),                        # the size is refused before decoding
            ('alice\n' * gate.VOUCH_TD_MAX_LINES + '-mallory\n', 'vouch_file_too_large'),
            (b'\xff\xfe' + '-mallory\n'.encode('utf-16-le'), 'vouch_file_bad_encoding'),
            (b'\xfe\xff' + '-mallory\n'.encode('utf-16-be'), 'vouch_file_bad_encoding'),
            ('-mallory\n'.encode('utf-16-le'), 'vouch_file_bad_encoding'),          # no BOM: NUL bytes
            (b'alice\n-mal\xc3lory\n', 'vouch_file_bad_encoding'),
            (b'alice\n\xed\xa0\x80\n', 'vouch_file_bad_encoding'),               # an encoded surrogate is not UTF-8
        ]:
            for policy in ('advisory', 'enforce'):
                rc, outs, summary, log = self.run_action('mallory', raw, assoc='COLLABORATOR', env={'INPUT_POLICY_MODE': policy})
                self.assertEqual([rc, summary['error'], outs['ok']], [2, code, 'false'], (code, policy))
                self.assertIn(f'::error::valun unified-gate: {code}', log)
        # At the bounds the list is read whole.
        rc, outs, _, _ = self.run_action('mallory', '-mallory\n' + '#' * (mx - 10) + '\n', assoc='COLLABORATOR')
        self.assertEqual([rc, outs['decision']], [1, 'reject_denounced_author'])
        rc, outs, _, _ = self.run_action('mallory', BOM + 'alice\n-mallory\n', assoc='COLLABORATOR')     # a UTF-8 BOM is fine
        self.assertEqual([rc, outs['decision']], [1, 'reject_denounced_author'])

    def test_rt10_a_missing_list_or_dead_lines_are_never_silent(self):
        rc, outs, summary, log = self.run_action('alice', None, env={'INPUT_POLICY_MODE': 'advisory'})
        self.assertEqual([rc, outs['decision'], outs['vouch-td-status'], summary['vouch_file']['fetch']],
                         [0, 'needs_endorsement_or_bond', '', 'not_found'])
        self.assertIn('::warning::valun unified-gate: vouch-file .github/VOUCHED.td was not found on the default branch (main): '
                      'a path typo, or a token without contents: read?', log)
        rc, outs, summary, log = self.run_action('alice', None, env={'INPUT_POLICY_MODE': 'enforce'})
        self.assertEqual([rc, summary['error']], [2, 'vouch_file_not_found'])
        self.assertIn('::warning::', log)
        rc, outs, summary, log = self.run_action('alice', 'alice\n-mallory, -eve\nbob' + chr(0x200B) + '\ngitlab:carol\n',
                                                 env={'INPUT_POLICY_MODE': 'advisory'})
        self.assertEqual(outs['decision'], 'pass_vouched_td')
        vf = summary['vouch_file']
        self.assertEqual([vf['ignored_lines'], vf['unsafe_lines'], vf['other_platform_lines']], [2, 1, 1])
        self.assertIn('::warning::valun unified-gate: vouch-file .github/VOUCHED.td: 2 line(s) ignored (not a [-][platform:]login '
                      'entry), 1 line(s) with control, bidi or invisible characters (never a vouch)', log)
        _, _, _, log = self.run_action('alice', LIST, env={'INPUT_POLICY_MODE': 'advisory'})
        self.assertNotIn('::warning::', log)

    def test_rt15_a_pull_request_that_edits_the_list_is_never_passed_by_it(self):
        rc, outs, summary, _ = self.run_action('alice', LIST, diff=TOUCH_LIST)
        self.assertEqual([rc, outs['decision'], outs['vouch-td-status'], summary['evaluation_mode']],
                         [1, 'needs_endorsement_or_bond', 'vouched', 'offline'])
        self.assertIn('touches_vouch_list', summary['scope_reasons'])
        # A server that passes it on the list is re-decided offline; any other server decision is kept, flagged.
        env = {'INPUT_SERVER': 'https://valun.tech'}
        rc, outs, summary, _ = self.run_action('alice', LIST, diff=TOUCH_LIST, env=env, remote=_server())
        self.assertEqual([rc, outs['decision'], summary['evaluation_mode']], [1, 'needs_endorsement_or_bond', 'remote+vouch_td'])
        self.assertIn('touches_vouch_list', summary['scope_reasons'])
        rc, outs, summary, _ = self.run_action('carol', LIST, diff=TOUCH_LIST, assoc='MEMBER', env=env, remote=_server())
        self.assertEqual([rc, outs['decision'], summary['evaluation_mode']], [0, 'pass_maintainer', 'remote'])
        self.assertEqual(summary['scope_reasons'].count('touches_vouch_list'), 1)
        # A maintainer's `/valun vouch` comment still passes the commit.
        event = {'issue': {'number': 42, 'pull_request': {'url': 'x'}}, 'repository': {'full_name': 'acme/repo', 'default_branch': 'main'},
                 'comment': {'body': '/valun vouch', 'user': {'login': 'carol', 'type': 'User'}, 'author_association': 'MEMBER'}}
        rc, outs, _, _ = self.run_action('alice', LIST, diff=TOUCH_LIST, event=event)
        self.assertEqual([rc, outs['decision']], [0, 'pass_maintainer_vouch'])

    def test_rt22_the_user_agent_names_this_release(self):
        self.assertEqual(runner.gate_action_user_agent(), f'valun-gate-action/{__version__}')
        seen = []

        class Opener:
            def open(self, req, timeout=None):
                seen.append(req.get_header('User-agent'))
                raise urllib.error.URLError('stopped by the test')
        with mock.patch.object(runner.urllib.request, 'build_opener', return_value=Opener()):
            with self.assertRaises(urllib.error.URLError):
                runner._post_remote_unified_gate('https://valun.tech', {'repo': 'acme/repo'})
        self.assertEqual(seen, [f'valun-gate-action/{__version__}'])
        self.assertNotIn('valun-gate-action/0.', (ROOT / 'scripts' / 'gh_action_runner.py').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
