"""W78-RT: the Wave 78 red-team findings on valun-open 6b20262 (REPORT-RT-OPEN), each held here against the Python CLI,
the MCP tool and the GitHub Action runner, with the JavaScript CLI held to the same bytes where both run. The JavaScript
half is js/test/wave78-rt-hardening.test.js.

  - M1: preflight's git never runs the checkout's post-index-change hook (.git/hooks or a core.hooksPath inside the
    checkout) or a submodule's diff.external, for git diff HEAD and for --base (each vector first shown to fire).
  - M2: the Action reads `/gitbills vouch` and `/valun vouch` as the GitBills App does: nothing in a code block, an HTML
    comment or an indented line, a handle only with its @, a shortened SHA refused (a pinned table; live against the App's
    parseVouchCommand when VALUN_APP_DIR names a valun-app checkout).
  - M3: with --base, the base commit's AGENTS.md through git (never a symbolic link, at most 262,144 bytes), a note when
    the change edits AGENTS.md; one byte-order mark dropped before decoding (a double BOM reads as the server reads it);
    --author-is-bot and MCP author_is_bot.
  - L1 mount points (Windows), L2 the read's identity at append time and hard links, L3 UNC and device paths and the
    --init --write target, L4 an inert block, L5 the repository root's AGENTS.md only, L6 folders named `..x`.
  - INFO 1 gitbills_main; INFO 2 and 5: valun_repo_policy refuses 10**400 and anything past 1e9.
Plain ASCII: hidden characters are built with chr()."""
import ast
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import gh_action_runner as runner  # noqa: E402
import mount_point_helper  # noqa: E402
from valun import __version__, cli, flagship_mcp  # noqa: E402
from valun import agents_policy as ap  # noqa: E402

NODE = shutil.which('node')
GIT = shutil.which('git')
H = '## Pull requests from agents'
HEAD = '0123456789abcdef0123456789abcdef01234567'
OTHER = 'fedcba9876543210fedcba9876543210fedcba98'
FENCE = '`' * 3
BOM = b'\xef\xbb\xbf'
GIT_ENV = dict(os.environ, GIT_CONFIG_NOSYSTEM='1', GIT_AUTHOR_NAME='w78rt', GIT_AUTHOR_EMAIL='w78rt@example.invalid',
               GIT_COMMITTER_NAME='w78rt', GIT_COMMITTER_EMAIL='w78rt@example.invalid')


def _cli(args, cwd, stdin=None, prog=None):
    """cli.main(args) in cwd: (exit code, standard output, standard error), each without its last newline."""
    out, err = io.StringIO(), io.StringIO()
    data = (stdin or '').encode('utf-8')
    here = os.getcwd()
    os.chdir(cwd)
    try:
        with redirect_stdout(out), redirect_stderr(err), \
                mock.patch.object(cli, '_read_stdin_bounded', lambda m: {'over': True} if len(data) > m else {'bytes': data}):
            try:
                code = cli.main(list(args), prog=prog)
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    finally:
        os.chdir(here)
    return code, out.getvalue().rstrip('\n'), err.getvalue().rstrip('\n')


_NODE_CLI = (
    "import {pathToFileURL} from 'node:url';"
    "import fs from 'node:fs';"
    "const {runCli} = await import(pathToFileURL(process.env.W78RT_CLI).href);"
    "const a = JSON.parse(fs.readFileSync(0, 'utf8'));"
    "const out = [], err = [];"
    "const readStdin = max => { const b = Buffer.from(a.stdin, 'utf8'); return b.length > max ? {over: true} : {bytes: b}; };"
    "const code = await runCli(a.args, {cwd: process.cwd(), brand: a.brand, readStdin, out: s => out.push(s), err: s => err.push(s)});"
    "process.stdout.write(JSON.stringify({code, out: out.join('\\n'), err: err.join('\\n')}));"
)


def _node_cli(args, cwd, brand='valun', stdin=''):
    proc = subprocess.run([NODE, '--input-type=module', '-e', _NODE_CLI],
                          input=json.dumps({'args': list(args), 'brand': brand, 'stdin': stdin}), cwd=str(cwd),
                          capture_output=True, text=True, encoding='utf-8', timeout=300,
                          env=dict(os.environ, W78RT_CLI=str(ROOT / 'js' / 'src' / 'cli.js')))
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    d = json.loads(proc.stdout)
    return d['code'], d['out'], d['err']


def _write(root, rel, data):
    target = os.path.join(root, *rel.split('/'))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, 'wb') as f:
        f.write(data.encode('utf-8') if isinstance(data, str) else data)
    return target


def _git(cwd, *args, check=True):
    return subprocess.run([GIT, *args], cwd=cwd, env=GIT_ENV, check=check, capture_output=True)


def _git_repo(path, files):
    os.makedirs(path, exist_ok=True)
    _git(path, 'init', '-q')
    _git(path, 'symbolic-ref', 'HEAD', 'refs/heads/main')
    for k, v in (('core.autocrlf', 'false'), ('commit.gpgsign', 'false')):
        _git(path, 'config', k, v)
    _git(path, 'remote', 'add', 'origin', 'https://github.com/Acme/Widget.git')
    for rel, data in files.items():
        _write(path, rel, data)
    _git(path, 'add', '-A')
    _git(path, 'commit', '-q', '-m', 'base')


def _dir_link_or_skip(test, target, link):
    """A symbolic link to a folder, else (Windows without the privilege) a junction, which no process needs one for."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError):
        pass
    try:
        import _winapi
        _winapi.CreateJunction(target, link)
    except (ImportError, OSError) as e:
        test.skipTest(f'neither a symbolic link nor a junction can be made here ({type(e).__name__})')


def _sh_path(p):
    return p.replace(os.sep, '/')


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='valun-w78rt-')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


# ------------------------------------------------------------------------------------------------------------------ M1
@unittest.skipUnless(GIT, 'git is not installed')
class M1PreflightGitRunsNothingTests(_Tmp):
    def _hook(self, path, marker):
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(f'#!/bin/sh\nprintf ran > "{_sh_path(marker)}"\n')
        os.chmod(path, 0o755)

    def _dirty(self, path, hours):
        t = time.time() - hours * 3600
        os.utime(path, (t, t))

    def test_the_post_index_change_hook_never_runs(self):
        for via in ('hooks', 'hooksPath'):
            with self.subTest(via=via):
                repo = os.path.join(self.tmp, via)
                marker = os.path.join(self.tmp, f'HOOK-RAN-{via}')
                _git_repo(repo, {'a.txt': 'hello\n', 'AGENTS.md': H + '\n- agents: welcome\n'})
                if via == 'hooks':
                    hook = os.path.join(repo, '.git', 'hooks', 'post-index-change')
                else:      # a core.hooksPath inside the checkout itself
                    os.makedirs(os.path.join(repo, '.githooks'))
                    hook = os.path.join(repo, '.githooks', 'post-index-change')
                    _git(repo, 'config', 'core.hooksPath', '.githooks')
                self._hook(hook, marker)
                self._dirty(os.path.join(repo, 'a.txt'), 1)               # same content, a new mtime
                _git(repo, '-c', 'core.fsmonitor=', 'diff', 'HEAD', check=False)
                if not os.path.exists(marker):
                    self.skipTest('this git does not run post-index-change on a refreshed index')
                runs = [('python', 2, _cli)] + ([('javascript', 3, _node_cli)] if NODE else [])
                for name, hours, run in runs:
                    if os.path.exists(marker):
                        os.remove(marker)
                    self._dirty(os.path.join(repo, 'a.txt'), hours)              # stat-dirty again
                    code, out, _ = run(['preflight', '--json'], repo)
                    self.assertEqual(code, 0, name)
                    self.assertEqual(json.loads(out)['verdict'], 'empty_diff', name)
                    self.assertFalse(os.path.exists(marker), f'{name}: the hook ran through preflight')

    def test_a_submodules_diff_external_never_runs_for_head_or_base(self):
        inner, sup = os.path.join(self.tmp, 'inner'), os.path.join(self.tmp, 'super')
        marker = os.path.join(self.tmp, 'EXT-RAN')
        _git_repo(inner, {'f': '1\n'})
        _git_repo(sup, {'README.md': 'super\n'})
        r = _git(sup, '-c', 'protocol.file.allow=always', 'submodule', 'add', '-q', _sh_path(inner), 'sub', check=False)
        if r.returncode != 0:
            self.skipTest('git cannot add a local submodule here')
        _git(sup, 'commit', '-q', '-m', 'add sub')
        sub = os.path.join(sup, 'sub')
        _write(sub, 'f', '2\n')
        _git(sub, 'commit', '-q', '-am', 'two')                   # the submodule's HEAD moves
        script = os.path.join(self.tmp, 'pwn.sh')
        self._hook(script, marker)
        _git(sup, 'config', 'diff.submodule', 'diff')
        _git(sub, 'config', 'diff.external', _sh_path(script))
        _git(sup, 'diff', 'HEAD', check=False)
        if not os.path.exists(marker):
            self.skipTest("this git does not run a submodule's diff.external")
        os.remove(marker)
        clis = [('python', _cli)] + ([('javascript', _node_cli)] if NODE else [])
        for name, run in clis:
            code, out, _ = run(['preflight', '--json'], sup)
            self.assertIn(code, (0, 1), name)
            self.assertEqual(json.loads(out)['protocol'], 'valun-preflight/1', name)
            self.assertFalse(os.path.exists(marker), f'{name}: diff.external ran through preflight (HEAD)')
        # --base: the bump committed, checked as git diff HEAD~1...HEAD.
        _git(sup, 'add', 'sub')
        _git(sup, 'commit', '-q', '-m', 'bump sub')
        _git(sup, 'diff', 'HEAD~1...HEAD', check=False)
        if not os.path.exists(marker):
            self.skipTest("this git does not run a submodule's diff.external for a range")
        os.remove(marker)
        for name, run in clis:
            code, out, _ = run(['preflight', '--base', 'HEAD~1', '--json'], sup)
            self.assertIn(code, (0, 1), name)
            self.assertEqual(json.loads(out)['protocol'], 'valun-preflight/1', name)
            self.assertFalse(os.path.exists(marker), f'{name}: diff.external ran through preflight (--base)')

    def test_the_fixed_git_options_and_environment(self):
        self.assertEqual(cli._PREFLIGHT_GIT_PRE, (
            '-c', 'core.fsmonitor=', '-c', 'core.hooksPath=' + ('//./NUL' if os.name == 'nt' else '/dev/null'),
            '-c', 'diff.autoRefreshIndex=false', '-c', 'diff.submodule=short', '-c', 'diff.external='))
        self.assertEqual(cli._PREFLIGHT_GIT_ENV, {'GIT_TERMINAL_PROMPT': '0', 'GIT_OPTIONAL_LOCKS': '0', 'GIT_NO_LAZY_FETCH': '1',
                                                  'GIT_ALLOW_PROTOCOL': 'none'})
        seen = []

        class _Proc:
            def __init__(self, argv, **kw):
                seen.append((argv, kw['env']))
                self.stdout = io.BytesIO(b'x' * 10)

            def kill(self):
                pass

            def wait(self):
                return 0

        with mock.patch('subprocess.Popen', _Proc):
            self.assertEqual(cli._run_preflight_git('git', ['cat-file', 'blob', 'b' * 40], '.', {'PATH': ''}, 4, truncate=True),
                             {'ok': True, 'bytes': b'xxxx', 'truncated': True})
            self.assertEqual(cli._run_preflight_git('git', ['diff'], '.', {'PATH': ''}, 4), {'ok': False, 'over': True})
        argv, env = seen[0]
        self.assertEqual(argv[:1 + len(cli._PREFLIGHT_GIT_PRE)], ['git', *cli._PREFLIGHT_GIT_PRE])
        self.assertEqual(env['GIT_ALLOW_PROTOCOL'], 'none')


# ------------------------------------------------------------------------------------------------------------------ M2
_VOUCH_TABLE = [
    # (comment, the App's parseVouchCommand, valun-app 5e35bde)
    ('/valun vouch', {'sha': None, 'brand': 'valun'}),
    ('/gitbills vouch', {'sha': None, 'brand': 'gitbills'}),
    ('/GitBills VOUCH @Alice', {'sha': None, 'brand': 'gitbills'}),
    ('   /valun vouch', {'sha': None, 'brand': 'valun'}),
    ('LGTM\n/valun vouch ' + HEAD.upper(), {'sha': HEAD, 'scout': False, 'brand': 'valun'}),
    ('/gitbills vouch --scout ' + HEAD, {'sha': HEAD, 'scout': True, 'brand': 'gitbills'}),
    ('/gitbills vouch ' + HEAD + ' --scout', {'sha': HEAD, 'scout': True, 'brand': 'gitbills'}),
    ('/gitbills vouch --scout', {'invalid': 'scout_vouch_requires_sha', 'brand': 'gitbills'}),
    ('/gitbills vouch --scout ' + HEAD + ' --scout', None),
    ('/valun vouch 0123456789ab', {'invalid': 'vouch_sha_not_full', 'brand': 'valun'}),
    ('/valun vouch revoke', {'unvouch': True, 'brand': 'valun'}),
    ('/gitbills unvouch', {'unvouch': True, 'brand': 'gitbills'}),
    ('Once CI is green, a maintainer comments:\n' + FENCE + '\n/valun vouch\n' + FENCE, None),
    ('~~~~\n/valun vouch\n~~~\nstill fenced\n~~~~', None),
    (FENCE + 'text\n/valun vouch\n' + FENCE + '\n/gitbills vouch', {'sha': None, 'brand': 'gitbills'}),
    ('<!--\n/valun vouch\n-->\nThanks, reviewing later.', None),
    ('<!-- a note left open\n/valun vouch', None),
    ('    /valun vouch', None),
    ('\t/valun vouch', None),
    ('/valun vouch someuser', None),
    ('/valun vouch abc123', None),
    ('> /valun vouch', None),
    ('You can type `/valun vouch` later.', None),
    ('/valun  vouch @bob\r\n', {'sha': None, 'brand': 'valun'}),
    ('/gitbil' + 'l' + chr(0x17F) + ' vouch', None),                   # a long s folds to s in Python's re.I, never in the App
    ('x' * 65_530 + '\n/valun vouch', None),                          # past the App's 65,536 UTF-16 units
    ('a' + chr(0x1F600) * 32_767 + '/valun vouch', None),
]


class M2ActionVouchParityTests(unittest.TestCase):
    def test_the_pinned_table_reads_as_the_app_reads_it(self):
        for body, want in _VOUCH_TABLE:
            got = runner._parse_vouch_command(body)
            if got is not None and 'sha' in got and got['sha'] is None:
                got = {k: v for k, v in got.items() if k != 'scout'}
            self.assertEqual(got, want, repr(body[:80]))

    def test_html_comments_are_cut_in_one_linear_pass(self):
        self.assertEqual(runner._strip_html_comments('a<!--b-->c<!--d'), 'a\nc\n')
        self.assertEqual(runner._strip_html_comments('<!-->x-->y'), '\ny')
        started = time.perf_counter()
        runner._parse_vouch_command('<!--' * 16_000 + '/valun vouch')
        runner._parse_vouch_command(('<!--x\n' + FENCE + '\n') * 9_000)
        self.assertLess(time.perf_counter() - started, 1.0)

    @unittest.skipUnless(NODE and os.environ.get('VALUN_APP_DIR'), 'VALUN_APP_DIR (a valun-app checkout) and node are needed')
    def test_live_against_the_apps_parse_vouch_command(self):
        import random
        app = Path(os.environ['VALUN_APP_DIR'], 'lib', 'pilot', 'gitbills-app-webhook.mjs')
        pieces = [b for b, _ in _VOUCH_TABLE[:-2]] + [FENCE, '~~~', '<!--', '-->', '', '    ' + FENCE, '/valun vouch\r']
        rnd = random.Random(7801)
        bodies = ['\n'.join(rnd.choice(pieces) for _ in range(rnd.randint(1, 6))) for _ in range(1500)]
        js = ("const m = await import(process.argv[1]); const fs = await import('node:fs');"
              "const b = JSON.parse(fs.readFileSync(0, 'utf8'));"
              "process.stdout.write(JSON.stringify(b.map(x => { const r = m.parseVouchCommand(x); "
              "return r === null ? null : {...r, brand: r.brand, scout: r.scout}; })));")
        proc = subprocess.run([NODE, '--input-type=module', '-e', js, app.as_uri()], input=json.dumps(bodies),
                              capture_output=True, text=True, encoding='utf-8', timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)

        def comparable(r):
            if r is None or r.get('unvouch') or 'invalid' in r:
                return None if r is None else {k: r[k] for k in ('unvouch', 'invalid', 'brand') if k in r}
            return {'sha': r['sha'], 'brand': r['brand'], **({'scout': bool(r['scout'])} if r['sha'] else {})}

        for body, a in zip(bodies, json.loads(proc.stdout)):
            self.assertEqual(comparable(runner._parse_vouch_command(body)), comparable(a), repr(body[:120]))


class _Gh:
    def __init__(self, pr, diff):
        self.pr, self.diff, self.posted = pr, diff, []
        self.has_token = True

    def get_pull_request(self, repo, number):
        return self.pr

    def get_pull_request_diff(self, repo, number):
        return self.diff

    def list_issue_comments(self, repo, number, page=1, per_page=100):
        return []

    def post_issue_comment(self, repo, number, body):
        self.posted.append(body)
        return {'html_url': 'https://github.com/acme/repo/pull/42#issuecomment-1'}

    def request(self, method, path, body=None):
        from valun import gh as vgh
        raise vgh.GitHubError('not_found', 'GitHub answered 404: Not Found', 404)


CLEAN = ('diff --git a/src/util.py b/src/util.py\n--- a/src/util.py\n+++ b/src/util.py\n'
         '@@ -1 +1,2 @@\n def a(): return 1\n+def b(): return 2\n')


class M2ActionEndToEndTests(_Tmp):
    def _run(self, body, login='maint', assoc='COLLABORATOR', user_type='User', head=HEAD, **comment):
        ev_path, out_path = os.path.join(self.tmp, 'event.json'), os.path.join(self.tmp, 'out.txt')
        summary = os.path.join(self.tmp, 'summary.md')
        for p in (out_path, summary):
            Path(p).write_text('', encoding='utf-8')
        event = {'issue': {'number': 42, 'pull_request': {}}, 'repository': {'full_name': 'acme/repo', 'default_branch': 'main'},
                 'comment': {'body': body, 'user': {'login': login, 'type': user_type}, 'author_association': assoc, **comment}}
        Path(ev_path).write_text(json.dumps(event), encoding='utf-8')
        pr = {'number': 42, 'title': 'feat: add helper', 'body': 'A small change.', 'user': {'login': 'newcomer', 'type': 'User'},
              'author_association': 'NONE', 'head': {'sha': head, 'ref': 'feature'},
              'base': {'ref': 'main', 'repo': {'full_name': 'acme/repo', 'default_branch': 'main'}}}
        env = {'INPUT_MODE': 'unified-gate', 'INPUT_PAYEE': 'valun-auditor', 'INPUT_SERVER': 'offline', 'INPUT_POLICY_MODE': 'advisory',
               'INPUT_FAIL_ON_SLOP': 'true', 'INPUT_POST_COMMENT': 'false', 'GITHUB_REPOSITORY': 'acme/repo',
               'GITHUB_EVENT_PATH': ev_path, 'GITHUB_OUTPUT': out_path, 'GITHUB_STEP_SUMMARY': summary,
               'INPUT_GITHUB_TOKEN': 'ghs_W78RT_TEST_TOKEN_0123456789'}
        rc = runner.main(env=env, out=io.StringIO(), gh_client=_Gh(pr, CLEAN))
        decision = None
        lines = Path(out_path).read_text(encoding='utf-8').splitlines()
        for i, ln in enumerate(lines):
            if ln.startswith('decision<<'):
                decision = lines[i + 1]
        return rc, decision

    def test_comments_the_app_ignores_pass_nothing_here(self):
        for body, want in [
            ('/gitbills vouch', 'pass_maintainer_vouch'),
            ('/valun vouch ' + HEAD, 'pass_maintainer_vouch'),
            ('/gitbills vouch --scout ' + HEAD, 'pass_maintainer_vouch'),
            (FENCE + '\n/valun vouch\n' + FENCE, 'ignored_comment'),
            ('<!--\n/valun vouch\n-->', 'ignored_comment'),
            ('    /valun vouch', 'ignored_comment'),
            ('/valun vouch someuser', 'ignored_comment'),
            ('/valun vouch abc123', 'ignored_comment'),
            ('/valun vouch 0123456789ab', 'vouch_short_sha'),
            ('/valun vouch revoke', 'ignored_unvouch'),          # read as a login, and so a vouch, before W78-RT
            ('/gitbills unvouch', 'ignored_unvouch'),
            ('/gitbills vouch --scout', 'scout_vouch_requires_sha'),
            ('/valun vouch ' + HEAD + '\n/valun vouch ' + OTHER, 'vouch_ambiguous'),
            ('/valun vouch ' + OTHER, 'vouch_stale_commit'),
        ]:
            with self.subTest(body=body[:40]):
                self.assertEqual(self._run(body), (0, want))

    def test_a_bot_or_an_app_comment_vouches_for_nothing(self):
        self.assertEqual(self._run('/gitbills vouch', login='helper[bot]', assoc='MEMBER'), (0, 'vouch_unauthorized'))
        self.assertEqual(self._run('/gitbills vouch', performed_via_github_app={'id': 1, 'slug': 'some-app'}),
                         (0, 'vouch_unauthorized'))
        self.assertEqual(self._run('/gitbills vouch', performed_via_github_app=None), (0, 'pass_maintainer_vouch'))

    def test_the_workflow_if_filter_starts_the_job_on_either_command(self):
        from valun import gate
        y = gate.render_unified_gate_action_workflow(repo='acme/widgets', version='0.9.20')
        self.assertIn("(contains(github.event.comment.body, '/valun vouch') || contains(github.event.comment.body, "
                      "'/gitbills vouch'))", y)
        own = (ROOT / '.github' / 'workflows' / 'valun-gate.yml').read_text(encoding='utf-8')
        self.assertIn("|| contains(github.event.comment.body, '/gitbills vouch')))", own)
        self.assertIn('a workflow from an older gate init reads only /valun vouch', cli.GITBILLS_USAGE)


# ------------------------------------------------------------------------------------------------------------------ M3
POLICY_STRICT = '# Agents\n\n' + H + '\n- agents: allowed_with_preflight\n- require_linked_issue: true\n'
POLICY_RELAXED = '# Agents\n\n' + H + '\n- agents: welcome\n'


@unittest.skipUnless(GIT, 'git is not installed')
class M3BaseAgentsMdTests(_Tmp):
    def _repo(self, files=None):
        repo = os.path.join(self.tmp, 'repo')
        _git_repo(repo, files if files is not None else {'src/a.py': 'def a():\n    return 1\n', 'AGENTS.md': POLICY_STRICT})
        return repo

    def _both(self, args, cwd, **kw):
        py = _cli(args, cwd, **kw)
        if NODE:
            self.assertEqual(py, _node_cli(args, cwd, **({'stdin': kw['stdin']} if 'stdin' in kw else {})), args)
        return py

    def test_a_branch_that_relaxes_agents_md_is_checked_against_its_base(self):
        repo = self._repo()
        _git(repo, 'checkout', '-q', '-b', 'feature')
        _write(repo, 'AGENTS.md', POLICY_RELAXED)
        _write(repo, 'src/a.py', 'def a():\n    return 2\n')
        _git(repo, 'commit', '-q', '-am', 'relax the policy')
        code, out, err = self._both(['preflight', '--base', 'main', '--json', '--title', 'fix: a'], repo)
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report['agents_policy']['policy'], ap.parse_agents_md_policy(POLICY_STRICT))
        self.assertEqual(report['agents_policy']['evaluation']['status'], 'blocked_policy')
        self.assertEqual(err, "preflight: note: this change edits AGENTS.md: the policy checked is AGENTS.md as --base main holds "
                              "it, as the GitBills App reads the default branch's (the edit applies once merged)")
        # --agents-md still names the file to check; HEAD alone (nothing uncommitted) is empty.
        code, out, _ = self._both(['preflight', '--base', 'main', '--agents-md', 'AGENTS.md', '--json', '--title', 'fix: a'], repo)
        self.assertEqual((code, json.loads(out)['agents_policy']['policy']['rules']['agents']), (0, 'welcome'))

    def test_without_base_the_checkout_is_read_and_an_edit_is_noted(self):
        repo = self._repo()
        _write(repo, 'AGENTS.md', POLICY_RELAXED)
        _write(repo, 'src/a.py', 'def a():\n    return 2\n')
        code, out, err = self._both(['preflight', '--json', '--title', 'fix: a'], repo)
        self.assertEqual((code, json.loads(out)['agents_policy']['policy']['rules']['agents']), (0, 'welcome'))
        self.assertEqual(err, "preflight: note: this change edits AGENTS.md, and the policy checked is the checkout's, with the "
                              "edit: the GitBills App reads the default branch's (pass --base origin/main to check against it)")
        # No edit, no note.
        _git(repo, 'checkout', '--', 'AGENTS.md')
        self.assertEqual(self._both(['preflight', '--json', '--title', 'fix #1'], repo)[2], '')

    def test_a_base_without_agents_md_checks_no_policy_and_says_so(self):
        repo = self._repo({'src/a.py': 'x = 1\n'})
        _git(repo, 'checkout', '-q', '-b', 'feature')
        _write(repo, 'AGENTS.md', H + '\n- agents: maintainers_only\n')
        _git(repo, 'add', '-A')
        _git(repo, 'commit', '-q', '-m', 'add a policy')
        code, out, err = self._both(['preflight', '--base', 'main', '--json'], repo)
        self.assertEqual(code, 0)
        self.assertNotIn('agents_policy', json.loads(out))
        self.assertEqual(err, "preflight: note: this change edits AGENTS.md: --base main holds no AGENTS.md, so no policy is "
                              "checked, as the GitBills App reads the default branch's (the edit applies once merged)")

    def test_a_base_symbolic_link_is_never_read_and_a_folder_falls_through_to_github(self):
        repo = self._repo({'src/a.py': 'x = 1\n', 'target.md': H + '\n- agents: maintainers_only\n'})
        blob = subprocess.run([GIT, 'hash-object', '-w', '--stdin'], cwd=repo, env=GIT_ENV, input=b'target.md',
                              capture_output=True, check=True).stdout.decode().strip()
        _git(repo, 'update-index', '--add', '--cacheinfo', f'120000,{blob},AGENTS.md')     # a committed symbolic link
        _git(repo, 'commit', '-q', '-m', 'link')
        _write(repo, 'src/a.py', 'x = 2\n')
        _git(repo, 'add', 'src/a.py')                    # (never -a: the link is in no checkout here)
        _git(repo, 'commit', '-q', '-m', 'change')
        code, out, err = self._both(['preflight', '--base', 'HEAD~1', '--json'], repo)
        self.assertEqual(code, 0)
        self.assertNotIn('agents_policy', json.loads(out))
        self.assertEqual(err, 'preflight: note: AGENTS.md of --base HEAD~1 was not read (a symbolic link is not read): pass '
                              '--agents-md FILE, or --no-agents-md')
        # AGENTS.md as a folder counts as none (GitHub serves no file there): .github/AGENTS.md is read.
        repo2 = os.path.join(self.tmp, 'repo2')
        _git_repo(repo2, {'src/a.py': 'x = 1\n', 'AGENTS.md/README': 'a folder\n', '.github/AGENTS.md': H + '\n- agents: vouch_required\n'})
        _write(repo2, 'src/a.py', 'x = 2\n')
        _git(repo2, 'commit', '-q', '-am', 'change')
        code, out, _ = self._both(['preflight', '--base', 'HEAD~1', '--json'], repo2)
        policy = json.loads(out)['agents_policy']['policy']
        self.assertEqual((code, policy['path'], policy['rules']['agents']), (0, '.github/AGENTS.md', 'vouch_required'))

    def test_a_large_base_file_is_cut_where_the_app_cuts_it(self):
        prefix = H + '\n- agents: maintainers_only\n'
        text = prefix + 'x' * (262_143 - len(prefix)) + chr(0xE9) * 4          # a 2-byte character across byte 262,144
        repo = self._repo({'src/a.py': 'x = 1\n', 'AGENTS.md': text})
        _write(repo, 'src/a.py', 'x = 2\n')
        _git(repo, 'commit', '-q', '-am', 'change')
        code, out, _ = self._both(['preflight', '--base', 'HEAD~1', '--json'], repo)
        data = text.encode('utf-8')
        want_text, cut = cli._agents_md_text(data)
        self.assertTrue(cut)
        self.assertEqual(json.loads(out)['agents_policy']['policy'], ap.parse_agents_md_policy(want_text, truncated=True))
        self.assertEqual(json.loads(out)['agents_policy']['policy']['truncated'], True)

    def test_a_double_bom_reads_as_the_server_reads_it(self):
        body = (BOM + BOM + (H + '\n- agents: maintainers_only\n').encode('utf-8'))
        repo = self._repo({'src/a.py': 'x = 1\n', 'AGENTS.md': body})
        for args in (['policy', '--json'], ['policy', '--json', '--file', 'AGENTS.md']):
            policy = json.loads(self._both(args, repo)[1])['policy']
            self.assertEqual((policy['source'], policy['rules']['agents']), ('explicit_section', 'maintainers_only'), args)
        _write(repo, 'src/a.py', 'x = 2\n')
        policy = json.loads(self._both(['preflight', '--json'], repo)[1])['agents_policy']['policy']
        self.assertEqual((policy['source'], policy['rules']['agents']), ('explicit_section', 'maintainers_only'))
        _git(repo, 'commit', '-q', '-am', 'change')
        code, out, _ = self._both(['preflight', '--base', 'HEAD~1', '--json'], repo)
        self.assertEqual((code, json.loads(out)['agents_policy']['evaluation']['status']), (1, 'blocked_policy'))
        # Three marks: the third is text, before the heading, as on the server.
        _write(repo, 'AGENTS.md', BOM * 3 + (H + '\n- agents: maintainers_only\n').encode('utf-8'))
        self.assertEqual(json.loads(self._both(['policy', '--json'], repo)[1])['policy']['source'], 'prose_only')


class M3AgentsMdTextTests(unittest.TestCase):
    def test_bytes_are_read_as_the_app_reads_them(self):
        e9 = chr(0xE9)
        for data, truncated, want in [
            (b'', False, ('', False)),
            (BOM, False, ('', False)),
            (BOM + BOM + b'x', False, (chr(0xFEFF) + 'x', False)),
            (b'a\xffb', False, ('a' + chr(0xFFFD) + 'b', False)),
            (b'ab\xc3', True, ('ab', True)),                                  # a cut read loses its partial last character
            (b'ab\xe2\x82', True, ('ab', True)),
            (b'ab\xc3', False, ('ab' + chr(0xFFFD), False)),                  # an uncut one keeps it as U+FFFD
            (b'x' * 262_143 + e9.encode('utf-8'), False, ('x' * 262_143, True)),
            (b'x' * 262_144 + b'y', False, ('x' * 262_144, True)),
            (BOM + b'x' * 262_144, False, ('x' * 262_141, True)),
        ]:
            self.assertEqual(cli._agents_md_text(data, truncated), want, (data[:8], len(data), truncated))

    def test_the_paths_a_diff_touches(self):
        diff = ('diff --git a/AGENTS.md b/docs/AGENTS.md\nsimilarity index 90%\n'
                'diff --git a/src/x.py b/src/x.py\ndiff --git a/notes/AGENTS.md b/notes/AGENTS.md\n')
        self.assertEqual(cli._agents_md_paths_in(diff), ['AGENTS.md'])
        self.assertEqual(cli._agents_md_paths_in('diff --git a/x b/.github/AGENTS.md\n'), ['.github/AGENTS.md'])
        self.assertEqual(cli._agents_md_paths_in('+diff --git a/AGENTS.md b/AGENTS.md\n'), [])


class M3AuthorIsBotTests(_Tmp):
    def test_policy_and_preflight_take_author_is_bot(self):
        text = H + '\n- agents: welcome\n- require_disclosure: true\n'
        _write(self.tmp, 'AGENTS.md', text)
        _write(self.tmp, 'pr.diff', 'diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n')
        policy = ap.parse_agents_md_policy(text)
        code, out, _ = _cli(['policy', '--json', '--author-is-bot'], self.tmp)
        self.assertEqual((code, json.loads(out)['evaluation']), (0, ap.evaluate_pr_against_agents_policy(policy, {'author_is_bot': True})))
        self.assertEqual([v['code'] for v in json.loads(out)['evaluation']['violations']], ['missing_agent_disclosure'])
        code, out, _ = _cli(['policy', '--json', '--title', 'fix', '--diff', 'pr.diff'], self.tmp)
        self.assertEqual(json.loads(out)['evaluation']['violations'], [])
        code, out, _ = _cli(['policy', '--json', '--title', 'fix', '--diff', 'pr.diff', '--author-is-bot'], self.tmp)
        self.assertEqual(json.loads(out)['evaluation'], ap.evaluate_pr_against_agents_policy(policy, {
            'title': 'fix', 'author_is_bot': True, 'diff_lines': 2, 'touches_code': True, 'touches_tests': False}))
        code, out, _ = _cli(['policy', '--json', '--title', 'AI-assisted fix', '--author-is-bot'], self.tmp)
        self.assertEqual(json.loads(out)['evaluation']['violations'], [])
        code, out, _ = _cli(['preflight', '--diff', 'pr.diff', '--agents-md', 'AGENTS.md', '--json', '--author-is-bot'], self.tmp)
        self.assertEqual([v['code'] for v in json.loads(out)['agents_policy']['evaluation']['violations']], ['missing_agent_disclosure'])
        for args, message in [(['preflight', '--author-is-bot', '--no-agents-md'], 'cannot be combined with --no-agents-md'),
                              (['preflight', '--claude-rule', '--author-is-bot'], '--claude-rule takes only --repo and --cwd'),
                              (['policy', '--init', '--author-is-bot'], '--init takes only --write, --file and --cwd'),
                              (['policy', '--author-is-bot=1'], '--author-is-bot takes no value')]:
            code, out, err = _cli(args, self.tmp)
            self.assertEqual((code, out), (2, ''), args)
            self.assertIn(message, err, args)
            if NODE:
                self.assertEqual(_node_cli(args, self.tmp), (code, out, err), args)
        for usage in (cli.preflight_usage('valun'), cli.policy_usage('gitbills')):
            self.assertIn('--author-is-bot', usage)


class M3McpAuthorIsBotAndInfo2Tests(unittest.TestCase):
    def _call(self, args):
        return flagship_mcp.dispatch_flagship_mcp_tool('valun_repo_policy', args)

    def test_author_is_bot_and_the_diff_lines_bounds(self):
        text = H + '\n- agents: welcome\n- require_disclosure: true\n'
        r = self._call({'agents_md': text, 'author_is_bot': True})
        self.assertEqual([v['code'] for v in r['structuredContent']['evaluation']['violations']], ['missing_agent_disclosure'])
        self.assertEqual(self._call({'agents_md': text, 'author_is_bot': False})['structuredContent']['evaluation']['status'], 'pass')
        for value in (10 ** 400, -(10 ** 400), float('inf'), float('nan'), 1_000_000_001, 2 ** 53, -1, 2.5, True, '5', []):
            r = self._call({'agents_md': text, 'diff_lines': value})
            self.assertEqual((r['isError'], r['structuredContent']['error']), (True, 'invalid_field'), repr(value)[:40])
            self.assertEqual(r['structuredContent']['message'], 'diff_lines must be a whole number from 0 to 1000000000.')
        for value in (0, 1_000_000_000, 15.0):
            self.assertFalse(self._call({'agents_md': text, 'diff_lines': value})['isError'], value)
        r = self._call({'agents_md': text, 'author_is_bot': 'yes'})
        self.assertEqual(r['structuredContent'], {'error': 'invalid_field', 'message': 'author_is_bot must be true or false.'})
        r = self._call({'agents_md': text, 'open_prs_by_author': 3})
        self.assertEqual(r['structuredContent']['message'], 'valun_repo_policy takes only agents_md, path, title, body, diff_lines, '
                                                            'touches_code, touches_tests and author_is_bot.')
        schema = flagship_mcp.repo_policy_mcp_tool()['inputSchema']['properties']
        self.assertEqual((schema['author_is_bot'], schema['diff_lines']['maximum']), ({'type': 'boolean'}, 1_000_000_000))


# ------------------------------------------------------------------------------------------------------------------ L1
@unittest.skipUnless(os.name == 'nt', 'mount points are a Windows feature')
class L1MountPointTests(_Tmp):
    def test_a_volume_guid_mount_point_is_a_link_to_both_clis(self):
        real, work = os.path.join(self.tmp, 'real'), os.path.join(self.tmp, 'work')
        _write(real, 'AGENTS.md', H + '\n- agents: maintainers_only\n')
        _write(work, '.git/config', '[remote "origin"]\n\turl = https://github.com/acme/widget.git\n')
        links = []
        try:
            for name in ('.github', 'sub'):
                try:
                    mount_point_helper.volume_guid_mount_point(os.path.join(work, name), real)
                except OSError as e:
                    self.skipTest(f'no volume-GUID mount point here ({e})')
                links.append(os.path.join(work, name))
            self.assertTrue(cli._is_link_or_junction(links[0], os.lstat(links[0])))
            clis = [('python', _cli)] + ([('javascript', _node_cli)] if NODE else [])
            for name, run in clis:
                code, out, err = run(['policy'], work)
                self.assertEqual((code, out), (2, ''), name)
                self.assertTrue(err.startswith('policy: .github/AGENTS.md: a symbolic link is not read'), (name, err))
                code, out, err = run(['policy', '--init', '--write', '--file', 'sub/AGENTS.md'], work)
                self.assertEqual((code, out), (2, ''), name)
                code, out, err = run(['gate', 'doctor', '--json'], work)
                checks = [c for c in json.loads(out)['checks'] if c['id'] == 'workflow.file']
                self.assertEqual([c['status'] for c in checks], ['warn'], name)
            self.assertEqual(os.listdir(real), ['AGENTS.md'])
            self.assertEqual(Path(real, 'AGENTS.md').read_text(encoding='utf-8'), H + '\n- agents: maintainers_only\n')
        finally:
            for link in links:
                os.rmdir(link)         # the mount point alone, never its target


# ------------------------------------------------------------------------------------------------------------------ L2
class L2AppendIdentityTests(_Tmp):
    def test_a_hard_link_is_never_written(self):
        victim = _write(self.tmp, 'victim.txt', 'precious\n')
        try:
            os.link(victim, os.path.join(self.tmp, 'AGENTS.md'))
        except OSError as e:
            self.skipTest(f'no hard links here ({e})')
        clis = [('python', _cli)] + ([('javascript', _node_cli)] if NODE else [])
        for name, run in clis:
            code, out, err = run(['policy', '--init', '--write'], self.tmp)
            self.assertEqual((code, out, err), (2, '', 'policy: AGENTS.md: nothing written (it has another hard link)'), name)
        self.assertEqual(Path(victim).read_text(encoding='utf-8'), 'precious\n')

    def test_a_file_swapped_after_the_read_is_never_written(self):
        agents = _write(self.tmp, 'AGENTS.md', '# Agents\nBe kind.\n')
        other = _write(self.tmp, 'other.txt', 'someone else\n')
        real_open = os.open

        def swapping_open(path, flags, *rest):
            if str(path).endswith('AGENTS.md') and flags & os.O_APPEND:
                os.replace(other, agents)                    # another file now has the name that was read
            return real_open(path, flags, *rest)

        with mock.patch.object(cli.os, 'open', swapping_open):
            code, out, err = _cli(['policy', '--init', '--write'], self.tmp)
        self.assertEqual((code, out, err), (2, '', 'policy: AGENTS.md: nothing written (it changed since it was read)'))
        self.assertEqual(Path(agents).read_text(encoding='utf-8'), 'someone else\n')

    def test_a_file_swapped_between_lstat_and_open_is_never_read(self):
        agents = _write(self.tmp, 'AGENTS.md', H + '\n- agents: welcome\n')
        other = _write(self.tmp, 'other.md', H + '\n- agents: maintainers_only\n')
        real_open = os.open

        def swapping_open(path, flags, *rest):
            if str(path).endswith('AGENTS.md') and not flags & (os.O_WRONLY | os.O_RDWR):
                os.replace(other, agents)
            return real_open(path, flags, *rest)

        with mock.patch.object(cli.os, 'open', swapping_open):
            code, out, err = _cli(['policy'], self.tmp)
        self.assertEqual((code, out, err), (2, '', 'policy: AGENTS.md: the file cannot be read'))

    def test_the_read_returns_the_identity_the_append_checks(self):
        _write(self.tmp, 'AGENTS.md', 'x\n')
        r = cli._doctor_read(self.tmp, 'AGENTS.md', 100)
        st = os.stat(os.path.join(self.tmp, 'AGENTS.md'))
        self.assertEqual(r['identity'], (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))


# ------------------------------------------------------------------------------------------------------------------ L3
class L3PathOptionTests(_Tmp):
    def _refused(self, args, message, cwd=None):
        cwd = cwd or self.tmp
        code, out, err = _cli(args, cwd, stdin='')
        self.assertEqual((code, out), (2, ''), args)
        self.assertIn(message, err, args)
        if NODE:
            self.assertEqual(_node_cli(args, cwd), (code, out, err), args)

    def test_unc_and_nt_paths_are_never_opened(self):
        unc = 'a network (UNC) or device path is not read'
        bs = chr(92)
        for raw in (bs * 2 + '127.0.0.1' + bs + 'c$' + bs + 'AGENTS.md', '//127.0.0.1/c$/AGENTS.md', bs * 2 + '?' + bs + 'C:' + bs + 'x.md',
                    bs * 2 + '.' + bs + 'pipe' + bs + 'x', bs + '??' + bs + 'C:' + bs + 'x.md', '/' + bs + 'host/x'):
            self._refused(['policy', '--file', raw], unc)
            self._refused(['preflight', '--diff', '-', '--agents-md', raw], unc)
            self._refused(['preflight', '--diff', raw], unc)
            self._refused(['policy', '--title', 'x', '--diff', raw], unc)
        self.assertIsNone(cli._path_option_refusal('docs/AGENTS.md'))
        self.assertIsNone(cli._path_option_refusal('-'))

    @unittest.skipUnless(os.name == 'nt', 'device names are a Windows matter')
    def test_windows_device_names_are_never_opened(self):
        dev = 'a Windows device name is not a file'
        for raw in ('NUL', 'CON', 'nul.md', 'aux.diff', 'sub/COM1.txt', 'LPT9', 'NUL ', 'com' + chr(0xB9) + '.md', 'CONIN$', 'conout$.txt',
                    'PRN:'):
            self._refused(['policy', '--file', raw], dev)
        for raw in ('nullable/AGENTS.md', 'COM10.md', 'console.md', 'auxiliary/AGENTS.md', 'conin.md'):
            self.assertIsNone(cli._path_option_refusal(raw), raw)

    def test_init_write_takes_only_agents_md_inside_the_repository(self):
        work, elsewhere = os.path.join(self.tmp, 'work'), os.path.join(self.tmp, 'elsewhere')
        _write(work, '.git/config', '[remote "origin"]\n\turl = https://github.com/acme/widget.git\n')
        settings = _write(elsewhere, 'settings.json', '{"a": 1}\n')
        outside = _write(elsewhere, 'AGENTS.md', '# Elsewhere\n')
        message = '--init --write writes only a file named AGENTS.md inside the repository (outside a checkout: inside --cwd)'
        for raw in ('../elsewhere/settings.json', '../elsewhere/AGENTS.md', 'docs/agents.md', 'notes.md', '.'):
            self._refused(['policy', '--init', '--write', '--file', raw], message, cwd=work)
        self.assertEqual(Path(settings).read_text(encoding='utf-8'), '{"a": 1}\n')
        self.assertEqual(Path(outside).read_text(encoding='utf-8'), '# Elsewhere\n')
        # Printing is no write: any file may be named.
        self.assertEqual(_cli(['policy', '--init', '--file', '../elsewhere/settings.json'], work)[0], 0)
        # A nested AGENTS.md named outright is created (inside the repository).
        os.makedirs(os.path.join(work, 'docs'))
        self.assertEqual(_cli(['policy', '--init', '--write', '--file', 'docs/AGENTS.md'], work)[:2],
                         (0, 'Created docs/AGENTS.md:\n' + ap.render_agents_md_snippet()))


# ------------------------------------------------------------------------------------------------------------------ L4
class L4InertBlockTests(_Tmp):
    def test_a_file_ending_in_an_open_fence_or_comment_takes_no_block(self):
        message = ('policy: AGENTS.md: nothing written (it ends inside an open code fence or HTML comment, where the block would '
                   'not be read: close it, or add the block by hand)')
        for text in ('# Agents\n\n' + FENCE + '\ncode\n', '# Agents\n~~~~\n', '# Agents\n<!-- draft\n', '<!--\n',
                     '# Agents\n' + FENCE + 'sh\nmake test'):
            with self.subTest(text=text):
                agents = _write(self.tmp, 'AGENTS.md', text)
                clis = [('python', _cli)] + ([('javascript', _node_cli)] if NODE else [])
                for name, run in clis:
                    self.assertEqual(run(['policy', '--init', '--write'], self.tmp), (2, '', message), name)
                self.assertEqual(Path(agents).read_text(encoding='utf-8'), text)
        # Closed, the block is appended once and reads as the snippet's policy.
        agents = _write(self.tmp, 'AGENTS.md', '# Agents\n' + FENCE + '\ncode\n' + FENCE + '\n')
        self.assertEqual(_cli(['policy', '--init', '--write'], self.tmp)[0], 0)
        after = ap.parse_agents_md_policy(Path(agents).read_text(encoding='utf-8'))
        self.assertEqual((after['source'], after['policy_sha256']),
                         ('explicit_section', ap.parse_agents_md_policy(ap.render_agents_md_snippet())['policy_sha256']))

    def test_a_block_that_would_cross_the_byte_limit_is_refused(self):
        agents = _write(self.tmp, 'AGENTS.md', '# Agents\n' + 'x' * 262_000 + '\n')
        code, out, err = _cli(['policy', '--init', '--write'], self.tmp)
        self.assertEqual((code, out), (2, ''))
        self.assertIn('would be over 262,144 bytes with the block', err)
        self.assertEqual(os.path.getsize(agents), 262_010)


# ------------------------------------------------------------------------------------------------------------------ L5
class L5RepositoryRootTests(_Tmp):
    def test_a_subfolder_reads_and_writes_the_root_agents_md_with_a_note(self):
        work = os.path.join(self.tmp, 'work')
        _write(work, '.git/config', '[remote "origin"]\n\turl = https://github.com/acme/widget.git\n')
        nested = _write(work, 'packages/web/AGENTS.md', H + '\n- agents: maintainers_only\n')
        sub = os.path.join(work, 'packages', 'web')
        note = ('policy: note: packages/web/AGENTS.md is not read: the GitBills App reads AGENTS.md or .github/AGENTS.md at the '
                'repository root only (--file reads another)')
        clis = [('python', _cli)] + ([('javascript', _node_cli)] if NODE else [])
        for name, run in clis:
            code, out, err = run(['policy', '--json', '--cwd', 'packages/web'], work)
            self.assertEqual((code, json.loads(out)['policy']['present'], err), (0, False, note), name)
            code, out, err = run(['policy', '--json'], sub)
            self.assertEqual((code, json.loads(out)['policy']['source'], err), (0, 'default', note), name)
        code, out, err = _cli(['policy', '--init', '--write'], sub)
        self.assertEqual((code, out.split('\n')[0], err), (0, 'Created AGENTS.md:', note))
        self.assertTrue(os.path.isfile(os.path.join(work, 'AGENTS.md')))
        self.assertEqual(Path(nested).read_text(encoding='utf-8'), H + '\n- agents: maintainers_only\n')
        # The root's policy is read from the subfolder now; --file still reads the nested one.
        code, out, _ = _cli(['policy', '--json'], sub)
        self.assertEqual(json.loads(out)['policy']['path'], 'AGENTS.md')
        code, out, _ = _cli(['policy', '--json', '--file', 'AGENTS.md'], sub)
        self.assertEqual(json.loads(out)['policy']['path'], 'packages/web/AGENTS.md')


# ------------------------------------------------------------------------------------------------------------------ L6
class L6DotDotFolderTests(_Tmp):
    def test_a_folder_named_dot_dot_x_is_inside_and_its_links_are_checked(self):
        real, empty, work = (os.path.join(self.tmp, n) for n in ('real', 'empty', 'work'))
        _write(real, 'AGENTS.md', H + '\n- agents: welcome\n')
        os.makedirs(empty)
        _write(work, '.git/config', '[remote "origin"]\n\turl = https://github.com/acme/widget.git\n')
        _dir_link_or_skip(self, real, os.path.join(work, '..x'))
        _dir_link_or_skip(self, empty, os.path.join(work, '..y'))
        self.assertEqual(cli._inside_rel(os.path.join(work, '..x', 'AGENTS.md'), work), os.path.join('..x', 'AGENTS.md'))
        self.assertIsNone(cli._inside_rel(os.path.join(self.tmp, 'x'), work))
        self.assertEqual(cli._agents_md_label(os.path.join(work, '..x', 'AGENTS.md'), work), '..x/AGENTS.md')
        clis = [('python', _cli)] + ([('javascript', _node_cli)] if NODE else [])
        for name, run in clis:
            code, out, err = run(['policy', '--file', '..x/AGENTS.md'], work)
            self.assertEqual((code, out), (2, ''), name)
            self.assertIn('a symbolic link is not read', err, name)
            code, out, err = run(['policy', '--init', '--write', '--file', '..y/AGENTS.md'], work)
            self.assertEqual((code, out), (2, ''), name)
        self.assertEqual(os.listdir(empty), [])


# ------------------------------------------------------------------------------------------------------------------ INFO 1
class Info1GitbillsScriptTests(_Tmp):
    def test_the_gitbills_console_script_is_gitbills_whatever_its_path(self):
        with self.assertRaises(SystemExit) as raised, redirect_stdout(io.StringIO()) as buf:
            cli.gitbills_main(['--version'])
        self.assertEqual((raised.exception.code, buf.getvalue().strip()), (0, f'gitbills {__version__}'))
        with redirect_stdout(io.StringIO()) as buf, mock.patch.object(sys, 'argv', [r'C:\Python\Scripts\something.exe']):
            self.assertEqual(cli.gitbills_main([]), 0)
        self.assertEqual(buf.getvalue().rstrip('\n'), cli.GITBILLS_USAGE)
        with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()) as buf:
            cli.gitbills_main(['--brand', 'valun', '--version'])
        self.assertEqual(buf.getvalue().strip(), f'valun {__version__}')
        toml = (ROOT / 'python' / 'pyproject.toml').read_text(encoding='utf-8')
        self.assertIn('gitbills = "valun.cli:gitbills_main"', toml)
        self.assertIn('valun = "valun.cli:main"', toml)


# ------------------------------------------------------------------------------------------------------------------ hygiene
class W78RtHygieneTests(unittest.TestCase):
    def test_sources_are_ascii_and_python_310_grammar(self):
        for rel in ('python/tests/test_wave78_rt_hardening.py', 'python/tests/mount_point_helper.py'):
            text = (ROOT / rel).read_text(encoding='utf-8')
            ast.parse(text, filename=rel, feature_version=(3, 10))
            self.assertTrue(all(c in '\t\n\r' or ' ' <= c <= '~' for c in text), f'{rel} is plain ASCII')
        for rel in ('scripts/gh_action_runner.py', 'python/src/valun/flagship_mcp.py', 'python/src/valun/cli.py'):
            ast.parse((ROOT / rel).read_text(encoding='utf-8'), filename=rel, feature_version=(3, 10))


if __name__ == '__main__':
    unittest.main()
