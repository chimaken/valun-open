"""Wave 74 Track 4: mitchellh/vouch VOUCHED.td lists (valun-vouch-td/1) in the unified gate, `valun gate init`
auto-detection (git origin remote, VOUCHED.td) writing the fork-safe Action workflow, and the Action's `vouch-file`
input (scripts/gh_action_runner.py, mode unified-gate), which reads the list from the DEFAULT branch only.

The JavaScript half is js/test/wave74-gate-init-vouch-td.test.js; both pin the same vectors, and each runs the other
runtime live."""
import base64
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))

import gh_action_runner as runner  # noqa: E402
from valun import __version__, cli, gate  # noqa: E402
from valun import gh as vgh  # noqa: E402

NOW_MS = 1796342400000
TD = '\n'.join([
    '# Vouched contributors for this project.',
    '#',
    'mitchellh',
    'github:Alice-Dev',
    '-github:badguy Submitted endless amounts of AI slop',
    '-slopmaster3000',
    'bob details after a space',
    'gitlab:carol',
    'discord:dave#1234',
    '@not-a-handle',
    '-alice-dev changed our mind',
    'trailing-hyphen-',
    '',
    '  eve  ',
]) + '\n'
TD_SHUFFLED = '\ufeff# other comments\r\n  -alice-dev\r\neve\r\n-SlopMaster3000 spam\r\nBOB\r\n-github:BadGuy\r\nMitchellH\r\n'
TD_SHA256 = '000f58f1e2c56d3762bc1903d3963652f942c1198a07c0af772969f09c26b005'
EMPTY_SHA256 = '960afa41567e8a624e5ccd4d72c7e0f9da8aca885b2e77541423129310f43064'
# gate_sha256 of BASE as valun 0.9.16 (before Wave 74) computes it: omitting vouched_td must not move it.
PRE_WAVE74_GATE_SHA256 = '898dc60ae9631bbe699e07dcbc5656deefa3f5c6d731d9384212a18d5b4fc4a0'
CLEAN = ('diff --git a/src/util.py b/src/util.py\n--- a/src/util.py\n+++ b/src/util.py\n'
         '@@ -1 +1,2 @@\n def a(): return 1\n+def b(): return 2\n')
SLOP = ('diff --git a/.aider.conf.yml b/.aider.conf.yml\nnew file mode 100644\n--- /dev/null\n+++ b/.aider.conf.yml\n'
        '@@ -0,0 +1 @@\n+model: gpt\n')
BASE = {'diff': CLEAN, 'repo': 'acme/repo', 'pr_number': 42, 'pr_author': 'MitchellH', 'now_ms': NOW_MS}
HEAD_SHA = 'a' * 40


def _node(js_code, payload):
    r = subprocess.run(['node', '--input-type=module', '-e', js_code], input=payload, cwd=str(ROOT),
                       capture_output=True, text=True, encoding='utf-8')
    if r.returncode != 0:
        raise AssertionError(r.stderr)
    return json.loads(r.stdout)


@contextlib.contextmanager
def _in_dir(path):
    old = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(old)


def _cli(args, cwd):
    out, err = io.StringIO(), io.StringIO()
    with _in_dir(cwd), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args)
    return code, out.getvalue(), err.getvalue()


class Wave74VouchedTdParserTests(unittest.TestCase):
    def test_vouch_syntax_denouncement_wins_platform_filter_and_list_sha256(self):
        p = gate.parse_vouched_td(TD)
        self.assertEqual(p, {
            'protocol': gate.VOUCH_TD_PROTOCOL,
            'platform': 'github',
            'vouched': ['bob', 'eve', 'mitchellh'],
            'denounced': ['alice-dev', 'badguy', 'slopmaster3000'],
            'vouched_count': 3,
            'denounced_count': 3,
            'ignored_lines': 3,           # discord:dave#1234, @not-a-handle, trailing-hyphen-
            'other_platform_lines': 1,    # gitlab:carol (W74-RT-01: counted apart, as the server counts it)
            'unsafe_lines': 0,
            'truncated': False,
            'list_sha256': TD_SHA256,
        })
        # alice-dev is vouched on line 4 and denounced on line 11: the denouncement wins, in either order.
        self.assertEqual(gate.lookup_vouched_td(p, 'Alice-Dev'), 'denounced')
        self.assertEqual(gate.lookup_vouched_td('-carl\ncarl\n', 'carl'), 'denounced')
        self.assertEqual(gate.lookup_vouched_td('carl\n-carl\n', 'carl'), 'denounced')
        self.assertEqual(gate.lookup_vouched_td(TD, 'MitchellH'), 'vouched')
        self.assertEqual(gate.lookup_vouched_td(TD, '@mitchellh'), 'vouched')    # W74-RT-01: one leading `@`, as the server
        self.assertEqual(gate.lookup_vouched_td(TD, 'badguy'), 'denounced')
        for who in ('zed', 'carol', 'dependabot[bot]', '', '@@mitchellh', 'not-a-handle', None):
            self.assertEqual(gate.lookup_vouched_td(TD, who), 'unlisted', who)
        self.assertEqual(gate.parse_vouched_td(TD_SHUFFLED)['list_sha256'], TD_SHA256)
        self.assertEqual(gate.parse_vouched_td('')['list_sha256'], EMPTY_SHA256)
        # valun-vouch-td/1 reads GitHub entries only (the server refuses any other platform); letter case and spaces aside.
        with self.assertRaises(gate.GateError) as ctx:
            gate.parse_vouched_td(TD, platform='GitLab')
        self.assertEqual(ctx.exception.code, 'invalid_platform')
        self.assertEqual(gate.parse_vouched_td(TD, platform=' GitHub '), p)
        odd = gate.parse_vouched_td('a' * 40 + '\n' + 'b' * 39 + '\n-x\n-\n--y\nz-\nTAB\tuser\n\u212aelvin\ngithub:\n:user\n')
        self.assertEqual([odd['vouched'], odd['denounced'], odd['ignored_lines']], [['b' * 39], ['x'], 8])
        with self.assertRaises(gate.GateError) as ctx:
            gate.parse_vouched_td(None)
        self.assertEqual(ctx.exception.code, 'invalid_vouched_td')
        with self.assertRaises(gate.GateError) as ctx:
            gate.parse_vouched_td('a', platform='Git Hub')
        self.assertEqual(ctx.exception.code, 'invalid_platform')

    def test_bounds_complete_lines_within_262144_bytes_and_10000_lines(self):
        mx = gate.VOUCH_TD_MAX_BYTES
        self.assertEqual((mx, gate.VOUCH_TD_MAX_LINES), (262_144, 10_000))
        exact = 'mitchellh\n' + '#' * (mx - 11) + '\n'
        self.assertEqual(len(exact.encode()), mx)
        self.assertFalse(gate.parse_vouched_td(exact)['truncated'])
        over = gate.parse_vouched_td(exact + 'zed\n')
        self.assertEqual([over['vouched'], over['truncated']], [['mitchellh'], True])
        cut = gate.parse_vouched_td('#' * (mx - 4) + '\nalice-bob\n')    # the limit cuts `alice-bob` to `ali`
        self.assertEqual([cut['vouched'], cut['truncated'], cut['ignored_lines']], [[], True, 0])
        self.assertEqual(gate.lookup_vouched_td(cut, 'ali'), 'unlisted')
        wide = gate.parse_vouched_td('\u00e9' * (mx // 2 - 4) + '\nkept\nlost\n')
        self.assertEqual([wide['vouched'], wide['truncated'], wide['ignored_lines']], [['kept'], True, 1])
        many = gate.parse_vouched_td('\n'.join(f'user{i}' for i in range(gate.VOUCH_TD_MAX_LINES + 1)))
        self.assertEqual([many['vouched_count'], many['truncated'], gate.lookup_vouched_td(many, 'user10000')],
                         [10_000, True, 'unlisted'])


class Wave74UnifiedGateTests(unittest.TestCase):
    def test_slop_first_denounced_rejected_vouched_passes_omitted_unchanged(self):
        before = gate.evaluate_unified_pr_gate(**BASE)
        self.assertEqual(before['gate_sha256'], PRE_WAVE74_GATE_SHA256)
        self.assertNotIn('vouch_td', before)
        self.assertEqual(gate.evaluate_unified_pr_gate(**BASE, vouched_td=None), before)

        vouched = gate.evaluate_unified_pr_gate(**BASE, vouched_td=TD)
        self.assertEqual([vouched['decision'], vouched['pass'], vouched['bond_action']], ['pass_vouched_td', True, 'waived_vouched_td'])
        self.assertEqual(vouched['vouch_td'], {'protocol': 'valun-vouch-td/1', 'status': 'vouched', 'author_login': 'mitchellh',
                                               'list_sha256': TD_SHA256, 'vouched_count': 3, 'denounced_count': 3,
                                               'ignored_lines': 3, 'other_platform_lines': 1, 'unsafe_lines': 0,
                                               'truncated': False})
        self.assertIn('## Valun PR Gate: Passed via VOUCHED.td (`@mitchellh`)', vouched['pr_comment'])
        # Wave 74.5: the hashed core carries vouch_td_status and vouch_td_sha256 (not the vouch_td report), as the
        # server's gate-eval.mjs does, so these are the server's gate_sha256 too.
        self.assertEqual([vouched['vouch_td_status'], vouched['vouch_td_sha256']], ['vouched', TD_SHA256])
        self.assertEqual(vouched['gate_sha256'], '3376d2074db6890d4c1473978fc7473a836428c94f9d6fff762f3e6ba1879576')
        self.assertFalse({'vouch_td_status', 'vouch_td_sha256'} & set(before))

        slop = gate.evaluate_unified_pr_gate(**dict(BASE, diff=SLOP), vouched_td=TD)
        self.assertEqual([slop['decision'], slop['pass'], slop['vouch_td']['status']], ['reject_slop', False, 'vouched'])

        denounced = gate.evaluate_unified_pr_gate(**dict(BASE, pr_author='BadGuy'), vouched_td=TD)
        self.assertEqual([denounced['decision'], denounced['pass'], denounced['bond_action']],
                         ['reject_denounced_author', False, 'reject_denounced'])
        self.assertEqual(denounced['gate_sha256'], 'c6f6718f886ec16028afaff677683eb054b8367f1be28279131278b0f56cd8ef')
        self.assertNotIn('/badge/gate.svg', denounced['pr_comment'])     # W74-RT-06: no DENOUNCED badge on the author's PR
        self.assertEqual(gate.evaluate_unified_pr_gate(**dict(BASE, pr_author='badguy'), author_association='OWNER',
                                                       vouched_td=TD)['decision'], 'reject_denounced_author')
        self.assertEqual(gate.evaluate_unified_pr_gate(**BASE, author_association='OWNER', vouched_td=TD)['decision'],
                         'pass_maintainer')
        unlisted = gate.evaluate_unified_pr_gate(**dict(BASE, pr_author='zed'), vouched_td=TD)
        self.assertEqual([unlisted['decision'], unlisted['vouch_td']['status']], ['needs_endorsement_or_bond', 'unlisted'])
        self.assertEqual(unlisted['gate_sha256'], 'a39088913a7ca9a7df584bc573b908666232e25186134f9b0bb149dd356b586f')
        self.assertIn('4. **VOUCHED.td:** a maintainer adds your GitHub handle', unlisted['pr_comment'])
        with self.assertRaises(gate.GateError) as ctx:
            gate.evaluate_unified_pr_gate(**BASE, vouched_td={'vouched': ['mitchellh']})
        self.assertEqual(ctx.exception.code, 'invalid_vouched_td')

    def test_byte_identical_with_javascript(self):
        cases = [TD, TD_SHUFFLED, '', '\ud800lone\n\U0001F600pair\nok-user\n', '#' * (262_144 - 4) + '\nalice-bob\n',
                 'x\n' * 10_003, '\u00a0nbsp\u3000\n\u2028sep\n\u0085nel\n']
        evals = [{}, {'vouched_td': TD}, {'pr_author': 'BadGuy', 'vouched_td': TD}, {'pr_author': 'zed', 'vouched_td': TD},
                 {'diff': SLOP, 'vouched_td': TD}, {'author_association': 'OWNER', 'pr_author': 'badguy', 'vouched_td': TD}]
        urls = ['git@github.com:Fitzss/Valun-Open.git', 'https://x-access-token:secret@github.com/a/b/', 'ssh://git@github.com:22/o/r.git',
                'https://gitlab.com/a/b', 'https://github.com/o/r/tree/main', 'https://github.com/./r', 'http\u017f://github.com/o/r']
        configs = ['[remote "origin"]\n\turl = "git@github.com:acme/widgets.git" ; c\n', '[Remote "origin"]\n  URL = x\n',
                   '[remote "upstream"]\n\turl = https://github.com/a/b\n', '[remote "origin"]\n\turl = "a\\"b" # x\n']
        workflows = [{'repo': 'Acme/Repo', 'maintainer': 'alice-backer', 'version': '0.9.16'},
                     {'repo': 'acme/repo', 'version': '0.9.16', 'vouchFile': '.github/VOUCHED.td', 'minBondUnits': 3_000_000}]
        py = {
            'parse': [gate.parse_vouched_td(c) for c in cases],
            'evals': [gate.evaluate_unified_pr_gate(**{**BASE, **e}) for e in evals],
            'urls': [gate.parse_github_remote_url(u) for u in urls],
            'configs': [gate.parse_git_config_origin_url(c) for c in configs],
            'workflows': [gate.render_unified_gate_action_workflow(repo=w['repo'], maintainer=w.get('maintainer', 'valun-auditor'),
                                                                   version=w['version'], vouch_file=w.get('vouchFile'),
                                                                   min_bond_units=w.get('minBondUnits', 1_000_000)) for w in workflows],
            'badge': gate.gate_readme_badge_markdown(repo='Acme/Repo'),
        }
        js_code = (
            "import * as g from './js/src/gate.js';"
            "import fs from 'node:fs';"
            "const d = JSON.parse(fs.readFileSync(0, 'utf8'));"
            "process.stdout.write(JSON.stringify({"
            "parse: d.cases.map(c => g.parseVouchedTd(c)),"
            "evals: d.evals.map(e => g.evaluateUnifiedPrGate({...d.base, ...e})),"
            "urls: d.urls.map(g.parseGithubRemoteUrl), configs: d.configs.map(g.parseGitConfigOriginUrl),"
            "workflows: d.workflows.map(g.renderUnifiedGateActionWorkflow),"
            "badge: g.gateReadmeBadgeMarkdown({repo: 'Acme/Repo'})}));"
        )
        js = _node(js_code, json.dumps({'cases': cases, 'evals': evals, 'base': BASE, 'urls': urls, 'configs': configs,
                                        'workflows': workflows}))
        self.assertEqual(json.loads(json.dumps(py)), js)


class Wave74GateInitTests(unittest.TestCase):
    def test_helpers_remote_urls_config_vouch_paths_badge(self):
        for url, repo in [
            ('https://github.com/Owner/Repo.git', 'owner/repo'), ('git@github.com:owner/repo.git', 'owner/repo'),
            ('git@github.com:owner/repo', 'owner/repo'), ('ssh://git@github.com:22/owner/repo.git', 'owner/repo'),
            ('git://github.com/owner/repo.git', 'owner/repo'), ('https://user:ghp_token@github.com/owner/repo.git', 'owner/repo'),
            ('https://gitlab.com/owner/repo.git', None), ('https://github.com.evil.example/owner/repo', None),
            ('https://github.com/owner', None), ('git@github.com:owner/../x', None), ('', None), (None, None),
        ]:
            self.assertEqual(gate.parse_github_remote_url(url), repo, url)
        for ok in ('.github/VOUCHED.td', 'VOUCHED.td', 'docs/trust/VOUCHED.td', 'x' * 120):
            self.assertEqual(gate.clean_vouch_file_path(ok), ok)
        for bad in ('../VOUCHED.td', '.github/../../etc/passwd', '/etc/passwd', 'a//b', './VOUCHED.td', '.github/',
                    'VOUCHED .td', 'C:\\VOUCHED.td', 'x' * 121, '', None, '..'):
            with self.assertRaises(gate.GateError, msg=bad):
                gate.clean_vouch_file_path(bad)
        self.assertEqual(
            gate.gate_readme_badge_markdown(repo='Acme/Repo'),
            '[![Valun PR Gate](https://valun.tech/badge/gate.svg?decision=pass_clean_pr_passport&score=0&repo=acme%2Frepo)]'
            '(https://valun.tech/gate?scan=acme%2Frepo)')

    def test_cli_detects_origin_remote_worktree_and_vouched_td(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Not a git checkout: action mode refuses the placeholder repository (W74-RT-03: its gate would never run).
            code, out, err = _cli(['gate', 'init'], tmp)
            self.assertEqual([code, out], [2, ''])
            self.assertIn('no GitHub origin remote was detected: pass --repo OWNER/REPO', err)
            # The standalone workflow (which refuses another repository at run time) still renders it.
            code, out, err = _cli(['gate', 'init', '--standalone'], tmp)
            self.assertEqual(code, 0)
            self.assertIn('const REPO = "example-org/example-repo";', out)
            self.assertIn('Repository: example-org/example-repo (placeholder: no GitHub origin remote found, pass --repo OWNER/REPO)', err)
            self.assertRegex(err, r'(?m)^README badge: \[!\[Valun PR Gate\]')

            os.mkdir(os.path.join(tmp, '.git'))
            Path(tmp, '.git', 'config').write_text('[remote "origin"]\n\turl = git@github.com:Acme/Widgets.git\n', encoding='utf-8')
            os.mkdir(os.path.join(tmp, '.github'))
            Path(tmp, '.github', 'VOUCHED.td').write_text('mitchellh\n', encoding='utf-8')
            code, out, _ = _cli(['gate', 'init', '--json', '--maintainer', 'alice-backer'], tmp)
            j = json.loads(out)
            self.assertEqual([j['protocol'], j['repo'], j['repo_source'], j['mode'], j['vouch_file']],
                             ['valun-gate/1', 'acme/widgets', 'git_remote', 'action', '.github/VOUCHED.td'])
            self.assertEqual(j['workflow_yaml'], gate.render_unified_gate_action_workflow(
                repo='acme/widgets', maintainer='alice-backer', version=__version__, vouch_file='.github/VOUCHED.td'))
            self.assertIn(f'uses: fitzss/valun-open@v{__version__}', j['workflow_yaml'])
            self.assertEqual(j['readme_badge_markdown'], gate.gate_readme_badge_markdown(repo='acme/widgets'))
            os.mkdir(os.path.join(tmp, 'pkg'))
            self.assertEqual(json.loads(_cli(['gate', 'init', '--json'], os.path.join(tmp, 'pkg'))[1])['repo'], 'acme/widgets')
            flagged = json.loads(_cli(['gate', 'init', '--repo', 'Other/Repo', '--standalone', '--json'], tmp)[1])
            self.assertEqual([flagged['repo'], flagged['repo_source'], flagged['mode'], flagged['vouch_file']],
                             ['Other/Repo', 'flag', 'standalone', None])
            self.assertEqual(flagged['workflow_yaml'], gate.render_unified_gate_workflow(repo='Other/Repo', version=__version__))

            # Root VOUCHED.td, exact case only (GitHub paths are case-sensitive).
            for p in Path(tmp, '.github').iterdir():
                p.unlink()
            os.rmdir(os.path.join(tmp, '.github'))
            Path(tmp, 'vouched.td').write_text('mitchellh\n', encoding='utf-8')
            self.assertIsNone(json.loads(_cli(['gate', 'init', '--json'], tmp)[1])['vouch_file'])
            os.remove(os.path.join(tmp, 'vouched.td'))
            Path(tmp, 'VOUCHED.td').write_text('mitchellh\n', encoding='utf-8')
            self.assertEqual(json.loads(_cli(['gate', 'init', '--json'], tmp)[1])['vouch_file'], 'VOUCHED.td')

            code, out, _ = _cli(['gate', 'init', '--write'], tmp)
            self.assertEqual(code, 0)
            lines = out.splitlines()
            self.assertTrue(lines[0].startswith('Created fork-safe unified PR gate: ') and lines[0].endswith('valun-gate.yml'))
            self.assertEqual(lines[1:], [
                'Repository: acme/widgets (detected from git remote origin)',
                f'Workflow: fitzss/valun-open@v{__version__} (unified-gate: pull_request_target + /gitbills vouch or /valun vouch '
                'comments, zero checkout)',
                'VOUCHED.td: VOUCHED.td (read from the default branch through the GitHub API, never from the PR head)',
                f"README badge: {gate.gate_readme_badge_markdown(repo='acme/widgets')}",
            ])
            written = Path(tmp, '.github', 'workflows', 'valun-gate.yml').read_text(encoding='utf-8')
            self.assertIn("          vouch-file: 'VOUCHED.td'\n", written)
            self.assertEqual(_cli(['gate', 'init', '--write', '--min-bond', '2000000'], tmp)[0], 0)
            self.assertIn("          min-bond: '2'\n", Path(tmp, '.github', 'workflows', 'valun-gate.yml').read_text(encoding='utf-8'))

            for args, message in [
                (['--mode', 'bogus'], '--mode must be action or standalone'),
                (['--standalone', '--mode', 'action'], '--standalone conflicts with --mode action'),
                (['--vouch-file', '../VOUCHED.td'], 'vouch-file must be a relative path'),
                (['--vouch-file', '/etc/passwd'], 'vouch-file must be a relative path'),
                (['--standalone', '--vouch-file', 'VOUCHED.td'], '--vouch-file needs --mode action'),
                (['--min-bond', '500000'], '--min-bond must be whole Credits'),
                (['--repo', 'not a repo'], 'Provide repo as owner/repo'),
            ]:
                code, _, err = _cli(['gate', 'init', *args], tmp)
                self.assertEqual(code, 2, args)
                self.assertIn(message, err, args)

    def test_cli_worktree_git_file_and_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            common = Path(tmp, 'main-checkout', '.git')
            (common / 'worktrees' / 'wt').mkdir(parents=True)
            (common / 'config').write_text('[remote "origin"]\n\turl = https://github.com/Fitzss/Valun-Open.git\n', encoding='utf-8')
            (common / 'worktrees' / 'wt' / 'commondir').write_text('../..\n', encoding='utf-8')
            wt = Path(tmp, 'wt')
            wt.mkdir()
            (wt / '.git').write_text(f"gitdir: {common / 'worktrees' / 'wt'}\n", encoding='utf-8')
            j = json.loads(_cli(['gate', 'init', '--json'], str(wt))[1])
            self.assertEqual([j['repo'], j['repo_source']], ['fitzss/valun-open', 'git_remote'])
            elsewhere = Path(tmp, 'elsewhere')
            elsewhere.mkdir()
            (wt / '.github').mkdir()
            link = wt / '.github' / 'workflows'
            try:
                os.symlink(elsewhere, link, target_is_directory=True)
            except (OSError, NotImplementedError):
                # Unprivileged Windows: a directory junction, which the writer refuses too (os.path.isjunction, 3.12+).
                if os.name != 'nt' or not hasattr(os.path, 'isjunction'):
                    self.skipTest('neither a symbolic link nor a detectable junction can be made here')
                import _winapi
                _winapi.CreateJunction(str(elsewhere), str(link))
            code, _, err = _cli(['gate', 'init', '--write'], str(wt))
            self.assertEqual(code, 2)
            self.assertIn('symbolic link', err)
            self.assertEqual(list(elsewhere.iterdir()), [])

    def test_cli_parity_with_javascript(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, '.git'))
            Path(tmp, '.git', 'config').write_text('[remote "origin"]\n\turl = https://github.com/Acme/Widgets.git\n', encoding='utf-8')
            os.mkdir(os.path.join(tmp, '.github'))
            Path(tmp, '.github', 'VOUCHED.td').write_text('mitchellh\n', encoding='utf-8')
            js_code = (
                "import {pathToFileURL} from 'node:url';"
                "import fs from 'node:fs';"
                "const {runCli} = await import(pathToFileURL(process.env.VALUN_W74_CLI).href);"
                "const args = JSON.parse(fs.readFileSync(0, 'utf8'));"
                "const out = [], err = [];"
                "const code = await runCli(args, {cwd: process.cwd(), out: s => out.push(s), err: s => err.push(s)});"
                "process.stdout.write(JSON.stringify({code, out: out.join('\\n'), err: err.join('\\n')}));"
            )
            for args in (['gate', 'init', '--json'], ['gate', 'init'], ['gate', 'init', '--standalone', '--json']):
                r = subprocess.run(['node', '--input-type=module', '-e', js_code], input=json.dumps(args), cwd=tmp,
                                   capture_output=True, text=True, encoding='utf-8',
                                   env={**os.environ, 'VALUN_W74_CLI': str(ROOT / 'js' / 'src' / 'cli.js')})
                self.assertEqual(r.returncode, 0, r.stderr)
                js = json.loads(r.stdout)
                code, out, err = _cli(args, tmp)
                self.assertEqual(code, js['code'], args)
                if '--json' in args:
                    self.assertEqual(json.loads(out), json.loads(js['out']), args)
                else:
                    self.assertEqual(out.rstrip('\n'), js['out'].rstrip('\n'))
                    self.assertEqual(err.rstrip('\n'), js['err'])


class _VouchGh:
    """A GitHub client double: one pull request, its diff, and the Contents API answers by exact request path."""

    def __init__(self, pr, diff, contents=None):
        self.pr, self.diff, self.contents = pr, diff, dict(contents or {})
        self.requests, self.pr_reads, self.comments, self.posted = [], 0, [], []
        self.has_token = True

    def get_pull_request(self, repo, number):
        self.pr_reads += 1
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
        if method == 'GET' and '/contents/' in path:
            answer = self.contents.get(path)
            if answer is None:
                raise vgh.GitHubError('not_found', 'GitHub answered 404: Not Found', 404)
            if isinstance(answer, Exception):
                raise answer
            return answer
        return {}


def _contents(text, sha='c' * 40):
    b64 = base64.b64encode(text.encode('utf-8')).decode('ascii')
    return {'type': 'file', 'encoding': 'base64', 'sha': sha, 'size': len(text.encode('utf-8')),
            'content': '\n'.join(b64[i:i + 60] for i in range(0, len(b64), 60)) + '\n'}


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


class Wave74ActionVouchFileTests(unittest.TestCase):
    PATH_MAIN = '/repos/acme/repo/contents/.github/VOUCHED.td?ref=main'

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ev_path = os.path.join(self._tmp.name, 'event.json')
        self.out_path = os.path.join(self._tmp.name, 'outputs.txt')
        self.env = {
            'INPUT_MODE': 'unified-gate', 'INPUT_PAYEE': 'valun-auditor', 'INPUT_SERVER': 'offline',
            'INPUT_POLICY_MODE': 'advisory', 'INPUT_FAIL_ON_SLOP': 'true', 'INPUT_POST_COMMENT': 'false',
            'INPUT_VOUCH_FILE': '.github/VOUCHED.td', 'GITHUB_REPOSITORY': 'acme/repo',
            'GITHUB_EVENT_PATH': self.ev_path, 'GITHUB_OUTPUT': self.out_path,
            'GITHUB_STEP_SUMMARY': os.path.join(self._tmp.name, 'summary.md'),
        }

    @staticmethod
    def _pr(author, **extra):
        # The head is the fork author's: its ref, SHA and repository (with its own default branch) must never be read.
        return dict({
            'number': 42, 'title': 'feat: add helper', 'body': 'Clean unit-tested contribution.',
            'user': {'login': author, 'type': 'User'}, 'author_association': 'NONE',
            'head': {'sha': HEAD_SHA, 'ref': 'vouch-myself', 'repo': {'full_name': 'attacker/repo', 'default_branch': 'evil-main'}},
            'base': {'ref': 'release-1.x', 'repo': {'full_name': 'acme/repo', 'default_branch': 'main'}},
        }, **extra)

    def run_action(self, gh, event=None, env=None, **deps):
        pr = gh.pr
        event = event if event is not None else {'pull_request': pr, 'repository': {'full_name': 'acme/repo', 'default_branch': 'main'}}
        Path(self.ev_path).write_text(json.dumps(event), encoding='utf-8')
        Path(self.out_path).write_text('', encoding='utf-8')
        log = io.StringIO()
        rc = runner.main(env=dict(self.env, **(env or {})), out=log, gh_client=gh, **deps)
        return rc, _outputs(self.out_path), log.getvalue()

    def test_vouched_and_denounced_read_from_the_default_branch_never_the_head(self):
        gh = _VouchGh(self._pr('MitchellH'), CLEAN, {self.PATH_MAIN: _contents(TD)})
        rc, outs, log = self.run_action(gh)
        self.assertEqual(rc, 0, log)
        self.assertEqual([outs['decision'], outs['ok'], outs['vouch-td-status']], ['pass_vouched_td', 'true', 'vouched'])
        self.assertEqual(gh.requests, [('GET', self.PATH_MAIN)])
        for untrusted in (HEAD_SHA, 'vouch-myself', 'attacker', 'evil-main', 'release-1.x'):
            self.assertNotIn(untrusted, gh.requests[0][1])
        summary = json.loads(outs['summary-json'])
        self.assertEqual({k: summary['vouch_file'][k] for k in ('file', 'ref', 'fetch', 'blob_sha', 'status', 'list_sha256')},
                         {'file': '.github/VOUCHED.td', 'ref': 'main', 'fetch': 'loaded', 'blob_sha': 'c' * 40,
                          'status': 'vouched', 'list_sha256': TD_SHA256})
        self.assertEqual(summary['vouch_td']['status'], 'vouched')
        self.assertIn('vouch_td=vouched', log)

        # A denounced author fails the check even in advisory mode.
        gh = _VouchGh(self._pr('BadGuy'), CLEAN, {self.PATH_MAIN: _contents(TD)})
        rc, outs, _ = self.run_action(gh)
        self.assertEqual(rc, 1)
        self.assertEqual([outs['decision'], outs['ok'], outs['vouch-td-status']], ['reject_denounced_author', 'false', 'denounced'])

        # Slop is rejected first, vouched or not.
        gh = _VouchGh(self._pr('MitchellH'), SLOP, {self.PATH_MAIN: _contents(TD)})
        rc, outs, _ = self.run_action(gh)
        self.assertEqual(rc, 1)
        self.assertEqual([outs['decision'], outs['slop-detected'], outs['vouch-td-status']], ['reject_slop', 'true', 'vouched'])

    def test_an_author_cannot_vouch_for_themselves_in_their_own_pull_request(self):
        # The PR adds its author to .github/VOUCHED.td; the default branch's list (the only one read) does not name them.
        self_vouch = CLEAN + ('diff --git a/.github/VOUCHED.td b/.github/VOUCHED.td\n--- a/.github/VOUCHED.td\n'
                              '+++ b/.github/VOUCHED.td\n@@ -1 +1,2 @@\n mitchellh\n+sneaky-newcomer\n')
        gh = _VouchGh(self._pr('sneaky-newcomer'), self_vouch, {self.PATH_MAIN: _contents('mitchellh\n')})
        rc, outs, _ = self.run_action(gh, env={'INPUT_POLICY_MODE': 'enforce'})
        self.assertEqual(outs['vouch-td-status'], 'unlisted')
        self.assertNotEqual(outs['decision'], 'pass_vouched_td')
        self.assertEqual(rc, 1)
        self.assertEqual(gh.requests, [('GET', self.PATH_MAIN)])

    def test_missing_file_is_no_list_and_bad_paths_are_refused_before_any_read(self):
        gh = _VouchGh(self._pr('MitchellH'), CLEAN)       # 404 on the default branch
        rc, outs, _ = self.run_action(gh)
        self.assertEqual(rc, 0)
        self.assertEqual([outs['decision'], outs['vouch-td-status']], ['needs_endorsement_or_bond', ''])
        self.assertEqual(json.loads(outs['summary-json'])['vouch_file']['fetch'], 'not_found')

        for bad in ('../VOUCHED.td', '.github/../../secrets.td', '/etc/passwd', 'a//b', 'VOUCHED .td', 'x' * 121, '..'):
            gh = _VouchGh(self._pr('MitchellH'), CLEAN, {self.PATH_MAIN: _contents(TD)})
            rc, outs, log = self.run_action(gh, env={'INPUT_VOUCH_FILE': bad})
            self.assertEqual(rc, 2, bad)
            self.assertEqual(json.loads(outs['summary-json'])['error'], 'unsafe_path', bad)
            self.assertIn('::error::valun unified-gate: unsafe_path', log)
            self.assertEqual((gh.requests, gh.pr_reads), ([], 0), bad)

        # Unset: no Contents API read at all, and an empty vouch-td-status.
        gh = _VouchGh(self._pr('MitchellH'), CLEAN, {self.PATH_MAIN: _contents(TD)})
        rc, outs, _ = self.run_action(gh, env={'INPUT_VOUCH_FILE': ''})
        self.assertEqual([rc, outs['decision'], outs['vouch-td-status'], gh.requests], [0, 'needs_endorsement_or_bond', '', []])
        self.assertNotIn('vouch_file', json.loads(outs['summary-json']))

    def test_default_branch_sources_and_bad_answers(self):
        # No event repository: the pull request's BASE repository names the default branch (the head's is ignored).
        trunk = '/repos/acme/repo/contents/VOUCHED.td?ref=trunk'
        pr = self._pr('MitchellH', base={'ref': 'x', 'repo': {'full_name': 'acme/repo', 'default_branch': 'trunk'}})
        gh = _VouchGh(pr, CLEAN, {trunk: _contents(TD)})
        rc, outs, _ = self.run_action(gh, event={'pull_request': pr}, env={'INPUT_VOUCH_FILE': 'VOUCHED.td'})
        self.assertEqual([rc, outs['vouch-td-status'], gh.requests], [0, 'vouched', [('GET', trunk)]])
        # A default branch named for another repository is not used; with none, the API's own default branch is read.
        no_ref = '/repos/acme/repo/contents/.github/VOUCHED.td'
        pr = self._pr('MitchellH', base={'ref': 'x', 'repo': {'full_name': 'other/repo', 'default_branch': 'evil'}})
        gh = _VouchGh(pr, CLEAN, {no_ref: _contents(TD)})
        rc, outs, _ = self.run_action(gh, event={'pull_request': pr, 'repository': {'full_name': 'other/repo', 'default_branch': 'evil'}})
        self.assertEqual([rc, outs['vouch-td-status'], gh.requests], [0, 'vouched', [('GET', no_ref)]])
        # A branch name with an encoded slash stays one query value.
        slash = '/repos/acme/repo/contents/.github/VOUCHED.td?ref=release%2F2026'
        gh = _VouchGh(self._pr('MitchellH'), CLEAN, {slash: _contents(TD)})
        rc, outs, _ = self.run_action(gh, event={'pull_request': gh.pr, 'repository': {'full_name': 'acme/repo', 'default_branch': 'release/2026'}})
        self.assertEqual([rc, outs['vouch-td-status']], [0, 'vouched'])

        for answer, code in [
            ([{'type': 'file', 'name': 'VOUCHED.td'}], 'vouch_file_not_a_file'),
            ({'type': 'dir'}, 'vouch_file_not_a_file'),
            ({'type': 'file', 'encoding': 'none', 'content': ''}, 'vouch_file_too_large'),
            ({'type': 'file', 'encoding': 'base64', 'content': 'not*base64!'}, 'vouch_file_bad_content'),
            (vgh.GitHubError('forbidden', 'GitHub answered 403: Resource not accessible', 403), 'vouch_file_forbidden'),
        ]:
            gh = _VouchGh(self._pr('MitchellH'), CLEAN, {self.PATH_MAIN: answer})
            rc, outs, _ = self.run_action(gh)
            self.assertEqual([rc, json.loads(outs['summary-json'])['error']], [2, code], code)

    def test_truncated_list_and_remote_evaluation_overlay(self):
        # W74-RT-02: a list over the bound is refused (exit 2) before any author is judged against part of it.
        big = '#' * (262_144 - 4) + '\nmitchellh\n'
        gh = _VouchGh(self._pr('mitchellh'), CLEAN, {self.PATH_MAIN: _contents(big)})
        rc, outs, log = self.run_action(gh)
        self.assertEqual([rc, json.loads(outs['summary-json'])['error']], [2, 'vouch_file_too_large'])
        self.assertIn('262,151 bytes, over the 262,144-byte limit', log)

        def remote(decision, **extra):
            def evaluate(server, payload):
                base = gate.evaluate_unified_pr_gate(diff=payload['diff'], repo=payload['repo'], pr_number=payload['pr_number'],
                                                     pr_author=payload['pr_author'], now_ms=NOW_MS)
                return dict(base, decision=decision, **extra)
            return evaluate

        env = {'INPUT_SERVER': 'https://valun.tech'}
        cases = [
            ('MitchellH', remote('needs_endorsement_or_bond'), 'pass_vouched_td', 'remote+vouch_td', 0),
            ('MitchellH', remote('pass_endorsed_pr', **{'pass': True}), 'pass_endorsed_pr', 'remote', 0),
            ('BadGuy', remote('pass_endorsed_pr', **{'pass': True}), 'reject_denounced_author', 'remote+vouch_td', 1),
            ('MitchellH', remote('reject_slop', slop_detected=True, **{'pass': False}), 'reject_slop', 'remote', 1),
            ('zed', remote('needs_endorsement_or_bond'), 'needs_endorsement_or_bond', 'remote', 0),
        ]
        for author, evaluator, decision, mode, want_rc in cases:
            gh = _VouchGh(self._pr(author), CLEAN, {self.PATH_MAIN: _contents(TD)})
            rc, outs, _ = self.run_action(gh, env=env, remote_evaluator=evaluator)
            self.assertEqual([rc, outs['decision'], json.loads(outs['summary-json'])['evaluation_mode']], [want_rc, decision, mode], author)


class Wave74ActionYamlTests(unittest.TestCase):
    def test_vouch_file_input_reaches_the_runner_through_env_only(self):
        text = (ROOT / 'action.yml').read_text(encoding='utf-8')
        self.assertRegex(text, r"(?m)^  vouch-file:\n    description: .+\n    required: false\n    default: ''$")
        self.assertIn('        INPUT_VOUCH_FILE: ${{ inputs.vouch-file }}\n', text)
        self.assertRegex(text, r'(?m)^  vouch-td-status:\n    description: .+\n    value: \$\{\{ steps\.valun\.outputs\.vouch-td-status \}\}$')
        self.assertIn('pass_vouched_td', text)
        self.assertIn('reject_denounced_author', text)
        # No `run:` script interpolates an expression: every input is an INPUT_* environment variable.
        lines, i, scripts = text.splitlines(), 0, 0
        while i < len(lines):
            m = re.match(r'^(\s*)run: \|', lines[i])
            i += 1
            if m:
                scripts += 1
                indent = len(m.group(1))
                while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > indent):
                    self.assertNotIn('${{', lines[i])
                    i += 1
        self.assertGreaterEqual(scripts, 2)
        # The release pin stays a single `default: 'X.Y.Z'` site (scripts/release.py SITES).
        self.assertEqual(len(re.findall(r"default: '\d+\.\d+\.\d+'", text)), 1)


if __name__ == '__main__':
    unittest.main()
