"""Wave 78: the executable AGENTS.md policy (valun.agents_policy, gitbills-agents-policy/1), `valun policy` and
`gitbills policy`, preflight's AGENTS.md check, the gitbills command name, and MCP valun_repo_policy in the gate toolset.

  - spec/vectors/wave78-agents-policy.json (spec/vectors/generate_wave78.mjs): every pinned answer, replayed here, by
    js/test/wave78-agents-policy.test.js and by spec/vectors/check_python.py.
  - live: a seeded corpus (this file's own grammar, beside the JavaScript test's) through JavaScript's engine, byte for
    byte, texts included; and both CLIs print the same bytes on a git checkout.
  - linear time on pathological inputs; the CLI on real checkouts (symbolic links and junctions refused); MCP; hygiene.
Hidden characters are built with chr(), so this file stays plain ASCII. The JavaScript half is
js/test/wave78-agents-policy.test.js."""
import ast
import hashlib
import io
import json
import os
import random
import shutil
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

from valun import __version__, cli, flagship_mcp, mcp_server  # noqa: E402
from valun import agents_policy as ap  # noqa: E402
from valun import preflight as vp  # noqa: E402
from valun.agent import ValunAgent  # noqa: E402
from valun.client import FileStore  # noqa: E402

NODE = shutil.which('node')
GIT = shutil.which('git')
VECTORS = json.loads((ROOT / 'spec' / 'vectors' / 'wave78-agents-policy.json').read_text(encoding='utf-8'))
H = '## Pull requests from agents'
DIFF = 'diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n'
PROSE = '# Agents\r\nRun the tests before submitting.'


def ascii_json(v):
    return json.dumps(v, ensure_ascii=True, separators=(',', ':'))


def markdown_of(inp):
    return ''.join(f * n for f, n in inp['markdown_parts']) if 'markdown_parts' in inp else inp.get('markdown')


def path_kw(inp):
    return {k: inp[k] for k in ('path', 'truncated') if k in inp}


def policy_of(inp):
    return inp['policy'] if 'policy' in inp else ap.parse_agents_md_policy(inp.get('markdown'), **path_kw(inp))


def options_kw(o):
    o = o if isinstance(o, dict) else {}
    return {k: o[k] for k in ('command', 'brief') if k in o}


def refusal(fn):
    try:
        fn()
    except ap.AgentsPolicyError as e:
        return {'code': e.code, 'message': e.message}
    return None


# ------------------------------------------------------------------------------------------------------------------
class Wave78VectorTests(unittest.TestCase):
    def test_every_pinned_policy_check_block_summary_refusal_and_text(self):
        self.assertEqual(VECTORS['protocol'], 'valun-spec-vectors/wave78-agents-policy')
        for c in VECTORS['parse']:
            p = ap.parse_agents_md_policy(markdown_of(c['input']), **path_kw(c['input']))
            self.assertEqual(ascii_json(p), ascii_json(c['expect']), c['name'])
            self.assertEqual(ap.format_agents_policy_terminal(p), c['expect_terminal'], c['name'])
        for c in VECTORS['evaluate']:
            p = policy_of(c['input'])
            e = ap.evaluate_pr_against_agents_policy(p, c['input']['pr'])
            self.assertEqual(ascii_json(e), ascii_json(c['expect']), c['name'])
            self.assertEqual(ap.format_agents_policy_terminal(p, e, command='gitbills'), c['expect_terminal'], c['name'])
            self.assertEqual(ap.format_agents_policy_terminal(p, e, command='gitbills', brief=True), c['expect_brief'], c['name'])
            self.assertEqual(ap.agents_policy_markdown_line(p, e), c['expect_markdown'], c['name'])
        for c in VECTORS['snippet']:
            if isinstance(c['expect'], str):
                self.assertEqual(ap.render_agents_md_snippet(c['input']), c['expect'], c['name'])
            else:
                self.assertEqual(refusal(lambda: ap.render_agents_md_snippet(c['input'])), c['expect'], c['name'])
        for c in VECTORS['diff_summary']:
            self.assertEqual(ap.summarize_diff_for_agents_policy(c['input']), c['expect'], c['name'])
        calls = {
            'parse': lambda i: ap.parse_agents_md_policy(i['markdown'], **path_kw(i)),
            'evaluate': lambda i: ap.evaluate_pr_against_agents_policy(i['policy'], i['pr']),
            'snippet': lambda i: ap.render_agents_md_snippet(i['overrides']),
            'summarize': lambda i: ap.summarize_diff_for_agents_policy(i['diff']),
        }
        for c in VECTORS['errors']:
            if c.get('js_only'):
                continue
            self.assertEqual(refusal(lambda: calls[c['input']['fn']](c['input'])), c['expect'], c['name'])
        for c in VECTORS['terminal']:
            i = c['input']
            self.assertEqual(ap.format_agents_policy_terminal(i['policy'], i['evaluation'], **options_kw(i['options'])), c['expect'],
                             c['name'])
            self.assertEqual(ap.agents_policy_markdown_line(i['policy'], i['evaluation']), c['expect_markdown'], c['name'])
        # The vectors reach every source, warning reason, hint, status and violation.
        policies = [c['expect'] for c in VECTORS['parse']]
        checks = [c['expect'] for c in VECTORS['evaluate']]
        self.assertEqual({p['source'] for p in policies}, set(ap.AGENTS_POLICY_SOURCES))
        self.assertEqual({w['reason'] for p in policies for w in p['parse_warnings']}, set(ap.AGENTS_POLICY_WARNING_REASONS))
        self.assertEqual({h for p in policies for h in p['inferred_hints']}, set(ap.AGENTS_POLICY_HINTS))
        self.assertEqual({e['status'] for e in checks}, set(ap.AGENTS_POLICY_STATUSES))
        self.assertEqual({v['code'] for e in checks for v in e['violations']}, set(ap.AGENTS_POLICY_VIOLATION_CODES))
        self.assertGreaterEqual(len(VECTORS['parse']) + len(VECTORS['evaluate']), 25)

    def test_wave81_the_gitbills_dialect_reads_as_the_directives_it_names(self):
        """W81 (#279): the fitzss/gitbills dialect, spelled out (the JavaScript test holds the same answers)."""
        def parsed(name):
            return next(c['expect'] for c in VECTORS['parse'] if c['name'] == name)

        def checked(name):
            return next(c['expect'] for c in VECTORS['evaluate'] if c['name'] == name)

        def warned(name):
            return [[w['line'], w['key'], w['reason']] for w in parsed(name)['parse_warnings']]

        block = parsed('W81 the fitzss/gitbills README block: read whole, without a warning')
        self.assertEqual(block['rules'], {**ap.AGENTS_POLICY_DEFAULT_RULES, 'max_diff_lines': 800, 'require_tests_for_code': True})
        self.assertEqual([block['explicit_keys'], block['parse_warnings'], block['source']],
                         [['agents', 'max_diff_lines', 'require_tests_for_code'], [], 'explicit_section'])
        self.assertEqual(ap.AGENTS_POLICY_RULE_KEYS, ('agents', 'max_open_prs_per_author', 'max_diff_lines', 'require_linked_issue',
                                                      'require_disclosure', 'require_tests_for_code', 'commercial_vendor_prs',
                                                      'scout_vouches'))
        site = ap.parse_agents_md_policy('\n'.join([H, 'agents: allowed_with_preflight', 'max_diff_lines: 800',
                                                    'require_tests_for_code: true']))
        self.assertEqual(block['policy_sha256'], site['policy_sha256'])
        prose = 'W81 prose with a colon stays prose: only keys of several words that name a rule count'
        self.assertEqual([parsed(prose)['explicit_keys'], warned(prose)], [['max_diff_lines'], []])
        self.assertEqual(parsed('W81 a preflight turned off welcomes agents')['rules']['agents'], 'welcome')
        self.assertEqual(parsed('W81 a required vouch outranks the preflight')['rules']['agents'], 'vouch_required')
        self.assertEqual(parsed('W81 a vouch made optional and a preflight turned off: welcome')['rules']['agents'], 'welcome')
        self.assertEqual(warned('W81 an agents line outranks preflight and vouch, with no duplicate_key'), [])
        self.assertEqual(warned('W81 a later preflight or vouch that changes the first is a duplicate_key'),
                         [[3, 'preflight', 'duplicate_key'], [6, 'first_time_contributors', 'duplicate_key']])
        self.assertEqual(warned('W81 booleans in words: optional, not required, never, off, no, false'), [])
        self.assertEqual([w[2] for w in warned('W81 words that settle nothing are still not_a_boolean')], ['not_a_boolean'] * 5)
        self.assertEqual(warned('W81 rules only gitbills enforces: read without a warning, nothing set; an empty or long value is '
                                'still said'), [[9, 'new_dependencies', 'empty_value'], [10, 'runtime_dependencies', 'value_too_long']])
        self.assertEqual([v['code'] for v in checked('W81 the gitbills README block: code without tests waits for a vouch')['violations']],
                         ['missing_tests_for_code'])
        self.assertEqual(checked('W81 first-time contributors: vouch required holds a newcomer')['status'], 'needs_vouch')
        self.assertEqual(len([c for k in ('parse', 'evaluate', 'snippet', 'diff_summary', 'errors', 'terminal') for c in VECTORS[k]
                              if not c['name'].startswith('W81 ')]), 126)

    def test_contract_key_order_digest_null_policy_and_snippet_round_trip(self):
        for c in VECTORS['parse']:
            p = c['expect']
            self.assertEqual(list(p), ['protocol', 'present', 'path', 'source', 'truncated', 'rules', 'explicit_keys',
                                       'inferred_hints', 'parse_warnings', 'policy_sha256'], c['name'])
            self.assertEqual(list(p['rules']), list(ap.AGENTS_POLICY_RULE_KEYS), c['name'])
            # The server's digest: SHA-256 of JSON {protocol, rules}, the rules in protocol order.
            digest_json = json.dumps({'protocol': ap.AGENTS_POLICY_PROTOCOL, 'rules': p['rules']}, separators=(',', ':'))
            self.assertEqual(p['policy_sha256'], hashlib.sha256(digest_json.encode('utf-8')).hexdigest(), c['name'])
            for w in p['parse_warnings']:
                self.assertEqual(list(w), ['key', 'value', 'reason', 'line'], c['name'])
        for c in VECTORS['evaluate']:
            self.assertEqual(list(c['expect']), ['protocol', 'compliant', 'status', 'exempt', 'violations', 'inferred_hints',
                                                 'policy_sha256'], c['name'])
        pr = {'is_vendor_pr': True, 'title': 'x'}
        self.assertEqual(ap.evaluate_pr_against_agents_policy(None, pr),
                         ap.evaluate_pr_against_agents_policy(ap.parse_agents_md_policy(''), pr))
        policy = ap.parse_agents_md_policy('\n'.join([H, 'agents: welcome']))
        before = json.dumps(policy)
        ap.evaluate_pr_against_agents_policy(policy, pr)
        self.assertEqual(json.dumps(policy), before, 'a policy is read, never changed')
        rnd = random.Random(78_001)
        for _ in range(300):
            o = {}
            if rnd.random() < 0.5:
                o['agents'] = rnd.choice(ap.AGENTS_POLICY_AGENTS_VALUES)
            if rnd.random() < 0.5:
                o['max_open_prs_per_author'] = rnd.choice([None, 1, 7, 20])
            if rnd.random() < 0.5:
                o['max_diff_lines'] = rnd.choice([None, 10, 400, 10_000])
            for k in ('require_linked_issue', 'require_disclosure', 'require_tests_for_code'):
                if rnd.random() < 0.5:
                    o[k] = rnd.random() < 0.5
            if rnd.random() < 0.5:
                o['commercial_vendor_prs'] = rnd.choice(ap.AGENTS_POLICY_VENDOR_VALUES)
            if rnd.random() < 0.5:
                o['scout_vouches'] = rnd.choice(ap.AGENTS_POLICY_SCOUT_VALUES)
            block = ap.render_agents_md_snippet(o)
            back = ap.parse_agents_md_policy(block)
            want = dict(ap.AGENTS_POLICY_DEFAULT_RULES)
            want.update(ap.AGENTS_POLICY_SNIPPET_STARTER)
            want.update(o)
            self.assertEqual((back['source'], back['rules'], back['parse_warnings']), ('explicit_section', want, []), block)
        self.assertEqual(len(ap.render_agents_md_snippet().split('\n')), 6)
        # Python-only shapes JavaScript cannot hold: an integral float is a whole number, a boolean is no count, and
        # surrogate code points are read as JavaScript reads lone surrogates (no refusal).
        self.assertEqual(ap.render_agents_md_snippet({'max_diff_lines': 400.0}), ap.render_agents_md_snippet({'max_diff_lines': 400}))
        self.assertEqual(ap.parse_agents_md_policy('x' + chr(0xD83D) + chr(0xDE00))['source'], 'prose_only')
        self.assertEqual(ap.evaluate_pr_against_agents_policy(None, {'diff_lines': True, 'diffLines': None}),
                         ap.evaluate_pr_against_agents_policy(None, {}))
        # The digest is the rules': the same rules in another file, order, path or prose hash alike.
        a = ap.parse_agents_md_policy('\n'.join([H, 'agents: welcome', 'max_diff_lines: 40']))
        b = ap.parse_agents_md_policy('\n'.join(['# Title', 'Link an issue first.', '', H, '- max_diff_lines: 40', '- agents: Welcome']),
                                      path='docs/AGENTS.md')
        self.assertEqual(a['policy_sha256'], b['policy_sha256'])
        with self.assertRaises(TypeError):
            ap.parse_agents_md_policy('x', strict=True)


# ------------------------------------------------------------------------------------------------------------------
_FRAGMENTS = [H, '### GitBills', '## gitbills policy', '# Title', '## Other', '#### deep', '##', '## Agent Pull Requests ##',
              '##\tGitBills  #', '    ## GitBills', '## GitBills#', 'agents: welcome', '- agents: vouch-required',
              '* agents: MAINTAINERS_ONLY # x', 'agents: "welcome"', "agents: 'nope'", 'agents:', 'max_open_prs_per_author: 3',
              'max-open-prs-per-author: 0', 'max_open_prs_per_author: none', 'max_diff_lines: 400', 'max_diff_lines: 9',
              'max_diff_lines: 99999999999999999999', 'require_linked_issue: yes', 'require_disclosure: no',
              'require_tests_for_code: maybe', 'commercial_vendor_prs: require-bond', 'scout_vouches: disabled',
              'agents: welcome' + chr(0x2028) + 'x', 'agents: wel#come', '\tagents: welcome', 'Note: be nice', '```', '~~~',
              '````md', '<!--', '-->', '<!-- agents: welcome -->', '<!-->', 'x <!-- y', 'z --> agents: welcome',
              'One PR at a time.', 'please link an issue', 'Open an issue first', 'disclose AI use',
              'AI-generated code must be disclosed', 'ai generated' + chr(0x2028) + 'disclose', 'Run the tests before submitting.',
              'No AI-generated PRs', 'one' + chr(0xA0) + 'PR at a time', chr(0xFEFF) + '## GitBills',
              'caf' + chr(0xE9) + ': ' + chr(0x1F600), chr(0x202E) + 'agents: welcome', 'agents: ' + chr(0x202E) + 'x',
              chr(0x1B) + '[31mred', '', ' ', 'K' + chr(0x212A) + ' gitbills', 'disclo' + chr(0x17F) + 'e ai',
              # W81 (#279): the fitzss/gitbills dialect, its look-alikes and prose with a colon.
              '- Max lines changed: 800', '- Tests: required for code changes', '- Preflight: run `gitbills preflight`',
              '- Preflight: no', '- First-time contributors: vouch required', 'Vouch: optional',
              '- Protected paths: .github/workflows/, LICENSE', '**AI disclosure:** optional', '__Issue link__: must',
              'Agent PRs: vouched_only', 'scout_vouches: maintainers_only', 'agents: allowed', 'Note that agents: welcome',
              'Tests: maybe', 'Tests: ye' + chr(0x17F), 'Tests: requ' + chr(0x130) + 'red',
              'Max lines' + chr(0xA0) + 'changed: 80', 'Max  lines\tchanged: 70', 'Dependencies:', 'max_files: lots']


def _corpus(seed, n):
    rnd = random.Random(seed)
    out = []
    for _ in range(n):
        lines = [rnd.choice(_FRAGMENTS) for _ in range(rnd.randrange(14))]
        sep = rnd.choice(['\n', '\r\n', '\r'])
        pr = {}

        def maybe(k, v):
            if rnd.random() < 0.5:
                pr[k] = v
        maybe('author_association' if rnd.random() < 0.5 else 'authorAssociation', rnd.choice(['NONE', 'owner', 'Member', 'CONTRIBUTOR']))
        maybe('author_is_bot' if rnd.random() < 0.5 else 'authorIsBot', rnd.random() < 0.5)
        maybe('hasMaintainerVouch', rnd.random() < 0.3)
        maybe('has_scout_aval', rnd.random() < 0.5)
        maybe('hasReviewBond', rnd.random() < 0.3)
        maybe('openPrsByAuthor', rnd.choice([None, 0, 1, 2, 3, 25]))
        maybe('diff_lines', rnd.choice([None, 5, 50, 500, 20_000]))
        maybe('touchesCode', rnd.random() < 0.5)
        maybe('touches_tests', rnd.random() < 0.5)
        maybe('isVendorPr', rnd.random() < 0.5)
        maybe('title', rnd.choice(['fix #12', 'fix', 'Fixes acme/widget#3', '#0 nope']))
        maybe('body', rnd.choice(['', 'see https://github.com/a/b/issues/9', 'agent-authored', 'Co-authored-by: X', 'preflight']))
        out.append({'md': sep.join(lines), 'path': '.github/AGENTS.md' if rnd.random() < 0.2 else 'AGENTS.md', 'pr': pr,
                    'command': 'gitbills' if rnd.random() < 0.5 else 'valun'})
    return out


def _attempt(fn):
    try:
        return fn()
    except ap.AgentsPolicyError as e:
        return {'error': e.code, 'message': e.message}


def _run_py(c):
    p = _attempt(lambda: ap.parse_agents_md_policy(c['md'], path=c['path']))
    bad = 'error' in p
    e = None if bad else _attempt(lambda: ap.evaluate_pr_against_agents_policy(p, c['pr']))
    return [p, e, None if bad else ap.format_agents_policy_terminal(p, e, command=c['command']),
            None if bad else ap.format_agents_policy_terminal(p, e, command=c['command'], brief=True),
            None if bad else ap.agents_policy_markdown_line(p, e), _attempt(lambda: ap.summarize_diff_for_agents_policy(c['md']))]


_NODE_RUN = (
    "import {pathToFileURL} from 'node:url';"
    "import fs from 'node:fs';"
    "const ap = await import(pathToFileURL(process.env.W78_POLICY).href);"
    "const cases = JSON.parse(fs.readFileSync(0, 'utf8'));"
    "const attempt = f => { try { return f(); } catch (e) { return {error: e.code, message: e.message}; } };"
    "const out = cases.map(c => { const p = attempt(() => ap.parseAgentsMdPolicy(c.md, {path: c.path})); const bad = 'error' in p;"
    " const e = bad ? null : attempt(() => ap.evaluatePrAgainstAgentsPolicy(p, c.pr));"
    " return [p, e, bad ? null : ap.formatAgentsPolicyTerminal(p, e, {command: c.command}),"
    " bad ? null : ap.formatAgentsPolicyTerminal(p, e, {command: c.command, brief: true}),"
    " bad ? null : ap.agentsPolicyMarkdownLine(p, e), attempt(() => ap.summarizeDiffForAgentsPolicy(c.md))]; });"
    "process.stdout.write(JSON.stringify(out).replace(/[^\\x00-\\x7e]/g, c => '\\\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')));"
)


class Wave78ParityTests(unittest.TestCase):
    @unittest.skipUnless(NODE, 'node is not installed')
    def test_javascript_gives_the_same_bytes_on_a_seeded_corpus(self):
        cases = _corpus(78_005, 500)
        proc = subprocess.run([NODE, '--input-type=module', '-e', _NODE_RUN], input=json.dumps(cases), capture_output=True,
                              text=True, encoding='utf-8', timeout=300,
                              env=dict(os.environ, W78_POLICY=str(ROOT / 'js' / 'src' / 'agents_policy.js')))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        mine = ascii_json([_run_py(c) for c in cases])
        if mine != proc.stdout:
            a, b = json.loads(mine), json.loads(proc.stdout)
            i = next(k for k in range(len(a)) if a[k] != b[k])
            self.fail(f'case {i} differs:\n{json.dumps(cases[i])[:600]}\n{json.dumps(a[i])[:1500]}\n{json.dumps(b[i])[:1500]}')
        got = json.loads(mine)
        self.assertEqual({x[0]['source'] for x in got if 'source' in x[0]}, set(ap.AGENTS_POLICY_SOURCES))

    def test_timing_typical_well_under_5_ms_and_256_kib_linear(self):
        typical = '\n'.join(['# AGENTS.md', '', 'Run the tests before submitting. One PR at a time.', '', H, '- agents: vouch_required',
                             '- max_open_prs_per_author: 2', '- require_linked_issue: true', '', '## Build', 'npm test'])
        for _ in range(30):
            ap.parse_agents_md_policy(typical)
        times = []
        for _ in range(101):
            t0 = time.perf_counter()
            ap.parse_agents_md_policy(typical)
            times.append((time.perf_counter() - t0) * 1000)
        times.sort()
        self.assertLess(times[50], 5, f'median {times[50]} ms')
        n = 262_000
        hostile = {
            'comment_openers': '<!--' * (n // 4), 'unclosed_comment': '<!-- ' + 'x' * n, 'heading_spaces': '## ' + ' ' * n + 'x',
            'heading_hashes': '## a' + ' #' * (n // 2) + ' b', 'directive_spaces': H + '\nagents:' + ' ' * n + chr(0x2028),
            'directive_value_spaces': H + '\nagents: a' + ' ' * n + 'b', 'ai_generated': 'AI-generated ' * (n // 13),
            'hashes': '#' * n, 'backticks': '`' * n, 'fences': '~~~\n' * (n // 4), 'keys': H + '\n' + 'a: b\n' * (n // 5),
            'headings': '## GitBills\n' * (n // 12), 'one_pr': '1 ' * (n // 2), 'quotes': H + '\nagents: "' + '#' * n,
        }
        for name, text in hostile.items():
            t0 = time.perf_counter()
            ap.parse_agents_md_policy(text)
            ms = (time.perf_counter() - t0) * 1000
            self.assertLess(ms, 1500, f'{name}: {ms:.1f} ms')


# ------------------------------------------------------------------------------------------------------------------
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
            except SystemExit as e:      # argparse's --version
                code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    finally:
        os.chdir(here)
    return code, out.getvalue().rstrip('\n'), err.getvalue().rstrip('\n')


_NODE_CLI = (
    "import {pathToFileURL} from 'node:url';"
    "import fs from 'node:fs';"
    "const {runCli} = await import(pathToFileURL(process.env.W78_CLI).href);"
    "const a = JSON.parse(fs.readFileSync(0, 'utf8'));"
    "const out = [], err = [];"
    "const readStdin = max => { const b = Buffer.from(a.stdin, 'utf8'); return b.length > max ? {over: true} : {bytes: b}; };"
    "const code = await runCli(a.args, {cwd: process.cwd(), brand: a.brand, readStdin, out: s => out.push(s), err: s => err.push(s)});"
    "process.stdout.write(JSON.stringify({code, out: out.join('\\n'), err: err.join('\\n')}));"
)


def _node_cli(args, cwd, brand='valun', stdin=''):
    proc = subprocess.run([NODE, '--input-type=module', '-e', _NODE_CLI],
                          input=json.dumps({'args': args, 'brand': brand, 'stdin': stdin}), cwd=str(cwd), capture_output=True,
                          text=True, encoding='utf-8', timeout=300, env=dict(os.environ, W78_CLI=str(ROOT / 'js' / 'src' / 'cli.js')))
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    d = json.loads(proc.stdout)
    return d['code'], d['out'], d['err']


def _write(root, rel, text, newline='\n'):
    target = os.path.join(root, *rel.split('/'))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, 'w', encoding='utf-8', newline=newline) as f:
        f.write(text)


def _git_checkout(path, agents_md):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM='1', GIT_AUTHOR_NAME='w78', GIT_AUTHOR_EMAIL='w78@example.invalid',
               GIT_COMMITTER_NAME='w78', GIT_COMMITTER_EMAIL='w78@example.invalid')

    def g(*args):
        return subprocess.run([GIT, *args], cwd=path, env=env, check=True, capture_output=True).stdout.decode('utf-8')

    g('init', '-q')
    g('symbolic-ref', 'HEAD', 'refs/heads/main')
    for k, v in (('core.autocrlf', 'false'), ('commit.gpgsign', 'false'), ('core.hooksPath', '.no-hooks')):
        g('config', k, v)
    g('remote', 'add', 'origin', 'https://github.com/Acme/Widget.git')
    _write(path, 'src/a.py', 'def a():\n    return 1\n')
    if agents_md is not None:
        _write(path, 'AGENTS.md', agents_md)
    g('add', '-A')
    g('commit', '-q', '-m', 'base')
    _write(path, 'src/a.py', 'def a():\n    return 2\n')
    return g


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


class Wave78CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='valun-w78-')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_policy_reads_checks_prints_appends_and_refuses(self):
        d = self.tmp
        code, out, err = _cli(['policy'], d)
        self.assertEqual((code, out, err), (0, ap.format_agents_policy_terminal(ap.parse_agents_md_policy(None)), ''))
        code, out, _ = _cli(['policy', '--json'], d)
        self.assertEqual(json.loads(out), {'policy': ap.parse_agents_md_policy(None), 'evaluation': None})
        self.assertEqual(_cli(['policy', '--init'], d)[:2], (0, ap.render_agents_md_snippet()))
        self.assertFalse(os.path.exists(os.path.join(d, 'AGENTS.md')))
        code, out, _ = _cli(['policy', '--init', '--write'], d, prog='gitbills')
        self.assertEqual((code, out), (0, 'Created AGENTS.md:\n' + ap.render_agents_md_snippet()))
        self.assertEqual(Path(d, 'AGENTS.md').read_bytes(), (ap.render_agents_md_snippet() + '\n').encode('utf-8'))
        self.assertEqual(_cli(['policy', '--init', '--write'], d)[:2],
                         (0, f'AGENTS.md has a policy section already ("{H}"): nothing written'))
        _write(d, 'AGENTS.md', PROSE, newline='')
        code, out, _ = _cli(['policy'], d, prog='gitbills')
        self.assertIn('Add a policy: gitbills policy --init prints', out)
        self.assertEqual(_cli(['policy', '--init', '--write'], d)[0], 0)
        written = Path(d, 'AGENTS.md').read_bytes().decode('utf-8')
        self.assertEqual(written, PROSE + '\r\n\r\n' + ap.render_agents_md_snippet().replace('\n', '\r\n') + '\r\n')
        _write(d, 'pr.diff', DIFF)
        code, out, _ = _cli(['policy', '--title', 'fix it', '--diff', 'pr.diff'], d)
        self.assertEqual(code, 1)
        self.assertIn('Pull request: blocked_policy (1 violation(s))\n  - high missing_linked_issue: ', out)
        code, out, _ = _cli(['policy', '--title', 'fix #3', '--diff', 'pr.diff', '--json'], d)
        policy = ap.parse_agents_md_policy(written)
        self.assertEqual((code, json.loads(out)), (0, {'policy': policy, 'evaluation': ap.evaluate_pr_against_agents_policy(
            policy, {'title': 'fix #3', 'diff_lines': 2, 'touches_code': True, 'touches_tests': False})}))
        self.assertEqual(_cli(['policy', '--body', 'see #9', '--diff', '-'], d, stdin=DIFF)[0], 0)
        for args, message in [(['policy', '--write'], '--write needs --init'),
                              (['policy', '--init', '--json'], '--init takes only --write, --file and --cwd'),
                              (['policy', '--bogus'], 'unknown option --bogus'), (['policy', '--file', 'nope.md'], 'no such file'),
                              (['policy', '--cwd', 'nope'], '--cwd is not a folder'), (['policy', '--title'], 'missing value'),
                              (['policy', '--json=1'], '--json takes no value'), (['policy', 'extra'], 'unexpected argument extra')]:
            code, out, err = _cli(args, d)
            self.assertEqual((code, out), (2, ''), args)
            self.assertIn(message, err, args)
            self.assertTrue(err.startswith('policy: '), args)
        _write(d, 'AGENTS.md', 'x' * 300_000 + '\n')
        code, _, err = _cli(['policy', '--init', '--write'], d)
        self.assertEqual(code, 2)
        self.assertIn('over 262,144 bytes: a block at its end would not be read', err)
        self.assertEqual(os.path.getsize(os.path.join(d, 'AGENTS.md')), 300_001)

    def test_links_and_junctions_are_never_read_or_written_through(self):
        real, empty, work = (os.path.join(self.tmp, n) for n in ('real', 'empty', 'work'))
        for p in (real, empty):
            os.makedirs(p)
        _write(real, 'AGENTS.md', H + '\nagents: welcome\n')
        _write(work, '.git/config', '[remote "origin"]\n\turl = https://github.com/acme/widget.git\n')
        _dir_link_or_skip(self, empty, os.path.join(work, 'linked'))
        # A new AGENTS.md is never created through a linked folder --file names; --cwd naming that folder writes the
        # repository root's AGENTS.md (W78-RT L5: the only one the App reads), never one behind the link.
        code, out, err = _cli(['policy', '--init', '--write', '--file', 'linked/AGENTS.md'], work)
        self.assertEqual((code, out), (2, ''))
        self.assertIn('symbolic link', err)
        code, out, _ = _cli(['policy', '--init', '--write', '--cwd', 'linked'], work)
        self.assertEqual((code, out.split('\n')[0]), (0, 'Created AGENTS.md:'))
        self.assertTrue(os.path.isfile(os.path.join(work, 'AGENTS.md')))
        self.assertEqual(os.listdir(empty), [])
        os.remove(os.path.join(work, 'AGENTS.md'))
        _dir_link_or_skip(self, real, os.path.join(work, '.github'))
        code, out, err = _cli(['policy'], work)
        self.assertEqual((code, out), (2, ''))
        self.assertTrue(err.startswith('policy: .github/AGENTS.md: a symbolic link is not read'), err)
        self.assertEqual(_cli(['policy', '--init', '--write', '--file', '.github/AGENTS.md'], work)[:2], (2, ''))
        code, _, err = _cli(['preflight', '--diff', '-', '--agents-md', '.github/AGENTS.md'], work, stdin=DIFF)
        self.assertEqual(code, 2)
        self.assertIn('--agents-md .github/AGENTS.md: a symbolic link is not read', err)
        self.assertEqual(Path(real, 'AGENTS.md').read_text(encoding='utf-8'), H + '\nagents: welcome\n')

    @unittest.skipUnless(GIT, 'git is not installed')
    def test_preflight_checks_the_agents_md_policy_on_git(self):
        text = '# Agents\n\n' + H + '\n- require_linked_issue: true\n- require_tests_for_code: true\n- max_diff_lines: nope\n'
        g = _git_checkout(self.tmp, text)
        code, out, _ = _cli(['preflight', '--json', '--title', 'fix: a'], self.tmp)
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(list(report)[-1], 'agents_policy')
        self.assertEqual(report['agents_policy']['evaluation'], ap.evaluate_pr_against_agents_policy(
            ap.parse_agents_md_policy(text), {'title': 'fix: a', 'diff_lines': 2, 'touches_code': True, 'touches_tests': False}))
        code, out, _ = _cli(['preflight', '--title', 'fix: a (#3)'], self.tmp, prog='gitbills')
        self.assertEqual(code, 0)
        self.assertIn('Ready: gitbills preflight --markdown prints a receipt', out)
        self.assertIn('  Ignored 1 directive line(s): gitbills policy lists them\n  Pull request: needs_vouch (1 violation(s))', out)
        code, out, _ = _cli(['preflight', '--markdown', '--title', 'fix: a'], self.tmp)
        self.assertEqual((code, len(out.split('\n'))), (1, 3))
        code, out, _ = _cli(['preflight', '--json', '--no-agents-md', '--title', 'fix: a'], self.tmp)
        self.assertEqual(code, 0)
        self.assertNotIn('agents_policy', json.loads(out))
        _write(self.tmp, 'pr.diff', DIFF)
        self.assertNotIn('agents_policy', json.loads(_cli(['preflight', '--diff', 'pr.diff', '--json'], self.tmp)[1]))
        self.assertEqual(_cli(['preflight', '--diff', 'pr.diff', '--agents-md', 'AGENTS.md', '--title', 'x'], self.tmp)[0], 1)
        for args, message in [(['preflight', '--agents-md', 'AGENTS.md', '--no-agents-md'], 'cannot be combined'),
                              (['preflight', '--agents-md', 'nope.md'], '--agents-md nope.md: no such file'),
                              (['preflight', '--agents-md='], 'needs a file path'),
                              (['preflight', '--claude-rule', '--no-agents-md'], '--claude-rule takes only --repo and --cwd')]:
            code, out, err = _cli(args, self.tmp)
            self.assertEqual((code, out), (2, ''), args)
            self.assertIn(message, err, args)
        # Both CLIs print the same bytes and exit alike.
        if NODE:
            for args, brand in [(['preflight', '--json', '--title', 'fix: a'], 'valun'), (['preflight', '--title', 'fix #1'], 'gitbills'),
                                (['preflight', '--markdown', '--title', 'x'], 'valun'), (['policy'], 'gitbills'), (['policy', '--json'], 'valun'),
                                (['policy', '--title', 'x', '--diff', 'pr.diff'], 'valun'), (['gate', 'policy', '--help'], 'gitbills'),
                                (['preflight', '--help'], 'gitbills'), (['policy', '--init'], 'valun'), (['policy', '--bogus'], 'valun'),
                                (['--help'], 'gitbills'), (['--brand', 'gitbills', '--version'], 'valun'), (['--brand=x'], 'valun')]:
                self.assertEqual(_cli(args, self.tmp, prog=brand), _node_cli(args, self.tmp, brand=brand), (args, brand))
        g('checkout', '--', 'src/a.py')
        code, out, _ = _cli(['preflight', '--json'], self.tmp)
        self.assertEqual((code, json.loads(out)['verdict'], json.loads(out)['agents_policy']['evaluation']), (0, 'empty_diff', None))


class Wave78GitbillsTests(unittest.TestCase):
    def test_help_brand_version_bin_name_and_advice(self):
        for name in ('gitbills preflight', 'gitbills triage OWNER/REPO', 'gitbills policy [--title', 'gitbills policy --init [--write]',
                     '/gitbills vouch <sha>'):
            self.assertIn(name, cli.GITBILLS_USAGE)
        tmp = tempfile.mkdtemp(prefix='valun-w78-')
        try:
            for args, prog in ((['--help'], 'gitbills'), ([], 'gitbills.exe'), (['--brand', 'gitbills'], None),
                               (['-h', '--brand=gitbills'], 'valun')):
                self.assertEqual(_cli(args, tmp, prog=prog)[:2], (0, cli.GITBILLS_USAGE), args)
            with self.assertRaises(SystemExit) as raised, redirect_stdout(io.StringIO()) as buf:
                cli.main(['--brand', 'gitbills', '--version'])
            self.assertEqual((raised.exception.code, buf.getvalue().strip()), (0, f'gitbills {__version__}'))
            with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()) as buf:
                cli.main(['-V'], prog='/usr/bin/valun')
            self.assertEqual(buf.getvalue().strip(), f'valun {__version__}')
            for args in (['--brand'], ['--brand', 'hub'], ['--brand=']):
                self.assertEqual(_cli(args, tmp), (2, '', '--brand must be gitbills or valun'), args)
            code, out, _ = _cli(['preflight', '--help'], tmp, prog='gitbills')
            self.assertTrue(out.startswith('Usage: gitbills preflight ') and out.endswith('\nAlso: gitbills gate preflight.'))
            self.assertTrue(_cli(['policy', '--help'], tmp, prog='gitbills')[1].startswith('Usage: gitbills policy '))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        self.assertEqual([cli.cli_brand_of(p) for p in ('/usr/local/bin/gitbills', 'C:\\Scripts\\gitbills.exe', 'GitBills',
                                                         '/x/valun', None, 'python -m unittest')],
                         ['gitbills', 'gitbills', 'gitbills', 'valun', 'valun', 'valun'])
        report = vp.evaluate_pr_preflight(DIFF)
        self.assertIn('Ready: gitbills preflight --markdown', vp.format_preflight_terminal(report, command='gitbills'))
        self.assertEqual(vp.format_preflight_terminal(report, command='gitbills').replace('gitbills preflight', 'valun preflight'),
                         vp.format_preflight_terminal(report))

    @unittest.skipUnless(NODE, 'node is not installed')
    def test_javascript_prints_the_same_gitbills_help(self):
        proc = subprocess.run([NODE, '--input-type=module', '-e',
                               "import {pathToFileURL} from 'node:url';"
                               "const c = await import(pathToFileURL(process.env.W78_CLI).href);"
                               "process.stdout.write(c.GITBILLS_USAGE);"],
                              capture_output=True, text=True, encoding='utf-8', timeout=120,
                              env=dict(os.environ, W78_CLI=str(ROOT / 'js' / 'src' / 'cli.js')))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, cli.GITBILLS_USAGE)


# ------------------------------------------------------------------------------------------------------------------
class Wave78McpTests(unittest.TestCase):
    def test_repo_policy_tool_dispatch_and_stdio_server(self):
        self.assertEqual(flagship_mcp.GATE_TOOL_NAMES[-1], 'valun_repo_policy')
        tool = flagship_mcp.repo_policy_mcp_tool()
        self.assertEqual(flagship_mcp.gate_mcp_tools()[-1], tool)
        self.assertEqual(list(tool['inputSchema']['properties']), ['agents_md', 'path', 'title', 'body', 'diff_lines', 'touches_code',
                                                                   'touches_tests', 'author_is_bot'])
        self.assertEqual(tool['annotations'], {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True,
                                               'openWorldHint': False})
        self.assertIn('valun_repo_policy', mcp_server.FLAGSHIP_DISPATCHED)
        text = H + '\n- agents: vouch_required\n- require_linked_issue: true\n- max_diff_lines: 100\n'
        ok = flagship_mcp.dispatch_flagship_mcp_tool('valun_repo_policy', {'agents_md': text})
        self.assertEqual((ok['isError'], ok['structuredContent']), (False, {'policy': ap.parse_agents_md_policy(text), 'evaluation': None}))
        ok = flagship_mcp.dispatch_flagship_mcp_tool('valun_repo_policy', {
            'agents_md': text, 'path': 'docs/AGENTS.md', 'title': 'fix', 'diff_lines': 500, 'touches_code': True, 'touches_tests': False})
        policy = ap.parse_agents_md_policy(text, path='docs/AGENTS.md')
        self.assertEqual(ok['structuredContent'], {'policy': policy, 'evaluation': ap.evaluate_pr_against_agents_policy(
            policy, {'title': 'fix', 'diff_lines': 500, 'touches_code': True, 'touches_tests': False})})
        for bad, code in [({'agents_md': text, 'cwd': '.'}, 'bad_arguments'), ({'agents_md': text, 'author_association': 'OWNER'}, 'bad_arguments'),
                          ({}, 'bad_arguments'), ({'agents_md': 5}, 'bad_arguments'), ([text], 'bad_arguments'),
                          ({'agents_md': text, 'path': ''}, 'invalid_path'), ({'agents_md': text, 'diff_lines': -1}, 'invalid_field'),
                          ({'agents_md': text, 'touches_code': 'yes'}, 'invalid_field'), ({'agents_md': text, 'title': 7}, 'invalid_field'),
                          ({'agents_md': text, 'diff_lines': 2.5}, 'invalid_field'), ({'agents_md': text, 'diff_lines': True}, 'invalid_field'),
                          ({'agents_md': 'x', 'path': 'my docs/AGENTS.md'}, 'invalid_path')]:
            r = flagship_mcp.dispatch_flagship_mcp_tool('valun_repo_policy', bad)
            self.assertEqual((r['isError'], r['structuredContent']['error']), (True, code), bad)
        # A lone surrogate is read as the server reads it (no refusal).
        r = flagship_mcp.dispatch_flagship_mcp_tool('valun_repo_policy', {'agents_md': H + '\n- agents: welcome ' + chr(0xD800)})
        self.assertFalse(r['isError'])
        with tempfile.TemporaryDirectory() as tmp:
            srv = mcp_server.McpServer(ValunAgent(FileStore(os.path.join(tmp, 'p.json'))), approvals='none', toolset='gate')
            listed = srv.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}})['result']['tools']
            self.assertEqual([t['name'] for t in listed], list(flagship_mcp.GATE_TOOL_NAMES))
            with mock.patch('urllib.request.urlopen', side_effect=AssertionError('network used')):
                called = srv.handle({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {
                    'name': 'valun_repo_policy', 'arguments': {'agents_md': text, 'title': 'fix #2'}}})['result']
            self.assertFalse(called['isError'])
            self.assertEqual(json.loads(called['content'][0]['text'])['evaluation']['status'], 'needs_vouch')

    @unittest.skipUnless(NODE, 'node is not installed')
    def test_javascript_lists_the_same_gate_tools(self):
        proc = subprocess.run([NODE, '--input-type=module', '-e',
                               "import {pathToFileURL} from 'node:url';"
                               "const f = await import(pathToFileURL(process.env.W78_MCP).href);"
                               "process.stdout.write(JSON.stringify(f.gateMcpTools()));"],
                              capture_output=True, text=True, encoding='utf-8', timeout=120,
                              env=dict(os.environ, W78_MCP=str(ROOT / 'js' / 'src' / 'flagship_mcp.js')))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), flagship_mcp.gate_mcp_tools())


# ------------------------------------------------------------------------------------------------------------------
def _fstring_expression_backslashes(text):
    """(line, token) of each backslash inside an f-string's {...} expression, which Python 3.10 and 3.11 refuse (see
    python/tests/test_wave77_preflight.py)."""
    import tokenize
    start = getattr(tokenize, 'FSTRING_START', None)
    if start is None:
        return []
    found, depth = [], 0
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == start:
            depth += 1
        elif tok.type == tokenize.FSTRING_END:
            depth -= 1
        elif depth and tok.type != tokenize.FSTRING_MIDDLE and '\\' in tok.string:
            found.append((tok.start[0], tok.string))
    return found


class Wave78HygieneTests(unittest.TestCase):
    def test_sources_are_ascii_and_python_310_grammar(self):
        for rel in ('python/src/valun/agents_policy.py', 'python/src/valun/cli.py', 'python/src/valun/flagship_mcp.py',
                    'python/src/valun/mcp_server.py', 'python/src/valun/preflight.py', 'python/src/valun/__init__.py',
                    'spec/vectors/check_python.py', 'python/tests/test_wave78_agents_policy.py'):
            text = (ROOT / rel).read_text(encoding='utf-8')
            ast.parse(text, filename=rel, feature_version=(3, 10))
            self.assertEqual(_fstring_expression_backslashes(text), [], rel)
        for rel in ('js/src/agents_policy.js', 'js/src/agents_policy.d.ts', 'python/src/valun/agents_policy.py',
                    'spec/vectors/generate_wave78.mjs', 'spec/vectors/wave78-agents-policy.json', 'js/test/wave78-agents-policy.test.js',
                    'python/tests/test_wave78_agents_policy.py'):
            text = (ROOT / rel).read_text(encoding='utf-8')
            self.assertTrue(all(c in '\t\n\r' or ' ' <= c <= '~' for c in text), f'{rel} is plain ASCII')

    def test_the_exports(self):
        import valun
        for name in ('AGENTS_POLICY_PROTOCOL', 'AGENTS_POLICY_DEFAULT_RULES', 'AGENTS_POLICY_RULE_KEYS', 'AGENTS_POLICY_HINTS',
                     'AGENTS_POLICY_STATUSES', 'AgentsPolicyError', 'parse_agents_md_policy', 'evaluate_pr_against_agents_policy',
                     'render_agents_md_snippet', 'agents_policy_overrides_from_hints', 'summarize_diff_for_agents_policy',
                     'format_agents_policy_terminal', 'agents_policy_markdown_line', 'repo_policy_mcp_tool'):
            self.assertTrue(hasattr(valun, name), name)
        self.assertIs(valun.agents_policy.parse_agents_md_policy, ap.parse_agents_md_policy)
        self.assertEqual(valun.AGENTS_POLICY_PROTOCOL, 'gitbills-agents-policy/1')


if __name__ == '__main__':
    unittest.main()
