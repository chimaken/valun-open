"""Wave 74.5: 3-way parity of the W74-T1..T7 precision tuning (valun-slop-gate/2) and of valun-gate/1's VOUCHED.td core,
opt-in fast tracks and known_ai_config_roots, held to spec/vectors/wave745-gate-tuning.json (every expectation there is
the answer of the server, the JavaScript client and this client), and the Action runner forwarding the default branch's
VOUCHED.td to the server as vouched_td (scripts/gh_action_runner.py, mode unified-gate).

The JavaScript half is js/test/wave745-precision-parity.test.js; both replay the vectors, and each runs the other live."""
import base64
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))

import gh_action_runner as runner  # noqa: E402
from valun import gate, microtask, slop_gate  # noqa: E402
from valun import gh as vgh  # noqa: E402
from valun._engine_common import canonical, sha256  # noqa: E402

VECTORS = json.loads((ROOT / 'spec' / 'vectors' / 'wave745-gate-tuning.json').read_text(encoding='utf-8'))
GATE_KEYS = ('decision', 'pass', 'bond_action', 'slop_detected', 'slop_score', 'slop_gate_sha256', 'vouch_td_status',
             'vouch_td_sha256', 'gate_sha256')
NOW_MS = 1796342400000
CR, LINE_SEP, PARA_SEP = chr(0x0D), chr(0x2028), chr(0x2029)
CLEAN = ('diff --git a/src/util.py b/src/util.py\n--- a/src/util.py\n+++ b/src/util.py\n'
         '@@ -1 +1,2 @@\n def a(): return 1\n+def b(): return 2\n')
TD = '# trust\nmitchellh\n-badguy spam\nbob details\ngitlab:carol\n'
TD_SHA256 = gate.parse_vouched_td(TD)['list_sha256']
HEAD_SHA = 'a' * 40


def _pick(report):
    return {k: report[k] for k in GATE_KEYS if k in report}


def _node(js_code, payload):
    r = subprocess.run(['node', '--input-type=module', '-e', js_code], input=payload, cwd=str(ROOT),
                       capture_output=True, text=True, encoding='utf-8')
    if r.returncode != 0:
        raise AssertionError(r.stderr)
    return json.loads(r.stdout)


class Wave745VectorTests(unittest.TestCase):
    def test_slop_gate_vectors_whole_results(self):
        self.assertEqual(VECTORS['protocol'], 'valun-gate-vectors/1')
        repro = [c for c in VECTORS['slop_gate'] if c['name'].startswith('repro: ')]
        self.assertEqual([len(repro), sum(c['label'] == 'clean' for c in repro)], [18, 13])
        for c in VECTORS['slop_gate']:
            r = slop_gate.evaluate_pr_slop_gate(c['args'])
            self.assertEqual(r, c['expect'], c['name'])
            if 'label' in c:
                self.assertEqual(r['verdict'], 'rejected_slop' if c['label'] == 'slop' else 'clean', c['name'])

    def test_parse_vectors(self):
        for c in VECTORS['parse']:
            self.assertEqual(slop_gate.parse_unified_diff(c['diff']), c['expect'], c['name'])
        for stop in (CR, LINE_SEP, PARA_SEP):   # a header holding a raw line break names no file, as on the server
            self.assertEqual(slop_gate.parse_unified_diff(f'diff --git a/x{stop} b/x{stop}\nBinary files a/x and b/x differ\n')['changedPaths'], [])

    def test_gate_vectors_hash_status_and_digest_only(self):
        for c in VECTORS['gate']:
            r = gate.evaluate_unified_pr_gate(**c['args'])
            self.assertEqual(_pick(r), c['expect'], c['name'])
            core = {k: v for k, v in r.items() if k not in ('gate_sha256', 'pr_comment', 'vouch_td')}
            self.assertEqual(sha256(canonical(core)), r['gate_sha256'], c['name'])
            with_list = isinstance(c['args'].get('vouched_td'), str)
            self.assertEqual('vouch_td' in r, with_list, c['name'])
            self.assertEqual({'vouch_td_status', 'vouch_td_sha256'} <= set(core), with_list, c['name'])
            if with_list:
                self.assertEqual(core['vouch_td_sha256'], gate.parse_vouched_td(c['args']['vouched_td'])['list_sha256'])
                self.assertNotEqual(sha256(canonical({**core, 'vouch_td': r['vouch_td']})), r['gate_sha256'], c['name'])
        base = {'repo': 'acme/widgets', 'pr_number': 12, 'pr_author': 'carol', 'author_association': 'CONTRIBUTOR',
                'diff': CLEAN, 'now_ms': NOW_MS}
        plain = json.dumps(gate.evaluate_unified_pr_gate(**base))
        for v in (False, None):
            self.assertEqual(json.dumps(gate.evaluate_unified_pr_gate(**base, fast_track_contributors=v, fast_track_known_bots=v)), plain)
        r = gate.evaluate_unified_pr_gate(**base, fast_track_contributors=True)
        self.assertIn('## Valun PR Gate: Passed (Returning Contributor, `returning_contributor_exempt`)\n', r['pr_comment'])
        self.assertEqual(gate.KNOWN_MAINTENANCE_BOTS, ('dependabot[bot]', 'renovate[bot]', 'github-actions[bot]', 'pre-commit-ci[bot]',
                                                      'weblate[bot]', 'changeset-bot[bot]', 'mergify[bot]', 'allcontributors[bot]'))

    def test_refusals(self):
        self.assertGreaterEqual(len(VECTORS['refusals']), 19)
        for c in VECTORS['refusals']:
            with self.assertRaises(gate.GateError, msg=c['name']) as ctx:
                gate.evaluate_unified_pr_gate(**c['args'])
            self.assertEqual([ctx.exception.code, str(ctx.exception)], [c['expect']['code'], c['expect']['message']], c['name'])

    def test_text_is_read_as_javascript_reads_it(self):
        # A lone surrogate (a JSON input may hold one) is U+FFFD in UTF-8, as JavaScript's TextEncoder writes it: no crash.
        lone = chr(0xD800)
        r = slop_gate.evaluate_pr_slop_gate({'diff': f'--- "a/{lone}x.py"\n+++ "b/{lone}x.py"\n@@ -1 +1 @@\n-a\n+b{lone}\n'})
        self.assertEqual(r['changed_paths'], [chr(0xFFFD) + 'x.py'])
        # Lengths count UTF-16 units: an astral character is two, so 41 of them overflow `[^\n]{0,80}`, 39 do not.
        lock = ('diff --git a/package-lock.json b/package-lock.json\n--- a/package-lock.json\n+++ b/package-lock.json\n'
                '@@ -1 +1 @@\n-a\n+b\n')
        grin = chr(0x1F600)
        self.assertFalse(slop_gate.evaluate_pr_slop_gate({'title': f'update {grin * 39} to v1', 'body': 'Fixes #3', 'diff': lock})['slop_detected'])
        self.assertTrue(slop_gate.evaluate_pr_slop_gate({'title': f'update {grin * 41} to v1', 'body': 'Fixes #3', 'diff': lock})['slop_detected'])


class Wave745ParityAndLinearTimeTests(unittest.TestCase):
    def test_byte_identical_with_javascript(self):
        matrix = []
        for author in ('MitchellH', 'BadGuy', 'carol', 'zed', 'dependabot[bot]', 'Renovate[bot]', 'evil-bot[bot]'):
            for assoc in ('NONE', 'CONTRIBUTOR', 'OWNER'):
                for bot in (False, True):
                    for flags in ({}, {'fast_track_contributors': True, 'fast_track_known_bots': True}):
                        base = {'repo': 'acme/widgets', 'pr_number': 7, 'pr_author': author, 'author_association': assoc,
                                'author_is_bot': bot, 'diff': CLEAN, 'now_ms': NOW_MS, **flags}
                        matrix += [base, {**base, 'vouched_td': TD}]
        gate_inputs = [c['args'] for c in VECTORS['gate']] + matrix
        py = {
            'slop': [slop_gate.evaluate_pr_slop_gate(c['args']) for c in VECTORS['slop_gate']],
            'parse': [slop_gate.parse_unified_diff(c['diff']) for c in VECTORS['parse']],
            'gate': [gate.evaluate_unified_pr_gate(**a) for a in gate_inputs],
        }
        js = _node(
            "import * as g from './js/src/gate.js';"
            "import * as sg from './js/src/slop_gate.js';"
            "import fs from 'node:fs';"
            "const d = JSON.parse(fs.readFileSync(0, 'utf8'));"
            "process.stdout.write(JSON.stringify({slop: d.slop.map(a => sg.evaluatePrSlopGate(a)),"
            " parse: d.parse.map(x => sg.parseUnifiedDiff(x)), gate: d.gate.map(a => g.evaluateUnifiedPrGate(a))}));",
            json.dumps({'slop': [c['args'] for c in VECTORS['slop_gate']], 'parse': [c['diff'] for c in VECTORS['parse']],
                        'gate': gate_inputs}))
        self.assertEqual(json.loads(json.dumps(py)), js)

    def test_hostile_header_is_linear(self):
        # The shared diff --git header pattern used to re-scan the line from every ` b/` before a raw line break.
        for stop in (CR, LINE_SEP, PARA_SEP):
            diff = f'diff --git a/x{" b/y" * 65_000}{stop}z\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n'
            self.assertLessEqual(len(diff.encode('utf-8')), 262_144)
            t0 = time.perf_counter()
            slop_gate.parse_unified_diff(diff)
            slop_gate.evaluate_pr_slop_gate({'repo': 'acme/widgets', 'title': 'fix: x', 'body': 'y', 'diff': diff})
            microtask.grade_microtask_submission(diff=diff)
            gate.evaluate_unified_pr_gate(repo='acme/widgets', diff=diff, now_ms=NOW_MS)
            self.assertLess(time.perf_counter() - t0, 5.0, f'linear-time header parse ({ord(stop):x})')

    def test_workflow_concurrency_lets_no_comment_cancel_the_gate(self):
        wf = (ROOT / '.github' / 'workflows' / 'valun-gate.yml').read_text(encoding='utf-8')
        self.assertNotRegex(wf, r'(?m)^concurrency:')
        self.assertIn("    concurrency:\n      group: valun-gate-${{ github.event.pull_request.number || github.event.issue.number }}\n"
                      "      cancel-in-progress: ${{ github.event_name == 'pull_request_target' && github.event.action == 'synchronize' }}\n", wf)


# ---------- the Action runner: vouched_td goes to the server ----------
class _Gh:
    """A GitHub client double: one pull request, its diff, and the Contents API answers by exact request path."""

    def __init__(self, pr, diff, contents=None):
        self.pr, self.diff, self.contents, self.requests = pr, diff, dict(contents or {}), []
        self.has_token = True

    def get_pull_request(self, repo, number):
        return self.pr

    def get_pull_request_diff(self, repo, number):
        return self.diff

    def list_issue_comments(self, repo, number, page=1, per_page=100):
        return []

    def request(self, method, path, body=None):
        self.requests.append((method, path))
        answer = self.contents.get(path)
        if answer is None:
            raise vgh.GitHubError('not_found', 'GitHub answered 404: Not Found', 404)
        return answer


def _contents(text):
    b64 = base64.b64encode(text.encode('utf-8')).decode('ascii')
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


def _server(read_list=True, status_override=None):
    """A remote evaluator: valun-gate/1 as a server answers (the clients and the server agree byte for byte). With
    read_list, a >= 0.9.17 server that evaluates vouched_td; without, an older one that ignores it."""
    calls = []

    def evaluate(server, payload):
        calls.append(dict(payload))
        td = payload.get('vouched_td') if read_list else None
        if status_override is not None:
            td = status_override
        return gate.evaluate_unified_pr_gate(
            diff=payload['diff'], repo=payload['repo'], pr_number=payload['pr_number'], pr_author=payload['pr_author'],
            author_association=payload['author_association'], author_is_bot=payload['author_is_bot'],
            pr_title=payload['pr_title'], pr_body=payload['pr_body'], min_bond_units=payload['min_bond_units'],
            maintainer_handle=payload['maintainer_handle'], origin=server, now_ms=NOW_MS, vouched_td=td)
    evaluate.calls = calls
    return evaluate


class Wave745ActionForwardsVouchedTdTests(unittest.TestCase):
    PATH_MAIN = '/repos/acme/repo/contents/.github/VOUCHED.td?ref=main'

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ev_path = os.path.join(self._tmp.name, 'event.json')
        self.out_path = os.path.join(self._tmp.name, 'outputs.txt')
        self.env = {
            'INPUT_MODE': 'unified-gate', 'INPUT_PAYEE': 'valun-auditor', 'INPUT_SERVER': 'https://valun.tech',
            'INPUT_POLICY_MODE': 'advisory', 'INPUT_FAIL_ON_SLOP': 'true', 'INPUT_POST_COMMENT': 'false',
            'INPUT_VOUCH_FILE': '.github/VOUCHED.td', 'GITHUB_REPOSITORY': 'acme/repo',
            'GITHUB_EVENT_PATH': self.ev_path, 'GITHUB_OUTPUT': self.out_path,
            'GITHUB_STEP_SUMMARY': os.path.join(self._tmp.name, 'summary.md'),
        }

    @staticmethod
    def _pr(author, **extra):
        return dict({'number': 42, 'title': 'feat: add helper', 'body': 'Clean unit-tested contribution.',
                     'user': {'login': author, 'type': 'User'}, 'author_association': 'NONE', 'head': {'sha': HEAD_SHA},
                     'base': {'repo': {'full_name': 'acme/repo', 'default_branch': 'main'}}}, **extra)

    def run_action(self, author, evaluator, td=TD, env=None, **pr_extra):
        gh = _Gh(self._pr(author, **pr_extra), CLEAN, {self.PATH_MAIN: _contents(td)} if td is not None else {})
        Path(self.ev_path).write_text(json.dumps({'pull_request': gh.pr, 'repository': {'full_name': 'acme/repo', 'default_branch': 'main'}}), encoding='utf-8')
        Path(self.out_path).write_text('', encoding='utf-8')
        log = io.StringIO()
        rc = runner.main(env=dict(self.env, **(env or {})), out=log, gh_client=gh, remote_evaluator=evaluator)
        self.log = log.getvalue()
        outs = _outputs(self.out_path)
        return rc, outs, json.loads(outs['summary-json'])

    def local(self, author, td=TD):
        return gate.evaluate_unified_pr_gate(diff=CLEAN, repo='acme/repo', pr_number=42, pr_author=author, author_association='NONE',
                                             pr_title='feat: add helper', pr_body='Clean unit-tested contribution.', now_ms=NOW_MS,
                                             origin='https://valun.tech', vouched_td=td)

    def test_the_list_is_forwarded_and_a_native_server_decides_with_the_clients_gate_sha256(self):
        for author, decision, rc_want in (('MitchellH', 'pass_vouched_td', 0), ('BadGuy', 'reject_denounced_author', 1),
                                          ('zed', 'needs_endorsement_or_bond', 0)):
            server = _server()
            rc, outs, summary = self.run_action(author, server)
            self.assertEqual(len(server.calls), 1, author)
            self.assertEqual(server.calls[0]['vouched_td'], TD, author)
            self.assertEqual([rc, outs['decision'], summary['evaluation_mode']], [rc_want, decision, 'remote'], author)
            self.assertEqual(outs['gate-sha256'], self.local(author)['gate_sha256'], author)   # one digest, re-derivable
            vf = summary['vouch_file']
            self.assertEqual([vf['server_read'], vf['server_list_sha256'], vf['list_sha256']], [True, TD_SHA256, TD_SHA256], author)

    def test_an_older_server_that_ignores_the_list_keeps_the_offline_overlay(self):
        server = _server(read_list=False)
        rc, outs, summary = self.run_action('MitchellH', server)
        self.assertEqual(server.calls[0]['vouched_td'], TD)
        self.assertEqual([rc, outs['decision'], summary['evaluation_mode'], summary['vouch_file']['server_read']],
                         [0, 'pass_vouched_td', 'remote+vouch_td', False])
        rc, outs, summary = self.run_action('BadGuy', _server(read_list=False))
        self.assertEqual([rc, outs['decision'], summary['evaluation_mode']], [1, 'reject_denounced_author', 'remote+vouch_td'])

    def test_a_denouncement_read_here_is_enforced_even_when_the_server_read_the_list_otherwise(self):
        # A server whose reading of the list does not denounce BadGuy (here: it answers for an empty list) is overruled.
        rc, outs, summary = self.run_action('BadGuy', _server(status_override=''))
        self.assertEqual(summary['vouch_file']['server_status'], 'unlisted')
        self.assertEqual([rc, outs['decision'], summary['evaluation_mode']], [1, 'reject_denounced_author', 'remote+vouch_td'])

    def test_a_vouch_read_here_never_upgrades_a_server_that_read_the_list(self):
        rc, outs, summary = self.run_action('MitchellH', _server(status_override=''))
        self.assertEqual([rc, outs['decision'], summary['evaluation_mode']], [0, 'needs_endorsement_or_bond', 'remote'])
        # A vouched bot login is not passed by the vouch, by the server or here.
        rc, outs, summary = self.run_action('mitchellh', _server(), user={'login': 'mitchellh', 'type': 'Bot'})
        self.assertEqual([outs['decision'], summary['evaluation_mode'], outs['vouch-td-status']], ['needs_endorsement_or_bond', 'remote', 'vouched'])

    def test_a_truncated_list_is_refused_before_the_server_and_no_list_sends_none(self):
        # W74-RT-02: a list over the bound is refused (exit 2) before the server or any author is asked about.
        big = '#' * (262_144 - 4) + '\nmitchellh\n'
        server = _server()
        rc, outs, summary = self.run_action('MitchellH', server, td=big)
        self.assertEqual([rc, summary['error'], server.calls], [2, 'vouch_file_too_large', []])
        for env, td in (({'INPUT_VOUCH_FILE': ''}, TD), ({}, None)):     # no vouch-file; a vouch-file with no file (404)
            server = _server()
            self.run_action('MitchellH', server, td=td, env=env)
            self.assertNotIn('vouched_td', server.calls[0])

    def test_a_4xx_on_the_list_is_never_retried_without_it_and_a_5xx_falls_back_offline(self):
        calls = []

        def strict(server, payload):
            calls.append(dict(payload))
            if 'vouched_td' in payload:
                raise urllib.error.HTTPError('https://valun.tech/pilot/v1/gate/evaluate', 400, 'Bad Request', None, None)
            return _server()(server, payload)
        # W74-RT-01: asking again without the list would decide without the maintainers' denouncements; the offline gate
        # decides with the list instead, and says so.
        rc, outs, summary = self.run_action('MitchellH', strict)
        self.assertEqual([len(calls), 'vouched_td' in calls[0]], [1, True])
        self.assertEqual([rc, outs['decision'], summary['evaluation_mode']], [0, 'pass_vouched_td', 'offline_fallback'])
        self.assertIn('::warning::valun unified-gate: the server refused the request with vouch-file .github/VOUCHED.td (HTTP 400)', self.log)
        calls.clear()
        rc, outs, summary = self.run_action('BadGuy', strict)
        self.assertEqual([len(calls), rc, outs['decision'], summary['evaluation_mode']], [1, 1, 'reject_denounced_author', 'offline_fallback'])

        calls.clear()

        def down(server, payload):
            calls.append(dict(payload))
            raise urllib.error.HTTPError('https://valun.tech/pilot/v1/gate/evaluate', 503, 'Unavailable', None, None)
        rc, outs, summary = self.run_action('MitchellH', down)
        self.assertEqual([len(calls), rc, outs['decision'], summary['evaluation_mode']], [1, 0, 'pass_vouched_td', 'offline_fallback'])

    def test_unified_pass_decisions_know_the_fast_tracks(self):
        self.assertLessEqual({'pass_returning_contributor', 'pass_allowlisted_bot', 'pass_vouched_td'}, runner._UNIFIED_PASS_DECISIONS)


if __name__ == '__main__':
    unittest.main()
