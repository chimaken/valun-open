"""Wave 73 (Python): the metered audit request commitment for `valun tab call --pr` (tab_audit_request_sha256), the
Acceptance House observatory (`valun houses`, `valun endorse scorecard`), and the read-only MCP tool
valun_houses_scorecard. js/test/wave73-houses-and-pr-audit.test.js pins the same golden values; the last test runs the
JavaScript client next to this one against the same local server and compares what each sends and prints."""
import io
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from valun import cli, endorse, flagship_mcp, mcp_server, tab
from valun import _engine_common as ec
from valun.agent import ValunAgent
from valun.client import FileStore

ROOT = Path(__file__).resolve().parents[2]
NODE = shutil.which('node')
SECRET = '11' * 32
DIFF = 'diff --git a/README.md b/README.md\n+hello\n'
DIFF_SHA = '910207d3b7f8572e6ea3f689d1176fc062337c514fc3bae54b20a2be9e8065f6'
# Golden request commitments (identical in the JavaScript test): sha256(canonical_ascii(...)).
GOLDEN = {
    'diff_fast': '30081b160b7f21301e83827259d163d1f358f2ee833763add009ff64140c6e9a',
    'diff_deep_focus': 'f3872084826441cfc4b9b817fea634531c3f6008342c9f824d46e16b8355e28f',
    'pr_fast': '67b164cfe605a539fc193b21b982806d62e441ae8308c9442a9063a8710925e2',
    'pr_deep_focus': '336853e3698c8d5d674827d4bfcf3051a5baa1a9feae2fa6f21782b45b13c6b8',
}
PR_REF_CASES = [
    ('owner/repo#12', 'owner/repo#12'),
    ('Owner/Repo#12', 'owner/repo#12'),
    ('https://github.com/Owner/Repo.js/pull/7', 'owner/repo.js#7'),
    ('https://github.com/fitzss/valun-open/pull/43/', 'fitzss/valun-open#43'),
    ('a/b#10000000', 'a/b#10000000'),
]
PR_REF_REFUSED = [
    'owner/repo#0', 'owner/repo#01', 'owner/repo#10000001', 'owner/repo', 'owner#1', './repo#1', 'owner/..#1',
    ' owner/repo#1', 'owner/repo#1 ', 'http://github.com/o/r/pull/1', 'https://www.github.com/o/r/pull/1',
    'https://github.com/o/r/pull/1?x=1', 'https://github.com/o/r/pull/1#x', 'https://github.com/o/r/issues/1',
    'o/r/pull/1', 'own er/repo#1', 'o/r#1#2', 'x' * 190 + '/r#1', '', 'owner/repo#12\n',
]
FOCUS_CASES = [
    ('   check   commit ' + 'a' * 64 + '   ', 'check commit [REDACTED]'),
    ('auth\n\tflow\x00\x7f!', 'auth flow !'),
    ('a' + chr(0x202e) + 'b' + chr(0xa0) * 2 + 'c', 'ab c'),
    (chr(0xfeff) + ' lead ' + chr(0x3000), 'lead'),
    ('h' + 'A' * 64 + ' ' + 'B' * 64 + '.' + 'c' * 64, 'h' + 'A' * 64 + ' [REDACTED].[REDACTED]'),
    ('B' * 64 + '_' + 'c' * 64, 'B' * 64 + '_' + 'c' * 64),
    ('x' * 199 + ' yz', 'x' * 199),
    ('x' * 199 + chr(0x1f680), 'x' * 199),
    ('x' * 198 + chr(0x1f680), 'x' * 198 + chr(0x1f680)),
    ('', ''),
]
# Python's own \s and str.strip() differ from JavaScript's here (U+0085 is space in Python only, U+FEFF in JS only).
FOCUS_PARITY_EXTRA = ['a' + chr(0x85) + 'b', 'tail' + chr(0x85), chr(0xe9) + 'f' * 64 + chr(0xe9), 'k' + chr(0x212a) * 3]
SCORECARD = {
    'protocol': 'valun-underwriter-scorecard/1', 'canonical_url': 'https://gitbills.com/circulate', 'filter_handle': None,
    'summary': {'underwriter_count': 3, 'total_vouches': 37, 'total_resolved': 31, 'total_merged': 22,
                'total_verified_slop_defaults': 6, 'total_post_merge_reverted': 1, 'suspended_underwriters': 1},
    'independent': {'underwriter_count': 1, 'underwriters': [{
        'underwriter_handle': 'alice-house', 'evidence_group': 'independent', 'vouch_count': 6, 'merge_rate_pct': 100,
        'verified_default_rate_pct': 0, 'realized_default_bps': 0, 'circuit_breaker_status': 'veteran',
        'vouch_capacity_multiplier_bps': 15000, 'vouch_capacity_multiplier': 1.5,
        'par_pricing': {'qualified_transfer_count': 2, 'face_weighted_pct_of_face': 97.5, 'face_weighted_pct_display': '97.5%',
                        'par_status': 'discounted', 'implied_pct_of_face': 97.5},
        'advisory_underwriting_tier': 'high_standing'}]},
    'operator_and_team': {'underwriter_count': 1, 'underwriters': [{
        'underwriter_handle': 'ops-house', 'evidence_group': 'operator_and_team', 'vouch_count': 4, 'merge_rate_pct': 66.67,
        'verified_default_rate_pct': 33.33, 'realized_default_bps': 3333, 'circuit_breaker_status': 'caution_throttled',
        'vouch_capacity_multiplier_bps': 5000, 'vouch_capacity_multiplier': 0.5,
        'par_pricing': {'qualified_transfer_count': 0, 'face_weighted_pct_of_face': None, 'face_weighted_pct_display': None,
                        'par_status': 'unpriced'},
        'advisory_underwriting_tier': 'watch'}]},
    'unknown': {'underwriter_count': 1, 'underwriters': [{
        'underwriter_handle': 'slop-house', 'evidence_group': 'unknown', 'vouch_count': 27, 'merge_rate_pct': 72,
        'verified_default_rate_pct': 28, 'realized_default_bps': 2800, 'circuit_breaker_status': 'suspended_circuit_breaker',
        'vouch_capacity_multiplier_bps': 0, 'vouch_capacity_multiplier': 0,
        'par_pricing': {'qualified_transfer_count': 1, 'face_weighted_pct_of_face': 100, 'face_weighted_pct_display': '100%',
                        'par_status': 'at_par'},
        'advisory_underwriting_tier': 'restricted'}]},
    'recent_outcomes': [], 'tracker_mutated': False,
}
SCORECARD_TABLE = '\n'.join([
    'Acceptance Houses: 3 underwriters, 37 vouches, 22/31 merged, 6 verified slop defaults, 1 suspended',
    '  GROUP              HOUSE         VOUCHES  MERGE%  FAULT_BPS  BREAKER                    CAPACITY  PAR_250',
    '  independent        @alice-house        6    100%          0  veteran                        1.5x  97.5% of face (discounted)',
    '  operator_and_team  @ops-house          4  66.67%       3333  caution_throttled              0.5x  unpriced',
    '  unknown            @slop-house        27     72%       2800  suspended_circuit_breaker        0x  100% of face (at_par)',
])
BAD_SERVERS = [
    'http://gitbills.com', 'http://10.0.0.5', 'http://127.0.0.2', 'http://localhost.', 'https://GitBills.com',
    'https://gitbills.com/pilot', 'https://gitbills.com?x=1', 'https://gitbills.com#x', 'https://user:pw@gitbills.com',
    'https://gitbills.com:0', 'https://gitbills.com:65536', 'https://0x7f.1', 'https://1.2.3', 'https://[::1]',
    'ftp://gitbills.com', 'https://gitbills.com\\@evil.com', ' https://gitbills.com', 'https://gitb' + chr(0x131) + 'lls.com', '',
]
GOOD_SERVERS = [
    ('https://gitbills.com', 'https://gitbills.com'), ('https://gitbills.com//', 'https://gitbills.com'),
    ('https://valun.tech:8443', 'https://valun.tech:8443'), ('http://localhost:3847', 'http://localhost:3847'),
    ('http://127.0.0.1:9/', 'http://127.0.0.1:9'), ('http://[::1]:7', 'http://[::1]:7'), ('https://176.9.15.237', 'https://176.9.15.237'),
]


def alice_scorecard():
    alice = SCORECARD['independent']['underwriters'][0]
    return dict(SCORECARD, filter_handle='alice-house',
                summary={'underwriter_count': 1, 'total_vouches': 6, 'total_resolved': 6, 'total_merged': 6,
                         'total_verified_slop_defaults': 0, 'total_post_merge_reverted': 0, 'suspended_underwriters': 0},
                independent={'underwriter_count': 1, 'underwriters': [alice]},
                operator_and_team={'underwriter_count': 0, 'underwriters': []},
                unknown={'underwriter_count': 0, 'underwriters': []})


class MockServer:
    """One local server: the scorecard (GET, with failure modes) and the metered audit tool (POST, 402 then pay), which
    recomputes deliverable_sha256 from the body it receives, as valun-app's tab-clearing does."""

    def __init__(self):
        self.mode, self.requests, self.redirect_hit = 'ok', [], False
        state = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _json(self, status, obj, raw=None):
                body = raw if raw is not None else json.dumps(obj).encode('utf-8')
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _record(self, body):
                state.requests.append({'method': self.command, 'path': self.path,
                                       'headers': {k.lower(): v for k, v in self.headers.items()}, 'body': body})

            def do_GET(self):
                self._record(None)
                path, _, query = self.path.partition('?')
                if path == '/landing':
                    state.redirect_hit = True
                    return self._json(200, SCORECARD)
                if path != '/pilot/v1/endorse/scorecard':
                    return self._json(404, {'error': 'not_found'})
                mode = state.mode
                if mode == 'redirect':
                    self.send_response(302)
                    self.send_header('Location', '/landing')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return None
                if mode == 'error404':
                    return self._json(404, {'error': 'not_found'})
                if mode == 'not_scorecard':
                    return self._json(200, {'protocol': 'something-else/1'})
                if mode == 'bad_json':
                    return self._json(200, None, raw=b'{"protocol":')
                if mode == 'array':
                    return self._json(200, [SCORECARD])
                if mode == 'unsafe_number':
                    return self._json(200, None, raw=b'{"protocol":"valun-underwriter-scorecard/1","n":1e400}')
                if mode == 'deep':
                    return self._json(200, None, raw=b'{"protocol":"valun-underwriter-scorecard/1","d":' + b'[' * 70 + b']' * 70 + b'}')
                if mode == 'huge':
                    pad = b'x' * flagship_mcp.HOUSES_SCORECARD_MAX_BYTES
                    return self._json(200, None, raw=b'{"protocol":"valun-underwriter-scorecard/1","pad":"' + pad + b'"}')
                return self._json(200, alice_scorecard() if query == 'handle=alice-house' else SCORECARD)

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get('Content-Length') or '0'))
                body = json.loads(raw.decode('utf-8')) if raw else {}
                self._record(body)
                if self.path != '/pilot/v1/tabs/tools/audit':
                    return self._json(404, {'error': 'not_found'})
                challenge = tab.create_tab_challenge(payee_handle='valun-auditor', unit_price=50_000, mandate_cap=5_000_000,
                                                     tab_id='vtab_0123456789abcdef')
                claim_hdr, tab_hdr = self.headers.get('X-Valun-Claim'), self.headers.get('X-Valun-Tab')
                if not claim_hdr and not tab_hdr:
                    return self._json(402, {'challenge': challenge})
                if state.mode == 'reject_paid':
                    return self._json(409, {'error': 'deliverable_mismatch'})
                expected = tab.tab_audit_request_sha256(
                    tier=body.get('tier') or 'fast', focus=body.get('focus') or '',
                    **({'pr_ref': body['pr_ref']} if 'pr_ref' in body else {'diff': body.get('diff')}))
                paid = tab.decode_claim_header(claim_hdr) if claim_hdr else tab.decode_tab_header(tab_hdr)
                ok = tab.verify_claim_spend(paid) if claim_hdr else tab.verify_tab_voucher(paid)
                if not ok or paid['deliverable_sha256'] != expected:
                    return self._json(409, {'error': 'deliverable_mismatch'})
                if body.get('tier') == 'deep':
                    return self._json(202, {'job': {'job_id': 'vda_0123456789abcdef', 'status': 'queued',
                                                    'pre_audit': {'security_signals': {'risk_score': 7}}}})
                result = {'audit': {'verdict': 'clean', 'secret_findings': [], 'sensitive_paths': []}, 'pr_ref': body.get('pr_ref')}
                return self._json(200, {'result': result, 'receipt': {'protocol': 'valun-deliverable/1',
                                                                      'deliverable_sha256': ec.sha256(ec.canonical(result))}})

        self.httpd = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.base = f'http://127.0.0.1:{self.httpd.server_address[1]}'
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            rc = cli.main(argv)
        except SystemExit as e:
            rc = e.code if isinstance(e.code, int) else 1
    return rc, out.getvalue(), err.getvalue()


class FakeResponse:
    """A urllib-like response for opener test doubles."""

    def __init__(self, url, payload, status=200):
        self.url, self.status, self._body = url, status, json.dumps(payload).encode('utf-8')
        self.headers = {'Content-Length': str(len(self._body))}

    def geturl(self):
        return self.url

    def read(self, n=-1):
        chunk, self._body = (self._body, b'') if n is None or n < 0 else (self._body[:n], self._body[n:])
        return chunk

    def close(self):
        pass


class Wave73HousesAndPrAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='valun-w73-')
        self.home = os.path.join(self.tmp, 'home')     # never created: public commands must not make VALUN_HOME
        env = mock.patch.dict(os.environ, {'VALUN_HOME': self.home})
        env.start()
        self.addCleanup(env.stop)
        for name in ('VALUN_SERVER', 'VALUN_PROFILE', 'VALUN_SIGNING_SECRET'):
            os.environ.pop(name, None)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def server(self):
        srv = MockServer()
        self.addCleanup(srv.close)
        return srv

    # ---------- pure helpers ----------
    def test_tab_audit_request_sha256_golden_parity_for_diff_and_pr_ref(self):
        self.assertEqual(tab.TAB_AUDIT_TIERS, ('fast', 'deep'))
        self.assertEqual(ec.sha256(DIFF), DIFF_SHA)
        # The spec's literal canonical ASCII bytes, independent of either helper.
        self.assertEqual(ec.sha256('{"diff_sha256":"' + DIFF_SHA + '","focus":"","tier":"fast"}'), GOLDEN['diff_fast'])
        self.assertEqual(ec.sha256('{"focus":"","pr_ref":"owner/repo#12","tier":"fast"}'), GOLDEN['pr_fast'])
        self.assertEqual(tab.tab_audit_request_sha256({'diff': DIFF}), GOLDEN['diff_fast'])
        self.assertEqual(tab.tab_audit_request_sha256(diff=DIFF, tier='fast', focus=''), GOLDEN['diff_fast'])
        self.assertEqual(tab.tab_audit_request_sha256(tier='deep', diff=DIFF, focus='check auth'), GOLDEN['diff_deep_focus'])
        self.assertEqual(tab.tab_audit_request_sha256({'tier': 'deep', 'diff_sha256': DIFF_SHA}, focus='check auth'),
                         GOLDEN['diff_deep_focus'])
        self.assertEqual(tab.tab_audit_request_sha256(pr_ref='owner/repo#12'), GOLDEN['pr_fast'])
        self.assertEqual(tab.tab_audit_request_sha256({'pr_ref': 'https://github.com/Owner/Repo/pull/12', 'tier': None, 'focus': None}),
                         GOLDEN['pr_fast'])
        self.assertEqual(tab.tab_audit_request_sha256(tier='deep', pr_ref='fitzss/valun-open#43', focus='check commit [REDACTED]'),
                         GOLDEN['pr_deep_focus'])
        self.assertEqual(GOLDEN['pr_deep_focus'], ec.sha256(ec.canonical(
            {'focus': 'check commit [REDACTED]', 'pr_ref': 'fitzss/valun-open#43', 'tier': 'deep'})))
        self.assertNotEqual(GOLDEN['pr_fast'], GOLDEN['diff_fast'])
        for bad in ({'pr_ref': 'owner/repo#12', 'diff': DIFF}, {'pr_ref': 'owner/repo#12', 'diff_sha256': DIFF_SHA},
                    {'diff': DIFF, 'diff_sha256': DIFF_SHA}, {}, {'tier': 'slow', 'diff': DIFF}, {'diff': DIFF, 'focus': 7},
                    {'diff_sha256': DIFF_SHA.upper()}, {'diff': 5}, {'pr_ref': 'owner/repo#0'},
                    {'pr_ref': 'http://github.com/o/r/pull/1'}, {'tier': True, 'diff': DIFF}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                tab.tab_audit_request_sha256(bad)
        with self.assertRaises(ValueError):
            tab.tab_audit_request_sha256([('diff', DIFF)])

    def test_normalize_pr_ref_mirrors_server_and_clean_focus_is_pinned(self):
        for given, want in PR_REF_CASES:
            self.assertEqual(tab.normalize_pr_ref(given), want, given)
        for bad in PR_REF_REFUSED + [None, 12, {}]:
            with self.assertRaisesRegex(ValueError, 'invalid pr_ref', msg=repr(bad)):
                tab.normalize_pr_ref(bad)
        for given, want in FOCUS_CASES:
            self.assertEqual(tab.clean_tab_audit_focus(given), want, repr(given))
            self.assertEqual(tab.clean_tab_audit_focus(tab.clean_tab_audit_focus(given)), want, 'idempotent')
        self.assertEqual(tab.clean_tab_audit_focus('a' + chr(0xd800) + 'b'), 'a' + chr(0xfffd) + 'b')
        self.assertEqual(tab.clean_tab_audit_focus(None), '')
        self.assertEqual(tab.clean_tab_audit_focus(42), '')

    def test_badge_markdown_server_origin_and_scorecard_summary(self):
        self.assertEqual(endorse.HOUSES_DEFAULT_SERVER, 'https://gitbills.com')
        self.assertEqual(endorse.underwriter_badge_markdown('alice-house'),
                         '[![GitBills Underwriter](https://gitbills.com/badge/underwriter/alice-house.svg)]'
                         '(https://gitbills.com/houses?handle=alice-house)')
        self.assertEqual(endorse.underwriter_badge_markdown('alice-house', server='http://127.0.0.1:8787/'),
                         '[![GitBills Underwriter](http://127.0.0.1:8787/badge/underwriter/alice-house.svg)]'
                         '(http://127.0.0.1:8787/houses?handle=alice-house)')
        for bad in ('Alice', 'ab', 'a' * 25, '9house', 'alice house', 'alice/../x', '', None, 7):
            with self.assertRaisesRegex(ValueError, 'handle must be', msg=repr(bad)):
                endorse.underwriter_badge_markdown(bad)
        with self.assertRaisesRegex(ValueError, 'lowercase https'):
            endorse.underwriter_badge_markdown('alice-house', server='http://gitbills.com')
        for given, want in GOOD_SERVERS:
            self.assertEqual(endorse.houses_server_origin(given), want)
        for bad in BAD_SERVERS + [None, 42]:
            with self.assertRaisesRegex(ValueError, 'lowercase https', msg=repr(bad)):
                endorse.houses_server_origin(bad)
        self.assertEqual(endorse.houses_scorecard_url(), 'https://gitbills.com/pilot/v1/endorse/scorecard')
        self.assertEqual(endorse.houses_scorecard_url(server='http://localhost:1/', handle='alice-house'),
                         'http://localhost:1/pilot/v1/endorse/scorecard?handle=alice-house')
        with self.assertRaisesRegex(ValueError, 'handle must be'):
            endorse.houses_scorecard_url(handle='Alice')

        self.assertEqual(endorse.format_scorecard_summary(SCORECARD), SCORECARD_TABLE)
        self.assertEqual(endorse.format_scorecard_summary({}),
                         'Acceptance Houses: 0 underwriters, 0 vouches, 0/0 merged, 0 verified slop defaults, 0 suspended\n'
                         '  (no underwriters yet)')
        self.assertEqual(endorse.format_scorecard_summary(None), endorse.format_scorecard_summary({}))
        evil = endorse.format_scorecard_summary({'unknown': {'underwriters': [{
            'underwriter_handle': 'x\x1b]52;c;ZXZpbA==\x07\x1b[31m' + chr(0x1f680), 'circuit_breaker_status': '\x9b2J', 'vouch_count': True}]}})
        self.assertNotRegex(evil, '[\x1b\x07\x9b]')
        self.assertRegex(evil, r'@x\?\]52;c;ZXZpbA==\?\?\[31m\? +\? ')
        for line in evil.split('\n'):
            self.assertRegex(line, r'\A[\x20-\x7e]*\Z')
        many = {'independent': {'underwriters': [{'underwriter_handle': f'house-{i}', 'vouch_count': i} for i in range(53)]}}
        lines = endorse.format_scorecard_summary(many).split('\n')
        self.assertEqual(len(lines), 1 + 1 + 50 + 1)
        self.assertEqual(lines[-1], '  ... and 3 more (--json lists every house)')
        import valun
        for name in ('tab_audit_request_sha256', 'normalize_pr_ref', 'clean_tab_audit_focus', 'underwriter_badge_markdown',
                     'format_scorecard_summary', 'houses_server_origin', 'houses_scorecard_url', 'fetch_houses_scorecard',
                     'houses_scorecard_mcp_tool'):
            self.assertTrue(callable(getattr(valun, name)), name)

    # ---------- CLI ----------
    def test_cli_houses_json_badge_alias_and_refusals(self):
        srv = self.server()
        rc, out, err = run_cli(['houses', '--json', '--server', srv.base])
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), SCORECARD)
        get = srv.requests[-1]
        self.assertEqual((get['method'], get['path']), ('GET', '/pilot/v1/endorse/scorecard'))
        self.assertEqual(get['headers'].get('accept'), 'application/json')
        self.assertEqual(get['headers'].get('user-agent'), 'valun-houses')
        self.assertNotIn('authorization', get['headers'])

        badge = (f'[![GitBills Underwriter]({srv.base}/badge/underwriter/alice-house.svg)]'
                 f'({srv.base}/houses?handle=alice-house)')
        rc, out, err = run_cli(['houses', '--handle', 'alice-house', '--badge', '--server', srv.base + '/'])
        self.assertEqual(rc, 0, err)
        self.assertEqual(srv.requests[-1]['path'], '/pilot/v1/endorse/scorecard?handle=alice-house')
        self.assertEqual(out, endorse.format_scorecard_summary(alice_scorecard()) + '\nREADME badge (Markdown):\n' + badge + '\n')

        rc, out, err = run_cli(['endorse', 'scorecard', '--handle', 'alice-house', '--badge', '--json', '--server', srv.base])
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), dict(alice_scorecard(), badge_markdown=badge))
        rc, out, err = run_cli(['endorse', 'scorecard', '--server', srv.base])
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, SCORECARD_TABLE + '\n')
        rc, out, err = run_cli(['--server', srv.base, 'houses', '--json'])     # the global --server spelling too
        self.assertEqual((rc, json.loads(out)), (0, SCORECARD))

        before = len(srv.requests)
        for argv, pattern in (
                (['houses', '--handle', 'Alice-House', '--server', srv.base], '--handle must be 3 to 24 lowercase'),
                (['houses', '--handle', 'al', '--server', srv.base], '--handle must be 3 to 24 lowercase'),
                (['houses', '--handle', 'alice-house&x=1', '--server', srv.base], '--handle must be 3 to 24 lowercase'),
                (['endorse', 'scorecard', '--handle', '../etc', '--server', srv.base], '--handle must be 3 to 24 lowercase'),
                (['houses', '--badge', '--server', srv.base], '--badge needs --handle'),
                (['houses', '--server', 'http://gitbills.com'], '--server must be a lowercase https:// origin'),
                (['houses', '--server', 'http://192.0.2.1:8080'], '--server must be a lowercase https:// origin'),
                (['houses', '--server', srv.base + '/pilot'], '--server must be a lowercase https:// origin')):
            rc, out, err = run_cli(argv)
            self.assertEqual(rc, 2, argv)
            self.assertIn(pattern, err)
            self.assertEqual(out, '')
        self.assertEqual(len(srv.requests), before, 'refusals send nothing')

        srv.mode = 'redirect'
        rc, out, err = run_cli(['houses', '--server', srv.base])
        self.assertEqual(rc, 1)
        self.assertIn('Redirects are refused', err)
        self.assertFalse(srv.redirect_hit)
        srv.mode = 'error404'
        rc, out, err = run_cli(['houses', '--server', srv.base])
        self.assertEqual(rc, 1)
        self.assertIn('scorecard request failed (HTTP 404)', err)
        srv.mode = 'bad_json'
        rc, out, err = run_cli(['houses', '--json', '--server', srv.base])
        self.assertEqual((rc, out), (1, ''))
        self.assertIn('invalid JSON', err)
        self.assertFalse(os.path.exists(self.home), 'valun houses never creates VALUN_HOME')

    def test_cli_houses_server_precedence_profile_env_and_default(self):
        srv = self.server()
        seen = []

        def capture(server=endorse.HOUSES_DEFAULT_SERVER, handle=None, **_kwargs):
            seen.append((server, handle))
            return SCORECARD

        with mock.patch.object(flagship_mcp, 'fetch_houses_scorecard', capture):
            rc, out, err = run_cli(['houses', '--json'])
        self.assertEqual(rc, 0, err)
        self.assertEqual(seen, [('https://gitbills.com', None)])
        self.assertFalse(os.path.exists(self.home), 'valun houses never creates VALUN_HOME')

        with mock.patch.dict(os.environ, {'VALUN_SERVER': srv.base}):
            rc, out, err = run_cli(['houses', '--json'])
        self.assertEqual(rc, 0, err)
        self.assertEqual(srv.requests[-1]['path'], '/pilot/v1/endorse/scorecard')

        os.makedirs(os.path.join(self.home, 'profiles'))
        profile = os.path.join(self.home, 'profiles', 'default.json')
        with open(profile, 'w', encoding='utf-8') as f:
            json.dump({'server': srv.base, 'secret': 'aa' * 32, 'agent_token': 'vpa_TEST-ONLY'}, f)
        with mock.patch.dict(os.environ, {'VALUN_SERVER': 'https://valun.tech'}):
            count = len(srv.requests)
            rc, out, err = run_cli(['houses', '--handle', 'alice-house', '--json'])
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(srv.requests), count + 1, "this profile's own server wins over VALUN_SERVER")
        self.assertNotIn('vpa_TEST-ONLY', out + err)
        self.assertNotIn('aaaaaaaa', out + err)
        seen.clear()
        with mock.patch.object(flagship_mcp, 'fetch_houses_scorecard', capture):
            rc, out, err = run_cli(['houses', '--json', '--server', 'https://valun.tech'])
        self.assertEqual((rc, seen), (0, [('https://valun.tech', None)]))
        with open(profile, 'w', encoding='utf-8') as f:
            json.dump({'server': 'http://evil.example'}, f)
        with mock.patch.object(flagship_mcp, 'fetch_houses_scorecard', capture):
            rc, out, err = run_cli(['houses'])
        self.assertEqual(rc, 2)
        self.assertIn("this profile's server must be a lowercase https", err)

    def test_cli_tab_call_pr_pays_for_pr_ref_with_claim_or_voucher(self):
        srv = self.server()
        url = srv.base + '/pilot/v1/tabs/tools/audit'
        rc, out, err = run_cli(['tab', 'call', url, '--pr', 'owner/repo#12', '--claim-id', 'vend_0123456789abcdef',
                                '--issuer', 'issuer-a', '--handle', 'spender-b', '--secret-key', SECRET,
                                '--max-price', '100000', '--json'])
        self.assertEqual(rc, 0, err)
        first, second = srv.requests[-2:]
        self.assertEqual(first['body'], {'pr_ref': 'owner/repo#12'})
        self.assertEqual(second['body'], {'pr_ref': 'owner/repo#12'})
        self.assertNotIn('x-valun-claim', first['headers'])
        claim = tab.decode_claim_header(second['headers']['x-valun-claim'])
        self.assertTrue(tab.verify_claim_spend(claim))
        self.assertEqual(claim['deliverable_sha256'], GOLDEN['pr_fast'])
        self.assertEqual((claim['claim_id'], claim['spender_handle']), ('vend_0123456789abcdef', 'spender-b'))
        summary = json.loads(out)
        self.assertEqual((summary['pr_ref'], summary['receipt_verified'], summary['verdict']), ('owner/repo#12', True, 'clean'))
        self.assertIn('security_signals', summary)
        self.assertNotIn(SECRET, out + err)

        rc, out, err = run_cli(['tab', 'call', url, '--pr', 'https://github.com/FitzSS/Valun-Open/pull/43', '--deep',
                                '--focus', '  check   commit ' + 'b' * 64 + ' ', '--secret-key', SECRET,
                                '--max-price', '100000', '--json'])
        self.assertEqual(rc, 0, err)
        paid = srv.requests[-1]
        self.assertEqual(paid['body'], {'pr_ref': 'fitzss/valun-open#43', 'tier': 'deep', 'focus': 'check commit [REDACTED]'})
        self.assertEqual(tab.decode_tab_header(paid['headers']['x-valun-tab'])['deliverable_sha256'], GOLDEN['pr_deep_focus'])
        deep = json.loads(out)
        self.assertEqual((deep['pr_ref'], deep['job_id']), ('fitzss/valun-open#43', 'vda_0123456789abcdef'))

        # Diff mode keeps its commitment; the file's bytes are sent as stored (CRLF too), like the JavaScript client.
        diff_file = os.path.join(self.tmp, 'change.diff')
        with open(diff_file, 'wb') as f:
            f.write(DIFF.encode('utf-8'))
        rc, out, err = run_cli(['tab', 'call', url, '--diff-file', diff_file, '--secret-key', SECRET, '--max-price', '100000', '--json'])
        self.assertEqual(rc, 0, err)
        self.assertEqual(srv.requests[-1]['body'], {'diff': DIFF})
        self.assertEqual(tab.decode_tab_header(srv.requests[-1]['headers']['x-valun-tab'])['deliverable_sha256'], GOLDEN['diff_fast'])
        self.assertNotIn('pr_ref', json.loads(out))
        crlf_file = os.path.join(self.tmp, 'crlf.diff')
        with open(crlf_file, 'wb') as f:
            f.write(DIFF.replace('\n', '\r\n').encode('utf-8'))
        rc, out, err = run_cli(['tab', 'call', url, '--diff-file', crlf_file, '--secret-key', SECRET, '--max-price', '100000', '--json'])
        self.assertEqual(rc, 0, err)
        self.assertEqual(srv.requests[-1]['body'], {'diff': DIFF.replace('\n', '\r\n')})

        big_file = os.path.join(self.tmp, 'big.diff')
        with open(big_file, 'wb') as f:
            f.write(b'+' * 65_537)
        before = len(srv.requests)
        for argv, pattern in (
                (['tab', 'call', url, '--pr', 'owner/repo#12', '--diff-file', diff_file], '--pr cannot be combined with --diff-file or --demo-diff'),
                (['tab', 'call', url, '--pr', 'owner/repo#12', '--demo-diff'], '--pr cannot be combined'),
                (['tab', 'call', url, '--pr', 'owner/repo#0'], '--pr must be owner/repo#N'),
                (['tab', 'call', url, '--pr', 'http://github.com/o/r/pull/1'], '--pr must be owner/repo#N'),
                (['tab', 'call', url, '--pr', 'o/..#1'], '--pr must be owner/repo#N'),
                (['tab', 'call', url], 'requires --diff-file FILE, --demo-diff, or --pr OWNER/REPO#N'),
                (['tab', 'call', url, '--diff-file', big_file], '--diff-file must be a regular file <= 65536 bytes'),
                (['tab', 'call', url, '--diff-file', os.path.join(self.tmp, 'missing.diff')], 'cannot read --diff-file'),
                (['tab', 'call', 'http://192.0.2.1/pilot/v1/tabs/tools/audit', '--pr', 'owner/repo#12'], 'HTTPS (or loopback HTTP)')):
            rc, out, err = run_cli(argv)
            self.assertEqual(rc, 2, argv)
            self.assertIn(pattern, err)
        self.assertEqual(len(srv.requests), before, 'refusals send nothing')

    # ---------- MCP ----------
    def test_mcp_houses_scorecard_schema_gate_toolset_and_execution(self):
        # Wave 75: valun_triage_repo follows it as the sixth gate tool; Wave 77: valun_pr_preflight as the seventh; Wave 78:
        # valun_repo_policy as the eighth.
        self.assertEqual(flagship_mcp.GATE_TOOL_NAMES, ('valun_pr_gate_evaluate', 'valun_endorse_verify', 'valun_bond_check',
                                                        'gitbills_audit_pr', 'valun_houses_scorecard', 'valun_triage_repo',
                                                        'valun_pr_preflight', 'valun_repo_policy'))
        tool = flagship_mcp.houses_scorecard_mcp_tool()
        self.assertEqual(next(t for t in flagship_mcp.gate_mcp_tools() if t['name'] == 'valun_houses_scorecard'), tool)
        self.assertEqual(tool['name'], 'valun_houses_scorecard')
        self.assertEqual(tool['annotations'], {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True,
                                               'openWorldHint': True})
        self.assertEqual(list(tool['inputSchema']['properties']), ['handle', 'server'])
        self.assertEqual((tool['inputSchema']['required'], tool['inputSchema']['additionalProperties']), ([], False))
        self.assertEqual(tool['inputSchema']['properties']['server']['default'], 'https://gitbills.com')
        tool['inputSchema']['properties']['handle']['pattern'] = 'mutated'
        self.assertNotEqual(flagship_mcp.houses_scorecard_mcp_tool()['inputSchema']['properties']['handle']['pattern'], 'mutated')

        srv = self.server()
        everyone = flagship_mcp.dispatch_flagship_mcp_tool('valun_houses_scorecard', {'server': srv.base}, allowed_servers=[srv.base])
        self.assertFalse(everyone['isError'])
        self.assertEqual(everyone['structuredContent'], SCORECARD)
        self.assertEqual(json.loads(everyone['content'][0]['text']), SCORECARD)
        one = flagship_mcp.dispatch_flagship_mcp_tool('valun_houses_scorecard', {'server': srv.base + '/', 'handle': 'alice-house'}, allowed_servers=[srv.base])
        self.assertFalse(one['isError'])
        self.assertEqual(one['structuredContent'], dict(alice_scorecard(), badge_markdown=(
            f'[![GitBills Underwriter]({srv.base}/badge/underwriter/alice-house.svg)]({srv.base}/houses?handle=alice-house)')))
        self.assertEqual(srv.requests[-1]['path'], '/pilot/v1/endorse/scorecard?handle=alice-house')

        # W73-08: Without operator allowlisting, arbitrary internal/unlisted servers are refused fail-closed before any request.
        for bad_srv in (srv.base, 'https://internal.corp', 'https://169.254.169.254'):
            blocked = flagship_mcp.dispatch_flagship_mcp_tool('valun_houses_scorecard', {'server': bad_srv})
            self.assertTrue(blocked['isError'], bad_srv)
            self.assertEqual(blocked['structuredContent']['error'], 'bad_arguments')
            self.assertIn('allowlist', blocked['structuredContent']['message'])

        before = len(srv.requests)
        for args, message in (({'handle': 'Alice'}, 'handle must be'), ({'handle': 12, 'server': srv.base}, 'handle must be'),
                              ({'server': 'http://gitbills.com'}, 'lowercase https'),
                              ({'server': 'https://user@gitbills.com'}, 'lowercase https'),
                              ({'server': srv.base + '/pilot/v1'}, 'lowercase https'), ({'server': 42}, 'lowercase https'),
                              ({'server': srv.base, 'extra': True}, 'takes only handle and server'),
                              ([1], 'takes only handle and server')):
            r = flagship_mcp.dispatch_flagship_mcp_tool('valun_houses_scorecard', args, allowed_servers=[srv.base])
            self.assertTrue(r['isError'], args)
            self.assertEqual(r['structuredContent']['error'], 'bad_arguments')
            self.assertIn(message, r['structuredContent']['message'])
        self.assertEqual(len(srv.requests), before, 'refusals send nothing')

        for mode, code in (('redirect', 'redirect_refused'), ('error404', 'http_error'), ('not_scorecard', 'bad_response'),
                           ('bad_json', 'bad_response'), ('array', 'bad_response'), ('unsafe_number', 'bad_response'),
                           ('deep', 'bad_response'), ('huge', 'too_large')):
            srv.mode = mode
            r = flagship_mcp.dispatch_flagship_mcp_tool('valun_houses_scorecard', {'server': srv.base}, allowed_servers=[srv.base])
            self.assertTrue(r['isError'], mode)
            self.assertEqual(r['structuredContent']['error'], code, mode)
        self.assertFalse(srv.redirect_hit)
        srv.mode = 'ok'

        # Defaults: None or {} arguments read https://gitbills.com (an opener double; no network here).
        seen = []

        def opener(req, timeout=None):
            seen.append(req.full_url)
            return FakeResponse(req.full_url, SCORECARD)

        for args in ({}, None, {'handle': None, 'server': None}):
            self.assertFalse(flagship_mcp.dispatch_flagship_mcp_tool('valun_houses_scorecard', args, opener=opener)['isError'])
        self.assertEqual(seen, ['https://gitbills.com/pilot/v1/endorse/scorecard'] * 3)
        with self.assertRaises(flagship_mcp.HousesScorecardError) as ctx:
            flagship_mcp.fetch_houses_scorecard('http://evil.example')
        self.assertEqual(ctx.exception.code, 'bad_arguments')

        def offline(_req, timeout=None):
            raise OSError('offline')

        with self.assertRaises(flagship_mcp.HousesScorecardError) as ctx:
            flagship_mcp.fetch_houses_scorecard(srv.base, opener=offline)
        self.assertEqual(ctx.exception.code, 'network_error')

        # The stdio server: --toolset gate lists it, and tools/call answers it without a joined profile.
        srv_mcp = mcp_server.McpServer(ValunAgent(FileStore(os.path.join(self.tmp, 'p.json'))), approvals='none', toolset='gate', allowed_servers=[srv.base])
        listed = srv_mcp.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}})['result']['tools']
        self.assertEqual([t['name'] for t in listed], list(flagship_mcp.GATE_TOOL_NAMES))
        called = srv_mcp.handle({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {
            'name': 'valun_houses_scorecard', 'arguments': {'server': srv.base, 'handle': 'alice-house'}}})['result']
        self.assertFalse(called['isError'])
        self.assertEqual(json.loads(called['content'][0]['text'])['filter_handle'], 'alice-house')
        refused = srv_mcp.handle({'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': {
            'name': 'valun_houses_scorecard', 'arguments': {'server': 'http://gitbills.com'}}})['result']
        self.assertTrue(refused['isError'])

    # ---------- the two clients side by side ----------
    @unittest.skipUnless(NODE, 'node is not installed')
    def test_cross_runtime_parity_with_the_javascript_client(self):
        srv = self.server()
        payload = {
            'base': srv.base,
            'pr_cases': [c[0] for c in PR_REF_CASES], 'pr_refused': PR_REF_REFUSED,
            'focus_inputs': [c[0] for c in FOCUS_CASES] + FOCUS_PARITY_EXTRA + ['a' + chr(0xd800) + 'b'],
            'servers': [g for g, _ in GOOD_SERVERS] + BAD_SERVERS,
            'scorecard': SCORECARD,
            'requests': [{'diff': DIFF}, {'tier': 'deep', 'diff': DIFF, 'focus': 'check auth'},
                         {'tier': 'deep', 'diff_sha256': DIFF_SHA, 'focus': 'check auth'}, {'pr_ref': 'owner/repo#12'},
                         {'pr_ref': 'https://github.com/Owner/Repo/pull/12'},
                         {'tier': 'deep', 'pr_ref': 'fitzss/valun-open#43', 'focus': 'check commit [REDACTED]'}],
        }
        script = (
            "import * as v from './js/src/index.js';"
            "const d = JSON.parse(process.argv[1]);"
            "const tryOr = (f, x) => { try { return f(x); } catch { return null; } };"
            "const out = {"
            " digests: d.requests.map(r => v.tabAuditRequestSha256(r)),"
            " prs: d.pr_cases.map(x => v.normalizePrRef(x)),"
            " prRefused: d.pr_refused.map(x => tryOr(v.normalizePrRef, x)),"
            " focus: d.focus_inputs.map(x => v.cleanTabAuditFocus(x)),"
            " origins: d.servers.map(x => tryOr(v.housesServerOrigin, x)),"
            " badge: v.underwriterBadgeMarkdown('alice-house', {server: d.base + '/'}),"
            " table: v.formatScorecardSummary(d.scorecard),"
            " tools: v.gateMcpTools(),"
            " mcpAll: (await v.dispatchFlagshipMcpTool('valun_houses_scorecard', {server: d.base}, {allowedServers: [d.base]})).structuredContent,"
            " mcpOne: (await v.dispatchFlagshipMcpTool('valun_houses_scorecard', {server: d.base, handle: 'alice-house'}, {allowedServers: [d.base]})).structuredContent,"
            " mcpBad: (await v.dispatchFlagshipMcpTool('valun_houses_scorecard', {server: 'http://gitbills.com'})).structuredContent,"
            "};"
            "console.log(JSON.stringify(out));"
        )
        env = dict(os.environ, VALUN_HOME=self.home)
        proc = subprocess.run(['node', '--input-type=module', '-e', script, json.dumps(payload)], cwd=str(ROOT), env=env,
                              capture_output=True, text=True, encoding='utf-8', check=True)
        js = json.loads(proc.stdout)
        self.assertEqual(js['digests'], [GOLDEN['diff_fast'], GOLDEN['diff_deep_focus'], GOLDEN['diff_deep_focus'],
                                         GOLDEN['pr_fast'], GOLDEN['pr_fast'], GOLDEN['pr_deep_focus']])
        self.assertEqual(js['digests'], [tab.tab_audit_request_sha256(r) for r in payload['requests']])
        self.assertEqual(js['prs'], [tab.normalize_pr_ref(x) for x in payload['pr_cases']])
        self.assertEqual(js['prRefused'], [None] * len(PR_REF_REFUSED))
        self.assertEqual(js['focus'], [tab.clean_tab_audit_focus(x) for x in payload['focus_inputs']])

        def origin_or_none(x):
            try:
                return endorse.houses_server_origin(x)
            except ValueError:
                return None
        self.assertEqual(js['origins'], [origin_or_none(x) for x in payload['servers']])
        self.assertEqual(js['badge'], endorse.underwriter_badge_markdown('alice-house', server=srv.base + '/'))
        self.assertEqual(js['table'], endorse.format_scorecard_summary(SCORECARD))
        self.assertEqual(js['table'], SCORECARD_TABLE)
        self.assertEqual(json.dumps(js['tools']), json.dumps(flagship_mcp.gate_mcp_tools()), 'byte-identical gate schemas')
        self.assertEqual(js['mcpAll'], flagship_mcp.dispatch_flagship_mcp_tool('valun_houses_scorecard', {'server': srv.base}, allowed_servers=[srv.base])['structuredContent'])
        self.assertEqual(js['mcpOne'], flagship_mcp.dispatch_flagship_mcp_tool(
            'valun_houses_scorecard', {'server': srv.base, 'handle': 'alice-house'}, allowed_servers=[srv.base])['structuredContent'])
        self.assertEqual(js['mcpBad'], flagship_mcp.dispatch_flagship_mcp_tool(
            'valun_houses_scorecard', {'server': 'http://gitbills.com'})['structuredContent'])

        # Both CLIs print the same houses output, and send the same request body and commitment for tab call --pr.
        def js_cli(*argv):
            p = subprocess.run(['node', 'js/src/cli.js', *argv], cwd=str(ROOT), env=env, capture_output=True, text=True,
                               encoding='utf-8')
            return p.returncode, p.stdout.replace('\r\n', '\n'), p.stderr
        for argv in (['houses', '--server', srv.base, '--handle', 'alice-house', '--badge'],
                     ['endorse', 'scorecard', '--server', srv.base]):
            js_rc, js_out, js_err = js_cli(*argv)
            py_rc, py_out, py_err = run_cli(argv)
            self.assertEqual((js_rc, py_rc), (0, 0), js_err + py_err)
            self.assertEqual(js_out, py_out, argv)
        js_rc, js_out, _ = js_cli('houses', '--json', '--server', srv.base, '--handle', 'alice-house', '--badge')
        py_rc, py_out, _ = run_cli(['houses', '--json', '--server', srv.base, '--handle', 'alice-house', '--badge'])
        self.assertEqual((js_rc, py_rc), (0, 0))
        self.assertEqual(js_out, py_out, 'compact ASCII JSON, byte for byte')
        for argv in (['houses', '--handle', 'Alice', '--server', srv.base], ['houses', '--server', 'http://gitbills.com'],
                     ['houses', '--badge', '--server', srv.base]):
            self.assertEqual(js_cli(*argv)[0], run_cli(argv)[0], argv)

        url = srv.base + '/pilot/v1/tabs/tools/audit'
        argv = ['tab', 'call', url, '--pr', 'https://github.com/Owner/Repo/pull/12', '--deep', '--focus', ' auth \t flow ',
                '--secret-key', SECRET, '--max-price', '100000', '--json']
        js_rc, js_out, js_err = js_cli(*argv)
        js_paid = srv.requests[-1]
        py_rc, py_out, py_err = run_cli(argv)
        py_paid = srv.requests[-1]
        self.assertEqual((js_rc, py_rc), (0, 0), js_err + py_err)
        self.assertEqual(js_paid['body'], py_paid['body'])
        self.assertEqual(js_paid['body'], {'pr_ref': 'owner/repo#12', 'tier': 'deep', 'focus': 'auth flow'})
        js_v = tab.decode_tab_header(js_paid['headers']['x-valun-tab'])
        py_v = tab.decode_tab_header(py_paid['headers']['x-valun-tab'])
        self.assertEqual(js_v['deliverable_sha256'], py_v['deliverable_sha256'])
        self.assertEqual(py_v['deliverable_sha256'], tab.tab_audit_request_sha256(tier='deep', pr_ref='owner/repo#12', focus='auth flow'))
        self.assertEqual(json.loads(js_out), json.loads(py_out))
        for bad in (['tab', 'call', url, '--pr', 'owner/repo#12', '--demo-diff'], ['tab', 'call', url, '--pr', 'nope']):
            self.assertEqual(js_cli(*bad)[0], run_cli(bad)[0], bad)
        # A paid request the server refuses, and a server that does not answer: exit 2 with words, never a traceback.
        srv.mode = 'reject_paid'
        argv = ['tab', 'call', url, '--pr', 'owner/repo#12', '--secret-key', SECRET, '--max-price', '100000']
        js_rc, _, js_err = js_cli(*argv)
        py_rc, _, py_err = run_cli(argv)
        self.assertEqual((js_rc, py_rc), (2, 2))
        self.assertIn('metered tab call refused (HTTP 409)', js_err)
        self.assertIn('metered tab call refused (HTTP 409)', py_err)
        self.assertNotIn('Traceback', py_err)
        srv.mode = 'ok'
        closed = ['tab', 'call', 'http://127.0.0.1:1/pilot/v1/tabs/tools/audit', '--pr', 'owner/repo#12']
        js_rc, _, _ = js_cli(*closed)
        py_rc, _, py_err = run_cli(closed)
        self.assertEqual((js_rc, py_rc), (2, 2))
        self.assertIn('the request failed', py_err)


if __name__ == '__main__':
    unittest.main()
