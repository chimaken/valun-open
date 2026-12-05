"""Wave 75 Track 4: `valun quickstart` (valun-quickstart/1), the Python half.

Offline it runs every stage in well under 200 ms with no socket opened, and writes nothing: no file opened for writing,
no directory made, and a fresh process leaves its working directory, HOME and VALUN_HOME untouched. Live, its one POST
binds a voucher to the server's own 402 challenge (built by the server's executeMeteredTabAudit through node, read-only),
to a 402 that urllib raises as HTTPError, and to a real loopback server; every failure (200, 503, a timeout, a redirect,
a hostile body) falls back without raising. The receipt is printable ASCII however hostile its input, and the JSON
report, the signatures and the receipt match the JavaScript twin, run live. JavaScript half:
js/test/wave75-quickstart.test.js.
"""
import builtins
import contextlib
import datetime
import email.message
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))

from valun import quickstart as q  # noqa: E402
from valun._engine_common import canonical, sha256  # noqa: E402
from valun.endorse import endorse_hop_digest, verify_endorsement_hop  # noqa: E402
from valun.gate import evaluate_unified_pr_gate  # noqa: E402
from valun.tab import tab_audit_request_sha256, verify_tab_voucher  # noqa: E402

NODE = shutil.which('node')
QS_JS = ROOT / 'js' / 'src' / 'quickstart.js'
SERVER_TAB = ROOT / 'server' / 'lib' / 'pilot' / 'tab-clearing.mjs'
NOW = int(datetime.datetime(2026, 12, 5, 12, tzinfo=datetime.timezone.utc).timestamp()) * 1000
DEFAULT_PR_REF = 'crewaiinc/crewai#5951'
AUDIT_URL = 'https://gitbills.com/pilot/v1/tabs/tools/audit'
HEX64 = re.compile(r'[0-9a-f]{64}')
PRINTABLE_LINE = re.compile(r'[\x20-\x7e]*')
# The specimens' bytes, pinned here and in the JavaScript half: both runtimes judge exactly the same pull requests.
HOSTILE_DIFF_SHA256 = 'edcfb83a0e8b4eacb9d15af3db3d4716b26a45058b6e626e423629cc080f175a'
CLEAN_DIFF_SHA256 = '3d4325a6eaafb067950014e7e7240ee2d5a7d59863a8b86e37e3dce8e98fb018'
HOSTILE, CLEAN = q.QUICKSTART_SPECIMENS
OFFLINE_CHECKS = {
    'hostile_rejected': True, 'clean_paused_at_layer2': True, 'layer1_consistent': True, 'vouch_verified': True,
    'vouch_commit_pinned': True, 'vouch_passes_gate': True, 'voucher_verified': True, 'voucher_request_bound': True,
    'live_voucher_verified': None,
}


def iso(ms):
    return q._iso_ms(ms)


def specimen_gate(spec, **extra):
    args = dict(diff=spec['diff'], repo=spec['repo'], pr_number=spec['pr_number'], pr_author=spec['pr_author'],
                author_association=spec['author_association'],
                valun_handle='bob-dev' if spec['id'] == 'clean' else None, pr_title=spec['pr_title'],
                pr_body=spec['pr_body'], now_ms=NOW)
    args.update(extra)
    return evaluate_unified_pr_gate(**args)


def hand_built_402(pr_ref=DEFAULT_PR_REF, now_ms=NOW, network='valun-testnet-1'):
    """A 402 body shaped exactly as the server's (tab-clearing.mjs buildTabAuditChallenge + the pr_ref binding)."""
    expires_at = iso(now_ms + 3_600_000)
    challenge = {'protocol': 'valun-tab-challenge/1', 'network': network, 'tab_id': 'vtab_0123456789abcdef',
                 'payee_handle': 'valun-auditor', 'unit_price': 50_000, 'mandate_cap': 5_000_000, 'expires_at': expires_at}
    return {
        'status': 402, 'tier': 'fast', 'challenge': challenge,
        'claim_challenge': {'protocol': 'valun-claim-spend/1', 'network': network, 'payee_handle': 'valun-auditor',
                            'min_amount_micro_credits': 50_000,
                            'accepted_claim_modes': ['endorsement_chain', 'backed_deal_transfer'],
                            'header': 'X-Valun-Claim', 'expires_at': expires_at},
        'tool': 'valun-tabs-audit/1', 'header': 'X-Valun-Tab', 'transferable_claim_header': 'X-Valun-Claim',
        'pr_ref': pr_ref, 'request_sha256': tab_audit_request_sha256({'pr_ref': pr_ref}),
    }


def node_run(script, stdin=''):
    return subprocess.run([NODE, '--input-type=module', '-e', script], cwd=str(ROOT), input=stdin, capture_output=True,
                          text=True, encoding='utf-8', timeout=120)


def server_402(pr_ref=DEFAULT_PR_REF, now_ms=NOW, network='valun-testnet-1'):
    """The server's own unpaid answer, built by node (no payment header: it answers 402 without reading GitHub or any
    store), or None without node or server/. Read-only."""
    if not NODE or not SERVER_TAB.exists():
        return None
    script = (f'const t = await import({json.dumps(SERVER_TAB.as_uri())});\n'
              f'const r = await t.executeMeteredTabAudit({{network: {json.dumps(network)}}}, '
              f'{{body: {{pr_ref: {json.dumps(pr_ref)}}}, origin: "https://gitbills.com", now: {now_ms}}});\n'
              'process.stdout.write(JSON.stringify({status: r.status, body: r.body}));')
    done = node_run(script)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    out = json.loads(done.stdout)
    assert out['status'] == 402
    return out['body']


class FakeResponse:
    def __init__(self, status, body=b'', headers=None, url=AUDIT_URL):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.headers = headers or {}
        self._url = url
        self.closed = False

    def read(self, n=-1):
        chunk, self._body = (self._body, b'') if n < 0 else (self._body[:n], self._body[n:])
        return chunk

    def geturl(self):
        return self._url

    def close(self):
        self.closed = True


class Recorder:
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def __call__(self, request, timeout):
        self.calls.append((request, timeout))
        return self.handler(request, timeout)


def raises(exc):
    def handler(_request, _timeout):
        raise exc
    return handler


def http_error(status, body):
    headers = email.message.Message()
    headers['Content-Type'] = 'application/json'
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return urllib.error.HTTPError(AUDIT_URL, status, 'Payment Required', headers, io.BytesIO(raw))


def schema_of(v):
    if v is None:
        return 'null'
    if isinstance(v, bool):
        return 'boolean'
    if isinstance(v, (int, float)):
        return 'number'
    if isinstance(v, str):
        return 'string'
    if isinstance(v, list):
        return [schema_of(x) for x in v]
    return {k: schema_of(x) for k, x in v.items()}


@contextlib.contextmanager
def no_network():
    def refuse(*_a, **_k):
        raise AssertionError('the network was used')
    with mock.patch.object(socket.socket, 'connect', refuse), mock.patch.object(socket, 'create_connection', refuse), \
            mock.patch.object(socket, 'getaddrinfo', refuse), mock.patch.object(urllib.request, 'urlopen', refuse):
        yield


@contextlib.contextmanager
def no_disk_writes():
    real_open = builtins.open

    def guarded_open(file, mode='r', *a, **k):
        if any(c in str(mode) for c in 'wax+'):
            raise AssertionError(f'a file was opened for writing: {file!r}')
        return real_open(file, mode, *a, **k)

    def refuse(*_a, **_k):
        raise AssertionError('the disk was written')
    with mock.patch.object(builtins, 'open', guarded_open), mock.patch.object(os, 'mkdir', refuse), \
            mock.patch.object(os, 'makedirs', refuse), mock.patch.object(os, 'replace', refuse), \
            mock.patch.object(os, 'rename', refuse), mock.patch.object(tempfile, 'mkstemp', refuse):
        yield


class QuickstartBase(unittest.TestCase):
    def assert_printable(self, text):
        for line in text.split('\n'):
            self.assertTrue(PRINTABLE_LINE.fullmatch(line), repr(line))
        self.assertIsNone(re.search(r'[\x00-\x09\x0b-\x1f\x7f-\x9f]', text), 'no control character reaches the terminal')

    def assert_offline_report(self, r):
        self.assertEqual(r['protocol'], q.QUICKSTART_PROTOCOL)
        self.assertIs(r['ok'], True)
        self.assertIs(r['offline'], True)
        self.assertEqual(r['network_calls'], 0)
        self.assertEqual(r['files_written'], 0)
        self.assertIs(r['live_402_probed'], False)
        self.assertEqual(r['checks'], OFFLINE_CHECKS)
        self.assertIs(r['tab_voucher']['live_402']['attempted'], False)
        self.assertIsNone(r['tab_voucher']['live_402']['voucher'])
        self.assertEqual(r['digests']['voucher_bound_to'], 'local_challenge')


class TestSpecimensAndOffline(QuickstartBase):
    def test_specimens_pinned_bytes_and_ascii_source(self):
        self.assertEqual(hashlib.sha256(HOSTILE['diff'].encode()).hexdigest(), HOSTILE_DIFF_SHA256)
        self.assertEqual(hashlib.sha256(CLEAN['diff'].encode()).hexdigest(), CLEAN_DIFF_SHA256)
        self.assertIn(chr(0x202E), HOSTILE['diff'])
        self.assertIn(chr(0x2066), HOSTILE['diff'])
        self.assertIn('\n+++ b/CLAUDE.md\n', HOSTILE['diff'])
        src = (ROOT / 'python' / 'src' / 'valun' / 'quickstart.py').read_bytes()
        self.assertTrue(all(b in (9, 10, 13) or 0x20 <= b <= 0x7E for b in src), 'quickstart.py is plain ASCII')

    def test_offline_under_200ms_with_no_socket_and_no_write(self):
        fetch = Recorder(raises(AssertionError('the network was used')))
        with no_network(), no_disk_writes():
            for options in ({'offline': True, 'fetch_impl': fetch}, {'offline': True}):
                t = time.perf_counter()
                r = q.run_quickstart(options)
                wall = (time.perf_counter() - t) * 1000
                self.assertLess(wall, 200, f'offline run took {wall:.1f} ms')
                self.assertTrue(0 < r['elapsed_ms'] < 200, r['elapsed_ms'])
                self.assert_offline_report(r)
        self.assertEqual(fetch.calls, [])

    def test_offline_in_a_fresh_process_writes_nothing(self):
        work = tempfile.mkdtemp(prefix='valun-w75-cwd-')
        home = tempfile.mkdtemp(prefix='valun-w75-home-')
        self.addCleanup(shutil.rmtree, work, True)
        self.addCleanup(shutil.rmtree, home, True)
        valun_home = os.path.join(home, 'valun-home-never-created')
        env = dict(os.environ, VALUN_HOME=valun_home, HOME=home, USERPROFILE=home, PYTHONDONTWRITEBYTECODE='1',
                   PYTHONPATH=str(ROOT / 'python' / 'src'), PYTHONIOENCODING='utf-8')
        code = "from valun.quickstart import quickstart_cli\nraise SystemExit(quickstart_cli(['--offline', '--json']))"
        done = subprocess.run([sys.executable, '-B', '-c', code], cwd=work, env=env, capture_output=True, text=True,
                              encoding='utf-8', timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stderr, '')
        out = done.stdout.strip()
        self.assertEqual(len(out.split('\n')), 1)
        self.assertTrue(re.fullmatch(r'[\x20-\x7e]+', out))
        self.assert_offline_report(json.loads(out))
        self.assertEqual(os.listdir(work), [], 'nothing written to the working directory')
        self.assertEqual(os.listdir(home), [], 'nothing written to HOME')
        self.assertFalse(os.path.exists(valun_home), 'VALUN_HOME never created')

    def test_stage1_hostile_blocked_clean_paused(self):
        r = q.run_quickstart({'offline': True, 'now_ms': NOW})
        self.assertEqual(r['layer1']['protocol'], 'valun-slop-gate/2')
        self.assertEqual(r['layer1']['gate_protocol'], 'valun-gate/1')
        hostile, clean = r['layer1']['specimens']
        self.assertEqual((hostile['id'], hostile['slop_verdict'], hostile['slop_score'], hostile['decision'], hostile['pass']),
                         ('hostile', 'rejected_slop', 100, 'reject_slop', False))
        self.assertEqual(hostile['reason_codes'], ['ai_scratch_or_solution_artifact', 'trojan_source_bidi_in_diff'])
        self.assertEqual(hostile['changed_paths'], ['CLAUDE.md', 'src/deploy.js'])
        self.assertEqual(hostile['diff_sha256'], HOSTILE_DIFF_SHA256)
        self.assertEqual((clean['id'], clean['slop_verdict'], clean['slop_score'], clean['decision'], clean['pass']),
                         ('clean', 'clean', 0, 'needs_endorsement_or_bond', False))
        self.assertEqual(clean['reason_codes'], [])
        self.assertEqual(clean['changed_paths'], ['src/retry.js', 'test/retry.test.js'])
        self.assertEqual(clean['diff_sha256'], CLEAN_DIFF_SHA256)
        for s in (hostile, clean):
            self.assertTrue(HEX64.fullmatch(s['gate_sha256']))
            self.assertTrue(HEX64.fullmatch(s['slop_gate_sha256']))
        self.assertEqual(hostile['gate_sha256'], specimen_gate(HOSTILE)['gate_sha256'])
        self.assertEqual(clean['gate_sha256'], specimen_gate(CLEAN)['gate_sha256'])
        again = q.run_quickstart({'offline': True})
        self.assertEqual(again['layer1']['specimens'][0]['gate_sha256'], hostile['gate_sha256'])
        self.assertEqual(again['layer1']['specimens'][1]['gate_sha256'], clean['gate_sha256'])
        self.assertEqual(r['digests']['gate_sha256'], hostile['gate_sha256'])

    def test_stage2_commit_pinned_vouch_passes_clean_pr_at_zero_cost(self):
        r = q.run_quickstart({'offline': True, 'now_ms': NOW})
        e = r['endorsement']
        hop = e['hop']
        self.assertEqual(e['protocol'], 'valun-endorse/1')
        self.assertEqual(e['commit_sha'], CLEAN_DIFF_SHA256[:40])
        self.assertEqual(e['origin_ref'], f"acme/retry-kit/commit/{e['commit_sha']}")
        self.assertEqual(e['target_ref'], 'acme/retry-kit#42')
        self.assertTrue(re.fullmatch(r'vend_[0-9a-f]{16}', e['chain_id']))
        self.assertEqual((e['verified'], e['other_commit_rejected'], e['decision_before'], e['decision_after'],
                          e['pass_after'], e['bond_action_after'], e['cash_cost_usd']),
                         (True, True, 'needs_endorsement_or_bond', 'pass_endorsed_pr', True, 'endorsed_vouch_pr', 0))
        self.assertNotEqual(e['maintainer_pubkey'], e['contributor_pubkey'])
        self.assertEqual({k: hop[k] for k in hop if k not in ('chain_id', 'signature')}, {
            'network': 'valun-testnet-1', 'hop_index': 1, 'prev_hop_sha256': '0' * 64, 'origin_ref': e['origin_ref'],
            'endorser_handle': 'alice-maint', 'endorser_pubkey': e['maintainer_pubkey'], 'endorsee_handle': 'bob-dev',
            'amount_micro_credits': 100_000, 'purpose': 'vouch_pr', 'target_ref': 'acme/retry-kit#42',
            'expires_at': iso(NOW + 7 * 86_400_000)})
        self.assertTrue(verify_endorsement_hop(hop, public_key=e['maintainer_pubkey'], now_ms=NOW))
        self.assertFalse(verify_endorsement_hop(hop, public_key=e['contributor_pubkey'], now_ms=NOW))
        self.assertEqual(endorse_hop_digest(hop), e['hop_sha256'])
        self.assertFalse(verify_endorsement_hop(dict(hop, origin_ref='acme/retry-kit/commit/' + '0' * 40), now_ms=NOW))
        self.assertFalse(verify_endorsement_hop(dict(hop, target_ref='acme/retry-kit#43'), now_ms=NOW))
        passed = specimen_gate(CLEAN, endorsement_hop=hop)
        self.assertEqual(passed['decision'], 'pass_endorsed_pr')
        self.assertEqual(passed['gate_sha256'], e['gate_sha256_after'])
        self.assertEqual(specimen_gate(CLEAN, endorsement_hop=hop, pr_number=43)['decision'], 'needs_endorsement_or_bond')
        self.assertEqual(specimen_gate(HOSTILE, endorsement_hop=hop)['decision'], 'reject_slop')
        self.assertEqual(specimen_gate(CLEAN, endorsement_hop=hop, now_ms=NOW + 8 * 86_400_000)['decision'],
                         'needs_endorsement_or_bond')
        again = q.run_quickstart({'offline': True, 'now_ms': NOW})
        self.assertNotEqual(again['endorsement']['maintainer_pubkey'], e['maintainer_pubkey'])
        self.assertNotEqual(again['endorsement']['chain_id'], e['chain_id'])
        self.assertIsNone(re.search(r'secret|seed|private', json.dumps(r), re.I), 'no secret field')
        self.assertEqual(r['digests']['endorsement_chain_id'], e['chain_id'])

    def test_stage3_voucher_bound_to_the_pr_ref_audit_request(self):
        r = q.run_quickstart({'offline': True, 'now_ms': NOW})
        tv = r['tab_voucher']
        request = tab_audit_request_sha256({'pr_ref': DEFAULT_PR_REF})
        self.assertEqual(q.QUICKSTART_DEFAULT_PR, 'crewAIInc/crewAI#5951')
        self.assertEqual((tv['protocol'], tv['pr_ref'], tv['tier'], tv['request_sha256']),
                         ('valun-tab-voucher/1', DEFAULT_PR_REF, 'fast', request))
        self.assertEqual({k: tv['challenge'][k] for k in ('payee_handle', 'unit_price', 'mandate_cap')}, q.QUICKSTART_AUDIT_TERMS)
        self.assertEqual(tv['challenge']['expires_at'], iso(NOW + 3_600_000))
        v = tv['voucher']
        self.assertEqual({k: v[k] for k in v if k != 'signature'}, {
            'network': 'valun-testnet-1', 'tab_id': tv['challenge']['tab_id'], 'payer_handle': 'bob-dev',
            'payee_handle': 'valun-auditor', 'call_seq': 1, 'cumulative_amount': 50_000, 'unit_price': 50_000,
            'mandate_cap': 5_000_000, 'deliverable_sha256': request, 'backer_handle': 'none',
            'expires_at': tv['challenge']['expires_at'], 'payer_pubkey': r['endorsement']['contributor_pubkey']})
        self.assertTrue(verify_tab_voucher(v, public_key=r['endorsement']['contributor_pubkey'], now_ms=NOW))
        self.assertFalse(verify_tab_voucher(v, public_key=r['endorsement']['maintainer_pubkey'], now_ms=NOW))
        self.assertFalse(verify_tab_voucher(dict(v, deliverable_sha256=tab_audit_request_sha256({'pr_ref': 'o/r#1'})), now_ms=NOW))
        self.assertEqual(tv['voucher_sha256'], sha256(canonical(v)))
        self.assertEqual((tv['verified'], tv['other_request_rejected']), (True, True))
        self.assertEqual(r['digests']['voucher_sha256'], tv['voucher_sha256'])
        other = q.run_quickstart({'offline': True, 'now_ms': NOW, 'pr': 'https://github.com/Owner/Repo/pull/7'})
        self.assertEqual(other['pr_ref'], 'owner/repo#7')
        self.assertEqual(other['tab_voucher']['voucher']['deliverable_sha256'], tab_audit_request_sha256({'pr_ref': 'owner/repo#7'}))


class TestLive402(QuickstartBase):
    def test_server_built_402_binds_one_bounded_post(self):
        body = server_402()
        if body is None:
            self.skipTest('node or server/ is not available')
        self.assertEqual(body['request_sha256'], tab_audit_request_sha256({'pr_ref': DEFAULT_PR_REF}))
        hand = hand_built_402()
        self.assertEqual(sorted(hand['challenge']), sorted(body['challenge']))
        self.assertEqual(sorted(hand['claim_challenge']), sorted(body['claim_challenge']))
        self.assertTrue(set(hand) <= set(body))
        # As a plain answer, and as urllib's opener gives a 402: an HTTPError carrying the body.
        for answer in (lambda _r, _t: FakeResponse(402, body), raises(http_error(402, body))):
            fetch = Recorder(answer)
            r = q.run_quickstart({'now_ms': NOW, 'fetch_impl': fetch})
            self.assertEqual(len(fetch.calls), 1)
            request, timeout = fetch.calls[0]
            self.assertEqual(request.full_url, AUDIT_URL)
            self.assertEqual(request.get_method(), 'POST')
            self.assertEqual(request.data, b'{"pr_ref":"crewaiinc/crewai#5951"}')
            self.assertEqual(request.get_header('Content-type'), 'application/json')
            self.assertFalse(any(re.search('valun-(?:tab|claim)', k, re.I) for k, _ in request.header_items()),
                             'no voucher or claim is ever sent')
            self.assertEqual(timeout, 4.0)
            live = r['tab_voucher']['live_402']
            self.assertEqual((r['ok'], r['offline'], r['network_calls'], r['live_402_probed']), (True, False, 1, True))
            self.assertIs(r['checks']['live_voucher_verified'], True)
            self.assertEqual((live['attempted'], live['probed'], live['status'], live['error'], live['request_binding_matches']),
                             (True, True, 402, None, True))
            self.assertEqual(live['request_sha256'], body['request_sha256'])
            self.assertEqual(live['challenge'], body['challenge'])
            self.assertEqual(live['claim_challenge']['accepted_claim_modes'], ['endorsement_chain', 'backed_deal_transfer'])
            v = live['voucher']
            for k in ('network', 'tab_id', 'payee_handle', 'unit_price', 'mandate_cap', 'expires_at'):
                self.assertEqual(v[k], body['challenge'][k], k)
            self.assertEqual(v['deliverable_sha256'], body['request_sha256'])
            self.assertTrue(verify_tab_voucher(v, public_key=r['tab_voucher']['payer_pubkey'], now_ms=NOW))
            self.assertEqual(live['voucher_sha256'], sha256(canonical(v)))
            self.assertEqual((r['digests']['voucher_sha256'], r['digests']['voucher_bound_to']), (live['voucher_sha256'], 'live_402'))
            text = q.format_quickstart_text(r)
            self.assert_printable(text)
            self.assertEqual(len(text.split('\n')), 25)
            self.assertIn(f"live 402: HTTP 402 from https://gitbills.com (tab {body['challenge']['tab_id']}, 50000 micro-Credits)", text)

    def test_fallbacks_never_sign_or_raise(self):
        valid = hand_built_402()

        def mutated(change):
            b = json.loads(json.dumps(valid))
            change(b)
            return b

        def set_in(path, value):
            def change(b):
                target = b
                for k in path[:-1]:
                    target = target[k]
                if value is KeyError:
                    del target[path[-1]]
                else:
                    target[path[-1]] = value
            return change

        def answer(status, body=valid, **kw):
            return lambda _r, _t: FakeResponse(status, body, **kw)

        cases = [
            ('HTTP 200', answer(200, {'ok': True}), 'unexpected_status', 200),
            ('HTTP 503 (HTTPError)', raises(http_error(503, {'error': 'unavailable'})), 'unexpected_status', 503),
            ('HTTP 503', answer(503, {'error': 'unavailable'}), 'unexpected_status', 503),
            ('402 without JSON', answer(402, b'<html>Payment Required</html>'), 'bad_response', 402),
            ('connection refused', raises(urllib.error.URLError(ConnectionRefusedError())), 'network_error', None),
            ('socket timeout', raises(socket.timeout('timed out')), 'network_error', None),
            ('connection reset', raises(ConnectionResetError()), 'network_error', None),
            ('a 3xx answer', answer(302, b''), 'redirect_refused', 302),
            ('an answer for another URL', answer(402, url='https://evil.example/x'), 'redirect_refused', 402),
            ('not an HTTP answer', lambda _r, _t: object(), 'bad_response', None),
            ('byte-order mark', answer(402, b'\xef\xbb\xbf' + json.dumps(valid).encode()), 'bad_response', 402),
            ('invalid UTF-8', answer(402, b'{\xff}'), 'bad_response', 402),
            ('a body over 64 KiB', answer(402, b' ' * q.QUICKSTART_LIVE_MAX_BYTES + b'{}'), 'too_large', 402),
            ('a content-length over 64 KiB', answer(402, headers={'Content-Length': str(q.QUICKSTART_LIVE_MAX_BYTES + 1)}), 'too_large', 402),
            ('nesting deeper than 64', answer(402, b'{"x":' + b'[' * 70 + b']' * 70 + b'}'), 'bad_response', 402),
            ('deeper than the recursion limit', answer(402, b'{"x":' + b'[' * 5000 + b']' * 5000 + b'}'), 'bad_response', 402),
            ('an integer past 4300 digits', answer(402, b'{"x":' + b'9' * 5000 + b'}'), 'bad_response', 402),
            ('a lone surrogate', answer(402, b'{"challenge":{},"note":"\\ud800"}'), 'bad_response', 402),
            ('NaN', answer(402, b'{"challenge":NaN}'), 'bad_response', 402),
            ('a top-level array', answer(402, [valid]), 'bad_response', 402),
            ('another request', answer(402, mutated(set_in(['request_sha256'], tab_audit_request_sha256({'pr_ref': 'o/r#1'})))),
             'request_binding_mismatch', 402),
            ('another pull request', answer(402, mutated(set_in(['pr_ref'], 'other/repo#1'))), 'request_binding_mismatch', 402),
            ('no request_sha256', answer(402, mutated(set_in(['request_sha256'], KeyError))), 'bad_challenge', 402),
            ('no challenge object', answer(402, mutated(set_in(['challenge'], 'pay me'))), 'bad_challenge', 402),
            ('another protocol', answer(402, mutated(set_in(['challenge', 'protocol'], 'valun-tab-challenge/2'))), 'bad_challenge', 402),
            ('another network', answer(402, mutated(set_in(['challenge', 'network'], 'valun-mainnet-1'))), 'bad_challenge', 402),
            ('the local pilot from a public origin', answer(402, mutated(set_in(['challenge', 'network'], 'valun-pilot-1'))),
             'bad_challenge', 402),
            ('a price above the ceiling', answer(402, mutated(set_in(['challenge', 'unit_price'], 1_000_001))), 'bad_challenge', 402),
            ('a fractional price', answer(402, mutated(set_in(['challenge', 'unit_price'], 50_000.5))), 'bad_challenge', 402),
            ('a boolean price', answer(402, mutated(set_in(['challenge', 'unit_price'], True))), 'bad_challenge', 402),
            ('a cap below the price', answer(402, mutated(set_in(['challenge', 'mandate_cap'], 49_999))), 'bad_challenge', 402),
            ('an expired challenge', answer(402, mutated(set_in(['challenge', 'expires_at'], iso(NOW - 1000)))), 'bad_challenge', 402),
            ('a challenge for more than a day', answer(402, mutated(set_in(['challenge', 'expires_at'], iso(NOW + 86_400_001)))),
             'bad_challenge', 402),
            ('the payee is the payer', answer(402, mutated(set_in(['challenge', 'payee_handle'], 'bob-dev'))), 'bad_challenge', 402),
            ('CSI in payee_handle', answer(402, mutated(set_in(['challenge', 'payee_handle'], '\x1b[2J\x1b[31mvalun-auditor'))),
             'bad_challenge', 402),
            ('OSC 8 in tab_id', answer(402, mutated(set_in(['challenge', 'tab_id'], '\x1b]8;;https://evil.example\x07vtab_0123456789abcdef'))),
             'bad_challenge', 402),
            ('C1 CSI in network', answer(402, mutated(set_in(['challenge', 'network'], '\x9b31mvalun-testnet-1'))), 'bad_challenge', 402),
        ]
        for name, handler, error, status in cases:
            with self.subTest(name):
                fetch = Recorder(handler)
                r = q.run_quickstart({'now_ms': NOW, 'fetch_impl': fetch})
                live = r['tab_voucher']['live_402']
                self.assertEqual(len(fetch.calls), 1)
                self.assertEqual((live['attempted'], live['probed'], live['error'], live['status']), (True, False, error, status))
                self.assertIsNone(live['voucher'], 'nothing signed')
                self.assertIsNone(live['voucher_sha256'])
                self.assertEqual(live['request_binding_matches'], False if error == 'request_binding_mismatch' else None)
                self.assertEqual((r['live_402_probed'], r['network_calls'], r['ok']), (False, 1, True))
                self.assertIsNone(r['checks']['live_voucher_verified'])
                self.assertEqual(r['digests']['voucher_bound_to'], 'local_challenge')
                text = q.format_quickstart_text(r)
                self.assert_printable(text)
                self.assertLessEqual(len(text.split('\n')), 25)
                suffix = '' if status is None else f', HTTP {status}'
                self.assertIn(f'live 402: not bound ({error}{suffix}); the offline voucher above stands', text)

    def test_the_live_read_is_bounded_by_one_deadline(self):
        self.assertEqual(q.QUICKSTART_LIVE_TIMEOUT_MS, 4000)
        release = threading.Event()
        self.addCleanup(release.set)

        def hang(_request, _timeout):
            release.wait(30)
            raise urllib.error.URLError('released')

        class StalledBody(FakeResponse):
            def read(self, n=-1):
                release.wait(30)
                return b''

        for handler in (hang, lambda _r, _t: StalledBody(402, b'')):
            t = time.perf_counter()
            r = q.run_quickstart({'timeout_ms': 150, 'fetch_impl': Recorder(handler)})
            self.assertLess(time.perf_counter() - t, 2.0)
            self.assertEqual((r['tab_voucher']['live_402']['error'], r['tab_voucher']['live_402']['status'], r['ok']),
                             ('timeout', None, True))
        for bad in (4001, 0, 1.5, True):
            with self.assertRaises(q.QuickstartError):
                q.run_quickstart({'timeout_ms': bad})

    def test_real_loopback_server_bound_redirect_refused_stall_timed_out(self):
        body = server_402(DEFAULT_PR_REF, int(time.time() * 1000), 'valun-pilot-1') \
            or hand_built_402(DEFAULT_PR_REF, int(time.time() * 1000), 'valun-pilot-1')
        state = {'mode': 'ok', 'followed': 0, 'seen': []}
        release = threading.Event()

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def _answer(self, status, payload=b'', headers=()):
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                state['followed'] += 1
                self._answer(402, json.dumps(body).encode(), [('Content-Type', 'application/json')])

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get('Content-Length') or 0))
                state['seen'].append((self.path, self.headers.get('Content-Type'), raw))
                if state['mode'] == 'ok':
                    self._answer(402, json.dumps(body).encode(), [('Content-Type', 'application/json')])
                elif state['mode'] == 'redirect':
                    self._answer(302, b'', [('Location', '/followed')])
                else:
                    release.wait(30)

        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        srv.daemon_threads = True
        srv.block_on_close = False
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        # Cleanups run last-in first-out: the stalled handler is released, then the server stops and closes.
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.addCleanup(release.set)
        origin = f'http://127.0.0.1:{srv.server_address[1]}'

        r = q.run_quickstart({'server': origin + '/'})
        self.assertEqual(r['server'], origin)
        self.assertEqual(state['seen'][-1], (q.QUICKSTART_AUDIT_PATH, 'application/json', b'{"pr_ref":"crewaiinc/crewai#5951"}'))
        self.assertIs(r['live_402_probed'], True, r['tab_voucher']['live_402']['error'])
        self.assertEqual(r['tab_voucher']['live_402']['challenge']['network'], 'valun-pilot-1')
        self.assertTrue(verify_tab_voucher(r['tab_voucher']['live_402']['voucher'], public_key=r['tab_voucher']['payer_pubkey']))

        state['mode'] = 'redirect'
        r = q.run_quickstart({'server': origin})
        self.assertEqual((r['live_402_probed'], r['tab_voucher']['live_402']['error'], r['tab_voucher']['live_402']['status']),
                         (False, 'redirect_refused', 302))
        self.assertEqual(state['followed'], 0, 'the redirect target is never requested')

        state['mode'] = 'stall'
        t = time.perf_counter()
        r = q.run_quickstart({'server': origin, 'timeout_ms': 300})
        self.assertLess(time.perf_counter() - t, 3.0)
        self.assertEqual((r['tab_voucher']['live_402']['error'], r['ok']), ('timeout', True))


class TestCliOptionsAndTerminal(QuickstartBase):
    def test_cli_receipt_json_help_and_bad_arguments(self):
        out, err = [], []
        self.assertEqual(q.quickstart_cli(['--offline'], out=out.append, err=err.append), 0)
        self.assertEqual(err, [])
        self.assertLessEqual(len(out), 25)
        text = '\n'.join(out)
        self.assert_printable(text)
        self.assertTrue(re.fullmatch(r'valun quickstart: 8/8 checks verified in [0-9]+\.[0-9]{2} ms \(offline: no network; '
                                     r'no wallet, no seed phrase, no disk write\)', out[0]), out[0])
        gate = re.search(r'^ {2}gate_sha256 {5}([0-9a-f]{64})$', text, re.M)
        chain = re.search(r'^ {2}chain_id {8}(vend_[0-9a-f]{16})$', text, re.M)
        voucher = re.search(r'^ {2}voucher_sha256 {2}([0-9a-f]{64}) \(local challenge\)$', text, re.M)
        self.assertTrue(gate and chain and voucher, text)
        self.assertEqual(gate.group(1), specimen_gate(HOSTILE)['gate_sha256'])
        self.assertEqual([s['command'] for s in q.QUICKSTART_NEXT_STEPS], [
            'npx --yes @fitzdoud/valun triage OWNER/REPO',
            'npx --yes @fitzdoud/valun gate init --write',
            'claude mcp add valun -- uvx valun mcp --toolset flagship',
        ])
        for step in q.QUICKSTART_NEXT_STEPS:
            self.assertIn('     ' + step['command'], out)
        self.assertIn('BLOCKED  hostile PR acme/retry-kit#41: unsolicited root CLAUDE.md + Trojan Source bidi override', text)
        self.assertIn('PAUSED   newcomer PR acme/retry-kit#42: src/retry.js fix + unit test assertion', text)

        printed = []
        self.assertEqual(q.quickstart_cli(['--json', '--offline'], out=printed.append, err=err.append), 0)
        self.assertEqual(len(printed), 1)
        self.assertTrue(re.fullmatch(r'[\x20-\x7e]+', printed[0]))
        self.assert_offline_report(json.loads(printed[0]))

        helped = []
        self.assertEqual(q.quickstart_cli(['--help'], out=helped.append), 0)
        self.assertTrue(helped[0].startswith('usage: valun quickstart '))

        fetch = Recorder(raises(AssertionError('the network was used')))
        for argv in (['--bogus'], ['--pr'], ['--pr', 'not-a-pr'], ['--pr', 'owner/repo#0'], ['--server', 'https://evil.example'],
                     ['--server', 'http://gitbills.com'], ['--server', 'https://gitbills.com/pilot'],
                     ['--server', 'https://user@gitbills.com'], ['--server', '--json'], ['--offline', 'extra'],
                     ['--server', 'https://gitbills.com.evil.example'], ['\x1b[31m--offline']):
            with self.subTest(argv=argv):
                o, e = [], []
                self.assertEqual(q.quickstart_cli(argv, out=o.append, err=e.append, fetch_impl=fetch), 2)
                self.assertEqual(o, [])
                self.assertEqual(len(e), 1)
                self.assertTrue(re.fullmatch(r'valun quickstart: [\x20-\x7e]+', e[0]), e[0])
        self.assertEqual(fetch.calls, [])

    def test_options_are_checked_before_anything_runs(self):
        fetch = Recorder(raises(AssertionError('the network was used')))
        for options in ({'ofline': True, 'fetch_impl': fetch}, {'fetchImpl': fetch}, {'offline': 'yes', 'fetch_impl': fetch},
                        {'offline': 1, 'fetch_impl': fetch}, {'json': 'no', 'fetch_impl': fetch}, {'fetch_impl': 'fetch'},
                        {'pr': 5, 'fetch_impl': fetch}, {'pr': '../x#1', 'fetch_impl': fetch},
                        {'server': 'https://evil.example', 'fetch_impl': fetch}, {'now_ms': -1, 'fetch_impl': fetch},
                        {'now_ms': 1.5, 'fetch_impl': fetch}, {'out': 'print', 'fetch_impl': fetch}, [], 'offline'):
            with self.subTest(options=options), self.assertRaises(q.QuickstartError) as caught:
                q.run_quickstart(options)
            self.assertEqual(caught.exception.code, 'bad_arguments')
        self.assertEqual(fetch.calls, [])
        printed = []
        r = q.run_quickstart(offline=True, json=True, out=printed.append)
        self.assertEqual(len(printed), 1)
        self.assertEqual(json.loads(printed[0])['checks'], r['checks'])
        for ok in ('https://gitbills.com', 'https://gitbills.com/', 'https://valun.tech', 'http://localhost', 'https://localhost:8443',
                   'http://127.0.0.1:65535', 'http://[::1]:3000'):
            self.assertEqual(q.quickstart_server_origin(ok), ok.rstrip('/'))
        for bad in ('https://GITBILLS.COM', 'https://gitbills.com:443', 'https://www.gitbills.com', 'http://localhost:0',
                    'http://localhost:65536', 'http://127.0.0.2', 'javascript:alert(1)', ' https://gitbills.com',
                    'https://gitbills.com\n', 'https://valun.tech?x=1', 'https://valun.tech#x', 'ftp://localhost', '', None, 42):
            with self.subTest(bad=bad), self.assertRaises(q.QuickstartError):
                q.quickstart_server_origin(bad)

    def test_hostile_report_text_never_reaches_the_terminal(self):
        evil = '\x1b[2J\x1b]0;pwned\x07\x1b]8;;https://evil.example\x1b\\x\x9b31m' + chr(0x202E) + '\r\n\t\x00\U0001f600\ud800'
        report = {
            'protocol': evil, 'ok': True, 'offline': False, 'server': evil, 'pr_ref': evil, 'live_402_probed': True,
            'network_calls': 1, 'elapsed_ms': 12.345, 'checks': {'a': True, 'b': False, 'c': evil, 'd': None},
            'layer1': {'specimens': [
                {'id': 'hostile', 'label': evil, 'repo': evil, 'pr_number': evil, 'slop_score': 1.5, 'decision': evil,
                 'reason_codes': [evil, 7, None], 'elapsed_ms': -1},
                {'id': 'clean', 'label': evil, 'repo': evil, 'pr_number': 9e15, 'slop_score': evil,
                 'decision': 'needs_endorsement_or_bond', 'elapsed_ms': float('inf')}]},
            'endorsement': {'maintainer_handle': evil, 'contributor_handle': evil, 'target_ref': evil, 'commit_sha': evil,
                            'verified': evil, 'decision_after': evil},
            'tab_voucher': {'payer_handle': evil, 'pr_ref': evil, 'request_sha256': evil, 'verified': True,
                            'challenge': {'payee_handle': evil, 'unit_price': evil},
                            'live_402': {'probed': True, 'status': evil, 'verified': evil,
                                         'challenge': {'tab_id': evil, 'unit_price': evil}}},
            'digests': {'gate_sha256': evil, 'endorsement_chain_id': evil, 'voucher_sha256': evil, 'voucher_bound_to': evil},
        }
        text = q.format_quickstart_text(report)
        self.assert_printable(text)
        self.assertLessEqual(len(text.split('\n')), 25)
        for ch in ('\x1b', '\x07', '\x9b'):
            self.assertNotIn(ch, text)
        out = q.quickstart_json(report)
        self.assertTrue(re.fullmatch(r'[\x20-\x7e]+', out))
        self.assertEqual(json.loads(out)['server'], evil)
        for junk in (None, 42, 'text', [], {'layer1': 'x', 'checks': [1, 2], 'tab_voucher': {'live_402': 'x'}}):
            t = q.format_quickstart_text(junk)
            self.assert_printable(t)
            self.assertLessEqual(len(t.split('\n')), 25)
        # Numbers print only as safe integers, the way the JavaScript twin reads the same JSON.
        self.assertEqual([q._show(v) for v in (41, 41.0, -0.0, 9007199254740991, 9007199254740992, 1.5, True, None, float('nan'))],
                         ['41', '41', '0', '9007199254740991', '?', '?', '?', '?', '?'])
        # 2.675 * 100 is exactly 267.5 in IEEE doubles (in both runtimes), so it rounds up.
        self.assertEqual([q._ms_text(v) for v in (0.125, 2.675, 46.21, 0, 1e9, -1, True, '1')],
                         ['0.13', '2.68', '46.21', '0.00', '1000000000.00', '?', '?', '?'])


JS_TWIN = r'''
const qs = await import(process.argv[1]);
let raw = '';
for await (const chunk of process.stdin) raw += chunk;
const inp = JSON.parse(raw);
const calls = [];
const fetchImpl = async (url, init) => {
  calls.push([url, init.method, init.body, init.redirect]);
  return new Response(JSON.stringify(inp.body402), {status: 402, headers: {'content-type': 'application/json'}});
};
const offline = await qs.runQuickstart({offline: true, nowMs: inp.now});
const live = await qs.runQuickstart({nowMs: inp.now, fetchImpl});
process.stdout.write(qs.quickstartJson({
  offline, live, calls, offline_text: qs.formatQuickstartText(offline), live_text: qs.formatQuickstartText(live),
  py_texts: inp.py_reports.map(r => qs.formatQuickstartText(r)), specimens: qs.QUICKSTART_SPECIMENS.map(s => [s.id, s.diff]),
}));
'''


@unittest.skipUnless(NODE, 'node is not installed')
class TestParityWithJavaScript(QuickstartBase):
    def test_json_schema_values_signatures_and_receipt_match_the_javascript_twin(self):
        body = server_402() or hand_built_402()
        py_offline = q.run_quickstart({'offline': True, 'now_ms': NOW})
        py_live = q.run_quickstart({'now_ms': NOW, 'fetch_impl': Recorder(lambda _r, _t: FakeResponse(402, body))})
        self.assertIs(py_live['live_402_probed'], True)
        hostile_text = {
            'server': 'https://gitbills.com', 'offline': False, 'network_calls': 1.0, 'elapsed_ms': 0.125,
            'checks': {'a': True, 'b': False, 'c': 1},
            'layer1': {'specimens': [{'id': 'hostile', 'repo': '\x1b[31macme\U0001f600', 'pr_number': 41.0, 'slop_score': -0.0,
                                      'label': chr(0x202E) + '\ud800x', 'reason_codes': ['a', 'b', 'c', 'd', 'e'], 'elapsed_ms': 2.675},
                                     {'id': 'clean', 'pr_number': True, 'slop_score': 1.5, 'decision': 'needs_endorsement_or_bond'}]},
            'tab_voucher': {'challenge': {'unit_price': 5e4}, 'live_402': {'attempted': True, 'error': 'timeout', 'status': 503.0}},
        }
        stdin = json.dumps({'now': NOW, 'body402': body, 'py_reports': [py_offline, py_live, hostile_text]})
        done = subprocess.run([NODE, '--input-type=module', '-e', JS_TWIN, QS_JS.as_uri()], cwd=str(ROOT), input=stdin,
                              capture_output=True, text=True, encoding='utf-8', timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        js = json.loads(done.stdout)

        self.assertEqual(js['specimens'], [[s['id'], s['diff']] for s in q.QUICKSTART_SPECIMENS])
        self.assertEqual(js['calls'], [[AUDIT_URL, 'POST', '{"pr_ref":"crewaiinc/crewai#5951"}', 'error']])
        self.assertEqual(schema_of(js['offline']), schema_of(py_offline))
        self.assertEqual(schema_of(js['live']), schema_of(py_live))
        self.assertEqual(list(js['live']), list(py_live))

        for j, p in ((js['offline'], py_offline), (js['live'], py_live)):
            strip = lambda s: {k: v for k, v in s.items() if k != 'elapsed_ms'}  # noqa: E731
            self.assertEqual([strip(s) for s in j['layer1']['specimens']], [strip(s) for s in p['layer1']['specimens']])
            self.assertEqual(j['checks'], p['checks'])
            self.assertEqual(j['next_steps'], p['next_steps'])
            for k in ('protocol', 'ok', 'offline', 'server', 'pr_ref', 'live_402_probed', 'network_calls', 'files_written'):
                self.assertEqual(j[k], p[k], k)
            self.assertEqual(j['digests']['gate_sha256'], p['digests']['gate_sha256'])
            self.assertEqual(j['digests']['voucher_bound_to'], p['digests']['voucher_bound_to'])
            je, pe = j['endorsement'], p['endorsement']
            for k in ('protocol', 'maintainer_handle', 'contributor_handle', 'purpose', 'target_ref', 'commit_sha', 'origin_ref',
                      'verified', 'other_commit_rejected', 'decision_before', 'decision_after', 'pass_after',
                      'bond_action_after', 'cash_cost_usd'):
                self.assertEqual(je[k], pe[k], k)
            unsigned = lambda h: {k: v for k, v in h.items() if k not in ('chain_id', 'endorser_pubkey', 'signature')}  # noqa: E731
            self.assertEqual(unsigned(je['hop']), unsigned(pe['hop']))
            # The JavaScript hop and vouchers verify here, their digests recompute here, and the gate decides alike.
            self.assertTrue(verify_endorsement_hop(je['hop'], public_key=je['maintainer_pubkey'], now_ms=NOW))
            self.assertEqual(endorse_hop_digest(je['hop']), je['hop_sha256'])
            self.assertEqual(specimen_gate(CLEAN, endorsement_hop=je['hop'])['gate_sha256'], je['gate_sha256_after'])
            jv, pv = j['tab_voucher'], p['tab_voucher']
            for k in ('protocol', 'payer_handle', 'pr_ref', 'tier', 'request_sha256', 'verified', 'other_request_rejected'):
                self.assertEqual(jv[k], pv[k], k)
            self.assertEqual({k: v for k, v in jv['challenge'].items() if k != 'tab_id'},
                             {k: v for k, v in pv['challenge'].items() if k != 'tab_id'})
            for v in filter(None, (jv['voucher'], jv['live_402']['voucher'])):
                self.assertTrue(verify_tab_voucher(v, public_key=jv['payer_pubkey'], now_ms=NOW))
                self.assertIn(sha256(canonical(v)), (jv['voucher_sha256'], jv['live_402']['voucher_sha256']))
            live_rest = lambda live: {k: v for k, v in live.items() if k not in ('voucher', 'voucher_sha256', 'elapsed_ms')}  # noqa: E731
            self.assertEqual(live_rest(jv['live_402']), live_rest(pv['live_402']))
            if pv['live_402']['voucher']:
                bare = lambda v: {k: x for k, x in v.items() if k not in ('payer_pubkey', 'signature')}  # noqa: E731
                self.assertEqual(bare(jv['live_402']['voucher']), bare(pv['live_402']['voucher']))

        # The receipt: each runtime prints the other's report byte for byte as it prints its own, hostile values included.
        self.assertEqual(js['py_texts'][0], q.format_quickstart_text(py_offline))
        self.assertEqual(js['py_texts'][1], q.format_quickstart_text(py_live))
        self.assertEqual(js['py_texts'][2], q.format_quickstart_text(hostile_text))
        self.assertEqual(q.format_quickstart_text(js['offline']), js['offline_text'])
        self.assertEqual(q.format_quickstart_text(js['live']), js['live_text'])
        self.assert_printable(js['py_texts'][2])


if __name__ == '__main__':
    unittest.main()
